//! Exclusive leases. Only a fully validated exchange can return a socket.
//! Cancellation, timeout and malformed stream responses retire the lease.
use crate::contention::Mutex;
use arc_swap::ArcSwap;
use std::{collections::VecDeque, sync::Arc, thread::ThreadId, time::Duration};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::{Instant, sleep_until},
};

// Keep a descriptor budget even with thousands of configured endpoints.
static IDLE: Semaphore = Semaphore::const_new(256);
const MAX_IDLE: usize = 64;
const MAX_DATAGRAMS: usize = 64;

struct DatagramIds {
    used: [u16; MAX_DATAGRAMS],
    len: u8,
}

enum Ids {
    Datagram(Box<DatagramIds>),
    // Like pipelined streams, start at a random ID and retire before
    // wrapping back to it. No per-query search or allocation is needed.
    Stream { last: u16, remaining: u16 },
}

pub struct Lease<T> {
    pub socket: T,
    ids: Ids,
}

impl<T> Lease<T> {
    pub fn datagram(socket: T, id: u16) -> Self {
        let mut used = [0; MAX_DATAGRAMS];
        used[0] = id;
        Self {
            socket,
            ids: Ids::Datagram(Box::new(DatagramIds { used, len: 1 })),
        }
    }

    pub fn stream(socket: T, id: u16) -> Self {
        Self {
            socket,
            ids: Ids::Stream {
                last: id,
                remaining: u16::MAX,
            },
        }
    }
}

struct Idle<T> {
    lease: Lease<T>,
    expires: Instant,
    _slot: SemaphorePermit<'static>,
}

struct State<T> {
    idle: VecDeque<Idle<T>>,
    cleaning: bool,
}

type Shard<T> = Arc<Mutex<State<T>>>;

// Keep each pooled socket on the worker thread whose current_thread reactor
// registered it, avoiding cross-thread epoll wakeups and shared-lock contention.
pub struct Pool<T> {
    shards: ArcSwap<Vec<(ThreadId, Shard<T>)>>,
    register: std::sync::Mutex<()>,
    ttl: Duration,
}

impl<T: Send + 'static> Pool<T> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            shards: ArcSwap::from_pointee(Vec::new()),
            register: std::sync::Mutex::new(()),
            ttl,
        }
    }

    fn shard_for(&self, tid: ThreadId) -> Shard<T> {
        let shards = self.shards.load();
        if let Some((_, shard)) = shards.iter().find(|(id, _)| *id == tid) {
            return shard.clone();
        }
        drop(shards);
        let _guard = self.register.lock().unwrap();
        let current = self.shards.load();
        if let Some((_, shard)) = current.iter().find(|(id, _)| *id == tid) {
            return shard.clone();
        }
        let shard = Arc::new(Mutex::new(State {
            idle: VecDeque::new(),
            cleaning: false,
        }));
        let mut next = Vec::with_capacity(current.len() + 1);
        for (id, existing) in current.iter() {
            if current.len() <= 64
                || existing
                    .lock()
                    .map(|s| !s.idle.is_empty() || s.cleaning)
                    .unwrap_or(true)
            {
                next.push((*id, existing.clone()));
            }
        }
        next.push((tid, shard.clone()));
        self.shards.store(Arc::new(next));
        shard
    }

    pub fn take(&self, id: &mut u16) -> Option<Lease<T>> {
        let tid = std::thread::current().id();
        let shards = self.shards.load();
        let (_, shard) = shards.iter().find(|(id, _)| *id == tid)?;
        let mut item = shard.lock().unwrap().idle.pop_back()?;
        // Newest first. If this expired, the reaper will close the older ones.
        if item.expires <= Instant::now() {
            return None;
        }
        // A late duplicate must not match a later question on this socket.
        match &mut item.lease.ids {
            Ids::Datagram(ids) => {
                let count = usize::from(ids.len);
                while ids.used[..count].contains(id) {
                    *id = rand::random();
                }
                ids.used[count] = *id;
                ids.len += 1;
            }
            Ids::Stream { last, remaining } => {
                *last = last.wrapping_add(1);
                *remaining -= 1;
                *id = *last;
            }
        }
        Some(item.lease)
    }

    pub fn put(&self, lease: Lease<T>) {
        match &lease.ids {
            Ids::Datagram(ids) if usize::from(ids.len) >= MAX_DATAGRAMS => return,
            Ids::Stream { remaining: 0, .. } => return,
            _ => {}
        }
        let Ok(slot) = IDLE.try_acquire() else { return };
        let tid = std::thread::current().id();
        let shards = self.shards.load();
        let existing = shards.iter().find(|(id, _)| *id == tid).map(|(_, s)| s);
        let owned;
        let shard: &Shard<T> = match existing {
            Some(shard) => shard,
            None => {
                drop(shards);
                owned = self.shard_for(tid);
                &owned
            }
        };
        let mut state = shard.lock().unwrap();
        if state.idle.len() >= MAX_IDLE {
            return;
        }
        let expires = Instant::now() + self.ttl;
        state.idle.push_back(Idle {
            lease,
            expires,
            _slot: slot,
        });
        if state.cleaning {
            return;
        }
        state.cleaning = true;
        let weak = Arc::downgrade(shard);
        tokio::spawn(async move {
            let mut next = expires;
            loop {
                sleep_until(next).await;
                let Some(pool) = weak.upgrade() else { return };
                // Drop expired sockets after releasing the mutex.
                let mut expired = Vec::new();
                let mut state = pool.lock().unwrap();
                let now = Instant::now();
                while state.idle.front().is_some_and(|item| item.expires <= now) {
                    expired.push(state.idle.pop_front().unwrap());
                }
                let Some(first) = state.idle.front() else {
                    state.cleaning = false;
                    return;
                };
                next = first.expires;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn retire_before_reusing_an_id() {
        let pool = Pool::new(Duration::from_secs(10));
        let first = 65534;
        pool.put(Lease::stream(1, first));
        for offset in 1..=u16::MAX {
            let mut id = first;
            let lease = pool.take(&mut id).unwrap();
            assert_eq!(id, first.wrapping_add(offset));
            pool.put(lease);
        }
        assert!(pool.take(&mut 0).is_none());

        pool.put(Lease::datagram(2, 0));
        for mut id in 1..64 {
            let lease = pool.take(&mut id).unwrap();
            pool.put(lease);
        }
        assert!(pool.take(&mut 64).is_none());
    }

    #[tokio::test]
    async fn never_reuse_ids_or_expired_leases() {
        let pool = Pool::new(Duration::from_secs(10));
        pool.put(Lease::datagram(1, 42));
        let lease = pool.take(&mut 43).unwrap();
        assert_eq!(lease.socket, 1);
        assert!(pool.take(&mut 44).is_none());
        pool.put(lease);
        let mut id = 42;
        assert!(pool.take(&mut id).is_some());
        assert_ne!(id, 42);
        assert_ne!(id, 43);
        let pool = Pool::new(Duration::ZERO);
        pool.put(Lease::datagram(2, 42));
        assert!(pool.take(&mut 43).is_none());
    }

    #[tokio::test]
    async fn isolates_leases_per_worker_thread() {
        let pool = Arc::new(Pool::new(Duration::from_secs(10)));
        pool.put(Lease::datagram(10, 1));
        let other = pool.clone();
        let taken = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(async move {
                assert!(other.take(&mut 2).is_none());
                other.put(Lease::datagram(20, 2));
                other.take(&mut 3).unwrap().socket
            })
        })
        .join()
        .unwrap();
        assert_eq!(taken, 20);
        assert_eq!(pool.take(&mut 4).unwrap().socket, 10);
    }
}
