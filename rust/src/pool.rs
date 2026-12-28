//! Exclusive leases. Only a fully validated exchange can return a socket.
//! Cancellation, timeout and malformed stream responses retire the lease.
use crate::contention::Mutex;
use std::{collections::VecDeque, sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::{Instant, sleep_until},
};

// Keep a descriptor budget even with thousands of configured endpoints.
static IDLE: Semaphore = Semaphore::const_new(256);
const MAX_IDLE: usize = 64;
const MAX_DATAGRAMS: usize = 64;

enum Ids {
    Datagram(Vec<u16>),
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
        Self {
            socket,
            ids: Ids::Datagram(vec![id]),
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

pub struct Pool<T> {
    state: Arc<Mutex<State<T>>>,
    ttl: Duration,
}

impl<T: Send + 'static> Pool<T> {
    pub fn new(ttl: Duration) -> Self {
        Self {
            state: Arc::new(Mutex::new(State {
                idle: VecDeque::new(),
                cleaning: false,
            })),
            ttl,
        }
    }

    pub fn take(&self, id: &mut u16) -> Option<Lease<T>> {
        let mut item = self.state.lock().unwrap().idle.pop_back()?;
        // Newest first. If this expired, the reaper will close the older ones.
        if item.expires <= Instant::now() {
            return None;
        }
        // A late duplicate must not match a later question on this socket.
        match &mut item.lease.ids {
            Ids::Datagram(ids) => {
                while ids.contains(id) {
                    *id = rand::random();
                }
                ids.push(*id);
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
            Ids::Datagram(ids) if ids.len() >= MAX_DATAGRAMS => return,
            Ids::Stream { remaining: 0, .. } => return,
            _ => {}
        }
        let Ok(slot) = IDLE.try_acquire() else { return };
        let mut state = self.state.lock().unwrap();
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
        let weak = Arc::downgrade(&self.state);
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
}
