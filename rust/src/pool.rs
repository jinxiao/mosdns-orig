//! Exclusive leases. Only a fully validated exchange can return a socket.
//! Cancellation, timeout and malformed stream responses retire the lease.
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, SemaphorePermit},
    time::{Instant, sleep_until},
};

// Keep a descriptor budget even with thousands of configured endpoints.
static IDLE: Semaphore = Semaphore::const_new(256);
const MAX_IDLE: usize = 64;
const MAX_EXCHANGES: usize = 64;

pub struct Lease<T> {
    pub socket: T,
    ids: Vec<u16>,
}

impl<T> Lease<T> {
    pub fn new(socket: T, id: u16) -> Self {
        Self {
            socket,
            ids: vec![id],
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
        while item.lease.ids.contains(id) {
            *id = rand::random();
        }
        item.lease.ids.push(*id);
        Some(item.lease)
    }

    pub fn put(&self, lease: Lease<T>) {
        if lease.ids.len() >= MAX_EXCHANGES {
            return;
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

    #[tokio::test]
    async fn never_reuse_ids_or_expired_leases() {
        let pool = Pool::new(Duration::from_secs(10));
        pool.put(Lease::new(1, 42));
        let lease = pool.take(&mut 43).unwrap();
        assert_eq!(lease.socket, 1);
        assert!(pool.take(&mut 44).is_none());
        pool.put(lease);
        let mut id = 42;
        assert!(pool.take(&mut id).is_some());
        assert_ne!(id, 42);
        assert_ne!(id, 43);
        let pool = Pool::new(Duration::ZERO);
        pool.put(Lease::new(2, 42));
        assert!(pool.take(&mut 43).is_none());
    }
}
