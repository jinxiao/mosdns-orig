//! Attribute a completed wait to its caller (block) and to the last
//! successful acquirer of the same mutex (mutex). Neither is an estimate
//! of time spent holding the lock. Only static source locations are kept.
use std::{
    collections::BTreeMap,
    ops::{Deref, DerefMut},
    panic::Location,
    sync::{LockResult, Mutex as StdMutex, MutexGuard, OnceLock, PoisonError, TryLockError},
    time::Instant,
};

type Site = &'static Location<'static>;
pub type Counts = BTreeMap<Site, [i64; 2]>;

#[derive(Default)]
struct Waits {
    block: Counts,
    mutex: Counts,
}
static WAITS: OnceLock<StdMutex<Waits>> = OnceLock::new();

pub fn enable() {
    WAITS.get_or_init(Default::default);
}

pub fn snapshot(holder: bool) -> Counts {
    let Some(waits) = WAITS.get() else {
        return Counts::new();
    };
    let waits = waits.lock().unwrap_or_else(|e| e.into_inner());
    if holder {
        waits.mutex.clone()
    } else {
        waits.block.clone()
    }
}

fn charge(counts: &mut Counts, site: Site, ns: i64) {
    let values = counts.entry(site).or_default();
    values[0] = values[0].saturating_add(1);
    values[1] = values[1].saturating_add(ns);
}

#[derive(Default)]
pub struct Mutex<T>(StdMutex<(T, Option<Site>)>);
// Rust drops fields in declaration order. Release the measured lock
// before acquiring the private statistics lock, even during unwinding.
pub struct Guard<'a, T> {
    lock: MutexGuard<'a, (T, Option<Site>)>,
    _report: Option<Report>,
}

impl<'a, T> Guard<'a, T> {
    fn plain(lock: MutexGuard<'a, (T, Option<Site>)>) -> Self {
        Self {
            lock,
            _report: None,
        }
    }
}

struct Report {
    waits: &'static StdMutex<Waits>,
    caller: Site,
    previous: Option<Site>,
    ns: i64,
}
impl Drop for Report {
    fn drop(&mut self) {
        let mut waits = self.waits.lock().unwrap_or_else(|e| e.into_inner());
        charge(&mut waits.block, self.caller, self.ns);
        if let Some(previous) = self.previous {
            charge(&mut waits.mutex, previous, self.ns);
        }
    }
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.lock.0
    }
}
impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.lock.0
    }
}

impl<T> Mutex<T> {
    pub fn new(data: T) -> Self {
        Self(StdMutex::new((data, None)))
    }
    #[track_caller]
    pub fn lock(&self) -> LockResult<Guard<'_, T>> {
        self.lock_with(|| {})
    }

    #[track_caller]
    fn lock_with(&self, on_wait: impl FnOnce()) -> LockResult<Guard<'_, T>> {
        let Some(waits) = WAITS.get() else {
            return self
                .0
                .lock()
                .map(Guard::plain)
                .map_err(|e| PoisonError::new(Guard::plain(e.into_inner())));
        };
        let caller = Location::caller();
        let (result, delay) = match self.0.try_lock() {
            Ok(lock) => (Ok(lock), None),
            Err(TryLockError::Poisoned(e)) => (Err(e), None),
            Err(TryLockError::WouldBlock) => {
                let start = Instant::now();
                on_wait();
                let lock = self.0.lock();
                (
                    lock,
                    Some(start.elapsed().as_nanos().min(i64::MAX as u128) as i64),
                )
            }
        };
        let mut lock = result.map_err(|e| PoisonError::new(Guard::plain(e.into_inner())))?;
        let previous = lock.1.replace(caller);
        Ok(Guard {
            lock,
            _report: delay.map(|ns| Report {
                waits,
                caller,
                previous,
                ns,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::mpsc, thread};

    #[test]
    fn waiting_and_owning_sites_share_one_measured_delay() {
        enable();
        let lock = Mutex::new(41);
        let (tx, rx) = mpsc::channel();
        let (owner_line, wait_line) = thread::scope(|scope| {
            let owner_line = line!() + 1;
            let held = lock.lock().unwrap();
            scope.spawn(|| {
                let wait_line = line!() + 1;
                let mut guard = lock.lock_with(|| tx.send(wait_line).unwrap()).unwrap();
                *guard += 1;
            });
            // The waiter has already observed WouldBlock and started timing.
            let wait_line = rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
            drop(held);
            (owner_line, wait_line)
        });
        assert_eq!(*lock.lock().unwrap(), 42);
        let here = |holder| {
            let mut rows = snapshot(holder);
            rows.retain(|site, _| site.file() == file!());
            assert_eq!(rows.len(), 1);
            rows.pop_first().unwrap()
        };
        let (wait, time) = here(false);
        let (owner, total) = here(true);
        assert_eq!(wait.line(), wait_line);
        assert_eq!(owner.line(), owner_line);
        assert_eq!(time, total);
        assert_eq!(time[0], 1);
        assert!(time[1] > 0);
    }
}
