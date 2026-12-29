//! Fair locks for the mount adapter.
//!
//! The locks of the standard library hand nothing over: a thread that unlocks
//! and locks again at once wins against one that has to be woken.  On an
//! aarch64 machine a loop of `lookup` kept `create` and `unlink` waiting for
//! minutes, and the background write-back waits for the same lock.
//! `parking_lot` gives the lock to the waiting thread after about half a
//! millisecond.
//!
//! Like the standard library's, a lock is unusable once a thread panicked while
//! it could change the value: the next one that takes it panics, so nothing
//! goes on with a half-changed engine or table.

use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};

/// Set when a guard that can change the value is dropped by a panic.
#[derive(Default)]
struct Poison(AtomicBool);

impl Poison {
    fn check(&self) {
        assert!(!self.0.load(Ordering::Acquire), "a thread panicked while it changed the locked value");
    }
}

/// A guard that can change the value; `panicking` is whether the thread
/// panicked before it took the lock.
pub struct Guard<'a, G> {
    // Dropped (unlocked) after `Drop::drop` has set the flag.
    inner: G,
    poison: &'a Poison,
    panicking: bool,
}

impl<'a, G> Guard<'a, G> {
    fn new(inner: G, poison: &'a Poison) -> Self {
        // On a panic here `inner` unlocks and the flag stays as it is.
        poison.check();
        Self { inner, poison, panicking: std::thread::panicking() }
    }
}

impl<G: Deref> Deref for Guard<'_, G> {
    type Target = G::Target;
    fn deref(&self) -> &G::Target {
        &self.inner
    }
}

impl<G: DerefMut> DerefMut for Guard<'_, G> {
    fn deref_mut(&mut self) -> &mut G::Target {
        &mut self.inner
    }
}

impl<G> Drop for Guard<'_, G> {
    fn drop(&mut self) {
        if !self.panicking && std::thread::panicking() {
            self.poison.0.store(true, Ordering::Release);
        }
    }
}

/// A fair mutex.
#[derive(Default)]
pub struct Mutex<T> {
    poison: Poison,
    inner: parking_lot::Mutex<T>,
}

impl<T> Mutex<T> {
    /// A new unlocked mutex.
    pub fn new(value: T) -> Self {
        Self { poison: Poison::default(), inner: parking_lot::Mutex::new(value) }
    }

    /// Locks the mutex; panics when a holder panicked.
    pub fn lock(&self) -> Guard<'_, parking_lot::MutexGuard<'_, T>> {
        Guard::new(self.inner.lock(), &self.poison)
    }
}

/// A fair reader-writer lock.
#[derive(Default)]
pub struct RwLock<T> {
    poison: Poison,
    inner: parking_lot::RwLock<T>,
}

impl<T> RwLock<T> {
    /// A new unlocked lock.
    pub fn new(value: T) -> Self {
        Self { poison: Poison::default(), inner: parking_lot::RwLock::new(value) }
    }

    /// Takes the lock for reading; panics when a writer panicked.
    pub fn read(&self) -> parking_lot::RwLockReadGuard<'_, T> {
        let guard = self.inner.read();
        self.poison.check();
        guard
    }

    /// Takes the lock for writing; panics when a writer panicked.
    pub fn write(&self) -> Guard<'_, parking_lot::RwLockWriteGuard<'_, T>> {
        Guard::new(self.inner.write(), &self.poison)
    }

    /// The value without locking; `None` when a writer panicked.
    pub fn get_mut(&mut self) -> Option<&mut T> {
        (!*self.poison.0.get_mut()).then(|| self.inner.get_mut())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    /// A thread that locks again at once does not keep the others out.
    #[test]
    fn a_busy_holder_lets_others_in() {
        let rw = Arc::new(RwLock::new(0u32));
        let mutex = Arc::new(Mutex::new(0u32));
        let stop = Arc::new(AtomicBool::new(false));
        let (done, finished) = mpsc::channel();
        let busy: Vec<_> = (0..2)
            .map(|_| {
                let (rw, mutex, stop) = (Arc::clone(&rw), Arc::clone(&mutex), Arc::clone(&stop));
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let n = *rw.read();
                        std::hint::black_box((0..200).fold(n, |a, b| a.wrapping_mul(31) ^ b));
                        *mutex.lock() += 1;
                    }
                })
            })
            .collect();
        let writer = {
            let (rw, mutex) = (Arc::clone(&rw), Arc::clone(&mutex));
            std::thread::spawn(move || {
                for _ in 0..500 {
                    *rw.write() += 1;
                    *mutex.lock() += 1;
                }
                done.send(()).unwrap();
            })
        };
        let res = finished.recv_timeout(Duration::from_secs(60));
        stop.store(true, Ordering::Relaxed);
        res.expect("the writer gets the locks");
        writer.join().unwrap();
        busy.into_iter().for_each(|t| t.join().unwrap());
        assert_eq!(*rw.read(), 500);
    }

    /// After a panic with the value half changed nobody goes on with it; a
    /// panic while reading changes nothing.
    #[test]
    fn a_panic_while_changing_makes_the_lock_unusable() {
        fn panics(f: impl FnOnce() + Send + 'static) -> bool {
            std::thread::spawn(f).join().is_err()
        }
        let rw = Arc::new(RwLock::new(1));
        let l = Arc::clone(&rw);
        assert!(panics(move || {
            let _g = l.read();
            panic!("while reading");
        }));
        assert_eq!(*rw.read(), 1);
        let l = Arc::clone(&rw);
        assert!(panics(move || {
            *l.write() = 2;
            let _g = l.write();
            panic!("while writing");
        }));
        for write in [false, true, false] {
            let l = Arc::clone(&rw);
            assert!(panics(move || if write { drop(l.write()) } else { drop(l.read()) }), "write {write}");
        }
        assert!(Arc::into_inner(rw).unwrap().get_mut().is_none());
        let mutex = Arc::new(Mutex::new(1));
        let l = Arc::clone(&mutex);
        assert!(panics(move || {
            let _g = l.lock();
            panic!("while locked");
        }));
        assert!(panics(move || drop(mutex.lock())));
    }
}
