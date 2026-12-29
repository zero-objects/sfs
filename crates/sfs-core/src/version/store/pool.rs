//! Worker threads for the cryptography of content fragments.
//!
//! The threads start once, on first use, one per core and at most
//! [`MAX_WORKERS`].  Threads started for every read cost more than they saved:
//! a sequential read of 400 MB made 1,600 `clone3` calls and about 16,000
//! calls to set the threads up.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};

use crate::{Error, Result};

/// A piece of work with a result of type `T`.
pub(super) type Job<T> = Box<dyn FnOnce() -> T + Send>;

const MAX_WORKERS: usize = 16;

/// How many threads there are; below 2 every job runs in the caller.  There
/// are none on wasm32, where `std::thread` cannot start any, nor under the
/// `wasm` feature.
fn workers() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| {
        if cfg!(any(target_arch = "wasm32", feature = "wasm")) {
            return 0;
        }
        std::thread::available_parallelism().map_or(4, |n| n.get()).min(MAX_WORKERS)
    })
}

fn queue() -> &'static Sender<Job<()>> {
    static QUEUE: OnceLock<Sender<Job<()>>> = OnceLock::new();
    QUEUE.get_or_init(|| {
        let (tx, rx) = channel::<Job<()>>();
        let rx: Arc<Mutex<Receiver<Job<()>>>> = Arc::new(Mutex::new(rx));
        for i in 0..workers() {
            let rx = Arc::clone(&rx);
            std::thread::Builder::new()
                .name(format!("sfs-crypto-{i}"))
                .spawn(move || loop {
                    // Locked to receive only; the job runs without the lock.
                    let job = match rx.lock().unwrap().recv() {
                        Ok(job) => job,
                        Err(_) => return,
                    };
                    job();
                })
                .expect("spawn a crypto worker");
        }
        tx
    })
}

/// The jobs of one [`run`] nobody has taken yet, with their place in the result.
type Open<T> = Mutex<std::vec::IntoIter<(usize, Job<T>)>>;

/// Runs the open jobs one after another until none is left.
fn work<T>(open: &Open<T>, tx: &Sender<(usize, T)>) {
    loop {
        // Taken before it runs: the lock is free again then.
        let next = open.lock().unwrap().next();
        let Some((i, job)) = next else { return };
        run_one(i, job, tx);
    }
}

/// A job that panics must not take the thread with it: the caller sees that
/// the result is missing.
fn run_one<T>(i: usize, job: Job<T>, tx: &Sender<(usize, T)>) {
    if let Ok(result) = catch_unwind(AssertUnwindSafe(job)) {
        // The caller may have given up: then nobody waits for the result.
        let _ = tx.send((i, result));
    }
}

/// Runs `jobs` and returns their results in order.  The caller takes the
/// first one and goes on with those no worker has taken: a core that was idle
/// can be several times slower at first, and then it does the smaller share.
/// So the longest job comes first.  A single job takes no detour.
///
/// `Err(Integrity)` when a job ended without a result.
pub(super) fn run<T: Send + 'static>(jobs: Vec<Job<T>>) -> Result<Vec<T>> {
    if jobs.len() < 2 || workers() < 2 {
        return Ok(jobs.into_iter().map(|job| job()).collect());
    }
    let n = jobs.len();
    let mut jobs = jobs.into_iter().enumerate().collect::<Vec<_>>().into_iter();
    let (first, job) = jobs.next().expect("at least two jobs");
    let open: Arc<Open<T>> = Arc::new(Mutex::new(jobs));
    let (tx, rx) = channel();
    for _ in 0..workers().min(n - 1) {
        let (open, tx) = (Arc::clone(&open), tx.clone());
        // The channel closes only when every worker is gone: then the caller
        // does everything.
        let _ = queue().send(Box::new(move || work(&open, &tx)));
    }
    run_one(first, job, &tx);
    work(&open, &tx);
    drop(tx);
    let mut out: Vec<Option<T>> = Vec::with_capacity(n);
    out.resize_with(n, || None);
    // Ends when every job has sent its result or was dropped.
    for (i, result) in rx {
        out[i] = Some(result);
    }
    out.into_iter()
        .collect::<Option<Vec<T>>>()
        .ok_or_else(|| Error::Integrity("a crypto worker ended without a result".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_keep_the_order_of_the_jobs() {
        for n in [0usize, 1, 2, 3, 100] {
            let jobs = (0..n).map(|i| Box::new(move || i * i) as Job<usize>).collect();
            assert_eq!(run(jobs).unwrap(), (0..n).map(|i| i * i).collect::<Vec<_>>());
        }
    }

    #[test]
    fn a_panic_is_an_error_and_the_workers_stay() {
        if workers() < 2 {
            return; // The jobs run in the caller, and so does the panic.
        }
        for _ in 0..2 * MAX_WORKERS {
            let jobs: Vec<Job<u8>> = vec![Box::new(|| panic!("on purpose")), Box::new(|| 1)];
            assert!(run(jobs).is_err());
        }
        let jobs = (0..50u8).map(|i| Box::new(move || i) as Job<u8>).collect();
        assert_eq!(run(jobs).unwrap().len(), 50);
    }
}
