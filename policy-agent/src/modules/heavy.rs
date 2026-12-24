//! Work on large bodies, kept away from the threads that serve connections.
//!
//! Checking a body of 1 MB can take a core for a good part of a second. On a
//! runtime worker that stops more than the tasks in its queue: while no other
//! worker happens to wake up, nobody asks the system for new input, and the
//! requests of all connections wait. Angie gives up on them long before.

use std::time::Duration;

use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::Semaphore;

/// Work on less than this is done before another thread has taken over.
const MEDIUM: usize = 4 * 1024;
/// Work on this much and more gets half of the cores at most.
const LARGE: usize = 64 * 1024;
/// The longest wait. It is a second less than the longest `xngin_timeout` that
/// coreX sets, for a check that starts late: without an answer by then, Angie
/// sends the whole body again.
pub const PATIENCE: Duration = Duration::from_secs(5);
/// The longest wait for work that the request can also go on without.
pub const BRIEF: Duration = Duration::from_secs(1);

/// The places for the checks that take longest, the WAF's.
pub struct Heavy {
    medium: Semaphore,
    large: Semaphore,
}

impl Default for Heavy {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        Self::new(cores)
    }
}

impl Heavy {
    /// Large bodies leave half of the `cores` to all other requests, and
    /// medium ones do not queue behind them.
    fn new(cores: usize) -> Self {
        Self {
            medium: Semaphore::new(cores),
            large: Semaphore::new((cores / 2).max(1)),
        }
    }

    /// `work` on a body of `len` bytes when it is its turn, [`beside`] all
    /// else. `None`: its turn did not come within `wait`.
    pub async fn run<T>(&self, len: usize, wait: Duration, work: impl FnOnce() -> T) -> Option<T> {
        let places = match len {
            0..MEDIUM => return Some(work()),
            MEDIUM..LARGE => &self.medium,
            _ => &self.large,
        };
        let _place = tokio::time::timeout(wait, places.acquire()).await.ok()?;
        Some(beside(len, work))
    }

    /// Takes all places.
    #[cfg(test)]
    pub fn fill(&self) -> [tokio::sync::SemaphorePermit<'_>; 2] {
        [&self.medium, &self.large].map(|s| s.try_acquire_many(s.available_permits() as u32).unwrap())
    }
}

/// `work` on a body of `len` bytes, while another thread goes on with what
/// this one had to do.
pub fn beside<T>(len: usize, work: impl FnOnce() -> T) -> T {
    // a runtime with one thread has no other
    let others = |h: Handle| h.runtime_flavor() == RuntimeFlavor::MultiThread;
    if len >= MEDIUM && Handle::try_current().is_ok_and(others) {
        return tokio::task::block_in_place(work);
    }
    work()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    const WORK: Duration = Duration::from_millis(200);

    fn work() {
        std::thread::sleep(WORK);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn others_go_on_during_the_work() {
        for len in [MEDIUM, LARGE] {
            let heavy = Arc::new(Heavy::new(4));
            let (started, wait) = tokio::sync::oneshot::channel();
            let h = heavy.clone();
            let task = tokio::spawn(async move {
                h.run(len, PATIENCE, || {
                    let _ = started.send(());
                    work();
                })
                .await
            });
            wait.await.unwrap();
            // on the only worker: it would have to wait for the work's end
            let t = Instant::now();
            tokio::spawn(tokio::time::sleep(Duration::from_millis(1))).await.unwrap();
            assert!(t.elapsed() < WORK / 2, "{len}: {:?}", t.elapsed());
            assert!(!task.is_finished());
            assert_eq!(task.await.unwrap(), Some(()));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn large_bodies_get_half_of_the_cores_and_hold_up_no_smaller_ones() {
        let heavy = Arc::new(Heavy::new(4));
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let large: Vec<_> = (0..6)
            .map(|_| {
                let (heavy, now, most) = (heavy.clone(), now.clone(), most.clone());
                tokio::spawn(async move {
                    heavy
                        .run(LARGE, PATIENCE, || {
                            most.fetch_max(now.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                            work();
                            now.fetch_sub(1, Ordering::SeqCst);
                        })
                        .await
                })
            })
            .collect();
        tokio::time::sleep(WORK / 4).await;
        let t = Instant::now();
        assert_eq!(heavy.run(LARGE - 1, PATIENCE, || 7).await, Some(7));
        assert!(t.elapsed() < WORK / 4, "{:?}", t.elapsed());
        for task in large {
            assert_eq!(task.await.unwrap(), Some(()));
        }
        assert_eq!(most.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn work_nobody_waits_for_anymore_is_not_done() {
        let heavy = Arc::new(Heavy::new(1));
        let h = heavy.clone();
        let first = tokio::spawn(async move { h.run(LARGE, PATIENCE, work).await });
        tokio::time::sleep(WORK / 10).await;
        assert_eq!(heavy.run(LARGE, WORK / 4, || panic!("too late")).await, None::<()>);
        assert_eq!(first.await.unwrap(), Some(()));
        assert_eq!(heavy.run(LARGE, WORK / 4, || 7).await, Some(7));
    }

    #[tokio::test]
    async fn a_runtime_with_one_thread_does_it_itself() {
        assert_eq!(Heavy::default().run(LARGE, PATIENCE, || 7).await, Some(7));
        assert_eq!(beside(LARGE, || 7), 7);
    }

    #[test]
    fn it_needs_no_runtime() {
        assert_eq!(beside(LARGE, || 7), 7);
    }
}
