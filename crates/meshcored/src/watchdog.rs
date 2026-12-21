//! Last-resort process supervision inside the daemon (DESIGN 1.1): a panic in any task, or a tokio
//! runtime that stops making progress, ends the process so that launchd (KeepAlive) starts it again
//! instead of leaving a half-dead daemon that still holds the serial port.
//!
//! Both write one line to stderr, which launchd sends to `launchd.log`; an empty `launchd.log` is
//! one of the deploy checks (deploy/README.md).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Exit code after a stall (EX_SOFTWARE).
pub const STALL_EXIT_CODE: i32 = 70;
/// Exit code after a panic, the same as an unwinding panic in `main`.
pub const PANIC_EXIT_CODE: i32 = 101;

/// Production settings: exit after 60 s without progress, checked every 5 s.
pub const STALL: Duration = Duration::from_secs(60);
pub const CHECK_EVERY: Duration = Duration::from_secs(5);

/// Starts the stall watchdog. Must be called inside a tokio runtime: a task on that runtime bumps a
/// counter every `tick`, and a plain OS thread (which a stuck runtime cannot silence) calls
/// `on_stall` once when the counter has not moved for longer than `stall`. The thread ends after
/// `on_stall` returns.
pub fn start_with(stall: Duration, check_every: Duration, on_stall: impl FnOnce(Duration) + Send + 'static) {
    let beat = Arc::new(AtomicU64::new(0));
    let b = beat.clone();
    let tick = check_every.min(Duration::from_secs(1));
    tokio::spawn(async move {
        loop {
            b.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(tick).await;
        }
    });
    std::thread::Builder::new()
        .name("meshcored-watchdog".into())
        .spawn(move || {
            let (mut last, mut since) = (beat.load(Ordering::Relaxed), Instant::now());
            loop {
                std::thread::sleep(check_every);
                let now = beat.load(Ordering::Relaxed);
                if now != last {
                    (last, since) = (now, Instant::now());
                } else if since.elapsed() > stall {
                    on_stall(since.elapsed());
                    return;
                }
            }
        })
        .expect("spawning the watchdog thread");
}

/// The production watchdog: prints one line and exits with [`STALL_EXIT_CODE`].
pub fn start(stall: Duration, check_every: Duration) {
    start_with(stall, check_every, move |_| {
        eprintln!(
            "meshcored: the runtime has not made progress for {} s; exiting so that launchd restarts it",
            stall.as_secs()
        );
        std::process::exit(STALL_EXIT_CODE);
    });
}

/// A panic in any thread or task prints the usual message and then ends the process with
/// [`PANIC_EXIT_CODE`]. Without this a panic inside a spawned task only kills that task.
pub fn install_panic_hook() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::exit(PANIC_EXIT_CODE);
    }));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn fires_when_the_runtime_is_blocked() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let (tx, rx) = mpsc::channel();
        rt.block_on(async move {
            start_with(Duration::from_millis(300), Duration::from_millis(50), move |d| { let _ = tx.send(d); });
            // Let the beat task run once, then block the only runtime thread.
            tokio::task::yield_now().await;
            let d = rx.recv_timeout(Duration::from_secs(5)).expect("the watchdog did not fire");
            assert!(d > Duration::from_millis(300), "fired after {d:?}, before the stall limit");
        });
    }

    #[test]
    fn stays_quiet_while_the_runtime_runs() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        let (tx, rx) = mpsc::channel::<Duration>();
        rt.block_on(async move {
            start_with(Duration::from_millis(300), Duration::from_millis(50), move |d| { let _ = tx.send(d); });
            tokio::time::sleep(Duration::from_millis(1200)).await;
        });
        assert!(rx.try_recv().is_err(), "the watchdog fired on a healthy runtime");
    }
}
