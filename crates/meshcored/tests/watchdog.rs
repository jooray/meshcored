//! The stall watchdog and the panic hook end the real process with their exit codes (audit test
//! gap 8). Each case re-runs this test binary as a child process with `MESHCORED_WATCHDOG_CHILD`
//! set, so the `std::process::exit` inside the production code is exercised as it is in `run`.

use meshcored::watchdog;
use std::process::Command;
use std::time::{Duration, Instant};

const CHILD: &str = "MESHCORED_WATCHDOG_CHILD";

/// Runs `test` from this binary in a child process with `CHILD=mode`; returns (exit code, stderr).
fn run_child(test: &str, mode: &str) -> (Option<i32>, String, Duration) {
    let t0 = Instant::now();
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(CHILD, mode)
        .output()
        .unwrap();
    (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned(), t0.elapsed())
}

fn child_mode() -> Option<String> {
    std::env::var(CHILD).ok()
}

#[test]
fn child_entry() {
    let Some(mode) = child_mode() else { return };
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async move {
        match mode.as_str() {
            "stall" => {
                watchdog::start(Duration::from_millis(500), Duration::from_millis(100));
                tokio::task::yield_now().await;
                // A blocking call on the only runtime thread: the runtime makes no progress.
                std::thread::sleep(Duration::from_secs(30));
            }
            "panic" => {
                watchdog::install_panic_hook();
                let h = tokio::spawn(async { panic!("boom in a task") });
                let _ = h.await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            "healthy" => {
                watchdog::start(Duration::from_millis(500), Duration::from_millis(100));
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            other => panic!("unknown child mode {other}"),
        }
    });
    // Reaching this line means neither the watchdog nor the hook ended the process.
    std::process::exit(0);
}

#[test]
fn a_blocked_runtime_exits_with_70() {
    if child_mode().is_some() {
        return;
    }
    let (code, stderr, took) = run_child("child_entry", "stall");
    assert_eq!(code, Some(watchdog::STALL_EXIT_CODE), "stderr: {stderr}");
    assert!(stderr.contains("has not made progress"), "stderr: {stderr}");
    assert!(took < Duration::from_secs(20), "took {took:?}");
}

#[test]
fn a_panic_in_a_task_exits_with_101() {
    if child_mode().is_some() {
        return;
    }
    let (code, stderr, took) = run_child("child_entry", "panic");
    assert_eq!(code, Some(watchdog::PANIC_EXIT_CODE), "stderr: {stderr}");
    assert!(stderr.contains("boom in a task"), "stderr: {stderr}");
    assert!(took < Duration::from_secs(20), "took {took:?}");
}

#[test]
fn a_healthy_runtime_keeps_running() {
    if child_mode().is_some() {
        return;
    }
    let (code, stderr, _) = run_child("child_entry", "healthy");
    assert_eq!(code, Some(0), "stderr: {stderr}");
}
