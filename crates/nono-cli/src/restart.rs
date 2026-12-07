//! Restarting a session with an updated profile.
//!
//! A running sandbox cannot be widened, so grants saved during a session only
//! apply to a new one. When a restart is requested, the session finishes
//! normally (audit, session record, cleanup) and nono then replaces itself
//! with a fresh `nono` process started with the same arguments, which loads
//! the updated profile.

use nono::NonoError;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);
static PROFILE_UPDATED: AtomicBool = AtomicBool::new(false);
static PROFILE_UPDATES: AtomicU64 = AtomicU64::new(0);

/// Counts restarts nono started on its own after a failed exit, across
/// re-execs, so a command that keeps failing cannot loop forever.
const AUTO_RESTARTS_ENV: &str = "NONO_AUTO_RESTARTS";
/// Automatic restarts allowed per original invocation.
pub(crate) const MAX_AUTO_RESTARTS: u32 = 3;

/// Environment variables nono sets for itself across a restart. They are not
/// passed to the sandboxed command.
pub(crate) const RESTART_ENV_VARS: &[&str] = &[AUTO_RESTARTS_ENV];

/// Ask for the session to be restarted once the command has exited.
pub(crate) fn request() {
    RESTART_REQUESTED.store(true, Ordering::SeqCst);
}

pub(crate) fn requested() -> bool {
    RESTART_REQUESTED.load(Ordering::SeqCst)
}

/// Record that a review saved new grants to the profile in this session.
pub(crate) fn note_profile_updated() {
    PROFILE_UPDATED.store(true, Ordering::SeqCst);
    PROFILE_UPDATES.fetch_add(1, Ordering::SeqCst);
}

/// How many times a review saved grants in this session.
pub(crate) fn profile_update_count() -> u64 {
    PROFILE_UPDATES.load(Ordering::SeqCst)
}

pub(crate) fn profile_updated() -> bool {
    PROFILE_UPDATED.load(Ordering::SeqCst)
}

pub(crate) fn auto_restarts_used() -> u32 {
    std::env::var(AUTO_RESTARTS_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

/// Decide whether a session that just ended should restart by itself: the
/// command failed on its own (not Ctrl-C or a signal), a review saved new
/// grants during the session, and the automatic-restart budget is not spent.
pub(crate) fn should_auto_restart(exit_code: i32) -> bool {
    let ordinary_failure = exit_code > 0 && exit_code <= 128;
    ordinary_failure && profile_updated() && auto_restarts_used() < MAX_AUTO_RESTARTS
}

static AUTO_RESTART: AtomicBool = AtomicBool::new(false);

/// Mark the restart about to happen as automatic, for the budget.
pub(crate) fn count_auto_restart() {
    AUTO_RESTART.store(true, Ordering::SeqCst);
}

/// Replace this process with a fresh `nono` started with the same arguments.
/// Only returns if the exec fails.
pub(crate) fn exec_self() -> NonoError {
    use std::os::unix::process::CommandExt as _;
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => return NonoError::CommandExecution(e),
    };
    crate::startup_prompt::print_terminal_safe_stderr(
        "[nono] Restarting with the updated profile...",
    );
    let mut command = std::process::Command::new(exe);
    command.args(std::env::args_os().skip(1));
    if AUTO_RESTART.load(Ordering::SeqCst) {
        command.env(
            AUTO_RESTARTS_ENV,
            auto_restarts_used().saturating_add(1).to_string(),
        );
    }
    NonoError::CommandExecution(command.exec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_restart_only_after_ordinary_failure_with_new_grants() {
        // PROFILE_UPDATED is process-global; this test owns it.
        PROFILE_UPDATED.store(false, Ordering::SeqCst);
        assert!(!should_auto_restart(1), "no grants saved");
        note_profile_updated();
        assert!(should_auto_restart(1));
        assert!(!should_auto_restart(0), "success exits stay exited");
        assert!(!should_auto_restart(130), "Ctrl-C exits stay exited");
        assert!(!should_auto_restart(143), "SIGTERM exits stay exited");
        PROFILE_UPDATED.store(false, Ordering::SeqCst);
    }
}
