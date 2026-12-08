//! Offering a restart after the profile changed during a session.
//!
//! A running sandbox cannot be widened, so grants saved while the command
//! runs (a live review, or "allow, then ask per path" on a network approval)
//! only apply to a new session. Whenever the profile changes, one restart
//! offer is put in front of the reviewer; accepting it stops the command and
//! nono starts it again with the same arguments. Platform-neutral: it only
//! watches for profile changes.

use crate::approval_runtime::ReviewWebhook;
use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often the profile-change counter is checked.
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Time the command gets to exit after SIGTERM before it is killed.
const RESTART_GRACE: Duration = Duration::from_secs(5);

pub(crate) struct RestartOfferContext {
    pub(crate) webhook: ReviewWebhook,
    pub(crate) session_id: Option<String>,
    pub(crate) command: Vec<OsString>,
    pub(crate) profile: Option<String>,
    /// The sandboxed command, signalled only while `child_done` is false.
    pub(crate) child_pid: i32,
    pub(crate) child_done: Arc<AtomicBool>,
}

/// Start watching for profile changes. The watcher ends when the command
/// exits; an offer still open then is abandoned (its connection closes when
/// nono exits or restarts).
pub(crate) fn start(context: RestartOfferContext) {
    let context = Arc::new(context);
    let spawned = std::thread::Builder::new()
        .name("nono-restart-watch".to_string())
        .spawn(move || watch(&context));
    if let Err(e) = spawned {
        tracing::warn!("restart offers are off: {e}");
    }
}

fn watch(context: &Arc<RestartOfferContext>) {
    let offered = Mutex::new(crate::restart::profile_update_count());
    let open = Arc::new(AtomicBool::new(false));
    while !context.child_done.load(Ordering::SeqCst) {
        std::thread::sleep(POLL_INTERVAL);
        let updates = crate::restart::profile_update_count();
        {
            let mut last = offered.lock().unwrap_or_else(|e| e.into_inner());
            if updates == *last || open.load(Ordering::SeqCst) {
                continue;
            }
            *last = updates;
        }
        open.store(true, Ordering::SeqCst);
        let context = Arc::clone(context);
        let open = Arc::clone(&open);
        let spawned = std::thread::Builder::new()
            .name("nono-restart-offer".to_string())
            .spawn(move || {
                let restart = crate::profile_save_runtime::offer_restart(
                    &context.webhook,
                    context.session_id.as_deref(),
                    &context.command,
                    context.profile.as_deref(),
                    || context.child_done.load(Ordering::SeqCst),
                );
                open.store(false, Ordering::SeqCst);
                if restart {
                    restart_command(&context);
                }
            });
        if let Err(e) = spawned {
            tracing::warn!("restart offer is off: {e}");
        }
    }
}

/// Ask nono to restart once the command exits, then stop the command:
/// SIGTERM to its process group, SIGKILL after a grace period. Signals are
/// sent only while the command has not been reaped, so its pid cannot have
/// been reused.
fn restart_command(context: &RestartOfferContext) {
    use nix::sys::signal::{Signal, kill, killpg};
    use nix::unistd::Pid;

    if context.child_done.load(Ordering::SeqCst) {
        return;
    }
    crate::restart::request();
    let pid = Pid::from_raw(context.child_pid);
    for signal in [Signal::SIGTERM, Signal::SIGKILL] {
        if context.child_done.load(Ordering::SeqCst) {
            return;
        }
        // The command leads its own process group when it has a terminal;
        // otherwise only the process itself is signalled.
        let _ = killpg(pid, signal);
        let _ = kill(pid, signal);
        let started = Instant::now();
        while started.elapsed() < RESTART_GRACE {
            if context.child_done.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
