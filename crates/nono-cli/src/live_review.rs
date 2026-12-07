//! Denied-paths review while the command is still running (macOS).
//!
//! Seatbelt denies an operation on the spot, so a denial cannot wait for an
//! answer. What can happen live is the review: shortly after denials stop
//! arriving, the new ones are sent to the review webhook as one batch, and
//! whatever is granted is saved to the profile. Because a running sandbox
//! cannot be widened, nono then offers to restart the command; accepting it
//! stops the command and starts it again with the updated profile. The
//! review at exit only covers items no batch has sent yet.

use crate::approval_runtime::ReviewWebhook;
use crate::exec_strategy::ProfileSaveOffer;
use crate::sandbox_log::LiveViolations;
use nono::CapabilitySet;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How often the collected denials are checked.
const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// Quiet time after the last new denial before a batch is sent, so one burst
/// (a program starting up) becomes one review instead of many.
const SETTLE_TIME: Duration = Duration::from_secs(2);
/// Wait before trying again after the webhook failed.
const FAILURE_BACKOFF: Duration = Duration::from_secs(30);
/// Time the command gets to exit after SIGTERM before it is killed.
const RESTART_GRACE: Duration = Duration::from_secs(5);

/// What the reviewer needs from the session, owned so it can run on its
/// own thread.
pub(crate) struct LiveReviewContext {
    pub(crate) webhook: ReviewWebhook,
    pub(crate) violations: LiveViolations,
    pub(crate) caps: CapabilitySet,
    pub(crate) command: Vec<OsString>,
    pub(crate) compared_profile: Option<String>,
    pub(crate) ignored_denial_paths: Vec<PathBuf>,
    pub(crate) suppressed_operations: Vec<String>,
    pub(crate) session_id: Option<String>,
    /// The sandboxed command, signalled only while `child_done` is false.
    pub(crate) child_pid: i32,
    pub(crate) child_done: Arc<AtomicBool>,
}

pub(crate) struct LiveReview {
    stop: Arc<AtomicBool>,
    reviewed: Arc<Mutex<BTreeSet<String>>>,
    handle: Option<JoinHandle<()>>,
}

impl LiveReview {
    pub(crate) fn start(context: LiveReviewContext) -> Option<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let reviewed = Arc::new(Mutex::new(BTreeSet::new()));
        let context = Arc::new(context);
        let handle = std::thread::Builder::new()
            .name("nono-live-review".to_string())
            .spawn({
                let stop = Arc::clone(&stop);
                let reviewed = Arc::clone(&reviewed);
                move || run(&context, &stop, &reviewed)
            })
            .map_err(|e| tracing::warn!("live denied-paths review is off: {e}"))
            .ok()?;
        Some(Self {
            stop,
            reviewed,
            handle: Some(handle),
        })
    }

    /// Stop looking for new denials. A review already waiting on the
    /// reviewer is waited for, so the exit review does not repeat it, unless
    /// the user presses Ctrl-C, which abandons it.
    pub(crate) fn finish(mut self) -> Arc<Mutex<BTreeSet<String>>> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            while !handle.is_finished() {
                if crate::exec_strategy::post_exit_interrupted() {
                    // The thread stays blocked on its request until the
                    // process exits; its items count as unreviewed.
                    return Arc::clone(&self.reviewed);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = handle.join();
        }
        Arc::clone(&self.reviewed)
    }
}

impl Drop for LiveReview {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn run(context: &Arc<LiveReviewContext>, stop: &AtomicBool, reviewed: &Mutex<BTreeSet<String>>) {
    let mut sent_count = 0usize;
    let mut seen_count = 0usize;
    let mut last_change = Instant::now();
    let mut retry_after: Option<Instant> = None;
    let offered_updates = Arc::new(Mutex::new(0u64));
    let offer_open = Arc::new(AtomicBool::new(false));
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(POLL_INTERVAL);
        // Once the command has exited the exit review takes over, so no new
        // batch starts during nono's teardown and the reviewer sees one card.
        if context.child_done.load(Ordering::SeqCst) {
            break;
        }
        maybe_offer_restart(context, &offered_updates, &offer_open);
        let violations: Vec<nono::SandboxViolation> = context
            .violations
            .agent()
            .into_iter()
            .filter(|v| !context.suppressed_operations.contains(&v.operation))
            .collect();
        if violations.len() != seen_count {
            seen_count = violations.len();
            last_change = Instant::now();
            continue;
        }
        if seen_count == sent_count || last_change.elapsed() < SETTLE_TIME {
            continue;
        }
        if retry_after.is_some_and(|at| Instant::now() < at) {
            continue;
        }

        let explanations =
            crate::exec_strategy::build_policy_explanations(&[], &violations, &context.caps);
        let observation = crate::diagnostic::ErrorObservation::default();
        let offer = ProfileSaveOffer {
            policy_explanations: &explanations,
            error_observation: &observation,
            caps: &context.caps,
            command: &context.command,
            compared_profile: context.compared_profile.as_deref(),
            sandbox_violations: &violations,
            ignored_denial_paths: &context.ignored_denial_paths,
            url_denials: &[],
            port_denials: &[],
            review: Some(&context.webhook),
            session_id: context.session_id.as_deref(),
            already_reviewed: Some(reviewed),
            live: true,
        };
        match crate::profile_save_runtime::review_via_webhook(&context.webhook, &offer) {
            Ok(()) => {
                sent_count = seen_count;
                retry_after = None;
                maybe_offer_restart(context, &offered_updates, &offer_open);
            }
            Err(e) => {
                tracing::warn!("live denied-paths review failed, retrying later: {e}");
                retry_after = Instant::now().checked_add(FAILURE_BACKOFF);
            }
        }
    }
}

/// After a review saved new grants, put one restart offer in front of the
/// reviewer (never more than one open at a time). It runs on its own thread
/// so new denials keep being reviewed while it waits, and it is abandoned
/// when the command exits.
fn maybe_offer_restart(
    context: &Arc<LiveReviewContext>,
    offered_updates: &Arc<Mutex<u64>>,
    offer_open: &Arc<AtomicBool>,
) {
    let updates = crate::restart::profile_update_count();
    {
        let offered = offered_updates.lock().unwrap_or_else(|e| e.into_inner());
        if updates == *offered || offer_open.load(Ordering::SeqCst) {
            return;
        }
    }
    *offered_updates.lock().unwrap_or_else(|e| e.into_inner()) = updates;
    offer_open.store(true, Ordering::SeqCst);
    let context = Arc::clone(context);
    let offer_open = Arc::clone(offer_open);
    let spawned = std::thread::Builder::new()
        .name("nono-restart-offer".to_string())
        .spawn(move || {
            let restart = crate::profile_save_runtime::offer_restart(
                &context.webhook,
                context.session_id.as_deref(),
                &context.command,
                context.compared_profile.as_deref(),
                || context.child_done.load(Ordering::SeqCst),
            );
            offer_open.store(false, Ordering::SeqCst);
            if restart {
                restart_command(&context);
            }
        });
    if let Err(e) = spawned {
        tracing::warn!("restart offer is off: {e}");
    }
}

/// Ask nono to restart once the command exits, then stop the command:
/// SIGTERM to its process group, SIGKILL after a grace period. Signals are
/// sent only while the command has not been reaped, so its pid cannot have
/// been reused.
fn restart_command(context: &LiveReviewContext) {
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
