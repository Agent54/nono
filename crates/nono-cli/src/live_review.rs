//! Denied-paths review while the command is still running (macOS).
//!
//! Seatbelt denies an operation on the spot, so a denial cannot wait for an
//! answer. What can happen live is the review: shortly after denials stop
//! arriving, the new ones are sent to the review webhook as one batch, and
//! whatever is granted is saved to the profile for the next run. The review
//! at exit then only covers items no batch has sent yet.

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

    /// Stop looking for new denials and wait for a review that is already
    /// waiting on the reviewer, so the exit review does not repeat it.
    pub(crate) fn finish(mut self) -> Arc<Mutex<BTreeSet<String>>> {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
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

fn run(context: &LiveReviewContext, stop: &AtomicBool, reviewed: &Mutex<BTreeSet<String>>) {
    let mut sent_count = 0usize;
    let mut seen_count = 0usize;
    let mut last_change = Instant::now();
    let mut retry_after: Option<Instant> = None;
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(POLL_INTERVAL);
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
            }
            Err(e) => {
                tracing::warn!("live denied-paths review failed, retrying later: {e}");
                retry_after = Instant::now().checked_add(FAILURE_BACKOFF);
            }
        }
    }
}
