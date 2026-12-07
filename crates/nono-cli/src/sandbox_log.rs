#[cfg(target_os = "macos")]
use crate::diagnostic::MediatedViolation;
#[cfg(target_os = "macos")]
use nono::SandboxViolation;
#[cfg(target_os = "macos")]
use serde_json::Value;
#[cfg(target_os = "macos")]
use std::collections::{BTreeMap, BTreeSet};
#[cfg(target_os = "macos")]
use std::io::{BufRead, BufReader};
#[cfg(target_os = "macos")]
use std::process::{Child, Command, Stdio};
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::{Arc, Mutex};
#[cfg(target_os = "macos")]
use std::thread::{self, JoinHandle};
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};
#[cfg(target_os = "macos")]
use tracing::debug;

#[cfg(target_os = "macos")]
const LOG_STREAM_PREDICATE: &str = "((processID == 0) AND (senderImagePath CONTAINS \"/Sandbox\")) OR (process == \"sandboxd\") OR (subsystem == \"com.apple.sandbox.reporting\")";
/// Distinct (sandbox, operation, target) denials kept per session. Long
/// running servers hit far more than a one-shot command, and the reader
/// stops once this is reached.
#[cfg(target_os = "macos")]
const MAX_VIOLATIONS: usize = 2000;
/// Upper bound on recorded mediated-command PIDs, so a long session that
/// launches many commands cannot grow the registry without limit.
#[cfg(target_os = "macos")]
const MAX_MEDIATED_PIDS: usize = 4096;

/// PIDs of mediated command children, mapped to the command-policy name that
/// launched them. The command-mediation runtime records each child as it starts
/// it; the log collector uses this to attribute denials from a command's own
/// sandbox, which are not descendants of the agent and would otherwise be
/// dropped. Diagnostics only: never consulted for an enforcement decision.
#[cfg(target_os = "macos")]
#[derive(Clone, Default)]
pub(crate) struct MediatedPids(Arc<Mutex<BTreeMap<i64, String>>>);

#[cfg(target_os = "macos")]
impl MediatedPids {
    pub(crate) fn record(&self, pid: u32, command: &str) {
        let Ok(mut map) = self.0.lock() else {
            return;
        };
        if map.len() < MAX_MEDIATED_PIDS || map.contains_key(&i64::from(pid)) {
            map.insert(i64::from(pid), command.to_string());
        }
    }

    fn command_for(&self, pid: i64) -> Option<String> {
        self.0.lock().ok()?.get(&pid).cloned()
    }
}

/// Violations collected for one session, split by which sandbox raised them.
#[cfg(target_os = "macos")]
#[derive(Clone, Default)]
pub struct CollectedViolations {
    /// Denials from the agent's own sandbox.
    pub agent: Vec<SandboxViolation>,
    /// Denials from mediated commands' sandboxes.
    pub mediated: Vec<MediatedViolation>,
}

#[cfg(target_os = "macos")]
#[derive(Default)]
struct SharedViolations {
    seen: BTreeSet<(String, String, String)>,
    collected: CollectedViolations,
}

#[cfg(target_os = "macos")]
impl SharedViolations {
    /// Record a violation once per (sandbox, operation, target). Returns false
    /// once the collection is full.
    fn push(&mut self, filter: &ViolationFilter, pid: i64, violation: SandboxViolation) -> bool {
        let command = filter.mediated_command(pid);
        let key = (
            command.clone().unwrap_or_default(),
            violation.operation.clone(),
            violation.target.clone().unwrap_or_default(),
        );
        if self.seen.insert(key) {
            match command {
                Some(command) => self
                    .collected
                    .mediated
                    .push(MediatedViolation { command, violation }),
                None => self.collected.agent.push(violation),
            }
        }
        self.seen.len() < MAX_VIOLATIONS
    }

    /// Record a denial already attributed to a mediated command.
    fn push_mediated(&mut self, mediated: MediatedViolation) {
        let key = (
            mediated.command.clone(),
            mediated.violation.operation.clone(),
            mediated.violation.target.clone().unwrap_or_default(),
        );
        if self.seen.len() < MAX_VIOLATIONS && self.seen.insert(key) {
            self.collected.mediated.push(mediated);
        }
    }
}

/// Attribution filter for matching Seatbelt log entries to our sandboxed child.
///
/// A log line is accepted if its PID matches `pid` OR its process name matches
/// `process_name` (case-sensitive, exact). This lets the historical fallback
/// catch forked copies of the command without matching unrelated sandboxed
/// apps (Safari, Messages, etc.) that happen to deny filesystem ops at the
/// same time.
#[cfg(target_os = "macos")]
#[derive(Clone, Default)]
struct ViolationFilter {
    pid: Option<i32>,
    process_name: Option<String>,
    mediated: Option<MediatedPids>,
    /// Seatbelt `(with message ...)` tag of the session sandbox. A kernel
    /// denial carrying it came from a process in this sandbox, whatever its
    /// PID or name, including descendants that have already exited.
    tag: Option<String>,
}

#[cfg(target_os = "macos")]
impl ViolationFilter {
    /// Whether `message_tail` (the lines after the first in a kernel denial
    /// message) is this session's tag.
    fn matches_tag(&self, message_tail: &str) -> bool {
        self.tag
            .as_deref()
            .is_some_and(|tag| message_tail.lines().any(|line| line.trim() == tag))
    }

    fn matches_pid(&self, pid: i64) -> bool {
        let agent = match self.pid {
            Some(expected) => pid == i64::from(expected),
            None => false,
        };
        agent || self.mediated_command(pid).is_some()
    }

    /// The mediated command that owns `pid`, if any.
    fn mediated_command(&self, pid: i64) -> Option<String> {
        self.mediated.as_ref()?.command_for(pid)
    }

    fn matches_process_name(&self, name: &str) -> bool {
        match self.process_name.as_deref() {
            Some(expected) => name == expected,
            None => false,
        }
    }

    fn is_unfiltered(&self) -> bool {
        self.pid.is_none() && self.process_name.is_none()
    }
}

/// Read-only view of the denials a running collector has seen.
#[cfg(target_os = "macos")]
#[derive(Clone)]
pub(crate) struct LiveViolations(Arc<Mutex<SharedViolations>>);

#[cfg(target_os = "macos")]
impl LiveViolations {
    /// Denials from the session's own sandbox so far.
    pub(crate) fn agent(&self) -> Vec<SandboxViolation> {
        match self.0.lock() {
            Ok(shared) => shared.collected.agent.clone(),
            Err(poisoned) => poisoned.into_inner().collected.agent.clone(),
        }
    }
}

#[cfg(target_os = "macos")]
pub struct SandboxLogCollector {
    child: Child,
    child_pid: i32,
    command_name: Option<String>,
    mediated: Option<MediatedPids>,
    tag: Option<String>,
    reader_thread: Option<JoinHandle<()>>,
    shared: Arc<Mutex<SharedViolations>>,
    /// Background query that fills in what the stream missed while it was
    /// attaching. Once it has run, the exit no longer needs its own query.
    catchup: Option<JoinHandle<()>>,
    catchup_done: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

/// When the start-up catch-up query runs, and how far back it looks. The
/// stream attaches well within this window.
#[cfg(target_os = "macos")]
const CATCHUP_DELAY: Duration = Duration::from_secs(5);
#[cfg(target_os = "macos")]
const CATCHUP_WINDOW_SECS: u64 = 8;
/// Window of the exit query for sessions that ended before the catch-up.
#[cfg(target_os = "macos")]
const EXIT_WINDOW_SECS: u64 = 10;
/// Time the stream gets to deliver the last denials before it is stopped.
#[cfg(target_os = "macos")]
const STREAM_TAIL: Duration = Duration::from_millis(300);

#[cfg(target_os = "macos")]
impl SandboxLogCollector {
    #[must_use]
    pub fn start(
        child_pid: i32,
        command_name: Option<String>,
        mediated: Option<MediatedPids>,
        tag: Option<String>,
    ) -> Option<Self> {
        let mut child = match Command::new("/usr/bin/log")
            .args([
                "stream",
                "--style",
                "ndjson",
                "--level",
                "debug",
                "--predicate",
                LOG_STREAM_PREDICATE,
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                debug!("sandbox log stream failed to spawn: {e}");
                return None;
            }
        };

        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                debug!("sandbox log stream missing stdout");
                return None;
            }
        };

        let shared = Arc::new(Mutex::new(SharedViolations::default()));
        let thread_shared = Arc::clone(&shared);
        let thread_filter = ViolationFilter {
            pid: Some(child_pid),
            process_name: command_name.clone(),
            mediated: mediated.clone(),
            tag: tag.clone(),
        };
        let reader_thread = thread::Builder::new()
            .name("nono-sandbox-log".to_string())
            .spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines() {
                    let Ok(line) = line else {
                        break;
                    };

                    let Some((pid, violation)) = parse_attributed_line(&thread_filter, &line)
                    else {
                        continue;
                    };

                    let mut guard = match thread_shared.lock() {
                        Ok(guard) => guard,
                        Err(_) => break,
                    };
                    if !guard.push(&thread_filter, pid, violation) {
                        break;
                    }
                }
            })
            .ok()?;

        // Only a tagged sandbox can be attributed exactly from a window of
        // the log, so only then is the catch-up worth running.
        let stop = Arc::new(AtomicBool::new(false));
        let catchup_done = Arc::new(AtomicBool::new(false));
        let catchup = tag.as_ref().and_then(|_| {
            let filter = ViolationFilter {
                pid: Some(child_pid),
                process_name: command_name.clone(),
                mediated: mediated.clone(),
                tag: tag.clone(),
            };
            let shared = Arc::clone(&shared);
            let stop = Arc::clone(&stop);
            let done = Arc::clone(&catchup_done);
            thread::Builder::new()
                .name("nono-sandbox-log-catchup".to_string())
                .spawn(move || {
                    let started = Instant::now();
                    while started.elapsed() < CATCHUP_DELAY {
                        if stop.load(Ordering::SeqCst) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                    if let Some(found) = collect_historical_violations(&filter, CATCHUP_WINDOW_SECS)
                        && let Ok(mut guard) = shared.lock()
                    {
                        for violation in found.agent {
                            guard.push(&filter, i64::from(child_pid), violation);
                        }
                        for mediated in found.mediated {
                            guard.push_mediated(mediated);
                        }
                    }
                    done.store(true, Ordering::SeqCst);
                })
                .ok()
        });

        Some(Self {
            child,
            child_pid,
            command_name,
            mediated,
            tag,
            reader_thread: Some(reader_thread),
            shared,
            catchup,
            catchup_done,
            stop,
        })
    }

    /// A handle that reads what the stream has collected so far, for review
    /// while the session is still running.
    #[must_use]
    pub(crate) fn live(&self) -> LiveViolations {
        LiveViolations(Arc::clone(&self.shared))
    }

    #[must_use]
    pub fn finish(self) -> CollectedViolations {
        self.finish_inner(true)
    }

    #[must_use]
    pub fn finish_realtime_only(self) -> CollectedViolations {
        self.finish_inner(false)
    }

    fn finish_inner(mut self, include_historical_fallback: bool) -> CollectedViolations {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(catchup) = self.catchup.take() {
            let _ = catchup.join();
        }
        // After the catch-up has covered the start, the stream has the rest;
        // give it a moment for the last denials instead of a full query.
        let caught_up = self.catchup_done.load(Ordering::SeqCst);
        if caught_up {
            thread::sleep(STREAM_TAIL);
        }

        // Kill the real-time stream — it may or may not have captured
        // events depending on timing.
        let _ = self.child.kill();
        let _ = self.child.wait();

        if let Some(reader_thread) = self.reader_thread.take() {
            let _ = reader_thread.join();
        }

        let mut violations: CollectedViolations = match Arc::try_unwrap(self.shared) {
            Ok(shared) => match shared.into_inner() {
                Ok(shared) => shared.collected,
                Err(poisoned) => poisoned.into_inner().collected,
            },
            Err(shared) => match shared.lock() {
                Ok(shared) => shared.collected.clone(),
                Err(poisoned) => poisoned.into_inner().collected.clone(),
            },
        };

        // The real-time stream is inherently racy for short-lived commands
        // (e.g. `cat`). The child can exit before the log system delivers
        // the denial event. Fall back to a historical log query which is
        // deterministic — events are already committed by this point.
        //
        // With a sandbox tag the historical entries are attributed exactly,
        // so they are merged even when the stream caught some denials: the
        // stream starts late and can miss the first and last ones.
        let tagged = self.tag.is_some();
        if include_historical_fallback
            && !caught_up
            && (tagged || (violations.agent.is_empty() && violations.mediated.is_empty()))
        {
            let filter = ViolationFilter {
                pid: Some(self.child_pid),
                process_name: self.command_name.clone(),
                mediated: self.mediated.clone(),
                tag: self.tag.clone(),
            };
            if let Some(historical) = collect_historical_violations(&filter, EXIT_WINDOW_SECS) {
                violations = if tagged {
                    merge_violations(violations, historical)
                } else {
                    historical
                };
            }
        }

        violations
    }
}

/// Whether `pid` is `root` or a running descendant of it. Walks parent PIDs
/// up to a fixed depth; a process that already exited is not attributed.
#[cfg(target_os = "macos")]
fn is_live_descendant(pid: i32, root: i32) -> bool {
    let mut current = pid;
    for _ in 0..64 {
        if current == root {
            return true;
        }
        if current <= 1 {
            return false;
        }
        // SAFETY: proc_bsdinfo is a plain C struct of integers and byte
        // arrays, for which all-zero is a valid value.
        let mut info: nix::libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<nix::libc::proc_bsdinfo>() as i32;
        // SAFETY: `info` is a zeroed, properly aligned proc_bsdinfo and
        // `size` is its exact size; proc_pidinfo writes at most `size` bytes.
        let written = unsafe {
            nix::libc::proc_pidinfo(
                current,
                nix::libc::PROC_PIDTBSDINFO,
                0,
                std::ptr::addr_of_mut!(info).cast(),
                size,
            )
        };
        if written != size {
            return false;
        }
        let Ok(parent) = i32::try_from(info.pbi_ppid) else {
            return false;
        };
        if parent == current {
            return false;
        }
        current = parent;
    }
    false
}

/// Union of two collections, keeping the first occurrence of each
/// (sandbox, operation, target).
#[cfg(target_os = "macos")]
fn merge_violations(
    first: CollectedViolations,
    second: CollectedViolations,
) -> CollectedViolations {
    let mut seen = BTreeSet::new();
    let mut merged = CollectedViolations::default();
    for violation in first.agent.into_iter().chain(second.agent) {
        let key = (
            String::new(),
            violation.operation.clone(),
            violation.target.clone().unwrap_or_default(),
        );
        if seen.insert(key) {
            merged.agent.push(violation);
        }
    }
    for mediated in first.mediated.into_iter().chain(second.mediated) {
        let key = (
            mediated.command.clone(),
            mediated.violation.operation.clone(),
            mediated.violation.target.clone().unwrap_or_default(),
        );
        if seen.insert(key) {
            merged.mediated.push(mediated);
        }
    }
    merged
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
pub struct SandboxLogCollector;

/// Query the unified log for sandbox violations that occurred in the recent past.
///
/// This is the fallback for short-lived commands where the real-time log stream
/// couldn't deliver events before the child exited. `log show --last 10s` queries
/// committed log entries, which is deterministic.
///
/// Attribution: entries are accepted only when the filter matches by PID or by
/// process name. The broader match-any-PID approach previously used here could
/// pick up denials from unrelated sandboxed apps (Safari, Messages, etc.) that
/// happened to deny a filesystem op in the same window.
#[cfg(target_os = "macos")]
fn collect_historical_violations(
    filter: &ViolationFilter,
    window_secs: u64,
) -> Option<CollectedViolations> {
    let predicate = LOG_STREAM_PREDICATE;
    let window = format!("{window_secs}s");

    let output = Command::new("/usr/bin/log")
        .args([
            "show",
            "--style",
            "ndjson",
            "--last",
            window.as_str(),
            "--predicate",
            predicate,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;

    if !output.status.success() {
        debug!("log show exited with {:?}", output.status.code());
        return None;
    }

    let text = String::from_utf8_lossy(&output.stdout);
    let mut shared = SharedViolations::default();

    for line in text.lines() {
        let Some((pid, violation)) = parse_attributed_line(filter, line) else {
            continue;
        };
        // Only include filesystem operations in historical results.
        // Non-filesystem violations (mach-lookup, signal, etc.) are dropped
        // here because even with pid/name filtering they're noisier and less
        // actionable than file denials.
        // `forbidden-exec-sugid` is kept: a refused setuid exec otherwise
        // leaves only a bare EPERM with no denied path to explain it. Refused
        // local ports are kept so they can be offered as open_port grants.
        if !violation.operation.starts_with("file-")
            && violation.operation != "forbidden-exec-sugid"
            && !violation.operation.starts_with("network-")
        {
            continue;
        }
        if !shared.push(filter, pid, violation) {
            break;
        }
    }

    if shared.collected.agent.is_empty() && shared.collected.mediated.is_empty() {
        None
    } else {
        Some(shared.collected)
    }
}

#[cfg(not(target_os = "macos"))]
#[allow(dead_code)]
impl SandboxLogCollector {
    #[must_use]
    pub fn start(_child_pid: i32, _command_name: Option<String>) -> Option<Self> {
        None
    }

    #[must_use]
    pub fn finish(self) -> Vec<nono::SandboxViolation> {
        Vec::new()
    }
}

#[cfg(all(test, target_os = "macos"))]
fn parse_violation_line(filter: &ViolationFilter, line: &str) -> Option<SandboxViolation> {
    parse_attributed_line(filter, line).map(|(_, violation)| violation)
}

/// Parse a log line into the violating PID and the violation.
#[cfg(target_os = "macos")]
fn parse_attributed_line(filter: &ViolationFilter, line: &str) -> Option<(i64, SandboxViolation)> {
    let value: Value = serde_json::from_str(line).ok()?;
    parse_violation_value(filter, &value)
}

#[cfg(target_os = "macos")]
fn parse_violation_value(
    filter: &ViolationFilter,
    value: &Value,
) -> Option<(i64, SandboxViolation)> {
    let metadata = value
        .get("metadata")
        .or_else(|| value.get("MetaData"))
        .or_else(|| value.get("composedMessage"))
        .and_then(|metadata| {
            if metadata.is_object() {
                Some(metadata.clone())
            } else {
                metadata
                    .as_str()
                    .and_then(|text| serde_json::from_str::<Value>(text).ok())
            }
        });

    let metadata_violation = metadata
        .as_ref()
        .and_then(|metadata| parse_metadata_violation(filter, metadata));
    if metadata_violation
        .as_ref()
        .is_some_and(|(_, violation)| violation.target.is_some())
    {
        return metadata_violation;
    }

    let event_metadata = value.get("eventMessage").and_then(|event_message| {
        event_message
            .as_str()
            .and_then(|text| serde_json::from_str::<Value>(text).ok())
    });
    let event_metadata_violation = event_metadata
        .as_ref()
        .and_then(|metadata| parse_metadata_violation(filter, metadata));
    if event_metadata_violation
        .as_ref()
        .is_some_and(|(_, violation)| violation.target.is_some())
    {
        return event_metadata_violation;
    }

    // Only the kernel's own Sandbox lines are trusted to carry the session
    // tag; any process can write a log line under a sandbox subsystem.
    let from_kernel = value.get("processID").and_then(Value::as_i64) == Some(0)
        && value
            .get("senderImagePath")
            .and_then(Value::as_str)
            .is_some_and(|path| path.contains("/Sandbox"));
    let event_violation = value
        .get("eventMessage")
        .and_then(Value::as_str)
        .and_then(|message| parse_tagged_event_message(filter, message, from_kernel));

    // None of the candidates exposed a structured target above. Prefer any
    // remaining candidate that still carries a target (e.g. an `eventMessage`
    // that names the denied path) over a target-less metadata record, so a
    // file denial is never downgraded to a non-filesystem violation and lose
    // its actionable path.
    [
        metadata_violation,
        event_metadata_violation,
        event_violation,
    ]
    .into_iter()
    .flatten()
    .min_by_key(|(_, violation)| violation.target.is_none())
}

#[cfg(target_os = "macos")]
fn parse_metadata_violation(
    filter: &ViolationFilter,
    metadata: &Value,
) -> Option<(i64, SandboxViolation)> {
    let pid = metadata
        .get("pid")
        .and_then(Value::as_i64)
        .or_else(|| metadata.get("processID").and_then(Value::as_i64))?;
    // Metadata entries only expose PID — so PID must match (or filter is off).
    // A process-name-only filter will not match metadata-only entries.
    if !filter.is_unfiltered() && !filter.matches_pid(pid) {
        return None;
    }

    let operation = metadata
        .get("operation")
        .and_then(Value::as_str)
        .map(str::to_string)?;
    let target = metadata
        .get("target")
        .and_then(Value::as_str)
        .or_else(|| metadata.get("path").and_then(Value::as_str))
        .or_else(|| metadata.get("global-name").and_then(Value::as_str))
        .map(str::to_string);

    Some((pid, SandboxViolation { operation, target }))
}

#[cfg(all(test, target_os = "macos"))]
fn parse_event_message(filter: &ViolationFilter, message: &str) -> Option<SandboxViolation> {
    parse_attributed_event_message(filter, message).map(|(_, violation)| violation)
}

#[cfg(all(test, target_os = "macos"))]
fn parse_attributed_event_message(
    filter: &ViolationFilter,
    message: &str,
) -> Option<(i64, SandboxViolation)> {
    parse_tagged_event_message(filter, message, false)
}

#[cfg(target_os = "macos")]
fn parse_tagged_event_message(
    filter: &ViolationFilter,
    message: &str,
    from_kernel: bool,
) -> Option<(i64, SandboxViolation)> {
    // Format: "Sandbox: processname(PID) deny(N) operation target"
    // or:     "N duplicate reports for Sandbox: processname(PID) deny(N) operation target"
    // A tagged sandbox adds its `(with message ...)` text on the next line.
    let (first_line, tail) = message.split_once('\n').unwrap_or((message, ""));
    let first_line = first_line.trim();
    // Untagged kernel denials (a refused setuid exec has no rule to carry the
    // tag) still belong to the session when the process is a descendant.
    let tagged = from_kernel
        && (filter.matches_tag(tail)
            || filter.pid.is_some_and(|root| {
                first_line
                    .split_once("Sandbox: ")
                    .map_or(first_line, |(_, rest)| rest)
                    .split_once(") deny(")
                    .and_then(|(name_pid, _)| name_pid.rsplit_once('('))
                    .and_then(|(_, pid)| pid.parse::<i32>().ok())
                    .is_some_and(|pid| is_live_descendant(pid, root))
            }));
    let sandbox_line = first_line
        .split_once("Sandbox: ")
        .map(|(_, suffix)| suffix)
        .or_else(|| first_line.strip_prefix("Sandbox: "))?;

    // Split into "processname(PID)" | "deny(N)" | "operation [target]"
    let (process_and_pid, after_deny) = sandbox_line.split_once(") deny(")?;
    let (_, detail) = after_deny.split_once(") ")?;
    // `process_and_pid` is now "processname(PID" — split out the name and PID.
    let (process_name, pid_str) = process_and_pid.rsplit_once('(')?;
    let pid: i64 = pid_str.parse().ok()?;

    // Accept if filter is off, or if either PID or process name matches.
    // Both must be checked: PID alone misses forked copies under the same
    // executable name, process-name alone would catch unrelated system apps
    // named generically (rare but possible).
    if !tagged
        && !filter.is_unfiltered()
        && !filter.matches_pid(pid)
        && !filter.matches_process_name(process_name)
    {
        return None;
    }

    let detail = detail.trim();
    let (operation, target) = match detail.split_once(' ') {
        Some((op, t)) => (op.to_string(), Some(t.trim().to_string())),
        None => (detail.to_string(), None),
    };

    Some((pid, SandboxViolation { operation, target }))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::{
        MediatedPids, SharedViolations, ViolationFilter, parse_attributed_event_message,
        parse_event_message, parse_violation_line,
    };

    #[test]
    fn attributes_mediated_command_denials_to_their_command() {
        let mediated = MediatedPids::default();
        mediated.record(4242, "security");
        let filter = ViolationFilter {
            pid: Some(1234),
            process_name: Some("env".to_string()),
            mediated: Some(mediated),
            tag: None,
        };
        let mut shared = SharedViolations::default();

        let msg = "Sandbox: security(4242) deny(1) mach-lookup com.apple.SecurityServer";
        let (pid, violation) =
            parse_attributed_event_message(&filter, msg).expect("mediated pid accepted");
        shared.push(&filter, pid, violation);
        let msg = "Sandbox: env(1234) deny(1) file-read-data /Users/test/.ssh/id_rsa";
        let (pid, violation) = parse_attributed_event_message(&filter, msg).expect("agent pid");
        shared.push(&filter, pid, violation);

        assert_eq!(shared.collected.mediated.len(), 1);
        assert_eq!(shared.collected.mediated[0].command, "security");
        assert_eq!(
            shared.collected.mediated[0].violation.target.as_deref(),
            Some("com.apple.SecurityServer")
        );
        assert_eq!(shared.collected.agent.len(), 1);
        assert_eq!(
            shared.collected.agent[0].target.as_deref(),
            Some("/Users/test/.ssh/id_rsa")
        );
    }

    #[test]
    fn ignores_unregistered_pids_with_mediated_registry() {
        let mediated = MediatedPids::default();
        mediated.record(4242, "security");
        let filter = ViolationFilter {
            pid: Some(1234),
            process_name: None,
            mediated: Some(mediated),
            tag: None,
        };
        let msg = "Sandbox: Safari(999) deny(1) file-read-data /Users/test/secret";
        assert!(parse_event_message(&filter, msg).is_none());
    }

    fn pid_filter(pid: i32) -> ViolationFilter {
        ViolationFilter {
            pid: Some(pid),
            process_name: None,
            mediated: None,
            tag: None,
        }
    }

    fn name_filter(name: &str) -> ViolationFilter {
        ViolationFilter {
            pid: None,
            process_name: Some(name.to_string()),
            mediated: None,
            tag: None,
        }
    }

    fn combined_filter(pid: i32, name: &str) -> ViolationFilter {
        ViolationFilter {
            pid: Some(pid),
            process_name: Some(name.to_string()),
            mediated: None,
            tag: None,
        }
    }

    fn tagged_filter() -> ViolationFilter {
        ViolationFilter {
            pid: Some(1234),
            process_name: Some("node".to_string()),
            mediated: None,
            tag: Some("nono-abc".to_string()),
        }
    }

    fn kernel_line(message: &str) -> String {
        serde_json::json!({
            "processID": 0,
            "senderImagePath": "/System/Library/Extensions/Sandbox.kext/Contents/MacOS/Sandbox",
            "eventMessage": message,
        })
        .to_string()
    }

    #[test]
    fn accepts_tagged_kernel_denial_from_any_descendant() {
        let line = kernel_line(
            "Sandbox: mkdir(5555) deny(1) file-write-create /Users/test/.t3/x\nnono-abc",
        );
        let violation = parse_violation_line(&tagged_filter(), &line).expect("tagged denial");
        assert_eq!(violation.operation, "file-write-create");
        assert_eq!(violation.target.as_deref(), Some("/Users/test/.t3/x"));
    }

    #[test]
    fn live_descendant_walks_parent_pids() {
        let me = i32::try_from(std::process::id()).expect("pid");
        let parent = i32::try_from(std::os::unix::process::parent_id()).expect("ppid");
        assert!(super::is_live_descendant(me, me));
        assert!(super::is_live_descendant(me, parent));
        assert!(!super::is_live_descendant(parent, me));
    }

    #[test]
    fn rejects_other_tags_and_untrusted_senders() {
        let other = kernel_line("Sandbox: mkdir(5555) deny(1) file-write-create /x\nnono-other");
        assert!(parse_violation_line(&tagged_filter(), &other).is_none());

        let spoofed = serde_json::json!({
            "processID": 5555,
            "subsystem": "com.apple.sandbox.reporting",
            "eventMessage": "Sandbox: mkdir(5555) deny(1) file-write-create /x\nnono-abc",
        })
        .to_string();
        assert!(parse_violation_line(&tagged_filter(), &spoofed).is_none());
    }

    #[test]
    fn parses_file_violation_line() {
        let msg = "Sandbox: cat(1234) deny(1) file-read-data /Users/test/.ssh/id_rsa";
        let violation = parse_event_message(&pid_filter(1234), msg).expect("violation");
        assert_eq!(violation.operation, "file-read-data");
        assert_eq!(violation.target.as_deref(), Some("/Users/test/.ssh/id_rsa"));
    }

    #[test]
    fn parses_mach_violation_line() {
        let msg = "Sandbox: codex(14485) deny(1) mach-lookup com.apple.logd";
        let violation = parse_event_message(&pid_filter(14485), msg).expect("violation");
        assert_eq!(violation.operation, "mach-lookup");
        assert_eq!(violation.target.as_deref(), Some("com.apple.logd"));
    }

    #[test]
    fn parses_ndjson_metadata_violation() {
        let line = r#"{"eventMessage":"Sandbox: cat(1234) deny(1) file-read-data /Users/test/.ssh/id_rsa","subsystem":"com.apple.sandbox.reporting","category":"violation","MetaData":{"operation":"file-read-data","pid":1234,"target":"/Users/test/.ssh/id_rsa"}}"#;
        let violation = parse_violation_line(&pid_filter(1234), line).expect("violation");
        assert_eq!(violation.operation, "file-read-data");
        assert_eq!(violation.target.as_deref(), Some("/Users/test/.ssh/id_rsa"));
    }

    #[test]
    fn prefers_structured_metadata_over_event_message() {
        let line = r#"{"eventMessage":"Sandbox: nl(1234) deny(1) file-read-data /Users/test/workspace/readable.rs","subsystem":"com.apple.sandbox.reporting","category":"violation","MetaData":{"operation":"file-write-create","pid":1234,"target":"/Users/test/Library/Caches/nl/state"}}"#;
        let violation = match parse_violation_line(&pid_filter(1234), line) {
            Some(violation) => violation,
            None => panic!("metadata violation should parse"),
        };

        assert_eq!(violation.operation, "file-write-create");
        assert_eq!(
            violation.target.as_deref(),
            Some("/Users/test/Library/Caches/nl/state")
        );
    }

    #[test]
    fn falls_back_to_event_message_target_when_metadata_has_no_target() {
        // Metadata matches the pid/operation but carries no target; the
        // eventMessage names the denied path. The path must survive so the
        // denial stays an actionable filesystem violation.
        let line = r#"{"eventMessage":"Sandbox: cat(1234) deny(1) file-read-data /Users/test/.ssh/id_rsa","subsystem":"com.apple.sandbox.reporting","category":"violation","MetaData":{"operation":"file-read-data","pid":1234}}"#;
        let violation = match parse_violation_line(&pid_filter(1234), line) {
            Some(violation) => violation,
            None => panic!("event message violation should parse"),
        };

        assert_eq!(violation.operation, "file-read-data");
        assert_eq!(violation.target.as_deref(), Some("/Users/test/.ssh/id_rsa"));
    }

    #[test]
    fn ignores_other_pids_when_pid_filtered() {
        let msg = "Sandbox: cat(9999) deny(1) file-read-data /tmp/x";
        assert!(parse_event_message(&pid_filter(1234), msg).is_none());
    }

    #[test]
    fn matches_any_pid_when_filter_unset() {
        let msg = "Sandbox: copilot(9999) deny(1) mach-lookup com.apple.securityd";
        let violation = parse_event_message(&ViolationFilter::default(), msg).expect("violation");
        assert_eq!(violation.operation, "mach-lookup");
        assert_eq!(violation.target.as_deref(), Some("com.apple.securityd"));
    }

    #[test]
    fn parses_duplicate_reports() {
        let msg =
            "3 duplicate reports for Sandbox: git(5678) deny(1) file-read-data /etc/gitconfig";
        let violation = parse_event_message(&ViolationFilter::default(), msg).expect("violation");
        assert_eq!(violation.operation, "file-read-data");
        assert_eq!(violation.target.as_deref(), Some("/etc/gitconfig"));
    }

    #[test]
    fn matches_process_name_when_pid_differs() {
        // Scenario: `copilot` forks a helper also named `copilot` at a
        // different PID. Accept it by name when PID doesn't match.
        let msg = "Sandbox: copilot(9999) deny(1) file-read-data /Users/a/.cache";
        let violation =
            parse_event_message(&combined_filter(1234, "copilot"), msg).expect("violation");
        assert_eq!(violation.operation, "file-read-data");
    }

    #[test]
    fn rejects_foreign_process_when_filtered() {
        // Scenario: Safari produces a file-read denial in the historical
        // window. Neither PID nor process name matches; it must be dropped.
        let msg = "Sandbox: Safari(777) deny(1) file-read-data /Users/a/.safari/cookies";
        assert!(parse_event_message(&combined_filter(1234, "copilot"), msg).is_none());
    }

    #[test]
    fn matches_by_name_only_filter() {
        let msg = "Sandbox: copilot(5555) deny(1) file-read-data /tmp/x";
        let violation = parse_event_message(&name_filter("copilot"), msg).expect("violation");
        assert_eq!(violation.operation, "file-read-data");
    }
}
