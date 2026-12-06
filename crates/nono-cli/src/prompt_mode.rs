//! Process-wide switch that stops nono from reading the terminal.
//!
//! Set by `--no-tty-prompts` (or `NONO_NO_TTY_PROMPTS`) and by a profile's
//! `"prompts": "backend-only"`. Once set it stays set for the process: every
//! question that would have been asked on the terminal goes to a configured
//! approval backend or is answered "no".

use std::sync::atomic::{AtomicBool, Ordering};

static BACKEND_ONLY: AtomicBool = AtomicBool::new(false);

/// Turn on backend-only prompts for the rest of this process. There is no
/// way to turn it off again, so a later caller cannot reopen the terminal.
pub(crate) fn enable_backend_only() {
    BACKEND_ONLY.store(true, Ordering::SeqCst);
}

/// True when nono must not read answers from the terminal.
pub(crate) fn backend_only() -> bool {
    BACKEND_ONLY.load(Ordering::SeqCst)
}

/// Print why a terminal question was skipped.
pub(crate) fn note_skipped(what: &str) {
    crate::startup_prompt::print_terminal_safe_stderr(&format!(
        "[nono] Not asking on the terminal ({what}): prompts are backend-only, so this is denied."
    ));
}
