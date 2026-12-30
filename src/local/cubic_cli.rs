//! Structured cubic CLI (`cubic review`) local adapter.
//!
//! Default invocation runs `cubic review --base {base} --output-format stream-json`
//! via [`run_subprocess_with_stdin_and_line_observer`] so terminal events
//! (`review.completed` / `review.failed`) are captured even when verbose
//! `item.started` / `item.completed` tool frames overflow `subprocess.rs`'s
//! `10 MiB` retained-output buffer.
//!
//! Classification contract (verified live against `cubic` CLI v1.14.2):
//! - **`stream-json` mode (default):**
//!   - `type: "review.completed"`, `outcome: "clean"` (exit `0`) or
//!     `outcome: "issues"` (exit `0` or `1`) -> [`LocalOutcome::Completed`]
//!     (preserves child `exit_code`, debits quota, does **not** cascade; never
//!     scans review findings for rate-limit text).
//!   - `type: "review.failed"` (beats any `review.completed`, even on exit `0`)
//!     or non-zero exit without `review.completed`:
//!     - Rolling rate-limit templates -> [`LocalOutcome::RateLimited`]
//!       (`LimitScope::RollingWindow`, parsing `Retry after <HTTP-date>` or
//!       human duration when present).
//!     - Auth / provider / repository configuration errors (verified:
//!       `"No AI provider is configured..."`) -> [`LocalOutcome::FailedConfig`].
//!     - Unambiguous monthly/credit-exhaustion templates ->
//!       [`LocalOutcome::RateLimited`] (`LimitScope::BillingCycle`,
//!       `retry_after: None`). Generic quota and trial-limit templates stay on
//!       `RollingWindow` (matching `src/pr/cubic.rs`) to avoid 31-day lockouts.
//!     - Empty-diff messages (verified: `"No uncommitted changes to review."`) ->
//!       [`LocalOutcome::Completed`] with `review_skipped: true` (releases quota,
//!       exits `0`, does not cascade).
//!     - Everything else -> [`LocalOutcome::FailedTransient`].
//!   - Exit `0` without an observed terminal event -> fails closed as
//!     [`LocalOutcome::FailedTransient`] (even when `stdout_truncated` is true,
//!     because the streaming line observer already scans past the `10 MiB`
//!     retained buffer).
//! - **`json` mode (`--json` / `-j` / `--output-format json`):**
//!   - Requires a JSON object with an `issues` array, no non-null `error`, and
//!     `outcome` not `"failed" | "error"` on exit `0 | 1` (requiring a
//!     non-empty `issues` array on exit `1` when `outcome` is omitted) ->
//!     `Completed`. Truncated/unparseable exit-`0` JSON fails closed as
//!     [`LocalOutcome::FailedTransient`].
//!   - Verified live: `cubic review --json` emits `"issues": []` alongside
//!     `"error": "<string>"` on failures, so `error` is always checked first
//!     and classified identically to `review.failed`.
//! - **Plain-text fallback mode:**
//!   - Emits a warning and fails closed on non-zero exits (after rate-limit,
//!     config, billing, and empty-diff template checks) because exit `1`
//!     findings cannot be distinguished from errors without structured output.
//! - **`--instructions <PATH>` forwarding:**
//!   - Uses the shared [`crate::local::instructions`] loader: excludes
//!     `.coderabbit.yaml`, refuses symlinks (CLI exit `3`), enforces a `128 KiB`
//!     aggregate disk read cap and a `24 KiB` UTF-8 forwarded cap (fitting
//!     safely below Windows's `32,767`-UTF-16 `CreateProcessW` command-line
//!     limit), warns and omits on invalid/oversized content, and passes
//!     `--prompt=<TEXT>` via `extra_args` (visible to local process inspection
//!     via `ps` / `/proc/<pid>/cmdline`; never pass secret-bearing files).
//!   - Fails early (`ValidationError::CubicProfilePromptConflict`, exit `2`)
//!     when combined with `-p` / `--prompt` already present in `argv`.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tracing::warn;

use crate::clock::Clock;
use crate::config::{CubicCliProfile, StdinMode};
use crate::local::instructions::{
    InlineInstructionsLimit, InlineInstructionsLoadError, InlineInstructionsPlan,
    InlineInstructionsSpec, load_inline_instructions,
};
use crate::local::subprocess::{
    MAX_OBSERVED_LINE_BYTES, SubprocessOutcome, SubprocessSpec, argv_option_end,
    format_signal_reason, non_empty, run_subprocess, run_subprocess_with_stdin_and_line_observer,
};
use crate::local::{
    LocalAdapter, LocalOutcome, LocalRuntime, parse_retry_after, strip_ndjson_events_by_type,
    strip_terminal_and_control,
};
use crate::types::{BucketId, LimitScope, ProviderName};

/// Maximum inline `--prompt=<TEXT>` UTF-8 byte length forwarded to `cubic-cli`
/// (`24 KiB`), staying comfortably below Windows's `32,767`-UTF-16
/// `CreateProcessW` whole-command-line cap and Linux's `128 KiB` per-argument
/// `MAX_ARG_STRLEN`.
pub const MAX_CUBIC_PROMPT_BYTES: usize = 24 * 1024;

/// Aggregate byte cap when reading user-supplied `--instructions` files for
/// `cubic-cli`. Prevents unbounded allocation on oversized inputs while
/// leaving slack for trailing whitespace trimming.
pub const MAX_CUBIC_INSTRUCTIONS_READ_BYTES: u64 = 128 * 1024;

/// Validation specification for forwarding `--instructions` to `cubic-cli`.
pub const CUBIC_INSTRUCTIONS_SPEC: InlineInstructionsSpec = InlineInstructionsSpec {
    vendor_name: "cubic",
    max_read_bytes: MAX_CUBIC_INSTRUCTIONS_READ_BYTES,
    limit: InlineInstructionsLimit::Utf8Bytes(MAX_CUBIC_PROMPT_BYTES),
};

const PROGRESS_EVENT_TYPES: &[&str] = &[
    "item.started",
    "item.completed",
    "review.heartbeat",
    "heartbeat",
];

/// Resolved output mode parsed from a `cubic-cli` profile's `argv`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CubicOutputMode {
    StreamJson,
    Json,
    Text,
    /// `--json`/`-j` combined with `--output-format` (exits `1` silently in
    /// `cubic` v1.14.2) or an unrecognized `--output-format` value.
    InvalidOrConflicting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CubicArgvInfo {
    output_mode: CubicOutputMode,
    has_prompt: bool,
}

/// Single-pass `yargs`-aware scanner over `argv[1..argv_option_end(argv)]`.
///
/// Tracks value-taking flags so option values like `--base --json` or
/// `-bprod` are never misread as output-format or prompt flags.
fn scan_cubic_argv(argv: &[String]) -> CubicArgvInfo {
    let end = argv_option_end(argv);
    let args = argv.get(1..end).unwrap_or(&[]);

    let mut has_prompt = false;
    let mut saw_json_flag = false;
    let mut json_enabled = false;
    let mut saw_output_format = false;
    let mut output_format: Option<&str> = None;
    let mut invalid_output_format = false;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if let Some(rest) = arg.strip_prefix("--") {
            if let Some((name, val)) = rest.split_once('=') {
                match name {
                    "prompt" => has_prompt = true,
                    "output-format" => {
                        saw_output_format = true;
                        output_format = Some(val);
                    }
                    "json" => {
                        saw_json_flag = true;
                        json_enabled = !val.eq_ignore_ascii_case("false");
                    }
                    _ => {}
                }
            } else {
                match rest {
                    "prompt" => {
                        has_prompt = true;
                        i += 1;
                    }
                    "output-format" => {
                        saw_output_format = true;
                        if let Some(val) = args.get(i + 1) {
                            output_format = Some(val.as_str());
                            i += 1;
                        } else {
                            invalid_output_format = true;
                        }
                    }
                    "base" | "commit" | "log-level" | "port" | "hostname" | "dir" => {
                        i += 1;
                    }
                    "json" => {
                        saw_json_flag = true;
                        json_enabled = true;
                    }
                    "no-json" => {
                        saw_json_flag = true;
                        json_enabled = false;
                    }
                    _ => {}
                }
            }
        } else if let Some(short) = arg.strip_prefix('-')
            && !short.is_empty()
        {
            let mut chars = short.chars();
            while let Some(ch) = chars.next() {
                match ch {
                    'j' => {
                        saw_json_flag = true;
                        json_enabled = true;
                    }
                    'p' => {
                        has_prompt = true;
                        if chars.as_str().is_empty() {
                            i += 1;
                        }
                        break;
                    }
                    'b' | 'c' => {
                        if chars.as_str().is_empty() {
                            i += 1;
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }

    let output_mode =
        if invalid_output_format || (saw_output_format && saw_json_flag && json_enabled) {
            CubicOutputMode::InvalidOrConflicting
        } else if saw_output_format {
            match output_format {
                Some("stream-json") => CubicOutputMode::StreamJson,
                Some("json") => CubicOutputMode::Json,
                Some("text") => CubicOutputMode::Text,
                _ => CubicOutputMode::InvalidOrConflicting,
            }
        } else if json_enabled {
            CubicOutputMode::Json
        } else {
            CubicOutputMode::Text
        };

    CubicArgvInfo {
        output_mode,
        has_prompt,
    }
}

/// Returns `true` if `argv[1..]` specifies `-p`, `-p=...`, `-p<VALUE>`,
/// `--prompt`, or `--prompt=...` before the first `"--"`.
pub(crate) fn has_prompt_flag(argv: &[String]) -> bool {
    scan_cubic_argv(argv).has_prompt
}

/// Returns `true` when `argv` selects `cubic review --output-format stream-json`.
pub(crate) fn is_stream_json_argv(argv: &[String]) -> bool {
    scan_cubic_argv(argv).output_mode == CubicOutputMode::StreamJson
}

/// Removes valid `cubic-cli` progress NDJSON lines (`item.started`,
/// `item.completed`, `review.heartbeat`, and `heartbeat`) from `stdout`,
/// preserving `review.started`, `review.completed`, and every other segment
/// with its exact line ending byte-for-byte.
pub(crate) fn strip_progress_lines(stdout: &str) -> String {
    strip_ndjson_events_by_type(stdout, PROGRESS_EVENT_TYPES)
}

/// Reads, filters, concatenates, and validates user-supplied `--instructions`
/// files for `cubic-cli`.
pub(crate) fn load_cubic_instructions(
    worktree_root: &Path,
    paths: &[String],
) -> Result<Option<InlineInstructionsPlan>, InlineInstructionsLoadError> {
    load_inline_instructions(worktree_root, paths, CUBIC_INSTRUCTIONS_SPEC)
}

/// Local adapter wrapping the cubic CLI (`cubic review`).
///
/// [`Debug`] delegates to [`CubicCliProfile`], which redacts `argv`,
/// `api_key_env`, and `env_passthrough`.
#[derive(Clone)]
pub struct CubicCliAdapter {
    profile_id: ProviderName,
    profile: CubicCliProfile,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for CubicCliAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CubicCliAdapter")
            .field("profile_id", &self.profile_id)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl CubicCliAdapter {
    /// Creates a new [`CubicCliAdapter`] for `profile_id`, `profile`, and `clock`.
    #[must_use]
    pub fn new(profile_id: ProviderName, profile: CubicCliProfile, clock: Arc<dyn Clock>) -> Self {
        Self {
            profile_id,
            profile,
            clock,
        }
    }

    fn classify_stream_json(
        &self,
        outcome: SubprocessOutcome,
        observed: ObservedStream,
    ) -> LocalOutcome {
        classify_subprocess_outcome(outcome, |exited| {
            let now = self.clock.now();
            // WHY: `feed_line_observer` skips any single line exceeding
            // `MAX_OBSERVED_LINE_BYTES` (2 MiB), whereas retained `exited.stdout`
            // holds up to `MAX_OUTPUT_BYTES` (10 MiB). Scan retained
            // `exited.stdout` unconditionally and merge any tail event observed
            // past `10 MiB` via `record_terminal` so:
            // - A valid 2–10 MiB `review.completed` or `review.failed` line is
            //   never missed (even if preceded by a smaller `review.completed`).
            // - A terminal event observed past `10 MiB` still overrides an
            //   earlier prefix completion while keeping `Failed` sticky.
            let mut merged = StreamObserver::default();
            for line in exited.stdout.lines() {
                merged.observe_line(line, now);
            }
            if exited.stdout_truncated {
                if merged.started_line.is_none() {
                    merged.started_line = observed.started_line;
                }
                // Count complete non-empty lines within `MAX_OBSERVED_LINE_BYTES`
                // in the retained prefix so we only apply an observed terminal
                // that arrived *after* the retained prefix (preserving order if
                // a 2–10 MiB completion in the prefix followed an earlier small
                // completion).
                let retained_observed_lines = exited
                    .stdout
                    .split_inclusive('\n')
                    .filter_map(|seg| seg.strip_suffix('\n'))
                    .filter(|line| !line.is_empty() && line.len() <= MAX_OBSERVED_LINE_BYTES)
                    .count();
                if let Some(obs_term) = observed.terminal
                    && obs_term.observed_seq > retained_observed_lines
                {
                    merged.record_terminal(obs_term.event, &obs_term.raw_line, now);
                }
            }
            let observed = merged.finish();
            match observed.terminal {
                Some(ObservedTerminal {
                    event: StreamTerminal::Failed { messages },
                    ..
                }) => classify_failure(
                    &messages,
                    &exited.stderr,
                    exited.code,
                    exited.stdout,
                    exited.stdout_truncated,
                    exited.stderr_truncated,
                    exited.duration_ms,
                    now,
                    if exited.code == 0 {
                        "cubic-cli emitted a review.failed event".to_owned()
                    } else {
                        format!("cubic-cli exited with status {}", exited.code)
                    },
                ),
                Some(ObservedTerminal {
                    event: StreamTerminal::UnknownCompleted,
                    ..
                }) => {
                    if exited.code != 0
                        && let Some(outcome) = classify_non_transient_failure(
                            &[],
                            &exited.stderr,
                            exited.code,
                            &exited.stdout,
                            exited.duration_ms,
                            now,
                        )
                    {
                        return outcome;
                    }
                    LocalOutcome::FailedTransient {
                        reason:
                            "cubic-cli emitted an unrecognized or missing review.completed outcome"
                                .to_owned(),
                        partial_stdout: non_empty(exited.stdout),
                        partial_stdout_truncated: exited.stdout_truncated,
                        stderr: non_empty(exited.stderr),
                        stderr_truncated: exited.stderr_truncated,
                    }
                }
                Some(ObservedTerminal {
                    event: StreamTerminal::CompletedClean,
                    raw_line,
                    ..
                }) => {
                    if exited.code == 0 {
                        let effective_stdout = self.resolve_completed_stdout(
                            exited.stdout,
                            exited.stdout_truncated,
                            observed.started_line.as_deref(),
                            &raw_line,
                        );
                        return LocalOutcome::Completed {
                            exit_code: 0,
                            stdout: effective_stdout,
                            stderr: exited.stderr,
                            duration_ms: exited.duration_ms,
                            reused: false,
                            review_skipped: false,
                        };
                    }
                    classify_failure(
                        &[],
                        &exited.stderr,
                        exited.code,
                        exited.stdout,
                        exited.stdout_truncated,
                        exited.stderr_truncated,
                        exited.duration_ms,
                        now,
                        format!(
                            "cubic-cli exited with status {} after clean review outcome",
                            exited.code
                        ),
                    )
                }
                Some(ObservedTerminal {
                    event: StreamTerminal::CompletedIssues,
                    raw_line,
                    ..
                }) => {
                    // WHY: `cubic review` exits `1` whenever it reports
                    // review findings (P0-P3) and `0` when clean.
                    // `secondchair run` maps completed findings to exit `0`
                    // (`Completed`) so quota is debited and findings do not
                    // trigger failover cascades or gate-error exits.
                    if matches!(exited.code, 0 | 1) {
                        let effective_stdout = self.resolve_completed_stdout(
                            exited.stdout,
                            exited.stdout_truncated,
                            observed.started_line.as_deref(),
                            &raw_line,
                        );
                        return LocalOutcome::Completed {
                            exit_code: exited.code,
                            stdout: effective_stdout,
                            stderr: exited.stderr,
                            duration_ms: exited.duration_ms,
                            reused: false,
                            review_skipped: false,
                        };
                    }
                    classify_failure(
                        &[],
                        &exited.stderr,
                        exited.code,
                        exited.stdout,
                        exited.stdout_truncated,
                        exited.stderr_truncated,
                        exited.duration_ms,
                        now,
                        format!("cubic-cli exited with status {}", exited.code),
                    )
                }
                None => {
                    // WHY: `StreamObserver` inspects every bounded line past
                    // the 10 MiB retained-buffer cap, so missing a terminal
                    // event on exit 0 indicates either an aborted stream or an
                    // uncaptured >2 MiB terminal line; fail closed instead of
                    // silently debiting quota with lost findings or masked
                    // `review.failed` errors.
                    if exited.code == 0 {
                        return LocalOutcome::FailedTransient {
                            reason:
                                "cubic-cli exited 0 without emitting a terminal stream-json event"
                                    .to_owned(),
                            partial_stdout: non_empty(exited.stdout),
                            partial_stdout_truncated: exited.stdout_truncated,
                            stderr: non_empty(exited.stderr),
                            stderr_truncated: exited.stderr_truncated,
                        };
                    }
                    // WHY: Never scan raw `stream-json` `stdout` (`item.started`
                    // labels or partial frames) with unanchored failure
                    // templates — classify `stderr` only when no terminal event
                    // was emitted.
                    classify_failure(
                        &[],
                        &exited.stderr,
                        exited.code,
                        exited.stdout,
                        exited.stdout_truncated,
                        exited.stderr_truncated,
                        exited.duration_ms,
                        now,
                        format!("cubic-cli exited with status {}", exited.code),
                    )
                }
            }
        })
    }

    fn resolve_completed_stdout(
        &self,
        stdout: String,
        stdout_truncated: bool,
        started_line: Option<&str>,
        terminal_raw_line: &str,
    ) -> String {
        if !stdout_truncated {
            return stdout;
        }
        // Check if retained `stdout` contains the exact selected terminal line;
        // if the 10 MiB cap truncated it (or retained only an earlier completion
        // event), synthesize a clean NDJSON stream from the observed
        // `review.started` + selected `review.completed` lines so callers never
        // lose findings (including after `--json` stripping).
        let mut retained = StreamObserver::default();
        for line in stdout.lines() {
            retained.observe_line(line, self.clock.now());
        }
        if retained
            .terminal
            .as_ref()
            .is_some_and(|t| t.raw_line == terminal_raw_line)
        {
            return stdout;
        }
        warn!(
            profile = %self.profile_id,
            "cubic-cli stdout exceeded 10 MiB cap; returning observed review.started and review.completed frames"
        );
        let mut out = String::new();
        if let Some(started) = started_line {
            out.push_str(started);
            out.push('\n');
        }
        out.push_str(terminal_raw_line);
        out.push('\n');
        out
    }

    fn classify_json(&self, outcome: SubprocessOutcome) -> LocalOutcome {
        classify_subprocess_outcome(outcome, |exited| {
            let now = self.clock.now();
            let trimmed = exited.stdout.trim();
            if let Ok(serde_json::Value::Object(map)) =
                serde_json::from_str::<serde_json::Value>(trimmed)
            {
                let error_messages = extract_error_value_messages(map.get("error"));
                let outcome_str = map
                    .get("outcome")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim);
                let has_error_field = map
                    .get("error")
                    .is_some_and(|v| !v.is_null() && !is_blank_json_string(v));

                if has_error_field || matches!(outcome_str, Some("failed" | "error")) {
                    return classify_failure(
                        &error_messages,
                        &exited.stderr,
                        exited.code,
                        exited.stdout,
                        exited.stdout_truncated,
                        exited.stderr_truncated,
                        exited.duration_ms,
                        now,
                        if exited.code == 0 {
                            "cubic-cli emitted a JSON error payload".to_owned()
                        } else {
                            format!("cubic-cli exited with status {}", exited.code)
                        },
                    );
                }

                // Verified live: `cubic review --json` omits `"outcome"` and
                // always includes `"issues": [...]` (even on errors, checked
                // above). Require a non-empty `issues` array on exit 1 when
                // `"outcome"` is omitted so `{"issues": []}` with exit 1 fails
                // closed instead of swallowing an error.
                let issues = map.get("issues").and_then(serde_json::Value::as_array);
                let valid_outcome = match outcome_str {
                    None => exited.code == 0 || issues.is_some_and(|arr| !arr.is_empty()),
                    Some("clean") => exited.code == 0,
                    Some("issues") => matches!(exited.code, 0 | 1),
                    Some(_) => false,
                };
                if valid_outcome && matches!(exited.code, 0 | 1) && issues.is_some() {
                    return LocalOutcome::Completed {
                        exit_code: exited.code,
                        stdout: exited.stdout,
                        stderr: exited.stderr,
                        duration_ms: exited.duration_ms,
                        reused: false,
                        review_skipped: false,
                    };
                }

                return classify_failure(
                    &[],
                    &exited.stderr,
                    exited.code,
                    exited.stdout,
                    exited.stdout_truncated,
                    exited.stderr_truncated,
                    exited.duration_ms,
                    now,
                    if exited.code == 0 {
                        "cubic-cli emitted a JSON payload missing an `issues` array".to_owned()
                    } else {
                        format!("cubic-cli exited with status {}", exited.code)
                    },
                );
            }

            if exited.code == 0 {
                let reason = if exited.stdout_truncated {
                    "cubic-cli JSON stdout was truncated at the 10 MiB cap; use `--output-format stream-json` for large reviews"
                        .to_owned()
                } else {
                    "cubic-cli exited 0 without emitting valid JSON output".to_owned()
                };
                return LocalOutcome::FailedTransient {
                    reason,
                    partial_stdout: non_empty(exited.stdout),
                    partial_stdout_truncated: exited.stdout_truncated,
                    stderr: non_empty(exited.stderr),
                    stderr_truncated: exited.stderr_truncated,
                };
            }

            // WHY: Never scan invalid or truncated `--json` `stdout` (which may
            // be 10 MiB of truncated review findings) with unanchored failure
            // templates — classify `stderr` only.
            classify_failure(
                &[],
                &exited.stderr,
                exited.code,
                exited.stdout,
                exited.stdout_truncated,
                exited.stderr_truncated,
                exited.duration_ms,
                now,
                format!("cubic-cli exited with status {}", exited.code),
            )
        })
    }

    fn classify_plain_text(&self, outcome: SubprocessOutcome) -> LocalOutcome {
        classify_subprocess_outcome(outcome, |exited| {
            if exited.code == 0 {
                return LocalOutcome::Completed {
                    exit_code: 0,
                    stdout: exited.stdout,
                    stderr: exited.stderr,
                    duration_ms: exited.duration_ms,
                    reused: false,
                    review_skipped: false,
                };
            }
            let now = self.clock.now();
            if let Some(outcome) = classify_non_transient_failure(
                &[],
                &exited.stderr,
                exited.code,
                &exited.stdout,
                exited.duration_ms,
                now,
            ) {
                return outcome;
            }
            // WHY: Plain-text `cubic review` exits `1` on normal review
            // findings, so scanning full `stdout` unanchored would turn review
            // prose into false 31-day billing lockouts or `review_skipped`.
            // Only classify an explicit prefixed CLI error line (`Error: ...`)
            // on the first non-empty stdout line when stdout was not truncated.
            if !exited.stdout_truncated
                && let Some(first_line) = exited.stdout.lines().find(|l| !l.trim().is_empty())
                && let Some(err_msg) = extract_prefixed_cli_error_line(first_line)
                && let Some(outcome) = classify_non_transient_failure(
                    &[err_msg],
                    "",
                    exited.code,
                    &exited.stdout,
                    exited.duration_ms,
                    now,
                )
            {
                return outcome;
            }
            LocalOutcome::FailedTransient {
                reason: format!("cubic-cli exited with status {}", exited.code),
                partial_stdout: non_empty(exited.stdout),
                partial_stdout_truncated: exited.stdout_truncated,
                stderr: non_empty(exited.stderr),
                stderr_truncated: exited.stderr_truncated,
            }
        })
    }
}

struct ExitedProcess {
    code: i32,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    duration_ms: u64,
}

fn classify_subprocess_outcome(
    outcome: SubprocessOutcome,
    on_exit: impl FnOnce(ExitedProcess) -> LocalOutcome,
) -> LocalOutcome {
    match outcome {
        SubprocessOutcome::TimedOut {
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            ..
        } => LocalOutcome::FailedTransient {
            reason: "cubic-cli timed out".to_owned(),
            partial_stdout: non_empty(stdout),
            partial_stdout_truncated: stdout_truncated,
            stderr: non_empty(stderr),
            stderr_truncated,
        },
        SubprocessOutcome::ConfigError { reason } => LocalOutcome::FailedConfig { reason },
        SubprocessOutcome::IoError { reason } => LocalOutcome::FailedTransient {
            reason,
            partial_stdout: None,
            partial_stdout_truncated: false,
            stderr: None,
            stderr_truncated: false,
        },
        SubprocessOutcome::Exited {
            exit_code: None,
            signal,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            ..
        } => LocalOutcome::FailedTransient {
            reason: format_signal_reason("cubic-cli", signal),
            partial_stdout: non_empty(stdout),
            partial_stdout_truncated: stdout_truncated,
            stderr: non_empty(stderr),
            stderr_truncated,
        },
        SubprocessOutcome::Exited {
            exit_code: Some(code),
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            duration_ms,
            ..
        } => on_exit(ExitedProcess {
            code,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
            duration_ms,
        }),
    }
}

#[async_trait]
impl LocalAdapter for CubicCliAdapter {
    fn profile_id(&self) -> &ProviderName {
        &self.profile_id
    }

    fn bucket(&self) -> &BucketId {
        &self.profile.bucket
    }

    async fn run(&self, rt: &LocalRuntime, timeout: Duration) -> LocalOutcome {
        let argv_info = scan_cubic_argv(&self.profile.argv);
        if argv_info.output_mode == CubicOutputMode::InvalidOrConflicting {
            return LocalOutcome::FailedConfig {
                reason: format!(
                    "cubic-cli profile `{}` has conflicting or unsupported output format flags (`--json`/`-j` cannot be combined with `--output-format`)",
                    self.profile_id
                ),
            };
        }

        if !rt.instructions.is_empty() && argv_info.has_prompt {
            return LocalOutcome::FailedConfig {
                reason: format!(
                    "cubic-cli profile `{}` already specifies `-p`/`--prompt` in `argv` and cannot be combined with `--instructions`",
                    self.profile_id
                ),
            };
        }

        let owned_plan;
        let plan = if let Some(ref precomputed) = rt.cubic_instructions {
            Some(precomputed)
        } else if !rt.instructions.is_empty() {
            match load_cubic_instructions(&rt.worktree_root, &rt.instructions) {
                Ok(p) => {
                    owned_plan = p;
                    owned_plan.as_ref()
                }
                Err(InlineInstructionsLoadError::SymlinkRefused { .. }) => {
                    return LocalOutcome::FailedConfig {
                        reason: "refused symlink while reading `--instructions` file".to_owned(),
                    };
                }
            }
        } else {
            None
        };

        let extra_args = match plan {
            Some(InlineInstructionsPlan::Forward(text)) => {
                // Single `--prompt=<TEXT>` arg avoids ambiguous leading-`-`
                // markdown bullets in yargs.
                vec![format!("--prompt={text}")]
            }
            Some(InlineInstructionsPlan::Omitted(reason)) => {
                warn!(
                    profile = %self.profile_id,
                    ?reason,
                    "omitting --instructions for cubic-cli"
                );
                Vec::new()
            }
            None => Vec::new(),
        };

        let spec = SubprocessSpec {
            argv: &self.profile.argv,
            extra_args: &extra_args,
            stdin_mode: StdinMode::None,
            max_stdin_bytes: 0,
            env_passthrough: &self.profile.env_passthrough,
            api_key_env: self.profile.api_key_env.as_deref(),
        };

        match argv_info.output_mode {
            CubicOutputMode::StreamJson => {
                let mut observer = StreamObserver::default();
                let clock = Arc::clone(&self.clock);
                let mut observe_line = |line: &[u8]| {
                    observer.bump_observed_seq();
                    if let Ok(text) = std::str::from_utf8(line) {
                        observer.observe_line(text, clock.now());
                    }
                };
                let outcome = run_subprocess_with_stdin_and_line_observer(
                    &spec,
                    rt,
                    timeout,
                    None,
                    &mut observe_line,
                )
                .await;
                self.classify_stream_json(outcome, observer.finish())
            }
            CubicOutputMode::Json => {
                let outcome = run_subprocess(&spec, rt, timeout).await;
                self.classify_json(outcome)
            }
            CubicOutputMode::Text => {
                warn!(
                    profile = %self.profile_id,
                    "cubic-cli profile argv omits `--output-format stream-json` and `--json`; falling back to fail-closed exit-code handling (exit 1 findings cannot be distinguished from failures without structured output)"
                );
                let outcome = run_subprocess(&spec, rt, timeout).await;
                self.classify_plain_text(outcome)
            }
            CubicOutputMode::InvalidOrConflicting => unreachable!("handled above"),
        }
    }
}

#[derive(Deserialize)]
struct CubicStreamEvent {
    #[serde(rename = "type")]
    kind: Option<serde_json::Value>,
    outcome: Option<serde_json::Value>,
    error: Option<serde_json::Value>,
    message: Option<serde_json::Value>,
    code: Option<serde_json::Value>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StreamTerminal {
    CompletedClean,
    CompletedIssues,
    UnknownCompleted,
    Failed { messages: Vec<String> },
}

#[derive(Debug, Clone)]
struct ObservedTerminal {
    event: StreamTerminal,
    raw_line: String,
    observed_seq: usize,
}

#[derive(Debug, Default)]
struct ObservedStream {
    started_line: Option<String>,
    terminal: Option<ObservedTerminal>,
}

#[derive(Default)]
struct StreamObserver {
    observed_seq: usize,
    started_line: Option<String>,
    terminal: Option<ObservedTerminal>,
}

impl StreamObserver {
    fn bump_observed_seq(&mut self) {
        self.observed_seq = self.observed_seq.saturating_add(1);
    }

    fn observe_line(&mut self, line: &str, now: DateTime<Utc>) {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.starts_with('{') {
            return;
        }
        let Ok(event) = serde_json::from_str::<CubicStreamEvent>(trimmed) else {
            return;
        };
        let Some(kind) = event.kind.as_ref().and_then(serde_json::Value::as_str) else {
            return;
        };
        match kind {
            "review.started" if self.started_line.is_none() => {
                self.started_line = Some(trimmed.to_owned());
            }
            "review.completed" => {
                let parsed = match event
                    .outcome
                    .as_ref()
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                {
                    Some("clean") => StreamTerminal::CompletedClean,
                    Some("issues") => StreamTerminal::CompletedIssues,
                    Some("failed" | "error") => StreamTerminal::Failed {
                        messages: extract_stream_error_messages(&event),
                    },
                    _ => StreamTerminal::UnknownCompleted,
                };
                self.record_terminal(parsed, trimmed, now);
            }
            "review.failed" => {
                let parsed = StreamTerminal::Failed {
                    messages: extract_stream_error_messages(&event),
                };
                self.record_terminal(parsed, trimmed, now);
            }
            _ => {}
        }
    }

    fn record_terminal(&mut self, next: StreamTerminal, raw_line: &str, now: DateTime<Utc>) {
        let preserve_existing = match (self.terminal.as_ref().map(|t| &t.event), &next) {
            // Never let a `Completed*` or `UnknownCompleted` mask `Failed`,
            // and never let `Completed*` mask `UnknownCompleted`.
            (
                Some(StreamTerminal::Failed { .. } | StreamTerminal::UnknownCompleted),
                StreamTerminal::CompletedClean | StreamTerminal::CompletedIssues,
            )
            | (Some(StreamTerminal::Failed { .. }), StreamTerminal::UnknownCompleted) => true,
            // Among multiple `Failed` events, keep the highest-severity classification
            // (BillingCycle > RollingWindow+retry_after > RollingWindow > FailedConfig > EmptyDiff > Transient).
            (
                Some(StreamTerminal::Failed { messages: prev }),
                StreamTerminal::Failed { messages: cur },
            ) => failure_priority_rank(prev, now) > failure_priority_rank(cur, now),
            _ => false,
        };
        if !preserve_existing {
            self.terminal = Some(ObservedTerminal {
                event: next,
                raw_line: raw_line.to_owned(),
                observed_seq: self.observed_seq,
            });
        }
    }

    fn finish(self) -> ObservedStream {
        ObservedStream {
            started_line: self.started_line,
            terminal: self.terminal,
        }
    }
}

fn is_blank_json_string(value: &serde_json::Value) -> bool {
    value.as_str().is_some_and(|s| s.trim().is_empty())
}

fn extract_error_value_messages(error: Option<&serde_json::Value>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(val) = error else {
        return out;
    };
    match val {
        serde_json::Value::String(s) if !s.trim().is_empty() => {
            out.push(s.clone());
        }
        serde_json::Value::Object(map) => {
            for key in ["code", "type", "message", "reason", "detail"] {
                if let Some(s) = map.get(key).and_then(serde_json::Value::as_str)
                    && !s.trim().is_empty()
                {
                    out.push(s.to_owned());
                }
            }
        }
        _ => {}
    }
    out
}

fn extract_stream_error_messages(event: &CubicStreamEvent) -> Vec<String> {
    let mut out = extract_error_value_messages(event.error.as_ref());
    if let Some(code) = event.code.as_ref().and_then(serde_json::Value::as_str)
        && !code.trim().is_empty()
    {
        out.push(code.to_owned());
    }
    if let Some(msg) = event.message.as_ref().and_then(serde_json::Value::as_str)
        && !msg.trim().is_empty()
    {
        out.push(msg.to_owned());
    }
    out
}

/// Extracts the error message from an explicit CLI error line (e.g.
/// `Error: No uncommitted changes to review.`), stripping ANSI/control bytes
/// first. Returns `None` for ordinary review prose so plain-text findings never
/// trigger false rate-limit, billing, or skip classifications.
fn extract_prefixed_cli_error_line(line: &str) -> Option<String> {
    let cleaned = strip_terminal_and_control(line);
    let trimmed = cleaned.trim();
    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["error:", "err:", "fatal:"] {
        if lower.starts_with(prefix) {
            let rest = trimmed[prefix.len()..].trim();
            if !rest.is_empty() {
                return Some(rest.to_owned());
            }
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailureClass {
    RollingRateLimit { retry_after: Option<Duration> },
    ConfigOrAuth,
    BillingExhausted,
    EmptyDiff,
    Transient,
}

fn classify_failure_text(messages: &[String], stderr: &str, now: DateTime<Utc>) -> FailureClass {
    let mut cleaned_parts = Vec::with_capacity(messages.len() + 1);
    for msg in messages {
        let cleaned = strip_terminal_and_control(msg);
        if !cleaned.trim().is_empty() {
            cleaned_parts.push(cleaned);
        }
    }
    let cleaned_stderr = strip_terminal_and_control(stderr);
    if !cleaned_stderr.trim().is_empty() {
        cleaned_parts.push(cleaned_stderr);
    }
    let combined = cleaned_parts.join("\n");
    let lower = combined.to_ascii_lowercase();

    if matches_billing_exhausted(&lower) {
        return FailureClass::BillingExhausted;
    }
    if matches_rolling_rate_limit(&lower) {
        let retry_after = parse_retry_after(&combined, now);
        return FailureClass::RollingRateLimit { retry_after };
    }
    if matches_config_or_auth_error(&lower) {
        return FailureClass::ConfigOrAuth;
    }
    if matches_empty_diff(&lower) {
        return FailureClass::EmptyDiff;
    }
    FailureClass::Transient
}

fn failure_priority_rank(messages: &[String], now: DateTime<Utc>) -> u8 {
    match classify_failure_text(messages, "", now) {
        FailureClass::BillingExhausted => 5,
        FailureClass::RollingRateLimit {
            retry_after: Some(_),
        } => 4,
        FailureClass::RollingRateLimit { retry_after: None } => 3,
        FailureClass::ConfigOrAuth => 2,
        FailureClass::EmptyDiff => 1,
        FailureClass::Transient => 0,
    }
}

fn classify_non_transient_failure(
    messages: &[String],
    stderr: &str,
    exit_code: i32,
    stdout: &str,
    duration_ms: u64,
    now: DateTime<Utc>,
) -> Option<LocalOutcome> {
    match classify_failure_text(messages, stderr, now) {
        FailureClass::BillingExhausted => Some(LocalOutcome::RateLimited {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: "cubic-cli credits or monthly quota exhausted".to_owned(),
        }),
        FailureClass::RollingRateLimit { retry_after } => Some(LocalOutcome::RateLimited {
            retry_after,
            scope: LimitScope::RollingWindow,
            reason: "cubic-cli rate limited".to_owned(),
        }),
        FailureClass::ConfigOrAuth => Some(LocalOutcome::FailedConfig {
            reason: "cubic-cli authentication, provider, or repository configuration error"
                .to_owned(),
        }),
        FailureClass::EmptyDiff => Some(LocalOutcome::Completed {
            exit_code,
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
            duration_ms,
            reused: false,
            review_skipped: true,
        }),
        FailureClass::Transient => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_failure(
    messages: &[String],
    stderr: &str,
    exit_code: i32,
    stdout: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    duration_ms: u64,
    now: DateTime<Utc>,
    transient_reason: String,
) -> LocalOutcome {
    if let Some(outcome) =
        classify_non_transient_failure(messages, stderr, exit_code, &stdout, duration_ms, now)
    {
        return outcome;
    }
    LocalOutcome::FailedTransient {
        reason: transient_reason,
        partial_stdout: non_empty(stdout),
        partial_stdout_truncated: stdout_truncated,
        stderr: non_empty(stderr.to_owned()),
        stderr_truncated,
    }
}

/// Verified live (`cubic` v1.14.2): `"No uncommitted changes to review."`
/// (additional variants provisional/`UNVERIFIED`).
fn matches_empty_diff(lower: &str) -> bool {
    const TEMPLATES: &[&str] = &[
        "no uncommitted changes to review",
        "no changes to review",
        "nothing to review",
    ];
    TEMPLATES.iter().any(|tpl| lower.contains(tpl))
}

/// Provisional / `UNVERIFIED` rolling rate-limit templates (avoiding bare
/// `"429"` and keeping trial/generic quota phrases on `RollingWindow` to
/// prevent 31-day `BillingCycle` lockouts, matching `src/pr/cubic.rs`).
fn matches_rolling_rate_limit(lower: &str) -> bool {
    const TEMPLATES: &[&str] = &[
        "rate limit exceeded",
        "rate limit reached",
        "rate limited",
        "rate_limit_exceeded",
        "rate_limited",
        "too many requests",
        "too_many_requests",
        "http 429",
        "status 429",
        "429 too many requests",
        "daily review limit",
        "daily limit reached",
        "quota exceeded",
        "quota_exceeded",
        "usage limit reached",
        "usage limit exceeded",
        "trial's review limit",
        "trial review limit",
    ];
    TEMPLATES.iter().any(|tpl| lower.contains(tpl))
}

/// Narrowly scoped provisional / `UNVERIFIED` billing-cycle templates. Only
/// unambiguous monthly or credit-exhaustion signals map to `BillingCycle`
/// (`retry_after: None` locks the bucket until `reset_day`).
fn matches_billing_exhausted(lower: &str) -> bool {
    const TEMPLATES: &[&str] = &[
        "monthly review limit reached",
        "monthly limit reached",
        "monthly limit exceeded",
        "billing cycle limit",
        "billing limit reached",
        "billing limit exceeded",
        "insufficient credits",
        "credits exhausted",
        "credits_exhausted",
        "out of credits",
    ];
    TEMPLATES.iter().any(|tpl| lower.contains(tpl))
}

/// Auth/provider/repository configuration error templates.
/// Verified live (`cubic` v1.14.2): `"No AI provider is configured. Set CUBIC_API_KEY, or run `cubic auth login`..."`.
/// Remaining templates provisional / `UNVERIFIED`.
fn matches_config_or_auth_error(lower: &str) -> bool {
    const TEMPLATES: &[&str] = &[
        "no ai provider is configured",
        "cubic auth login",
        "not authenticated",
        "authentication required",
        "not logged in",
        "login required",
        "unauthenticated",
        "invalid api key",
        "api key invalid",
        "api key is invalid",
        "api key expired",
        "api key revoked",
        "unauthorized",
        "not a git repository",
        "not inside a git repository",
        "could not find base branch",
        "invalid base branch",
    ];
    TEMPLATES.iter().any(|tpl| lower.contains(tpl))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;
    use crate::local::instructions::InlineInstructionsOmitReason;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn argv_scanner_handles_output_modes_conflicts_and_prompt_flags() {
        assert_eq!(
            scan_cubic_argv(&argv(&[
                "cubic",
                "review",
                "--base",
                "{base}",
                "--output-format",
                "stream-json"
            ])),
            CubicArgvInfo {
                output_mode: CubicOutputMode::StreamJson,
                has_prompt: false,
            }
        );
        assert!(is_stream_json_argv(&argv(&[
            "cubic",
            "review",
            "--output-format=stream-json"
        ])));
        assert_eq!(
            scan_cubic_argv(&argv(&["cubic", "review", "--json"])).output_mode,
            CubicOutputMode::Json
        );
        assert_eq!(
            scan_cubic_argv(&argv(&["cubic", "review", "-j"])).output_mode,
            CubicOutputMode::Json
        );
        assert_eq!(
            scan_cubic_argv(&argv(&["cubic", "review", "--output-format=json"])).output_mode,
            CubicOutputMode::Json
        );
        assert_eq!(
            scan_cubic_argv(&argv(&["cubic", "review", "--output-format", "text"])).output_mode,
            CubicOutputMode::Text
        );
        assert_eq!(
            scan_cubic_argv(&argv(&["cubic", "review", "--base", "main"])).output_mode,
            CubicOutputMode::Text
        );

        // Combining --json/-j with --output-format is rejected (cubic v1.14.2 exits 1 silently).
        assert_eq!(
            scan_cubic_argv(&argv(&[
                "cubic",
                "review",
                "--json",
                "--output-format",
                "stream-json"
            ]))
            .output_mode,
            CubicOutputMode::InvalidOrConflicting
        );
        assert_eq!(
            scan_cubic_argv(&argv(&[
                "cubic",
                "review",
                "--output-format=stream-json",
                "-j"
            ]))
            .output_mode,
            CubicOutputMode::InvalidOrConflicting
        );
        assert_eq!(
            scan_cubic_argv(&argv(&["cubic", "review", "--output-format", "xml"])).output_mode,
            CubicOutputMode::InvalidOrConflicting
        );
        assert_eq!(
            scan_cubic_argv(&argv(&["cubic", "review", "--output-format"])).output_mode,
            CubicOutputMode::InvalidOrConflicting
        );

        // Option values must not be misclassified as flags.
        assert_eq!(
            scan_cubic_argv(&argv(&["cubic", "review", "--base", "--json"])),
            CubicArgvInfo {
                output_mode: CubicOutputMode::Text,
                has_prompt: false,
            }
        );
        assert!(!has_prompt_flag(&argv(&["cubic", "review", "-bprod"])));
        assert!(!has_prompt_flag(&argv(&["cubic", "review", "-cdeadbeefp"])));
        assert!(!has_prompt_flag(&argv(&[
            "cubic", "review", "--", "--prompt", "foo"
        ])));

        // Prompt flag variants (long, equals, short, attached, bundled with -j).
        for case in [
            argv(&["cubic", "review", "--prompt", "focus on auth"]),
            argv(&["cubic", "review", "--prompt=focus on auth"]),
            argv(&["cubic", "review", "-p", "focus on auth"]),
            argv(&["cubic", "review", "-p=focus"]),
            argv(&["cubic", "review", "-pfocus"]),
            argv(&["cubic", "review", "-jp", "focus"]),
        ] {
            assert!(has_prompt_flag(&case), "expected prompt flag in {case:?}");
        }
        assert_eq!(
            scan_cubic_argv(&argv(&["cubic", "review", "-jp", "focus"])),
            CubicArgvInfo {
                output_mode: CubicOutputMode::Json,
                has_prompt: true,
            }
        );
    }

    #[test]
    fn strip_progress_lines_drops_item_and_heartbeat_preserving_review_events_and_endings() {
        let input = concat!(
            "{\"type\":\"review.started\",\"schema_version\":1}\n",
            "{\"type\":\"item.started\",\"id\":1,\"tool\":\"read\"}\r\n",
            "{\"type\":\"review.heartbeat\",\"elapsed_ms\":47364}\n",
            "{\"type\":\"heartbeat\"}\n",
            "{\"type\":\"item.completed\",\"id\":1}\n",
            "{\"type\":\"review.completed\",\"outcome\":\"issues\",\"issues\":[{\"priority\":\"P1\"}]}"
        );
        let expected = concat!(
            "{\"type\":\"review.started\",\"schema_version\":1}\n",
            "{\"type\":\"review.completed\",\"outcome\":\"issues\",\"issues\":[{\"priority\":\"P1\"}]}"
        );
        assert_eq!(strip_progress_lines(input), expected);
    }

    #[test]
    fn cubic_instructions_loader_enforces_24kib_utf8_cap_and_redaction() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        let sentinel = "SECRET_CUBIC_PROMPT_SENTINEL_XYZ";

        fs::write(repo.join("ok.md"), "a".repeat(MAX_CUBIC_PROMPT_BYTES)).unwrap();
        assert!(matches!(
            load_cubic_instructions(repo, &["ok.md".to_owned()])
                .unwrap()
                .unwrap(),
            InlineInstructionsPlan::Forward(ref s) if s.len() == MAX_CUBIC_PROMPT_BYTES
        ));

        fs::write(repo.join("over.md"), "a".repeat(MAX_CUBIC_PROMPT_BYTES + 1)).unwrap();
        assert_eq!(
            load_cubic_instructions(repo, &["over.md".to_owned()])
                .unwrap()
                .unwrap(),
            InlineInstructionsPlan::Omitted(InlineInstructionsOmitReason::TooLong {
                measured: Some(MAX_CUBIC_PROMPT_BYTES + 1)
            })
        );

        let desc = InlineInstructionsOmitReason::TooLong {
            measured: Some(MAX_CUBIC_PROMPT_BYTES + 1),
        }
        .describe(CUBIC_INSTRUCTIONS_SPEC);
        assert!(desc.contains("24576-byte limit"));
        assert!(desc.contains("24577 UTF-8 bytes"));

        let plan = InlineInstructionsPlan::Forward(sentinel.to_owned());
        let dbg = format!("{plan:?}");
        assert!(!dbg.contains(sentinel));
        assert!(dbg.contains("REDACTED"));
    }
}
