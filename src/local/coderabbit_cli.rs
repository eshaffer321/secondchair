//! Structured `coderabbit review --agent` NDJSON local adapter.
//!
//! Parses NDJSON events from `stdout` per `docs/design/04-adapters-cli-and-actions.md`:
//! - `type: "heartbeat"` is ignored (liveness).
//! - `type: "complete"`, `status: "review_completed"` → [`LocalOutcome::Completed`]
//!   with `reused` forwarded and `review_skipped: false`.
//! - `type: "complete"`, `status: "review_skipped"` → [`LocalOutcome::Completed`]
//!   with `reused: false` and `review_skipped: true`.
//! - `type: "action_required"` (`status: "awaiting_confirmation"` for paid
//!   credits) → [`LocalOutcome::RateLimited`] with
//!   [`LimitScope::RollingWindow`] and [`PAID_CREDITS_CONFIRMATION_REASON`].
//!   Paid credits are never auto-authorized.
//! - Exit `2` (severity `--gate`) → [`LocalOutcome::GateFailed`] (counts as
//!   completed; does not cascade).
//! - Exit `1` (or other non-zero) or `type: "error"` (or `type: "complete"`
//!   with `status: "error" | "failed"`): when `errorType` is present as a
//!   non-blank string, `"rate_limit"` (ASCII case-insensitive) maps to
//!   [`LocalOutcome::RateLimited`] with [`LimitScope::RollingWindow`] and
//!   `metadata.waitTime` parsed via [`crate::duration::parse_human_duration`];
//!   any other explicit `errorType` maps to [`LocalOutcome::FailedTransient`]
//!   preserving `partial_stdout`. When `errorType` is absent/blank/non-string,
//!   error fields and `stderr` are checked against anchored rate-limit
//!   templates (ignoring `metadata.waitTime` for [`LimitScope::BillingCycle`]).
//! - If `argv` omits `--agent`, logs a `tracing::warn!` and falls back to
//!   exit-code handling (`0` = `Completed`, `2` = `GateFailed`, non-zero =
//!   anchored `RateLimited` or `FailedTransient`).

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use tracing::warn;

use crate::config::detect::CODERABBIT_CONFIG_PATH;
use crate::config::{CodeRabbitCliProfile, StdinMode};
use crate::duration::parse_human_duration;
use crate::local::subprocess::{
    SubprocessOutcome, SubprocessSpec, argv_option_end, format_signal_reason, non_empty,
    run_subprocess,
};
use crate::local::{LocalAdapter, LocalOutcome, LocalRuntime};
use crate::types::{BucketId, LimitScope, ProviderName};

/// Canonical static [`LocalOutcome::RateLimited`] reason emitted when
/// `coderabbit-cli` requests confirmation to spend paid credits.
///
/// Mapped by [`crate::local::run_local`] to
/// [`crate::local::state::CooldownReason::PaidCreditsConfirmationRequired`].
pub const PAID_CREDITS_CONFIRMATION_REASON: &str = "paid_credits_confirmation_required";

const BILLING_CYCLE_TEMPLATES: &[&str] = &[
    "monthly limit reached",
    "monthly limit exceeded",
    "billing cycle limit",
    "billing limit reached",
    "billing limit exceeded",
    "credits exhausted",
    "credits_exhausted",
    "credit limit reached",
    "credit limit exceeded",
    "free plan limit reached",
    "plan limit reached",
    "plan limit exceeded",
];

const ROLLING_RATE_LIMIT_TEMPLATES: &[&str] = &[
    "review rate limited",
    "rate limit exceeded",
    "rate limit reached",
    "rate limited",
    "rate_limit_exceeded",
    "rate_limited",
    "too many requests",
    "too_many_requests",
    "http 429",
    "429 too many requests",
    "quota exceeded",
    "quota_exceeded",
    "quota limit reached",
    "usage limit reached",
    "usage limit exceeded",
];

/// Local adapter wrapping the CodeRabbit CLI (`coderabbit review --agent`).
///
/// [`Debug`] delegates to [`CodeRabbitCliProfile`], which redacts `argv`,
/// `api_key_env`, and `env_passthrough`.
#[derive(Debug, Clone)]
pub struct CodeRabbitCliAdapter {
    profile_id: ProviderName,
    profile: CodeRabbitCliProfile,
}

impl CodeRabbitCliAdapter {
    /// Creates a new [`CodeRabbitCliAdapter`] for `profile_id` and `profile`.
    #[must_use]
    pub const fn new(profile_id: ProviderName, profile: CodeRabbitCliProfile) -> Self {
        Self {
            profile_id,
            profile,
        }
    }

    fn classify(&self, agent_mode: bool, outcome: SubprocessOutcome) -> LocalOutcome {
        match outcome {
            SubprocessOutcome::TimedOut {
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                ..
            } => LocalOutcome::FailedTransient {
                reason: "coderabbit-cli timed out".to_owned(),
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
                reason: format_signal_reason("coderabbit-cli", signal),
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
            } => {
                if agent_mode {
                    self.classify_agent(
                        code,
                        stdout,
                        stderr,
                        stdout_truncated,
                        stderr_truncated,
                        duration_ms,
                    )
                } else {
                    classify_plain_exit(
                        code,
                        stdout,
                        stderr,
                        stdout_truncated,
                        stderr_truncated,
                        duration_ms,
                    )
                }
            }
        }
    }

    fn classify_agent(
        &self,
        exit_code: i32,
        stdout: String,
        stderr: String,
        stdout_truncated: bool,
        stderr_truncated: bool,
        duration_ms: u64,
    ) -> LocalOutcome {
        let terminal = parse_ndjson_terminal(&stdout);

        match terminal {
            Some(TerminalEvent::ActionRequiredPaidCredits) => {
                return LocalOutcome::RateLimited {
                    retry_after: None,
                    scope: LimitScope::RollingWindow,
                    reason: PAID_CREDITS_CONFIRMATION_REASON.to_owned(),
                };
            }
            Some(TerminalEvent::ActionRequiredOther) => {
                return LocalOutcome::FailedConfig {
                    reason: "coderabbit-cli requires interactive user action".to_owned(),
                };
            }
            Some(TerminalEvent::Error {
                error_type,
                messages,
                wait_time,
            }) => {
                match error_type.as_deref() {
                    Some(et) => {
                        if et.eq_ignore_ascii_case("rate_limit") {
                            return rate_limited_outcome(LimitScope::RollingWindow, wait_time);
                        }
                    }
                    None => {
                        if let Some(scope) = match_rate_limit_in_error(&messages, &stderr) {
                            let retry_after = if scope == LimitScope::BillingCycle {
                                None
                            } else {
                                wait_time
                            };
                            return rate_limited_outcome(scope, retry_after);
                        }
                    }
                }
                let reason = if exit_code == 0 {
                    "coderabbit-cli emitted an error event".to_owned()
                } else {
                    format!("coderabbit-cli exited with status {exit_code}")
                };
                return LocalOutcome::FailedTransient {
                    reason,
                    partial_stdout: non_empty(stdout),
                    partial_stdout_truncated: stdout_truncated,
                    stderr: non_empty(stderr),
                    stderr_truncated,
                };
            }
            Some(TerminalEvent::UnknownCompleteStatus) => {
                if exit_code != 0
                    && exit_code != 2
                    && let Some(scope) = match_rate_limit_lines(&stderr)
                {
                    return rate_limited_outcome(scope, None);
                }
                return LocalOutcome::FailedTransient {
                    reason: "coderabbit-cli emitted an unrecognized or missing complete status"
                        .to_owned(),
                    partial_stdout: non_empty(stdout),
                    partial_stdout_truncated: stdout_truncated,
                    stderr: non_empty(stderr),
                    stderr_truncated,
                };
            }
            Some(TerminalEvent::Completed { .. }) | None => {}
        }

        if exit_code == 2 {
            return LocalOutcome::GateFailed {
                exit_code: 2,
                stdout,
                stderr,
                duration_ms,
            };
        }

        if exit_code == 0 {
            if let Some(TerminalEvent::Completed {
                reused,
                review_skipped,
            }) = terminal
            {
                return LocalOutcome::Completed {
                    exit_code: 0,
                    stdout,
                    stderr,
                    duration_ms,
                    reused,
                    review_skipped,
                };
            }
            if stdout_truncated {
                warn!(
                    profile = %self.profile_id,
                    "coderabbit-cli stdout was truncated at the 10 MiB cap before a terminal NDJSON event was observed; treating exit 0 as completed"
                );
                return LocalOutcome::Completed {
                    exit_code: 0,
                    stdout,
                    stderr,
                    duration_ms,
                    reused: false,
                    review_skipped: false,
                };
            }
            return LocalOutcome::FailedTransient {
                reason: "coderabbit-cli exited 0 without emitting a terminal NDJSON event"
                    .to_owned(),
                partial_stdout: non_empty(stdout),
                partial_stdout_truncated: stdout_truncated,
                stderr: non_empty(stderr),
                stderr_truncated,
            };
        }

        if let Some(scope) = match_rate_limit_lines(&stderr) {
            return rate_limited_outcome(scope, None);
        }

        LocalOutcome::FailedTransient {
            reason: format!("coderabbit-cli exited with status {exit_code}"),
            partial_stdout: non_empty(stdout),
            partial_stdout_truncated: stdout_truncated,
            stderr: non_empty(stderr),
            stderr_truncated,
        }
    }
}

#[async_trait]
impl LocalAdapter for CodeRabbitCliAdapter {
    fn profile_id(&self) -> &ProviderName {
        &self.profile_id
    }

    fn bucket(&self) -> &BucketId {
        &self.profile.bucket
    }

    async fn run(&self, rt: &LocalRuntime, timeout: Duration) -> LocalOutcome {
        let agent_mode = has_agent_flag(&self.profile.argv);
        if !agent_mode {
            warn!(
                profile = %self.profile_id,
                "coderabbit-cli profile argv omits `--agent`; falling back to exit-code handling"
            );
        }

        let extra_args = match build_extra_args(&self.profile_id, &self.profile.argv, rt) {
            Ok(args) => args,
            Err(reason) => return LocalOutcome::FailedConfig { reason },
        };
        let spec = SubprocessSpec {
            argv: &self.profile.argv,
            extra_args: &extra_args,
            stdin_mode: StdinMode::None,
            max_stdin_bytes: 0,
            env_passthrough: &self.profile.env_passthrough,
            api_key_env: self.profile.api_key_env.as_deref(),
        };
        let outcome = run_subprocess(&spec, rt, timeout).await;
        self.classify(agent_mode, outcome)
    }
}

fn has_flag_before_double_dash(argv: &[String], flag: &str) -> bool {
    let end = argv_option_end(argv);
    argv.get(1..end)
        .unwrap_or(&[])
        .iter()
        .any(|arg| arg == flag)
}

fn has_agent_flag(argv: &[String]) -> bool {
    has_flag_before_double_dash(argv, "--agent")
}

/// Returns `true` if `argv[1..]` specifies `-c`, `-c=...`, `-c<VALUE>`,
/// `--config`, or `--config=...` before the first `"--"`.
pub(crate) fn has_config_flag(argv: &[String]) -> bool {
    let end = argv_option_end(argv);
    argv.get(1..end).unwrap_or(&[]).iter().any(|arg| {
        arg == "-c"
            || arg == "--config"
            || arg.starts_with("--config=")
            || (arg.starts_with("-c") && arg.len() > 2)
    })
}

fn build_extra_args(
    profile_id: &ProviderName,
    argv: &[String],
    rt: &LocalRuntime,
) -> Result<Vec<String>, String> {
    let mut extra = Vec::new();
    if rt.fresh && !has_flag_before_double_dash(argv, "--fresh") {
        extra.push("--fresh".to_owned());
    }
    if !rt.instructions.is_empty() {
        if has_config_flag(argv) {
            return Err(format!(
                "coderabbit-cli profile `{profile_id}` already specifies `-c`/`--config` in `argv` and cannot be combined with `--instructions`"
            ));
        }
        extra.push("-c".to_owned());
        if rt.prepend_coderabbit_yaml {
            extra.push(CODERABBIT_CONFIG_PATH.to_owned());
            extra.extend(
                rt.instructions
                    .iter()
                    .filter(|p| p.as_str() != CODERABBIT_CONFIG_PATH)
                    .cloned(),
            );
        } else {
            extra.extend(rt.instructions.iter().cloned());
        }
    }
    Ok(extra)
}

fn classify_plain_exit(
    exit_code: i32,
    stdout: String,
    stderr: String,
    stdout_truncated: bool,
    stderr_truncated: bool,
    duration_ms: u64,
) -> LocalOutcome {
    match exit_code {
        0 => LocalOutcome::Completed {
            exit_code: 0,
            stdout,
            stderr,
            duration_ms,
            reused: false,
            review_skipped: false,
        },
        2 => LocalOutcome::GateFailed {
            exit_code: 2,
            stdout,
            stderr,
            duration_ms,
        },
        code => {
            let scope = match_rate_limit_lines(&stderr).or_else(|| {
                stdout
                    .lines()
                    .find(|line| !line.trim().is_empty())
                    .and_then(match_rate_limit_line)
            });
            if let Some(scope) = scope {
                rate_limited_outcome(scope, None)
            } else {
                LocalOutcome::FailedTransient {
                    reason: format!("coderabbit-cli exited with status {code}"),
                    partial_stdout: non_empty(stdout),
                    partial_stdout_truncated: stdout_truncated,
                    stderr: non_empty(stderr),
                    stderr_truncated,
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct NdjsonEvent {
    #[serde(rename = "type")]
    kind: Option<String>,
    status: Option<String>,
    reused: Option<bool>,
    reason: Option<String>,
    message: Option<String>,
    code: Option<String>,
    #[serde(rename = "errorType")]
    error_type: Option<serde_json::Value>,
    error: Option<serde_json::Value>,
    metadata: Option<serde_json::Value>,
}

enum TerminalEvent {
    Completed {
        reused: bool,
        review_skipped: bool,
    },
    UnknownCompleteStatus,
    ActionRequiredPaidCredits,
    ActionRequiredOther,
    Error {
        error_type: Option<String>,
        messages: Vec<String>,
        wait_time: Option<Duration>,
    },
}

fn parse_ndjson_event(line: &str) -> Option<NdjsonEvent> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return None;
    }
    serde_json::from_str::<NdjsonEvent>(trimmed).ok()
}

/// Returns `true` if `line` (ignoring surrounding whitespace) is a valid
/// `coderabbit-cli` NDJSON event object with `"type": "heartbeat"`.
pub(crate) fn is_heartbeat_line(line: &str) -> bool {
    parse_ndjson_event(line)
        .and_then(|event| event.kind)
        .as_deref()
        == Some("heartbeat")
}

/// Removes valid `coderabbit-cli` `"type": "heartbeat"` NDJSON lines from
/// `stdout`, preserving every other segment and its exact line ending (`\n`,
/// `\r\n`, or absent trailing newline) byte-for-byte.
pub(crate) fn strip_heartbeat_lines(stdout: &str) -> String {
    let mut out = String::with_capacity(stdout.len());
    for segment in stdout.split_inclusive('\n') {
        if !is_heartbeat_line(segment) {
            out.push_str(segment);
        }
    }
    out
}

fn parse_ndjson_terminal(stdout: &str) -> Option<TerminalEvent> {
    let mut terminal: Option<TerminalEvent> = None;
    for line in stdout.lines() {
        let Some(event) = parse_ndjson_event(line) else {
            continue;
        };
        let Some(kind) = event.kind.as_deref() else {
            continue;
        };
        let parsed = match kind {
            "heartbeat" => continue,
            "complete" => match event.status.as_deref() {
                Some("review_completed") => TerminalEvent::Completed {
                    reused: event.reused.unwrap_or(false),
                    review_skipped: false,
                },
                Some("review_skipped") => TerminalEvent::Completed {
                    reused: false,
                    review_skipped: true,
                },
                Some("error" | "failed") => parse_error_event(&event),
                _ => TerminalEvent::UnknownCompleteStatus,
            },
            "action_required" => match event.status.as_deref() {
                None | Some("awaiting_confirmation") => TerminalEvent::ActionRequiredPaidCredits,
                Some(_) => TerminalEvent::ActionRequiredOther,
            },
            "error" => parse_error_event(&event),
            _ => continue,
        };

        // Never allow an earlier or trailing `Completed` (or an unknown
        // `complete` status) to mask `Error` or `ActionRequired`, never allow
        // `Completed` to mask `UnknownCompleteStatus`, keep rate-limit `Error`
        // events sticky against later generic/non-rate-limit `Error`s (while
        // still allowing anchored `BillingCycle` supersession), and preserve an
        // earlier valid `metadata.waitTime` if a later `rate_limit` or
        // `action_required` event omits a valid retry delay.
        let preserve_existing = match (&terminal, &parsed) {
            (
                Some(
                    TerminalEvent::Error { .. }
                    | TerminalEvent::ActionRequiredPaidCredits
                    | TerminalEvent::ActionRequiredOther
                    | TerminalEvent::UnknownCompleteStatus,
                ),
                TerminalEvent::Completed { .. },
            )
            | (
                Some(
                    TerminalEvent::Error { .. }
                    | TerminalEvent::ActionRequiredPaidCredits
                    | TerminalEvent::ActionRequiredOther,
                ),
                TerminalEvent::UnknownCompleteStatus,
            ) => true,
            (
                Some(TerminalEvent::Error {
                    error_type: prev_type,
                    messages: prev_messages,
                    wait_time: prev_wait,
                }),
                TerminalEvent::ActionRequiredPaidCredits | TerminalEvent::ActionRequiredOther,
            ) => {
                prev_wait.is_some()
                    && rate_limit_error_scope(prev_type.as_deref(), prev_messages).is_some()
            }
            (
                Some(TerminalEvent::Error {
                    error_type: prev_type,
                    messages: prev_messages,
                    wait_time: prev_wait,
                }),
                TerminalEvent::Error {
                    error_type: next_type,
                    messages: next_messages,
                    wait_time: next_wait,
                },
            ) => {
                let prev_scope = rate_limit_error_scope(prev_type.as_deref(), prev_messages);
                let next_scope = rate_limit_error_scope(next_type.as_deref(), next_messages);
                match (prev_scope, next_scope) {
                    (_, Some(LimitScope::BillingCycle)) => false,
                    (Some(_), None) => true,
                    (Some(_), Some(_)) => prev_wait.is_some() && next_wait.is_none(),
                    (None, _) => false,
                }
            }
            _ => false,
        };
        if !preserve_existing {
            terminal = Some(parsed);
        }
    }
    terminal
}

fn parse_error_event(event: &NdjsonEvent) -> TerminalEvent {
    TerminalEvent::Error {
        error_type: extract_error_type(event),
        messages: extract_error_messages(event),
        wait_time: extract_wait_time(event),
    }
}

fn extract_error_type(event: &NdjsonEvent) -> Option<String> {
    event
        .error_type
        .as_ref()
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Parses structured `metadata.waitTime` using the shared human-duration parser.
fn extract_wait_time(event: &NdjsonEvent) -> Option<Duration> {
    let wait_time = event
        .metadata
        .as_ref()?
        .as_object()?
        .get("waitTime")?
        .as_str()?;
    parse_human_duration(wait_time)
}

fn rate_limit_error_scope(error_type: Option<&str>, messages: &[String]) -> Option<LimitScope> {
    match error_type {
        Some(et) => et
            .eq_ignore_ascii_case("rate_limit")
            .then_some(LimitScope::RollingWindow),
        None => messages.iter().find_map(|msg| match_rate_limit_lines(msg)),
    }
}

fn extract_error_messages(event: &NdjsonEvent) -> Vec<String> {
    let mut messages = Vec::new();
    for field in [&event.code, &event.message, &event.reason] {
        if let Some(value) = field
            && !value.trim().is_empty()
        {
            messages.push(value.clone());
        }
    }
    if let Some(error) = &event.error {
        match error {
            serde_json::Value::String(s) if !s.trim().is_empty() => messages.push(s.clone()),
            serde_json::Value::Object(map) => {
                for key in ["code", "message", "reason"] {
                    if let Some(serde_json::Value::String(s)) = map.get(key)
                        && !s.trim().is_empty()
                    {
                        messages.push(s.clone());
                    }
                }
            }
            _ => {}
        }
    }
    messages
}

fn match_rate_limit_in_error(messages: &[String], stderr: &str) -> Option<LimitScope> {
    for msg in messages {
        if let Some(scope) = match_rate_limit_lines(msg) {
            return Some(scope);
        }
    }
    match_rate_limit_lines(stderr)
}

fn match_rate_limit_lines(text: &str) -> Option<LimitScope> {
    for line in text.lines() {
        if let Some(scope) = match_rate_limit_line(line) {
            return Some(scope);
        }
    }
    None
}

/// Anchored start-of-line rate-limit template matcher.
///
/// Strips leading whitespace and at most one optional `error:` / `err:` prefix,
/// then requires an exact word-boundary-terminated prefix match against known
/// vendor templates so arbitrary prose or echoed code never triggers a false
/// rate-limit classification.
fn match_rate_limit_line(line: &str) -> Option<LimitScope> {
    let lower = line.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let normalized = lower
        .strip_prefix("error:")
        .or_else(|| lower.strip_prefix("err:"))
        .map(str::trim_start)
        .unwrap_or(lower.as_str());

    if matches_any_anchored(normalized, BILLING_CYCLE_TEMPLATES) {
        return Some(LimitScope::BillingCycle);
    }
    if matches_any_anchored(normalized, ROLLING_RATE_LIMIT_TEMPLATES) {
        return Some(LimitScope::RollingWindow);
    }
    None
}

fn matches_any_anchored(text: &str, templates: &[&str]) -> bool {
    templates.iter().any(|&template| {
        text.strip_prefix(template).is_some_and(|rest| {
            rest.is_empty()
                || !rest.as_bytes()[0].is_ascii_alphanumeric() && rest.as_bytes()[0] != b'_'
        })
    })
}

fn rate_limited_outcome(scope: LimitScope, retry_after: Option<Duration>) -> LocalOutcome {
    let reason = match scope {
        LimitScope::BillingCycle => "coderabbit-cli billing cycle limit reached",
        LimitScope::FairUse => "coderabbit-cli fair-use limit reached",
        LimitScope::RollingWindow => "rate limited by coderabbit-cli",
    };
    LocalOutcome::RateLimited {
        retry_after,
        scope,
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;
    use crate::config::DEFAULT_CODERABBIT_ARGV;
    use crate::duration::MAX_HUMAN_DURATION_SECONDS;
    use crate::types::ResetDay;

    fn adapter() -> CodeRabbitCliAdapter {
        CodeRabbitCliAdapter::new(
            ProviderName::try_from("coderabbit-cli").unwrap(),
            CodeRabbitCliProfile {
                bucket: BucketId::try_from("coderabbit-cli").unwrap(),
                argv: DEFAULT_CODERABBIT_ARGV
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
                hourly_cap: None,
                rolling_7d_cap: None,
                monthly_cap: None,
                reset_day: ResetDay::default(),
                credits_per_dispatch: NonZeroU32::MIN,
                cooldown_minutes_fallback: 60,
                timeout_seconds: 900,
                api_key_env: None,
                env_passthrough: vec![],
            },
        )
    }

    #[test]
    fn anchored_templates_ignore_unanchored_prose_and_code() {
        assert_eq!(
            match_rate_limit_line("Error: Review rate limited. Try again later."),
            Some(LimitScope::RollingWindow)
        );
        assert_eq!(
            match_rate_limit_line("  RATE_LIMIT_EXCEEDED "),
            Some(LimitScope::RollingWindow)
        );
        assert_eq!(
            match_rate_limit_line("Monthly limit reached for this account"),
            Some(LimitScope::BillingCycle)
        );
        assert_eq!(match_rate_limit_line("HTTP 4290 custom"), None);
        assert_eq!(match_rate_limit_line("rate_limited_helper"), None);
        assert_eq!(
            match_rate_limit_line("// comment mentioning rate limit exceeded"),
            None
        );
        assert_eq!(
            match_rate_limit_line("failed to parse: user wrote rate limit exceeded"),
            None
        );
    }

    #[test]
    fn agent_ndjson_handles_all_terminal_events_and_heartbeats() {
        let a = adapter();

        // review_completed with reused=false
        let completed = a.classify(
            true,
            SubprocessOutcome::Exited {
                exit_code: Some(0),
                signal: None,
                stdout: "{\"type\":\"heartbeat\"}\n{\"type\":\"complete\",\"status\":\"review_completed\",\"reused\":false}\n".to_owned(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 100,
            },
        );
        assert!(matches!(
            completed,
            LocalOutcome::Completed {
                reused: false,
                review_skipped: false,
                ..
            }
        ));

        // review_completed with reused=true
        let reused = a.classify(
            true,
            SubprocessOutcome::Exited {
                exit_code: Some(0),
                signal: None,
                stdout: "{\"type\":\"complete\",\"status\":\"review_completed\",\"reused\":true}\n"
                    .to_owned(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 10,
            },
        );
        assert!(matches!(
            reused,
            LocalOutcome::Completed {
                reused: true,
                review_skipped: false,
                ..
            }
        ));

        // review_skipped
        let skipped = a.classify(
            true,
            SubprocessOutcome::Exited {
                exit_code: Some(0),
                signal: None,
                stdout: "{\"type\":\"complete\",\"status\":\"review_skipped\"}\n".to_owned(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 5,
            },
        );
        assert!(matches!(
            skipped,
            LocalOutcome::Completed {
                reused: false,
                review_skipped: true,
                ..
            }
        ));

        // action_required awaiting_confirmation -> RateLimited
        let action = a.classify(
            true,
            SubprocessOutcome::Exited {
                exit_code: Some(0),
                signal: None,
                stdout: "{\"type\":\"action_required\",\"status\":\"awaiting_confirmation\"}\n"
                    .to_owned(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 5,
            },
        );
        assert!(matches!(
            action,
            LocalOutcome::RateLimited {
                scope: LimitScope::RollingWindow,
                ref reason,
                ..
            } if reason == PAID_CREDITS_CONFIRMATION_REASON
        ));

        // exit 2 -> GateFailed
        let gate = a.classify(
            true,
            SubprocessOutcome::Exited {
                exit_code: Some(2),
                signal: None,
                stdout: "{\"type\":\"complete\",\"status\":\"review_completed\"}\n".to_owned(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 20,
            },
        );
        assert!(matches!(
            gate,
            LocalOutcome::GateFailed { exit_code: 2, .. }
        ));

        // error event even with exit 0 preserves partial stdout & does not leak raw message
        let err_stdout = "{\"type\":\"finding\",\"id\":1}\n{\"type\":\"error\",\"message\":\"boom sk-sentinel\"}\n";
        let err = a.classify(
            true,
            SubprocessOutcome::Exited {
                exit_code: Some(0),
                signal: None,
                stdout: err_stdout.to_owned(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 15,
            },
        );
        assert!(matches!(
            err,
            LocalOutcome::FailedTransient {
                ref reason,
                partial_stdout: Some(ref s),
                partial_stdout_truncated: false,
                stderr: None,
                stderr_truncated: false,
            } if !reason.contains("sk-sentinel") && s == err_stdout
        ));

        // error event with anchored rate limit -> RateLimited
        let rl = a.classify(
            true,
            SubprocessOutcome::Exited {
                exit_code: Some(1),
                signal: None,
                stdout:
                    "{\"type\":\"error\",\"code\":\"rate_limit_exceeded\",\"message\":\"secret\"}\n"
                        .to_owned(),
                stderr: String::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 15,
            },
        );
        assert!(matches!(
            rl,
            LocalOutcome::RateLimited {
                scope: LimitScope::RollingWindow,
                ref reason,
                ..
            } if !reason.contains("secret")
        ));
    }

    #[test]
    fn has_agent_flag_stops_at_double_dash() {
        assert!(has_agent_flag(&[
            "coderabbit".to_owned(),
            "review".to_owned(),
            "--agent".to_owned()
        ]));
        assert!(!has_agent_flag(&[
            "coderabbit".to_owned(),
            "review".to_owned(),
            "--".to_owned(),
            "--agent".to_owned()
        ]));
        assert!(!has_agent_flag(&["--agent".to_owned()]));
    }

    #[test]
    fn has_config_flag_and_build_extra_args_respect_double_dash_and_dedup_fresh() {
        for argv in [
            vec!["coderabbit", "review", "-c", "a.yaml"],
            vec!["coderabbit", "review", "-c=a.yaml"],
            vec!["coderabbit", "review", "-ca.yaml"],
            vec!["coderabbit", "review", "--config", "a.yaml"],
            vec!["coderabbit", "review", "--config=a.yaml"],
        ] {
            let owned: Vec<String> = argv.into_iter().map(str::to_owned).collect();
            assert!(has_config_flag(&owned), "expected conflict for {owned:?}");
        }
        for argv in [
            vec!["coderabbit", "review", "--agent"],
            vec!["coderabbit", "review", "--color"],
            vec!["coderabbit", "review", "--", "-c", "a.yaml"],
            vec!["coderabbit", "review", "--", "-ca.yaml"],
            vec!["coderabbit", "review", "--", "--config=a.yaml"],
            vec!["-c"],
            vec![],
        ] {
            let owned: Vec<String> = argv.into_iter().map(str::to_owned).collect();
            assert!(
                !has_config_flag(&owned),
                "unexpected conflict for {owned:?}"
            );
        }

        let id = ProviderName::try_from("coderabbit-cli").unwrap();
        let rt = LocalRuntime {
            worktree_root: std::path::PathBuf::from("."),
            base_ref: "main".to_owned(),
            head_sha: None,
            repo: None,
            env: std::sync::Arc::new(crate::env::test_support::MapEnv::default()),
            fresh: true,
            instructions: vec![".coderabbit.yaml".to_owned(), "doc-{base}.md".to_owned()],
            prepend_coderabbit_yaml: false,
            greptile_instructions: None,
            review_ignore: Vec::new(),
        };
        let already_fresh: Vec<String> = ["coderabbit", "review", "--fresh", "--agent"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            build_extra_args(&id, &already_fresh, &rt).unwrap(),
            vec!["-c", ".coderabbit.yaml", "doc-{base}.md"]
        );

        let fresh_after_dd: Vec<String> = ["coderabbit", "review", "--agent", "--", "--fresh"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        assert_eq!(
            build_extra_args(&id, &fresh_after_dd, &rt).unwrap(),
            vec!["--fresh", "-c", ".coderabbit.yaml", "doc-{base}.md"]
        );

        let conflict: Vec<String> = ["coderabbit", "review", "--config=custom.yaml"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let err = build_extra_args(&id, &conflict, &rt).unwrap_err();
        assert!(err.contains("coderabbit-cli"));
        assert!(!err.contains("custom.yaml"));
    }

    #[test]
    fn unknown_or_missing_complete_status_and_error_ordering_fail_safe() {
        let a = adapter();

        for payload in [
            "{\"type\":\"finding\",\"id\":7}\n{\"type\":\"complete\",\"status\":\"review_failed\"}\n",
            "{\"type\":\"finding\",\"id\":7}\n{\"type\":\"complete\"}\n",
        ] {
            let out = a.classify(
                true,
                SubprocessOutcome::Exited {
                    exit_code: Some(0),
                    signal: None,
                    stdout: payload.to_owned(),
                    stderr: String::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    duration_ms: 10,
                },
            );
            assert!(
                matches!(
                    out,
                    LocalOutcome::FailedTransient {
                        partial_stdout: Some(ref s),
                        ..
                    } if s == payload
                ),
                "expected FailedTransient for {payload:?}, got {out:?}"
            );
        }

        // error-then-complete and complete-then-error both preserve the error outcome.
        for payload in [
            "{\"type\":\"error\",\"message\":\"boom\"}\n{\"type\":\"complete\",\"status\":\"review_completed\"}\n",
            "{\"type\":\"complete\",\"status\":\"review_completed\"}\n{\"type\":\"error\",\"message\":\"boom\"}\n",
            "{\"type\":\"error\",\"message\":\"boom\"}\n{\"type\":\"complete\",\"status\":\"mystery\"}\n",
        ] {
            let out = a.classify(
                true,
                SubprocessOutcome::Exited {
                    exit_code: Some(0),
                    signal: None,
                    stdout: payload.to_owned(),
                    stderr: String::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    duration_ms: 10,
                },
            );
            assert!(
                matches!(
                    out,
                    LocalOutcome::FailedTransient {
                        partial_stdout: Some(_),
                        ..
                    }
                ),
                "expected FailedTransient for {payload:?}, got {out:?}"
            );
        }

        // Rate-limited error-then-complete stays RateLimited.
        let rl_then_ok = "{\"type\":\"error\",\"code\":\"rate_limit_exceeded\"}\n{\"type\":\"complete\",\"status\":\"review_completed\"}\n";
        assert!(matches!(
            a.classify(
                true,
                SubprocessOutcome::Exited {
                    exit_code: Some(0),
                    signal: None,
                    stdout: rl_then_ok.to_owned(),
                    stderr: String::new(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    duration_ms: 10,
                },
            ),
            LocalOutcome::RateLimited {
                scope: LimitScope::RollingWindow,
                ..
            }
        ));
    }

    fn exited_agent(stdout: &str, stderr: &str, exit_code: i32) -> LocalOutcome {
        adapter().classify(
            true,
            SubprocessOutcome::Exited {
                exit_code: Some(exit_code),
                signal: None,
                stdout: stdout.to_owned(),
                stderr: stderr.to_owned(),
                stdout_truncated: false,
                stderr_truncated: false,
                duration_ms: 10,
            },
        )
    }

    #[test]
    fn error_type_and_metadata_wait_time_handle_live_fixture_and_edge_cases() {
        let fixture = include_str!("../../tests/fixtures/coderabbit_cli_rate_limit.ndjson");
        let lines: Vec<&str> = fixture.lines().collect();
        assert_eq!(lines.len(), 1, "fixture should be single-line NDJSON");
        let _: serde_json::Value = serde_json::from_str(lines[0]).unwrap();

        let out = exited_agent(fixture, "", 1);
        assert!(matches!(
            out,
            LocalOutcome::RateLimited {
                retry_after: Some(d),
                scope: LimitScope::RollingWindow,
                ref reason,
            } if d == Duration::from_secs(14 * 60)
                && reason == "rate limited by coderabbit-cli"
        ));

        // Case-insensitive and whitespace-trimmed `errorType`.
        for et in ["RATE_LIMIT", " rate_limit "] {
            let payload = format!(
                "{{\"type\":\"error\",\"errorType\":{:?},\"metadata\":{{\"waitTime\":\"14 minutes\"}}}}\n",
                et
            );
            assert!(
                matches!(
                    exited_agent(&payload, "", 1),
                    LocalOutcome::RateLimited {
                        retry_after: Some(d),
                        scope: LimitScope::RollingWindow,
                        ..
                    } if d == Duration::from_secs(14 * 60)
                ),
                "expected RateLimited(14m) for errorType={et:?}"
            );
        }

        // Malformed metadata or non-string waitTime must not drop the error line.
        for payload in [
            r#"{"type":"error","errorType":"rate_limit","metadata":"bad"}"#,
            r#"{"type":"error","errorType":"rate_limit","metadata":[]}"#,
            r#"{"type":"error","errorType":"rate_limit","metadata":123}"#,
            r#"{"type":"error","errorType":"rate_limit","metadata":null}"#,
            r#"{"type":"error","errorType":"rate_limit","metadata":{"waitTime":840}}"#,
            r#"{"type":"error","errorType":"rate_limit","metadata":{"waitTime":true}}"#,
            r#"{"type":"error","errorType":"rate_limit","metadata":{"waitTime":null}}"#,
            r#"{"type":"error","errorType":"rate_limit","metadata":{"waitTime":{}}}"#,
        ] {
            let out = exited_agent(payload, "", 1);
            assert!(
                matches!(
                    out,
                    LocalOutcome::RateLimited {
                        retry_after: None,
                        scope: LimitScope::RollingWindow,
                        ..
                    }
                ),
                "expected RateLimited(None) for {payload:?}, got {out:?}"
            );
        }

        // Duration edge cases: absent, zero, duplicate units, negative -> None; huge -> 24h clamp.
        for wait in [None, Some("0 minutes"), Some("1h 2h"), Some("-5 minutes")] {
            let payload = match wait {
                None => r#"{"type":"error","errorType":"rate_limit"}"#.to_owned(),
                Some(w) => format!(
                    r#"{{"type":"error","errorType":"rate_limit","metadata":{{"waitTime":"{w}"}}}}"#
                ),
            };
            let out = exited_agent(&payload, "", 1);
            assert!(
                matches!(
                    out,
                    LocalOutcome::RateLimited {
                        retry_after: None,
                        scope: LimitScope::RollingWindow,
                        ..
                    }
                ),
                "expected RateLimited(None) for waitTime={wait:?}, got {out:?}"
            );
        }
        let clamped = exited_agent(
            r#"{"type":"error","errorType":"rate_limit","metadata":{"waitTime":"999 hours"}}"#,
            "",
            1,
        );
        assert!(matches!(
            clamped,
            LocalOutcome::RateLimited {
                retry_after: Some(d),
                scope: LimitScope::RollingWindow,
                ..
            } if d == Duration::from_secs(MAX_HUMAN_DURATION_SECONDS)
        ));

        // Do not scan `metadata.policyGuidance` prose for durations.
        let prose_only = exited_agent(
            r#"{"type":"error","errorType":"rate_limit","metadata":{"policyGuidance":"Retry in 5 minutes"}}"#,
            "",
            1,
        );
        assert!(matches!(
            prose_only,
            LocalOutcome::RateLimited {
                retry_after: None,
                scope: LimitScope::RollingWindow,
                ..
            }
        ));

        // Explicit non-`rate_limit` `errorType` does not fall back to text templates.
        for et in ["auth_error", "internal_error"] {
            let payload = format!(
                r#"{{"type":"error","errorType":"{et}","message":"Rate limit exceeded","metadata":{{"waitTime":"14 minutes","policyGuidance":"secret-guidance"}}}}"#
            );
            let out = exited_agent(&payload, "Rate limit exceeded", 1);
            assert!(
                matches!(
                    out,
                    LocalOutcome::FailedTransient {
                        ref reason,
                        partial_stdout: Some(ref s),
                        ..
                    } if s == &payload
                        && reason == "coderabbit-cli exited with status 1"
                        && !reason.contains(et)
                        && !reason.contains("14 minutes")
                        && !reason.contains("secret-guidance")
                ),
                "expected FailedTransient for errorType={et:?}, got {out:?}"
            );
        }

        // Absent/blank/non-string `errorType` falls back to anchored template matching.
        for field in [
            "",
            r#""errorType":null,"#,
            r#""errorType":"","#,
            r#""errorType":"   ","#,
            r#""errorType":123,"#,
            r#""errorType":{},"#,
        ] {
            let rolling = format!(
                r#"{{"type":"error",{field}"message":"Rate limit exceeded","metadata":{{"waitTime":"14 minutes"}}}}"#
            );
            assert!(
                matches!(
                    exited_agent(&rolling, "", 1),
                    LocalOutcome::RateLimited {
                        retry_after: Some(d),
                        scope: LimitScope::RollingWindow,
                        ..
                    } if d == Duration::from_secs(14 * 60)
                ),
                "expected RollingWindow(14m) for {rolling:?}"
            );

            // Short `waitTime` must never override a `BillingCycle` rollover.
            let billing = format!(
                r#"{{"type":"error",{field}"message":"Monthly limit reached","metadata":{{"waitTime":"14 minutes"}}}}"#
            );
            assert!(
                matches!(
                    exited_agent(&billing, "", 1),
                    LocalOutcome::RateLimited {
                        retry_after: None,
                        scope: LimitScope::BillingCycle,
                        ..
                    }
                ),
                "expected BillingCycle(None) for {billing:?}"
            );
        }

        // Shared `parse_error_event` applies to `type: "complete"` with `status: "error" | "failed"`.
        for status in ["error", "failed"] {
            let payload = format!(
                r#"{{"type":"complete","status":"{status}","errorType":"rate_limit","metadata":{{"waitTime":"14 minutes"}}}}"#
            );
            assert!(
                matches!(
                    exited_agent(&payload, "", 1),
                    LocalOutcome::RateLimited {
                        retry_after: Some(d),
                        scope: LimitScope::RollingWindow,
                        ..
                    } if d == Duration::from_secs(14 * 60)
                ),
                "expected RateLimited(14m) for complete status={status:?}"
            );
        }
    }

    #[test]
    fn multiple_error_events_preserve_rate_limit_precedence() {
        let rl_14m =
            r#"{"type":"error","errorType":"rate_limit","metadata":{"waitTime":"14 minutes"}}"#;

        // Later generic/non-rate-limit errors, trailing completes, missing-waitTime
        // rate-limit events, and `action_required` never overwrite an earlier
        // rate-limit event with a valid `metadata.waitTime` (including across an
        // intermediate untyped rate-limit match).
        for payload in [
            format!(
                "{rl_14m}\n{{\"type\":\"error\",\"message\":\"An unexpected error occurred.\"}}\n"
            ),
            format!(
                "{rl_14m}\n{{\"type\":\"error\",\"message\":\"An unexpected error occurred.\"}}\n{{\"type\":\"complete\",\"status\":\"review_completed\"}}\n"
            ),
            format!(
                "{rl_14m}\n{{\"type\":\"error\",\"errorType\":\"internal_error\",\"message\":\"Rate limit exceeded\"}}\n"
            ),
            format!(
                "{rl_14m}\n{{\"type\":\"complete\",\"status\":\"error\",\"message\":\"boom\"}}\n"
            ),
            format!("{{\"type\":\"error\",\"message\":\"boom\"}}\n{rl_14m}\n"),
            format!(
                "{rl_14m}\n{{\"type\":\"error\",\"message\":\"Rate limit exceeded\"}}\n{{\"type\":\"error\",\"message\":\"boom\"}}\n"
            ),
            format!("{rl_14m}\n{{\"type\":\"error\",\"errorType\":\"rate_limit\"}}\n"),
            format!(
                "{rl_14m}\n{{\"type\":\"error\",\"errorType\":\"rate_limit\",\"metadata\":{{\"waitTime\":\"0 minutes\"}}}}\n"
            ),
            format!(
                "{rl_14m}\n{{\"type\":\"action_required\",\"status\":\"awaiting_confirmation\"}}\n"
            ),
            format!("{rl_14m}\n{{\"type\":\"action_required\",\"status\":\"login\"}}\n"),
        ] {
            let out = exited_agent(&payload, "", 1);
            assert!(
                matches!(
                    out,
                    LocalOutcome::RateLimited {
                        retry_after: Some(d),
                        scope: LimitScope::RollingWindow,
                        ..
                    } if d == Duration::from_secs(14 * 60)
                ),
                "expected RateLimited(14m) for {payload:?}, got {out:?}"
            );
        }

        // Later `rate_limit` with a valid `waitTime` updates it, and still blocks a
        // subsequent generic error.
        for payload in [
            format!(
                "{rl_14m}\n{{\"type\":\"error\",\"errorType\":\"rate_limit\",\"metadata\":{{\"waitTime\":\"20 minutes\"}}}}\n"
            ),
            format!(
                "{rl_14m}\n{{\"type\":\"error\",\"message\":\"Rate limit exceeded\",\"metadata\":{{\"waitTime\":\"20 minutes\"}}}}\n{{\"type\":\"error\",\"message\":\"boom\"}}\n"
            ),
        ] {
            assert!(
                matches!(
                    exited_agent(&payload, "", 1),
                    LocalOutcome::RateLimited {
                        retry_after: Some(d),
                        scope: LimitScope::RollingWindow,
                        ..
                    } if d == Duration::from_secs(20 * 60)
                ),
                "expected RateLimited(20m) for {payload:?}"
            );
        }

        // Explicit `rate_limit` without valid `waitTime` still yields to `action_required`.
        let rl_no_wait_then_action = "{\"type\":\"error\",\"errorType\":\"rate_limit\"}\n{\"type\":\"action_required\",\"status\":\"awaiting_confirmation\"}\n";
        assert!(matches!(
            exited_agent(rl_no_wait_then_action, "", 1),
            LocalOutcome::RateLimited {
                retry_after: None,
                scope: LimitScope::RollingWindow,
                ref reason,
            } if reason == PAID_CREDITS_CONFIRMATION_REASON
        ));

        // Later anchored `BillingCycle` error (without `errorType`) may supersede `rate_limit`.
        let billing_after =
            format!("{rl_14m}\n{{\"type\":\"error\",\"message\":\"Monthly limit reached\"}}\n");
        assert!(matches!(
            exited_agent(&billing_after, "", 1),
            LocalOutcome::RateLimited {
                retry_after: None,
                scope: LimitScope::BillingCycle,
                ..
            }
        ));
    }

    #[test]
    fn heartbeat_helpers_strip_only_valid_heartbeat_events_verbatim() {
        for hb in [
            r#"{"type":"heartbeat"}"#,
            r#"{"type":"heartbeat","status":"alive","ts":42}"#,
            "  \t{\"type\":\"heartbeat\",\"ts\":1}\r\n  ",
            "{\"type\":\"heartbeat\"}\n",
        ] {
            assert!(is_heartbeat_line(hb), "expected heartbeat for {hb:?}");
        }

        for non_hb in [
            "",
            "\n",
            "\r\n",
            "heartbeat",
            r#"["heartbeat"]"#,
            r#"{"type":"heartbeat""#,
            r#"{"type":"heartbeat","status":123}"#,
            r#"{"type":"other","msg":"heartbeat"}"#,
            r#"{"type":"finding","id":1}"#,
            r#"{"type":"complete","status":"review_completed"}"#,
        ] {
            assert!(
                !is_heartbeat_line(non_hb),
                "unexpected heartbeat for {non_hb:?}"
            );
        }

        assert_eq!(strip_heartbeat_lines(""), "");
        assert_eq!(strip_heartbeat_lines("{\"type\":\"heartbeat\"}\n"), "");
        assert_eq!(strip_heartbeat_lines("  {\"type\":\"heartbeat\"}\r\n"), "");
        assert_eq!(strip_heartbeat_lines("{\"type\":\"heartbeat\"}"), "");

        let mixed = concat!(
            "{\"type\":\"heartbeat\",\"ts\":1}\n",
            "{\"type\":\"finding\",\"id\":1}\r\n",
            "  {\"type\":\"heartbeat\",\"ts\":2}  \r\n",
            "\n",
            "plain text line\n",
            "{\"type\":\"other\",\"msg\":\"heartbeat\"}\n",
            "{malformed json\r\n",
            "{\"type\":\"complete\",\"status\":\"review_completed\"}",
        );
        let expected = concat!(
            "{\"type\":\"finding\",\"id\":1}\r\n",
            "\n",
            "plain text line\n",
            "{\"type\":\"other\",\"msg\":\"heartbeat\"}\n",
            "{malformed json\r\n",
            "{\"type\":\"complete\",\"status\":\"review_completed\"}",
        );
        assert_eq!(strip_heartbeat_lines(mixed), expected);

        let trailing_hb = "plain text line\n{\"type\":\"heartbeat\",\"ts\":9}";
        assert_eq!(strip_heartbeat_lines(trailing_hb), "plain text line\n");
    }
}
