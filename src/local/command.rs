//! Generic user-profile local `command` adapter.
//!
//! Enforces the strict exit-code contract from `docs/design/04-adapters-cli-and-actions.md`:
//! - Exit `0` is **always** [`LocalOutcome::Completed`] (output is never scanned
//!   for `"rate limit"`).
//! - Non-zero exit matching `rate_limit_exit_codes` or `rate_limit_patterns`
//!   (ASCII case-insensitive substring on `stderr` only) returns
//!   [`LocalOutcome::RateLimited`].
//! - Any other non-zero exit, signal termination, timeout, or runtime I/O error
//!   returns [`LocalOutcome::FailedTransient`].

use std::time::Duration;

use async_trait::async_trait;

use crate::config::CommandProfile;
use crate::local::diff_filter::DiffFilterSummary;
use crate::local::subprocess::{
    SubprocessOutcome, SubprocessSpec, format_signal_reason, non_empty,
    run_subprocess_with_diff_context,
};
use crate::local::{LocalAdapter, LocalOutcome, LocalRuntime};
use crate::types::{BucketId, LimitScope, ProviderName};

/// Local adapter executing a trusted user-defined `command` profile.
///
/// [`Debug`] delegates to [`CommandProfile`], which redacts `argv`,
/// `api_key_env`, `env_passthrough`, and `rate_limit_patterns`.
#[derive(Debug, Clone)]
pub struct CommandAdapter {
    profile_id: ProviderName,
    profile: CommandProfile,
}

impl CommandAdapter {
    /// Creates a new [`CommandAdapter`] for `profile_id` and `profile`.
    #[must_use]
    pub const fn new(profile_id: ProviderName, profile: CommandProfile) -> Self {
        Self {
            profile_id,
            profile,
        }
    }

    fn classify(&self, outcome: SubprocessOutcome) -> LocalOutcome {
        match outcome {
            SubprocessOutcome::Exited {
                exit_code: Some(0),
                stdout,
                stderr,
                duration_ms,
                ..
            } => LocalOutcome::Completed {
                exit_code: 0,
                stdout,
                stderr,
                duration_ms,
                reused: false,
                review_skipped: false,
            },
            SubprocessOutcome::Exited {
                exit_code: Some(code),
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                ..
            } => {
                if self.profile.rate_limit_exit_codes.contains(&code) {
                    LocalOutcome::RateLimited {
                        retry_after: None,
                        scope: LimitScope::RollingWindow,
                        reason: format!("rate limited (exit code {code})"),
                    }
                } else if matches_stderr_pattern(&stderr, &self.profile.rate_limit_patterns) {
                    LocalOutcome::RateLimited {
                        retry_after: None,
                        scope: LimitScope::RollingWindow,
                        reason: "rate limited (matched configured stderr pattern)".to_owned(),
                    }
                } else {
                    LocalOutcome::FailedTransient {
                        reason: format!("command exited with status {code}"),
                        partial_stdout: non_empty(stdout),
                        partial_stdout_truncated: stdout_truncated,
                        stderr: non_empty(stderr),
                        stderr_truncated,
                    }
                }
            }
            SubprocessOutcome::Exited {
                exit_code: None,
                signal,
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                ..
            } => LocalOutcome::FailedTransient {
                reason: format_signal_reason("command", signal),
                partial_stdout: non_empty(stdout),
                partial_stdout_truncated: stdout_truncated,
                stderr: non_empty(stderr),
                stderr_truncated,
            },
            SubprocessOutcome::TimedOut {
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                ..
            } => LocalOutcome::FailedTransient {
                reason: "command timed out".to_owned(),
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
        }
    }
}

#[async_trait]
impl LocalAdapter for CommandAdapter {
    fn profile_id(&self) -> &ProviderName {
        &self.profile_id
    }

    fn bucket(&self) -> &BucketId {
        &self.profile.bucket
    }

    async fn run(&self, rt: &LocalRuntime, timeout: Duration) -> LocalOutcome {
        self.run_with_context(rt, timeout).await.0
    }

    async fn run_with_context(
        &self,
        rt: &LocalRuntime,
        timeout: Duration,
    ) -> (LocalOutcome, Option<DiffFilterSummary>, Vec<String>) {
        let spec = SubprocessSpec {
            argv: &self.profile.argv,
            extra_args: &[],
            stdin_mode: self.profile.stdin_mode,
            max_stdin_bytes: self.profile.max_stdin_bytes,
            env_passthrough: &self.profile.env_passthrough,
            api_key_env: self.profile.api_key_env.as_deref(),
        };
        let (outcome, diff_summary, diff_warnings) =
            run_subprocess_with_diff_context(&spec, rt, timeout).await;
        (self.classify(outcome), diff_summary, diff_warnings)
    }
}

fn matches_stderr_pattern(stderr: &str, patterns: &[String]) -> bool {
    if stderr.is_empty() || patterns.is_empty() {
        return false;
    }
    let lower_stderr = stderr.to_ascii_lowercase();
    patterns.iter().any(|pattern| {
        let trimmed = pattern.trim();
        !trimmed.is_empty() && lower_stderr.contains(&trimmed.to_ascii_lowercase())
    })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use super::*;
    use crate::config::{DEFAULT_MAX_STDIN_BYTES, StdinMode};
    use crate::types::ResetDay;

    fn adapter(exit_codes: Vec<i32>, patterns: Vec<&str>) -> CommandAdapter {
        CommandAdapter::new(
            ProviderName::try_from("claude").unwrap(),
            CommandProfile {
                bucket: BucketId::try_from("claude-personal").unwrap(),
                argv: vec!["claude".to_owned()],
                stdin_mode: StdinMode::None,
                max_stdin_bytes: DEFAULT_MAX_STDIN_BYTES,
                hourly_cap: None,
                rolling_7d_cap: None,
                monthly_cap: None,
                reset_day: ResetDay::default(),
                credits_per_dispatch: NonZeroU32::MIN,
                cooldown_minutes_fallback: 30,
                timeout_seconds: 300,
                api_key_env: None,
                env_passthrough: vec![],
                rate_limit_exit_codes: exit_codes,
                rate_limit_patterns: patterns.into_iter().map(str::to_owned).collect(),
            },
        )
    }

    #[test]
    fn exit_zero_is_always_completed_even_when_output_mentions_rate_limit() {
        let a = adapter(vec![42], vec!["rate limit", "429"]);
        let out = a.classify(SubprocessOutcome::Exited {
            exit_code: Some(0),
            signal: None,
            stdout: "Finding: this handler hits a rate limit (429)".to_owned(),
            stderr: "rate limit warning".to_owned(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 12,
        });
        assert!(matches!(
            out,
            LocalOutcome::Completed {
                exit_code: 0,
                reused: false,
                review_skipped: false,
                duration_ms: 12,
                ..
            }
        ));
    }

    #[test]
    fn nonzero_matches_exit_code_or_stderr_pattern_only() {
        let a = adapter(vec![75], vec!["Rate Limit Exceeded"]);

        // Matching exit code -> RateLimited.
        let by_code = a.classify(SubprocessOutcome::Exited {
            exit_code: Some(75),
            signal: None,
            stdout: String::new(),
            stderr: "secret-stderr-sentinel".to_owned(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 5,
        });
        assert!(matches!(
            by_code,
            LocalOutcome::RateLimited {
                scope: LimitScope::RollingWindow,
                ref reason,
                ..
            } if !reason.contains("secret-stderr-sentinel")
        ));

        // Matching stderr pattern (case-insensitive) -> RateLimited, never echoes raw stderr or pattern.
        let by_stderr = a.classify(SubprocessOutcome::Exited {
            exit_code: Some(1),
            signal: None,
            stdout: String::new(),
            stderr: "API error: rate limit exceeded for key sk-sentinel".to_owned(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 5,
        });
        assert!(matches!(
            by_stderr,
            LocalOutcome::RateLimited {
                scope: LimitScope::RollingWindow,
                ref reason,
                ..
            } if !reason.contains("sk-sentinel") && !reason.contains("Rate Limit Exceeded")
        ));

        // Pattern on stdout only (not stderr) -> FailedTransient with partial_stdout.
        let stdout_only = a.classify(SubprocessOutcome::Exited {
            exit_code: Some(1),
            signal: None,
            stdout: "rate limit exceeded".to_owned(),
            stderr: "generic crash".to_owned(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 5,
        });
        assert!(matches!(
            stdout_only,
            LocalOutcome::FailedTransient {
                partial_stdout: Some(ref s),
                partial_stdout_truncated: false,
                stderr: Some(ref err),
                stderr_truncated: false,
                ..
            } if s == "rate limit exceeded" && err == "generic crash"
        ));
    }
}
