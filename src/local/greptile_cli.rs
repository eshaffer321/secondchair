//! Structured Greptile CLI (`greptile`) local adapter.
//!
//! Supports `secondchair run --instructions <PATH>` by reading, trimming,
//! concatenating, and validating user-supplied instruction files as a single
//! inline `--instructions=<TEXT>` argument matching `greptile` CLI v4.1.0:
//! - Excludes `.coderabbit.yaml` (case-insensitive) unconditionally.
//! - Trims UTF-8 BOM (`\u{FEFF}`) and whitespace to match Node/JS `.trim()`.
//! - Requires `1..=2_000` UTF-16 code units and rejects control characters
//!   matching `[\u{0000}-\u{0008}\u{000B}\u{000C}\u{000E}-\u{001F}\u{007F}-\u{009F}]`.
//! - Because inline `--instructions=<TEXT>` is visible to local process
//!   inspection (`ps` / `/proc/<pid>/cmdline`), never pass secret-bearing
//!   files.
//! - Warns and omits `--instructions` (still running Greptile with repo
//!   `.greptile/` config) on content/size/read issues, while failing closed on
//!   symlink swaps (`GreptileInstructionsLoadError::SymlinkRefused`).
//!
//! Classification matches `greptile` CLI v4.1.0 exit codes and `stderr`
//! templates (ANSI-stripped before matching):
//! - Exit `0`: always `Completed` (never scans output for rate-limit text).
//! - Exit `1` / `4`:
//!   - Empty diff (`"there are no committed code changes to review"`) ->
//!     `Completed { review_skipped: true }` (note: Greptile reviews committed
//!     changes only, so on a branch with no committed diff this releases quota
//!     and exits `0` without cascading).
//!   - Daily/429 rate limits -> `RateLimited { scope: RollingWindow, retry_after }`.
//!   - Credits/flex/trial exhaustion -> `RateLimited { scope: BillingCycle }`.
//!   - Auth/billing-gate/repo-setup errors -> `FailedConfig`.
//!   - Everything else -> `FailedTransient`.
//! - Exit `2` (`InvalidInput`) / `6` (`FeatureUnavailable`) -> `FailedConfig`.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tracing::warn;

use crate::clock::Clock;
use crate::config::detect::{BoundedFileRead, CODERABBIT_CONFIG_PATH, read_bounded_regular_file};
use crate::config::{GreptileCliProfile, StdinMode};
use crate::duration::{MAX_HUMAN_DURATION_SECONDS, parse_human_duration};
use crate::local::subprocess::{
    SubprocessOutcome, SubprocessSpec, argv_option_end, format_signal_reason, non_empty,
    run_subprocess,
};
use crate::local::{LocalAdapter, LocalOutcome, LocalRuntime, strip_terminal_and_control};
use crate::quota::{parse_http_date, truncate_seconds};
use crate::types::{BucketId, LimitScope, ProviderName};

/// Maximum inline `--instructions` length accepted by `greptile` CLI v4.1.0
/// (measured in UTF-16 code units, matching JS `String.prototype.length`).
pub const MAX_GREPTILE_INSTRUCTIONS_UTF16_LEN: usize = 2_000;

/// Aggregate byte cap when reading user-supplied `--instructions` files for
/// `greptile-cli`. Prevents unbounded allocation on oversized inputs.
pub const MAX_GREPTILE_INSTRUCTIONS_READ_BYTES: u64 = 128 * 1024;

/// Reason why user-supplied `--instructions` files were omitted from a
/// `greptile-cli` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GreptileInstructionsOmitReason {
    /// Only `.coderabbit.yaml` was passed; CodeRabbit config is never forwarded to Greptile.
    OnlyCodeRabbitConfig,
    /// Combined text was empty after stripping UTF-8 BOM and trimming whitespace.
    Empty,
    /// Combined text exceeded Greptile's 2,000-character limit (`utf16_len == None`
    /// when reading exceeded [`MAX_GREPTILE_INSTRUCTIONS_READ_BYTES`]).
    TooLong { utf16_len: Option<usize> },
    /// Text contained a control character rejected by Greptile (`\t`, `\n`, `\r` allowed).
    ControlChars,
    /// One or more instruction files were not valid UTF-8.
    InvalidUtf8,
    /// One or more instruction files could not be read as a regular file.
    Unreadable,
}

impl GreptileInstructionsOmitReason {
    /// Returns a concise, content-free human-readable description suitable for
    /// CLI warnings and logs.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::OnlyCodeRabbitConfig => {
                "only `.coderabbit.yaml` was supplied (CodeRabbit config is excluded for Greptile)"
                    .to_owned()
            }
            Self::Empty => "combined instruction text is empty".to_owned(),
            Self::TooLong {
                utf16_len: Some(len),
            } => format!(
                "combined instructions exceed Greptile's {MAX_GREPTILE_INSTRUCTIONS_UTF16_LEN}-character limit ({len} UTF-16 code units)"
            ),
            Self::TooLong { utf16_len: None } => format!(
                "combined instruction files exceed the {MAX_GREPTILE_INSTRUCTIONS_READ_BYTES}-byte read cap (Greptile limit is {MAX_GREPTILE_INSTRUCTIONS_UTF16_LEN} characters)"
            ),
            Self::ControlChars => {
                "combined instructions contain disallowed control characters".to_owned()
            }
            Self::InvalidUtf8 => "an instruction file is not valid UTF-8".to_owned(),
            Self::Unreadable => "an instruction file could not be read".to_owned(),
        }
    }
}

/// Pre-validated decision for forwarding `--instructions` to `greptile-cli`.
///
/// [`fmt::Debug`] never prints the raw instruction text.
#[derive(Clone, PartialEq, Eq)]
pub enum GreptileInstructionsPlan {
    Forward(String),
    Omitted(GreptileInstructionsOmitReason),
}

impl fmt::Debug for GreptileInstructionsPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forward(text) => {
                write!(
                    f,
                    "Forward([REDACTED; {} utf16 units])",
                    text.encode_utf16().count()
                )
            }
            Self::Omitted(reason) => f.debug_tuple("Omitted").field(reason).finish(),
        }
    }
}

/// Error returned when loading `--instructions` encounters a symlink race.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GreptileInstructionsLoadError {
    SymlinkRefused { path: String },
}

/// Returns `true` if `argv[1..]` specifies `--instructions` or
/// `--instructions=...` before the first `"--"`.
pub(crate) fn has_instructions_flag(argv: &[String]) -> bool {
    let end = argv_option_end(argv);
    argv.get(1..end)
        .unwrap_or(&[])
        .iter()
        .any(|arg| arg == "--instructions" || arg.starts_with("--instructions="))
}

/// Reads, filters, concatenates, and validates user-supplied `--instructions`
/// files for `greptile-cli`.
///
/// - Returns `Ok(None)` when `paths` is empty.
/// - Excludes `.coderabbit.yaml` (ASCII case-insensitive).
/// - Fails closed with `Err(GreptileInstructionsLoadError::SymlinkRefused)` on
///   symlink encounters so the CLI exits `3`.
/// - Atomically omits the entire instruction payload if any non-excluded file
///   is unreadable, exceeds the aggregate byte cap, is invalid UTF-8, or
///   contains disallowed control characters.
pub(crate) fn load_greptile_instructions(
    worktree_root: &Path,
    paths: &[String],
) -> Result<Option<GreptileInstructionsPlan>, GreptileInstructionsLoadError> {
    if paths.is_empty() {
        return Ok(None);
    }

    let eligible: Vec<&String> = paths
        .iter()
        .filter(|path| !path.eq_ignore_ascii_case(CODERABBIT_CONFIG_PATH))
        .collect();
    if eligible.is_empty() {
        return Ok(Some(GreptileInstructionsPlan::Omitted(
            GreptileInstructionsOmitReason::OnlyCodeRabbitConfig,
        )));
    }

    let mut remaining_bytes = MAX_GREPTILE_INSTRUCTIONS_READ_BYTES;
    let mut chunks = Vec::with_capacity(eligible.len());

    for path in eligible {
        let bytes = match read_bounded_regular_file(worktree_root, path, remaining_bytes) {
            BoundedFileRead::Ok(bytes) => {
                let len = u64::try_from(bytes.len()).unwrap_or(remaining_bytes);
                remaining_bytes = remaining_bytes.saturating_sub(len);
                bytes
            }
            BoundedFileRead::Symlink => {
                return Err(GreptileInstructionsLoadError::SymlinkRefused { path: path.clone() });
            }
            BoundedFileRead::TooLarge => {
                return Ok(Some(GreptileInstructionsPlan::Omitted(
                    GreptileInstructionsOmitReason::TooLong { utf16_len: None },
                )));
            }
            BoundedFileRead::Missing
            | BoundedFileRead::NotRegularFile
            | BoundedFileRead::InvalidPath
            | BoundedFileRead::Unreadable => {
                return Ok(Some(GreptileInstructionsPlan::Omitted(
                    GreptileInstructionsOmitReason::Unreadable,
                )));
            }
        };

        let Ok(raw_text) = String::from_utf8(bytes) else {
            return Ok(Some(GreptileInstructionsPlan::Omitted(
                GreptileInstructionsOmitReason::InvalidUtf8,
            )));
        };

        let trimmed = trim_js_like(&raw_text);
        if has_disallowed_control_char(trimmed) {
            return Ok(Some(GreptileInstructionsPlan::Omitted(
                GreptileInstructionsOmitReason::ControlChars,
            )));
        }
        if !trimmed.is_empty() {
            chunks.push(trimmed.to_owned());
        }
    }

    let combined = chunks.join("\n\n");
    let combined = trim_js_like(&combined);
    if combined.is_empty() {
        return Ok(Some(GreptileInstructionsPlan::Omitted(
            GreptileInstructionsOmitReason::Empty,
        )));
    }

    let utf16_len = combined.encode_utf16().count();
    if utf16_len > MAX_GREPTILE_INSTRUCTIONS_UTF16_LEN {
        return Ok(Some(GreptileInstructionsPlan::Omitted(
            GreptileInstructionsOmitReason::TooLong {
                utf16_len: Some(utf16_len),
            },
        )));
    }

    Ok(Some(GreptileInstructionsPlan::Forward(combined.to_owned())))
}

/// Strips UTF-8 BOM (`\u{FEFF}`) and JS whitespace from both ends to match
/// Node/JS `String.prototype.trim()` (Rust's `str::trim()` treats `\u{0085}`
/// as whitespace while JS does not, and does not treat `\u{FEFF}` as whitespace).
fn trim_js_like(input: &str) -> &str {
    input.trim_matches(|c: char| (c.is_whitespace() && c != '\u{0085}') || c == '\u{FEFF}')
}

/// Matches `greptile` CLI v4.1.0's control-character check:
/// `/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/`.
fn has_disallowed_control_char(input: &str) -> bool {
    input
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
}

/// Local adapter wrapping the Greptile CLI (`greptile`).
///
/// [`Debug`] delegates to [`GreptileCliProfile`], which redacts `argv`,
/// `api_key_env`, and `env_passthrough`.
#[derive(Clone)]
pub struct GreptileCliAdapter {
    profile_id: ProviderName,
    profile: GreptileCliProfile,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for GreptileCliAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GreptileCliAdapter")
            .field("profile_id", &self.profile_id)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl GreptileCliAdapter {
    /// Creates a new [`GreptileCliAdapter`] for `profile_id`, `profile`, and `clock`.
    #[must_use]
    pub fn new(
        profile_id: ProviderName,
        profile: GreptileCliProfile,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            profile_id,
            profile,
            clock,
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
                exit_code: Some(code @ (2 | 6)),
                ..
            } => LocalOutcome::FailedConfig {
                reason: format!("greptile-cli rejected input or feature unavailable (exit {code})"),
            },
            SubprocessOutcome::Exited {
                exit_code: Some(code @ (1 | 4)),
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                duration_ms,
                ..
            } => {
                let cleaned = strip_terminal_and_control(&stderr);
                let lower = cleaned.to_ascii_lowercase();

                if lower.contains("there are no committed code changes to review") {
                    // Greptile reviews committed changes only; release quota and exit 0.
                    return LocalOutcome::Completed {
                        exit_code: code,
                        stdout,
                        stderr,
                        duration_ms,
                        reused: false,
                        review_skipped: true,
                    };
                }

                if matches_rolling_rate_limit(&lower) {
                    let retry_after = parse_greptile_retry_after(&cleaned, self.clock.now());
                    return LocalOutcome::RateLimited {
                        retry_after,
                        scope: LimitScope::RollingWindow,
                        reason: "greptile-cli rate limited".to_owned(),
                    };
                }

                if matches_config_or_auth_error(&lower) {
                    return LocalOutcome::FailedConfig {
                        reason:
                            "greptile-cli authentication, billing, or repository configuration error"
                                .to_owned(),
                    };
                }

                if matches_billing_exhausted(&lower) {
                    return LocalOutcome::RateLimited {
                        retry_after: None,
                        scope: LimitScope::BillingCycle,
                        reason: "greptile-cli credits or quota exhausted".to_owned(),
                    };
                }

                LocalOutcome::FailedTransient {
                    reason: format!("greptile-cli exited with status {code}"),
                    partial_stdout: non_empty(stdout),
                    partial_stdout_truncated: stdout_truncated,
                    stderr: non_empty(stderr),
                    stderr_truncated,
                }
            }
            SubprocessOutcome::Exited {
                exit_code: Some(code),
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                ..
            } => LocalOutcome::FailedTransient {
                reason: format!("greptile-cli exited with status {code}"),
                partial_stdout: non_empty(stdout),
                partial_stdout_truncated: stdout_truncated,
                stderr: non_empty(stderr),
                stderr_truncated,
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
                reason: format_signal_reason("greptile-cli", signal),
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
                reason: "greptile-cli timed out".to_owned(),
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
impl LocalAdapter for GreptileCliAdapter {
    fn profile_id(&self) -> &ProviderName {
        &self.profile_id
    }

    fn bucket(&self) -> &BucketId {
        &self.profile.bucket
    }

    async fn run(&self, rt: &LocalRuntime, timeout: Duration) -> LocalOutcome {
        if !rt.instructions.is_empty() && has_instructions_flag(&self.profile.argv) {
            return LocalOutcome::FailedConfig {
                reason: format!(
                    "greptile-cli profile `{}` already specifies `--instructions` in `argv` and cannot be combined with `--instructions`",
                    self.profile_id
                ),
            };
        }

        let owned_plan;
        let plan = if let Some(ref precomputed) = rt.greptile_instructions {
            Some(precomputed)
        } else if !rt.instructions.is_empty() {
            match load_greptile_instructions(&rt.worktree_root, &rt.instructions) {
                Ok(p) => {
                    owned_plan = p;
                    owned_plan.as_ref()
                }
                Err(GreptileInstructionsLoadError::SymlinkRefused { .. }) => {
                    return LocalOutcome::FailedConfig {
                        reason: "refused symlink while reading `--instructions` file".to_owned(),
                    };
                }
            }
        } else {
            None
        };

        let extra_args = match plan {
            Some(GreptileInstructionsPlan::Forward(text)) => {
                // Single `--instructions=<TEXT>` arg avoids ambiguous leading-`-`
                // markdown bullets on wrapper scripts while matching Commander.
                vec![format!("--instructions={text}")]
            }
            Some(GreptileInstructionsPlan::Omitted(reason)) => {
                warn!(
                    profile = %self.profile_id,
                    ?reason,
                    "omitting --instructions for greptile-cli"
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
        let outcome = run_subprocess(&spec, rt, timeout).await;
        self.classify(outcome)
    }
}

fn matches_rolling_rate_limit(lower: &str) -> bool {
    const TEMPLATES: &[&str] = &[
        "daily review limit reached for your organization",
        "rate_limited",
        "rate_limit_exceeded",
        "rate limit exceeded",
        "too many requests",
        "http 429",
        "status 429",
    ];
    TEMPLATES.iter().any(|tpl| lower.contains(tpl))
}

fn matches_billing_exhausted(lower: &str) -> bool {
    const TEMPLATES: &[&str] = &[
        "your organization has insufficient credits for this review",
        "monthly flex usage limit",
        "your trial review limit",
        "add credits in billing settings",
    ];
    TEMPLATES.iter().any(|tpl| lower.contains(tpl))
        || (lower.contains("billing required") && lower.contains("credit"))
        || (lower.contains("you've used all ") && lower.contains(" trial review"))
}

fn matches_config_or_auth_error(lower: &str) -> bool {
    const TEMPLATES: &[&str] = &[
        "not signed in.",
        "api key invalid or revoked",
        "session expired",
        "not part of a greptile organization",
        "github authorization expired",
        "run `greptile login",
        "run `greptile logout",
        "sign-in needs permission to run reviews",
        "code reviews are not enabled for this organization",
        "cli reviews require a paid plan",
        "billing plan does not include per-use cli reviews",
        "the free plan includes pr reviews only",
        "billing access is restricted",
        "reviews are paused",
        "connect your github/gitlab account to run cli reviews during your trial",
        "cli reviews are not enabled on this deployment",
        "this repository is not connected to greptile yet",
        "could not recognize this repository's git remote",
        "repositories are not supported by this command yet",
        "run this from inside a git repository",
        "does not have a git remote configured",
        "detached head",
        "could not find base branch",
        "could not find the default branch",
        "does not share history with the current branch",
    ];
    TEMPLATES.iter().any(|tpl| lower.contains(tpl))
}

fn parse_greptile_retry_after(
    cleaned_stderr: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<Duration> {
    let lower = cleaned_stderr.to_ascii_lowercase();
    let needle = "retry after ";
    let mut offset = 0usize;
    while let Some(rel_idx) = lower[offset..].find(needle) {
        let start = offset + rel_idx + needle.len();
        let rest = &cleaned_stderr[start..];
        let line = rest.lines().next().unwrap_or(rest);
        let candidate = line.trim().trim_end_matches('.').trim();
        if let Some(target) = parse_http_date(candidate, now) {
            let now_sec = truncate_seconds(now);
            let diff = truncate_seconds(target)
                .signed_duration_since(now_sec)
                .num_seconds();
            if diff <= 0 {
                return None;
            }
            let secs = u64::try_from(diff)
                .unwrap_or(MAX_HUMAN_DURATION_SECONDS)
                .min(MAX_HUMAN_DURATION_SECONDS);
            return Some(Duration::from_secs(secs));
        }
        offset = start;
    }

    parse_human_duration(cleaned_stderr)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn loader_handles_utf16_boundaries_bom_control_chars_utf8_and_redaction() {
        let dir = tempdir().unwrap();
        let repo = dir.path();
        let sentinel = "SECRET_INSTRUCTION_SENTINEL_XYZ";

        // Exactly 2,000 ASCII chars -> forwarded.
        fs::write(repo.join("ascii_ok.md"), "a".repeat(2_000)).unwrap();
        let ok = load_greptile_instructions(repo, &["ascii_ok.md".to_owned()])
            .unwrap()
            .unwrap();
        assert!(matches!(ok, GreptileInstructionsPlan::Forward(ref s) if s.len() == 2_000));

        // 2,001 ASCII chars -> omitted.
        fs::write(repo.join("ascii_over.md"), "a".repeat(2_001)).unwrap();
        assert_eq!(
            load_greptile_instructions(repo, &["ascii_over.md".to_owned()])
                .unwrap()
                .unwrap(),
            GreptileInstructionsPlan::Omitted(GreptileInstructionsOmitReason::TooLong {
                utf16_len: Some(2_001)
            })
        );

        // 1,000 4-byte emoji = 2,000 UTF-16 code units -> forwarded.
        fs::write(repo.join("emoji_ok.md"), "😀".repeat(1_000)).unwrap();
        assert!(matches!(
            load_greptile_instructions(repo, &["emoji_ok.md".to_owned()])
                .unwrap()
                .unwrap(),
            GreptileInstructionsPlan::Forward(_)
        ));

        // 1,001 4-byte emoji = 2,002 UTF-16 code units -> omitted.
        fs::write(repo.join("emoji_over.md"), "😀".repeat(1_001)).unwrap();
        assert_eq!(
            load_greptile_instructions(repo, &["emoji_over.md".to_owned()])
                .unwrap()
                .unwrap(),
            GreptileInstructionsPlan::Omitted(GreptileInstructionsOmitReason::TooLong {
                utf16_len: Some(2_002)
            })
        );

        // Exceeding aggregate 128 KiB read cap -> TooLong { utf16_len: None }.
        fs::write(
            repo.join("huge.md"),
            " ".repeat(usize::try_from(MAX_GREPTILE_INSTRUCTIONS_READ_BYTES).unwrap() + 1),
        )
        .unwrap();
        assert_eq!(
            load_greptile_instructions(repo, &["huge.md".to_owned()])
                .unwrap()
                .unwrap(),
            GreptileInstructionsPlan::Omitted(GreptileInstructionsOmitReason::TooLong {
                utf16_len: None
            })
        );

        // BOM-only and whitespace-only -> Empty.
        fs::write(repo.join("bom.md"), "\u{FEFF}  \n\t \u{FEFF}").unwrap();
        assert_eq!(
            load_greptile_instructions(repo, &["bom.md".to_owned()])
                .unwrap()
                .unwrap(),
            GreptileInstructionsPlan::Omitted(GreptileInstructionsOmitReason::Empty)
        );

        // Disallowed control chars (\x07, \x00, leading/trailing NEL \u{0085}) -> ControlChars.
        fs::write(repo.join("good.md"), "good rule").unwrap();
        fs::write(repo.join("ctrl.md"), format!("{sentinel}\x07bad")).unwrap();
        assert_eq!(
            load_greptile_instructions(repo, &["good.md".to_owned(), "ctrl.md".to_owned()])
                .unwrap()
                .unwrap(),
            GreptileInstructionsPlan::Omitted(GreptileInstructionsOmitReason::ControlChars)
        );
        fs::write(repo.join("nel.md"), "\u{0085}hello").unwrap();
        assert_eq!(
            load_greptile_instructions(repo, &["nel.md".to_owned()])
                .unwrap()
                .unwrap(),
            GreptileInstructionsPlan::Omitted(GreptileInstructionsOmitReason::ControlChars)
        );

        // `Retry after <HTTP-date>.` takes precedence over incidental durations in prose.
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-25T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert_eq!(
            parse_greptile_retry_after(
                "error: 24h limit reached. Retry after Fri, 25 Dec 2026 12:02:00 GMT.",
                now
            ),
            Some(Duration::from_secs(120))
        );
        // Past HTTP-date returns None instead of falling back to an incidental duration.
        assert_eq!(
            parse_greptile_retry_after(
                "error: 24h limit reached. Retry after Fri, 25 Dec 2026 11:59:00 GMT.",
                now
            ),
            None
        );

        // Invalid UTF-8 -> InvalidUtf8 (atomic across multiple files).
        fs::write(repo.join("bad_utf8.md"), [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(
            load_greptile_instructions(repo, &["good.md".to_owned(), "bad_utf8.md".to_owned()])
                .unwrap()
                .unwrap(),
            GreptileInstructionsPlan::Omitted(GreptileInstructionsOmitReason::InvalidUtf8)
        );

        // Only `.coderabbit.yaml` -> OnlyCodeRabbitConfig.
        fs::write(repo.join(".coderabbit.yaml"), "version: 3\n").unwrap();
        assert_eq!(
            load_greptile_instructions(repo, &[".coderabbit.yaml".to_owned()])
                .unwrap()
                .unwrap(),
            GreptileInstructionsPlan::Omitted(GreptileInstructionsOmitReason::OnlyCodeRabbitConfig)
        );

        // Debug output never prints raw instruction text.
        let plan = GreptileInstructionsPlan::Forward(sentinel.to_owned());
        let dbg = format!("{plan:?}");
        assert!(!dbg.contains(sentinel), "Debug leaked sentinel: {dbg}");
        assert!(dbg.contains("REDACTED"));

        assert_eq!(MAX_GREPTILE_INSTRUCTIONS_UTF16_LEN, 2_000);
    }
}
