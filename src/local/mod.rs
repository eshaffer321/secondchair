//! Local CLI execution interface, adapters, state, and failover cascade.
//!
//! Purely local to M1A: zero `reqwest`, zero GitHub types, and zero PR state.
//! [`run_local`] executes ordered local profiles using the three-step unlocked
//! lifecycle on [`state::FileLocalStore`] (`reserve` → unlocked `adapter.run()`
//! → `settle`), reusing [`state::BucketCandidate::from_profile`] so each
//! profile persists its own `expires_at` deadline.

pub mod agy_cli;
pub mod coderabbit_cli;
pub mod codex_cli;
pub mod command;
pub mod cubic_cli;
pub mod diff_filter;
pub mod greptile_cli;
pub mod instructions;
pub mod state;
pub mod subprocess;

use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Serialize;
use tracing::debug;

use crate::clock::Clock;
use crate::config::{DEFAULT_COMMAND_TIMEOUT_SECONDS, LocalProfileConfig};
use crate::duration::{MAX_HUMAN_DURATION_SECONDS, parse_human_duration};
use crate::env::EnvLookup;
use crate::error::{StateError, exit_code};
use crate::local::agy_cli::{AgyCliAdapter, QUOTA_FLOOR_REACHED_REASON};
use crate::local::coderabbit_cli::{CodeRabbitCliAdapter, PAID_CREDITS_CONFIRMATION_REASON};
use crate::local::codex_cli::CodexCliAdapter;
use crate::local::command::CommandAdapter;
use crate::local::cubic_cli::CubicCliAdapter;
use crate::local::diff_filter::DiffFilterSummary;
use crate::local::greptile_cli::GreptileCliAdapter;
use crate::local::instructions::InlineInstructionsPlan;
use crate::local::state::{
    BucketCandidate, CooldownReason, CooldownSpec, FileLocalStore, ReservationSettlement,
    SkipReason,
};
use crate::local::subprocess::non_empty;
use crate::quota::{
    clamped_retry_after_seconds, compute_rate_limit_until, parse_http_date, truncate_seconds,
};
use crate::types::{BucketId, CommitSha, CooldownKind, LimitScope, ProviderName, RepoSlug};

/// Maximum number of UTF-8 bytes retained per diagnostic stream (`stderr` /
/// `partial_stdout`) on [`LocalAttemptOutcome::FailedTransient`].
pub const MAX_DIAGNOSTIC_SNIPPET_BYTES: usize = 4_096;

/// Trivial scalar `env_passthrough` values excluded from redaction so flags
/// such as `DEBUG=1` or `CI=true` do not corrupt diagnostic text.
/// (`api_key_env` is always redacted regardless of value.)
const TRIVIAL_PASSTHROUGH_VALUES: &[&str] = &["0", "1", "true", "false"];

/// Runtime context supplied to [`LocalAdapter::run`].
///
/// [`fmt::Debug`] redacts `env` so environment variable values are never
/// formatted.
pub struct LocalRuntime {
    pub worktree_root: PathBuf,
    pub base_ref: String,
    pub head_sha: Option<CommitSha>,
    pub repo: Option<RepoSlug>,
    pub env: Arc<dyn EnvLookup>,
    pub fresh: bool,
    pub instructions: Vec<String>,
    pub prepend_coderabbit_yaml: bool,
    pub greptile_instructions: Option<InlineInstructionsPlan>,
    pub cubic_instructions: Option<InlineInstructionsPlan>,
    pub review_ignore: Vec<String>,
}

impl fmt::Debug for LocalRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalRuntime")
            .field("worktree_root", &self.worktree_root)
            .field("base_ref", &self.base_ref)
            .field("head_sha", &self.head_sha)
            .field("repo", &self.repo)
            .field("fresh", &self.fresh)
            .field("instructions_count", &self.instructions.len())
            .field("prepend_coderabbit_yaml", &self.prepend_coderabbit_yaml)
            .field("greptile_instructions", &self.greptile_instructions)
            .field("cubic_instructions", &self.cubic_instructions)
            .field("review_ignore_count", &self.review_ignore.len())
            .field("env", &"[REDACTED]")
            .finish()
    }
}

/// Terminal outcome returned by a single [`LocalAdapter::run`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalOutcome {
    Completed {
        exit_code: i32,
        stdout: String,
        stderr: String,
        duration_ms: u64,
        /// True if the CLI reused a previous checkpoint (do not debit quota).
        reused: bool,
        /// True if no review ran (e.g., no changes; release reservation).
        review_skipped: bool,
    },
    /// Severity gate triggered (e.g., `coderabbit review --agent --gate major`, exit 2).
    /// Counts as a completed review; does NOT cascade to fallback.
    GateFailed {
        exit_code: i32,
        stdout: String,
        stderr: String,
        duration_ms: u64,
    },
    RateLimited {
        retry_after: Option<Duration>,
        scope: LimitScope,
        reason: String,
    },
    FailedTransient {
        reason: String,
        partial_stdout: Option<String>,
        partial_stdout_truncated: bool,
        stderr: Option<String>,
        stderr_truncated: bool,
    },
    FailedConfig {
        reason: String,
    },
}

/// Internal adapter contract for executing a single local reviewer profile.
#[async_trait]
pub trait LocalAdapter: Send + Sync {
    fn profile_id(&self) -> &ProviderName;
    fn bucket(&self) -> &BucketId;
    async fn run(&self, rt: &LocalRuntime, timeout: Duration) -> LocalOutcome;

    /// Executes this adapter and returns optional diff-filter metadata and
    /// non-fatal warnings alongside the [`LocalOutcome`].
    async fn run_with_context(
        &self,
        rt: &LocalRuntime,
        timeout: Duration,
    ) -> (LocalOutcome, Option<DiffFilterSummary>, Vec<String>) {
        (self.run(rt, timeout).await, None, Vec::new())
    }
}

/// Constructs the concrete [`LocalAdapter`] corresponding to `profile`.
#[must_use]
pub fn adapter_for_profile(
    profile_id: ProviderName,
    profile: &LocalProfileConfig,
    clock: Arc<dyn Clock>,
) -> Box<dyn LocalAdapter> {
    match profile {
        LocalProfileConfig::CodeRabbitCli(cfg) => {
            Box::new(CodeRabbitCliAdapter::new(profile_id, cfg.clone()))
        }
        LocalProfileConfig::AgyCli(cfg) => {
            Box::new(AgyCliAdapter::new(profile_id, cfg.clone(), clock))
        }
        LocalProfileConfig::CodexCli(cfg) => {
            Box::new(CodexCliAdapter::new(profile_id, cfg.clone(), clock))
        }
        LocalProfileConfig::GreptileCli(cfg) => {
            Box::new(GreptileCliAdapter::new(profile_id, cfg.clone(), clock))
        }
        LocalProfileConfig::CubicCli(cfg) => {
            Box::new(CubicCliAdapter::new(profile_id, cfg.clone(), clock))
        }
        LocalProfileConfig::Command(cfg) => Box::new(CommandAdapter::new(profile_id, cfg.clone())),
    }
}

/// Options controlling [`run_local`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LocalRunOptions {
    /// When `true`, evaluate readiness read-only without writing state,
    /// creating lock files/directories, or spawning any subprocesses.
    pub dry_run: bool,
}

/// Record of a profile skipped prior to execution because its bucket was in
/// cooldown or had reached a quota cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalSkippedProfile {
    pub profile: ProviderName,
    pub bucket: BucketId,
    pub reason: SkipReason,
}

/// Sanitized outcome summary recorded for each executed profile in a
/// [`LocalRunReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LocalAttemptOutcome {
    Completed {
        exit_code: i32,
        duration_ms: u64,
        reused: bool,
        review_skipped: bool,
    },
    GateFailed {
        exit_code: i32,
        duration_ms: u64,
    },
    RateLimited {
        scope: LimitScope,
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_seconds: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cooldown_until: Option<DateTime<Utc>>,
        reason: String,
    },
    FailedTransient {
        reason: String,
        has_partial_stdout: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        partial_stdout: Option<String>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        partial_stdout_truncated: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        stderr: Option<String>,
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        stderr_truncated: bool,
    },
    FailedConfig {
        reason: String,
    },
}

/// Audit entry for a single profile reserved and executed during [`run_local`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LocalAttemptRecord {
    pub profile: ProviderName,
    pub bucket: BucketId,
    pub outcome: LocalAttemptOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_filter: Option<DiffFilterSummary>,
    #[serde(skip)]
    pub(crate) diff_warnings: Vec<String>,
}

/// Structured, exit-code-mappable report returned by [`run_local`].
///
/// For non-dry-run variants, `attempts` records every reserved and executed
/// profile in execution order (including the terminating `Completed` or
/// `GateFailed` attempt, when present).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum LocalRunReport {
    Completed {
        profile: ProviderName,
        bucket: BucketId,
        exit_code: i32,
        duration_ms: u64,
        reused: bool,
        review_skipped: bool,
        stdout: String,
        stderr: String,
        skipped: Vec<LocalSkippedProfile>,
        attempts: Vec<LocalAttemptRecord>,
    },
    GateFailed {
        profile: ProviderName,
        bucket: BucketId,
        exit_code: i32,
        duration_ms: u64,
        stdout: String,
        stderr: String,
        skipped: Vec<LocalSkippedProfile>,
        attempts: Vec<LocalAttemptRecord>,
    },
    AllExhausted {
        skipped: Vec<LocalSkippedProfile>,
        attempts: Vec<LocalAttemptRecord>,
    },
    AllFailed {
        skipped: Vec<LocalSkippedProfile>,
        attempts: Vec<LocalAttemptRecord>,
    },
    DryRunSelected {
        profile: ProviderName,
        bucket: BucketId,
        skipped: Vec<LocalSkippedProfile>,
    },
    DryRunAllExhausted {
        skipped: Vec<LocalSkippedProfile>,
    },
}

impl LocalRunReport {
    /// Returns the numeric CLI exit code defined in
    /// `docs/design/04-adapters-cli-and-actions.md`.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Completed { .. } | Self::DryRunSelected { .. } => exit_code::SUCCESS,
            Self::GateFailed { .. } => exit_code::USAGE_OR_VALIDATION,
            Self::AllExhausted { .. } | Self::DryRunAllExhausted { .. } => exit_code::ALL_EXHAUSTED,
            Self::AllFailed { .. } => exit_code::ALL_PROVIDERS_FAILED,
        }
    }

    /// Returns the [`ExitCode`] corresponding to [`Self::exit_code`].
    pub fn process_exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code())
    }

    /// Returns deduplicated diff-filter warnings recorded across executed
    /// attempts in first-seen order.
    #[must_use]
    pub fn diff_warnings(&self) -> Vec<String> {
        let attempts = match self {
            Self::Completed { attempts, .. }
            | Self::GateFailed { attempts, .. }
            | Self::AllExhausted { attempts, .. }
            | Self::AllFailed { attempts, .. } => attempts.as_slice(),
            Self::DryRunSelected { .. } | Self::DryRunAllExhausted { .. } => &[],
        };
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for attempt in attempts {
            for warning in &attempt.diff_warnings {
                if seen.insert(warning.clone()) {
                    out.push(warning.clone());
                }
            }
        }
        out
    }
}

/// Executes the ordered local failover cascade over `profiles`.
///
/// Profiles should be resolved via [`crate::config::resolve_local_profiles`];
/// even if a caller supplies duplicate profile IDs, each profile is evaluated
/// and executed at most once within a single call.
///
/// On Unix, child processes run in their own process group (`process_group(0)`),
/// so terminal `SIGINT`/`SIGTERM` is delivered only to `secondchair`. Slice
/// 1A.4's CLI entrypoint should catch termination signals (via `tokio::signal`)
/// and drop the returned future so the active process group is killed.
pub async fn run_local(
    profiles: &[(&ProviderName, &LocalProfileConfig)],
    store: &FileLocalStore,
    rt: &LocalRuntime,
    options: LocalRunOptions,
) -> Result<LocalRunReport, StateError> {
    let clock = store.clock();
    let entries: Vec<(&LocalProfileConfig, Box<dyn LocalAdapter>)> = profiles
        .iter()
        .map(|(id, profile)| {
            (
                *profile,
                adapter_for_profile((*id).clone(), profile, Arc::clone(&clock)),
            )
        })
        .collect();
    run_local_with_adapters(&entries, store, rt, options).await
}

pub(crate) async fn run_local_with_adapters(
    entries: &[(&LocalProfileConfig, Box<dyn LocalAdapter>)],
    store: &FileLocalStore,
    rt: &LocalRuntime,
    options: LocalRunOptions,
) -> Result<LocalRunReport, StateError> {
    if entries.is_empty() {
        return Ok(if options.dry_run {
            LocalRunReport::DryRunAllExhausted {
                skipped: Vec::new(),
            }
        } else {
            LocalRunReport::AllExhausted {
                skipped: Vec::new(),
                attempts: Vec::new(),
            }
        });
    }

    if options.dry_run {
        return run_dry(entries, store).await;
    }

    let max_timeout = entries
        .iter()
        .map(|(profile, _)| Duration::from_secs(profile.timeout_seconds()))
        .max()
        .unwrap_or(Duration::from_secs(DEFAULT_COMMAND_TIMEOUT_SECONDS));

    let mut attempted: BTreeSet<ProviderName> = BTreeSet::new();
    let mut skipped_profiles: BTreeSet<ProviderName> = BTreeSet::new();
    let mut skipped = Vec::new();
    let mut attempts = Vec::new();
    let mut cursor = 0usize;

    while cursor < entries.len() {
        let mut batch_indices = Vec::new();
        let mut candidates = Vec::new();
        let mut seen_in_batch: BTreeSet<&ProviderName> = BTreeSet::new();

        for (idx, (profile, adapter)) in entries.iter().enumerate().skip(cursor) {
            let id = adapter.profile_id();
            if attempted.contains(id) || skipped_profiles.contains(id) || !seen_in_batch.insert(id)
            {
                continue;
            }
            batch_indices.push(idx);
            candidates.push(BucketCandidate::from_profile(profile));
        }

        if candidates.is_empty() {
            break;
        }

        let reserve_outcome = store.reserve(candidates, max_timeout).await?;

        for (local_idx, bucket, reason) in reserve_outcome.skipped {
            let orig_idx = batch_indices[local_idx];
            let profile_id = entries[orig_idx].1.profile_id().clone();
            if skipped_profiles.insert(profile_id.clone()) {
                skipped.push(LocalSkippedProfile {
                    profile: profile_id,
                    bucket,
                    reason,
                });
            }
        }

        let Some((local_idx, reservation)) = reserve_outcome.reserved else {
            break;
        };

        let orig_idx = batch_indices[local_idx];
        cursor = orig_idx + 1;
        let (profile, adapter) = &entries[orig_idx];
        let profile_id = adapter.profile_id().clone();
        let bucket = reservation.bucket.clone();
        attempted.insert(profile_id.clone());

        let timeout = Duration::from_secs(profile.timeout_seconds());
        debug!(
            profile = %profile_id,
            bucket = %bucket,
            reservation_id = %reservation.id,
            timeout_seconds = profile.timeout_seconds(),
            "executing reserved local profile"
        );

        let (outcome, diff_filter, diff_warnings) = adapter.run_with_context(rt, timeout).await;

        match outcome {
            LocalOutcome::Completed {
                exit_code: code,
                stdout,
                stderr,
                duration_ms,
                reused,
                review_skipped,
            } => {
                let settlement = if reused || review_skipped {
                    ReservationSettlement::Release { cooldown: None }
                } else {
                    ReservationSettlement::Keep { succeeded: true }
                };
                let applied = store.settle(reservation.id.clone(), settlement).await?;
                debug!(
                    profile = %profile_id,
                    reservation_id = %reservation.id,
                    settled = applied,
                    reused,
                    review_skipped,
                    duration_ms,
                    "local profile completed"
                );
                attempts.push(LocalAttemptRecord {
                    profile: profile_id.clone(),
                    bucket: bucket.clone(),
                    outcome: LocalAttemptOutcome::Completed {
                        exit_code: code,
                        duration_ms,
                        reused,
                        review_skipped,
                    },
                    diff_filter,
                    diff_warnings,
                });
                return Ok(LocalRunReport::Completed {
                    profile: profile_id,
                    bucket,
                    exit_code: code,
                    duration_ms,
                    reused,
                    review_skipped,
                    stdout,
                    stderr,
                    skipped,
                    attempts,
                });
            }
            LocalOutcome::GateFailed {
                exit_code: code,
                stdout,
                stderr,
                duration_ms,
            } => {
                let applied = store
                    .settle(
                        reservation.id.clone(),
                        ReservationSettlement::Keep { succeeded: true },
                    )
                    .await?;
                debug!(
                    profile = %profile_id,
                    reservation_id = %reservation.id,
                    settled = applied,
                    exit_code = code,
                    duration_ms,
                    "local profile triggered severity gate"
                );
                attempts.push(LocalAttemptRecord {
                    profile: profile_id.clone(),
                    bucket: bucket.clone(),
                    outcome: LocalAttemptOutcome::GateFailed {
                        exit_code: code,
                        duration_ms,
                    },
                    diff_filter,
                    diff_warnings,
                });
                return Ok(LocalRunReport::GateFailed {
                    profile: profile_id,
                    bucket,
                    exit_code: code,
                    duration_ms,
                    stdout,
                    stderr,
                    skipped,
                    attempts,
                });
            }
            LocalOutcome::RateLimited {
                retry_after,
                scope,
                reason,
            } => {
                let now = store.now();
                let cooldown = compute_cooldown_spec(now, profile, scope, retry_after, &reason);
                let cooldown_until = cooldown.map(|spec| spec.until);
                let retry_after_seconds = retry_after
                    .filter(|d| !d.is_zero())
                    .map(|d| clamped_retry_after_seconds(d, scope));
                let applied = store
                    .settle(
                        reservation.id.clone(),
                        ReservationSettlement::Release { cooldown },
                    )
                    .await?;
                debug!(
                    profile = %profile_id,
                    reservation_id = %reservation.id,
                    settled = applied,
                    ?scope,
                    "local profile rate limited; cascading"
                );
                attempts.push(LocalAttemptRecord {
                    profile: profile_id,
                    bucket,
                    outcome: LocalAttemptOutcome::RateLimited {
                        scope,
                        retry_after_seconds,
                        cooldown_until,
                        reason,
                    },
                    diff_filter,
                    diff_warnings,
                });
            }
            LocalOutcome::FailedTransient {
                reason,
                partial_stdout,
                partial_stdout_truncated,
                stderr,
                stderr_truncated,
            } => {
                let needles = collect_redaction_needles(profile, rt.env.as_ref());
                let (partial_stdout, partial_stdout_truncated) =
                    sanitize_diagnostic_tail(partial_stdout, partial_stdout_truncated, &needles);
                let (stderr, stderr_truncated) =
                    sanitize_diagnostic_tail(stderr, stderr_truncated, &needles);
                let has_partial_stdout = partial_stdout.is_some();
                let has_stderr = stderr.is_some();
                let applied = store
                    .settle(
                        reservation.id.clone(),
                        ReservationSettlement::Release { cooldown: None },
                    )
                    .await?;
                debug!(
                    profile = %profile_id,
                    reservation_id = %reservation.id,
                    settled = applied,
                    has_partial_stdout,
                    partial_stdout_truncated,
                    has_stderr,
                    stderr_truncated,
                    "local profile failed transiently; cascading"
                );
                attempts.push(LocalAttemptRecord {
                    profile: profile_id,
                    bucket,
                    outcome: LocalAttemptOutcome::FailedTransient {
                        reason,
                        has_partial_stdout,
                        partial_stdout,
                        partial_stdout_truncated,
                        stderr,
                        stderr_truncated,
                    },
                    diff_filter,
                    diff_warnings,
                });
            }
            LocalOutcome::FailedConfig { reason } => {
                let applied = store
                    .settle(
                        reservation.id.clone(),
                        ReservationSettlement::Release { cooldown: None },
                    )
                    .await?;
                debug!(
                    profile = %profile_id,
                    reservation_id = %reservation.id,
                    settled = applied,
                    reason = %reason,
                    "local profile failed configuration check; cascading"
                );
                attempts.push(LocalAttemptRecord {
                    profile: profile_id,
                    bucket,
                    outcome: LocalAttemptOutcome::FailedConfig { reason },
                    diff_filter,
                    diff_warnings,
                });
            }
        }
    }

    let any_non_exhaustion_failure = attempts.iter().any(|attempt| {
        matches!(
            attempt.outcome,
            LocalAttemptOutcome::FailedTransient { .. } | LocalAttemptOutcome::FailedConfig { .. }
        )
    });

    Ok(if any_non_exhaustion_failure {
        LocalRunReport::AllFailed { skipped, attempts }
    } else {
        LocalRunReport::AllExhausted { skipped, attempts }
    })
}

async fn run_dry(
    entries: &[(&LocalProfileConfig, Box<dyn LocalAdapter>)],
    store: &FileLocalStore,
) -> Result<LocalRunReport, StateError> {
    let mut state = store.load().await?;
    let now = truncate_seconds(store.now());
    state.prune_expired(now);

    let mut seen: BTreeSet<&ProviderName> = BTreeSet::new();
    let mut skipped = Vec::new();
    for (profile, adapter) in entries {
        let id = adapter.profile_id();
        if !seen.insert(id) {
            continue;
        }
        let candidate = BucketCandidate::from_profile(profile);
        match state.check_bucket_readiness(&candidate.bucket, &candidate.limits, now) {
            Ok(()) => {
                return Ok(LocalRunReport::DryRunSelected {
                    profile: id.clone(),
                    bucket: candidate.bucket,
                    skipped,
                });
            }
            Err(reason) => {
                skipped.push(LocalSkippedProfile {
                    profile: id.clone(),
                    bucket: candidate.bucket,
                    reason,
                });
            }
        }
    }

    Ok(LocalRunReport::DryRunAllExhausted { skipped })
}

fn is_trivial_passthrough_value(value: &str) -> bool {
    TRIVIAL_PASSTHROUGH_VALUES
        .iter()
        .any(|trivial| value.eq_ignore_ascii_case(trivial))
}

pub(crate) fn collect_redaction_needles(
    profile: &LocalProfileConfig,
    env: &dyn EnvLookup,
) -> Vec<String> {
    let mut needles = BTreeSet::new();
    if let Some(key) = profile.api_key_env()
        && let Some(value) = env.get(key)
    {
        let cleaned = strip_terminal_and_control(&value);
        if !cleaned.is_empty() {
            needles.insert(cleaned);
        }
    }
    for key in profile.env_passthrough() {
        if let Some(value) = env.get(key) {
            let cleaned = strip_terminal_and_control(&value);
            if !cleaned.is_empty() && !is_trivial_passthrough_value(&cleaned) {
                needles.insert(cleaned);
            }
        }
    }
    let mut sorted: Vec<String> = needles.into_iter().collect();
    sorted.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    sorted
}

fn sanitize_diagnostic_tail(
    raw: Option<String>,
    upstream_truncated: bool,
    needles: &[String],
) -> (Option<String>, bool) {
    let Some(raw) = raw else {
        return (None, upstream_truncated);
    };
    // Strip ANSI/control/bidi characters BEFORE redacting so split secrets
    // (e.g., `SEC\x1b[0mRET` or `SEC\u{202e}RET`) cannot evade matching and
    // reassemble afterward.
    let cleaned = strip_terminal_and_control(&raw);
    let (tail, tail_trimmed) =
        redact_and_tail_bounded(&cleaned, needles, MAX_DIAGNOSTIC_SNIPPET_BYTES);
    let truncated = upstream_truncated || tail_trimmed;
    (non_empty(tail), truncated)
}

/// Bounded tail accumulator that never retains more than roughly
/// `2 * max_bytes` bytes while streaming redacted output, preventing repeated
/// short secrets in a `10 MiB` stream from expanding memory before truncation.
struct BoundedTail {
    buf: String,
    max_bytes: usize,
    trimmed: bool,
}

impl BoundedTail {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: String::with_capacity(max_bytes.saturating_mul(2).min(16 * 1024)),
            max_bytes,
            trimmed: false,
        }
    }

    fn push_str(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        if text.len() > self.max_bytes {
            self.buf.clear();
            self.trimmed = true;
            let start = tail_char_boundary(text, self.max_bytes);
            self.buf.push_str(&text[start..]);
            return;
        }
        self.buf.push_str(text);
        if self.buf.len() >= self.max_bytes.saturating_mul(2) {
            self.compact();
        }
    }

    fn compact(&mut self) {
        if self.buf.len() > self.max_bytes {
            let start = tail_char_boundary(&self.buf, self.max_bytes);
            self.buf.drain(..start);
            self.trimmed = true;
        }
    }

    fn finish(mut self) -> (String, bool) {
        self.compact();
        (self.buf, self.trimmed)
    }
}

fn tail_char_boundary(text: &str, max_bytes: usize) -> usize {
    let mut start = text.len().saturating_sub(max_bytes);
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    start
}

/// Single-pass left-to-right redaction that merges overlapping secret match
/// spans into one `[REDACTED]` marker (so overlapping secrets leave no
/// unmatched suffix), never re-scans inserted `[REDACTED]` markers, and keeps
/// only the UTF-8-safe trailing `max_bytes` bytes in bounded memory.
pub(crate) fn redact_and_tail_bounded(
    input: &str,
    needles: &[String],
    max_bytes: usize,
) -> (String, bool) {
    if input.is_empty() {
        return (String::new(), false);
    }
    if needles.is_empty() {
        if input.len() > max_bytes {
            let start = tail_char_boundary(input, max_bytes);
            return (input[start..].to_owned(), true);
        }
        return (input.to_owned(), false);
    }

    let mut tail = BoundedTail::new(max_bytes);
    let mut emitted_up_to = 0usize;
    let mut active_span: Option<(usize, usize)> = None;
    let mut idx = 0usize;

    while idx < input.len() {
        let rest = &input[idx..];
        let first = rest.as_bytes()[0];
        let match_len = needles
            .iter()
            .find(|n| n.as_bytes()[0] == first && rest.starts_with(n.as_str()))
            .map(String::len);

        if let Some(len) = match_len {
            let match_end = idx + len;
            match &mut active_span {
                Some((_span_start, span_end)) if idx < *span_end => {
                    if match_end > *span_end {
                        *span_end = match_end;
                    }
                }
                Some((span_start, span_end)) => {
                    tail.push_str(&input[emitted_up_to..*span_start]);
                    tail.push_str("[REDACTED]");
                    emitted_up_to = *span_end;
                    active_span = Some((idx, match_end));
                }
                None => {
                    active_span = Some((idx, match_end));
                }
            }
        } else if let Some((span_start, span_end)) = active_span
            && idx >= span_end
        {
            tail.push_str(&input[emitted_up_to..span_start]);
            tail.push_str("[REDACTED]");
            emitted_up_to = span_end;
            active_span = None;
        }

        let ch = rest.chars().next().expect("idx < input.len()");
        idx += ch.len_utf8();
    }

    if let Some((span_start, span_end)) = active_span {
        tail.push_str(&input[emitted_up_to..span_start]);
        tail.push_str("[REDACTED]");
        emitted_up_to = span_end;
    }
    tail.push_str(&input[emitted_up_to..]);
    tail.finish()
}

pub(crate) fn strip_terminal_and_control(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    skip_csi(&mut chars);
                }
                Some(']') => {
                    chars.next();
                    skip_osc(&mut chars);
                }
                Some(c) if ('\x20'..='\x2f').contains(&c) => {
                    chars.next();
                    while let Some(&next) = chars.peek() {
                        if ('\x20'..='\x2f').contains(&next) {
                            chars.next();
                        } else {
                            if ('\x30'..='\x7e').contains(&next) {
                                chars.next();
                            }
                            break;
                        }
                    }
                }
                Some(c) if ('\x30'..='\x7e').contains(&c) => {
                    chars.next();
                }
                _ => {}
            },
            '\u{9b}' => skip_csi(&mut chars),
            '\u{9d}' => skip_osc(&mut chars),
            '\n' | '\t' => out.push(ch),
            '\x00'..='\x1f'
            | '\x7f'
            | '\u{80}'..='\u{9f}'
            | '\u{061c}'
            | '\u{200e}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn skip_csi(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&next) = chars.peek() {
        if ('\x30'..='\x3f').contains(&next) {
            chars.next();
        } else {
            break;
        }
    }
    while let Some(&next) = chars.peek() {
        if ('\x20'..='\x2f').contains(&next) {
            chars.next();
        } else {
            break;
        }
    }
    if let Some(&next) = chars.peek()
        && ('\x40'..='\x7e').contains(&next)
    {
        chars.next();
    }
}

fn skip_osc(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while let Some(&next) = chars.peek() {
        match next {
            '\x07' | '\u{9c}' => {
                chars.next();
                break;
            }
            '\x1b' => {
                // Consume ST (`ESC \`), or leave any other ESC sequence for the outer loop.
                let mut lookahead = chars.clone();
                lookahead.next();
                if lookahead.peek() == Some(&'\\') {
                    chars.next();
                    chars.next();
                }
                break;
            }
            '\n' => break,
            _ => {
                chars.next();
            }
        }
    }
}

/// Extracts a positive retry delay from ANSI-stripped CLI output, preferring
/// an explicit `Retry after <RFC 9110 HTTP-date>` phrase over human durations
/// in prose (and returning `None` if an explicit HTTP-date is in the past).
pub(crate) fn parse_retry_after(cleaned_text: &str, now: DateTime<Utc>) -> Option<Duration> {
    let lower = cleaned_text.to_ascii_lowercase();
    let needle = "retry after ";
    let mut offset = 0usize;
    while let Some(rel_idx) = lower[offset..].find(needle) {
        let start = offset + rel_idx + needle.len();
        let rest = &cleaned_text[start..];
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

    parse_human_duration(cleaned_text)
}

#[derive(serde::Deserialize)]
struct NdjsonTypeOnly {
    #[serde(rename = "type")]
    kind: Option<String>,
}

/// Returns `true` if `line` (ignoring surrounding whitespace) is a valid JSON
/// object whose `"type"` string equals one of `types`.
pub(crate) fn is_ndjson_event_of_type(line: &str, types: &[&str]) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return false;
    }
    serde_json::from_str::<NdjsonTypeOnly>(trimmed)
        .ok()
        .and_then(|event| event.kind)
        .is_some_and(|kind| types.contains(&kind.as_str()))
}

/// Removes segments matching `should_drop` from `stdout`, preserving every
/// other segment and its exact line ending (`\n`, `\r\n`, or absent trailing
/// newline) byte-for-byte.
pub(crate) fn strip_lines_matching(stdout: &str, should_drop: impl Fn(&str) -> bool) -> String {
    let mut out = String::with_capacity(stdout.len());
    for segment in stdout.split_inclusive('\n') {
        if !should_drop(segment) {
            out.push_str(segment);
        }
    }
    out
}

/// Removes valid NDJSON lines whose `"type"` string matches any entry in
/// `drop_types`, preserving every other segment and its exact line ending
/// (`\n`, `\r\n`, or absent trailing newline) byte-for-byte.
pub(crate) fn strip_ndjson_events_by_type(stdout: &str, drop_types: &[&str]) -> String {
    strip_lines_matching(stdout, |segment| {
        is_ndjson_event_of_type(segment, drop_types)
    })
}

fn compute_cooldown_spec(
    now: DateTime<Utc>,
    profile: &LocalProfileConfig,
    scope: LimitScope,
    retry_after: Option<Duration>,
    reason: &str,
) -> Option<CooldownSpec> {
    let until = compute_rate_limit_until(
        now,
        scope,
        retry_after,
        profile.reset_day(),
        profile.cooldown_minutes_fallback(),
    )?;

    // Map exclusively into the closed allowlisted enum so raw stderr/secrets
    // can never be persisted to `local-state.json`.
    let cooldown_reason = if reason == PAID_CREDITS_CONFIRMATION_REASON {
        CooldownReason::PaidCreditsConfirmationRequired
    } else if reason == QUOTA_FLOOR_REACHED_REASON {
        CooldownReason::QuotaFloorReached
    } else {
        CooldownReason::from(scope)
    };

    Some(CooldownSpec {
        until,
        kind: CooldownKind::RateLimit,
        reason: Some(cooldown_reason),
    })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use chrono::{TimeDelta, TimeZone};
    use tempfile::tempdir;

    use super::*;
    use crate::clock::test_support::FixedClock;
    use crate::config::{CommandProfile, DEFAULT_MAX_STDIN_BYTES, StdinMode};
    use crate::env::test_support::MapEnv;
    use crate::types::ResetDay;

    struct StubAdapter {
        id: ProviderName,
        bucket: BucketId,
        outcome: LocalOutcome,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl LocalAdapter for StubAdapter {
        fn profile_id(&self) -> &ProviderName {
            &self.id
        }

        fn bucket(&self) -> &BucketId {
            &self.bucket
        }

        async fn run(&self, _rt: &LocalRuntime, _timeout: Duration) -> LocalOutcome {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcome.clone()
        }
    }

    fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
    }

    fn cmd_profile(
        bucket: &str,
        hourly_cap: Option<u32>,
        monthly_cap: Option<u32>,
        reset_day: u8,
        cooldown_minutes_fallback: u64,
        timeout_seconds: u64,
    ) -> LocalProfileConfig {
        LocalProfileConfig::Command(CommandProfile {
            bucket: BucketId::try_from(bucket).unwrap(),
            argv: vec!["stub".to_owned()],
            stdin_mode: StdinMode::None,
            max_stdin_bytes: DEFAULT_MAX_STDIN_BYTES,
            hourly_cap: hourly_cap.and_then(NonZeroU32::new),
            rolling_7d_cap: None,
            monthly_cap: monthly_cap.and_then(NonZeroU32::new),
            reset_day: ResetDay::new(reset_day).unwrap(),
            credits_per_dispatch: NonZeroU32::MIN,
            cooldown_minutes_fallback,
            timeout_seconds,
            api_key_env: None,
            env_passthrough: vec![],
            rate_limit_exit_codes: vec![],
            rate_limit_patterns: vec![],
        })
    }

    fn runtime(dir: &std::path::Path) -> LocalRuntime {
        LocalRuntime {
            worktree_root: dir.to_path_buf(),
            base_ref: "main".to_owned(),
            head_sha: None,
            repo: None,
            env: Arc::new(MapEnv::default()),
            fresh: false,
            instructions: Vec::new(),
            prepend_coderabbit_yaml: false,
            greptile_instructions: None,
            cubic_instructions: None,
            review_ignore: Vec::new(),
        }
    }

    #[tokio::test]
    async fn dry_run_writes_no_files_and_invokes_no_adapters() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("secondchair").join("local-state.json");
        let now = utc(2026, 12, 17, 12, 0, 0);
        let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));
        let rt = runtime(dir.path());

        let profile = cmd_profile("primary", Some(1), None, 1, 60, 300);
        let calls = Arc::new(AtomicUsize::new(0));
        let entries: Vec<(&LocalProfileConfig, Box<dyn LocalAdapter>)> = vec![(
            &profile,
            Box::new(StubAdapter {
                id: ProviderName::try_from("primary").unwrap(),
                bucket: BucketId::try_from("primary").unwrap(),
                outcome: LocalOutcome::FailedTransient {
                    reason: "must not run".to_owned(),
                    partial_stdout: None,
                    partial_stdout_truncated: false,
                    stderr: None,
                    stderr_truncated: false,
                },
                calls: Arc::clone(&calls),
            }),
        )];

        let report =
            run_local_with_adapters(&entries, &store, &rt, LocalRunOptions { dry_run: true })
                .await
                .unwrap();
        assert_eq!(report.exit_code(), exit_code::SUCCESS);
        assert!(matches!(
            report,
            LocalRunReport::DryRunSelected { ref profile, .. } if profile.as_str() == "primary"
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!state_path.exists());
        assert!(!store.lock_path().exists());
        assert!(!state_path.parent().unwrap().exists());
    }

    #[tokio::test]
    async fn rate_limited_sets_retry_after_fallback_and_billing_cycle_end_and_never_persists_raw_reason()
     {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("local-state.json");
        let now = utc(2026, 12, 17, 12, 0, 0);
        let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));
        let rt = runtime(dir.path());

        let secret = "sk-raw-rate-limit-secret-999";
        let p_retry = cmd_profile("b-retry", Some(5), Some(5), 1, 60, 300);
        let p_fallback = cmd_profile("b-fallback", Some(5), Some(5), 1, 45, 300);
        let p_billing = cmd_profile("b-billing", Some(5), Some(5), 15, 60, 300);
        let p_paid = cmd_profile("b-paid", Some(5), Some(5), 1, 30, 300);

        let entries: Vec<(&LocalProfileConfig, Box<dyn LocalAdapter>)> = vec![
            (
                &p_retry,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("p-retry").unwrap(),
                    bucket: BucketId::try_from("b-retry").unwrap(),
                    outcome: LocalOutcome::RateLimited {
                        retry_after: Some(Duration::from_millis(120_100)),
                        scope: LimitScope::RollingWindow,
                        reason: format!("raw {secret}"),
                    },
                    calls: Arc::new(AtomicUsize::new(0)),
                }),
            ),
            (
                &p_fallback,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("p-fallback").unwrap(),
                    bucket: BucketId::try_from("b-fallback").unwrap(),
                    outcome: LocalOutcome::RateLimited {
                        retry_after: Some(Duration::ZERO),
                        scope: LimitScope::FairUse,
                        reason: format!("fair use {secret}"),
                    },
                    calls: Arc::new(AtomicUsize::new(0)),
                }),
            ),
            (
                &p_billing,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("p-billing").unwrap(),
                    bucket: BucketId::try_from("b-billing").unwrap(),
                    outcome: LocalOutcome::RateLimited {
                        retry_after: None,
                        scope: LimitScope::BillingCycle,
                        reason: format!("billing {secret}"),
                    },
                    calls: Arc::new(AtomicUsize::new(0)),
                }),
            ),
            (
                &p_paid,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("p-paid").unwrap(),
                    bucket: BucketId::try_from("b-paid").unwrap(),
                    outcome: LocalOutcome::RateLimited {
                        retry_after: None,
                        scope: LimitScope::RollingWindow,
                        reason: PAID_CREDITS_CONFIRMATION_REASON.to_owned(),
                    },
                    calls: Arc::new(AtomicUsize::new(0)),
                }),
            ),
        ];

        let report = run_local_with_adapters(&entries, &store, &rt, LocalRunOptions::default())
            .await
            .unwrap();
        assert_eq!(report.exit_code(), exit_code::ALL_EXHAUSTED);
        assert!(
            matches!(report, LocalRunReport::AllExhausted { ref attempts, .. } if attempts.len() == 4)
        );

        let raw_json = std::fs::read_to_string(&state_path).unwrap();
        assert!(!raw_json.contains(secret), "leaked secret into state file");

        let state = store.load().await.unwrap();
        assert!(state.active_reservations.is_empty());
        for b in ["b-retry", "b-fallback", "b-billing", "b-paid"] {
            assert!(state.buckets[b].dispatch_timestamps.is_empty());
            assert_eq!(state.buckets[b].monthly_count, 0);
        }
        assert_eq!(
            state.buckets["b-retry"].cooldown_until,
            Some(utc(2026, 12, 17, 12, 2, 1))
        );
        assert_eq!(
            state.buckets["b-retry"].cooldown_reason,
            Some(CooldownReason::RateLimited)
        );
        assert_eq!(
            state.buckets["b-fallback"].cooldown_until,
            Some(utc(2026, 12, 17, 12, 45, 0))
        );
        assert_eq!(
            state.buckets["b-fallback"].cooldown_reason,
            Some(CooldownReason::FairUseLimited)
        );
        // Dec 17 with reset_day 15 -> current cycle [Dec 15, Jan 15).
        assert_eq!(
            state.buckets["b-billing"].cooldown_until,
            Some(utc(2027, 1, 15, 0, 0, 0))
        );
        assert_eq!(
            state.buckets["b-billing"].cooldown_reason,
            Some(CooldownReason::BillingCycleExhausted)
        );
        assert_eq!(
            state.buckets["b-paid"].cooldown_until,
            Some(utc(2026, 12, 17, 12, 30, 0))
        );
        assert_eq!(
            state.buckets["b-paid"].cooldown_reason,
            Some(CooldownReason::PaidCreditsConfirmationRequired)
        );
    }

    #[tokio::test]
    async fn duplicate_profiles_are_never_executed_twice_and_gate_failed_stops_cascade() {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("local-state.json");
        let now = utc(2026, 12, 17, 12, 0, 0);
        let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));
        let rt = runtime(dir.path());

        let p_a = cmd_profile("b-a", Some(10), None, 1, 60, 300);
        let p_b = cmd_profile("b-b", Some(10), None, 1, 60, 300);
        let calls_a = Arc::new(AtomicUsize::new(0));
        let calls_b = Arc::new(AtomicUsize::new(0));

        let entries: Vec<(&LocalProfileConfig, Box<dyn LocalAdapter>)> = vec![
            (
                &p_a,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("alpha").unwrap(),
                    bucket: BucketId::try_from("b-a").unwrap(),
                    outcome: LocalOutcome::FailedTransient {
                        reason: "boom".to_owned(),
                        partial_stdout: None,
                        partial_stdout_truncated: false,
                        stderr: None,
                        stderr_truncated: false,
                    },
                    calls: Arc::clone(&calls_a),
                }),
            ),
            (
                &p_a,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("alpha").unwrap(),
                    bucket: BucketId::try_from("b-a").unwrap(),
                    outcome: LocalOutcome::FailedTransient {
                        reason: "boom".to_owned(),
                        partial_stdout: None,
                        partial_stdout_truncated: false,
                        stderr: None,
                        stderr_truncated: false,
                    },
                    calls: Arc::clone(&calls_a),
                }),
            ),
            (
                &p_b,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("beta").unwrap(),
                    bucket: BucketId::try_from("b-b").unwrap(),
                    outcome: LocalOutcome::GateFailed {
                        exit_code: 2,
                        stdout: "major finding".to_owned(),
                        stderr: String::new(),
                        duration_ms: 42,
                    },
                    calls: Arc::clone(&calls_b),
                }),
            ),
        ];

        let report = run_local_with_adapters(&entries, &store, &rt, LocalRunOptions::default())
            .await
            .unwrap();
        assert_eq!(report.exit_code(), exit_code::USAGE_OR_VALIDATION);
        assert_eq!(calls_a.load(Ordering::SeqCst), 1);
        assert_eq!(calls_b.load(Ordering::SeqCst), 1);

        let state = store.load().await.unwrap();
        assert!(state.buckets["b-a"].dispatch_timestamps.is_empty());
        assert_eq!(state.buckets["b-b"].dispatch_timestamps.len(), 1);
        assert_eq!(state.buckets["b-b"].last_succeeded_at, Some(now));
    }

    #[tokio::test]
    async fn completed_reused_and_skipped_release_debit_and_stop_cascade() {
        let dir = tempdir().unwrap();
        let now = utc(2026, 12, 17, 12, 0, 0);
        let rt = runtime(dir.path());

        for (label, reused, review_skipped, expect_debit) in [
            ("fresh", false, false, 1usize),
            ("reused", true, false, 0usize),
            ("skipped", false, true, 0usize),
        ] {
            let state_path = dir.path().join(format!("{label}.json"));
            let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));
            let p1 = cmd_profile("b1", Some(1), Some(5), 1, 60, 300);
            let p2 = cmd_profile("b2", Some(1), Some(5), 1, 60, 300);
            let p2_calls = Arc::new(AtomicUsize::new(0));
            let entries: Vec<(&LocalProfileConfig, Box<dyn LocalAdapter>)> = vec![
                (
                    &p1,
                    Box::new(StubAdapter {
                        id: ProviderName::try_from("p1").unwrap(),
                        bucket: BucketId::try_from("b1").unwrap(),
                        outcome: LocalOutcome::Completed {
                            exit_code: 0,
                            stdout: "ok".to_owned(),
                            stderr: String::new(),
                            duration_ms: 10,
                            reused,
                            review_skipped,
                        },
                        calls: Arc::new(AtomicUsize::new(0)),
                    }),
                ),
                (
                    &p2,
                    Box::new(StubAdapter {
                        id: ProviderName::try_from("p2").unwrap(),
                        bucket: BucketId::try_from("b2").unwrap(),
                        outcome: LocalOutcome::Completed {
                            exit_code: 0,
                            stdout: "fallback".to_owned(),
                            stderr: String::new(),
                            duration_ms: 10,
                            reused: false,
                            review_skipped: false,
                        },
                        calls: Arc::clone(&p2_calls),
                    }),
                ),
            ];

            let report = run_local_with_adapters(&entries, &store, &rt, LocalRunOptions::default())
                .await
                .unwrap();
            assert_eq!(report.exit_code(), exit_code::SUCCESS, "case {label}");
            assert_eq!(p2_calls.load(Ordering::SeqCst), 0, "case {label}");
            let state = store.load().await.unwrap();
            assert_eq!(
                state.buckets["b1"].dispatch_timestamps.len(),
                expect_debit,
                "case {label}"
            );
            assert_eq!(
                state.buckets["b1"].monthly_count as usize, expect_debit,
                "case {label}"
            );
        }
    }

    #[tokio::test]
    async fn shared_bucket_rate_limit_skips_second_profile_and_transient_allows_second() {
        let dir = tempdir().unwrap();
        let now = utc(2026, 12, 17, 12, 0, 0);
        let rt = runtime(dir.path());

        // Case 1: first fails transiently -> releases debit -> second sharing same bucket runs and succeeds.
        let s1 = FileLocalStore::with_clock(
            dir.path().join("transient.json"),
            Arc::new(FixedClock::new(now)),
        );
        let p_fast = cmd_profile("shared", Some(1), None, 1, 60, 60);
        let p_deep = cmd_profile("shared", Some(1), None, 1, 60, 900);
        let deep_calls = Arc::new(AtomicUsize::new(0));
        let entries: Vec<(&LocalProfileConfig, Box<dyn LocalAdapter>)> = vec![
            (
                &p_fast,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("fast").unwrap(),
                    bucket: BucketId::try_from("shared").unwrap(),
                    outcome: LocalOutcome::FailedTransient {
                        reason: "hiccup".to_owned(),
                        partial_stdout: None,
                        partial_stdout_truncated: false,
                        stderr: None,
                        stderr_truncated: false,
                    },
                    calls: Arc::new(AtomicUsize::new(0)),
                }),
            ),
            (
                &p_deep,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("deep").unwrap(),
                    bucket: BucketId::try_from("shared").unwrap(),
                    outcome: LocalOutcome::Completed {
                        exit_code: 0,
                        stdout: "done".to_owned(),
                        stderr: String::new(),
                        duration_ms: 5,
                        reused: false,
                        review_skipped: false,
                    },
                    calls: Arc::clone(&deep_calls),
                }),
            ),
        ];
        let report = run_local_with_adapters(&entries, &s1, &rt, LocalRunOptions::default())
            .await
            .unwrap();
        assert_eq!(report.exit_code(), exit_code::SUCCESS);
        assert_eq!(deep_calls.load(Ordering::SeqCst), 1);

        // Case 2: first is rate limited -> puts shared bucket in cooldown -> second is skipped (not executed).
        let s2 = FileLocalStore::with_clock(
            dir.path().join("ratelimit.json"),
            Arc::new(FixedClock::new(now)),
        );
        let deep_calls_2 = Arc::new(AtomicUsize::new(0));
        let entries_2: Vec<(&LocalProfileConfig, Box<dyn LocalAdapter>)> = vec![
            (
                &p_fast,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("fast").unwrap(),
                    bucket: BucketId::try_from("shared").unwrap(),
                    outcome: LocalOutcome::RateLimited {
                        retry_after: None,
                        scope: LimitScope::RollingWindow,
                        reason: "limited".to_owned(),
                    },
                    calls: Arc::new(AtomicUsize::new(0)),
                }),
            ),
            (
                &p_deep,
                Box::new(StubAdapter {
                    id: ProviderName::try_from("deep").unwrap(),
                    bucket: BucketId::try_from("shared").unwrap(),
                    outcome: LocalOutcome::Completed {
                        exit_code: 0,
                        stdout: "must not run".to_owned(),
                        stderr: String::new(),
                        duration_ms: 5,
                        reused: false,
                        review_skipped: false,
                    },
                    calls: Arc::clone(&deep_calls_2),
                }),
            ),
        ];
        let report_2 = run_local_with_adapters(&entries_2, &s2, &rt, LocalRunOptions::default())
            .await
            .unwrap();
        assert_eq!(report_2.exit_code(), exit_code::ALL_EXHAUSTED);
        assert_eq!(deep_calls_2.load(Ordering::SeqCst), 0);
        assert!(matches!(
            report_2,
            LocalRunReport::AllExhausted { ref skipped, ref attempts }
                if skipped.len() == 1
                    && skipped[0].profile.as_str() == "deep"
                    && matches!(skipped[0].reason, SkipReason::Cooldown { .. })
                    && attempts.len() == 1
        ));
    }

    #[tokio::test]
    async fn runtime_debug_redacts_env_and_report_serializes_cleanly() {
        let dir = tempdir().unwrap();
        let secret = "sk-runtime-debug-secret";
        let ignore_secret = "sk-ignore-pattern-secret/**";
        let rt = LocalRuntime {
            worktree_root: dir.path().to_path_buf(),
            base_ref: "main".to_owned(),
            head_sha: None,
            repo: None,
            env: Arc::new(MapEnv::from_pairs([("API_KEY", secret)])),
            fresh: false,
            instructions: vec![".coderabbit/instructions/sk-secret.md".to_owned()],
            prepend_coderabbit_yaml: false,
            greptile_instructions: None,
            cubic_instructions: None,
            review_ignore: vec![ignore_secret.to_owned()],
        };
        let debug = format!("{rt:?}");
        assert!(!debug.contains(secret));
        assert!(!debug.contains("sk-secret.md"));
        assert!(!debug.contains(ignore_secret));
        assert!(debug.contains("review_ignore_count: 1"));

        let report = LocalRunReport::DryRunAllExhausted {
            skipped: vec![LocalSkippedProfile {
                profile: ProviderName::try_from("cr").unwrap(),
                bucket: BucketId::try_from("cr").unwrap(),
                reason: SkipReason::Cooldown {
                    kind: CooldownKind::RateLimit,
                    until: utc(2026, 12, 17, 13, 0, 0),
                    reason: Some(CooldownReason::RateLimited),
                },
            }],
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"action\":\"dry_run_all_exhausted\""));
        assert!(json.contains("\"skip_reason\":\"cooldown\""));
    }

    #[test]
    fn retry_after_is_clamped_by_scope() {
        let now = utc(2026, 12, 17, 12, 0, 0);
        let profile = cmd_profile("b", None, None, 1, 60, 300);

        let rolling = compute_cooldown_spec(
            now,
            &profile,
            LimitScope::RollingWindow,
            Some(Duration::from_secs(48 * 3600)),
            "rl",
        )
        .unwrap();
        assert_eq!(rolling.until, now + TimeDelta::hours(24));

        let fair_use = compute_cooldown_spec(
            now,
            &profile,
            LimitScope::FairUse,
            Some(Duration::MAX),
            "fu",
        )
        .unwrap();
        assert_eq!(fair_use.until, now + TimeDelta::hours(24));

        let billing = compute_cooldown_spec(
            now,
            &profile,
            LimitScope::BillingCycle,
            Some(Duration::from_secs(60 * 24 * 3600)),
            "bc",
        )
        .unwrap();
        assert_eq!(billing.until, now + TimeDelta::days(31));
    }

    #[test]
    fn sanitize_diagnostic_tail_redacts_strips_and_truncates_utf8_safely() {
        let long_secret = "sk-super-secret-value-1234567890";
        let short_secret = "ab";
        let short_flag = "1";
        let env = MapEnv::from_pairs([
            ("API_KEY", short_secret),
            ("PASSTHROUGH_SECRET", long_secret),
            ("SHORT_FLAG", short_flag),
            ("ZERO_FLAG", "0"),
            ("BOOL_TRUE", "TRUE"),
            ("BOOL_FALSE", "false"),
            ("EXACT_EIGHT", "12345678"),
            ("SHORT_CRED", "pw9"),
        ]);
        let mut profile = cmd_profile("b", None, None, 1, 60, 300);
        let LocalProfileConfig::Command(ref mut cmd) = profile else {
            unreachable!();
        };
        cmd.api_key_env = Some("API_KEY".to_owned());
        cmd.env_passthrough = vec![
            "PASSTHROUGH_SECRET".to_owned(),
            "SHORT_FLAG".to_owned(),
            "ZERO_FLAG".to_owned(),
            "BOOL_TRUE".to_owned(),
            "BOOL_FALSE".to_owned(),
            "EXACT_EIGHT".to_owned(),
            "SHORT_CRED".to_owned(),
        ];

        let needles = collect_redaction_needles(&profile, &env);
        assert_eq!(
            needles,
            vec![
                long_secret.to_owned(),
                "12345678".to_owned(),
                "pw9".to_owned(),
                short_secret.to_owned(),
            ]
        );

        // Strip-then-redact-then-truncate with secret and multi-byte UTF-8 straddling the 4 KiB cut.
        let prefix = "é".repeat(200);
        let pad = "x".repeat(MAX_DIAGNOSTIC_SNIPPET_BYTES - 10);
        let raw = format!(
            "{prefix}{long_secret}{pad}\x1b[31merr\x1b[0m\r\n\x00\x07\x7f\u{85}flag={short_flag}\tzero=0\tbool=TRUE\tcred=pw9\teight=12345678\tab=ok"
        );
        let (out, truncated) = sanitize_diagnostic_tail(Some(raw), false, &needles);
        assert!(truncated);
        let text = out.unwrap();
        assert!(text.len() <= MAX_DIAGNOSTIC_SNIPPET_BYTES);
        assert!(!text.contains(long_secret));
        assert!(!text.contains("1234567890"));
        assert!(!text.contains("12345678"));
        assert!(!text.contains("pw9"));
        assert!(!text.contains("ab"));
        assert!(text.contains("flag=1"));
        assert!(text.contains("zero=0"));
        assert!(text.contains("bool=TRUE"));
        assert!(text.contains("cred=[REDACTED]"));
        assert!(text.contains("eight=[REDACTED]"));
        assert!(text.contains("[REDACTED]=ok"));
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\r'));
        assert!(!text.contains('\0'));
        assert!(!text.contains('\x07'));
        assert!(!text.contains('\x7f'));
        assert!(!text.contains('\u{85}'));
        assert!(text.contains('\n'));
        assert!(text.contains('\t'));

        // ANSI-split and bidi-split secrets cannot evade redaction, and bidi controls are stripped.
        let split_secret = "SECRETVALUE";
        let split_raw = "a=SEC\x1b[0mRETVALUE b=SEC\u{202e}RETVALUE c=\u{061c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}ok";
        let (split_out, split_trunc) = sanitize_diagnostic_tail(
            Some(split_raw.to_owned()),
            false,
            &[split_secret.to_owned()],
        );
        assert!(!split_trunc);
        assert_eq!(split_out.as_deref(), Some("a=[REDACTED] b=[REDACTED] c=ok"));

        // Overlapping secrets merge into a single `[REDACTED]` span with zero unmatched suffix.
        let (overlap_out, overlap_trunc) = sanitize_diagnostic_tail(
            Some("pre-abcdefgh-post".to_owned()),
            false,
            &["abcdef".to_owned(), "defgh".to_owned()],
        );
        assert!(!overlap_trunc);
        assert_eq!(overlap_out.as_deref(), Some("pre-[REDACTED]-post"));

        // Triple chain overlap plus contained secret.
        let (chain_out, _) = sanitize_diagnostic_tail(
            Some("x=abcdefgh! y=abcd!".to_owned()),
            false,
            &[
                "abcd".to_owned(),
                "bc".to_owned(),
                "cdef".to_owned(),
                "efgh".to_owned(),
            ],
        );
        assert_eq!(chain_out.as_deref(), Some("x=[REDACTED]! y=[REDACTED]!"));

        // Adjacent non-overlapping secrets stay cleanly redacted.
        let (adj_out, _) = sanitize_diagnostic_tail(
            Some("abcdef".to_owned()),
            false,
            &["def".to_owned(), "abc".to_owned()],
        );
        assert_eq!(adj_out.as_deref(), Some("[REDACTED][REDACTED]"));

        // Repeated 1-byte secret at 10 MiB scale stays bounded in memory and leaves no raw secret.
        let repeated_raw = "q".repeat(10 * 1024 * 1024);
        let (rep_out, rep_trunc) =
            sanitize_diagnostic_tail(Some(repeated_raw), false, &["q".to_owned()]);
        assert!(rep_trunc);
        let rep_text = rep_out.unwrap();
        assert!(rep_text.len() <= MAX_DIAGNOSTIC_SNIPPET_BYTES);
        assert!(!rep_text.contains('q'));
        assert!(rep_text.contains("[REDACTED]"));

        // Exact char-boundary advance when cut lands mid-character.
        let multi = format!("é{}", "a".repeat(MAX_DIAGNOSTIC_SNIPPET_BYTES - 1));
        let (multi_out, multi_trunc) = sanitize_diagnostic_tail(Some(multi), false, &[]);
        assert!(multi_trunc);
        assert_eq!(multi_out.unwrap().len(), MAX_DIAGNOSTIC_SNIPPET_BYTES - 1);

        // Secret straddling the exact 4_096-byte tail boundary leaves zero fragment.
        let straddle_secret = "SECRETSTRADDLES!";
        let straddle_pad = "z".repeat(MAX_DIAGNOSTIC_SNIPPET_BYTES - 5);
        let straddle_raw = format!("lead-{straddle_secret}{straddle_pad}");
        let (straddle_out, straddle_trunc) =
            sanitize_diagnostic_tail(Some(straddle_raw), false, &[straddle_secret.to_owned()]);
        assert!(straddle_trunc);
        let straddle_text = straddle_out.unwrap();
        assert!(straddle_text.len() <= MAX_DIAGNOSTIC_SNIPPET_BYTES);
        assert!(!straddle_text.contains("LES!"));
        assert!(!straddle_text.contains("SECRET"));
        assert!(straddle_text.starts_with("CTED]"));

        // Inserted `[REDACTED]` marker is never re-scanned even if `api_key_env` matches a substring of it.
        let (no_rescan, _) =
            sanitize_diagnostic_tail(Some("tok=ED".to_owned()), false, &["ED".to_owned()]);
        assert_eq!(no_rescan.as_deref(), Some("tok=[REDACTED]"));

        // ANSI/OSC sequences stripped (incl. 8-bit CSI/OSC and unclosed OSC before CSI).
        let ansi = "\x1b]8;;https://example.com\x07link\x1b]8;;\x1b\\\u{9b}1mhi\u{9b}0m\x1b(B\x1b]0;unclosed\x1b[32mok\x1b[0m\u{9d}0;title\u{9c}!";
        let (ansi_out, ansi_trunc) = sanitize_diagnostic_tail(Some(ansi.to_owned()), false, &[]);
        assert!(!ansi_trunc);
        assert_eq!(ansi_out.as_deref(), Some("linkhiok!"));

        // Control-only output becomes None; upstream truncation flag is preserved.
        let (empty_out, empty_trunc) =
            sanitize_diagnostic_tail(Some("\x1b[31m\x00\r".to_owned()), true, &[]);
        assert!(empty_out.is_none());
        assert!(empty_trunc);
    }
}
