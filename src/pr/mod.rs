//! Remote PR review routing contracts, state, compaction, pure transitions,
//! GitHub Actions variable storage, shared probe helpers, orchestration loops
//! (`dispatch`, `reconcile`), and the `coderabbit` (comment-only), `cubic`
//! (comment-only), `sourcery` (comment-only), and `greptile` (REST API v1)
//! adapters.

pub mod coderabbit;
pub mod compact;
pub mod cubic;
pub mod dispatch;
pub mod github_var;
pub mod greptile;
pub mod probe_helpers;
pub mod reconcile;
pub mod sourcery;
pub mod state;
pub mod transitions;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize, Serializer};
use tracing::{debug, warn};

use crate::config::validate::validate_quota_cap;
use crate::duration::parse_human_duration;
use crate::env::EnvLookup;
use crate::error::{GitHubError, ValidationError};
use crate::github::{
    GhCheckRun, GhCommitStatus, GhIssueComment, GhPullRequest, GhPullReview, GitHubReadClient,
    GitHubWriteClient, MarkerTrustPolicy, append_marker,
};
use crate::pr::compact::{CompactionConfig, MAX_MAX_BYTES, MIN_MAX_BYTES};
use crate::pr::probe_helpers::{
    RankedSignal, SignalSource, check_run_header_matches_any, check_run_signal_timestamp,
    floor_second, matches_any_anchored_prefix, matches_check_run, parse_retry_after_from_check_run,
};
use crate::pr::state::{
    PendingReceipt, classify_billing_inactive_reason, classify_config_error_reason,
    classify_evidence_phrase, classify_in_progress_evidence, classify_ineligible_reason,
    classify_noop_reason, classify_quota_reason, classify_transient_reason,
    classify_uncertain_reason,
};
use crate::pr::transitions::{ProviderPolicy, RoutingPolicy, TransitionContext};
use crate::quota::QuotaLimits;
use crate::types::{
    CommitSha, CooldownKind, LimitScope, MAX_COOLDOWN_MINUTES, MIN_COOLDOWN_MINUTES, PrNumber,
    ProviderKind, ProviderName, RepoSlug, TriggerMode,
};

/// Minimum allowed waiting timeout in seconds for remote PR routing (`02 §4`).
pub const MIN_PR_TIMEOUT_SECONDS: u64 = 30;

/// Minimum allowed `hard_timeout_seconds` for remote PR routing (`02 §4`).
pub const MIN_HARD_TIMEOUT_SECONDS: u64 = 60;

/// Maximum allowed `hard_timeout_seconds` for remote PR routing (`02 §4`).
pub const MAX_HARD_TIMEOUT_SECONDS: u64 = 7_200;

/// Canonical exhaustion notification comment body posted (with a `provider=none`
/// marker on line 2) when `post_exhausted_comment = true` (`04 §1.1`).
pub const EXHAUSTED_COMMENT_BODY: &str = "All configured AI reviewers are currently in cooldown or exhausted for this commit. `secondchair` will not retry automatically; push a new commit or run a manual workflow dispatch once a provider's cooldown clears.";

/// Context supplied to [`PrAdapter::trigger`] when dispatching one review attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrDispatchContext {
    pub repo: RepoSlug,
    pub repository_id: u64,
    pub pr_number: PrNumber,
    pub head_sha: CommitSha,
    pub pr_author: String,
    pub attempt: u32,
    pub attempt_id: String,
}

/// Declares which GitHub or vendor-API endpoints must be fetched before
/// calling [`PrAdapter::probe`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceRequirements {
    pub issue_comments: bool,
    pub pull_reviews: bool,
    pub check_runs: bool,
    pub check_name_filter: Option<String>,
    pub commit_statuses: bool,
    pub remote_poll: bool,
}

/// Paginated endpoint response tracking whether fetching hit the page budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedResult<T> {
    pub items: Vec<T>,
    pub truncated: bool,
}

/// Normalized vendor remote-poll payload (e.g., Greptile REST API v1).
///
/// [`fmt::Debug`] redacts every vendor-controlled string field so raw vendor
/// responses (such as echoed credentials in `failure_reason`) cannot leak into
/// logs or formatted [`PrEvidence`] values.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePollPayload {
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub billable_credits: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_commit_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributed_author_key: Option<String>,
}

impl fmt::Debug for RemotePollPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemotePollPayload")
            .field("status", &"[REDACTED]")
            .field(
                "skip_reason",
                &self.skip_reason.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "failure_reason",
                &self.failure_reason.as_ref().map(|_| "[REDACTED]"),
            )
            .field("billable_credits", &self.billable_credits)
            .field(
                "head_commit_key",
                &self.head_commit_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("tier", &self.tier.as_ref().map(|_| "[REDACTED]"))
            .field(
                "attributed_author_key",
                &self.attributed_author_key.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Outcome of polling an API-triggered remote review.
///
/// [`fmt::Debug`] redacts raw `FailedTransient` messages so vendor error bodies
/// cannot leak into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemotePollState {
    NotRequested,
    Ok(RemotePollPayload),
    NotFound,
    FailedTransient(String),
}

impl fmt::Debug for RemotePollState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRequested => f.write_str("NotRequested"),
            Self::Ok(payload) => f.debug_tuple("Ok").field(payload).finish(),
            Self::NotFound => f.write_str("NotFound"),
            Self::FailedTransient(reason) => f
                .debug_tuple("FailedTransient")
                .field(&classify_transient_reason(reason))
                .finish(),
        }
    }
}

/// Evidence snapshot passed to [`PrAdapter::probe`], with independent per-source
/// `truncated` flags so an unrelated truncated endpoint never invalidates an
/// authoritative poll.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrEvidence {
    pub repo: RepoSlug,
    pub pr_number: PrNumber,
    pub head_sha: CommitSha,
    pub captured_at: DateTime<Utc>,
    pub issue_comments: Option<PagedResult<GhIssueComment>>,
    pub reviews: Option<PagedResult<GhPullReview>>,
    pub check_runs: Option<PagedResult<GhCheckRun>>,
    pub commit_statuses: Option<PagedResult<GhCommitStatus>>,
    pub remote_poll: RemotePollState,
}

impl PrEvidence {
    /// Returns a static diagnostic reason if any source declared in `req` is
    /// truncated, missing, or transiently failed.
    ///
    /// Undeclared sources are ignored so, for example, a truncated comment
    /// thread does not make a `remote_poll`-only probe incomplete.
    #[must_use]
    pub fn incomplete_reason(&self, req: &EvidenceRequirements) -> Option<&'static str> {
        if req.issue_comments {
            match &self.issue_comments {
                None => return Some("issue_comments_missing"),
                Some(page) if page.truncated => return Some("issue_comments_truncated"),
                Some(_) => {}
            }
        }
        if req.pull_reviews {
            match &self.reviews {
                None => return Some("pull_reviews_missing"),
                Some(page) if page.truncated => return Some("pull_reviews_truncated"),
                Some(_) => {}
            }
        }
        if req.check_runs {
            match &self.check_runs {
                None => return Some("check_runs_missing"),
                Some(page) if page.truncated => return Some("check_runs_truncated"),
                Some(_) => {}
            }
        }
        if req.commit_statuses {
            match &self.commit_statuses {
                None => return Some("commit_statuses_missing"),
                Some(page) if page.truncated => return Some("commit_statuses_truncated"),
                Some(_) => {}
            }
        }
        if req.remote_poll {
            match &self.remote_poll {
                RemotePollState::NotRequested => return Some("remote_poll_missing"),
                RemotePollState::FailedTransient(_) => return Some("remote_poll_failed_transient"),
                RemotePollState::Ok(_) | RemotePollState::NotFound => {}
            }
        }
        None
    }

    /// Returns `true` when at least one required source in `req` is incomplete.
    #[must_use]
    pub fn has_incomplete_source(&self, req: &EvidenceRequirements) -> bool {
        self.incomplete_reason(req).is_some()
    }
}

/// Complete, non-conflated terminal outcome for one PR review attempt.
///
/// Both [`fmt::Debug`] and [`Serialize`] emit only allowlisted static or
/// vendor-enum `reason` / `evidence` phrases (see [`Self::sanitized`]) so raw
/// vendor HTTP bodies, tokens, or comment text cannot leak into logs or `--json`
/// reports.
#[derive(Clone, PartialEq, Eq)]
pub enum AttemptDisposition {
    /// Review finished (settle against `billable_credits` when reported by vendor).
    Succeeded {
        evidence: String,
        billable_credits: Option<u32>,
    },
    /// Terminal no-op for this SHA (e.g., `NO_REVIEWABLE_FILES`, `NO_REVIEW_NEEDED`).
    /// No cascade, refund.
    NoOp { reason: String },
    /// Provider cannot review this PR (e.g., `AUTHOR_NOT_COVERED`,
    /// `OPEN_SOURCE_LINE_LIMIT_EXCEEDED`). Cascade, no breaker, refund.
    Ineligible { reason: String },
    /// Definite provider-side transient error (`BILLING_CHECK_UNAVAILABLE`,
    /// internal `FAILED`, vendor `CANCELLED`). Cascade, no breaker, refund.
    TransientFailure { reason: String },
    /// Config/subscription error (`MissingSecretEnv`, `AuthRejected`,
    /// `SUBSCRIPTION_INACTIVE`/`UNPAID`, disabled tier). Cascade, optional
    /// `BillingCycle` breaker if `billing_inactive`, refund.
    ConfigError {
        reason: String,
        billing_inactive: bool,
    },
    /// Explicit quota or rate-limit denial. Trip breaker, cascade, refund.
    QuotaDenied {
        retry_after: Option<Duration>,
        scope: LimitScope,
        reason: String,
    },
    /// Outcome could not be determined (`Unconfirmed`/`Submitting` timed out,
    /// unknown `skipReason`, hard timeout with incomplete poll).
    /// NO cascade, NO breaker, retain charge conservatively.
    Uncertain { reason: String },
}

#[derive(Debug, Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
enum AttemptDispositionWire {
    Succeeded {
        evidence: &'static str,
        billable_credits: Option<u32>,
    },
    NoOp {
        reason: &'static str,
    },
    Ineligible {
        reason: &'static str,
    },
    TransientFailure {
        reason: &'static str,
    },
    ConfigError {
        reason: &'static str,
        billing_inactive: bool,
    },
    QuotaDenied {
        retry_after: Option<Duration>,
        scope: LimitScope,
        reason: &'static str,
    },
    Uncertain {
        reason: &'static str,
    },
}

impl AttemptDisposition {
    fn to_wire(&self) -> AttemptDispositionWire {
        match self {
            Self::Succeeded {
                evidence,
                billable_credits,
            } => AttemptDispositionWire::Succeeded {
                evidence: classify_evidence_phrase(evidence),
                billable_credits: *billable_credits,
            },
            Self::NoOp { reason } => AttemptDispositionWire::NoOp {
                reason: classify_noop_reason(reason),
            },
            Self::Ineligible { reason } => AttemptDispositionWire::Ineligible {
                reason: classify_ineligible_reason(reason),
            },
            Self::TransientFailure { reason } => AttemptDispositionWire::TransientFailure {
                reason: classify_transient_reason(reason),
            },
            Self::ConfigError {
                reason,
                billing_inactive,
            } => AttemptDispositionWire::ConfigError {
                reason: if *billing_inactive {
                    classify_billing_inactive_reason(reason)
                } else {
                    classify_config_error_reason(reason)
                },
                billing_inactive: *billing_inactive,
            },
            Self::QuotaDenied {
                retry_after,
                scope,
                reason,
            } => AttemptDispositionWire::QuotaDenied {
                retry_after: *retry_after,
                scope: *scope,
                reason: classify_quota_reason(*scope, reason),
            },
            Self::Uncertain { reason } => AttemptDispositionWire::Uncertain {
                reason: classify_uncertain_reason(reason),
            },
        }
    }

    /// Returns a copy whose `reason` / `evidence` string is normalized strictly
    /// into an allowlisted static or vendor-enum phrase.
    #[must_use]
    pub fn sanitized(&self) -> Self {
        match self.to_wire() {
            AttemptDispositionWire::Succeeded {
                evidence,
                billable_credits,
            } => Self::Succeeded {
                evidence: evidence.to_owned(),
                billable_credits,
            },
            AttemptDispositionWire::NoOp { reason } => Self::NoOp {
                reason: reason.to_owned(),
            },
            AttemptDispositionWire::Ineligible { reason } => Self::Ineligible {
                reason: reason.to_owned(),
            },
            AttemptDispositionWire::TransientFailure { reason } => Self::TransientFailure {
                reason: reason.to_owned(),
            },
            AttemptDispositionWire::ConfigError {
                reason,
                billing_inactive,
            } => Self::ConfigError {
                reason: reason.to_owned(),
                billing_inactive,
            },
            AttemptDispositionWire::QuotaDenied {
                retry_after,
                scope,
                reason,
            } => Self::QuotaDenied {
                retry_after,
                scope,
                reason: reason.to_owned(),
            },
            AttemptDispositionWire::Uncertain { reason } => Self::Uncertain {
                reason: reason.to_owned(),
            },
        }
    }
}

impl fmt::Debug for AttemptDisposition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.to_wire().fmt(f)
    }
}

impl Serialize for AttemptDisposition {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_wire().serialize(serializer)
    }
}

/// Synchronous verdict emitted by [`PrAdapter::probe`].
///
/// [`fmt::Debug`] emits only classified `InProgress.evidence` phrases.
#[derive(Clone, PartialEq, Eq)]
pub enum ProbeVerdict {
    Waiting,
    InProgress { evidence: String },
    Resolved(AttemptDisposition),
}

impl fmt::Debug for ProbeVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Waiting => f.write_str("Waiting"),
            Self::InProgress { evidence } => f
                .debug_struct("InProgress")
                .field("evidence", &classify_in_progress_evidence(evidence))
                .finish(),
            Self::Resolved(disposition) => f.debug_tuple("Resolved").field(disposition).finish(),
        }
    }
}

/// Result returned by [`PrAdapter::trigger`].
///
/// [`fmt::Debug`] emits only classified `Ambiguous.reason` phrases.
#[derive(Clone, PartialEq, Eq)]
pub enum TriggerResult {
    Accepted {
        trigger_comment_id: Option<u64>,
        dispatched_at_override: Option<DateTime<Utc>>,
        remote_review_id: Option<String>,
    },
    /// POST may have been accepted (`5xx` or post-connect timeout).
    Ambiguous { reason: String },
    /// Definitely NOT accepted (pre-send DNS/connect/TLS, or explicit `4xx` rejection/quota).
    Rejected(AttemptDisposition),
}

impl fmt::Debug for TriggerResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accepted {
                trigger_comment_id,
                dispatched_at_override,
                remote_review_id,
            } => f
                .debug_struct("Accepted")
                .field("trigger_comment_id", trigger_comment_id)
                .field("dispatched_at_override", dispatched_at_override)
                .field("remote_review_id", remote_review_id)
                .finish(),
            Self::Ambiguous { reason } => f
                .debug_struct("Ambiguous")
                .field("reason", &classify_transient_reason(reason))
                .finish(),
            Self::Rejected(disposition) => f.debug_tuple("Rejected").field(disposition).finish(),
        }
    }
}

/// Separate read/write GitHub clients because fine-grained PATs cannot call
/// the Checks API (`01 §3.3`, `04 §5.1`).
///
/// [`fmt::Debug`] redacts all client and environment fields so tokens and
/// environment variable values are never formatted.
pub struct PrRuntime {
    pub github_read: Arc<dyn GitHubReadClient>,
    pub github_write: Arc<dyn GitHubWriteClient>,
    /// Shared HTTP client for vendor-API adapters. Must be constructed via
    /// [`crate::github::client::build_default_http_client`] (or
    /// [`crate::github::client::build_http_client`]) so automatic redirects are
    /// disabled (`redirect::Policy::none()`) and credentials are never forwarded.
    pub http: reqwest::Client,
    pub env: Arc<dyn EnvLookup>,
}

impl fmt::Debug for PrRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrRuntime")
            .field("github_read", &"[REDACTED]")
            .field("github_write", &"[REDACTED]")
            .field("http", &"[REDACTED]")
            .field("env", &"[REDACTED]")
            .finish()
    }
}

/// Internal adapter contract for triggering and probing a remote PR reviewer.
#[async_trait]
pub trait PrAdapter: Send + Sync {
    fn name(&self) -> &ProviderName;
    fn kind(&self) -> ProviderKind;
    fn trigger_mode(&self) -> TriggerMode;
    fn evidence_requirements(&self, receipt: &PendingReceipt) -> EvidenceRequirements;

    async fn trigger(&self, ctx: &PrDispatchContext, rt: &PrRuntime) -> TriggerResult;

    async fn poll_remote(&self, remote_review_id: &str, rt: &PrRuntime) -> RemotePollState {
        let _ = (remote_review_id, rt);
        RemotePollState::NotRequested
    }

    /// Pure, synchronous verdict against only the declared evidence.
    fn probe(&self, receipt: &PendingReceipt, evidence: &PrEvidence) -> ProbeVerdict;
}

/// Reason a candidate PR provider was skipped during dispatch selection or cascade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrSkipReason {
    Disabled,
    AlreadyAttempted,
    Cooldown {
        cooldown_kind: CooldownKind,
        until: DateTime<Utc>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    AuthorCooldown {
        until: DateTime<Utc>,
        reason: String,
    },
    BillingCycleExhausted {
        until: DateTime<Utc>,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    HourlyCapExceeded {
        count: usize,
        cap: NonZeroU32,
        #[serde(skip_serializing_if = "Option::is_none")]
        ready_at: Option<DateTime<Utc>>,
    },
    Rolling7dCapExceeded {
        count: usize,
        cap: NonZeroU32,
        #[serde(skip_serializing_if = "Option::is_none")]
        ready_at: Option<DateTime<Utc>>,
    },
    MonthlyCapExceeded {
        used: u32,
        cap: NonZeroU32,
        #[serde(skip_serializing_if = "Option::is_none")]
        ready_at: Option<DateTime<Utc>>,
    },
    Rejected {
        disposition: AttemptDisposition,
    },
}

/// Record of a PR provider skipped during dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SkippedProvider {
    pub provider: ProviderName,
    pub reason: PrSkipReason,
}

/// Structured outcome of a PR `dispatch` invocation.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DispatchReport {
    Skipped {
        pr_number: PrNumber,
        reason: String,
    },
    AlreadyPending {
        receipt: PendingReceipt,
    },
    AlreadyCompleted {
        pr_number: PrNumber,
        sha: CommitSha,
        provider: ProviderName,
    },
    Dispatched {
        receipt: PendingReceipt,
        superseded: Option<PendingReceipt>,
        skipped: Vec<SkippedProvider>,
    },
    Unconfirmed {
        receipt: PendingReceipt,
        reason: String,
        skipped: Vec<SkippedProvider>,
    },
    AllExhausted {
        pr_number: PrNumber,
        sha: CommitSha,
        notified: bool,
        skipped: Vec<SkippedProvider>,
    },
    DryRunSelected {
        provider: ProviderName,
        attempt: u32,
        would_supersede: bool,
        skipped: Vec<SkippedProvider>,
    },
    DryRunAllExhausted {
        skipped: Vec<SkippedProvider>,
    },
}

/// Settlement produced when reconciling a single pull request's pending receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "settlement", rename_all = "snake_case")]
pub enum ReconcileSettlement {
    NoPending,
    Waiting {
        pr_number: PrNumber,
        sha: CommitSha,
        provider: ProviderName,
        elapsed_seconds: u64,
    },
    InProgress {
        pr_number: PrNumber,
        sha: CommitSha,
        provider: ProviderName,
        evidence: String,
    },
    DeferredPollIncomplete {
        pr_number: PrNumber,
        sha: CommitSha,
        provider: ProviderName,
        reason: String,
    },
    Adopted {
        receipt: PendingReceipt,
    },
    Evicted {
        pr_number: PrNumber,
        sha: CommitSha,
        provider: ProviderName,
        reason: String,
    },
    Resolved {
        pr_number: PrNumber,
        sha: CommitSha,
        provider: ProviderName,
        disposition: AttemptDisposition,
    },
    TimedOut {
        pr_number: PrNumber,
        sha: CommitSha,
        provider: ProviderName,
        breaker_tripped: bool,
    },
}

/// Composes settlement + optional cascade so ambiguous cascades
/// (`TimedOut` -> `Unconfirmed`) are exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReconcileOutcome {
    pub settlement: ReconcileSettlement,
    pub cascade: Option<DispatchReport>,
}

/// Per-PR error collected while executing a batched reconcile (`--all-pending`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReconcileItemError {
    pub pr_number: PrNumber,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderName>,
    pub message: String,
}

/// Aggregated report for reconciling multiple pending pull requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReconcileBatchReport {
    pub results: Vec<ReconcileOutcome>,
    pub errors: Vec<ReconcileItemError>,
}

/// Struct-driven PR dispatch trigger and filter configuration mirroring
/// `[triggers.dispatch]` in `02 §3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrDispatchTriggerConfig {
    pub on_open: bool,
    pub on_synchronize: bool,
    pub on_reopened: bool,
    pub on_ready_for_review: bool,
    pub drafts: bool,
    pub forks: bool,
    pub ignore_authors: Vec<String>,
    pub ignore_labels: Vec<String>,
    pub include_base_branches: Vec<String>,
    pub ignore_base_branches: Vec<String>,
    pub min_diff_lines: Option<u64>,
    pub max_diff_lines: Option<u64>,
}

impl Default for PrDispatchTriggerConfig {
    fn default() -> Self {
        Self {
            on_open: true,
            on_synchronize: true,
            on_reopened: false,
            on_ready_for_review: true,
            drafts: false,
            forks: false,
            ignore_authors: vec!["dependabot[bot]".to_owned(), "renovate[bot]".to_owned()],
            ignore_labels: vec!["secondchair-ignore".to_owned(), "no-ai-review".to_owned()],
            include_base_branches: Vec::new(),
            ignore_base_branches: Vec::new(),
            min_diff_lines: None,
            max_diff_lines: None,
        }
    }
}

/// Struct-driven PR routing configuration wrapping [`RoutingPolicy`] with
/// marker-recovery and exhaustion-comment flags (`02 §3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrEngineRoutingConfig {
    pub policy: RoutingPolicy,
    pub comment_marker_idempotency: bool,
    pub trusted_marker_authors: Vec<String>,
    pub post_exhausted_comment: bool,
}

impl Default for PrEngineRoutingConfig {
    fn default() -> Self {
        Self {
            policy: RoutingPolicy::default(),
            comment_marker_idempotency: true,
            trusted_marker_authors: Vec::new(),
            post_exhausted_comment: false,
        }
    }
}

/// Validated pairing of a [`ProviderPolicy`] and its matching [`PrAdapter`].
///
/// Guarantees that `policy.kind` is a remote PR provider kind and that
/// `policy.{name, kind, trigger_mode}` agree with `adapter.{name, kind, trigger_mode}`.
#[derive(Clone)]
pub struct ConfiguredPrProvider {
    policy: ProviderPolicy,
    adapter: Arc<dyn PrAdapter>,
}

impl ConfiguredPrProvider {
    /// Constructs a validated [`ConfiguredPrProvider`].
    pub fn new(
        policy: ProviderPolicy,
        adapter: Arc<dyn PrAdapter>,
    ) -> Result<Self, ValidationError> {
        validate_provider_adapter_pair(&policy, adapter.as_ref())?;
        Ok(Self { policy, adapter })
    }

    /// Returns the provider's routing and quota policy.
    #[must_use]
    pub const fn policy(&self) -> &ProviderPolicy {
        &self.policy
    }

    /// Returns the paired [`PrAdapter`].
    #[must_use]
    pub fn adapter(&self) -> &Arc<dyn PrAdapter> {
        &self.adapter
    }
}

impl fmt::Debug for ConfiguredPrProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfiguredPrProvider")
            .field("policy", &self.policy)
            .field("adapter", &"[REDACTED]")
            .finish()
    }
}

/// Struct-driven configuration shared by [`dispatch`] and [`reconcile`].
#[derive(Debug, Clone, Default)]
pub struct PrEngineConfig {
    pub routing: PrEngineRoutingConfig,
    pub triggers: PrDispatchTriggerConfig,
    pub compaction: CompactionConfig,
    pub providers: Vec<ConfiguredPrProvider>,
}

impl PrEngineConfig {
    /// Constructs and validates a [`PrEngineConfig`].
    pub fn new(
        routing: PrEngineRoutingConfig,
        triggers: PrDispatchTriggerConfig,
        compaction: CompactionConfig,
        providers: Vec<ConfiguredPrProvider>,
    ) -> Result<Self, ValidationError> {
        let cfg = Self {
            routing,
            triggers,
            compaction,
            providers,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validates routing bounds, compaction bounds, provider-adapter alignment,
    /// provider policy bounds, and uniqueness of `ProviderName` (`02 §4`).
    pub fn validate(&self) -> Result<(), ValidationError> {
        let routing = &self.routing.policy;
        if !(MIN_PR_TIMEOUT_SECONDS..=MAX_HARD_TIMEOUT_SECONDS).contains(&routing.timeout_seconds) {
            return Err(ValidationError::InvalidTimeoutRange {
                field: "routing.timeout_seconds".to_owned(),
                value: routing.timeout_seconds,
                min: MIN_PR_TIMEOUT_SECONDS,
                max: MAX_HARD_TIMEOUT_SECONDS,
            });
        }
        let hard_min = MIN_HARD_TIMEOUT_SECONDS.max(routing.timeout_seconds);
        if !(hard_min..=MAX_HARD_TIMEOUT_SECONDS).contains(&routing.hard_timeout_seconds) {
            return Err(ValidationError::InvalidTimeoutRange {
                field: "routing.hard_timeout_seconds".to_owned(),
                value: routing.hard_timeout_seconds,
                min: hard_min,
                max: MAX_HARD_TIMEOUT_SECONDS,
            });
        }
        if routing.timeout_breaker_threshold == 0 {
            return Err(ValidationError::InvalidTimeoutBreakerThreshold {
                value: routing.timeout_breaker_threshold,
            });
        }
        if !(MIN_COOLDOWN_MINUTES..=MAX_COOLDOWN_MINUTES)
            .contains(&routing.timeout_cooldown_minutes)
        {
            return Err(ValidationError::InvalidCooldownRange {
                field: "routing.timeout_cooldown_minutes".to_owned(),
                value: routing.timeout_cooldown_minutes,
                min: MIN_COOLDOWN_MINUTES,
                max: MAX_COOLDOWN_MINUTES,
            });
        }

        if !(MIN_MAX_BYTES..=MAX_MAX_BYTES).contains(&self.compaction.max_bytes) {
            return Err(ValidationError::InvalidStateMaxBytes {
                value: self.compaction.max_bytes,
                min: MIN_MAX_BYTES,
                max: MAX_MAX_BYTES,
            });
        }
        let max_headroom_exclusive = self.compaction.max_bytes / 4;
        if self.compaction.reserve_headroom_bytes >= max_headroom_exclusive {
            return Err(ValidationError::InvalidReserveHeadroomBytes {
                value: self.compaction.reserve_headroom_bytes,
                max_exclusive: max_headroom_exclusive,
            });
        }
        if self.compaction.ledger_ttl_days == 0 {
            return Err(ValidationError::InvalidStateRetention {
                field: "ledger_ttl_days",
                value: 0,
            });
        }
        if self.compaction.max_ledger_entries == 0 {
            return Err(ValidationError::InvalidStateRetention {
                field: "max_ledger_entries",
                value: 0,
            });
        }
        if let (Some(min), Some(max)) = (self.triggers.min_diff_lines, self.triggers.max_diff_lines)
            && min > max
        {
            return Err(ValidationError::InvalidDiffLineRange { min, max });
        }

        let mut seen = BTreeSet::new();
        for entry in &self.providers {
            let policy = entry.policy();
            validate_provider_adapter_pair(policy, entry.adapter().as_ref())?;
            if !seen.insert(&policy.name) {
                return Err(ValidationError::DuplicateProviderName {
                    provider: policy.name.clone(),
                });
            }
            validate_provider_policy(policy, routing)?;
        }

        Ok(())
    }

    pub(crate) fn quota_limits_map(&self) -> BTreeMap<ProviderName, QuotaLimits> {
        self.providers
            .iter()
            .map(|p| (p.policy().name.clone(), p.policy().limits))
            .collect()
    }

    pub(crate) fn find_provider(&self, name: &ProviderName) -> Option<&ConfiguredPrProvider> {
        self.providers.iter().find(|p| &p.policy().name == name)
    }

    pub(crate) fn transition_context<'a>(
        &'a self,
        configured_providers: &'a BTreeMap<ProviderName, QuotaLimits>,
        now: DateTime<Utc>,
        dry_run: bool,
    ) -> TransitionContext<'a> {
        TransitionContext {
            configured_providers,
            routing: &self.routing.policy,
            compaction: &self.compaction,
            now,
            dry_run,
        }
    }
}

fn validate_provider_adapter_pair(
    policy: &ProviderPolicy,
    adapter: &dyn PrAdapter,
) -> Result<(), ValidationError> {
    if policy.kind.is_local() {
        return Err(ValidationError::LocalProviderNotAllowedInPrEngine {
            provider: policy.name.clone(),
        });
    }
    if &policy.name != adapter.name() {
        return Err(ValidationError::ProviderAdapterMismatch {
            provider: policy.name.clone(),
            field: "name",
        });
    }
    if policy.kind != adapter.kind() {
        return Err(ValidationError::ProviderAdapterMismatch {
            provider: policy.name.clone(),
            field: "kind",
        });
    }
    if policy.trigger_mode != adapter.trigger_mode() {
        return Err(ValidationError::ProviderAdapterMismatch {
            provider: policy.name.clone(),
            field: "trigger_mode",
        });
    }
    Ok(())
}

fn validate_provider_policy(
    policy: &ProviderPolicy,
    routing: &RoutingPolicy,
) -> Result<(), ValidationError> {
    let name = &policy.name;
    if !(MIN_COOLDOWN_MINUTES..=MAX_COOLDOWN_MINUTES).contains(&policy.cooldown_minutes_fallback) {
        return Err(ValidationError::InvalidCooldownRange {
            field: format!("providers.{name}.cooldown_minutes_fallback"),
            value: policy.cooldown_minutes_fallback,
            min: MIN_COOLDOWN_MINUTES,
            max: MAX_COOLDOWN_MINUTES,
        });
    }
    if let Some(cap) = policy.limits.hourly_cap {
        validate_quota_cap(&format!("providers.{name}.hourly_cap"), cap)?;
    }
    if let Some(cap) = policy.limits.rolling_7d_cap {
        validate_quota_cap(&format!("providers.{name}.rolling_7d_cap"), cap)?;
    }
    if let Some(cap) = policy.limits.monthly_cap {
        validate_quota_cap(&format!("providers.{name}.monthly_cap"), cap)?;
    }
    validate_quota_cap(
        &format!("providers.{name}.credits_per_dispatch"),
        policy.limits.credits_per_dispatch,
    )?;
    if let Some(timeout) = policy.timeout_seconds
        && !(MIN_PR_TIMEOUT_SECONDS..=routing.hard_timeout_seconds).contains(&timeout)
    {
        return Err(ValidationError::InvalidTimeoutRange {
            field: format!("providers.{name}.timeout_seconds"),
            value: timeout,
            min: MIN_PR_TIMEOUT_SECONDS,
            max: routing.hard_timeout_seconds,
        });
    }
    Ok(())
}

/// Static reason a pull request matched a skip rule (`02 §3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrSkipRuleReason {
    PrMerged,
    PrClosed,
    Draft,
    Fork,
    IgnoredAuthor,
    IgnoredLabel,
    BaseBranchNotIncluded,
    BaseBranchIgnored,
    EventActionDisabled,
    EventActionUnsupported,
    DiffTooSmall,
    DiffTooLarge,
}

impl PrSkipRuleReason {
    /// Returns the canonical snake_case static reason string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PrMerged => "pr_merged",
            Self::PrClosed => "pr_closed",
            Self::Draft => "pr_draft",
            Self::Fork => "pr_fork",
            Self::IgnoredAuthor => "author_ignored",
            Self::IgnoredLabel => "label_ignored",
            Self::BaseBranchNotIncluded => "base_branch_not_included",
            Self::BaseBranchIgnored => "base_branch_ignored",
            Self::EventActionDisabled => "event_action_disabled",
            Self::EventActionUnsupported => "event_action_unsupported",
            Self::DiffTooSmall => "diff_too_small",
            Self::DiffTooLarge => "diff_too_large",
        }
    }
}

/// Evaluates live pull request skip rules (without `event_action`), shared by
/// both [`dispatch`] and [`reconcile`].
///
/// Treats `pr.author == None` safely against `ignore_authors`, and compares
/// logins and labels ASCII case-insensitively (base branches match strictly).
#[must_use]
pub fn evaluate_live_pr_skip_rules(
    pr: &GhPullRequest,
    triggers: &PrDispatchTriggerConfig,
) -> Option<PrSkipRuleReason> {
    if pr.merged {
        return Some(PrSkipRuleReason::PrMerged);
    }
    if !pr.is_open() {
        return Some(PrSkipRuleReason::PrClosed);
    }
    if pr.draft && !triggers.drafts {
        return Some(PrSkipRuleReason::Draft);
    }
    if pr.is_fork && !triggers.forks {
        return Some(PrSkipRuleReason::Fork);
    }
    if let Some(author) = &pr.author
        && !author.login.is_empty()
        && triggers.ignore_authors.iter().any(|ignored| {
            let trimmed = ignored.trim();
            !trimmed.is_empty() && author.login.eq_ignore_ascii_case(trimmed)
        })
    {
        return Some(PrSkipRuleReason::IgnoredAuthor);
    }
    if pr.labels.iter().any(|label| {
        triggers
            .ignore_labels
            .iter()
            .any(|ignored| !ignored.is_empty() && label.eq_ignore_ascii_case(ignored))
    }) {
        return Some(PrSkipRuleReason::IgnoredLabel);
    }
    if !triggers.include_base_branches.is_empty()
        && !triggers
            .include_base_branches
            .iter()
            .any(|branch| branch == &pr.base_ref)
    {
        return Some(PrSkipRuleReason::BaseBranchNotIncluded);
    }
    if triggers
        .ignore_base_branches
        .iter()
        .any(|branch| branch == &pr.base_ref)
    {
        return Some(PrSkipRuleReason::BaseBranchIgnored);
    }
    None
}

/// Evaluates a GitHub `pull_request` event action against `triggers`.
///
/// `None` represents a manual dispatch and is always permitted.
#[must_use]
pub fn evaluate_event_action_skip(
    event_action: Option<&str>,
    triggers: &PrDispatchTriggerConfig,
) -> Option<PrSkipRuleReason> {
    let action = event_action?;
    match action {
        "opened" => (!triggers.on_open).then_some(PrSkipRuleReason::EventActionDisabled),
        "synchronize" => {
            (!triggers.on_synchronize).then_some(PrSkipRuleReason::EventActionDisabled)
        }
        "reopened" => (!triggers.on_reopened).then_some(PrSkipRuleReason::EventActionDisabled),
        "ready_for_review" => {
            (!triggers.on_ready_for_review).then_some(PrSkipRuleReason::EventActionDisabled)
        }
        _ => Some(PrSkipRuleReason::EventActionUnsupported),
    }
}

/// Evaluates raw GitHub diff-line thresholds (`additions + deletions`) for
/// `dispatch` only. Returns `None` when either count is absent so missing
/// metadata never causes a false skip.
#[must_use]
pub fn evaluate_diff_line_skip(
    pr: &GhPullRequest,
    triggers: &PrDispatchTriggerConfig,
) -> Option<PrSkipRuleReason> {
    let (Some(additions), Some(deletions)) = (pr.additions, pr.deletions) else {
        return None;
    };
    let total = additions.saturating_add(deletions);
    if triggers.min_diff_lines.is_some_and(|min| total < min) {
        return Some(PrSkipRuleReason::DiffTooSmall);
    }
    if triggers.max_diff_lines.is_some_and(|max| total > max) {
        return Some(PrSkipRuleReason::DiffTooLarge);
    }
    None
}

/// Evaluates full `dispatch` skip rules (live PR checks, `event_action`, then
/// dispatch-only diff-line thresholds).
// WHY (ADR-016): Diff-line thresholds run strictly in `evaluate_dispatch_skip_rules`
// after `event_action` using single-PR `additions + deletions` (never in
// `evaluate_live_pr_skip_rules` or `reconcile`). This saves quota with zero extra
// GitHub API calls and guarantees tightening thresholds or pushing commits never
// evicts an in-flight receipt; paginating `/pulls/{n}/files` to subtract
// `[review].ignore` was rejected to preserve API budget.
#[must_use]
pub fn evaluate_dispatch_skip_rules(
    pr: &GhPullRequest,
    event_action: Option<&str>,
    triggers: &PrDispatchTriggerConfig,
) -> Option<PrSkipRuleReason> {
    evaluate_live_pr_skip_rules(pr, triggers)
        .or_else(|| evaluate_event_action_skip(event_action, triggers))
        .or_else(|| evaluate_diff_line_skip(pr, triggers))
}

/// Resolves the [`MarkerTrustPolicy`] for comment-marker recovery (`03 §6`).
///
/// Calls `github_write.get_authenticated_user()` once when
/// `routing.comment_marker_idempotency` is `true`, treating
/// [`GitHubError::Forbidden`] as `None` (expected for GitHub App installation
/// tokens) so only `routing.trusted_marker_authors` are trusted. Fails closed
/// when empty.
pub async fn resolve_marker_trust_policy(
    github_write: &dyn GitHubWriteClient,
    routing: &PrEngineRoutingConfig,
) -> Result<MarkerTrustPolicy, GitHubError> {
    if !routing.comment_marker_idempotency {
        return Ok(MarkerTrustPolicy::default());
    }
    let authenticated_user = match github_write.get_authenticated_user().await {
        Ok(user) => Some(user),
        Err(GitHubError::Forbidden { .. }) => {
            debug!(
                endpoint = "get_authenticated_user",
                "GET /user returned 403 Forbidden (expected for GitHub App installation tokens); falling back to routing.trusted_marker_authors"
            );
            None
        }
        Err(err) => return Err(err),
    };
    Ok(MarkerTrustPolicy::from_authenticated_user(
        authenticated_user.as_ref(),
        routing.trusted_marker_authors.iter().cloned(),
    ))
}

/// Per-invocation lazy cache around [`resolve_marker_trust_policy`] so
/// `GET /user` is issued at most once across batched reconciles and cascades,
/// caching both `Ok` policies and `Err` failures.
#[derive(Debug, Default)]
pub(crate) struct MarkerTrustCache {
    resolved: Option<Result<MarkerTrustPolicy, GitHubError>>,
}

impl MarkerTrustCache {
    pub(crate) async fn get_or_resolve(
        &mut self,
        github_write: &dyn GitHubWriteClient,
        routing: &PrEngineRoutingConfig,
    ) -> Result<&MarkerTrustPolicy, GitHubError> {
        if self.resolved.is_none() {
            self.resolved = Some(resolve_marker_trust_policy(github_write, routing).await);
        }
        match self.resolved.as_ref().expect("populated above") {
            Ok(policy) => Ok(policy),
            Err(err) => Err(err.clone()),
        }
    }
}

/// Validates that a PR provider string field is non-empty after trimming and
/// contains no ASCII control characters (including NUL, CR, LF, and DEL),
/// without echoing the raw value.
pub(crate) fn validate_single_line_field(
    provider: &ProviderName,
    field: &'static str,
    value: &str,
) -> Result<(), ValidationError> {
    if value.trim().is_empty() {
        return Err(ValidationError::InvalidProviderField {
            provider: provider.clone(),
            field,
            reason: "must not be empty or whitespace-only",
        });
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ValidationError::InvalidProviderField {
            provider: provider.clone(),
            field,
            reason: "must not contain ASCII control characters or newlines",
        });
    }
    Ok(())
}

/// Ensures `store` targets the exact repository passed to `dispatch` / `reconcile`
/// before any network call or `revision == 0` state initialization occurs.
pub(crate) fn validate_store_repo(
    repo: &RepoSlug,
    store: &github_var::GithubActionsVarStore,
) -> Result<(), ValidationError> {
    if store.repo() != repo {
        return Err(ValidationError::StoreRepositoryMismatch {
            expected: repo.clone(),
            actual: store.repo().clone(),
        });
    }
    Ok(())
}

/// Posts a comment-only review trigger (`mention_command` + line-2
/// `secondchair:v1` marker) and maps GitHub write errors to [`TriggerResult`].
///
/// Shared by comment-only adapters (`coderabbit`, `cubic`, `sourcery`) so
/// clock-domain alignment (`dispatched_at_override = Some(comment.created_at)`)
/// and ambiguous-vs-definite error handling stay identical.
pub(crate) async fn trigger_mention_comment(
    name: &ProviderName,
    mention_command: &str,
    ctx: &PrDispatchContext,
    rt: &PrRuntime,
) -> TriggerResult {
    let Some(body) = append_marker(mention_command, Some(name), &ctx.head_sha, ctx.attempt) else {
        return TriggerResult::Rejected(AttemptDisposition::ConfigError {
            reason: "config_error".to_owned(),
            billing_inactive: false,
        });
    };

    match rt
        .github_write
        .create_issue_comment(&ctx.repo, ctx.pr_number, &body)
        .await
    {
        Ok(comment) => TriggerResult::Accepted {
            trigger_comment_id: Some(comment.id),
            dispatched_at_override: Some(comment.created_at),
            remote_review_id: None,
        },
        Err(GitHubError::HttpStatus { status }) if status >= 500 => TriggerResult::Ambiguous {
            reason: "transient_failure".to_owned(),
        },
        Err(GitHubError::Transport {
            is_connect: false, ..
        }) => TriggerResult::Ambiguous {
            reason: "transient_failure".to_owned(),
        },
        Err(GitHubError::Transport {
            is_connect: true, ..
        }) => TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "connect_error".to_owned(),
        }),
        Err(GitHubError::Unauthorized) => {
            warn!(
                provider = name.as_str(),
                pr_number = ctx.pr_number.get(),
                endpoint = "create_issue_comment",
                status = 401u16,
                cause = "unauthorized",
                reason = "auth_rejected",
                "GitHub write token rejected when posting trigger comment; verify SECONDCHAIR_GITHUB_TOKEN is valid"
            );
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "auth_rejected".to_owned(),
                billing_inactive: false,
            })
        }
        Err(GitHubError::Forbidden { hint }) => {
            warn!(
                provider = name.as_str(),
                pr_number = ctx.pr_number.get(),
                endpoint = "create_issue_comment",
                status = 403u16,
                cause = "forbidden",
                reason = "auth_rejected",
                hint,
                "GitHub write token forbidden when posting trigger comment"
            );
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "auth_rejected".to_owned(),
                billing_inactive: false,
            })
        }
        Err(GitHubError::RateLimited { reset_at }) => {
            warn!(
                provider = name.as_str(),
                pr_number = ctx.pr_number.get(),
                endpoint = "create_issue_comment",
                cause = "rate_limited",
                reason = "transient_failure",
                reset_at = reset_at.map(|ts| ts.to_rfc3339()).as_deref(),
                "GitHub API rate limit hit when posting trigger comment"
            );
            // Do not conflate GitHub API throttling with vendor review quota.
            TriggerResult::Rejected(AttemptDisposition::TransientFailure {
                reason: "transient_failure".to_owned(),
            })
        }
        Err(GitHubError::NotFound) => {
            warn!(
                provider = name.as_str(),
                pr_number = ctx.pr_number.get(),
                endpoint = "create_issue_comment",
                status = 404u16,
                cause = "not_found",
                reason = "config_error",
                "GitHub API returned 404 Not Found when posting trigger comment; verify repository access and permissions on SECONDCHAIR_GITHUB_TOKEN"
            );
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "config_error".to_owned(),
                billing_inactive: false,
            })
        }
        Err(GitHubError::CrossHostRedirect) => {
            warn!(
                provider = name.as_str(),
                pr_number = ctx.pr_number.get(),
                endpoint = "create_issue_comment",
                cause = "cross_host_redirect",
                reason = "config_error",
                "GitHub API attempted cross-host redirect when posting trigger comment"
            );
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "config_error".to_owned(),
                billing_inactive: false,
            })
        }
        Err(GitHubError::HttpStatus { status }) => {
            warn!(
                provider = name.as_str(),
                pr_number = ctx.pr_number.get(),
                endpoint = "create_issue_comment",
                status,
                cause = "unexpected_status",
                reason = "config_error",
                "GitHub API returned unexpected HTTP status when posting trigger comment"
            );
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "config_error".to_owned(),
                billing_inactive: false,
            })
        }
    }
}

/// Adjusts a parsed rolling-window `retry_after` wait against elapsed time
/// between `signal_ts` and `captured_at` (`floor_second` granularity).
///
/// When `signal_ts` is present and the advertised wait has already elapsed by
/// `captured_at` (`wait <= elapsed`), returns [`AttemptDisposition::Ineligible`]
/// so delayed reconciliation cascades without installing a fresh cooldown.
pub(crate) fn remaining_retry_after(
    retry_after: Option<Duration>,
    signal_ts: Option<DateTime<Utc>>,
    captured_at: DateTime<Utc>,
    reason: &str,
) -> AttemptDisposition {
    match retry_after {
        None => AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::RollingWindow,
            reason: reason.to_owned(),
        },
        Some(wait) => {
            let elapsed = signal_ts.map_or(Duration::ZERO, |ts| {
                (floor_second(captured_at) - floor_second(ts))
                    .to_std()
                    .unwrap_or(Duration::ZERO)
            });
            if wait > elapsed {
                AttemptDisposition::QuotaDenied {
                    retry_after: Some(wait - elapsed),
                    scope: LimitScope::RollingWindow,
                    reason: reason.to_owned(),
                }
            } else {
                // Delayed reconcile crossed the advertised reset:
                // cascade without tripping a fallback cooldown.
                AttemptDisposition::Ineligible {
                    reason: reason.to_owned(),
                }
            }
        }
    }
}

/// Evaluates one check run for a comment-only PR bot (`coderabbit`, `cubic`, `sourcery`).
///
/// Checks anchored `rate_limit_headers` against `name`/`output_title` **before**
/// `conclusion == "success"` (never inspecting `output_summary`). Accepts
/// `run.name` matching an anchored rate-limit header even when
/// `run.name != check_name` so unfiltered probe slices still detect distinct
/// rate-limit check names while enforcing exact `app_slug` authenticity.
pub(crate) fn evaluate_comment_bot_check_run(
    run: &GhCheckRun,
    receipt: &PendingReceipt,
    captured_at: DateTime<Utc>,
    app_slug: &str,
    check_name: &str,
    rate_limit_headers: &[&str],
    benign_noop_headers: &[&str],
) -> Option<RankedSignal> {
    let effective_check_name = if matches_any_anchored_prefix(&run.name, rate_limit_headers) {
        run.name.as_str()
    } else {
        check_name
    };
    if !matches_check_run(run, receipt, app_slug, effective_check_name) {
        return None;
    }

    let verdict = if check_run_header_matches_any(run, rate_limit_headers) {
        ProbeVerdict::Resolved(remaining_retry_after(
            parse_check_run_retry_after(run, rate_limit_headers),
            check_run_signal_timestamp(run),
            captured_at,
            "review_rate_limited",
        ))
    } else if run.status.eq_ignore_ascii_case("queued") {
        ProbeVerdict::InProgress {
            evidence: "check_run_queued".to_owned(),
        }
    } else if run.status.eq_ignore_ascii_case("in_progress") {
        ProbeVerdict::InProgress {
            evidence: "check_run_in_progress".to_owned(),
        }
    } else if run.status.eq_ignore_ascii_case("completed") {
        let conclusion = run.conclusion.as_deref()?;
        if conclusion.eq_ignore_ascii_case("success") {
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "check_run_success".to_owned(),
                billable_credits: None,
            })
        } else if (conclusion.eq_ignore_ascii_case("skipped")
            || conclusion.eq_ignore_ascii_case("neutral"))
            && check_run_header_matches_any(run, benign_noop_headers)
        {
            ProbeVerdict::Resolved(AttemptDisposition::NoOp {
                reason: "no_op".to_owned(),
            })
        } else if conclusion.eq_ignore_ascii_case("cancelled") {
            ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                reason: "check_run_cancelled".to_owned(),
            })
        } else {
            // `failure`, `timed_out`, `action_required`, or unrecognized
            // `skipped`/`neutral` without a benign template are ignored so a
            // companion PR review or timeout cascade can settle cleanly.
            return None;
        }
    } else {
        return None;
    };

    Some(RankedSignal {
        source: SignalSource::CheckRun,
        id: run.id,
        timestamp: check_run_signal_timestamp(run),
        verdict,
    })
}

fn parse_check_run_retry_after(run: &GhCheckRun, rate_limit_headers: &[&str]) -> Option<Duration> {
    if let Some(delay) = parse_retry_after_from_check_run(run, rate_limit_headers) {
        return Some(delay);
    }
    // If `run.name` matched without carrying a duration, also parse
    // `output_title` when it independently matches an anchored template.
    // Never inspects `output_summary`.
    run.output_title.as_deref().and_then(|title| {
        matches_any_anchored_prefix(title, rate_limit_headers)
            .then(|| parse_human_duration(title))
            .flatten()
    })
}
