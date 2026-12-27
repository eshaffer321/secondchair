//! Remote PR routing state schema, validation, and sanitization (`SECONDCHAIR_STATE`).
//!
//! Serialized as compact single-line deterministic JSON using `BTreeMap` keys
//! (see `docs/design/03-state-concurrency-and-security.md` §3).
//!
//! # Security invariant
//!
//! GitHub Actions repository variables are plaintext. [`PrState`] must never
//! store secrets, tokens, PR bodies, diffs, comment bodies, or trust anchors.
//! Stored `reason` strings are static/vendor-enum phrases truncated to at most
//! [`MAX_STORED_REASON_LEN`] (160) ASCII-printable characters.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use chrono::{DateTime, Utc};
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::StateError;
use crate::quota::{is_valid_monthly_window_start, truncate_seconds};
use crate::types::{
    AttemptStatus, CommitSha, CooldownKind, LimitScope, PrNumber, ProviderKind, ProviderName,
    TriggerMode,
};

/// Supported `schema_version` for [`PrState`].
pub const PR_STATE_SCHEMA_VERSION: u32 = 1;

/// Maximum byte length of any persisted `reason` string in [`PrState`].
pub const MAX_STORED_REASON_LEN: usize = 160;

/// Maximum byte length of a normalized lowercased PR author login.
pub const MAX_AUTHOR_LEN: usize = 128;

/// Maximum byte length of a persisted `remote_review_id`.
pub const MAX_REMOTE_REVIEW_ID_LEN: usize = 160;

/// Fallback login used when an incoming author login is empty or contains
/// characters invalid for persistence.
pub const UNKNOWN_AUTHOR: &str = "unknown";

const ALLOWLISTED_BILLING_REASONS: &[&str] = &[
    "billing_cycle_exhausted",
    "CREDITS_EXHAUSTED",
    "FREE_PLAN_LIMIT_REACHED",
    "OPEN_SOURCE_LIMIT_REACHED",
    "SPEND_LIMIT_REACHED",
];

const ALLOWLISTED_BILLING_INACTIVE_REASONS: &[&str] = &[
    "billing_inactive",
    "billing_denied",
    "SUBSCRIPTION_INACTIVE",
    "SUBSCRIPTION_UNPAID",
];

const ALLOWLISTED_RATE_LIMIT_REASONS: &[&str] =
    &["rate_limited", "fair_use_limited", "review_rate_limited"];

const ALLOWLISTED_TIMEOUT_REASONS: &[&str] = &["timeout_breaker"];

const ALLOWLISTED_EVIDENCE_PHRASES: &[&str] = &[
    "review_completed",
    "review_posted",
    "check_run_success",
    "commit_status_success",
    "remote_review_completed",
    "completed",
];

const ALLOWLISTED_IN_PROGRESS_PHRASES: &[&str] = &[
    "in_progress",
    "check_run_queued",
    "check_run_in_progress",
    "commit_status_pending",
    "PENDING",
    "REVIEWING_FILES",
    "GENERATING_SUMMARY",
];

const ALLOWLISTED_NOOP_REASONS: &[&str] = &["no_op", "NO_REVIEWABLE_FILES", "NO_REVIEW_NEEDED"];

const ALLOWLISTED_INELIGIBLE_REASONS: &[&str] = &[
    "ineligible",
    "AUTHOR_NOT_COVERED",
    "OPEN_SOURCE_LINE_LIMIT_EXCEEDED",
    "OPEN_SOURCE_LIMIT_REACHED",
    "review_rate_limited",
    "rate_limited",
];

const ALLOWLISTED_TRANSIENT_REASONS: &[&str] = &[
    "transient_failure",
    "BILLING_CHECK_UNAVAILABLE",
    "CANCELLED",
    "FAILED",
    "remote_review_not_found",
    "connect_error",
    "check_run_cancelled",
];

const ALLOWLISTED_CONFIG_ERROR_REASONS: &[&str] = &[
    "config_error",
    "missing_secret_env",
    "auth_rejected",
    "tier_unavailable",
    "reviews_disabled",
    "posting_restricted",
];

const ALLOWLISTED_UNCERTAIN_REASONS: &[&str] = &[
    "uncertain",
    "head_commit_mismatch",
    "unconfirmed_submission_timeout",
    "incomplete_evidence_hard_timeout",
    "unknown_skip_reason",
];

const ALLOWLISTED_INCOMPLETE_EVIDENCE_REASONS: &[&str] = &[
    "incomplete_evidence",
    "issue_comments_missing",
    "issue_comments_truncated",
    "pull_reviews_missing",
    "pull_reviews_truncated",
    "check_runs_missing",
    "check_runs_truncated",
    "commit_statuses_missing",
    "commit_statuses_truncated",
    "remote_poll_missing",
    "remote_poll_failed_transient",
];

/// Persistent remote PR routing state stored in `SECONDCHAIR_STATE`.
///
/// Deserialization routes through a private raw schema with validation. Prefer
/// [`PrState::from_json_bytes`] / [`PrState::from_json_str`] over calling
/// `serde_json` directly so errors are sanitized and never retain raw JSON
/// input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawPrState")]
pub struct PrState {
    pub schema_version: u32,
    pub repository_id: u64,
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
    pub providers: BTreeMap<ProviderName, PrProviderState>,
    pub pending_dispatches: BTreeMap<PrNumber, PendingReceipt>,
    pub attempt_ledger: Vec<AttemptLedgerEntry>,
}

/// Per-author rate-limit cooldown entry (strictly [`CooldownKind::RateLimit`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorCooldown {
    pub cooldown_until: DateTime<Utc>,
    pub reason: String,
}

/// Per-provider breakers, reset watermarks, and quota counters in [`PrState`].
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrProviderState {
    #[serde(default)]
    pub cooldown_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub cooldown_kind: Option<CooldownKind>,
    #[serde(default)]
    pub cooldown_reason: Option<String>,
    #[serde(default)]
    pub exhausted_until: Option<DateTime<Utc>>,
    #[serde(default)]
    pub exhausted_reason: Option<String>,
    /// Per-author RATE-LIMIT cooldowns only (keyed by lowercased PR author login).
    /// Provider availability (`consecutive_timeouts` / `Timeout` cooldown) is
    /// always provider-wide.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "deserialize_unique_btree_map"
    )]
    pub author_cooldowns: BTreeMap<String, AuthorCooldown>,
    #[serde(default)]
    pub consecutive_timeouts: u32,
    /// Per-provider scoped reset watermark: maps `"<pr>:<sha>"` -> highest
    /// cleared attempt number. Set ONLY by `reset --clear-pending` for the
    /// cleared provider(s); never affects other providers.
    #[serde(default, deserialize_with = "deserialize_unique_btree_map")]
    pub cleared_before_attempt: BTreeMap<String, u32>,
    #[serde(default)]
    pub dispatch_timestamps: Vec<DateTime<Utc>>,
    #[serde(default)]
    pub monthly_window_start: Option<DateTime<Utc>>,
    #[serde(default)]
    pub monthly_count: u32,
    #[serde(default)]
    pub last_dispatched_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_succeeded_at: Option<DateTime<Utc>>,
}

/// Optional baseline GitHub entity IDs captured before same-SHA re-dispatch.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BaselineIds {
    pub check_run_id: Option<u64>,
    pub status_id: Option<u64>,
    pub review_id: Option<u64>,
}

/// Active in-flight PR review dispatch receipt (`Submitting`, `Pending`, or `Unconfirmed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingReceipt {
    /// Canonical attempt identifier `"pr<n>-<sha8>-a<attempt>"`.
    pub attempt_id: String,
    pub pr_number: PrNumber,
    pub sha: CommitSha,
    pub provider: ProviderName,
    /// Recorded at dispatch so probing cannot run a different vendor after name reuse.
    pub provider_kind: ProviderKind,
    pub trigger_mode: TriggerMode,
    pub attempt: u32,
    pub status: AttemptStatus,
    /// Lowercased PR author login.
    pub pr_author: String,
    /// Pre-POST `t0`; overridden by `comment.created_at` when accepted.
    pub dispatched_at: DateTime<Utc>,
    #[serde(default)]
    pub first_in_progress_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_comment_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_check_run_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_status_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_review_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_review_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charged_window_start: Option<DateTime<Utc>>,
    #[serde(default)]
    pub charged_credits: u32,
    /// Guarantees no charge or timestamp debit is ever refunded twice.
    #[serde(default)]
    pub reservation_settled: bool,
}

/// Identity of a specific [`PendingReceipt`] targeted by a trigger or
/// reconciliation transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceiptTarget<'a> {
    pub attempt_id: &'a str,
    pub sha: &'a CommitSha,
    pub provider: &'a ProviderName,
}

impl PendingReceipt {
    /// Returns the borrowed identity tuple targeting this exact receipt.
    #[must_use]
    pub fn target(&self) -> ReceiptTarget<'_> {
        ReceiptTarget {
            attempt_id: &self.attempt_id,
            sha: &self.sha,
            provider: &self.provider,
        }
    }
}

/// Persisted terminal non-completed state for `(pr_number, sha)`.
///
/// Omitted from serialized JSON when `None` so active/completed ledger entries
/// keep the exact 7-field shape from `03 §3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerTerminalState {
    /// Terminal no-op for this SHA (e.g., `NO_REVIEWABLE_FILES`); blocks all
    /// subsequent dispatches for the same `(pr_number, sha)`.
    NoOp,
    /// Outcome could not be determined; blocks automatic dispatch for the same
    /// `(pr_number, sha)` until an explicit manual retry starts a new attempt.
    Uncertain,
}

impl LedgerTerminalState {
    /// Returns the canonical snake_case wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoOp => "no_op",
            Self::Uncertain => "uncertain",
        }
    }
}

/// Per-`(pr_number, sha)` attempt tracking entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptLedgerEntry {
    pub pr_number: PrNumber,
    pub sha: CommitSha,
    /// Independent monotonic counter (never derived from `attempted_providers.len()`).
    pub last_attempt: u32,
    pub attempted_providers: Vec<ProviderName>,
    pub completed_provider: Option<ProviderName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_state: Option<LedgerTerminalState>,
    pub exhausted_notified: bool,
    pub updated_at: DateTime<Utc>,
}

/// Formats the canonical attempt identifier `"pr<n>-<sha8>-a<attempt>"`.
#[must_use]
pub fn format_attempt_id(pr_number: PrNumber, sha: &CommitSha, attempt: u32) -> String {
    format!("pr{}-{}-a{attempt}", pr_number.get(), sha.short())
}

/// Formats the canonical `cleared_before_attempt` key `"<pr>:<sha>"`.
#[must_use]
pub fn ledger_key(pr_number: PrNumber, sha: &CommitSha) -> String {
    format!("{pr_number}:{sha}")
}

/// Parses a canonical `"<pr>:<sha>"` key, rejecting leading zeros, signs, or
/// non-canonical SHAs.
#[must_use]
pub fn parse_ledger_key(key: &str) -> Option<(PrNumber, CommitSha)> {
    let (pr_str, sha_str) = key.split_once(':')?;
    let pr: PrNumber = pr_str.parse().ok()?;
    let sha: CommitSha = sha_str.parse().ok()?;
    (key == ledger_key(pr, &sha)).then_some((pr, sha))
}

/// Returns `true` if `reason` is non-empty, at most [`MAX_STORED_REASON_LEN`]
/// bytes, and contains strictly ASCII-printable characters (`0x20..=0x7E`).
#[must_use]
pub fn is_valid_stored_reason(reason: &str) -> bool {
    !reason.is_empty()
        && reason.len() <= MAX_STORED_REASON_LEN
        && reason.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// Sanitizes an arbitrary reason string to ASCII-printable characters,
/// collapsing whitespace and truncating to [`MAX_STORED_REASON_LEN`] bytes.
///
/// Falls back to `fallback` if the sanitized string is empty. Prefer
/// [`classify_quota_reason`] / [`classify_billing_inactive_reason`] for
/// vendor-supplied messages so arbitrary secret text is never persisted.
#[must_use]
pub fn sanitize_stored_reason(raw: &str, fallback: &'static str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_STORED_REASON_LEN));
    let mut prev_space = true;
    for ch in raw.chars() {
        if out.len() >= MAX_STORED_REASON_LEN {
            break;
        }
        if ch.is_ascii() && (0x21..=0x7E).contains(&(ch as u8)) {
            out.push(ch);
            prev_space = false;
        } else if !prev_space && out.len() + 1 < MAX_STORED_REASON_LEN {
            out.push(' ');
            prev_space = true;
        }
    }
    let trimmed = out.trim_end();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Maps a quota-denial reason strictly into an allowlisted static or vendor-enum
/// phrase so arbitrary HTTP bodies, tokens, or comment text can never enter
/// [`PrState`].
#[must_use]
pub fn classify_quota_reason(scope: LimitScope, raw: &str) -> &'static str {
    let trimmed = raw.trim();
    match scope {
        LimitScope::BillingCycle => ALLOWLISTED_BILLING_REASONS
            .iter()
            .copied()
            .find(|&allowed| allowed == trimmed)
            .unwrap_or("billing_cycle_exhausted"),
        LimitScope::FairUse => ALLOWLISTED_RATE_LIMIT_REASONS
            .iter()
            .copied()
            .find(|&allowed| allowed == trimmed)
            .unwrap_or("fair_use_limited"),
        LimitScope::RollingWindow => ALLOWLISTED_RATE_LIMIT_REASONS
            .iter()
            .copied()
            .find(|&allowed| allowed == trimmed)
            .unwrap_or("rate_limited"),
    }
}

/// Maps a billing-inactive configuration error reason strictly into an
/// allowlisted static or vendor-enum phrase.
#[must_use]
pub fn classify_billing_inactive_reason(raw: &str) -> &'static str {
    classify_from(
        ALLOWLISTED_BILLING_INACTIVE_REASONS,
        raw,
        "billing_inactive",
    )
}

/// Maps a non-billing configuration error reason into an allowlisted phrase.
#[must_use]
pub fn classify_config_error_reason(raw: &str) -> &'static str {
    classify_from(ALLOWLISTED_CONFIG_ERROR_REASONS, raw, "config_error")
}

/// Maps a `NoOp` disposition reason into an allowlisted static/vendor-enum phrase.
#[must_use]
pub fn classify_noop_reason(raw: &str) -> &'static str {
    classify_from(ALLOWLISTED_NOOP_REASONS, raw, "no_op")
}

/// Maps an `Ineligible` disposition reason into an allowlisted phrase.
#[must_use]
pub fn classify_ineligible_reason(raw: &str) -> &'static str {
    classify_from(ALLOWLISTED_INELIGIBLE_REASONS, raw, "ineligible")
}

/// Maps a `TransientFailure` disposition reason into an allowlisted phrase.
#[must_use]
pub fn classify_transient_reason(raw: &str) -> &'static str {
    classify_from(ALLOWLISTED_TRANSIENT_REASONS, raw, "transient_failure")
}

/// Maps an `Uncertain` disposition reason into an allowlisted phrase.
#[must_use]
pub fn classify_uncertain_reason(raw: &str) -> &'static str {
    classify_from(ALLOWLISTED_UNCERTAIN_REASONS, raw, "uncertain")
}

/// Maps a `Succeeded` evidence string into an allowlisted phrase.
#[must_use]
pub fn classify_evidence_phrase(raw: &str) -> &'static str {
    classify_from(ALLOWLISTED_EVIDENCE_PHRASES, raw, "review_completed")
}

/// Maps an `InProgress` evidence string into an allowlisted phrase.
#[must_use]
pub fn classify_in_progress_evidence(raw: &str) -> &'static str {
    classify_from(ALLOWLISTED_IN_PROGRESS_PHRASES, raw, "in_progress")
}

/// Maps an incomplete-evidence reason into an allowlisted phrase.
#[must_use]
pub fn classify_incomplete_evidence_reason(raw: &str) -> &'static str {
    classify_from(
        ALLOWLISTED_INCOMPLETE_EVIDENCE_REASONS,
        raw,
        "incomplete_evidence",
    )
}

/// Returns `true` if `reason` is an allowlisted persisted cooldown reason for `kind`.
#[must_use]
pub fn is_allowlisted_cooldown_reason(kind: Option<CooldownKind>, reason: &str) -> bool {
    match kind {
        Some(CooldownKind::RateLimit) => ALLOWLISTED_RATE_LIMIT_REASONS.contains(&reason),
        Some(CooldownKind::Timeout) => ALLOWLISTED_TIMEOUT_REASONS.contains(&reason),
        None => {
            ALLOWLISTED_RATE_LIMIT_REASONS.contains(&reason)
                || ALLOWLISTED_TIMEOUT_REASONS.contains(&reason)
        }
    }
}

/// Returns `true` if `reason` is an allowlisted persisted `exhausted_reason`.
#[must_use]
pub fn is_allowlisted_exhausted_reason(reason: &str) -> bool {
    ALLOWLISTED_BILLING_REASONS.contains(&reason)
        || ALLOWLISTED_BILLING_INACTIVE_REASONS.contains(&reason)
}

fn classify_from(allowlist: &[&'static str], raw: &str, fallback: &'static str) -> &'static str {
    let trimmed = raw.trim();
    allowlist
        .iter()
        .copied()
        .find(|&allowed| allowed == trimmed)
        .unwrap_or(fallback)
}

/// Returns `true` if `author` is a valid normalized lowercased author login
/// (`1..=128` ASCII graphic bytes, no uppercase or whitespace).
#[must_use]
pub fn is_valid_author(author: &str) -> bool {
    !author.is_empty()
        && author.len() <= MAX_AUTHOR_LEN
        && author
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && !b.is_ascii_uppercase())
}

/// Normalizes a PR author login to lowercase ASCII graphic characters, falling
/// back to [`UNKNOWN_AUTHOR`] if empty or invalid.
#[must_use]
pub fn normalize_author(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if is_valid_author(&lower) {
        lower
    } else {
        UNKNOWN_AUTHOR.to_owned()
    }
}

/// Returns `true` if `id` is a safe `remote_review_id` (`1..=160` ASCII graphic bytes).
#[must_use]
pub fn is_valid_remote_review_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_REMOTE_REVIEW_ID_LEN
        && id.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

impl PrState {
    /// Constructs an empty schema v1 PR state (`revision = 0`, `repository_id = 0`)
    /// stamped at `now` (whole seconds).
    #[must_use]
    pub fn empty(now: DateTime<Utc>) -> Self {
        Self::empty_for_repo(0, now)
    }

    /// Constructs an empty schema v1 PR state bound to `repository_id` (`revision = 0`).
    #[must_use]
    pub fn empty_for_repo(repository_id: u64, now: DateTime<Utc>) -> Self {
        Self {
            schema_version: PR_STATE_SCHEMA_VERSION,
            repository_id,
            revision: 0,
            updated_at: truncate_seconds(now),
            providers: BTreeMap::new(),
            pending_dispatches: BTreeMap::new(),
            attempt_ledger: Vec::new(),
        }
    }

    /// Parses and validates [`PrState`] from JSON bytes with sanitized errors.
    ///
    /// Peeks `schema_version` before applying strict field checks so newer
    /// schema versions report [`StateError::UnsupportedSchemaVersion`] instead
    /// of failing on newly introduced fields.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, StateError> {
        let peek: SchemaVersionPeek =
            serde_json::from_slice(bytes).map_err(|err| StateError::from_json_error(None, &err))?;
        if peek.schema_version != PR_STATE_SCHEMA_VERSION {
            return Err(StateError::UnsupportedSchemaVersion(peek.schema_version));
        }
        let raw: RawPrState =
            serde_json::from_slice(bytes).map_err(|err| StateError::from_json_error(None, &err))?;
        Self::try_from(raw)
    }

    /// Parses and validates [`PrState`] from a JSON string with sanitized errors.
    pub fn from_json_str(s: &str) -> Result<Self, StateError> {
        Self::from_json_bytes(s.as_bytes())
    }

    /// Verifies all [`PrState`] schema, allowlist, key-format, and cross-record
    /// invariants without mutating state.
    ///
    /// Reuses the exact same checks executed during deserialization
    /// (`TryFrom<RawPrState>`) so callers persisting mutated states can reject
    /// invalid payloads before writing to a plaintext Actions variable.
    pub fn validate(&self) -> Result<(), StateError> {
        validate_pr_state_parts(
            self.schema_version,
            &self.providers,
            &self.pending_dispatches,
            &self.attempt_ledger,
        )
    }

    /// Serializes [`PrState`] as deterministic compact single-line JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, StateError> {
        serde_json::to_vec(self).map_err(|err| StateError::from_json_encode_error(None, &err))
    }

    /// Serializes [`PrState`] as a deterministic compact single-line JSON string.
    pub fn to_json_string(&self) -> Result<String, StateError> {
        serde_json::to_string(self).map_err(|err| StateError::from_json_encode_error(None, &err))
    }

    /// Verifies `self.repository_id == expected` whenever `self.revision > 0`.
    pub fn verify_repository_id(&self, expected: u64) -> Result<(), StateError> {
        if self.revision > 0 && self.repository_id != expected {
            return Err(StateError::RepositoryMismatch {
                expected,
                actual: self.repository_id,
            });
        }
        Ok(())
    }

    /// Returns the `attempt_ledger` entry for `(pr_number, sha)`, if present.
    #[must_use]
    pub fn ledger_entry(
        &self,
        pr_number: PrNumber,
        sha: &CommitSha,
    ) -> Option<&AttemptLedgerEntry> {
        self.attempt_ledger
            .iter()
            .find(|entry| entry.pr_number == pr_number && &entry.sha == sha)
    }

    /// Returns a mutable reference to the `attempt_ledger` entry for `(pr_number, sha)`.
    pub fn ledger_entry_mut(
        &mut self,
        pr_number: PrNumber,
        sha: &CommitSha,
    ) -> Option<&mut AttemptLedgerEntry> {
        self.attempt_ledger
            .iter_mut()
            .find(|entry| entry.pr_number == pr_number && &entry.sha == sha)
    }

    /// Returns the highest cleared attempt watermark for `(provider, pr_number, sha)`
    /// (`0` if never cleared).
    #[must_use]
    pub fn cleared_before_attempt(
        &self,
        provider: &ProviderName,
        pr_number: PrNumber,
        sha: &CommitSha,
    ) -> u32 {
        let key = ledger_key(pr_number, sha);
        self.providers
            .get(provider)
            .and_then(|p| p.cleared_before_attempt.get(&key).copied())
            .unwrap_or(0)
    }
}

// --- Private raw deserialization schemas ---

#[derive(Deserialize)]
struct SchemaVersionPeek {
    schema_version: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrState {
    schema_version: u32,
    repository_id: u64,
    revision: u64,
    updated_at: DateTime<Utc>,
    #[serde(deserialize_with = "deserialize_unique_btree_map")]
    providers: BTreeMap<ProviderName, PrProviderState>,
    #[serde(deserialize_with = "deserialize_unique_btree_map")]
    pending_dispatches: BTreeMap<PrNumber, PendingReceipt>,
    attempt_ledger: Vec<AttemptLedgerEntry>,
}

pub(crate) fn deserialize_unique_btree_map<'de, D, K, V>(
    deserializer: D,
) -> Result<BTreeMap<K, V>, D::Error>
where
    D: Deserializer<'de>,
    K: Deserialize<'de> + Ord,
    V: Deserialize<'de>,
{
    struct UniqueMapVisitor<K, V>(PhantomData<fn() -> (K, V)>);

    impl<'de, K, V> Visitor<'de> for UniqueMapVisitor<K, V>
    where
        K: Deserialize<'de> + Ord,
        V: Deserialize<'de>,
    {
        type Value = BTreeMap<K, V>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object with unique keys")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut out = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<K, V>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom("duplicate key"));
                }
                out.insert(key, value);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_map(UniqueMapVisitor(PhantomData))
}

impl TryFrom<RawPrState> for PrState {
    type Error = StateError;

    fn try_from(raw: RawPrState) -> Result<Self, Self::Error> {
        validate_pr_state_parts(
            raw.schema_version,
            &raw.providers,
            &raw.pending_dispatches,
            &raw.attempt_ledger,
        )?;
        Ok(Self {
            schema_version: raw.schema_version,
            repository_id: raw.repository_id,
            revision: raw.revision,
            updated_at: raw.updated_at,
            providers: raw.providers,
            pending_dispatches: raw.pending_dispatches,
            attempt_ledger: raw.attempt_ledger,
        })
    }
}

fn validate_pr_state_parts(
    schema_version: u32,
    providers: &BTreeMap<ProviderName, PrProviderState>,
    pending_dispatches: &BTreeMap<PrNumber, PendingReceipt>,
    attempt_ledger: &[AttemptLedgerEntry],
) -> Result<(), StateError> {
    if schema_version != PR_STATE_SCHEMA_VERSION {
        return Err(StateError::UnsupportedSchemaVersion(schema_version));
    }
    let invalid = |message: &'static str| StateError::Serialize {
        path: None,
        line: None,
        column: None,
        message,
    };

    for provider in providers.values() {
        if provider.monthly_window_start.is_none() && provider.monthly_count > 0 {
            return Err(invalid(
                "monthly_count must be zero when monthly_window_start is unset",
            ));
        }
        if let Some(ws) = provider.monthly_window_start
            && !is_valid_monthly_window_start(ws)
        {
            return Err(invalid(
                "monthly_window_start must be 00:00:00Z on day 1..=28",
            ));
        }
        if provider.cooldown_until.is_none()
            && (provider.cooldown_kind.is_some() || provider.cooldown_reason.is_some())
        {
            return Err(invalid("cooldown metadata requires cooldown_until"));
        }
        if provider.exhausted_until.is_none() && provider.exhausted_reason.is_some() {
            return Err(invalid("exhausted_reason requires exhausted_until"));
        }
        if let Some(reason) = &provider.cooldown_reason
            && (!is_valid_stored_reason(reason)
                || !is_allowlisted_cooldown_reason(provider.cooldown_kind, reason))
        {
            return Err(invalid(
                "stored reason must be an allowlisted static or vendor-enum phrase",
            ));
        }
        if let Some(reason) = &provider.exhausted_reason
            && (!is_valid_stored_reason(reason) || !is_allowlisted_exhausted_reason(reason))
        {
            return Err(invalid(
                "stored reason must be an allowlisted static or vendor-enum phrase",
            ));
        }
        for (author, ac) in &provider.author_cooldowns {
            if !is_valid_author(author) {
                return Err(invalid(
                    "PR author login must be non-empty, lowercase ASCII without whitespace, and at most 128 characters",
                ));
            }
            if !is_valid_stored_reason(&ac.reason)
                || !is_allowlisted_cooldown_reason(Some(CooldownKind::RateLimit), &ac.reason)
            {
                return Err(invalid(
                    "stored reason must be an allowlisted static or vendor-enum phrase",
                ));
            }
        }
        for (key, &watermark) in &provider.cleared_before_attempt {
            if parse_ledger_key(key).is_none() {
                return Err(invalid(
                    "cleared_before_attempt key must be formatted as `<pr>:<sha>`",
                ));
            }
            if watermark == 0 {
                return Err(invalid(
                    "cleared_before_attempt watermark must be at least 1",
                ));
            }
        }
    }

    for (key, receipt) in pending_dispatches {
        if key != &receipt.pr_number {
            return Err(invalid(
                "pending dispatch map key does not match receipt pr_number",
            ));
        }
        if receipt.provider_kind.is_local() {
            return Err(invalid(
                "pending receipt provider_kind must be a remote PR provider kind",
            ));
        }
        if receipt.attempt == 0 {
            return Err(invalid("pending receipt attempt must be at least 1"));
        }
        if receipt.attempt_id != format_attempt_id(receipt.pr_number, &receipt.sha, receipt.attempt)
        {
            return Err(invalid(
                "pending receipt attempt_id does not match `pr<n>-<sha8>-a<attempt>`",
            ));
        }
        if !is_valid_author(&receipt.pr_author) {
            return Err(invalid(
                "PR author login must be non-empty, lowercase ASCII without whitespace, and at most 128 characters",
            ));
        }
        if let Some(rid) = &receipt.remote_review_id
            && !is_valid_remote_review_id(rid)
        {
            return Err(invalid(
                "pending receipt remote_review_id must be non-empty ASCII without whitespace and at most 160 characters",
            ));
        }
        if receipt.charged_window_start.is_none() && receipt.charged_credits > 0 {
            return Err(invalid(
                "pending receipt charged_credits must be zero when charged_window_start is unset",
            ));
        }
        if let Some(ws) = receipt.charged_window_start
            && !is_valid_monthly_window_start(ws)
        {
            return Err(invalid(
                "pending receipt charged_window_start must be 00:00:00Z on day 1..=28",
            ));
        }
    }

    let mut ledger_index: BTreeMap<(PrNumber, &str), &AttemptLedgerEntry> = BTreeMap::new();
    for entry in attempt_ledger {
        if ledger_index
            .insert((entry.pr_number, entry.sha.as_str()), entry)
            .is_some()
        {
            return Err(invalid(
                "duplicate (pr_number, sha) entry in attempt_ledger",
            ));
        }
        let mut seen_providers: BTreeSet<&str> = BTreeSet::new();
        for provider in &entry.attempted_providers {
            if !seen_providers.insert(provider.as_str()) {
                return Err(invalid(
                    "duplicate provider in attempt_ledger attempted_providers",
                ));
            }
        }
        if entry.completed_provider.is_some() && entry.terminal_state.is_some() {
            return Err(invalid(
                "attempt_ledger cannot set both completed_provider and terminal_state",
            ));
        }
        if entry.last_attempt == 0
            && (!entry.attempted_providers.is_empty()
                || entry.completed_provider.is_some()
                || entry.terminal_state.is_some())
        {
            return Err(invalid(
                "attempt_ledger last_attempt must be at least 1 when providers were attempted, completed, or terminated",
            ));
        }
    }

    // Cross-record invariant: every active pending receipt must correspond to
    // a non-completed, non-terminal attempt_ledger entry with last_attempt >= attempt
    // and the provider present in attempted_providers.
    for receipt in pending_dispatches.values() {
        let Some(entry) = ledger_index.get(&(receipt.pr_number, receipt.sha.as_str())) else {
            return Err(invalid(
                "pending receipt has no matching attempt_ledger entry",
            ));
        };
        if receipt.attempt > entry.last_attempt {
            return Err(invalid(
                "pending receipt attempt exceeds attempt_ledger last_attempt",
            ));
        }
        if !entry
            .attempted_providers
            .iter()
            .any(|p| p == &receipt.provider)
        {
            return Err(invalid(
                "pending receipt provider missing from attempt_ledger attempted_providers",
            ));
        }
        if entry.completed_provider.is_some() || entry.terminal_state.is_some() {
            return Err(invalid(
                "pending receipt cannot coexist with completed or terminal ledger entry",
            ));
        }
    }

    Ok(())
}
