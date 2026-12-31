//! Comment-only Sourcery remote PR adapter (`04 §3.3`, Slice 2.2).
//!
//! Triggers reviews by posting `mention_command` with a `secondchair:v1` marker
//! on line 2 via [`crate::github::GitHubWriteClient::create_issue_comment`], and
//! probes strictly against declared `issue_comments`, `pull_reviews`, and
//! `check_runs` (`commit_statuses: false`, `remote_poll: false`) using
//! [`crate::pr::evaluate_comment_bot_check_run`] and [`crate::pr::probe_helpers`].
//!
//! # Verified transport vs. provisional templates (M0.8)
//!
//! Live captures verified that Sourcery reports on `check_runs`
//! (`app.slug = "sourcery-ai"`, `name = "Sourcery review"`) with empty
//! `commit_statuses`, and emits both OSS skips as `conclusion = "skipped"` with
//! `output.title = "⏭️ Skipped"` and the anchored skip template on line 1 of
//! `output.summary`:
//! - `eshaffer321/itemize` PR #342 (`a23dc9a`, `2e8b7bc`): per-PR 2,500-line OSS
//!   limit (comment posted only on `a23dc9a`, not re-posted on `2e8b7bc`).
//! - `eshaffer321/secondchair` PR #10 (`20587f4`): monthly 10,000-line OSS
//!   allowance exhausted (check run + issue comment).
//!
//! Other `M0.8` outcomes (normal `success`, `failure`, and rolling-window
//! rate-limit templates) remain `UNVERIFIED` in
//! `docs/design/05-adrs-and-open-questions.md` §3 and
//! `docs/design/06-roadmap-and-verification.md` §1. All provisional rate-limit
//! templates emit [`LimitScope::RollingWindow`] with reason
//! `"review_rate_limited"` to avoid risking a multi-week false
//! [`LimitScope::BillingCycle`] lockout before exact rolling-limit wording is
//! captured.
//!
//! # Scoped OSS skip classification (ADR-013, amended)
//!
//! Shared `probe_helpers::check_run_matched_header` never inspects
//! `output_summary`. Solely inside this adapter, when
//! `evaluate_comment_bot_check_run` returns `None`, `matches_check_run` passes,
//! `status` is `"completed"`, and `conclusion` is `"skipped"` or `"neutral"`,
//! line 1 of `output_summary` (or line 1 of a matching bot issue comment when
//! no Sourcery check run exists for `receipt.sha`) is matched with linear
//! ASCII parsers (no regex) strictly for two verified templates:
//! - Per-PR OSS line-limit skip → [`AttemptDisposition::Ineligible`] with
//!   reason `"OPEN_SOURCE_LINE_LIMIT_EXCEEDED"` (no cooldown).
//! - Monthly OSS allowance skip → anchored to the 1st of the next calendar
//!   month UTC (`monthly_window_bounds(anchor_ts, ResetDay::default())`) using
//!   the earliest available trusted skip/dispatch timestamp (minimum of
//!   `check_run_signal_timestamp(run)`, `run.started_at`, and
//!   `receipt.dispatched_at` for check runs, or `receipt.dispatched_at` for
//!   comment-only fallbacks since `matches_issue_comment` enforces
//!   `comment_ts >= dispatched_at`; while keeping `RankedSignal.timestamp` at
//!   `check_run_signal_timestamp(run)`). This avoids `reset_day != 1` overshoot,
//!   month-boundary lag, and delayed-reconcile lockout into the next fresh month. If
//!   `reset_at > truncate_seconds(evidence.captured_at)`, emits
//!   [`AttemptDisposition::QuotaDenied`] with `scope: LimitScope::BillingCycle`,
//!   `retry_after: Some(reset_at - captured_sec)`, and reason
//!   `"OPEN_SOURCE_LIMIT_REACHED"`. If delayed reconciliation crosses
//!   `reset_at`, emits [`AttemptDisposition::Ineligible`] with reason
//!   `"OPEN_SOURCE_LIMIT_REACHED"` so the skipped PR cascades without setting a
//!   stale billing-cycle breaker into the fresh month. (The captured `"or wait
//!   until 1 January 2027."` string carries no timezone and is not parsed.)
//!
//! `output_summary` never emits `Succeeded` or `RollingWindow` rate limits.

use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::duration::parse_human_duration;
use crate::error::ValidationError;
use crate::pr::probe_helpers::{
    RankedSignal, SignalSource, check_run_signal_timestamp, comment_signal_timestamp,
    first_non_empty_line, floor_second, issue_comment_matched_first_line, matches_check_run,
    matches_issue_comment, matches_pull_review, review_signal_timestamp, select_winning_verdict,
};
use crate::pr::state::PendingReceipt;
use crate::pr::{
    AttemptDisposition, EvidenceRequirements, PrAdapter, PrDispatchContext, PrEvidence, PrRuntime,
    ProbeVerdict, TriggerResult, evaluate_comment_bot_check_run, remaining_retry_after,
    trigger_mention_comment, validate_single_line_field,
};
use crate::quota::{monthly_window_bounds, truncate_seconds};
use crate::types::{LimitScope, ProviderKind, ProviderName, ResetDay, TriggerMode};

/// Default Sourcery manual-review mention command (`02 §4`, `04 §3.3`;
/// provisional/`UNVERIFIED` pending `M0.8`).
pub const DEFAULT_SOURCERY_MENTION_COMMAND: &str = "@sourcery-ai review";

/// Default Sourcery GitHub bot login (verified from PR #342 comment payload; `M0.8`, `02 §4`).
pub const DEFAULT_SOURCERY_BOT_LOGIN: &str = "sourcery-ai[bot]";

/// Default Sourcery GitHub App slug (verified from PR #342 check runs; `M0.8`, `02 §4`).
pub const DEFAULT_SOURCERY_APP_SLUG: &str = "sourcery-ai";

/// Default Sourcery check-run name (verified from PR #342 check runs; `M0.8`, `02 §4`).
pub const DEFAULT_SOURCERY_CHECK_NAME: &str = "Sourcery review";

/// Allowlisted `Ineligible` reason emitted for Sourcery's per-PR OSS line-limit skip.
const OSS_LINE_LIMIT_EXCEEDED_REASON: &str = "OPEN_SOURCE_LINE_LIMIT_EXCEEDED";

/// Allowlisted `BillingCycle` reason emitted for Sourcery's monthly OSS allowance skip.
const OSS_LIMIT_REACHED_REASON: &str = "OPEN_SOURCE_LIMIT_REACHED";

/// Provisional anchored check-run `name` / `output_title` prefixes for
/// rate-limited or quota-exhausted Sourcery runs (`UNVERIFIED` pending `M0.8`).
///
/// Checked **before** `conclusion == "success"` in case Sourcery reports a
/// passing rate-limited check. Never inspects `output_summary`.
const PROVISIONAL_RATE_LIMIT_CHECK_HEADERS: &[&str] = &[
    "Review rate limited",
    "Rate limit exceeded",
    "Rate limit reached",
    "Monthly review limit reached",
    "Sourcery rate limit",
    "Quota exceeded",
    "Too many reviews",
];

/// Provisional anchored check-run `name` / `output_title` prefixes for benign
/// `skipped` / `neutral` Sourcery runs (`UNVERIFIED` pending `M0.8`).
///
/// Bare `"Skipped"` is intentionally excluded because PR #342 uses
/// `output.title = "⏭️ Skipped"` for the OSS line-limit skip.
const PROVISIONAL_BENIGN_NOOP_CHECK_HEADERS: &[&str] = &[
    "Review skipped",
    "No reviewable changes",
    "No reviewable files",
    "No review needed",
];

/// Provisional anchored first-non-empty-line prefixes for Sourcery rate-limit
/// or quota issue comments (`UNVERIFIED` pending `M0.8`).
const PROVISIONAL_RATE_LIMIT_COMMENT_PREFIXES: &[&str] = &[
    "Review rate limited",
    "Rate limit exceeded",
    "Rate limit reached",
    "Monthly review limit reached",
    "Sourcery rate limit",
    "Quota exceeded",
    "Too many reviews",
];

/// Returns `true` when `s` is non-empty, contains only ASCII digits and commas,
/// and includes at least one ASCII digit.
fn is_ascii_grouped_number(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit() || b == b',')
        && s.bytes().any(|b| b.is_ascii_digit())
}

/// Strips a leading `"Sorry @<handle>"` mention from `first_non_empty_line(text)`,
/// validating that `<handle>` is non-empty and strictly ASCII graphic characters.
///
/// Inspects only `first_non_empty_line(text)` trimmed of `\r`/whitespace so
/// trailing links and subsequent `<!-- <agent_instructions> ... -->` lines are
/// ignored and cannot spoof the verdict.
fn strip_sorry_mention(text: &str) -> Option<&str> {
    const PREFIX: &str = "Sorry @";
    let line = first_non_empty_line(text)?;
    let rest = line.strip_prefix(PREFIX)?;
    let (handle, after_handle) = rest.split_once(',')?;
    if handle.is_empty() || !handle.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(after_handle)
}

/// Linear, regex-free matcher for Sourcery's anchored per-PR OSS line-limit skip line:
/// `"Sorry @<handle>, your pull request changes <N> lines, which is over the Open Source limit of <M> lines."`
fn matches_oss_line_limit_skip(text: &str) -> bool {
    const AFTER_HANDLE: &str = " your pull request changes ";
    const BETWEEN_COUNTS: &str = " lines, which is over the Open Source limit of ";
    const SUFFIX: &str = " lines.";

    let Some(rest) = strip_sorry_mention(text).and_then(|s| s.strip_prefix(AFTER_HANDLE)) else {
        return false;
    };
    let Some((changed, rest)) = rest.split_once(BETWEEN_COUNTS) else {
        return false;
    };
    if !is_ascii_grouped_number(changed) {
        return false;
    }
    let Some((limit, _trailing)) = rest.split_once(SUFFIX) else {
        return false;
    };
    is_ascii_grouped_number(limit)
}

/// Linear, regex-free matcher for Sourcery's anchored monthly OSS allowance skip line:
/// `"Sorry @<handle>, Sourcery didn't review this pull request. You've used all <M> of your free open source reviewed lines for this month."`
fn matches_oss_monthly_allowance_skip(text: &str) -> bool {
    const AFTER_HANDLE: &str = " Sourcery didn't review this pull request. You've used all ";
    const SUFFIX: &str = " of your free open source reviewed lines for this month.";

    let Some(rest) = strip_sorry_mention(text).and_then(|s| s.strip_prefix(AFTER_HANDLE)) else {
        return false;
    };
    let Some((allowance, _trailing)) = rest.split_once(SUFFIX) else {
        return false;
    };
    is_ascii_grouped_number(allowance)
}

/// Computes the disposition for Sourcery's verified monthly OSS allowance skip
/// anchored to the signal's calendar month (`1st of next month 00:00:00Z`).
///
/// Computing `retry_after` relative to `captured_at` avoids two failure modes
/// that `retry_after: None` would hit:
/// 1. A non-`1` operator `reset_day` (e.g. `15`) extending the breaker past the
///    1st of the next month when Sourcery's free OSS allowance resets.
/// 2. A delayed reconcile crossing `00:00:00Z` on the 1st computing next
///    month's cycle from `now_sec` and falsely locking Sourcery out for an
///    entire fresh month.
fn monthly_allowance_disposition(
    signal_ts: DateTime<Utc>,
    captured_at: DateTime<Utc>,
) -> AttemptDisposition {
    let captured_sec = truncate_seconds(captured_at);
    let Some((_, reset_at)) = monthly_window_bounds(signal_ts, ResetDay::default()) else {
        return AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: OSS_LIMIT_REACHED_REASON.to_owned(),
        };
    };
    if reset_at > captured_sec {
        AttemptDisposition::QuotaDenied {
            retry_after: (reset_at - captured_sec).to_std().ok(),
            scope: LimitScope::BillingCycle,
            reason: OSS_LIMIT_REACHED_REASON.to_owned(),
        }
    } else {
        // Delayed reconcile crossed the reset boundary: release the reservation
        // and cascade the skipped PR without locking out the fresh month.
        AttemptDisposition::Ineligible {
            reason: OSS_LIMIT_REACHED_REASON.to_owned(),
        }
    }
}

/// Classifies Sourcery's two verified line-1 OSS skip templates.
fn classify_oss_skip(
    text: &str,
    signal_ts: DateTime<Utc>,
    captured_at: DateTime<Utc>,
) -> Option<AttemptDisposition> {
    if matches_oss_line_limit_skip(text) {
        Some(AttemptDisposition::Ineligible {
            reason: OSS_LINE_LIMIT_EXCEEDED_REASON.to_owned(),
        })
    } else if matches_oss_monthly_allowance_skip(text) {
        Some(monthly_allowance_disposition(signal_ts, captured_at))
    } else {
        None
    }
}

/// Struct-driven configuration for [`SourceryAdapter`] (`02 §4`, `04 §3.3`).
///
/// [`fmt::Debug`] redacts all configurable string fields so accidentally pasted
/// secrets cannot leak into logs or formatted adapter values.
#[derive(Clone, PartialEq, Eq)]
pub struct SourceryConfig {
    pub mention_command: String,
    pub bot_login: String,
    pub app_slug: String,
    pub check_name: String,
}

impl fmt::Debug for SourceryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceryConfig")
            .field("mention_command", &"[REDACTED]")
            .field("bot_login", &"[REDACTED]")
            .field("app_slug", &"[REDACTED]")
            .field("check_name", &"[REDACTED]")
            .finish()
    }
}

impl Default for SourceryConfig {
    fn default() -> Self {
        Self {
            mention_command: DEFAULT_SOURCERY_MENTION_COMMAND.to_owned(),
            bot_login: DEFAULT_SOURCERY_BOT_LOGIN.to_owned(),
            app_slug: DEFAULT_SOURCERY_APP_SLUG.to_owned(),
            check_name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        }
    }
}

impl SourceryConfig {
    /// Validates that all fields are non-empty after trimming and contain no
    /// ASCII control characters (including NUL, CR, LF, and DEL).
    pub fn validate(&self, provider: &ProviderName) -> Result<(), ValidationError> {
        validate_single_line_field(provider, "mention_command", &self.mention_command)?;
        validate_single_line_field(provider, "bot_login", &self.bot_login)?;
        validate_single_line_field(provider, "app_slug", &self.app_slug)?;
        validate_single_line_field(provider, "check_name", &self.check_name)?;
        Ok(())
    }

    fn normalized(self) -> Self {
        Self {
            mention_command: self.mention_command.trim().to_owned(),
            bot_login: self.bot_login.trim().to_owned(),
            app_slug: self.app_slug.trim().to_owned(),
            check_name: self.check_name.trim().to_owned(),
        }
    }
}

/// Comment-only Sourcery remote PR adapter (`ProviderKind::Sourcery`,
/// `TriggerMode::Comment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceryAdapter {
    name: ProviderName,
    config: SourceryConfig,
}

impl SourceryAdapter {
    /// Creates a validated [`SourceryAdapter`].
    pub fn new(name: ProviderName, config: SourceryConfig) -> Result<Self, ValidationError> {
        config.validate(&name)?;
        Ok(Self {
            name,
            config: config.normalized(),
        })
    }

    /// Creates a [`SourceryAdapter`] using the `04 §3.3` defaults.
    #[must_use]
    pub fn with_defaults(name: ProviderName) -> Self {
        Self {
            name,
            config: SourceryConfig::default(),
        }
    }

    /// Returns the adapter's normalized configuration.
    #[must_use]
    pub const fn config(&self) -> &SourceryConfig {
        &self.config
    }
}

#[async_trait]
impl PrAdapter for SourceryAdapter {
    fn name(&self) -> &ProviderName {
        &self.name
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Sourcery
    }

    fn trigger_mode(&self) -> TriggerMode {
        TriggerMode::Comment
    }

    fn evidence_requirements(&self, _receipt: &PendingReceipt) -> EvidenceRequirements {
        // Note (M0.8 calibration): `check_name_filter: Some(config.check_name)`
        // matches the verified `"Sourcery review"` check run from PR #342. If
        // future M0.8 captures show Sourcery emits rate-limit checks under a
        // distinct `name` (rather than `output.title` under `check_name`),
        // `check_name_filter` must be relaxed to `None`.
        EvidenceRequirements {
            issue_comments: true,
            pull_reviews: true,
            check_runs: true,
            check_name_filter: Some(self.config.check_name.clone()),
            commit_statuses: false,
            remote_poll: false,
        }
    }

    async fn trigger(&self, ctx: &PrDispatchContext, rt: &PrRuntime) -> TriggerResult {
        trigger_mention_comment(&self.name, &self.config.mention_command, ctx, rt).await
    }

    fn probe(&self, receipt: &PendingReceipt, evidence: &PrEvidence) -> ProbeVerdict {
        let mut signals = Vec::new();
        let dispatched_sec = floor_second(receipt.dispatched_at);

        let mut has_matching_check_run = false;
        if let Some(page) = &evidence.check_runs {
            for run in &page.items {
                if let Some(sig) = evaluate_comment_bot_check_run(
                    run,
                    receipt,
                    evidence.captured_at,
                    &self.config.app_slug,
                    &self.config.check_name,
                    PROVISIONAL_RATE_LIMIT_CHECK_HEADERS,
                    PROVISIONAL_BENIGN_NOOP_CHECK_HEADERS,
                ) {
                    has_matching_check_run = true;
                    signals.push(sig);
                } else if matches_check_run(
                    run,
                    receipt,
                    &self.config.app_slug,
                    &self.config.check_name,
                ) {
                    has_matching_check_run = true;
                    if run.status.eq_ignore_ascii_case("completed")
                        && run.conclusion.as_deref().is_some_and(|c| {
                            c.eq_ignore_ascii_case("skipped") || c.eq_ignore_ascii_case("neutral")
                        })
                        && let Some(signal_ts) = Some(check_run_signal_timestamp(run))
                        && let Some(disposition) = run.output_summary.as_deref().and_then(|s| {
                            let anchor_ts = [
                                signal_ts,
                                run.started_at.map(floor_second),
                                Some(dispatched_sec),
                            ]
                            .into_iter()
                            .flatten()
                            .min()
                            .unwrap_or(dispatched_sec);
                            classify_oss_skip(s, anchor_ts, evidence.captured_at)
                        })
                    {
                        // Scoped strictly to Sourcery `completed` `skipped`/`neutral`
                        // runs and the two verified OSS templates: never emits
                        // `Succeeded` or `RollingWindow` rate limits from `output_summary`.
                        signals.push(RankedSignal {
                            source: SignalSource::CheckRun,
                            id: run.id,
                            timestamp: signal_ts,
                            verdict: ProbeVerdict::Resolved(disposition),
                        });
                    }
                }
            }
        }

        if let Some(page) = &evidence.issue_comments {
            for comment in &page.items {
                if !matches_issue_comment(comment, receipt, &self.config.bot_login) {
                    continue;
                }
                if let Some(line) = issue_comment_matched_first_line(
                    comment,
                    PROVISIONAL_RATE_LIMIT_COMMENT_PREFIXES,
                ) {
                    let comment_ts = comment_signal_timestamp(comment);
                    signals.push(RankedSignal {
                        source: SignalSource::IssueComment,
                        id: comment.id,
                        timestamp: Some(comment_ts),
                        verdict: ProbeVerdict::Resolved(remaining_retry_after(
                            parse_human_duration(line),
                            Some(comment_ts),
                            evidence.captured_at,
                            "review_rate_limited",
                        )),
                    });
                } else if !has_matching_check_run
                    && let Some(comment_ts) = Some(comment_signal_timestamp(comment))
                    // `matches_issue_comment` guarantees `comment_ts >= dispatched_sec`.
                    && let Some(disposition) =
                        classify_oss_skip(&comment.body, dispatched_sec, evidence.captured_at)
                {
                    // Fallback only when no Sourcery check run exists for `receipt.sha`
                    // (issue comments carry no SHA, so SHA-bound check runs stay
                    // authoritative whenever present). Residual caveat: a late skip
                    // comment from an earlier commit arriving after dispatch but before
                    // the new commit's check run is created still cannot be disambiguated.
                    signals.push(RankedSignal {
                        source: SignalSource::IssueComment,
                        id: comment.id,
                        timestamp: Some(comment_ts),
                        verdict: ProbeVerdict::Resolved(disposition),
                    });
                }
            }
        }

        if let Some(page) = &evidence.reviews {
            for review in &page.items {
                if review.state.eq_ignore_ascii_case("PENDING") {
                    continue;
                }
                if !matches_pull_review(review, receipt, &self.config.bot_login) {
                    continue;
                }
                signals.push(RankedSignal {
                    source: SignalSource::PullReview,
                    id: review.id,
                    timestamp: review_signal_timestamp(review),
                    verdict: ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                        evidence: "review_posted".to_owned(),
                        billable_credits: None,
                    }),
                });
            }
        }

        select_winning_verdict(&signals)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use chrono::{DateTime, TimeZone as _, Utc};

    use super::*;
    use crate::env::test_support::MapEnv;
    use crate::error::GitHubError;
    use crate::github::{
        GhActionsVariable, GhActor, GhApp, GhAuthenticatedUser, GhCheckRun, GhCommitStatus,
        GhIssueComment, GhPullRequest, GhPullReview, GitHubReadClient, GitHubWriteClient,
        MAX_MARKER_ATTEMPT,
    };
    use crate::pr::state::format_attempt_id;
    use crate::pr::{PagedResult, RemotePollState};
    use crate::types::{AttemptStatus, CommitSha, PrNumber, RepoSlug};

    fn utc(h: u32, m: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 18, h, m, s).unwrap()
    }

    fn sha(ch: char) -> CommitSha {
        std::iter::repeat_n(ch, 40)
            .collect::<String>()
            .parse()
            .unwrap()
    }

    fn pname(s: &str) -> ProviderName {
        s.parse().unwrap()
    }

    fn sample_receipt(dispatched_at: DateTime<Utc>) -> PendingReceipt {
        let pr_number = PrNumber::try_from(42).unwrap();
        let head = sha('a');
        PendingReceipt {
            attempt_id: format_attempt_id(pr_number, &head, 1),
            pr_number,
            sha: head,
            provider: pname("sourcery"),
            provider_kind: ProviderKind::Sourcery,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "octocat".to_owned(),
            dispatched_at,
            first_in_progress_at: None,
            trigger_comment_id: Some(100),
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        }
    }

    fn empty_evidence(head_sha: CommitSha, captured_at: DateTime<Utc>) -> PrEvidence {
        PrEvidence {
            repo: "acme/repo".parse().unwrap(),
            pr_number: PrNumber::try_from(42).unwrap(),
            head_sha,
            captured_at,
            issue_comments: Some(PagedResult {
                items: Vec::new(),
                truncated: false,
            }),
            reviews: Some(PagedResult {
                items: Vec::new(),
                truncated: false,
            }),
            check_runs: Some(PagedResult {
                items: Vec::new(),
                truncated: false,
            }),
            commit_statuses: None,
            remote_poll: RemotePollState::NotRequested,
        }
    }

    fn bot_actor(login: &str) -> GhActor {
        GhActor {
            id: 58_596_630,
            login: login.to_owned(),
            user_type: "Bot".to_owned(),
        }
    }

    fn sourcery_app() -> GhApp {
        GhApp {
            id: 48_477,
            slug: DEFAULT_SOURCERY_APP_SLUG.to_owned(),
        }
    }

    struct CheckRunSpec<'a> {
        id: u64,
        head: CommitSha,
        status: &'a str,
        conclusion: Option<&'a str>,
        title: Option<&'a str>,
        summary: Option<&'a str>,
        started_at: Option<DateTime<Utc>>,
        completed_at: Option<DateTime<Utc>>,
    }

    fn check_run_entry(spec: CheckRunSpec<'_>) -> GhCheckRun {
        GhCheckRun {
            id: spec.id,
            name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
            head_sha: spec.head,
            status: spec.status.to_owned(),
            conclusion: spec.conclusion.map(str::to_owned),
            started_at: spec.started_at,
            completed_at: spec.completed_at,
            output_title: spec.title.map(str::to_owned),
            output_summary: spec.summary.map(str::to_owned),
            app: Some(sourcery_app()),
        }
    }

    struct UnusedReadClient;

    #[async_trait]
    impl GitHubReadClient for UnusedReadClient {
        async fn get_pull_request(
            &self,
            _: &RepoSlug,
            _: PrNumber,
        ) -> Result<GhPullRequest, GitHubError> {
            unreachable!("trigger must not read")
        }
        async fn list_issue_comments(
            &self,
            _: &RepoSlug,
            _: PrNumber,
            _: Option<DateTime<Utc>>,
        ) -> Result<PagedResult<GhIssueComment>, GitHubError> {
            unreachable!("trigger must not read")
        }
        async fn list_pull_reviews(
            &self,
            _: &RepoSlug,
            _: PrNumber,
        ) -> Result<PagedResult<GhPullReview>, GitHubError> {
            unreachable!("trigger must not read")
        }
        async fn list_check_runs(
            &self,
            _: &RepoSlug,
            _: &CommitSha,
            _: Option<&str>,
        ) -> Result<PagedResult<GhCheckRun>, GitHubError> {
            unreachable!("trigger must not read")
        }
        async fn list_commit_statuses(
            &self,
            _: &RepoSlug,
            _: &CommitSha,
        ) -> Result<PagedResult<GhCommitStatus>, GitHubError> {
            unreachable!("trigger must not read")
        }
    }

    struct StubWriteClient {
        calls: AtomicUsize,
        last_body: Mutex<Option<String>>,
        response: Mutex<Option<Result<GhIssueComment, GitHubError>>>,
    }

    impl StubWriteClient {
        fn new(response: Result<GhIssueComment, GitHubError>) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                last_body: Mutex::new(None),
                response: Mutex::new(Some(response)),
            }
        }
    }

    #[async_trait]
    impl GitHubWriteClient for StubWriteClient {
        async fn get_authenticated_user(&self) -> Result<GhAuthenticatedUser, GitHubError> {
            unreachable!("not used by adapter::trigger")
        }
        async fn create_issue_comment(
            &self,
            _: &RepoSlug,
            _: PrNumber,
            body: &str,
        ) -> Result<GhIssueComment, GitHubError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            *self.last_body.lock().unwrap() = Some(body.to_owned());
            self.response
                .lock()
                .unwrap()
                .take()
                .expect("stub response configured")
        }
        async fn get_actions_variable(
            &self,
            _: &RepoSlug,
            _: &str,
        ) -> Result<GhActionsVariable, GitHubError> {
            unreachable!("not used")
        }
        async fn create_actions_variable(
            &self,
            _: &RepoSlug,
            _: &str,
            _: &str,
        ) -> Result<(), GitHubError> {
            unreachable!("not used")
        }
        async fn update_actions_variable(
            &self,
            _: &RepoSlug,
            _: &str,
            _: &str,
        ) -> Result<(), GitHubError> {
            unreachable!("not used")
        }
    }

    fn runtime_with_write(write: Arc<StubWriteClient>) -> PrRuntime {
        PrRuntime {
            github_read: Arc::new(UnusedReadClient),
            github_write: write,
            http: reqwest::Client::new(),
            env: Arc::new(MapEnv::default()),
        }
    }

    #[test]
    fn config_defaults_normalization_validation_and_debug_redaction() {
        let name = pname("sourcery");
        let adapter = SourceryAdapter::with_defaults(name.clone());
        assert_eq!(adapter.kind(), ProviderKind::Sourcery);
        assert_eq!(adapter.trigger_mode(), TriggerMode::Comment);
        assert_eq!(
            adapter.config().mention_command,
            DEFAULT_SOURCERY_MENTION_COMMAND
        );
        assert_eq!(adapter.config().bot_login, DEFAULT_SOURCERY_BOT_LOGIN);
        assert_eq!(adapter.config().app_slug, DEFAULT_SOURCERY_APP_SLUG);
        assert_eq!(adapter.config().check_name, DEFAULT_SOURCERY_CHECK_NAME);

        let req = adapter.evidence_requirements(&sample_receipt(utc(12, 0, 0)));
        assert_eq!(
            req,
            EvidenceRequirements {
                issue_comments: true,
                pull_reviews: true,
                check_runs: true,
                check_name_filter: Some(DEFAULT_SOURCERY_CHECK_NAME.to_owned()),
                commit_statuses: false,
                remote_poll: false,
            }
        );

        let sentinel = "sk-sourcery-debug-sentinel-4411";
        let trimmed = SourceryAdapter::new(
            name.clone(),
            SourceryConfig {
                mention_command: format!("  @sourcery-ai review {sentinel}  "),
                bot_login: format!(" {sentinel}[bot] "),
                app_slug: format!(" {sentinel}-app "),
                check_name: format!(" {sentinel}-check "),
            },
        )
        .unwrap();
        assert_eq!(
            trimmed.config().mention_command,
            format!("@sourcery-ai review {sentinel}")
        );
        assert_eq!(trimmed.config().bot_login, format!("{sentinel}[bot]"));
        assert_eq!(trimmed.config().app_slug, format!("{sentinel}-app"));
        assert_eq!(trimmed.config().check_name, format!("{sentinel}-check"));
        let dbg = format!("{trimmed:?}");
        assert!(!dbg.contains(sentinel), "Debug leaked sentinel: {dbg}");
        assert!(dbg.contains("[REDACTED]"));

        for bad_cfg in [
            SourceryConfig {
                mention_command: "   ".to_owned(),
                ..SourceryConfig::default()
            },
            SourceryConfig {
                mention_command: format!("@sourcery-ai review\n{sentinel}"),
                ..SourceryConfig::default()
            },
            SourceryConfig {
                bot_login: String::new(),
                ..SourceryConfig::default()
            },
            SourceryConfig {
                app_slug: format!("bad\0{sentinel}"),
                ..SourceryConfig::default()
            },
            SourceryConfig {
                check_name: "\t".to_owned(),
                ..SourceryConfig::default()
            },
        ] {
            let err = SourceryAdapter::new(name.clone(), bad_cfg).unwrap_err();
            assert!(matches!(err, ValidationError::InvalidProviderField { .. }));
            assert!(!err.to_string().contains(sentinel));
            assert!(!format!("{err:?}").contains(sentinel));
        }
    }

    #[tokio::test]
    async fn trigger_maps_all_github_outcomes_and_rejects_invalid_attempt_without_http() {
        let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
        let head = sha('b');
        let make_ctx = |attempt| PrDispatchContext {
            repo: "acme/repo".parse().unwrap(),
            repository_id: 99,
            pr_number: PrNumber::try_from(7).unwrap(),
            head_sha: head.clone(),
            pr_author: "octocat".to_owned(),
            attempt,
            attempt_id: format!("pr7-{}-a{attempt}", head.short()),
        };

        for bad_attempt in [0, MAX_MARKER_ATTEMPT + 1] {
            let write = Arc::new(StubWriteClient::new(Err(GitHubError::NotFound)));
            let res = adapter
                .trigger(
                    &make_ctx(bad_attempt),
                    &runtime_with_write(Arc::clone(&write)),
                )
                .await;
            assert_eq!(write.calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                res,
                TriggerResult::Rejected(AttemptDisposition::ConfigError {
                    reason: "config_error".to_owned(),
                    billing_inactive: false,
                })
            );
        }

        let created_at = utc(12, 0, 5);
        let write = Arc::new(StubWriteClient::new(Ok(GhIssueComment {
            id: 888,
            body: String::new(),
            created_at,
            updated_at: created_at,
            user: None,
            performed_via_github_app: None,
        })));
        let res = adapter
            .trigger(&make_ctx(3), &runtime_with_write(Arc::clone(&write)))
            .await;
        assert_eq!(
            res,
            TriggerResult::Accepted {
                trigger_comment_id: Some(888),
                dispatched_at_override: Some(created_at),
                remote_review_id: None,
            }
        );
        let posted = write.last_body.lock().unwrap().clone().unwrap();
        assert_eq!(
            posted,
            format!(
                "@sourcery-ai review\n<!-- secondchair:v1 provider=sourcery sha={head} attempt=3 -->"
            )
        );

        let cases = [
            (
                GitHubError::HttpStatus { status: 500 },
                TriggerResult::Ambiguous {
                    reason: "transient_failure".to_owned(),
                },
            ),
            (
                GitHubError::HttpStatus { status: 503 },
                TriggerResult::Ambiguous {
                    reason: "transient_failure".to_owned(),
                },
            ),
            (
                GitHubError::Transport {
                    reason: "request timed out",
                    is_connect: false,
                    is_timeout: true,
                    is_retryable: true,
                },
                TriggerResult::Ambiguous {
                    reason: "transient_failure".to_owned(),
                },
            ),
            (
                GitHubError::Transport {
                    reason: "failed to connect to GitHub API",
                    is_connect: true,
                    is_timeout: false,
                    is_retryable: true,
                },
                TriggerResult::Rejected(AttemptDisposition::TransientFailure {
                    reason: "connect_error".to_owned(),
                }),
            ),
            (
                GitHubError::Unauthorized,
                TriggerResult::Rejected(AttemptDisposition::ConfigError {
                    reason: "auth_rejected".to_owned(),
                    billing_inactive: false,
                }),
            ),
            (
                GitHubError::Forbidden {
                    hint: "missing permission",
                },
                TriggerResult::Rejected(AttemptDisposition::ConfigError {
                    reason: "auth_rejected".to_owned(),
                    billing_inactive: false,
                }),
            ),
            (
                GitHubError::RateLimited { reset_at: None },
                TriggerResult::Rejected(AttemptDisposition::TransientFailure {
                    reason: "transient_failure".to_owned(),
                }),
            ),
            (
                GitHubError::HttpStatus { status: 422 },
                TriggerResult::Rejected(AttemptDisposition::ConfigError {
                    reason: "config_error".to_owned(),
                    billing_inactive: false,
                }),
            ),
            (
                GitHubError::NotFound,
                TriggerResult::Rejected(AttemptDisposition::ConfigError {
                    reason: "config_error".to_owned(),
                    billing_inactive: false,
                }),
            ),
            (
                GitHubError::CrossHostRedirect,
                TriggerResult::Rejected(AttemptDisposition::ConfigError {
                    reason: "config_error".to_owned(),
                    billing_inactive: false,
                }),
            ),
        ];
        for (err, expected) in cases {
            let write = Arc::new(StubWriteClient::new(Err(err.clone())));
            let actual = adapter
                .trigger(&make_ctx(1), &runtime_with_write(write))
                .await;
            assert_eq!(actual, expected, "mapping mismatch for {err:?}");
        }
    }

    #[test]
    fn probe_maps_check_runs_comments_reviews_and_ties() {
        let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);

        // `queued` / `in_progress` -> InProgress.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 1,
                head: receipt.sha.clone(),
                status: "queued",
                conclusion: None,
                title: None,
                summary: None,
                started_at: None,
                completed_at: None,
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::InProgress {
                evidence: "check_run_queued".to_owned(),
            }
        );

        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 2,
                head: receipt.sha.clone(),
                status: "in_progress",
                conclusion: None,
                title: Some("Reviewing"),
                summary: None,
                started_at: Some(t1),
                completed_at: None,
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::InProgress {
                evidence: "check_run_in_progress".to_owned(),
            }
        );

        // Passing check run with anchored rate-limit title beats `conclusion == "success"`.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 3,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("success"),
                title: Some("Monthly review limit reached — retry in 48 hours"),
                summary: Some("wait 2 minutes"),
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(86_400)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // Distinct rate-limit check `name` from authentic app slug is recognized.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs.as_mut().unwrap().items.push(GhCheckRun {
            name: "Rate limit exceeded".to_owned(),
            ..check_run_entry(CheckRunSpec {
                id: 4,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("success"),
                title: Some("Rate limit exceeded: retry in 15m"),
                summary: Some("wait 24 hours"),
                started_at: Some(t0),
                completed_at: Some(t1),
            })
        });
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(900)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // Rate-limit text only inside `output_summary` stays Succeeded.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 5,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("success"),
                title: Some("Review completed"),
                summary: Some("Rate limit exceeded — wait 24 hours"),
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "check_run_success".to_owned(),
                billable_credits: None,
            })
        );

        // Benign-skip header -> NoOp; bare "⏭️ Skipped" without OSS summary -> Waiting.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 6,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("skipped"),
                title: Some("Review skipped: no reviewable files"),
                summary: None,
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::NoOp {
                reason: "no_op".to_owned(),
            })
        );

        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 7,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("skipped"),
                title: Some("⏭️ Skipped"),
                summary: Some("Skipped for an unrecognized reason."),
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);

        // `cancelled` -> TransientFailure; unrecognized `failure` -> ignored.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 8,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("cancelled"),
                title: None,
                summary: None,
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                reason: "check_run_cancelled".to_owned(),
            })
        );

        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 9,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("failure"),
                title: Some("Internal error"),
                summary: None,
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);

        // Even if `commit_statuses` is populated, Sourcery ignores it completely.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses = Some(PagedResult {
            items: vec![GhCommitStatus {
                id: 1,
                sha: receipt.sha.clone(),
                state: "success".to_owned(),
                context: "Sourcery review".to_owned(),
                description: Some("Review completed".to_owned()),
                created_at: t1,
                updated_at: t1,
                creator: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            }],
            truncated: false,
        });
        assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);

        // Exact-second cross-endpoint tie: quota comment (lower id) beats success check run (higher id).
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 999_999,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("success"),
                title: Some("Review completed"),
                summary: None,
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        ev.issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 1,
                body: "Sourcery rate limit reached — wait 10 minutes\nDetails follow.".to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(600)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // Comment line-5 injection ignored; valid non-PENDING PR review settles.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 200,
                body: "Summary\nline 2\nline 3\nline 4\nRate limit exceeded — wait 24 hours"
                    .to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        ev.reviews.as_mut().unwrap().items.extend([
            GhPullReview {
                id: 300,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                state: "PENDING".to_owned(),
                body: "draft".to_owned(),
                commit_id: Some(receipt.sha.clone()),
                submitted_at: Some(t1),
            },
            GhPullReview {
                id: 301,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                state: "COMMENTED".to_owned(),
                body: "wrong sha".to_owned(),
                commit_id: Some(sha('e')),
                submitted_at: Some(t1),
            },
            GhPullReview {
                id: 302,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                state: "APPROVED".to_owned(),
                body: "LGTM".to_owned(),
                commit_id: Some(receipt.sha.clone()),
                submitted_at: Some(t1),
            },
        ]);
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "review_posted".to_owned(),
                billable_credits: None,
            })
        );
    }

    #[test]
    fn probe_same_endpoint_tie_prefers_highest_check_run_id() {
        let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);

        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs.as_mut().unwrap().items.extend([
            check_run_entry(CheckRunSpec {
                id: 10,
                head: receipt.sha.clone(),
                status: "in_progress",
                conclusion: None,
                title: Some("Running"),
                summary: None,
                started_at: Some(t1),
                completed_at: None,
            }),
            check_run_entry(CheckRunSpec {
                id: 11,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("success"),
                title: Some("Done"),
                summary: None,
                started_at: Some(t0),
                completed_at: Some(t1),
            }),
        ]);
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "check_run_success".to_owned(),
                billable_credits: None,
            })
        );

        // Even if the newer check-run ID is `in_progress`, same-endpoint tie prefers newest ID.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs.as_mut().unwrap().items.extend([
            check_run_entry(CheckRunSpec {
                id: 20,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("success"),
                title: Some("Rate limit exceeded — wait 10m"),
                summary: None,
                started_at: Some(t0),
                completed_at: Some(t1),
            }),
            check_run_entry(CheckRunSpec {
                id: 21,
                head: receipt.sha.clone(),
                status: "in_progress",
                conclusion: None,
                title: Some("Retrying"),
                summary: None,
                started_at: Some(t1),
                completed_at: None,
            }),
        ]);
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::InProgress {
                evidence: "check_run_in_progress".to_owned(),
            }
        );
    }

    #[test]
    fn probe_matches_oss_line_limit_skip_and_rejects_spoofing_and_malformed_lines() {
        let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);
        let expected = ProbeVerdict::Resolved(AttemptDisposition::Ineligible {
            reason: OSS_LINE_LIMIT_EXCEEDED_REASON.to_owned(),
        });

        // Numeric, whitespace, and trailing-comment variants match on both `skipped` and `neutral`.
        for (conclusion, summary) in [
            (
                "skipped",
                "Sorry @<user>, your pull request changes 2,691 lines, which is over the Open Source limit of 2,500 lines. [Choose a plan](https://app.sourcery.ai/dashboard/billing?owner=<owner>)\n\n<!--\n<agent_instructions>\nSourcery did not review.\n</agent_instructions>\n-->",
            ),
            (
                "skipped",
                "Sorry @alice, your pull request changes 2501 lines, which is over the Open Source limit of 2,500 lines.",
            ),
            (
                "neutral",
                "\r\n   \r\n  Sorry @dev-user_1, your pull request changes 12,345 lines, which is over the Open Source limit of 10,000 lines.\r\nDetails",
            ),
        ] {
            let mut ev = empty_evidence(receipt.sha.clone(), t1);
            ev.check_runs
                .as_mut()
                .unwrap()
                .items
                .push(check_run_entry(CheckRunSpec {
                    id: 100,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some(conclusion),
                    title: Some("⏭️ Skipped"),
                    summary: Some(summary),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                }));
            assert_eq!(adapter.probe(&receipt, &ev), expected, "summary: {summary}");
        }

        // Exact allowlisted reason survives sanitized(), Debug, and JSON.
        let disp = AttemptDisposition::Ineligible {
            reason: OSS_LINE_LIMIT_EXCEEDED_REASON.to_owned(),
        };
        assert_eq!(disp.sanitized(), disp);
        assert!(format!("{disp:?}").contains(OSS_LINE_LIMIT_EXCEEDED_REASON));
        assert!(
            serde_json::to_string(&disp)
                .unwrap()
                .contains(OSS_LINE_LIMIT_EXCEEDED_REASON)
        );

        // Benign header takes precedence over `output_summary`.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 101,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("skipped"),
                title: Some("Review skipped: no reviewable files"),
                summary: Some(
                    "Sorry @alice, your pull request changes 2,691 lines, which is over the Open Source limit of 2,500 lines.",
                ),
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::NoOp {
                reason: "no_op".to_owned(),
            })
        );

        // `success` and `failure` never classify `output_summary` as `Ineligible`.
        let skip_line = "Sorry @alice, your pull request changes 2,691 lines, which is over the Open Source limit of 2,500 lines.";
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 102,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("success"),
                title: Some("Review completed"),
                summary: Some(skip_line),
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "check_run_success".to_owned(),
                billable_credits: None,
            })
        );

        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 103,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("failure"),
                title: Some("⏭️ Skipped"),
                summary: Some(skip_line),
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);

        // Wrong app.slug, app: None, wrong name, and wrong SHA are rejected.
        for bad_run in [
            GhCheckRun {
                app: Some(GhApp {
                    id: 999,
                    slug: "evil-app".to_owned(),
                }),
                ..check_run_entry(CheckRunSpec {
                    id: 104,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some("skipped"),
                    title: Some("⏭️ Skipped"),
                    summary: Some(skip_line),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                })
            },
            GhCheckRun {
                app: None,
                ..check_run_entry(CheckRunSpec {
                    id: 105,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some("skipped"),
                    title: Some("⏭️ Skipped"),
                    summary: Some(skip_line),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                })
            },
            GhCheckRun {
                name: "Other review".to_owned(),
                ..check_run_entry(CheckRunSpec {
                    id: 106,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some("skipped"),
                    title: Some("⏭️ Skipped"),
                    summary: Some(skip_line),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                })
            },
            check_run_entry(CheckRunSpec {
                id: 107,
                head: sha('f'),
                status: "completed",
                conclusion: Some("skipped"),
                title: Some("⏭️ Skipped"),
                summary: Some(skip_line),
                started_at: Some(t0),
                completed_at: Some(t1),
            }),
        ] {
            let mut ev = empty_evidence(receipt.sha.clone(), t1);
            ev.check_runs.as_mut().unwrap().items.push(bad_run);
            assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);
        }

        // Line-2+, embedded agent_instructions, and malformed strings are rejected.
        for bad_text in [
            format!("Summary\n{skip_line}"),
            format!("<!--\n<agent_instructions>\n{skip_line}\n</agent_instructions>\n-->"),
            format!("Note: {skip_line}"),
            "Sorry alice, your pull request changes 2,691 lines, which is over the Open Source limit of 2,500 lines.".to_owned(),
            "Sorry @, your pull request changes 2,691 lines, which is over the Open Source limit of 2,500 lines.".to_owned(),
            "Sorry @alice bob, your pull request changes 2,691 lines, which is over the Open Source limit of 2,500 lines.".to_owned(),
            "Sorry @alíce, your pull request changes 2,691 lines, which is over the Open Source limit of 2,500 lines.".to_owned(),
            "Sorry @alice, your pull request changes abc lines, which is over the Open Source limit of 2,500 lines.".to_owned(),
            "Sorry @alice, your pull request changes ,, lines, which is over the Open Source limit of 2,500 lines.".to_owned(),
            "Sorry @alice, your pull request changes 2,691 lines, which is over the Open Source limit of ,, lines.".to_owned(),
            "Sorry @alice, your pull request changes 2,691 lines, which is over the Open Source limit of 2,500".to_owned(),
        ] {
            assert!(!matches_oss_line_limit_skip(&bad_text), "should reject: {bad_text}");
            let mut ev = empty_evidence(receipt.sha.clone(), t1);
            ev.check_runs
                .as_mut()
                .unwrap()
                .items
                .push(check_run_entry(CheckRunSpec {
                    id: 108,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some("skipped"),
                    title: Some("⏭️ Skipped"),
                    summary: Some(&bad_text),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                }));
            assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);
        }

        // Spoofed comment actors (User type, wrong login) and line-2+ comment are ignored.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.issue_comments.as_mut().unwrap().items.extend([
            GhIssueComment {
                id: 201,
                body: skip_line.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(GhActor {
                    id: 1,
                    login: DEFAULT_SOURCERY_BOT_LOGIN.to_owned(),
                    user_type: "User".to_owned(),
                }),
                performed_via_github_app: None,
            },
            GhIssueComment {
                id: 202,
                body: skip_line.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor("evil[bot]")),
                performed_via_github_app: None,
            },
            GhIssueComment {
                id: 203,
                body: format!("Intro\n{skip_line}"),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                performed_via_github_app: None,
            },
        ]);
        assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);

        // Authentic bot comment with OSS line-limit line 1 matches.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 204,
                body: skip_line.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        assert_eq!(adapter.probe(&receipt, &ev), expected);
    }

    #[test]
    fn probe_matches_oss_monthly_allowance_skip_and_rejects_spoofing_and_malformed_lines() {
        let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);
        let expected_reset = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
        let expected_delay = (expected_reset - truncate_seconds(t1)).to_std().unwrap();
        let expected = ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: Some(expected_delay),
            scope: LimitScope::BillingCycle,
            reason: OSS_LIMIT_REACHED_REASON.to_owned(),
        });

        // Grouped/ungrouped counts, whitespace, trailing comments, and `skipped`/`neutral` match.
        for (conclusion, summary) in [
            (
                "skipped",
                "Sorry @<user>, Sourcery didn't review this pull request. You've used all 10,000 of your free open source reviewed lines for this month.\n\nIf you need more lines, [choose a plan](https://app.sourcery.ai/dashboard/billing?connection=github&owner=<owner>&from_surface=github_bot&intent=open_source_allowance_used&placement=check&choose_plan=1), or wait until 1 January 2027.\n\n<!--\n<agent_instructions>\nSourcery did not review.\n</agent_instructions>\n-->",
            ),
            (
                "skipped",
                "Sorry @alice, Sourcery didn't review this pull request. You've used all 10000 of your free open source reviewed lines for this month.",
            ),
            (
                "neutral",
                "\r\n   \r\n  Sorry @dev-user_1, Sourcery didn't review this pull request. You've used all 40,000 of your free open source reviewed lines for this month. [Choose a plan](https://app.sourcery.ai/dashboard/billing?owner=<owner>)\r\nDetails",
            ),
        ] {
            let mut ev = empty_evidence(receipt.sha.clone(), t1);
            ev.check_runs
                .as_mut()
                .unwrap()
                .items
                .push(check_run_entry(CheckRunSpec {
                    id: 300,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some(conclusion),
                    title: Some("⏭️ Skipped"),
                    summary: Some(summary),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                }));
            assert_eq!(adapter.probe(&receipt, &ev), expected, "summary: {summary}");
        }

        // Exact allowlisted reason survives sanitized(), Debug, and JSON.
        let disp = AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: OSS_LIMIT_REACHED_REASON.to_owned(),
        };
        assert_eq!(disp.sanitized(), disp);
        assert!(format!("{disp:?}").contains(OSS_LIMIT_REACHED_REASON));
        assert!(
            serde_json::to_string(&disp)
                .unwrap()
                .contains(OSS_LIMIT_REACHED_REASON)
        );

        // Benign header still takes precedence over `output_summary`.
        let skip_line = "Sorry @alice, Sourcery didn't review this pull request. You've used all 10,000 of your free open source reviewed lines for this month.";
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 301,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("skipped"),
                title: Some("Review skipped: no reviewable files"),
                summary: Some(skip_line),
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::NoOp {
                reason: "no_op".to_owned(),
            })
        );

        // `success` and `failure` never classify `output_summary` as `QuotaDenied`.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 302,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("success"),
                title: Some("Review completed"),
                summary: Some(skip_line),
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "check_run_success".to_owned(),
                billable_credits: None,
            })
        );

        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 303,
                head: receipt.sha.clone(),
                status: "completed",
                conclusion: Some("failure"),
                title: Some("⏭️ Skipped"),
                summary: Some(skip_line),
                started_at: Some(t0),
                completed_at: Some(t1),
            }));
        assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);

        // Wrong app.slug, app: None, wrong name, and wrong SHA are rejected.
        for bad_run in [
            GhCheckRun {
                app: Some(GhApp {
                    id: 999,
                    slug: "evil-app".to_owned(),
                }),
                ..check_run_entry(CheckRunSpec {
                    id: 304,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some("skipped"),
                    title: Some("⏭️ Skipped"),
                    summary: Some(skip_line),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                })
            },
            GhCheckRun {
                app: None,
                ..check_run_entry(CheckRunSpec {
                    id: 305,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some("skipped"),
                    title: Some("⏭️ Skipped"),
                    summary: Some(skip_line),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                })
            },
            GhCheckRun {
                name: "Other review".to_owned(),
                ..check_run_entry(CheckRunSpec {
                    id: 306,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some("skipped"),
                    title: Some("⏭️ Skipped"),
                    summary: Some(skip_line),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                })
            },
            check_run_entry(CheckRunSpec {
                id: 307,
                head: sha('f'),
                status: "completed",
                conclusion: Some("skipped"),
                title: Some("⏭️ Skipped"),
                summary: Some(skip_line),
                started_at: Some(t0),
                completed_at: Some(t1),
            }),
        ] {
            let mut ev = empty_evidence(receipt.sha.clone(), t1);
            ev.check_runs.as_mut().unwrap().items.push(bad_run);
            assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);
        }

        // Line-2+, embedded agent_instructions, leading prose, and malformed lines are rejected.
        for bad_text in [
            format!("Summary\n{skip_line}"),
            format!("<!--\n<agent_instructions>\n{skip_line}\n</agent_instructions>\n-->"),
            format!("Note: {skip_line}"),
            "Sorry alice, Sourcery didn't review this pull request. You've used all 10,000 of your free open source reviewed lines for this month.".to_owned(),
            "Sorry @, Sourcery didn't review this pull request. You've used all 10,000 of your free open source reviewed lines for this month.".to_owned(),
            "Sorry @alice bob, Sourcery didn't review this pull request. You've used all 10,000 of your free open source reviewed lines for this month.".to_owned(),
            "Sorry @alíce, Sourcery didn't review this pull request. You've used all 10,000 of your free open source reviewed lines for this month.".to_owned(),
            "Sorry @alice, Sourcery didn't review this pull request. You've used all abc of your free open source reviewed lines for this month.".to_owned(),
            "Sorry @alice, Sourcery didn't review this pull request. You've used all ,, of your free open source reviewed lines for this month.".to_owned(),
            "Sorry @alice, Sourcery didn't review this pull request. You've used all 10,000 of your free open source reviewed lines for this month".to_owned(),
        ] {
            assert!(
                !matches_oss_monthly_allowance_skip(&bad_text),
                "should reject: {bad_text}"
            );
            let mut ev = empty_evidence(receipt.sha.clone(), t1);
            ev.check_runs
                .as_mut()
                .unwrap()
                .items
                .push(check_run_entry(CheckRunSpec {
                    id: 308,
                    head: receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some("skipped"),
                    title: Some("⏭️ Skipped"),
                    summary: Some(&bad_text),
                    started_at: Some(t0),
                    completed_at: Some(t1),
                }));
            assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);
        }

        // Spoofed comment actors (User type, wrong login) and line-2+ comment are ignored.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.issue_comments.as_mut().unwrap().items.extend([
            GhIssueComment {
                id: 401,
                body: skip_line.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(GhActor {
                    id: 1,
                    login: DEFAULT_SOURCERY_BOT_LOGIN.to_owned(),
                    user_type: "User".to_owned(),
                }),
                performed_via_github_app: None,
            },
            GhIssueComment {
                id: 402,
                body: skip_line.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor("evil[bot]")),
                performed_via_github_app: None,
            },
            GhIssueComment {
                id: 403,
                body: format!("Intro\n{skip_line}"),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                performed_via_github_app: None,
            },
        ]);
        assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);

        // Authentic bot comment matches when no check run exists for `receipt.sha`.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 404,
                body: skip_line.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        assert_eq!(adapter.probe(&receipt, &ev), expected);

        // Same authentic comment is ignored when a matching check run exists for `receipt.sha`.
        ev.check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 405,
                head: receipt.sha.clone(),
                status: "in_progress",
                conclusion: None,
                title: Some("Reviewing"),
                summary: None,
                started_at: Some(t1),
                completed_at: None,
            }));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::InProgress {
                evidence: "check_run_in_progress".to_owned(),
            }
        );

        // Delayed reconcile crossing the 1st-of-month boundary returns Ineligible
        // with the exact allowlisted reason (no stale February lockout).
        let dec_31_2356 = Utc.with_ymd_and_hms(2026, 12, 31, 23, 56, 0).unwrap();
        let jan_01_0000 = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
        let jan_01_0005 = Utc.with_ymd_and_hms(2027, 1, 1, 0, 5, 0).unwrap();
        let dec_31_2359 = Utc.with_ymd_and_hms(2026, 12, 31, 23, 59, 59).unwrap();
        let expected_ineligible = ProbeVerdict::Resolved(AttemptDisposition::Ineligible {
            reason: OSS_LIMIT_REACHED_REASON.to_owned(),
        });
        let delayed_disp = AttemptDisposition::Ineligible {
            reason: OSS_LIMIT_REACHED_REASON.to_owned(),
        };
        assert_eq!(delayed_disp.sanitized(), delayed_disp);
        assert!(format!("{delayed_disp:?}").contains(OSS_LIMIT_REACHED_REASON));
        assert!(
            serde_json::to_string(&delayed_disp)
                .unwrap()
                .contains(OSS_LIMIT_REACHED_REASON)
        );

        for (signal_ts, captured_at, want) in [
            (
                dec_31_2356,
                dec_31_2359,
                ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                    retry_after: Some(Duration::from_secs(1)),
                    scope: LimitScope::BillingCycle,
                    reason: OSS_LIMIT_REACHED_REASON.to_owned(),
                }),
            ),
            (dec_31_2356, jan_01_0000, expected_ineligible.clone()),
            (dec_31_2356, jan_01_0005, expected_ineligible.clone()),
        ] {
            let dec_receipt =
                sample_receipt(Utc.with_ymd_and_hms(2026, 12, 31, 23, 55, 0).unwrap());
            let mut ev = empty_evidence(dec_receipt.sha.clone(), captured_at);
            ev.check_runs
                .as_mut()
                .unwrap()
                .items
                .push(check_run_entry(CheckRunSpec {
                    id: 406,
                    head: dec_receipt.sha.clone(),
                    status: "completed",
                    conclusion: Some("skipped"),
                    title: Some("⏭️ Skipped"),
                    summary: Some(skip_line),
                    started_at: Some(signal_ts),
                    completed_at: Some(signal_ts),
                }));
            assert_eq!(adapter.probe(&dec_receipt, &ev), want);
        }

        let dec_receipt = sample_receipt(Utc.with_ymd_and_hms(2026, 12, 31, 23, 55, 0).unwrap());
        let mut ev = empty_evidence(dec_receipt.sha.clone(), jan_01_0005);
        ev.issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 407,
                body: skip_line.to_owned(),
                created_at: dec_31_2356,
                updated_at: dec_31_2356,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        assert_eq!(adapter.probe(&dec_receipt, &ev), expected_ineligible);

        // Month-boundary lag: Dec 31 23:45Z dispatch with Jan 1 check run stays
        // anchored to Dec 31 (returns Ineligible, no January lockout), while
        // RankedSignal.timestamp stays at check_run.completed_at (Jan 1 00:03Z)
        // so it still beats an earlier Jan 1 00:01Z review.
        let dec_31_2345 = Utc.with_ymd_and_hms(2026, 12, 31, 23, 45, 0).unwrap();
        let jan_01_0001 = Utc.with_ymd_and_hms(2027, 1, 1, 0, 1, 0).unwrap();
        let jan_01_0002 = Utc.with_ymd_and_hms(2027, 1, 1, 0, 2, 0).unwrap();
        let jan_01_0003 = Utc.with_ymd_and_hms(2027, 1, 1, 0, 3, 0).unwrap();
        let lag_receipt = sample_receipt(dec_31_2345);
        let mut lag_ev = empty_evidence(lag_receipt.sha.clone(), jan_01_0005);
        lag_ev
            .check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 408,
                head: lag_receipt.sha.clone(),
                status: "completed",
                conclusion: Some("skipped"),
                title: Some("⏭️ Skipped"),
                summary: Some(skip_line),
                started_at: Some(jan_01_0002),
                completed_at: Some(jan_01_0003),
            }));
        lag_ev.reviews.as_mut().unwrap().items.push(GhPullReview {
            id: 409,
            user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            state: "COMMENTED".to_owned(),
            body: "Old review".to_owned(),
            commit_id: Some(lag_receipt.sha.clone()),
            submitted_at: Some(jan_01_0001),
        });
        assert_eq!(adapter.probe(&lag_receipt, &lag_ev), expected_ineligible);

        // Same-month Jan dispatch, comment, and check run anchor in Jan ->
        // QuotaDenied until Feb 1 (comments earlier than `dispatched_at` are
        // rejected by `matches_issue_comment` and are not pre-scanned).
        let jan_receipt = sample_receipt(jan_01_0001);
        let mut comment_anchor_ev = empty_evidence(jan_receipt.sha.clone(), jan_01_0005);
        comment_anchor_ev
            .check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 410,
                head: jan_receipt.sha.clone(),
                status: "completed",
                conclusion: Some("skipped"),
                title: Some("⏭️ Skipped"),
                summary: Some(skip_line),
                started_at: Some(jan_01_0002),
                completed_at: Some(jan_01_0003),
            }));
        comment_anchor_ev
            .issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 411,
                body: skip_line.to_owned(),
                created_at: jan_01_0001,
                updated_at: jan_01_0001,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        // Same-month Jan comment + Jan dispatch anchors in Jan -> QuotaDenied until Feb 1.
        assert_eq!(
            adapter.probe(&jan_receipt, &comment_anchor_ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(
                    (Utc.with_ymd_and_hms(2027, 2, 1, 0, 0, 0).unwrap() - jan_01_0005)
                        .to_std()
                        .unwrap()
                ),
                scope: LimitScope::BillingCycle,
                reason: OSS_LIMIT_REACHED_REASON.to_owned(),
            })
        );

        // If started_at was Dec 31 23:59:59Z while dispatched_at/completed_at were Jan 1,
        // started_at anchors in Dec -> Ineligible (no January lockout).
        let mut started_anchor_ev = empty_evidence(jan_receipt.sha.clone(), jan_01_0005);
        started_anchor_ev
            .check_runs
            .as_mut()
            .unwrap()
            .items
            .push(check_run_entry(CheckRunSpec {
                id: 412,
                head: jan_receipt.sha.clone(),
                status: "completed",
                conclusion: Some("skipped"),
                title: Some("⏭️ Skipped"),
                summary: Some(skip_line),
                started_at: Some(dec_31_2359),
                completed_at: Some(jan_01_0003),
            }));
        assert_eq!(
            adapter.probe(&jan_receipt, &started_anchor_ev),
            expected_ineligible
        );

        // Comment-only fallback dispatched Dec 31 23:45Z with comment created
        // Jan 1 00:03Z anchors directly to `dispatched_sec` -> Ineligible.
        let mut comment_only_lag_ev = empty_evidence(lag_receipt.sha.clone(), jan_01_0005);
        comment_only_lag_ev
            .issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 413,
                body: skip_line.to_owned(),
                created_at: jan_01_0003,
                updated_at: jan_01_0003,
                user: Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        assert_eq!(
            adapter.probe(&lag_receipt, &comment_only_lag_ev),
            expected_ineligible
        );
    }
}
