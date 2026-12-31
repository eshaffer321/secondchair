//! Comment-only cubic remote PR adapter (`04 §3.3`, Slice 2.1).
//!
//! Triggers reviews by posting `mention_command` with a `secondchair:v1` marker
//! on line 2 via [`crate::github::GitHubWriteClient::create_issue_comment`], and
//! probes strictly against declared `issue_comments`, `pull_reviews`, and
//! `check_runs` using [`crate::pr::probe_helpers`].
//!
//! # Verified vs. provisional defaults and templates (`M0.8`)
//!
//! Live PR #67 (`5e4c135`) and PR #68 (`4d4ca8e`) verified
//! `DEFAULT_CUBIC_MENTION_COMMAND` (`"@cubic-dev-ai review this PR"` with the
//! line-2 `secondchair:v1` marker while `cubic.yaml` sets
//! `reviews.enabled: false`), `DEFAULT_CUBIC_BOT_LOGIN`
//! (`"cubic-dev-ai[bot]"`), `DEFAULT_CUBIC_APP_SLUG` (`"cubic-dev-ai"`),
//! `DEFAULT_CUBIC_CHECK_NAME` (`"cubic · AI code reviewer"`), the normal
//! `completed`/`success` check run (`"AI review completed"`), and the
//! `COMMENTED` pull-request review payload (`tests/fixtures/cubic/`).
//! Live PR #84 (`0a12cfa`) and PR #85 (`3aac7a9`) verified that cubic declines
//! manual mentions when the trial review limit is reached with zero check runs
//! and a single `issue_comment` quoting the trigger comment followed by
//! `@<handle> cubic can't start this review because you've reached your trial's
//! review limit.` (`tests/fixtures/cubic/pr84_0a12cfa_issue_comments.json`).
//! Because that payload has no reset timestamp and offers an immediate upgrade
//! link, this adapter emits [`LimitScope::RollingWindow`] with
//! `retry_after: None` (fallback cooldown) and allowlisted reason
//! `"review_rate_limited"` rather than a multi-week [`LimitScope::BillingCycle`]
//! lockout. Other paid/rolling rate-limit and benign-noop prefixes below remain
//! `UNVERIFIED` pending live `M0.8` fixtures.

use std::fmt;

use async_trait::async_trait;

use crate::duration::parse_human_duration;
use crate::error::ValidationError;
use crate::github::parse_marker;
use crate::pr::probe_helpers::{
    RankedSignal, SignalSource, comment_signal_timestamp, issue_comment_matched_first_line,
    matches_issue_comment, matches_pull_review, review_signal_timestamp, select_winning_verdict,
};
use crate::pr::state::{MAX_AUTHOR_LEN, PendingReceipt};
use crate::pr::{
    AttemptDisposition, EvidenceRequirements, PrAdapter, PrDispatchContext, PrEvidence, PrRuntime,
    ProbeVerdict, TriggerResult, evaluate_comment_bot_check_run, remaining_retry_after,
    trigger_mention_comment, validate_single_line_field,
};
use crate::types::{LimitScope, ProviderKind, ProviderName, TriggerMode};

/// Default cubic manual-review mention command (`02 §4`, `04 §3.3`).
pub const DEFAULT_CUBIC_MENTION_COMMAND: &str = "@cubic-dev-ai review this PR";

/// Default cubic GitHub bot login (verified via PR #67 `M0.8`; `02 §4`).
pub const DEFAULT_CUBIC_BOT_LOGIN: &str = "cubic-dev-ai[bot]";

/// Default cubic GitHub App slug (verified via PR #67 `M0.8`; `02 §4`).
pub const DEFAULT_CUBIC_APP_SLUG: &str = "cubic-dev-ai";

/// Default cubic check-run name (verified via PR #67 `M0.8`; `02 §4`).
pub const DEFAULT_CUBIC_CHECK_NAME: &str = "cubic · AI code reviewer";

/// Provisional anchored check-run `name` / `output_title` prefixes for
/// rate-limited or quota-exhausted cubic runs (`UNVERIFIED` pending `M0.8`).
///
/// Checked **before** `conclusion == "success"` in case cubic reports a passing
/// rate-limited check. Never inspects `output_summary`.
const PROVISIONAL_RATE_LIMIT_CHECK_HEADERS: &[&str] = &[
    "Review rate limited",
    "Rate limit exceeded",
    "Rate limit reached",
    "Monthly review limit reached",
    "Quota exceeded",
];

/// Provisional anchored check-run `name` / `output_title` prefixes for benign
/// `skipped` / `neutral` cubic runs (`UNVERIFIED` pending `M0.8`).
///
/// Follows `coderabbit.rs` conventions: unrecognized `skipped`/`neutral` runs
/// are ignored so a companion PR review or timeout cascade can settle cleanly.
const PROVISIONAL_BENIGN_NOOP_CHECK_HEADERS: &[&str] = &[
    "Review skipped",
    "No reviewable changes",
    "No reviewable files",
    "No review needed",
];

/// Provisional anchored first-non-empty-line prefixes for cubic rate-limit or
/// quota issue comments (`UNVERIFIED` pending `M0.8`).
const PROVISIONAL_RATE_LIMIT_COMMENT_PREFIXES: &[&str] = &[
    "Review rate limited",
    "Rate limit exceeded",
    "Rate limit reached",
    "Monthly review limit reached",
    "cubic rate limit",
    "Quota exceeded",
    "Too many reviews",
];

/// Verified anchored reply sentence emitted by `cubic-dev-ai[bot]` when the
/// account's trial review limit is reached (PR #84 `0a12cfa`, PR #85 `3aac7a9`, `M0.8`).
const CUBIC_TRIAL_REVIEW_LIMIT_PREFIX: &str =
    "cubic can't start this review because you've reached your trial's review limit.";

/// Returns the first non-empty reply line after at most one contiguous leading
/// Markdown blockquote block (`>...`) and surrounding blank lines, rejecting
/// the comment if any quoted `secondchair:v1` marker in that leading blockquote
/// targets a different `(provider, sha, attempt)` than `receipt`.
///
/// Never scans past normal (non-blockquote) prose, and rejects disconnected
/// leading blockquote blocks separated by blank lines so review prose echoing a
/// quota phrase later in the comment cannot spoof a cooldown.
fn first_reply_line_for_receipt<'a>(text: &'a str, receipt: &PendingReceipt) -> Option<&'a str> {
    let mut saw_blockquote = false;
    let mut saw_blank_after_blockquote = false;

    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            if saw_blockquote {
                saw_blank_after_blockquote = true;
            }
            continue;
        }
        if let Some(mut quoted) = trimmed.strip_prefix('>') {
            if saw_blank_after_blockquote {
                return None;
            }
            while let Some(rest) = quoted.trim_start().strip_prefix('>') {
                quoted = rest;
            }
            if let Some(marker) = parse_marker(quoted)
                && (marker.provider.as_ref() != Some(&receipt.provider)
                    || marker.sha != receipt.sha
                    || marker.attempt != receipt.attempt)
            {
                return None;
            }
            saw_blockquote = true;
            continue;
        }
        return Some(trimmed);
    }
    None
}

/// Validates a GitHub user, EMU, or `[bot]` handle (`1..=MAX_AUTHOR_LEN` ASCII
/// bytes; base handle begins and ends with ASCII alphanumeric and contains only
/// ASCII alphanumerics, `-`, or `_`).
fn is_valid_github_handle(handle: &str) -> bool {
    let base = handle.strip_suffix("[bot]").unwrap_or(handle);
    let bytes = base.as_bytes();
    if bytes.is_empty() || handle.len() > MAX_AUTHOR_LEN {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Strips a single leading `@<github-handle> ` mention prefix from `line`.
fn strip_leading_github_mention(line: &str) -> Option<&str> {
    let after_at = line.strip_prefix('@')?;
    let (handle, rest) = after_at.split_once(' ')?;
    if !is_valid_github_handle(handle) {
        return None;
    }
    Some(rest)
}

/// Linear, regex-free ASCII matcher for cubic's verified trial-review-limit
/// reply comment (`PR #84`, `PR #85`, `M0.8`): optional single contiguous
/// leading blockquote (rejecting any quoted `secondchair:v1` marker that
/// mismatches `receipt`'s `(provider, sha, attempt)`) followed by
/// `@<github-handle> cubic can't start this review because you've reached your
/// trial's review limit.` on the first reply line.
fn matches_trial_review_limit_comment(body: &str, receipt: &PendingReceipt) -> bool {
    let Some(line) = first_reply_line_for_receipt(body, receipt) else {
        return false;
    };
    let Some(rest) = strip_leading_github_mention(line) else {
        return false;
    };
    let prefix = CUBIC_TRIAL_REVIEW_LIMIT_PREFIX;
    let Some(head) = rest.get(..prefix.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(prefix) {
        return false;
    }
    rest.as_bytes()
        .get(prefix.len())
        .is_none_or(u8::is_ascii_whitespace)
}

/// Struct-driven configuration for [`CubicAdapter`] (`02 §4`, `04 §3.3`).
///
/// [`fmt::Debug`] redacts all configurable string fields so accidentally pasted
/// secrets cannot leak into logs or formatted adapter values.
#[derive(Clone, PartialEq, Eq)]
pub struct CubicConfig {
    pub mention_command: String,
    pub bot_login: String,
    pub app_slug: String,
    pub check_name: String,
}

impl fmt::Debug for CubicConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CubicConfig")
            .field("mention_command", &"[REDACTED]")
            .field("bot_login", &"[REDACTED]")
            .field("app_slug", &"[REDACTED]")
            .field("check_name", &"[REDACTED]")
            .finish()
    }
}

impl Default for CubicConfig {
    fn default() -> Self {
        Self {
            mention_command: DEFAULT_CUBIC_MENTION_COMMAND.to_owned(),
            bot_login: DEFAULT_CUBIC_BOT_LOGIN.to_owned(),
            app_slug: DEFAULT_CUBIC_APP_SLUG.to_owned(),
            check_name: DEFAULT_CUBIC_CHECK_NAME.to_owned(),
        }
    }
}

impl CubicConfig {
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

/// Comment-only cubic remote PR adapter (`ProviderKind::Cubic`,
/// `TriggerMode::Comment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CubicAdapter {
    name: ProviderName,
    config: CubicConfig,
}

impl CubicAdapter {
    /// Creates a validated [`CubicAdapter`].
    pub fn new(name: ProviderName, config: CubicConfig) -> Result<Self, ValidationError> {
        config.validate(&name)?;
        Ok(Self {
            name,
            config: config.normalized(),
        })
    }

    /// Creates a [`CubicAdapter`] using the provisional `04 §3.3` defaults.
    #[must_use]
    pub fn with_defaults(name: ProviderName) -> Self {
        Self {
            name,
            config: CubicConfig::default(),
        }
    }

    /// Returns the adapter's normalized configuration.
    #[must_use]
    pub const fn config(&self) -> &CubicConfig {
        &self.config
    }
}

#[async_trait]
impl PrAdapter for CubicAdapter {
    fn name(&self) -> &ProviderName {
        &self.name
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Cubic
    }

    fn trigger_mode(&self) -> TriggerMode {
        TriggerMode::Comment
    }

    fn evidence_requirements(&self, _receipt: &PendingReceipt) -> EvidenceRequirements {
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

        if let Some(page) = &evidence.check_runs {
            for run in &page.items {
                // Note (M0.8 calibration): `evidence_requirements()` sets
                // `check_name_filter: Some(config.check_name)`. If M0.8 shows
                // cubic emits rate-limit checks under a distinct `name` (rather
                // than `output.title` under `check_name`), `check_name_filter`
                // must be relaxed to `None`.
                if let Some(sig) = evaluate_comment_bot_check_run(
                    run,
                    receipt,
                    evidence.captured_at,
                    &self.config.app_slug,
                    &self.config.check_name,
                    PROVISIONAL_RATE_LIMIT_CHECK_HEADERS,
                    PROVISIONAL_BENIGN_NOOP_CHECK_HEADERS,
                ) {
                    signals.push(sig);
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
                } else if matches_trial_review_limit_comment(&comment.body, receipt) {
                    // WHY: Cubic's trial-limit reply carries no reset timestamp and links
                    // directly to billing upgrade, so we emit `RollingWindow` with fallback
                    // cooldown (`retry_after: None`) instead of a multi-week `BillingCycle`
                    // lockout. Reusing the allowlisted `"review_rate_limited"` reason (matching
                    // CodeRabbit PR #17) preserves `SECONDCHAIR_STATE` readability for older
                    // pinned binaries.
                    let comment_ts = comment_signal_timestamp(comment);
                    signals.push(RankedSignal {
                        source: SignalSource::IssueComment,
                        id: comment.id,
                        timestamp: Some(comment_ts),
                        verdict: ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                            retry_after: None,
                            scope: LimitScope::RollingWindow,
                            reason: "review_rate_limited".to_owned(),
                        }),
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
            provider: pname("cubic"),
            provider_kind: ProviderKind::Cubic,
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
            id: 2,
            login: login.to_owned(),
            user_type: "Bot".to_owned(),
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
        let name = pname("cubic");
        let adapter = CubicAdapter::with_defaults(name.clone());
        assert_eq!(adapter.kind(), ProviderKind::Cubic);
        assert_eq!(adapter.trigger_mode(), TriggerMode::Comment);
        assert_eq!(
            adapter.config().mention_command,
            DEFAULT_CUBIC_MENTION_COMMAND
        );
        assert_eq!(adapter.config().bot_login, DEFAULT_CUBIC_BOT_LOGIN);
        assert_eq!(adapter.config().app_slug, DEFAULT_CUBIC_APP_SLUG);
        assert_eq!(adapter.config().check_name, DEFAULT_CUBIC_CHECK_NAME);
        assert_eq!(DEFAULT_CUBIC_CHECK_NAME, "cubic · AI code reviewer");

        let req = adapter.evidence_requirements(&sample_receipt(utc(12, 0, 0)));
        assert_eq!(
            req,
            EvidenceRequirements {
                issue_comments: true,
                pull_reviews: true,
                check_runs: true,
                check_name_filter: Some(DEFAULT_CUBIC_CHECK_NAME.to_owned()),
                commit_statuses: false,
                remote_poll: false,
            }
        );

        let sentinel = "sk-cubic-debug-sentinel-8844";
        let trimmed = CubicAdapter::new(
            name.clone(),
            CubicConfig {
                mention_command: format!("  @cubic-dev-ai review {sentinel}  "),
                bot_login: format!(" {sentinel}[bot] "),
                app_slug: format!(" {sentinel}-app "),
                check_name: format!(" {sentinel}-check "),
            },
        )
        .unwrap();
        assert_eq!(
            trimmed.config().mention_command,
            format!("@cubic-dev-ai review {sentinel}")
        );
        let dbg = format!("{trimmed:?}");
        assert!(!dbg.contains(sentinel), "Debug leaked sentinel: {dbg}");
        assert!(dbg.contains("[REDACTED]"));

        for bad_cfg in [
            CubicConfig {
                mention_command: "   ".to_owned(),
                ..CubicConfig::default()
            },
            CubicConfig {
                mention_command: format!("@cubic-dev-ai review\n{sentinel}"),
                ..CubicConfig::default()
            },
            CubicConfig {
                bot_login: String::new(),
                ..CubicConfig::default()
            },
            CubicConfig {
                app_slug: format!("bad\0{sentinel}"),
                ..CubicConfig::default()
            },
            CubicConfig {
                check_name: "\t".to_owned(),
                ..CubicConfig::default()
            },
        ] {
            let err = CubicAdapter::new(name.clone(), bad_cfg).unwrap_err();
            assert!(matches!(err, ValidationError::InvalidProviderField { .. }));
            assert!(!err.to_string().contains(sentinel));
            assert!(!format!("{err:?}").contains(sentinel));
        }
    }

    #[tokio::test]
    async fn trigger_maps_all_github_outcomes_and_rejects_invalid_attempt_without_http() {
        let adapter = CubicAdapter::with_defaults(pname("cubic"));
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
            id: 777,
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
                trigger_comment_id: Some(777),
                dispatched_at_override: Some(created_at),
                remote_review_id: None,
            }
        );
        let posted = write.last_body.lock().unwrap().clone().unwrap();
        assert_eq!(
            posted,
            format!(
                "@cubic-dev-ai review this PR\n<!-- secondchair:v1 provider=cubic sha={head} attempt=3 -->"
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
    fn probe_checks_rate_limit_before_success_and_rejects_prompt_injection() {
        let adapter = CubicAdapter::with_defaults(pname("cubic"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);

        // Provisional/synthetic M0.8 payload: passing check run with quota header.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs.as_mut().unwrap().items.push(GhCheckRun {
            id: 1,
            name: DEFAULT_CUBIC_CHECK_NAME.to_owned(),
            head_sha: receipt.sha.clone(),
            status: "completed".to_owned(),
            conclusion: Some("success".to_owned()),
            started_at: Some(t0),
            completed_at: Some(t1),
            output_title: Some("Monthly review limit reached — retry in 48 hours".to_owned()),
            output_summary: Some("wait 2 minutes".to_owned()),
            app: Some(GhApp {
                id: 20,
                slug: DEFAULT_CUBIC_APP_SLUG.to_owned(),
            }),
        });
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                // 48h clamped to 24h (86_400s); output_summary ignored.
                retry_after: Some(Duration::from_secs(86_400)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // Distinct rate-limit check `name` from authentic app slug is recognized.
        let mut ev_named = empty_evidence(receipt.sha.clone(), t1);
        ev_named
            .check_runs
            .as_mut()
            .unwrap()
            .items
            .push(GhCheckRun {
                id: 2,
                name: "Rate limit exceeded".to_owned(),
                head_sha: receipt.sha.clone(),
                status: "completed".to_owned(),
                conclusion: Some("success".to_owned()),
                started_at: Some(t0),
                completed_at: Some(t1),
                output_title: Some("Rate limit exceeded: retry in 15m".to_owned()),
                output_summary: Some("wait 24 hours".to_owned()),
                app: Some(GhApp {
                    id: 20,
                    slug: DEFAULT_CUBIC_APP_SLUG.to_owned(),
                }),
            });
        assert_eq!(
            adapter.probe(&receipt, &ev_named),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(900)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // Spoofed app slug with rate-limit name is ignored.
        let mut ev_spoof = empty_evidence(receipt.sha.clone(), t1);
        ev_spoof
            .check_runs
            .as_mut()
            .unwrap()
            .items
            .push(GhCheckRun {
                id: 3,
                name: "Quota exceeded".to_owned(),
                head_sha: receipt.sha.clone(),
                status: "completed".to_owned(),
                conclusion: Some("success".to_owned()),
                started_at: Some(t0),
                completed_at: Some(t1),
                output_title: None,
                output_summary: None,
                app: Some(GhApp {
                    id: 999,
                    slug: "spoofed-app".to_owned(),
                }),
            });
        assert_eq!(adapter.probe(&receipt, &ev_spoof), ProbeVerdict::Waiting);

        // Prompt injection in `output_summary` and comment line 5 is ignored.
        let mut ev_echo = empty_evidence(receipt.sha.clone(), t1);
        ev_echo.check_runs.as_mut().unwrap().items.push(GhCheckRun {
            id: 4,
            name: DEFAULT_CUBIC_CHECK_NAME.to_owned(),
            head_sha: receipt.sha.clone(),
            status: "completed".to_owned(),
            conclusion: Some("success".to_owned()),
            started_at: Some(t0),
            completed_at: Some(t1),
            output_title: Some("Review completed".to_owned()),
            output_summary: Some("Rate limit exceeded — wait 24 hours".to_owned()),
            app: Some(GhApp {
                id: 20,
                slug: DEFAULT_CUBIC_APP_SLUG.to_owned(),
            }),
        });
        ev_echo
            .issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 200,
                body: "Summary\n\nline 3\nline 4\nQuota exceeded — wait 24 hours".to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_CUBIC_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        assert_eq!(
            adapter.probe(&receipt, &ev_echo),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "check_run_success".to_owned(),
                billable_credits: None,
            })
        );
    }

    #[test]
    fn probe_maps_check_run_states_reviews_and_exact_second_tie() {
        let adapter = CubicAdapter::with_defaults(pname("cubic"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);
        let app = Some(GhApp {
            id: 20,
            slug: DEFAULT_CUBIC_APP_SLUG.to_owned(),
        });

        let make_run = |status: &str, conclusion: Option<&str>, title: Option<&str>| GhCheckRun {
            id: 10,
            name: DEFAULT_CUBIC_CHECK_NAME.to_owned(),
            head_sha: receipt.sha.clone(),
            status: status.to_owned(),
            conclusion: conclusion.map(str::to_owned),
            started_at: Some(t0),
            completed_at: (status == "completed").then_some(t1),
            output_title: title.map(str::to_owned),
            output_summary: None,
            app: app.clone(),
        };

        for (run, expected) in [
            (
                make_run("queued", None, None),
                ProbeVerdict::InProgress {
                    evidence: "check_run_queued".to_owned(),
                },
            ),
            (
                make_run("in_progress", None, None),
                ProbeVerdict::InProgress {
                    evidence: "check_run_in_progress".to_owned(),
                },
            ),
            (
                make_run("completed", Some("success"), Some("Reviewed")),
                ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                    evidence: "check_run_success".to_owned(),
                    billable_credits: None,
                }),
            ),
            (
                make_run("completed", Some("skipped"), Some("Review skipped")),
                ProbeVerdict::Resolved(AttemptDisposition::NoOp {
                    reason: "no_op".to_owned(),
                }),
            ),
            (
                make_run("completed", Some("neutral"), Some("No reviewable files")),
                ProbeVerdict::Resolved(AttemptDisposition::NoOp {
                    reason: "no_op".to_owned(),
                }),
            ),
            (
                make_run("completed", Some("skipped"), Some("Unknown skip")),
                ProbeVerdict::Waiting,
            ),
            (
                make_run("completed", Some("skipped"), Some("Skipped")),
                ProbeVerdict::Waiting,
            ),
            (
                make_run(
                    "completed",
                    Some("skipped"),
                    Some("Skipped: billing check unavailable"),
                ),
                ProbeVerdict::Waiting,
            ),
            (
                make_run(
                    "completed",
                    Some("skipped"),
                    Some("Skipped: rate limit exceeded"),
                ),
                ProbeVerdict::Waiting,
            ),
            (
                make_run("completed", Some("cancelled"), None),
                ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                    reason: "check_run_cancelled".to_owned(),
                }),
            ),
            (
                make_run("completed", Some("failure"), Some("Error")),
                ProbeVerdict::Waiting,
            ),
            (
                make_run("completed", Some("timed_out"), None),
                ProbeVerdict::Waiting,
            ),
            (
                make_run("completed", Some("action_required"), None),
                ProbeVerdict::Waiting,
            ),
        ] {
            let mut ev = empty_evidence(receipt.sha.clone(), t1);
            ev.check_runs.as_mut().unwrap().items.push(run.clone());
            assert_eq!(adapter.probe(&receipt, &ev), expected, "run={run:?}");
        }

        // Exact-second tie: first-line quota comment beats passing check run.
        let mut ev_tie = empty_evidence(receipt.sha.clone(), t1);
        ev_tie.check_runs.as_mut().unwrap().items.push(make_run(
            "completed",
            Some("success"),
            Some("Done"),
        ));
        ev_tie
            .issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 201,
                body: "\ncubic rate limit reached. Wait 10 minutes.\nDetails".to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_CUBIC_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        assert_eq!(
            adapter.probe(&receipt, &ev_tie),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(600)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // PR review commit_id mismatch / missing / PENDING rejected; matching accepted.
        let mut ev_rev = empty_evidence(receipt.sha.clone(), t1);
        ev_rev.reviews.as_mut().unwrap().items.extend([
            GhPullReview {
                id: 50,
                user: Some(bot_actor(DEFAULT_CUBIC_BOT_LOGIN)),
                state: "PENDING".to_owned(),
                body: String::new(),
                commit_id: Some(receipt.sha.clone()),
                submitted_at: Some(t1),
            },
            GhPullReview {
                id: 51,
                user: Some(bot_actor(DEFAULT_CUBIC_BOT_LOGIN)),
                state: "COMMENTED".to_owned(),
                body: String::new(),
                commit_id: None,
                submitted_at: Some(t1),
            },
            GhPullReview {
                id: 52,
                user: Some(bot_actor(DEFAULT_CUBIC_BOT_LOGIN)),
                state: "COMMENTED".to_owned(),
                body: String::new(),
                commit_id: Some(sha('f')),
                submitted_at: Some(t1),
            },
        ]);
        assert_eq!(adapter.probe(&receipt, &ev_rev), ProbeVerdict::Waiting);

        ev_rev.reviews.as_mut().unwrap().items.push(GhPullReview {
            id: 53,
            user: Some(bot_actor(DEFAULT_CUBIC_BOT_LOGIN)),
            state: "COMMENTED".to_owned(),
            body: "No issues found".to_owned(),
            commit_id: Some(receipt.sha.clone()),
            submitted_at: Some(t1),
        });
        assert_eq!(
            adapter.probe(&receipt, &ev_rev),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "review_posted".to_owned(),
                billable_credits: None,
            })
        );
    }

    #[test]
    fn trial_review_limit_matcher_handles_valid_replies_and_rejects_malformed_or_prose() {
        let receipt = sample_receipt(utc(12, 0, 0));
        let valid_cases = [
            // Exact live PR #84 / PR #85 reply structure matching receipt's `(provider, sha, attempt)`.
            "> @cubic-dev-ai review this PR\n> <!-- secondchair:v1 provider=cubic sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa attempt=1 -->\n\n@octocat cubic can't start this review because you've reached your trial's review limit. Trial plans have lower review limits than paid plans.",
            // CRLF line endings and leading blank line.
            "\r\n> @cubic-dev-ai review this PR\r\n>\r\n> <!-- secondchair:v1 provider=cubic sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa attempt=1 -->\r\n\r\n@alice-dev cubic can't start this review because you've reached your trial's review limit.\r\n",
            // Quoted trigger line without a quoted marker still matches.
            "> @cubic-dev-ai review this PR\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            // Direct reply without leading blockquote; EMU & bot handles; exact EOL; case-insensitive.
            "@alice_corp cubic can't start this review because you've reached your trial's review limit.",
            "@secondchair[bot] Cubic can't start this review because you've reached your trial's review limit. Upgrade now.",
            "@a cubic can't start this review because you've reached your trial's review limit.",
        ];
        for body in valid_cases {
            assert!(
                matches_trial_review_limit_comment(body, &receipt),
                "expected match for:\n{body}"
            );
        }

        let long_handle = format!("@{} {CUBIC_TRIAL_REVIEW_LIMIT_PREFIX}", "a".repeat(129));
        let invalid_cases = [
            // Normal PR #68 acknowledgement reply.
            "> @cubic-dev-ai review this PR\n> <!-- secondchair:v1 provider=cubic sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa attempt=1 -->\n\n@octocat I have started the AI code review. It will take a few minutes to complete.",
            // Delayed reply quoting an earlier SHA, earlier attempt, or different provider
            // (including nested `>>` / `> >` blockquotes).
            "> @cubic-dev-ai review this PR\n> <!-- secondchair:v1 provider=cubic sha=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb attempt=1 -->\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            ">> @cubic-dev-ai review this PR\n>> <!-- secondchair:v1 provider=cubic sha=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb attempt=1 -->\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            "> > @cubic-dev-ai review this PR\n> > <!-- secondchair:v1 provider=cubic sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa attempt=2 -->\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            "> @cubic-dev-ai review this PR\n> <!-- secondchair:v1 provider=cubic sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa attempt=2 -->\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            "> @cubic-dev-ai review this PR\n> <!-- secondchair:v1 provider=other sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa attempt=1 -->\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            "> @cubic-dev-ai review this PR\n> <!-- secondchair:v1 provider=none sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa attempt=1 -->\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            // Embedded in normal review prose after non-blockquote content.
            "Review summary: looks good.\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            // Non-blockquote prose before blockquote.
            "Summary\n> @cubic-dev-ai review this PR\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            // Non-blockquote line between blockquote and trial-limit line.
            "> @cubic-dev-ai review this PR\n\nNote:\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            // Only quoted content (echoed inside blockquote).
            "> @octocat cubic can't start this review because you've reached your trial's review limit.",
            // Disconnected second blockquote block separated by blank line.
            "> quote 1\n\n> quote 2\n\n@octocat cubic can't start this review because you've reached your trial's review limit.",
            // Missing `@<handle> ` prefix or malformed handle / extra tokens / double spaces.
            "> @cubic-dev-ai review this PR\n\ncubic can't start this review because you've reached your trial's review limit.",
            "@ cubic can't start this review because you've reached your trial's review limit.",
            "@[bot] cubic can't start this review because you've reached your trial's review limit.",
            "@octocat",
            "@@octocat cubic can't start this review because you've reached your trial's review limit.",
            "@octocat  cubic can't start this review because you've reached your trial's review limit.",
            "@-octocat cubic can't start this review because you've reached your trial's review limit.",
            "@octocat- cubic can't start this review because you've reached your trial's review limit.",
            "@<user> cubic can't start this review because you've reached your trial's review limit.",
            "@octocat, cubic can't start this review because you've reached your trial's review limit.",
            "@foo[bot][bot] cubic can't start this review because you've reached your trial's review limit.",
            "@octocat @other cubic can't start this review because you've reached your trial's review limit.",
            "Note: @octocat cubic can't start this review because you've reached your trial's review limit.",
            // Trailing non-whitespace attached to period.
            "@octocat cubic can't start this review because you've reached your trial's review limit.extra",
            // Empty / whitespace only.
            "",
            "   \n\n",
            &long_handle,
        ];
        for body in invalid_cases {
            assert!(
                !matches_trial_review_limit_comment(body, &receipt),
                "expected rejection for:\n{body}"
            );
        }
    }

    #[test]
    fn probe_trial_review_limit_enforces_authenticity_time_trigger_id_and_ignores_prose_durations()
    {
        let adapter = CubicAdapter::with_defaults(pname("cubic"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 5);
        let receipt = sample_receipt(t0);
        let trial_body = "> @cubic-dev-ai review this PR\n> <!-- secondchair:v1 provider=cubic sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa attempt=1 -->\n\n@octocat cubic can't start this review because you've reached your trial's review limit. Retry in 24 hours.";

        // Valid bot comment at t1: emits RollingWindow QuotaDenied with retry_after = None
        // (ignores any duration prose in trailing sentences).
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 301,
                body: trial_body.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_CUBIC_BOT_LOGIN)),
                performed_via_github_app: None,
            });
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: None,
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // Human user (not Bot), wrong bot login, pre-dispatch created_at (even if updated later),
        // and trigger_comment_id match must all stay Waiting.
        let rejected_comments = [
            GhIssueComment {
                id: 302,
                body: trial_body.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(GhActor {
                    id: 9,
                    login: DEFAULT_CUBIC_BOT_LOGIN.to_owned(),
                    user_type: "User".to_owned(),
                }),
                performed_via_github_app: None,
            },
            GhIssueComment {
                id: 303,
                body: trial_body.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor("other-bot[bot]")),
                performed_via_github_app: None,
            },
            GhIssueComment {
                id: 304,
                body: trial_body.to_owned(),
                created_at: utc(11, 59, 59),
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_CUBIC_BOT_LOGIN)),
                performed_via_github_app: None,
            },
            GhIssueComment {
                id: 100, // equals receipt.trigger_comment_id
                body: trial_body.to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor(DEFAULT_CUBIC_BOT_LOGIN)),
                performed_via_github_app: None,
            },
        ];
        for comment in rejected_comments {
            let mut ev_bad = empty_evidence(receipt.sha.clone(), t1);
            ev_bad.issue_comments.as_mut().unwrap().items.push(comment);
            assert_eq!(adapter.probe(&receipt, &ev_bad), ProbeVerdict::Waiting);
        }
    }
}
