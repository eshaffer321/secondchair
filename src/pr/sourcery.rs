//! Comment-only Sourcery remote PR adapter (`04 §3.3`, Slice 2.2).
//!
//! Triggers reviews by posting `mention_command` with a `secondchair:v1` marker
//! on line 2 via [`crate::github::GitHubWriteClient::create_issue_comment`], and
//! probes strictly against declared `issue_comments`, `pull_reviews`, and
//! `commit_statuses` (`check_runs: false`, `remote_poll: false`) using
//! [`crate::pr::probe_helpers`].
//!
//! # Provisional defaults and templates (M0.8 — `UNVERIFIED`)
//!
//! Milestone 0 empirical item `M0.8` in
//! `docs/design/06-roadmap-and-verification.md` §1 (and the live verification
//! ledger in `docs/design/05-adrs-and-open-questions.md` §3) remains
//! `UNVERIFIED`. The default `mention_command`, `bot_login`, `status_context`,
//! and anchored rate-limit / benign-noop prefixes below are provisional and must
//! be calibrated once real `M0.8` sandbox fixtures are captured. All provisional
//! quota templates emit [`LimitScope::RollingWindow`] with reason
//! `"review_rate_limited"` to avoid risking a multi-week false
//! [`LimitScope::BillingCycle`] lockout before exact monthly-limit wording is
//! captured in `M0.8`.
//!
//! # Unrecognized `failure` commit-status handling
//!
//! On `GhCommitStatus` entries with `state == "failure"` or `"error"`, anchored
//! quota templates map to `QuotaDenied` and anchored benign-skip templates map
//! to `NoOp` (matching `coderabbit` / `cubic` conventions); unrecognized
//! `"error"` maps to `TransientFailure`. An unrecognized `failure` status
//! without quota or benign-skip text is **ignored** (rather than emitting
//! terminal `NoOp`) so a companion PR review or anchored quota comment can
//! settle cleanly, and otherwise timeout cascades safely to the next provider
//! instead of halting on a false terminal `NoOp`.

use std::fmt;

use async_trait::async_trait;

use crate::error::ValidationError;
use crate::pr::duration::parse_human_duration;
use crate::pr::probe_helpers::{
    RankedSignal, SignalSource, comment_signal_timestamp, commit_status_description_matches_any,
    commit_status_matched_description, commit_status_signal_timestamp,
    issue_comment_matched_first_line, matches_commit_status, matches_issue_comment,
    matches_pull_review, review_signal_timestamp, select_winning_verdict,
};
use crate::pr::state::PendingReceipt;
use crate::pr::{
    AttemptDisposition, EvidenceRequirements, PrAdapter, PrDispatchContext, PrEvidence, PrRuntime,
    ProbeVerdict, TriggerResult, trigger_mention_comment, validate_single_line_field,
};
use crate::types::{LimitScope, ProviderKind, ProviderName, TriggerMode};

/// Default Sourcery manual-review mention command (`02 §4`, `04 §3.3`;
/// provisional/`UNVERIFIED` pending `M0.8`).
pub const DEFAULT_SOURCERY_MENTION_COMMAND: &str = "@sourcery-ai review";

/// Default Sourcery GitHub bot login (provisional/`UNVERIFIED` pending `M0.8`; `02 §4`).
pub const DEFAULT_SOURCERY_BOT_LOGIN: &str = "sourcery-ai[bot]";

/// Default Sourcery GitHub App slug (verified from PR #342 check runs; `M0.8`, `02 §4`).
pub const DEFAULT_SOURCERY_APP_SLUG: &str = "sourcery-ai";

/// Default Sourcery check-run name (verified from PR #342 check runs; `M0.8`, `02 §4`).
pub const DEFAULT_SOURCERY_CHECK_NAME: &str = "Sourcery review";

/// Legacy default Sourcery commit-status context (deprecated compatibility field; `02 §4`).
pub const DEFAULT_SOURCERY_STATUS_CONTEXT: &str = "Sourcery review";

/// Provisional anchored commit-status `description` prefixes for rate-limited
/// or quota-exhausted Sourcery runs (`UNVERIFIED` pending `M0.8`).
const PROVISIONAL_RATE_LIMIT_STATUS_PREFIXES: &[&str] = &[
    "Review rate limited",
    "Rate limit exceeded",
    "Rate limit reached",
    "Monthly review limit reached",
    "Sourcery rate limit",
    "Quota exceeded",
    "Too many reviews",
];

/// Provisional anchored commit-status `description` prefixes for benign
/// skipped Sourcery runs (`UNVERIFIED` pending `M0.8`).
///
/// Mirrors `cubic.rs` conventions: bare `"Skipped"` is intentionally excluded
/// so ambiguous failures are not prematurely marked terminal `NoOp`.
const PROVISIONAL_BENIGN_NOOP_STATUS_PREFIXES: &[&str] = &[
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
    /// Deprecated legacy commit-status context kept accepted for compatibility.
    pub status_context: String,
}

impl fmt::Debug for SourceryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SourceryConfig")
            .field("mention_command", &"[REDACTED]")
            .field("bot_login", &"[REDACTED]")
            .field("app_slug", &"[REDACTED]")
            .field("check_name", &"[REDACTED]")
            .field("status_context", &"[REDACTED]")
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
            status_context: DEFAULT_SOURCERY_STATUS_CONTEXT.to_owned(),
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
        validate_single_line_field(provider, "status_context", &self.status_context)?;
        Ok(())
    }

    fn normalized(self) -> Self {
        Self {
            mention_command: self.mention_command.trim().to_owned(),
            bot_login: self.bot_login.trim().to_owned(),
            app_slug: self.app_slug.trim().to_owned(),
            check_name: self.check_name.trim().to_owned(),
            status_context: self.status_context.trim().to_owned(),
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

    /// Creates a [`SourceryAdapter`] using the provisional `04 §3.3` defaults.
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
        EvidenceRequirements {
            issue_comments: true,
            pull_reviews: true,
            check_runs: false,
            check_name_filter: None,
            commit_statuses: true,
            remote_poll: false,
        }
    }

    async fn trigger(&self, ctx: &PrDispatchContext, rt: &PrRuntime) -> TriggerResult {
        trigger_mention_comment(&self.name, &self.config.mention_command, ctx, rt).await
    }

    fn probe(&self, receipt: &PendingReceipt, evidence: &PrEvidence) -> ProbeVerdict {
        let mut signals = Vec::new();

        if let Some(page) = &evidence.commit_statuses {
            for status in &page.items {
                if !matches_commit_status(
                    status,
                    receipt,
                    &self.config.bot_login,
                    &self.config.status_context,
                ) {
                    continue;
                }

                // Note (M0.8 calibration): verify whether Sourcery ever reports
                // a rate-limited status under `state = "success"` rather than
                // `"failure"` / `"error"`.
                let verdict = if status.state.eq_ignore_ascii_case("pending") {
                    ProbeVerdict::InProgress {
                        evidence: "commit_status_pending".to_owned(),
                    }
                } else if status.state.eq_ignore_ascii_case("success") {
                    ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                        evidence: "commit_status_success".to_owned(),
                        billable_credits: None,
                    })
                } else if status.state.eq_ignore_ascii_case("failure")
                    || status.state.eq_ignore_ascii_case("error")
                {
                    if let Some(desc) = commit_status_matched_description(
                        status,
                        PROVISIONAL_RATE_LIMIT_STATUS_PREFIXES,
                    ) {
                        ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                            retry_after: parse_human_duration(desc),
                            scope: LimitScope::RollingWindow,
                            reason: "review_rate_limited".to_owned(),
                        })
                    } else if commit_status_description_matches_any(
                        status,
                        PROVISIONAL_BENIGN_NOOP_STATUS_PREFIXES,
                    ) {
                        ProbeVerdict::Resolved(AttemptDisposition::NoOp {
                            reason: "no_op".to_owned(),
                        })
                    } else if status.state.eq_ignore_ascii_case("error") {
                        ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                            reason: "transient_failure".to_owned(),
                        })
                    } else {
                        // Unrecognized `failure` without quota or benign-skip text
                        // is ignored (not terminal `NoOp`) so a companion PR review
                        // or quota comment can settle cleanly, and otherwise timeout
                        // cascades safely to the next provider.
                        continue;
                    }
                } else {
                    continue;
                };

                signals.push(RankedSignal {
                    source: SignalSource::CommitStatus,
                    id: status.id,
                    timestamp: Some(commit_status_signal_timestamp(status)),
                    verdict,
                });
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
                    signals.push(RankedSignal {
                        source: SignalSource::IssueComment,
                        id: comment.id,
                        timestamp: Some(comment_signal_timestamp(comment)),
                        verdict: ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                            retry_after: parse_human_duration(line),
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
        GhActionsVariable, GhActor, GhAuthenticatedUser, GhCheckRun, GhCommitStatus,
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
            check_runs: None,
            commit_statuses: Some(PagedResult {
                items: Vec::new(),
                truncated: false,
            }),
            remote_poll: RemotePollState::NotRequested,
        }
    }

    fn bot_actor(login: &str) -> GhActor {
        GhActor {
            id: 3,
            login: login.to_owned(),
            user_type: "Bot".to_owned(),
        }
    }

    fn status_entry(
        id: u64,
        head: CommitSha,
        state: &str,
        context: &str,
        description: Option<&str>,
        ts: DateTime<Utc>,
        creator: Option<GhActor>,
    ) -> GhCommitStatus {
        GhCommitStatus {
            id,
            sha: head,
            state: state.to_owned(),
            context: context.to_owned(),
            description: description.map(str::to_owned),
            created_at: ts,
            updated_at: ts,
            creator,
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
        assert_eq!(
            adapter.config().status_context,
            DEFAULT_SOURCERY_STATUS_CONTEXT
        );

        let req = adapter.evidence_requirements(&sample_receipt(utc(12, 0, 0)));
        assert_eq!(
            req,
            EvidenceRequirements {
                issue_comments: true,
                pull_reviews: true,
                check_runs: false,
                check_name_filter: None,
                commit_statuses: true,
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
                status_context: format!(" {sentinel} review "),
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
        assert_eq!(
            trimmed.config().status_context,
            format!("{sentinel} review")
        );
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
            SourceryConfig {
                status_context: format!("bad\0{sentinel}"),
                ..SourceryConfig::default()
            },
            SourceryConfig {
                status_context: "\t".to_owned(),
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
    fn probe_maps_commit_statuses_comments_reviews_and_ties() {
        let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);

        // `pending` -> InProgress("commit_status_pending").
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses
            .as_mut()
            .unwrap()
            .items
            .push(status_entry(
                1,
                receipt.sha.clone(),
                "pending",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Reviewing PR"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::InProgress {
                evidence: "commit_status_pending".to_owned(),
            }
        );

        // `success` -> Succeeded("commit_status_success").
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses
            .as_mut()
            .unwrap()
            .items
            .push(status_entry(
                2,
                receipt.sha.clone(),
                "success",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Review completed"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "commit_status_success".to_owned(),
                billable_credits: None,
            })
        );

        // `failure` with anchored quota template + duration clamped to 24h.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses
            .as_mut()
            .unwrap()
            .items
            .push(status_entry(
                3,
                receipt.sha.clone(),
                "failure",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Monthly review limit reached — retry in 48 hours"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(86_400)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // `failure` with anchored quota template and no duration -> retry_after: None.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses
            .as_mut()
            .unwrap()
            .items
            .push(status_entry(
                3,
                receipt.sha.clone(),
                "failure",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Quota exceeded"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: None,
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // `failure` with anchored benign-skip template -> NoOp.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses
            .as_mut()
            .unwrap()
            .items
            .push(status_entry(
                4,
                receipt.sha.clone(),
                "failure",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Review skipped: no reviewable files"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::NoOp {
                reason: "no_op".to_owned(),
            })
        );

        // Unrecognized `failure` without quota or benign-skip text is ignored (safe cascade).
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses
            .as_mut()
            .unwrap()
            .items
            .push(status_entry(
                5,
                receipt.sha.clone(),
                "failure",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Skipped"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ));
        assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);

        // `error` with anchored quota template -> QuotaDenied.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses
            .as_mut()
            .unwrap()
            .items
            .push(status_entry(
                6,
                receipt.sha.clone(),
                "error",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Rate limit exceeded; retry in 15m"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(900)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // `error` without quota or benign-skip text -> TransientFailure.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses
            .as_mut()
            .unwrap()
            .items
            .push(status_entry(
                7,
                receipt.sha.clone(),
                "error",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Unexpected error while running review"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ));
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                reason: "transient_failure".to_owned(),
            })
        );

        // Wrong context, wrong sha, spoofed creator (User type or wrong login) ignored.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses.as_mut().unwrap().items.extend([
            status_entry(
                10,
                receipt.sha.clone(),
                "success",
                "sourcery review", // exact match required
                Some("ok"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ),
            status_entry(
                11,
                sha('f'),
                "success",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("ok"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ),
            status_entry(
                12,
                receipt.sha.clone(),
                "success",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("ok"),
                t1,
                Some(GhActor {
                    id: 99,
                    login: DEFAULT_SOURCERY_BOT_LOGIN.to_owned(),
                    user_type: "User".to_owned(),
                }),
            ),
            status_entry(
                13,
                receipt.sha.clone(),
                "failure",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Quota exceeded — wait 2 hours"),
                t1,
                Some(bot_actor("evil[bot]")),
            ),
        ]);
        assert_eq!(adapter.probe(&receipt, &ev), ProbeVerdict::Waiting);

        // Exact-second cross-endpoint tie: quota comment (lower id) beats success status (higher id).
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses
            .as_mut()
            .unwrap()
            .items
            .push(status_entry(
                999_999,
                receipt.sha.clone(),
                "success",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Review completed"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ));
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
    fn probe_same_endpoint_tie_prefers_highest_status_id() {
        let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);

        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses.as_mut().unwrap().items.extend([
            status_entry(
                10,
                receipt.sha.clone(),
                "pending",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Running"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ),
            status_entry(
                11,
                receipt.sha.clone(),
                "success",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Done"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ),
        ]);
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "commit_status_success".to_owned(),
                billable_credits: None,
            })
        );

        // Even if the newer status ID is `pending`, same-endpoint tie prefers newest ID.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.commit_statuses.as_mut().unwrap().items.extend([
            status_entry(
                20,
                receipt.sha.clone(),
                "failure",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Rate limit exceeded — wait 10m"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ),
            status_entry(
                21,
                receipt.sha.clone(),
                "pending",
                DEFAULT_SOURCERY_STATUS_CONTEXT,
                Some("Retrying"),
                t1,
                Some(bot_actor(DEFAULT_SOURCERY_BOT_LOGIN)),
            ),
        ]);
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::InProgress {
                evidence: "commit_status_pending".to_owned(),
            }
        );
    }
}
