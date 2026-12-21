//! Comment-only CodeRabbit remote PR adapter (`04 §3.1`).
//!
//! Triggers reviews by posting `mention_command` with a `secondchair:v1` marker
//! on line 2 via [`crate::github::GitHubWriteClient::create_issue_comment`], and
//! probes strictly against declared `issue_comments`, `pull_reviews`, and
//! `check_runs` using [`crate::pr::probe_helpers`].
//!
//! # Provisional templates (M0.3)
//!
//! Live Milestone 0 empirical items (`M0.1`–`M0.3` in
//! `docs/design/05-adrs-and-open-questions.md` §3) remain `UNVERIFIED`. The
//! anchored header and comment-first-line prefixes below are provisional and
//! should be calibrated against captured M0.3 sandbox fixtures once collected.

use async_trait::async_trait;

use crate::duration::parse_human_duration;
use crate::error::ValidationError;
use crate::pr::probe_helpers::{
    RankedSignal, SignalSource, comment_signal_timestamp, issue_comment_matched_first_line,
    matches_issue_comment, matches_pull_review, review_signal_timestamp, select_winning_verdict,
};
use crate::pr::state::PendingReceipt;
use crate::pr::{
    AttemptDisposition, EvidenceRequirements, PrAdapter, PrDispatchContext, PrEvidence, PrRuntime,
    ProbeVerdict, TriggerResult, evaluate_comment_bot_check_run, trigger_mention_comment,
    validate_single_line_field,
};
use crate::types::{LimitScope, ProviderKind, ProviderName, TriggerMode};

/// Default CodeRabbit manual-review mention command (`04 §3.1`).
pub const DEFAULT_CODERABBIT_MENTION_COMMAND: &str = "@coderabbitai review";

/// Default CodeRabbit GitHub bot login (`04 §3.1`).
pub const DEFAULT_CODERABBIT_BOT_LOGIN: &str = "coderabbitai[bot]";

/// Default CodeRabbit GitHub App slug (`04 §3.1`).
pub const DEFAULT_CODERABBIT_APP_SLUG: &str = "coderabbitai";

/// Default CodeRabbit check-run name (confirm exact name in M0.2/M0.3; `04 §3.1`).
pub const DEFAULT_CODERABBIT_CHECK_NAME: &str = "CodeRabbit";

/// Provisional anchored check-run `name` / `output_title` prefixes for
/// rate-limited CodeRabbit runs (M0.3 calibration pending; `05 §3`).
///
/// Checked **before** `conclusion == "success"` because CodeRabbit documents
/// that a `"Review rate limited"` check counts as passing.
const PROVISIONAL_RATE_LIMIT_CHECK_HEADERS: &[&str] =
    &["Review rate limited", "Rate limit exceeded"];

/// Provisional anchored check-run `name` / `output_title` prefixes for benign
/// `skipped` / `neutral` CodeRabbit runs (M0.3 calibration pending; `05 §3`).
const PROVISIONAL_BENIGN_NOOP_CHECK_HEADERS: &[&str] = &[
    "Review skipped",
    "No reviewable changes",
    "No reviewable files",
    "No review needed",
    "Skipped",
];

/// Provisional anchored first-non-empty-line prefixes for CodeRabbit
/// rate-limit issue comments (M0.3 calibration pending; `05 §3`).
const PROVISIONAL_RATE_LIMIT_COMMENT_PREFIXES: &[&str] = &[
    "Review rate limited",
    "Rate limit exceeded",
    "Rate limit reached",
    "CodeRabbit rate limit",
    "Too many reviews",
];

/// Struct-driven configuration for [`CodeRabbitAdapter`] (`02 §4`, `04 §3.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRabbitConfig {
    pub mention_command: String,
    pub bot_login: String,
    pub app_slug: String,
    pub check_name: String,
}

impl Default for CodeRabbitConfig {
    fn default() -> Self {
        Self {
            mention_command: DEFAULT_CODERABBIT_MENTION_COMMAND.to_owned(),
            bot_login: DEFAULT_CODERABBIT_BOT_LOGIN.to_owned(),
            app_slug: DEFAULT_CODERABBIT_APP_SLUG.to_owned(),
            check_name: DEFAULT_CODERABBIT_CHECK_NAME.to_owned(),
        }
    }
}

impl CodeRabbitConfig {
    /// Validates that all fields are non-empty after trimming and contain no
    /// ASCII control characters (including NUL, CR, and LF).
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

/// Comment-only CodeRabbit remote PR adapter (`ProviderKind::CodeRabbit`,
/// `TriggerMode::Comment`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRabbitAdapter {
    name: ProviderName,
    config: CodeRabbitConfig,
}

impl CodeRabbitAdapter {
    /// Creates a validated [`CodeRabbitAdapter`].
    pub fn new(name: ProviderName, config: CodeRabbitConfig) -> Result<Self, ValidationError> {
        config.validate(&name)?;
        Ok(Self {
            name,
            config: config.normalized(),
        })
    }

    /// Creates a [`CodeRabbitAdapter`] using the canonical `04 §3.1` defaults.
    #[must_use]
    pub fn with_defaults(name: ProviderName) -> Self {
        Self {
            name,
            config: CodeRabbitConfig::default(),
        }
    }

    /// Returns the adapter's normalized configuration.
    #[must_use]
    pub const fn config(&self) -> &CodeRabbitConfig {
        &self.config
    }
}

#[async_trait]
impl PrAdapter for CodeRabbitAdapter {
    fn name(&self) -> &ProviderName {
        &self.name
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::CodeRabbit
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
                // Note (M0.3 calibration): `evidence_requirements()` sets
                // `check_name_filter: Some(config.check_name)` per `04 §3.1`.
                // If M0.3 shows CodeRabbit emits `"Review rate limited"` as a
                // distinct check-run `name` (rather than `output.title` under
                // `check_name`), `check_name_filter` must be relaxed to `None`.
                if let Some(sig) = evaluate_comment_bot_check_run(
                    run,
                    receipt,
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
            provider: pname("coderabbit"),
            provider_kind: ProviderKind::CodeRabbit,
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
            id: 1,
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
    fn config_defaults_normalization_and_validation() {
        let name = pname("coderabbit");
        let adapter = CodeRabbitAdapter::with_defaults(name.clone());
        assert_eq!(adapter.kind(), ProviderKind::CodeRabbit);
        assert_eq!(adapter.trigger_mode(), TriggerMode::Comment);
        assert_eq!(
            adapter.config().mention_command,
            DEFAULT_CODERABBIT_MENTION_COMMAND
        );
        assert_eq!(adapter.config().bot_login, DEFAULT_CODERABBIT_BOT_LOGIN);
        assert_eq!(adapter.config().app_slug, DEFAULT_CODERABBIT_APP_SLUG);
        assert_eq!(adapter.config().check_name, DEFAULT_CODERABBIT_CHECK_NAME);

        let req = adapter.evidence_requirements(&sample_receipt(utc(12, 0, 0)));
        assert_eq!(
            req,
            EvidenceRequirements {
                issue_comments: true,
                pull_reviews: true,
                check_runs: true,
                check_name_filter: Some("CodeRabbit".to_owned()),
                commit_statuses: false,
                remote_poll: false,
            }
        );

        let trimmed = CodeRabbitAdapter::new(
            name.clone(),
            CodeRabbitConfig {
                mention_command: "  @coderabbitai full review  ".to_owned(),
                bot_login: " coderabbitai[bot] ".to_owned(),
                app_slug: " coderabbitai ".to_owned(),
                check_name: " CodeRabbit ".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(
            trimmed.config().mention_command,
            "@coderabbitai full review"
        );

        for bad_cfg in [
            CodeRabbitConfig {
                mention_command: "   ".to_owned(),
                ..CodeRabbitConfig::default()
            },
            CodeRabbitConfig {
                mention_command: "@coderabbitai review\ninjected".to_owned(),
                ..CodeRabbitConfig::default()
            },
            CodeRabbitConfig {
                bot_login: String::new(),
                ..CodeRabbitConfig::default()
            },
            CodeRabbitConfig {
                app_slug: "bad\0slug".to_owned(),
                ..CodeRabbitConfig::default()
            },
            CodeRabbitConfig {
                check_name: "\t".to_owned(),
                ..CodeRabbitConfig::default()
            },
        ] {
            assert!(matches!(
                CodeRabbitAdapter::new(name.clone(), bad_cfg),
                Err(ValidationError::InvalidProviderField { .. })
            ));
        }
    }

    #[tokio::test]
    async fn trigger_maps_all_github_outcomes_and_rejects_invalid_attempt_without_http() {
        let adapter = CodeRabbitAdapter::with_defaults(pname("coderabbit"));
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

        // Invalid attempt makes zero HTTP calls.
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

        // Accepted formats mention + line-2 marker and aligns dispatched_at.
        let created_at = utc(12, 0, 5);
        let write = Arc::new(StubWriteClient::new(Ok(GhIssueComment {
            id: 555,
            body: String::new(),
            created_at,
            updated_at: created_at,
            user: None,
            performed_via_github_app: None,
        })));
        let res = adapter
            .trigger(&make_ctx(2), &runtime_with_write(Arc::clone(&write)))
            .await;
        assert_eq!(
            res,
            TriggerResult::Accepted {
                trigger_comment_id: Some(555),
                dispatched_at_override: Some(created_at),
                remote_review_id: None,
            }
        );
        let posted = write.last_body.lock().unwrap().clone().unwrap();
        assert_eq!(
            posted,
            format!(
                "@coderabbitai review\n<!-- secondchair:v1 provider=coderabbit sha={head} attempt=2 -->"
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
    fn probe_handles_passing_rate_limited_check_and_ignores_output_summary_and_line_5() {
        let adapter = CodeRabbitAdapter::with_defaults(pname("coderabbit"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);

        // Provisional/synthetic M0.3 payload: passing check run with "Review rate limited" title.
        let mut ev = empty_evidence(receipt.sha.clone(), t1);
        ev.check_runs.as_mut().unwrap().items.push(GhCheckRun {
            id: 1,
            name: "CodeRabbit".to_owned(),
            head_sha: receipt.sha.clone(),
            status: "completed".to_owned(),
            conclusion: Some("success".to_owned()),
            started_at: Some(t0),
            completed_at: Some(t1),
            output_title: Some("Review rate limited — wait 15 minutes".to_owned()),
            output_summary: Some("wait 24 hours".to_owned()),
            app: Some(GhApp {
                id: 10,
                slug: "coderabbitai".to_owned(),
            }),
        });
        assert_eq!(
            adapter.probe(&receipt, &ev),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(900)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // Check run whose `name` itself is "Review rate limited" (name != check_name).
        let mut ev_named = empty_evidence(receipt.sha.clone(), t1);
        ev_named
            .check_runs
            .as_mut()
            .unwrap()
            .items
            .push(GhCheckRun {
                id: 2,
                name: "Review rate limited".to_owned(),
                head_sha: receipt.sha.clone(),
                status: "completed".to_owned(),
                conclusion: Some("success".to_owned()),
                started_at: Some(t0),
                completed_at: Some(t1),
                output_title: Some("Review rate limited: retry in 20m".to_owned()),
                output_summary: Some("wait 24 hours".to_owned()),
                app: Some(GhApp {
                    id: 10,
                    slug: "coderabbitai".to_owned(),
                }),
            });
        assert_eq!(
            adapter.probe(&receipt, &ev_named),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(1_200)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );

        // Same `name = "Review rate limited"` from a spoofed app slug is ignored.
        let mut ev_spoof = empty_evidence(receipt.sha.clone(), t1);
        ev_spoof
            .check_runs
            .as_mut()
            .unwrap()
            .items
            .push(GhCheckRun {
                id: 3,
                name: "Review rate limited".to_owned(),
                head_sha: receipt.sha.clone(),
                status: "completed".to_owned(),
                conclusion: Some("success".to_owned()),
                started_at: Some(t0),
                completed_at: Some(t1),
                output_title: None,
                output_summary: None,
                app: Some(GhApp {
                    id: 999,
                    slug: "evil-app".to_owned(),
                }),
            });
        assert_eq!(adapter.probe(&receipt, &ev_spoof), ProbeVerdict::Waiting);

        // Echoed rate-limit text in output_summary (not header) stays Succeeded.
        let mut ev_echo = empty_evidence(receipt.sha.clone(), t1);
        ev_echo.check_runs.as_mut().unwrap().items.push(GhCheckRun {
            id: 4,
            name: "CodeRabbit".to_owned(),
            head_sha: receipt.sha.clone(),
            status: "completed".to_owned(),
            conclusion: Some("success".to_owned()),
            started_at: Some(t0),
            completed_at: Some(t1),
            output_title: Some("Review completed".to_owned()),
            output_summary: Some("Review rate limited — wait 24 hours".to_owned()),
            app: Some(GhApp {
                id: 10,
                slug: "coderabbitai".to_owned(),
            }),
        });
        // And echoed rate-limit text on line 5 of a bot comment is ignored.
        ev_echo
            .issue_comments
            .as_mut()
            .unwrap()
            .items
            .push(GhIssueComment {
                id: 200,
                body: "Walkthrough\n\nline 3\nline 4\nReview rate limited — wait 24 hours"
                    .to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor("coderabbitai[bot]")),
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
    fn probe_maps_check_run_states_comments_and_reviews() {
        let adapter = CodeRabbitAdapter::with_defaults(pname("coderabbit"));
        let t0 = utc(12, 0, 0);
        let t1 = utc(12, 0, 10);
        let receipt = sample_receipt(t0);
        let app = Some(GhApp {
            id: 10,
            slug: "coderabbitai".to_owned(),
        });

        let make_run = |status: &str, conclusion: Option<&str>, title: Option<&str>| GhCheckRun {
            id: 10,
            name: "CodeRabbit".to_owned(),
            head_sha: receipt.sha.clone(),
            status: status.to_owned(),
            conclusion: conclusion.map(str::to_owned),
            started_at: Some(t0),
            completed_at: (status == "completed").then_some(t1),
            output_title: title.map(str::to_owned),
            output_summary: None,
            app: app.clone(),
        };

        let check_cases = [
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
                make_run("completed", Some("skipped"), Some("Unexpected reason")),
                ProbeVerdict::Waiting,
            ),
            (
                make_run("completed", Some("cancelled"), None),
                ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                    reason: "check_run_cancelled".to_owned(),
                }),
            ),
            (
                make_run("completed", Some("failure"), Some("Internal error")),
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
        ];

        for (run, expected) in check_cases {
            let mut ev = empty_evidence(receipt.sha.clone(), t1);
            ev.check_runs.as_mut().unwrap().items.push(run.clone());
            assert_eq!(adapter.probe(&receipt, &ev), expected, "run={run:?}");
        }

        // Failure check run without quota text + companion PR review -> Succeeded.
        let mut ev_rev = empty_evidence(receipt.sha.clone(), t1);
        ev_rev.check_runs.as_mut().unwrap().items.push(make_run(
            "completed",
            Some("failure"),
            None,
        ));
        ev_rev.reviews.as_mut().unwrap().items.push(GhPullReview {
            id: 50,
            user: Some(bot_actor("coderabbitai[bot]")),
            state: "COMMENTED".to_owned(),
            body: "LGTM".to_owned(),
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

        // PENDING review, missing commit_id, and mismatched commit_id are ignored.
        let mut ev_bad_rev = empty_evidence(receipt.sha.clone(), t1);
        ev_bad_rev.reviews.as_mut().unwrap().items.extend([
            GhPullReview {
                id: 51,
                user: Some(bot_actor("coderabbitai[bot]")),
                state: "PENDING".to_owned(),
                body: String::new(),
                commit_id: Some(receipt.sha.clone()),
                submitted_at: Some(t1),
            },
            GhPullReview {
                id: 52,
                user: Some(bot_actor("coderabbitai[bot]")),
                state: "COMMENTED".to_owned(),
                body: String::new(),
                commit_id: None,
                submitted_at: Some(t1),
            },
            GhPullReview {
                id: 53,
                user: Some(bot_actor("coderabbitai[bot]")),
                state: "COMMENTED".to_owned(),
                body: String::new(),
                commit_id: Some(sha('f')),
                submitted_at: Some(t1),
            },
        ]);
        assert_eq!(adapter.probe(&receipt, &ev_bad_rev), ProbeVerdict::Waiting);

        // Exact-second tie: rate-limit comment on line 1 beats Succeeded check run.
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
                body: "\n\nRate limit exceeded. Please wait 12 minutes.\nDetails".to_owned(),
                created_at: t1,
                updated_at: t1,
                user: Some(bot_actor("coderabbitai[bot]")),
                performed_via_github_app: None,
            });
        assert_eq!(
            adapter.probe(&receipt, &ev_tie),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(720)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            })
        );
    }
}
