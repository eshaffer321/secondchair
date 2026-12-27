//! Integration tests for Slice 1B.4:
//! - `greptile` REST API v1 adapter (`src/pr/greptile.rs`) using `wiremock`
//! - Provisional/synthetic payloads (M0.3 empirical calibration remains `UNVERIFIED` in `05 §3`)
//! - End-to-end `dispatch_pr` / `reconcile_pr` settlement (`billableCredits`, `headCommitKey`
//!   mismatch, `DeferredPollIncomplete`, `BillingCycle` breaker on `403`, CodeRabbit → Greptile
//!   cascade) and sentinel API key redaction across errors, reports, state, and `tracing` logs.

use std::collections::BTreeMap;
use std::io;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use serde_json::{Value, json};
use wiremock::matchers::{body_json, header, method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use secondchair::clock::Clock;
use secondchair::env::EnvLookup;
use secondchair::error::{EngineError, ValidationError, exit_code};
use secondchair::github::client::{
    GITHUB_USER_AGENT, GitHubClientConfig, GitHubReadHttpClient, GitHubWriteHttpClient,
    build_http_client, parse_base_url,
};
use secondchair::pr::coderabbit::CodeRabbitAdapter;
use secondchair::pr::compact::CompactionConfig;
use secondchair::pr::dispatch::{DispatchOptions, dispatch_pr};
use secondchair::pr::github_var::{DEFAULT_STATE_VARIABLE_NAME, GithubActionsVarStore};
use secondchair::pr::greptile::{
    DEFAULT_GREPTILE_API_BASE_URL, DEFAULT_GREPTILE_API_KEY_ENV, DEFAULT_GREPTILE_APP_SLUG,
    DEFAULT_GREPTILE_BOT_LOGIN, GreptileAdapter, GreptileConfig, GreptileTier,
};
use secondchair::pr::reconcile::{ReconcileOptions, reconcile_pr};
use secondchair::pr::state::{
    AttemptLedgerEntry, PendingReceipt, PrProviderState, PrState, format_attempt_id,
};
use secondchair::pr::transitions::ProviderPolicy;
use secondchair::pr::{
    AttemptDisposition, ConfiguredPrProvider, DispatchReport, EvidenceRequirements, PrAdapter,
    PrDispatchContext, PrDispatchTriggerConfig, PrEngineConfig, PrEngineRoutingConfig, PrEvidence,
    PrRuntime, ProbeVerdict, ReconcileOutcome, ReconcileSettlement, RemotePollPayload,
    RemotePollState, TriggerResult,
};
use secondchair::quota::QuotaLimits;
use secondchair::types::{
    AttemptStatus, BreakerScope, CommitSha, LimitScope, PrNumber, ProviderKind, ProviderName,
    RepoSlug, ResetDay, TriggerMode,
};

const READ_TOKEN: &str = "ghs_sentinel_read_token_1b4_a1b2c3d4";
const WRITE_TOKEN: &str = "github_pat_sentinel_write_token_1b4_e5f6a7b8";
const GREPTILE_KEY: &str = "gtp_sentinel_api_key_1b4_99887766";
const REPO_ID: u64 = 123_456_789;

// --- Deterministic test harness ---

#[derive(Clone)]
struct StepClock(Arc<Mutex<DateTime<Utc>>>);

impl StepClock {
    fn new(now: DateTime<Utc>) -> Self {
        Self(Arc::new(Mutex::new(now)))
    }

    fn advance_secs(&self, secs: i64) {
        *self.0.lock().unwrap() += TimeDelta::seconds(secs);
    }
}

impl Clock for StepClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap()
    }
}

struct TestEnv(BTreeMap<String, String>);

impl TestEnv {
    fn empty() -> Self {
        Self(BTreeMap::new())
    }

    fn with_greptile(value: &str) -> Self {
        let mut map = BTreeMap::new();
        map.insert(DEFAULT_GREPTILE_API_KEY_ENV.to_owned(), value.to_owned());
        Self(map)
    }

    fn from_pair(key: &str, value: &str) -> Self {
        let mut map = BTreeMap::new();
        map.insert(key.to_owned(), value.to_owned());
        Self(map)
    }
}

impl EnvLookup for TestEnv {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key).cloned()
    }

    fn vars_with_prefix(&self, prefix: &str) -> BTreeMap<String, String> {
        self.0
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

#[derive(Clone, Default)]
struct SharedLogBuffer(Arc<Mutex<Vec<u8>>>);

impl SharedLogBuffer {
    fn contents(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

struct SharedLogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for SharedLogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuffer {
    type Writer = SharedLogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SharedLogWriter(Arc::clone(&self.0))
    }
}

#[derive(Clone)]
struct VarBackend {
    value: Arc<Mutex<Option<String>>>,
}

impl VarBackend {
    fn new(initial: Option<&PrState>) -> Self {
        Self {
            value: Arc::new(Mutex::new(initial.map(|s| s.to_json_string().unwrap()))),
        }
    }

    fn state(&self) -> Option<PrState> {
        self.value
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| PrState::from_json_str(s).unwrap())
    }

    fn raw_json(&self) -> Option<String> {
        self.value.lock().unwrap().clone()
    }

    async fn mount(&self, server: &MockServer) {
        let get_val = Arc::clone(&self.value);
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/secondchair/actions/variables/{DEFAULT_STATE_VARIABLE_NAME}"
            )))
            .respond_with(
                move |_req: &Request| match get_val.lock().unwrap().as_ref() {
                    Some(val) => ResponseTemplate::new(200).set_body_json(json!({
                        "name": DEFAULT_STATE_VARIABLE_NAME,
                        "value": val,
                    })),
                    None => {
                        ResponseTemplate::new(404).set_body_json(json!({"message": "Not Found"}))
                    }
                },
            )
            .mount(server)
            .await;

        let post_val = Arc::clone(&self.value);
        Mock::given(method("POST"))
            .and(path("/repos/acme/secondchair/actions/variables"))
            .respond_with(move |req: &Request| {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let val = body["value"].as_str().unwrap().to_owned();
                let mut guard = post_val.lock().unwrap();
                if guard.is_some() {
                    return ResponseTemplate::new(409);
                }
                *guard = Some(val);
                ResponseTemplate::new(201)
            })
            .mount(server)
            .await;

        let patch_val = Arc::clone(&self.value);
        Mock::given(method("PATCH"))
            .and(path(format!(
                "/repos/acme/secondchair/actions/variables/{DEFAULT_STATE_VARIABLE_NAME}"
            )))
            .respond_with(move |req: &Request| {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let val = body["value"].as_str().unwrap().to_owned();
                let mut guard = patch_val.lock().unwrap();
                if guard.is_none() {
                    return ResponseTemplate::new(404);
                }
                *guard = Some(val);
                ResponseTemplate::new(204)
            })
            .mount(server)
            .await;
    }
}

fn utc(h: u32, m: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 18, h, m, s).unwrap()
}

fn repo() -> RepoSlug {
    "acme/secondchair".parse().unwrap()
}

fn pr(n: u64) -> PrNumber {
    PrNumber::try_from(n).unwrap()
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

fn dispatch_ctx(pr_number: u64, head: &CommitSha) -> PrDispatchContext {
    let num = pr(pr_number);
    PrDispatchContext {
        repo: repo(),
        repository_id: REPO_ID,
        pr_number: num,
        head_sha: head.clone(),
        pr_author: "octocat".to_owned(),
        attempt: 1,
        attempt_id: format_attempt_id(num, head, 1),
    }
}

fn build_harness(
    github_uri: &str,
    clock: &StepClock,
    env: TestEnv,
) -> (PrRuntime, GithubActionsVarStore) {
    let gh_cfg = GitHubClientConfig::with_insecure_loopback_url_for_tests(github_uri)
        .timeouts(Duration::from_secs(2), Duration::from_secs(2))
        .clock(Arc::new(clock.clone()))
        .validate()
        .unwrap();
    let read = Arc::new(GitHubReadHttpClient::new(&gh_cfg, READ_TOKEN).unwrap());
    let write = Arc::new(GitHubWriteHttpClient::new(&gh_cfg, WRITE_TOKEN).unwrap());
    let store = GithubActionsVarStore::with_clock(
        Arc::clone(&write) as _,
        repo(),
        DEFAULT_STATE_VARIABLE_NAME,
        Arc::new(clock.clone()),
    )
    .unwrap();
    let rt = PrRuntime {
        github_read: read,
        github_write: write,
        http: build_http_client(Duration::from_secs(2), Duration::from_secs(2)).unwrap(),
        env: Arc::new(env),
    };
    (rt, store)
}

fn greptile_policy(
    name: &str,
    monthly_cap: Option<u32>,
    credits_per_dispatch: u32,
) -> ProviderPolicy {
    ProviderPolicy {
        name: pname(name),
        kind: ProviderKind::Greptile,
        trigger_mode: TriggerMode::Api,
        enabled: true,
        breaker_scope: BreakerScope::Provider,
        cooldown_minutes_fallback: 60,
        timeout_seconds: Some(300),
        limits: QuotaLimits {
            hourly_cap: None,
            rolling_7d_cap: None,
            monthly_cap: monthly_cap.map(|c| NonZeroU32::new(c).unwrap()),
            reset_day: ResetDay::new(1).unwrap(),
            credits_per_dispatch: NonZeroU32::new(credits_per_dispatch).unwrap(),
        },
    }
}

fn coderabbit_policy(name: &str) -> ProviderPolicy {
    ProviderPolicy {
        name: pname(name),
        kind: ProviderKind::CodeRabbit,
        trigger_mode: TriggerMode::Comment,
        enabled: true,
        breaker_scope: BreakerScope::ProviderAuthor,
        cooldown_minutes_fallback: 60,
        timeout_seconds: Some(300),
        limits: QuotaLimits::default(),
    }
}

fn greptile_adapter_for(
    uri: &str,
    repository_id: Option<&str>,
    post_comments: bool,
    tier: Option<GreptileTier>,
    clock: &StepClock,
) -> Arc<GreptileAdapter> {
    let mut cfg = GreptileConfig::with_insecure_loopback_url_for_tests(uri);
    cfg.repository_id = repository_id.map(str::to_owned);
    cfg.post_comments = post_comments;
    cfg.tier = tier;
    Arc::new(GreptileAdapter::with_clock(pname("greptile"), cfg, Arc::new(clock.clone())).unwrap())
}

async fn mount_open_pr(server: &MockServer, number: u64, head: &CommitSha) {
    Mock::given(method("GET"))
        .and(path(format!("/repos/acme/secondchair/pulls/{number}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": number,
            "state": "open",
            "merged": false,
            "draft": false,
            "user": {"id": 7, "login": "octocat", "type": "User"},
            "labels": [],
            "head": {"sha": head.as_str(), "repo": {"id": REPO_ID}},
            "base": {"ref": "main", "repo": {"id": REPO_ID}}
        })))
        .mount(server)
        .await;
}

async fn mount_empty_marker_recovery(server: &MockServer, number: u64) {
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 42,
            "login": "pat-bot",
            "type": "User"
        })))
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/issues/{number}/comments"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(server)
        .await;
}

fn make_pending_greptile_state(
    pr_number: u64,
    head: &CommitSha,
    dispatched_at: DateTime<Utc>,
    remote_review_id: Option<&str>,
    window_start: Option<DateTime<Utc>>,
    charged_credits: u32,
) -> PrState {
    let num = pr(pr_number);
    let mut state = PrState::empty_for_repo(REPO_ID, dispatched_at);
    state.revision = 1;
    state.providers.insert(
        pname("greptile"),
        PrProviderState {
            dispatch_timestamps: vec![dispatched_at],
            monthly_window_start: window_start,
            monthly_count: charged_credits,
            last_dispatched_at: Some(dispatched_at),
            ..PrProviderState::default()
        },
    );
    state.pending_dispatches.insert(
        num,
        PendingReceipt {
            attempt_id: format_attempt_id(num, head, 1),
            pr_number: num,
            sha: head.clone(),
            provider: pname("greptile"),
            provider_kind: ProviderKind::Greptile,
            trigger_mode: TriggerMode::Api,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "octocat".to_owned(),
            dispatched_at,
            first_in_progress_at: None,
            trigger_comment_id: None,
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: remote_review_id.map(str::to_owned),
            charged_window_start: window_start,
            charged_credits,
            reservation_settled: false,
        },
    );
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: num,
        sha: head.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("greptile")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: dispatched_at,
    });
    state
}

/// Loopback port `0` is reserved and cannot be bound as a listening destination,
/// guaranteeing a deterministic pre-connect failure without a bind-and-drop race.
const UNREACHABLE_LOOPBACK_URI: &str = "http://127.0.0.1:0";

// --- Test 1: Config defaults, validation, and Debug redaction ---

#[test]
fn test_01_config_defaults_validation_and_debug_redaction() {
    let defaults = GreptileConfig::default();
    assert_eq!(defaults.api_base_url, DEFAULT_GREPTILE_API_BASE_URL);
    assert_eq!(defaults.api_key_env, DEFAULT_GREPTILE_API_KEY_ENV);
    assert_eq!(defaults.repository_id, None);
    assert!(defaults.post_comments);
    assert_eq!(defaults.tier, None);
    assert_eq!(defaults.bot_login, DEFAULT_GREPTILE_BOT_LOGIN);
    assert_eq!(defaults.app_slug, DEFAULT_GREPTILE_APP_SLUG);

    // Production `parse_base_url` rejects `http://` even on loopback.
    assert!(parse_base_url("http://127.0.0.1:8080").is_err());
    assert!(parse_base_url("http://api.greptile.com").is_err());
    assert!(parse_base_url("https://api.greptile.com").is_ok());

    let name = pname("greptile");
    let sentinel = "gtp_config_sentinel_1b4";
    for bad_url in [
        "http://127.0.0.1:8080".to_owned(),
        format!("https://user:{sentinel}@api.greptile.com"),
        format!("user:{sentinel}@api.greptile.com"),
        format!("https:{sentinel}"),
        format!("mailto:{sentinel}@example.com"),
        format!("https://api.greptile.com?secret={sentinel}"),
        format!("https://api.greptile.com#{sentinel}"),
    ] {
        let cfg = GreptileConfig::with_api_base_url(bad_url.clone());
        assert!(!format!("{cfg:?}").contains(sentinel));
        let gh_cfg = GitHubClientConfig::with_base_url(bad_url);
        assert!(!format!("{gh_cfg:?}").contains(sentinel));
        let err = cfg.validate(&name).unwrap_err();
        assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION);
        assert!(!format!("{err} | {err:?}").contains(sentinel));
    }

    let mut bad_env = GreptileConfig::default();
    bad_env.api_key_env = format!("gtp-pasted-{sentinel}");
    assert!(!format!("{bad_env:?}").contains(sentinel));
    let err = bad_env.validate(&name).unwrap_err();
    assert!(matches!(err, ValidationError::InvalidEnvVarName { .. }));
    assert!(!format!("{err} | {err:?}").contains(sentinel));

    let mut bad_repo = GreptileConfig::default();
    bad_repo.repository_id = Some("repo\r\ninjected".to_owned());
    assert!(matches!(
        bad_repo.validate(&name),
        Err(ValidationError::InvalidProviderField {
            field: "repository_id",
            ..
        })
    ));

    let mut empty_repo = GreptileConfig::default();
    empty_repo.repository_id = Some("   ".to_owned());
    assert!(matches!(
        empty_repo.validate(&name),
        Err(ValidationError::InvalidProviderField {
            field: "repository_id",
            ..
        })
    ));
}

// --- Test 2: evidence_requirements & zero GitHub list calls during reconcile_pr ---

#[tokio::test]
async fn test_02_reconcile_pr_makes_zero_github_list_calls() {
    let gh_server = MockServer::start().await;
    let greptile_server = MockServer::start().await;
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(utc(12, 1, 0));
    let head = sha('a');

    let initial = make_pending_greptile_state(10, &head, t0, Some("rev-10"), None, 0);
    let vars = VarBackend::new(Some(&initial));
    vars.mount(&gh_server).await;
    mount_open_pr(&gh_server, 10, &head).await;

    // Even if a comment thread would be heavily paginated/truncated (600 comments),
    // none of the 4 GitHub list endpoints may be called.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/10/comments"))
        .respond_with(ResponseTemplate::new(200).insert_header(
            "link",
            format!(
                "<{}/repos/acme/secondchair/issues/10/comments?page=6>; rel=\"last\"",
                gh_server.uri()
            ),
        ))
        .expect(0)
        .mount(&gh_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/10/reviews"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&gh_server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&gh_server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/statuses"
        )))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&gh_server)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-10"))
        .and(header("authorization", format!("Bearer {GREPTILE_KEY}")))
        .and(header("accept", "application/json"))
        .and(header("user-agent", GITHUB_USER_AGENT))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "COMPLETED",
            "headCommitKey": head.as_str(),
            "billableCredits": 1,
            "tier": "base"
        })))
        .expect(1)
        .mount(&greptile_server)
        .await;

    let adapter = greptile_adapter_for(&greptile_server.uri(), Some("repo-1"), true, None, &clock);
    assert_eq!(
        adapter.evidence_requirements(&initial.pending_dispatches[&pr(10)]),
        EvidenceRequirements {
            issue_comments: false,
            pull_reviews: false,
            check_runs: false,
            check_name_filter: None,
            commit_statuses: false,
            remote_poll: true,
        }
    );

    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![ConfiguredPrProvider::new(greptile_policy("greptile", None, 1), adapter).unwrap()],
    )
    .unwrap();
    let (rt, store) = build_harness(
        &gh_server.uri(),
        &clock,
        TestEnv::with_greptile(GREPTILE_KEY),
    );

    let outcome = reconcile_pr(
        &repo(),
        pr(10),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        outcome.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Succeeded {
                ref evidence,
                billable_credits: Some(1),
            },
            ..
        } if evidence == "remote_review_completed"
    ));
    assert!(outcome.cascade.is_none());
}

// --- Test 3: trigger with missing/empty/invalid api_key_env makes 0 HTTP calls ---

#[tokio::test]
async fn test_03_trigger_missing_or_invalid_api_key_makes_zero_http_calls() {
    let server = MockServer::start().await;
    let clock = StepClock::new(utc(12, 0, 0));
    let head = sha('b');
    let adapter = greptile_adapter_for(&server.uri(), None, true, None, &clock);

    for env in [
        TestEnv::empty(),
        TestEnv::with_greptile(""),
        TestEnv::with_greptile("   \t  "),
        TestEnv::with_greptile("tok\n"),
        TestEnv::with_greptile("tok\r\n"),
        TestEnv::with_greptile("tok\0nul"),
        TestEnv::with_greptile("token\u{000B}"),
        TestEnv::with_greptile("\u{000C}token"),
        TestEnv::with_greptile("token\u{0085}"),
        TestEnv::with_greptile("token\u{00A0}"),
    ] {
        let (rt, _) = build_harness(&server.uri(), &clock, env);
        let res = adapter.trigger(&dispatch_ctx(11, &head), &rt).await;
        assert_eq!(
            res,
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "missing_secret_env".to_owned(),
                billing_inactive: false,
            })
        );
    }

    assert!(server.received_requests().await.unwrap().is_empty());
}

// --- Test 4: trigger repositoryId lookup (bare array, wrapper, skip, 0/ambiguous, GET errors) ---

#[tokio::test]
async fn test_04_trigger_repository_lookup_and_get_error_mapping() {
    let clock = StepClock::new(utc(12, 0, 0));
    let head = sha('c');

    // 4a. Resolves from bare JSON array, then POSTs with resolved ID.
    let srv_arr = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/repositories"))
        .and(query_param("remoteUrl", "github.com/acme/secondchair"))
        .and(header("authorization", format!("Bearer {GREPTILE_KEY}")))
        .and(header("accept", "application/json"))
        .and(header("user-agent", GITHUB_USER_AGENT))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"id": "repo-other", "remoteUrl": "github.com/acme/other"},
            {"id": "repo-arr-1", "remoteUrl": "https://github.com/acme/secondchair.git"}
        ])))
        .expect(1)
        .mount(&srv_arr)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .and(body_json(json!({
            "repositoryId": "repo-arr-1",
            "changeType": "MERGE_REQUEST",
            "mergeRequestKey": "20",
            "post": true
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "rev-arr"})))
        .expect(1)
        .mount(&srv_arr)
        .await;
    let adapter_arr = greptile_adapter_for(&srv_arr.uri(), None, true, None, &clock);
    let (rt_arr, _) = build_harness(&srv_arr.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    assert_eq!(
        adapter_arr.trigger(&dispatch_ctx(20, &head), &rt_arr).await,
        TriggerResult::Accepted {
            trigger_comment_id: None,
            dispatched_at_override: None,
            remote_review_id: Some("rev-arr".to_owned()),
        }
    );

    // 4b. Resolves from provisional `{"repositories": [...]}` wrapper.
    let srv_wrap = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/repositories"))
        .and(query_param("remoteUrl", "github.com/acme/secondchair"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "repositories": [{"id": "repo-wrap-1"}]
        })))
        .expect(1)
        .mount(&srv_wrap)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .and(body_json(json!({
            "repositoryId": "repo-wrap-1",
            "changeType": "MERGE_REQUEST",
            "mergeRequestKey": "21",
            "post": true
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "rev-wrap"})))
        .expect(1)
        .mount(&srv_wrap)
        .await;
    let adapter_wrap = greptile_adapter_for(&srv_wrap.uri(), None, true, None, &clock);
    let (rt_wrap, _) = build_harness(
        &srv_wrap.uri(),
        &clock,
        TestEnv::with_greptile(GREPTILE_KEY),
    );
    assert!(matches!(
        adapter_wrap
            .trigger(&dispatch_ctx(21, &head), &rt_wrap)
            .await,
        TriggerResult::Accepted {
            remote_review_id: Some(ref id),
            ..
        } if id == "rev-wrap"
    ));

    // 4c. Skips GET /v1/repositories when `repository_id` is configured.
    let srv_skip = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/repositories"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&srv_skip)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .and(body_json(json!({
            "repositoryId": "repo-explicit",
            "changeType": "MERGE_REQUEST",
            "mergeRequestKey": "22",
            "post": true
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "rev-explicit"})))
        .expect(1)
        .mount(&srv_skip)
        .await;
    let adapter_skip =
        greptile_adapter_for(&srv_skip.uri(), Some("repo-explicit"), true, None, &clock);
    let (rt_skip, _) = build_harness(
        &srv_skip.uri(),
        &clock,
        TestEnv::with_greptile(GREPTILE_KEY),
    );
    assert!(matches!(
        adapter_skip
            .trigger(&dispatch_ctx(22, &head), &rt_skip)
            .await,
        TriggerResult::Accepted { .. }
    ));

    // 4d. 0 matches and ambiguous multiple matches -> Rejected(ConfigError), 0 POSTs.
    for body in [
        json!([]),
        json!({"repositories": []}),
        json!([{"id": "r1"}, {"id": "r2"}]),
        json!([{"id": "r1", "remoteUrl": "github.com/acme/other"}]),
    ] {
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/repositories"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .expect(1)
            .mount(&srv)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&srv)
            .await;
        let adapter = greptile_adapter_for(&srv.uri(), None, true, None, &clock);
        let (rt, _) = build_harness(&srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
        assert_eq!(
            adapter.trigger(&dispatch_ctx(23, &head), &rt).await,
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "config_error".to_owned(),
                billing_inactive: false,
            })
        );
    }

    // 4e. GET 5xx, 401, 403 (billing), 429, 302 -> Rejected (never Ambiguous because POST not sent).
    let get_status_cases = [
        (
            ResponseTemplate::new(503),
            AttemptDisposition::TransientFailure {
                reason: "transient_failure".to_owned(),
            },
        ),
        (
            ResponseTemplate::new(401),
            AttemptDisposition::ConfigError {
                reason: "auth_rejected".to_owned(),
                billing_inactive: false,
            },
        ),
        (
            ResponseTemplate::new(403).set_body_json(json!({"code": "SUBSCRIPTION_INACTIVE"})),
            AttemptDisposition::ConfigError {
                reason: "SUBSCRIPTION_INACTIVE".to_owned(),
                billing_inactive: true,
            },
        ),
        (
            ResponseTemplate::new(429).insert_header("retry-after", "45"),
            AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(45)),
                scope: LimitScope::RollingWindow,
                reason: "rate_limited".to_owned(),
            },
        ),
        (
            ResponseTemplate::new(302).insert_header("location", "/redirected"),
            AttemptDisposition::ConfigError {
                reason: "config_error".to_owned(),
                billing_inactive: false,
            },
        ),
        (
            // Positional JSON array for repository entries must be rejected.
            ResponseTemplate::new(200).set_body_string(r#"[["repo-1"]]"#),
            AttemptDisposition::TransientFailure {
                reason: "transient_failure".to_owned(),
            },
        ),
        (
            ResponseTemplate::new(200).set_body_string(r#"{"repositories": [["repo-1"]]}"#),
            AttemptDisposition::TransientFailure {
                reason: "transient_failure".to_owned(),
            },
        ),
    ];
    for (resp, expected) in get_status_cases {
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/repositories"))
            .respond_with(resp)
            .expect(1)
            .mount(&srv)
            .await;
        Mock::given(path("/redirected"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{"id": "repo-x"}])))
            .expect(0)
            .mount(&srv)
            .await;
        let adapter = greptile_adapter_for(&srv.uri(), None, true, None, &clock);
        let (rt, _) = build_harness(&srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
        assert_eq!(
            adapter.trigger(&dispatch_ctx(24, &head), &rt).await,
            TriggerResult::Rejected(expected)
        );
    }

    // 4f. GET timeout -> Rejected(TransientFailure), NOT Ambiguous.
    let srv_timeout = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/repositories"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(400)))
        .expect(1)
        .mount(&srv_timeout)
        .await;
    let adapter_to = greptile_adapter_for(&srv_timeout.uri(), None, true, None, &clock);
    let (mut rt_to, _) = build_harness(
        &srv_timeout.uri(),
        &clock,
        TestEnv::with_greptile(GREPTILE_KEY),
    );
    rt_to.http = build_http_client(Duration::from_millis(120), Duration::from_millis(120)).unwrap();
    assert_eq!(
        adapter_to.trigger(&dispatch_ctx(25, &head), &rt_to).await,
        TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "transient_failure".to_owned(),
        })
    );

    // 4g. GET pre-connect error -> Rejected(TransientFailure { reason: "connect_error" }).
    let adapter_dead = greptile_adapter_for(UNREACHABLE_LOOPBACK_URI, None, true, None, &clock);
    let (rt_dead, _) = build_harness(
        UNREACHABLE_LOOPBACK_URI,
        &clock,
        TestEnv::with_greptile(GREPTILE_KEY),
    );
    assert_eq!(
        adapter_dead
            .trigger(&dispatch_ctx(26, &head), &rt_dead)
            .await,
        TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "connect_error".to_owned(),
        })
    );
}

// --- Test 5: trigger POST /v1/code-reviews body, tiers, statuses, Retry-After, redirects, transport ---

#[tokio::test]
async fn test_05_trigger_post_code_reviews_matrix() {
    let clock = StepClock::new(utc(12, 0, 0));
    let head = sha('d');

    // 5a. Exact JSON body with `post: false` and `tier: Some(...)` (and omitted when `None`).
    for (post, tier, expected_body) in [
        (
            false,
            Some(GreptileTier::Apex),
            json!({
                "repositoryId": "repo-1",
                "changeType": "MERGE_REQUEST",
                "mergeRequestKey": "30",
                "post": false,
                "tier": "APEX"
            }),
        ),
        (
            true,
            Some(GreptileTier::Plus),
            json!({
                "repositoryId": "repo-1",
                "changeType": "MERGE_REQUEST",
                "mergeRequestKey": "30",
                "post": true,
                "tier": "PLUS"
            }),
        ),
        (
            true,
            None,
            json!({
                "repositoryId": "repo-1",
                "changeType": "MERGE_REQUEST",
                "mergeRequestKey": "30",
                "post": true
            }),
        ),
    ] {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .and(header("authorization", format!("Bearer {GREPTILE_KEY}")))
            .and(header("accept", "application/json"))
            .and(header("user-agent", GITHUB_USER_AGENT))
            .and(body_json(expected_body))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "rev-30"})))
            .expect(1)
            .mount(&srv)
            .await;
        let adapter = greptile_adapter_for(&srv.uri(), Some("repo-1"), post, tier, &clock);
        let (rt, _) = build_harness(&srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
        assert_eq!(
            adapter.trigger(&dispatch_ctx(30, &head), &rt).await,
            TriggerResult::Accepted {
                trigger_comment_id: None,
                dispatched_at_override: None,
                remote_review_id: Some("rev-30".to_owned()),
            }
        );
    }

    // 5b. 2xx with missing/invalid/dot-segment id or malformed JSON -> Ambiguous (no cascade).
    for resp in [
        ResponseTemplate::new(200).set_body_json(json!({})),
        ResponseTemplate::new(201).set_body_json(json!({"id": ""})),
        ResponseTemplate::new(201).set_body_json(json!({"id": "has space"})),
        ResponseTemplate::new(201).set_body_json(json!({"id": ".."})),
        ResponseTemplate::new(201).set_body_json(json!({"id": "x".repeat(161)})),
        // Positional JSON array must not deserialize as `{"id": "rev-1"}`.
        ResponseTemplate::new(201).set_body_string(r#"["rev-1"]"#),
        // Echoing the bearer token as the review ID must be rejected.
        ResponseTemplate::new(201).set_body_json(json!({"id": GREPTILE_KEY})),
        ResponseTemplate::new(201).set_body_json(json!({"id": format!("rev-{GREPTILE_KEY}")})),
        ResponseTemplate::new(200).set_body_string("not json"),
    ] {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(resp)
            .expect(1)
            .mount(&srv)
            .await;
        let adapter = greptile_adapter_for(&srv.uri(), Some("repo-1"), true, None, &clock);
        let (rt, _) = build_harness(&srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
        assert_eq!(
            adapter.trigger(&dispatch_ctx(31, &head), &rt).await,
            TriggerResult::Ambiguous {
                reason: "transient_failure".to_owned(),
            }
        );
    }

    // 5c. 5xx never auto-retried (.expect(1)) -> Ambiguous; 429 delta & HTTP-date; 401; 402; 3xx.
    let status_cases = [
        (
            ResponseTemplate::new(500),
            TriggerResult::Ambiguous {
                reason: "transient_failure".to_owned(),
            },
        ),
        (
            ResponseTemplate::new(502),
            TriggerResult::Ambiguous {
                reason: "transient_failure".to_owned(),
            },
        ),
        (
            ResponseTemplate::new(429).insert_header("retry-after", "120"),
            TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(120)),
                scope: LimitScope::RollingWindow,
                reason: "rate_limited".to_owned(),
            }),
        ),
        (
            // Clock is Fri, 18 Dec 2026 12:00:00 GMT -> +90s.
            ResponseTemplate::new(429)
                .insert_header("retry-after", "Fri, 18 Dec 2026 12:01:30 GMT"),
            TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(90)),
                scope: LimitScope::RollingWindow,
                reason: "rate_limited".to_owned(),
            }),
        ),
        (
            ResponseTemplate::new(429),
            TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
                retry_after: None,
                scope: LimitScope::RollingWindow,
                reason: "rate_limited".to_owned(),
            }),
        ),
        (
            ResponseTemplate::new(401),
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "auth_rejected".to_owned(),
                billing_inactive: false,
            }),
        ),
        (
            // 402 must NOT be treated as a billing signal until proven in a fixture.
            ResponseTemplate::new(402),
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "config_error".to_owned(),
                billing_inactive: false,
            }),
        ),
        (
            ResponseTemplate::new(422),
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "config_error".to_owned(),
                billing_inactive: false,
            }),
        ),
        (
            ResponseTemplate::new(307).insert_header("location", "/redirected"),
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: "config_error".to_owned(),
                billing_inactive: false,
            }),
        ),
    ];
    for (resp, expected) in status_cases {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(resp)
            .expect(1)
            .mount(&srv)
            .await;
        Mock::given(path("/redirected"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&srv)
            .await;
        let adapter = greptile_adapter_for(&srv.uri(), Some("repo-1"), true, None, &clock);
        let (rt, _) = build_harness(&srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
        assert_eq!(
            adapter.trigger(&dispatch_ctx(32, &head), &rt).await,
            expected
        );
    }

    // 5d. POST timeout never auto-retried -> Ambiguous.
    let srv_to = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(201).set_delay(Duration::from_millis(400)))
        .expect(1)
        .mount(&srv_to)
        .await;
    let adapter_to = greptile_adapter_for(&srv_to.uri(), Some("repo-1"), true, None, &clock);
    let (mut rt_to, _) = build_harness(&srv_to.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    rt_to.http = build_http_client(Duration::from_millis(120), Duration::from_millis(120)).unwrap();
    assert_eq!(
        adapter_to.trigger(&dispatch_ctx(33, &head), &rt_to).await,
        TriggerResult::Ambiguous {
            reason: "transient_failure".to_owned(),
        }
    );

    // 5e. Cross-origin redirect target receives 0 requests, and even if a caller
    // supplies a redirect-following client, a same-origin 307 POST is NOT accepted.
    let srv_src = MockServer::start().await;
    let srv_dst = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(
            ResponseTemplate::new(307)
                .insert_header("location", format!("{}/steal", srv_dst.uri())),
        )
        .expect(1)
        .mount(&srv_src)
        .await;
    Mock::given(path("/steal"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "stolen"})))
        .expect(0)
        .mount(&srv_dst)
        .await;
    let adapter_src = greptile_adapter_for(&srv_src.uri(), Some("repo-1"), true, None, &clock);
    let (rt_src, _) = build_harness(&srv_src.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    assert_eq!(
        adapter_src.trigger(&dispatch_ctx(35, &head), &rt_src).await,
        TriggerResult::Rejected(AttemptDisposition::ConfigError {
            reason: "config_error".to_owned(),
            billing_inactive: false,
        })
    );

    let srv_follow = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", "/moved"))
        .expect(1)
        .mount(&srv_follow)
        .await;
    Mock::given(method("POST"))
        .and(path("/moved"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "rev-moved"})))
        .expect(1)
        .mount(&srv_follow)
        .await;
    let adapter_follow =
        greptile_adapter_for(&srv_follow.uri(), Some("repo-1"), true, None, &clock);
    let (mut rt_follow, _) = build_harness(
        &srv_follow.uri(),
        &clock,
        TestEnv::with_greptile(GREPTILE_KEY),
    );
    rt_follow.http = reqwest::Client::new();
    assert_eq!(
        adapter_follow
            .trigger(&dispatch_ctx(36, &head), &rt_follow)
            .await,
        TriggerResult::Ambiguous {
            reason: "transient_failure".to_owned(),
        }
    );

    // 5f. POST pre-connect error -> Rejected(TransientFailure { reason: "connect_error" }).
    let adapter_dead =
        greptile_adapter_for(UNREACHABLE_LOOPBACK_URI, Some("repo-1"), true, None, &clock);
    let (rt_dead, _) = build_harness(
        UNREACHABLE_LOOPBACK_URI,
        &clock,
        TestEnv::with_greptile(GREPTILE_KEY),
    );
    assert_eq!(
        adapter_dead
            .trigger(&dispatch_ctx(34, &head), &rt_dead)
            .await,
        TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "connect_error".to_owned(),
        })
    );
}

// --- Test 6: Structured 403 decoding & BillingCycle breaker in dispatch_pr ---

#[tokio::test]
async fn test_06_structured_403_decoding_and_billing_breaker() {
    let clock = StepClock::new(utc(12, 0, 0));
    let head = sha('e');

    let cases = [
        (
            r#"{"code": "SUBSCRIPTION_INACTIVE"}"#,
            "SUBSCRIPTION_INACTIVE",
            true,
        ),
        (
            r#"{"error": {"code": "subscription-unpaid"}}"#,
            "SUBSCRIPTION_UNPAID",
            true,
        ),
        (
            r#"{"errorCode": "billingInactive"}"#,
            "SUBSCRIPTION_INACTIVE",
            true,
        ),
        (
            r#"{"error": {"reason": "TIER_UNAVAILABLE"}}"#,
            "tier_unavailable",
            false,
        ),
        (
            r#"{"code": "CODE_REVIEWS_DISABLED"}"#,
            "reviews_disabled",
            false,
        ),
        (
            r#"{"reason": "POSTING_RESTRICTED"}"#,
            "posting_restricted",
            false,
        ),
        (r#"{"code": "INVALID_API_KEY"}"#, "auth_rejected", false),
        (r#"{"error": "Forbidden"}"#, "config_error", false),
        (
            r#"{"error": "Subscription inactive."}"#,
            "config_error",
            false,
        ),
        (r#"{"code": "ACCOUNT_INACTIVE"}"#, "config_error", false),
        (r#"{"code": "PAYMENT_REQUIRED"}"#, "config_error", false),
        (r#"["SUBSCRIPTION_INACTIVE"]"#, "config_error", false),
        (
            r#"{"error": ["SUBSCRIPTION_INACTIVE"]}"#,
            "config_error",
            false,
        ),
        (r#"{"code": "SOME_NEW_VENDOR_CODE"}"#, "config_error", false),
        ("not-json-body", "config_error", false),
    ];

    for (raw_body, expected_reason, expected_billing) in cases {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(ResponseTemplate::new(403).set_body_string(raw_body))
            .expect(1)
            .mount(&srv)
            .await;
        let adapter = greptile_adapter_for(&srv.uri(), Some("repo-1"), true, None, &clock);
        let (rt, _) = build_harness(&srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
        assert_eq!(
            adapter.trigger(&dispatch_ctx(40, &head), &rt).await,
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: expected_reason.to_owned(),
                billing_inactive: expected_billing,
            }),
            "body={raw_body}"
        );
    }

    // End-to-end `dispatch_pr`: `SUBSCRIPTION_INACTIVE` trips BillingCycle breaker,
    // while `tier_unavailable` does not.
    for (code, expects_breaker, expected_reason) in [
        ("SUBSCRIPTION_INACTIVE", true, "SUBSCRIPTION_INACTIVE"),
        ("SUBSCRIPTION_UNPAID", true, "SUBSCRIPTION_UNPAID"),
        ("TIER_UNAVAILABLE", false, "tier_unavailable"),
    ] {
        let gh_srv = MockServer::start().await;
        let gr_srv = MockServer::start().await;
        let vars = VarBackend::new(None);
        vars.mount(&gh_srv).await;
        mount_open_pr(&gh_srv, 41, &head).await;
        mount_empty_marker_recovery(&gh_srv, 41).await;

        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({"code": code})))
            .expect(1)
            .mount(&gr_srv)
            .await;

        let adapter = greptile_adapter_for(&gr_srv.uri(), Some("repo-1"), true, None, &clock);
        let cfg = PrEngineConfig::new(
            PrEngineRoutingConfig::default(),
            PrDispatchTriggerConfig::default(),
            CompactionConfig::default(),
            vec![
                ConfiguredPrProvider::new(greptile_policy("greptile", Some(50), 1), adapter)
                    .unwrap(),
            ],
        )
        .unwrap();
        let (rt, store) =
            build_harness(&gh_srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
        let report = dispatch_pr(
            &repo(),
            pr(41),
            &cfg,
            &store,
            &rt,
            &clock,
            DispatchOptions::default(),
        )
        .await
        .unwrap();
        assert!(matches!(report, DispatchReport::AllExhausted { .. }));

        let saved = vars.state().unwrap();
        let pstate = &saved.providers[&pname("greptile")];
        assert_eq!(pstate.monthly_count, 0, "rejected 403 must refund credits");
        if expects_breaker {
            assert!(pstate.exhausted_until.is_some());
            assert_eq!(pstate.exhausted_reason.as_deref(), Some(expected_reason));
        } else {
            assert!(pstate.exhausted_until.is_none());
            assert_eq!(pstate.exhausted_reason, None);
        }
    }
}

// --- Test 6b: RFC 9457 `application/problem+json` `billing_denied` & `permission_required` ---

#[tokio::test]
async fn test_06b_rfc9457_problem_json_billing_denied_and_permission_required() {
    let clock = StepClock::new(utc(12, 0, 0));
    let head_a = sha('f');
    let head_b = sha('1');

    // 1. Direct matrix on POST /v1/code-reviews and GET /v1/repositories.
    let problem_json_cases = [
        (
            403,
            r#"{"type":"https://docs.greptile.com/errors/billing_denied","title":"Billing required","status":403,"detail":"Organization credit balance is exhausted."}"#,
            "billing_denied",
            true,
        ),
        (
            403,
            r#"{"type":"https://docs.greptile.com/errors/permission_required","permission":"code-reviews:write","title":"Permission required","status":403}"#,
            "auth_rejected",
            false,
        ),
        (
            403,
            r#"{"code":"SUBSCRIPTION_UNPAID","type":"https://docs.greptile.com/errors/permission_required"}"#,
            "SUBSCRIPTION_UNPAID",
            true,
        ),
        (
            403,
            r#"{"type":"https://evil.example/errors/billing_denied"}"#,
            "config_error",
            false,
        ),
        (
            403,
            r#"{"type":"about:blank","title":"Forbidden","detail":"billing_denied"}"#,
            "config_error",
            false,
        ),
        (
            // Non-403 status (402) must NOT run 403 classification even with billing_denied `type`.
            402,
            r#"{"type":"https://docs.greptile.com/errors/billing_denied","title":"Payment Required","status":402}"#,
            "config_error",
            false,
        ),
    ];

    for (status, body, expected_reason, expected_billing) in problem_json_cases {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(
                ResponseTemplate::new(status)
                    .insert_header("content-type", "application/problem+json")
                    .set_body_string(body),
            )
            .expect(1)
            .mount(&srv)
            .await;
        let adapter = greptile_adapter_for(&srv.uri(), Some("repo-1"), true, None, &clock);
        let (rt, _) = build_harness(&srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
        assert_eq!(
            adapter.trigger(&dispatch_ctx(42, &head_a), &rt).await,
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: expected_reason.to_owned(),
                billing_inactive: expected_billing,
            }),
            "status={status} body={body}"
        );
    }

    // GET /v1/repositories returning 403 billing_denied also classifies without POSTing.
    let srv_get = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/repositories"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("content-type", "application/problem+json")
                .set_body_string(
                    r#"{"type":"https://docs.greptile.com/errors/billing_denied","status":403}"#,
                ),
        )
        .expect(1)
        .mount(&srv_get)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&srv_get)
        .await;
    let adapter_get = greptile_adapter_for(&srv_get.uri(), None, true, None, &clock);
    let (rt_get, _) = build_harness(&srv_get.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    assert_eq!(
        adapter_get
            .trigger(&dispatch_ctx(43, &head_a), &rt_get)
            .await,
        TriggerResult::Rejected(AttemptDisposition::ConfigError {
            reason: "billing_denied".to_owned(),
            billing_inactive: true,
        })
    );

    // 2. End-to-end dispatch_pr: first PR hits 403 billing_denied -> refunds credits, sets
    // provider-wide BillingCycle breaker until 2027-01-01T00:00:00Z, cascades to coderabbit;
    // second PR skips greptile with zero additional HTTP calls (`expect(1)` total).
    let gh_srv = MockServer::start().await;
    let gr_srv = MockServer::start().await;
    let vars = VarBackend::new(None);
    vars.mount(&gh_srv).await;
    mount_open_pr(&gh_srv, 44, &head_a).await;
    mount_open_pr(&gh_srv, 45, &head_b).await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 42,
            "login": "pat-bot",
            "type": "User"
        })))
        .mount(&gh_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/44/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/45/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh_srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/44/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 9001,
            "body": "@coderabbitai review",
            "created_at": "2026-12-18T12:00:00Z",
            "updated_at": "2026-12-18T12:00:00Z",
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        })))
        .expect(1)
        .mount(&gh_srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/45/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 9002,
            "body": "@coderabbitai review",
            "created_at": "2026-12-18T12:00:00Z",
            "updated_at": "2026-12-18T12:00:00Z",
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        })))
        .expect(1)
        .mount(&gh_srv)
        .await;
    Mock::given(method("GET"))
        .and(path_regex_commit_check_runs())
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 0,
            "check_runs": []
        })))
        .mount(&gh_srv)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head_a}/statuses"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh_srv)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head_b}/statuses"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/44/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh_srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/45/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh_srv)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("content-type", "application/problem+json")
                .set_body_string(
                    r#"{"type":"https://docs.greptile.com/errors/billing_denied","title":"Billing required","status":403}"#,
                ),
        )
        .expect(1)
        .mount(&gr_srv)
        .await;

    let gr_adapter = greptile_adapter_for(&gr_srv.uri(), Some("repo-1"), true, None, &clock);
    let cr_adapter = Arc::new(CodeRabbitAdapter::with_defaults(pname("coderabbit")));
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(greptile_policy("greptile", Some(50), 1), gr_adapter)
                .unwrap(),
            ConfiguredPrProvider::new(coderabbit_policy("coderabbit"), cr_adapter).unwrap(),
        ],
    )
    .unwrap();
    let (rt, store) = build_harness(&gh_srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));

    let rep1 = dispatch_pr(
        &repo(),
        pr(44),
        &cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        rep1,
        DispatchReport::Dispatched { ref receipt, .. } if receipt.provider == pname("coderabbit")
    ));
    let saved = vars.state().unwrap();
    let gr_state = &saved.providers[&pname("greptile")];
    assert_eq!(gr_state.monthly_count, 0);
    assert!(gr_state.dispatch_timestamps.is_empty());
    assert_eq!(
        gr_state.exhausted_until,
        Some(Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap())
    );
    assert_eq!(gr_state.exhausted_reason.as_deref(), Some("billing_denied"));

    let rep2 = dispatch_pr(
        &repo(),
        pr(45),
        &cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        rep2,
        DispatchReport::Dispatched { ref receipt, .. } if receipt.provider == pname("coderabbit")
    ));

    // 3. Single enabled provider hitting 403 permission_required -> EngineError::AuthFailed (exit 5),
    // without setting a BillingCycle breaker.
    let gh_auth = MockServer::start().await;
    let gr_auth = MockServer::start().await;
    let vars_auth = VarBackend::new(None);
    vars_auth.mount(&gh_auth).await;
    mount_open_pr(&gh_auth, 46, &head_a).await;
    mount_empty_marker_recovery(&gh_auth, 46).await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("content-type", "application/problem+json")
                .set_body_string(
                    r#"{"type":"https://docs.greptile.com/errors/permission_required","permission":"code-reviews:write","status":403}"#,
                ),
        )
        .expect(1)
        .mount(&gr_auth)
        .await;
    let gr_auth_adapter = greptile_adapter_for(&gr_auth.uri(), Some("repo-1"), true, None, &clock);
    let cfg_auth = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(greptile_policy("greptile", None, 1), gr_auth_adapter)
                .unwrap(),
        ],
    )
    .unwrap();
    let (rt_auth, store_auth) =
        build_harness(&gh_auth.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    let err = dispatch_pr(
        &repo(),
        pr(46),
        &cfg_auth,
        &store_auth,
        &rt_auth,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, EngineError::AuthFailed));
    assert_eq!(
        vars_auth.state().unwrap().providers[&pname("greptile")].exhausted_until,
        None
    );
}

fn path_regex_commit_check_runs() -> wiremock::matchers::PathRegexMatcher {
    wiremock::matchers::path_regex(r"^/repos/acme/secondchair/commits/[0-9a-f]{40}/check-runs$")
}

// --- Test 7: poll_remote encoding, validation, missing key, and status mapping ---

#[tokio::test]
async fn test_07_poll_remote_encoding_and_status_mapping() {
    let clock = StepClock::new(utc(12, 0, 0));

    // 7a. Percent-encodes `/`, `?`, `#`, `%` into a single path segment & decodes all 7 fields.
    let srv_ok = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev%2F1%3Fx=2%23frag%259"))
        .and(header("authorization", format!("Bearer {GREPTILE_KEY}")))
        .respond_with(|req: &Request| {
            assert_eq!(req.url.query(), None);
            assert_eq!(req.url.fragment(), None);
            ResponseTemplate::new(200).set_body_json(json!({
                "status": "SKIPPED",
                "skipReason": "AUTHOR_NOT_COVERED",
                "failureReason": null,
                "billableCredits": 0,
                "headCommitKey": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "tier": "base",
                "attributedAuthorKey": "octocat"
            }))
        })
        .expect(1)
        .mount(&srv_ok)
        .await;
    let adapter_ok = greptile_adapter_for(&srv_ok.uri(), Some("repo-1"), true, None, &clock);
    let (rt_ok, _) = build_harness(&srv_ok.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    assert_eq!(
        adapter_ok.poll_remote("rev/1?x=2#frag%9", &rt_ok).await,
        RemotePollState::Ok(RemotePollPayload {
            status: "SKIPPED".to_owned(),
            skip_reason: Some("AUTHOR_NOT_COVERED".to_owned()),
            failure_reason: None,
            billable_credits: Some(0),
            head_commit_key: Some("a".repeat(40)),
            tier: Some("base".to_owned()),
            attributed_author_key: Some("octocat".to_owned()),
        })
    );

    // 7b. Invalid IDs and missing/invalid API key make 0 HTTP calls.
    let srv_zero = MockServer::start().await;
    let adapter_zero = greptile_adapter_for(&srv_zero.uri(), Some("repo-1"), true, None, &clock);
    let (rt_zero, _) = build_harness(
        &srv_zero.uri(),
        &clock,
        TestEnv::with_greptile(GREPTILE_KEY),
    );
    let long_id = "r".repeat(161);
    let embedded_key = format!("rev-{GREPTILE_KEY}");
    for bad_id in [
        "",
        " ",
        "rev 1",
        "rev\t1",
        ".",
        "..",
        long_id.as_str(),
        GREPTILE_KEY,
        embedded_key.as_str(),
    ] {
        assert_eq!(
            adapter_zero.poll_remote(bad_id, &rt_zero).await,
            RemotePollState::FailedTransient("transient_failure".to_owned()),
            "bad_id={bad_id:?}"
        );
    }
    for env in [
        TestEnv::empty(),
        TestEnv::with_greptile("token\u{000B}"),
        TestEnv::with_greptile("\u{000C}token"),
        TestEnv::with_greptile("token\u{0085}"),
        TestEnv::with_greptile("token\u{00A0}"),
    ] {
        let (rt_bad, _) = build_harness(&srv_zero.uri(), &clock, env);
        assert_eq!(
            adapter_zero.poll_remote("rev-ok", &rt_bad).await,
            RemotePollState::FailedTransient("transient_failure".to_owned())
        );
    }
    assert!(srv_zero.received_requests().await.unwrap().is_empty());

    // 7c. 404 -> NotFound; 429/5xx/401/403/3xx/204/invalid JSON -> FailedTransient.
    let poll_cases = [
        (ResponseTemplate::new(404), RemotePollState::NotFound),
        (
            ResponseTemplate::new(429),
            RemotePollState::FailedTransient("transient_failure".to_owned()),
        ),
        (
            ResponseTemplate::new(503),
            RemotePollState::FailedTransient("transient_failure".to_owned()),
        ),
        (
            ResponseTemplate::new(401),
            RemotePollState::FailedTransient("transient_failure".to_owned()),
        ),
        (
            ResponseTemplate::new(403),
            RemotePollState::FailedTransient("transient_failure".to_owned()),
        ),
        (
            ResponseTemplate::new(302).insert_header("location", "/redirected"),
            RemotePollState::FailedTransient("transient_failure".to_owned()),
        ),
        (
            ResponseTemplate::new(204),
            RemotePollState::FailedTransient("transient_failure".to_owned()),
        ),
        (
            // Positional JSON array must not deserialize as `{"status": "COMPLETED"}`.
            ResponseTemplate::new(200).set_body_string(r#"["COMPLETED"]"#),
            RemotePollState::FailedTransient("transient_failure".to_owned()),
        ),
        (
            ResponseTemplate::new(200).set_body_string("{not json"),
            RemotePollState::FailedTransient("transient_failure".to_owned()),
        ),
    ];
    for (resp, expected) in poll_cases {
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/code-reviews/rev-1"))
            .respond_with(resp)
            .expect(1)
            .mount(&srv)
            .await;
        Mock::given(path("/redirected"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "COMPLETED"})))
            .expect(0)
            .mount(&srv)
            .await;
        let adapter = greptile_adapter_for(&srv.uri(), Some("repo-1"), true, None, &clock);
        let (rt, _) = build_harness(&srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
        assert_eq!(adapter.poll_remote("rev-1", &rt).await, expected);
    }

    // 7d. Poll timeout -> FailedTransient.
    let srv_to = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-1"))
        .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_millis(400)))
        .expect(1)
        .mount(&srv_to)
        .await;
    let adapter_to = greptile_adapter_for(&srv_to.uri(), Some("repo-1"), true, None, &clock);
    let (mut rt_to, _) = build_harness(&srv_to.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    rt_to.http = build_http_client(Duration::from_millis(120), Duration::from_millis(120)).unwrap();
    assert_eq!(
        adapter_to.poll_remote("rev-1", &rt_to).await,
        RemotePollState::FailedTransient("transient_failure".to_owned())
    );
}

// --- Test 8: probe mismatch (no cascade in reconcile_pr) & DeferredPollIncomplete ---

#[tokio::test]
async fn test_08_probe_head_mismatch_and_deferred_poll_incomplete_in_reconcile() {
    let t0 = utc(12, 0, 0);
    let window_start = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let head = sha('f');

    // 8a. headCommitKey mismatch -> Uncertain { reason: "head_commit_mismatch" },
    // no cascade to CodeRabbit, reservation retained conservatively.
    let gh_mis = MockServer::start().await;
    let gr_mis = MockServer::start().await;
    let clock_mis = StepClock::new(utc(12, 1, 0));
    let initial_mis =
        make_pending_greptile_state(50, &head, t0, Some("rev-50"), Some(window_start), 2);
    let vars_mis = VarBackend::new(Some(&initial_mis));
    vars_mis.mount(&gh_mis).await;
    mount_open_pr(&gh_mis, 50, &head).await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/50/comments"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&gh_mis)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-50"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "COMPLETED",
            "headCommitKey": sha('9').as_str(),
            "billableCredits": 1
        })))
        .expect(1)
        .mount(&gr_mis)
        .await;

    let adapter_mis = greptile_adapter_for(&gr_mis.uri(), Some("repo-1"), true, None, &clock_mis);
    let cfg_mis = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(greptile_policy("greptile", Some(50), 2), adapter_mis)
                .unwrap(),
            ConfiguredPrProvider::new(
                coderabbit_policy("coderabbit"),
                Arc::new(CodeRabbitAdapter::with_defaults(pname("coderabbit"))),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt_mis, store_mis) = build_harness(
        &gh_mis.uri(),
        &clock_mis,
        TestEnv::with_greptile(GREPTILE_KEY),
    );
    let out_mis = reconcile_pr(
        &repo(),
        pr(50),
        &cfg_mis,
        &store_mis,
        &rt_mis,
        &clock_mis,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        out_mis.settlement,
        ReconcileSettlement::Resolved {
            pr_number: pr(50),
            sha: head.clone(),
            provider: pname("greptile"),
            disposition: AttemptDisposition::Uncertain {
                reason: "head_commit_mismatch".to_owned(),
            },
        }
    );
    assert!(out_mis.cascade.is_none());
    let saved_mis = vars_mis.state().unwrap();
    assert_eq!(
        saved_mis.providers[&pname("greptile")].monthly_count,
        2,
        "Uncertain retains reserved credits conservatively"
    );

    // 8b. FailedTransient past provider_timeout (300s) -> DeferredPollIncomplete,
    // without incrementing consecutive_timeouts or cascading.
    let gh_def = MockServer::start().await;
    let gr_def = MockServer::start().await;
    let clock_def = StepClock::new(utc(12, 6, 0)); // 360s > 300s provider_timeout, < 1200s ceiling
    let initial_def = make_pending_greptile_state(51, &head, t0, Some("rev-51"), None, 0);
    let vars_def = VarBackend::new(Some(&initial_def));
    vars_def.mount(&gh_def).await;
    mount_open_pr(&gh_def, 51, &head).await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-51"))
        .respond_with(ResponseTemplate::new(503))
        .expect(1)
        .mount(&gr_def)
        .await;

    let adapter_def = greptile_adapter_for(&gr_def.uri(), Some("repo-1"), true, None, &clock_def);
    let cfg_def = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![ConfiguredPrProvider::new(greptile_policy("greptile", None, 1), adapter_def).unwrap()],
    )
    .unwrap();
    let (rt_def, store_def) = build_harness(
        &gh_def.uri(),
        &clock_def,
        TestEnv::with_greptile(GREPTILE_KEY),
    );
    let out_def = reconcile_pr(
        &repo(),
        pr(51),
        &cfg_def,
        &store_def,
        &rt_def,
        &clock_def,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        out_def.settlement,
        ReconcileSettlement::DeferredPollIncomplete {
            pr_number: pr(51),
            sha: head.clone(),
            provider: pname("greptile"),
            reason: "remote_poll_failed_transient".to_owned(),
        }
    );
    assert!(out_def.cascade.is_none());
    let saved_def = vars_def.state().unwrap();
    assert_eq!(
        saved_def.providers[&pname("greptile")].consecutive_timeouts,
        0
    );
    assert!(
        saved_def.providers[&pname("greptile")]
            .cooldown_until
            .is_none()
    );
    assert!(saved_def.pending_dispatches.contains_key(&pr(51)));

    // 8c. Quick sanity check that direct `probe` handles NotRequested -> Waiting & NotFound -> TransientFailure.
    let receipt = &initial_def.pending_dispatches[&pr(51)];
    let adapter_unit = GreptileAdapter::with_defaults(pname("greptile"));
    let ev_none = PrEvidence {
        repo: repo(),
        pr_number: pr(51),
        head_sha: head.clone(),
        captured_at: utc(12, 6, 0),
        issue_comments: None,
        reviews: None,
        check_runs: None,
        commit_statuses: None,
        remote_poll: RemotePollState::NotRequested,
    };
    assert_eq!(adapter_unit.probe(receipt, &ev_none), ProbeVerdict::Waiting);
    let ev_404 = PrEvidence {
        remote_poll: RemotePollState::NotFound,
        ..ev_none
    };
    assert_eq!(
        adapter_unit.probe(receipt, &ev_404),
        ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
            reason: "remote_review_not_found".to_owned(),
        })
    );
}

// --- Test 9: billableCredits settlement (up, down, None) & CodeRabbit -> Greptile cascade ---

#[tokio::test]
async fn test_09_billable_credits_settlement_and_coderabbit_to_greptile_cascade() {
    let head = sha('1');

    // 9a. Up (1 -> 3), down (2 -> 0), and omitted (2 -> 2).
    for (reserved, reported, expected_final) in [(1, Some(3), 3), (2, Some(0), 0), (2, None, 2)] {
        let gh_srv = MockServer::start().await;
        let gr_srv = MockServer::start().await;
        let clock = StepClock::new(utc(12, 0, 0));
        let vars = VarBackend::new(None);
        vars.mount(&gh_srv).await;
        mount_open_pr(&gh_srv, 60, &head).await;
        mount_empty_marker_recovery(&gh_srv, 60).await;

        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "rev-60"})))
            .expect(1)
            .mount(&gr_srv)
            .await;

        let poll_body = match reported {
            Some(credits) => json!({
                "status": "COMPLETED",
                "headCommitKey": head.as_str(),
                "billableCredits": credits
            }),
            None => json!({
                "status": "COMPLETED",
                "headCommitKey": head.as_str()
            }),
        };
        Mock::given(method("GET"))
            .and(path("/v1/code-reviews/rev-60"))
            .respond_with(ResponseTemplate::new(200).set_body_json(poll_body))
            .expect(1)
            .mount(&gr_srv)
            .await;

        let adapter = greptile_adapter_for(
            &gr_srv.uri(),
            Some("repo-1"),
            true,
            Some(GreptileTier::Base),
            &clock,
        );
        let cfg = PrEngineConfig::new(
            PrEngineRoutingConfig::default(),
            PrDispatchTriggerConfig::default(),
            CompactionConfig::default(),
            vec![
                ConfiguredPrProvider::new(greptile_policy("greptile", Some(50), reserved), adapter)
                    .unwrap(),
            ],
        )
        .unwrap();
        let (rt, store) =
            build_harness(&gh_srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));

        let dispatched = dispatch_pr(
            &repo(),
            pr(60),
            &cfg,
            &store,
            &rt,
            &clock,
            DispatchOptions::default(),
        )
        .await
        .unwrap();
        assert!(matches!(dispatched, DispatchReport::Dispatched { .. }));
        assert_eq!(
            vars.state().unwrap().providers[&pname("greptile")].monthly_count,
            reserved
        );

        clock.advance_secs(30);
        let reconciled = reconcile_pr(
            &repo(),
            pr(60),
            &cfg,
            &store,
            &rt,
            &clock,
            ReconcileOptions::default(),
        )
        .await
        .unwrap();
        assert!(matches!(
            reconciled.settlement,
            ReconcileSettlement::Resolved {
                disposition: AttemptDisposition::Succeeded { .. },
                ..
            }
        ));
        assert_eq!(
            vars.state().unwrap().providers[&pname("greptile")].monthly_count,
            expected_final,
            "reserved={reserved}, reported={reported:?}"
        );
    }

    // 9b. End-to-end CodeRabbit -> Greptile cascade.
    let gh_srv = MockServer::start().await;
    let gr_srv = MockServer::start().await;
    let t0 = utc(13, 0, 0);
    let clock = StepClock::new(utc(13, 0, 20));
    let cascade_head = sha('2');

    let mut initial = PrState::empty_for_repo(REPO_ID, t0);
    initial.revision = 1;
    initial.providers.insert(
        pname("coderabbit"),
        PrProviderState {
            dispatch_timestamps: vec![t0],
            last_dispatched_at: Some(t0),
            ..PrProviderState::default()
        },
    );
    initial.pending_dispatches.insert(
        pr(61),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(61), &cascade_head, 1),
            pr_number: pr(61),
            sha: cascade_head.clone(),
            provider: pname("coderabbit"),
            provider_kind: ProviderKind::CodeRabbit,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "octocat".to_owned(),
            dispatched_at: t0,
            first_in_progress_at: None,
            trigger_comment_id: Some(777),
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        },
    );
    initial.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(61),
        sha: cascade_head.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });

    let vars = VarBackend::new(Some(&initial));
    vars.mount(&gh_srv).await;
    mount_open_pr(&gh_srv, 61, &cascade_head).await;
    mount_empty_marker_recovery(&gh_srv, 61).await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/61/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh_srv)
        .await;
    // Provisional/synthetic M0.3 payload: passing CodeRabbit check with rate-limit title.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{cascade_head}/check-runs"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "check_runs": [{
                "id": 888,
                "name": "CodeRabbit",
                "head_sha": cascade_head.as_str(),
                "status": "completed",
                "conclusion": "success",
                "started_at": t0.to_rfc3339(),
                "completed_at": utc(13, 0, 10).to_rfc3339(),
                "output": {"title": "Review rate limited — retry in 10 minutes"},
                "app": {"id": 10, "slug": "coderabbitai"}
            }]
        })))
        .mount(&gh_srv)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/repositories"))
        .and(query_param("remoteUrl", "github.com/acme/secondchair"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"items": [{"id": "repo-61"}], "nextCursor": null})),
        )
        .expect(1)
        .mount(&gr_srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .and(body_json(json!({
            "repositoryId": "repo-61",
            "changeType": "MERGE_REQUEST",
            "mergeRequestKey": "61",
            "post": true,
            "tier": "BASE"
        })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "rev-61"})))
        .expect(1)
        .mount(&gr_srv)
        .await;

    let gr_adapter =
        greptile_adapter_for(&gr_srv.uri(), None, true, Some(GreptileTier::Base), &clock);
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(
                coderabbit_policy("coderabbit"),
                Arc::new(CodeRabbitAdapter::with_defaults(pname("coderabbit"))),
            )
            .unwrap(),
            ConfiguredPrProvider::new(greptile_policy("greptile", Some(50), 1), gr_adapter)
                .unwrap(),
        ],
    )
    .unwrap();
    let (rt, store) = build_harness(&gh_srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    let out = reconcile_pr(
        &repo(),
        pr(61),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        out.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::QuotaDenied { .. },
            ..
        }
    ));
    assert!(matches!(
        out.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("greptile")
                && receipt.remote_review_id.as_deref() == Some("rev-61")
                && receipt.attempt == 2
    ));
}

// --- Test 10: Sentinel API key redaction across all outputs and tracing logs ---

#[tokio::test(flavor = "current_thread")]
async fn test_10_sentinel_redaction_across_outputs_state_and_tracing_logs() {
    let gh_srv = MockServer::start().await;
    let gr_srv = MockServer::start().await;
    let clock = StepClock::new(utc(14, 0, 0));
    let head = sha('3');
    let sentinel = "gtp_ultra_secret_sentinel_1b4_xyz789";

    let buf = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_env_filter(tracing_subscriber::EnvFilter::new("secondchair=debug"))
        .with_ansi(false)
        .finish();
    // Install process-wide so parallel tests in this binary cannot race
    // thread-local callsite interest caching (matching `tests/github_client.rs`).
    tracing::subscriber::set_global_default(subscriber)
        .expect("no other test in greptile_adapter installs a global tracing subscriber");

    // Unvalidated config holding sentinel in URL and api_key_env.
    let mut bad_cfg = GreptileConfig::with_api_base_url(format!(
        "https://user:{sentinel}@api.greptile.com?token={sentinel}#{sentinel}"
    ));
    bad_cfg.api_key_env = format!("pasted-{sentinel}");
    let bad_cfg_err: EngineError = bad_cfg.validate(&pname("greptile")).unwrap_err().into();

    let mut cfg_ok = GreptileConfig::with_insecure_loopback_url_for_tests(gr_srv.uri());
    cfg_ok.repository_id = Some("repo-70".to_owned());
    let adapter = Arc::new(
        GreptileAdapter::with_clock(pname("greptile"), cfg_ok.clone(), Arc::new(clock.clone()))
            .unwrap(),
    );

    let (rt, store) = build_harness(
        &gh_srv.uri(),
        &clock,
        TestEnv::from_pair(DEFAULT_GREPTILE_API_KEY_ENV, sentinel),
    );
    let vars = VarBackend::new(None);
    vars.mount(&gh_srv).await;
    mount_open_pr(&gh_srv, 70, &head).await;
    mount_empty_marker_recovery(&gh_srv, 70).await;

    // 401 echoing sentinel -> TriggerResult, EngineError::AuthFailed, and logs.
    let mut trigger_results = Vec::new();
    let mut poll_states = Vec::new();
    for status in [401u16, 403, 500] {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "code": format!("ERR_{sentinel}"),
                "message": format!("echoed {sentinel}")
            })))
            .mount(&srv)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/code-reviews/rev-70"))
            .respond_with(ResponseTemplate::new(status).set_body_string(format!("body {sentinel}")))
            .mount(&srv)
            .await;
        let a = greptile_adapter_for(&srv.uri(), Some("repo-70"), true, None, &clock);
        trigger_results.push(a.trigger(&dispatch_ctx(70, &head), &rt).await);
        poll_states.push(a.poll_remote("rev-70", &rt).await);
    }

    // End-to-end dispatch_pr where Greptile returns 401 echoing sentinel -> AuthFailed.
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(401).set_body_json(json!({
            "message": format!("invalid key {sentinel}")
        })))
        .mount(&gr_srv)
        .await;
    let engine_cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(
                greptile_policy("greptile", None, 1),
                Arc::clone(&adapter) as _,
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let dispatch_err = dispatch_pr(
        &repo(),
        pr(70),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(dispatch_err, EngineError::AuthFailed));

    // Also run dispatch_pr -> 403 SUBSCRIPTION_INACTIVE echoing sentinel -> DispatchReport + PrState,
    // and reconcile_pr -> 500 echoing sentinel -> ReconcileOutcome.
    let gh_403 = MockServer::start().await;
    let gr_403 = MockServer::start().await;
    let vars_403 = VarBackend::new(None);
    vars_403.mount(&gh_403).await;
    mount_open_pr(&gh_403, 71, &head).await;
    mount_empty_marker_recovery(&gh_403, 71).await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "code": "SUBSCRIPTION_INACTIVE",
            "message": format!("key {sentinel}")
        })))
        .mount(&gr_403)
        .await;
    let a_403 = greptile_adapter_for(&gr_403.uri(), Some("repo-71"), true, None, &clock);
    let cfg_403 = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![ConfiguredPrProvider::new(greptile_policy("greptile", None, 1), a_403).unwrap()],
    )
    .unwrap();
    let (rt_403, store_403) = build_harness(
        &gh_403.uri(),
        &clock,
        TestEnv::from_pair(DEFAULT_GREPTILE_API_KEY_ENV, sentinel),
    );
    let dispatch_report: DispatchReport = dispatch_pr(
        &repo(),
        pr(71),
        &cfg_403,
        &store_403,
        &rt_403,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();

    let gh_rec = MockServer::start().await;
    let gr_rec = MockServer::start().await;
    let pending_rec =
        make_pending_greptile_state(72, &head, utc(13, 0, 0), Some("rev-72"), None, 0);
    let vars_rec = VarBackend::new(Some(&pending_rec));
    vars_rec.mount(&gh_rec).await;
    mount_open_pr(&gh_rec, 72, &head).await;
    mount_empty_marker_recovery(&gh_rec, 72).await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-72"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": "FAILED",
            "failureReason": format!("Internal error echoing {sentinel}")
        })))
        .mount(&gr_rec)
        .await;
    let a_rec = greptile_adapter_for(&gr_rec.uri(), Some("repo-72"), true, None, &clock);
    let cfg_rec = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![ConfiguredPrProvider::new(greptile_policy("greptile", None, 1), a_rec).unwrap()],
    )
    .unwrap();
    let (rt_rec, store_rec) = build_harness(
        &gh_rec.uri(),
        &clock,
        TestEnv::from_pair(DEFAULT_GREPTILE_API_KEY_ENV, sentinel),
    );
    let reconcile_outcome: ReconcileOutcome = reconcile_pr(
        &repo(),
        pr(72),
        &cfg_rec,
        &store_rec,
        &rt_rec,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();

    // 201 echoing the bearer token as `id` must be rejected as Ambiguous so the
    // sentinel never enters `TriggerResult`, `DispatchReport`, or persisted `PrState`.
    let gh_echo = MockServer::start().await;
    let gr_echo = MockServer::start().await;
    let vars_echo = VarBackend::new(None);
    vars_echo.mount(&gh_echo).await;
    mount_open_pr(&gh_echo, 73, &head).await;
    mount_empty_marker_recovery(&gh_echo, 73).await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": sentinel})))
        .expect(1)
        .mount(&gr_echo)
        .await;
    let a_echo = greptile_adapter_for(&gr_echo.uri(), Some("repo-73"), true, None, &clock);
    let cfg_echo = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![ConfiguredPrProvider::new(greptile_policy("greptile", None, 1), a_echo).unwrap()],
    )
    .unwrap();
    let (rt_echo, store_echo) = build_harness(
        &gh_echo.uri(),
        &clock,
        TestEnv::from_pair(DEFAULT_GREPTILE_API_KEY_ENV, sentinel),
    );
    let echo_report = dispatch_pr(
        &repo(),
        pr(73),
        &cfg_echo,
        &store_echo,
        &rt_echo,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        echo_report,
        DispatchReport::Unconfirmed { ref receipt, .. } if receipt.remote_review_id.is_none()
    ));

    // Direct 200 poll containing sentinel in every vendor-controlled string must
    // remain redacted when formatting `RemotePollPayload`, `RemotePollState`, and `PrEvidence`.
    let gr_poll_ok = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-74"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "status": format!("FAILED_{sentinel}"),
            "skipReason": format!("SKIP_{sentinel}"),
            "failureReason": format!("err {sentinel}"),
            "billableCredits": 1,
            "headCommitKey": sentinel,
            "tier": format!("tier-{sentinel}"),
            "attributedAuthorKey": format!("author-{sentinel}")
        })))
        .expect(1)
        .mount(&gr_poll_ok)
        .await;
    let a_poll_ok = greptile_adapter_for(&gr_poll_ok.uri(), Some("repo-74"), true, None, &clock);
    let ok_poll_state = a_poll_ok.poll_remote("rev-74", &rt_rec).await;
    let RemotePollState::Ok(ref ok_payload) = ok_poll_state else {
        panic!("expected Ok poll state, got {ok_poll_state:?}");
    };
    let ok_evidence = PrEvidence {
        repo: repo(),
        pr_number: pr(74),
        head_sha: head.clone(),
        captured_at: utc(14, 0, 0),
        issue_comments: None,
        reviews: None,
        check_runs: None,
        commit_statuses: None,
        remote_poll: ok_poll_state.clone(),
    };
    let opaque_bad_cfg =
        GreptileConfig::with_api_base_url(format!("user:{sentinel}@api.greptile.com"));

    let logs = buf.contents();
    assert!(
        logs.contains("secondchair::"),
        "expected secondchair tracing diagnostics to be captured; got:\n{logs}"
    );
    let combined = format!(
        "bad_cfg={bad_cfg:?}\nopaque_bad_cfg={opaque_bad_cfg:?}\n\
         cfg_ok={cfg_ok:?}\nadapter={adapter:?}\n\
         bad_cfg_err={bad_cfg_err} | {bad_cfg_err:?}\n\
         dispatch_err={dispatch_err} | {dispatch_err:?}\n\
         trigger_results={trigger_results:?}\n\
         poll_states={poll_states:?}\n\
         ok_payload={ok_payload:?}\nok_poll_state={ok_poll_state:?}\nok_evidence={ok_evidence:?}\n\
         dispatch_report={dispatch_report:?} | {}\n\
         echo_report={echo_report:?} | {}\n\
         reconcile_outcome={reconcile_outcome:?} | {}\n\
         state_70={:?}\nstate_71={:?}\nstate_72={:?}\nstate_73={:?}\n\
         logs={logs}",
        serde_json::to_string(&dispatch_report).unwrap(),
        serde_json::to_string(&echo_report).unwrap(),
        serde_json::to_string(&reconcile_outcome).unwrap(),
        vars.raw_json(),
        vars_403.raw_json(),
        vars_rec.raw_json(),
        vars_echo.raw_json(),
    );
    assert!(
        !combined.contains(sentinel),
        "sentinel API key leaked into output:\n{combined}"
    );
}

// --- Test 11: Ambiguous POST & surviving Submitting recovery without remote ID ---

#[tokio::test]
async fn test_11_ambiguous_post_and_surviving_submitting_recovery() {
    let head = sha('4');
    let window_start = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();

    // 11a. Ambiguous POST 500 through dispatch_pr -> Unconfirmed, then reconcile_pr
    // before and past provider_timeout (300s).
    let gh_srv = MockServer::start().await;
    let gr_srv = MockServer::start().await;
    let clock = StepClock::new(utc(15, 0, 0));
    let vars = VarBackend::new(None);
    vars.mount(&gh_srv).await;
    mount_open_pr(&gh_srv, 80, &head).await;
    mount_empty_marker_recovery(&gh_srv, 80).await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/80/comments"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&gh_srv)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount(&gr_srv)
        .await;

    let adapter = greptile_adapter_for(&gr_srv.uri(), Some("repo-80"), true, None, &clock);
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(greptile_policy("greptile", Some(50), 2), adapter).unwrap(),
            ConfiguredPrProvider::new(
                coderabbit_policy("coderabbit"),
                Arc::new(CodeRabbitAdapter::with_defaults(pname("coderabbit"))),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt, store) = build_harness(&gh_srv.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));

    let dispatched = dispatch_pr(
        &repo(),
        pr(80),
        &cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        dispatched,
        DispatchReport::Unconfirmed { ref receipt, .. }
            if receipt.status == AttemptStatus::Unconfirmed && receipt.remote_review_id.is_none()
    ));
    assert_eq!(
        vars.state().unwrap().providers[&pname("greptile")].monthly_count,
        2
    );

    // Before timeout: stays Waiting with 0 extra Greptile calls or fallback triggers.
    clock.advance_secs(120);
    let mid = reconcile_pr(
        &repo(),
        pr(80),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        mid.settlement,
        ReconcileSettlement::Waiting { .. }
    ));
    assert!(mid.cascade.is_none());

    // Past timeout (360s >= 300s): settles to Uncertain, keeps credits, no breaker, no cascade.
    clock.advance_secs(240);
    let final_out = reconcile_pr(
        &repo(),
        pr(80),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        final_out.settlement,
        ReconcileSettlement::Resolved {
            pr_number: pr(80),
            sha: head.clone(),
            provider: pname("greptile"),
            disposition: AttemptDisposition::Uncertain {
                reason: "unconfirmed_submission_timeout".to_owned(),
            },
        }
    );
    assert!(final_out.cascade.is_none());
    let saved = vars.state().unwrap();
    assert!(saved.pending_dispatches.is_empty());
    let gp = &saved.providers[&pname("greptile")];
    assert_eq!(gp.monthly_count, 2);
    assert_eq!(gp.consecutive_timeouts, 0);
    assert!(gp.cooldown_until.is_none());
    assert_eq!(gr_srv.received_requests().await.unwrap().len(), 1);

    // 11b. Surviving `Submitting` receipt without a remote_review_id: 0 Greptile calls,
    // 0 GitHub list calls, Waiting before timeout, Uncertain past timeout.
    let gh_sub = MockServer::start().await;
    let gr_sub = MockServer::start().await;
    let t0 = utc(16, 0, 0);
    let clock_sub = StepClock::new(utc(16, 1, 0));
    let mut sub_state = make_pending_greptile_state(81, &head, t0, None, Some(window_start), 2);
    sub_state
        .pending_dispatches
        .get_mut(&pr(81))
        .unwrap()
        .status = AttemptStatus::Submitting;
    let vars_sub = VarBackend::new(Some(&sub_state));
    vars_sub.mount(&gh_sub).await;
    mount_open_pr(&gh_sub, 81, &head).await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/81/comments"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&gh_sub)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/81/comments"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&gh_sub)
        .await;

    let adapter_sub = greptile_adapter_for(&gr_sub.uri(), Some("repo-81"), true, None, &clock_sub);
    let cfg_sub = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(greptile_policy("greptile", Some(50), 2), adapter_sub)
                .unwrap(),
            ConfiguredPrProvider::new(
                coderabbit_policy("coderabbit"),
                Arc::new(CodeRabbitAdapter::with_defaults(pname("coderabbit"))),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt_sub, store_sub) = build_harness(
        &gh_sub.uri(),
        &clock_sub,
        TestEnv::with_greptile(GREPTILE_KEY),
    );

    let sub_mid = reconcile_pr(
        &repo(),
        pr(81),
        &cfg_sub,
        &store_sub,
        &rt_sub,
        &clock_sub,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        sub_mid.settlement,
        ReconcileSettlement::Waiting { .. }
    ));
    assert!(sub_mid.cascade.is_none());

    clock_sub.advance_secs(300); // 360s >= 300s
    let sub_end = reconcile_pr(
        &repo(),
        pr(81),
        &cfg_sub,
        &store_sub,
        &rt_sub,
        &clock_sub,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        sub_end.settlement,
        ReconcileSettlement::Resolved {
            pr_number: pr(81),
            sha: head,
            provider: pname("greptile"),
            disposition: AttemptDisposition::Uncertain {
                reason: "unconfirmed_submission_timeout".to_owned(),
            },
        }
    );
    assert!(sub_end.cascade.is_none());
    let saved_sub = vars_sub.state().unwrap();
    assert!(saved_sub.pending_dispatches.is_empty());
    let gp_sub = &saved_sub.providers[&pname("greptile")];
    assert_eq!(gp_sub.monthly_count, 2);
    assert_eq!(gp_sub.consecutive_timeouts, 0);
    assert!(gp_sub.cooldown_until.is_none());
    assert!(gr_sub.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn greptile_provisional_billing_cycle_failed_line_locks_until_monthly_window_bounds() {
    // Provisional M0.3 template caveat: `FAILED` prose templates remain UNVERIFIED
    // in `05 §3`; this verifies that `CREDITS_EXHAUSTED — resets in 10 days`
    // emits `retry_after: None` and locks until `monthly_window_bounds`
    // (2027-01-01T00:00:00Z) rather than a 24h-clamped human duration.
    let gh = MockServer::start().await;
    let gr = MockServer::start().await;
    let t0 = utc(12, 0, 0);
    let t1 = utc(12, 1, 0);
    let clock = StepClock::new(t1);
    let head = sha('b');

    let initial = make_pending_greptile_state(90, &head, t0, Some("rev-90"), None, 0);
    let vars = VarBackend::new(Some(&initial));
    vars.mount(&gh).await;
    mount_open_pr(&gh, 90, &head).await;
    mount_empty_marker_recovery(&gh, 90).await;

    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-90"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "rev-90",
            "status": "FAILED",
            "failureReason": "CREDITS_EXHAUSTED — resets in 10 days"
        })))
        .expect(1)
        .mount(&gr)
        .await;

    let adapter = greptile_adapter_for(&gr.uri(), Some("repo-90"), true, None, &clock);
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![ConfiguredPrProvider::new(greptile_policy("greptile", Some(50), 1), adapter).unwrap()],
    )
    .unwrap();
    let (rt, store) = build_harness(&gh.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));

    let out = reconcile_pr(
        &repo(),
        pr(90),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        out.settlement,
        ReconcileSettlement::Resolved {
            pr_number: pr(90),
            sha: head,
            provider: pname("greptile"),
            disposition: AttemptDisposition::QuotaDenied {
                retry_after: None,
                scope: LimitScope::BillingCycle,
                reason: "billing_cycle_exhausted".to_owned(),
            },
        }
    );
    let saved = vars.state().unwrap();
    let gp = &saved.providers[&pname("greptile")];
    assert_eq!(
        gp.exhausted_until,
        Some(Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap())
    );
    assert_eq!(
        gp.exhausted_reason.as_deref(),
        Some("billing_cycle_exhausted")
    );
}

#[tokio::test]
async fn greptile_429_zero_or_past_retry_after_cascades_without_fallback_cooldown() {
    // Also verify `Ineligible { reason: "rate_limited" }` survives sanitization.
    let ineligible_rl = AttemptDisposition::Ineligible {
        reason: "rate_limited".to_owned(),
    };
    assert_eq!(ineligible_rl.sanitized(), ineligible_rl);

    // 1. Trigger 429 with `Retry-After: 0` or past `HTTP-date` emits `Ineligible`
    //    and cascades cleanly to CodeRabbit with NO 60-minute cooldown installed.
    for (label, header_val, pr_num) in [
        ("zero_delta", "0", 91u64),
        ("past_http_date", "Fri, 18 Dec 2026 11:55:00 GMT", 92u64),
    ] {
        let gh = MockServer::start().await;
        let gr = MockServer::start().await;
        let t0 = utc(12, 0, 0);
        let clock = StepClock::new(t0);
        let head = sha(if pr_num == 91 { 'c' } else { 'd' });

        let vars = VarBackend::new(None);
        vars.mount(&gh).await;
        mount_open_pr(&gh, pr_num, &head).await;
        mount_empty_marker_recovery(&gh, pr_num).await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/secondchair/commits/{head}/check-runs"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"check_runs": []})))
            .mount(&gh)
            .await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/secondchair/pulls/{pr_num}/reviews"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .mount(&gh)
            .await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/repos/acme/secondchair/issues/{pr_num}/comments"
            )))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": 900 + pr_num,
                "body": "@coderabbitai review",
                "created_at": "2026-12-18T12:00:00Z",
                "updated_at": "2026-12-18T12:00:00Z"
            })))
            .expect(1)
            .mount(&gh)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", header_val))
            .expect(1)
            .mount(&gr)
            .await;

        let adapter = greptile_adapter_for(&gr.uri(), Some("repo-91"), true, None, &clock);
        let cfg = PrEngineConfig::new(
            PrEngineRoutingConfig::default(),
            PrDispatchTriggerConfig::default(),
            CompactionConfig::default(),
            vec![
                ConfiguredPrProvider::new(greptile_policy("greptile", None, 1), adapter).unwrap(),
                ConfiguredPrProvider::new(
                    coderabbit_policy("coderabbit"),
                    Arc::new(CodeRabbitAdapter::with_defaults(pname("coderabbit"))),
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let (rt, store) = build_harness(&gh.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));

        let report = dispatch_pr(
            &repo(),
            pr(pr_num),
            &cfg,
            &store,
            &rt,
            &clock,
            DispatchOptions::default(),
        )
        .await
        .unwrap();
        match report {
            DispatchReport::Dispatched {
                receipt, skipped, ..
            } => {
                assert_eq!(receipt.provider, pname("coderabbit"), "{label}");
                assert_eq!(skipped.len(), 1, "{label}");
                assert_eq!(skipped[0].provider, pname("greptile"), "{label}");
                assert_eq!(
                    skipped[0].reason,
                    secondchair::pr::PrSkipReason::Rejected {
                        disposition: AttemptDisposition::Ineligible {
                            reason: "rate_limited".to_owned(),
                        },
                    },
                    "{label}"
                );
            }
            other => panic!("{label}: expected cascade to coderabbit, got {other:?}"),
        }
        let saved = vars.state().unwrap();
        let gp = &saved.providers[&pname("greptile")];
        assert_eq!(
            gp.cooldown_until, None,
            "{label}: must not install cooldown"
        );
        assert!(gp.author_cooldowns.is_empty(), "{label}");
    }

    // 2. Missing `Retry-After` on 429 still emits `QuotaDenied { retry_after: None }`
    //    and installs the 60-minute fallback cooldown.
    let gh = MockServer::start().await;
    let gr = MockServer::start().await;
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0);
    let head = sha('e');

    let vars = VarBackend::new(None);
    vars.mount(&gh).await;
    mount_open_pr(&gh, 93, &head).await;
    mount_empty_marker_recovery(&gh, 93).await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(429))
        .expect(1)
        .mount(&gr)
        .await;

    let adapter = greptile_adapter_for(&gr.uri(), Some("repo-93"), true, None, &clock);
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![ConfiguredPrProvider::new(greptile_policy("greptile", None, 1), adapter).unwrap()],
    )
    .unwrap();
    let (rt, store) = build_harness(&gh.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));

    let report = dispatch_pr(
        &repo(),
        pr(93),
        &cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(report, DispatchReport::AllExhausted { .. }));
    let saved = vars.state().unwrap();
    let gp = &saved.providers[&pname("greptile")];
    assert_eq!(gp.cooldown_until, Some(t0 + TimeDelta::minutes(60)));
    assert_eq!(gp.cooldown_reason.as_deref(), Some("rate_limited"));
}

#[tokio::test]
async fn greptile_get_repositories_429_zero_retry_after_emits_ineligible() {
    let gh = MockServer::start().await;
    let gr = MockServer::start().await;
    let clock = StepClock::new(utc(12, 0, 0));
    Mock::given(method("GET"))
        .and(path("/v1/repositories"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
        .expect(1)
        .mount(&gr)
        .await;

    let adapter = greptile_adapter_for(&gr.uri(), None, true, None, &clock);
    let (rt, _) = build_harness(&gh.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    let ctx = PrDispatchContext {
        repo: repo(),
        repository_id: REPO_ID,
        pr_number: pr(94),
        head_sha: sha('f'),
        pr_author: "octocat".to_owned(),
        attempt: 1,
        attempt_id: format_attempt_id(pr(94), &sha('f'), 1),
    };
    assert_eq!(
        adapter.trigger(&ctx, &rt).await,
        TriggerResult::Rejected(AttemptDisposition::Ineligible {
            reason: "rate_limited".to_owned(),
        })
    );
}
