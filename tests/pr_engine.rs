//! Integration tests for Slice 1B.3:
//! - `dispatch` (durable `Submitting` protocol, live `head_sha`, cascade-safe marker recovery, baselines)
//! - `reconcile` (live PR checks, evictions, declared-evidence fetch, timeout escalation, cascades, batch isolation)
//! - `coderabbit` comment-only adapter (provisional/synthetic payloads; M0.3 calibration pending in `05 §3`)
//! - `EngineError` exit codes and sentinel-token redaction across reports, errors, and `tracing` logs.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use secondchair::clock::Clock;
use secondchair::env::EnvLookup;
use secondchair::error::{
    ConfigError, EngineError, GitHubError, StateError, ValidationError, exit_code,
};
use secondchair::github::client::{
    GitHubClientConfig, GitHubReadHttpClient, GitHubWriteHttpClient, build_default_http_client,
};
use secondchair::github::{
    GhActor, GhApp, GhAuthenticatedUser, GhIssueComment, GhPullRequest, MAX_MARKER_ATTEMPT,
    MarkerTrustPolicy, append_marker,
};
use secondchair::pr::coderabbit::{CodeRabbitAdapter, CodeRabbitConfig};
use secondchair::pr::compact::CompactionConfig;
use secondchair::pr::dispatch::{DispatchOptions, dispatch_pr};
use secondchair::pr::github_var::{DEFAULT_STATE_VARIABLE_NAME, GithubActionsVarStore};
use secondchair::pr::reconcile::{
    ReconcileOptions, reconcile_all_pending, reconcile_pr, reconcile_sha,
};
use secondchair::pr::state::{
    AttemptLedgerEntry, LedgerTerminalState, PendingReceipt, PrProviderState, PrState,
    format_attempt_id, ledger_key,
};
use secondchair::pr::transitions::ProviderPolicy;
use secondchair::pr::{
    AttemptDisposition, ConfiguredPrProvider, DispatchReport, EXHAUSTED_COMMENT_BODY,
    EvidenceRequirements, PrAdapter, PrDispatchContext, PrDispatchTriggerConfig, PrEngineConfig,
    PrEngineRoutingConfig, PrEvidence, PrRuntime, PrSkipReason, ProbeVerdict, ReconcileOutcome,
    ReconcileSettlement, RemotePollState, SkippedProvider, TriggerResult,
    evaluate_dispatch_skip_rules, evaluate_live_pr_skip_rules, resolve_marker_trust_policy,
};
use secondchair::quota::QuotaLimits;
use secondchair::types::{
    AttemptStatus, BreakerScope, CommitSha, CooldownKind, LimitScope, PrNumber, ProviderKind,
    ProviderName, RepoSlug, TriggerMode,
};

const READ_TOKEN: &str = "ghs_sentinel_read_token_1b3_9f8e7d6c";
const WRITE_TOKEN: &str = "github_pat_sentinel_write_token_1b3_1a2b3c4d";
const REPO_ID: u64 = 123_456_789;

// --- Shared deterministic test harness ---

#[derive(Clone)]
struct StepClock(Arc<Mutex<DateTime<Utc>>>);

impl StepClock {
    fn new(now: DateTime<Utc>) -> Self {
        Self(Arc::new(Mutex::new(now)))
    }

    fn set(&self, now: DateTime<Utc>) {
        *self.0.lock().unwrap() = now;
    }

    fn advance_secs(&self, secs: i64) {
        let mut guard = self.0.lock().unwrap();
        *guard += TimeDelta::seconds(secs);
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

/// In-memory Actions-variable responder mounted on `wiremock` so tests exercise
/// the real `GitHubWriteHttpClient` + `GithubActionsVarStore` REST lifecycle.
#[derive(Clone)]
struct VarBackend {
    value: Arc<Mutex<Option<String>>>,
    history: Arc<Mutex<Vec<(String, String)>>>,
    fail_post_status: Arc<Mutex<Option<u16>>>,
    fail_patch_status: Arc<Mutex<Option<u16>>>,
    patch_delay_after_apply: Arc<Mutex<Option<Duration>>>,
}

impl VarBackend {
    fn new(initial: Option<&PrState>) -> Self {
        let initial_val = initial.map(|s| s.to_json_string().unwrap());
        Self {
            value: Arc::new(Mutex::new(initial_val)),
            history: Arc::new(Mutex::new(Vec::new())),
            fail_post_status: Arc::new(Mutex::new(None)),
            fail_patch_status: Arc::new(Mutex::new(None)),
            patch_delay_after_apply: Arc::new(Mutex::new(None)),
        }
    }

    fn set_patch_delay_after_apply(&self, delay: Option<Duration>) {
        *self.patch_delay_after_apply.lock().unwrap() = delay;
    }

    fn state(&self) -> Option<PrState> {
        self.value
            .lock()
            .unwrap()
            .as_ref()
            .map(|s| PrState::from_json_str(s).unwrap())
    }

    fn write_count(&self) -> usize {
        self.history.lock().unwrap().len()
    }

    fn set_fail_post(&self, status: Option<u16>) {
        *self.fail_post_status.lock().unwrap() = status;
    }

    fn set_fail_patch(&self, status: Option<u16>) {
        *self.fail_patch_status.lock().unwrap() = status;
    }

    async fn mount(&self, server: &MockServer) {
        let get_backend = self.clone();
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/secondchair/actions/variables/{DEFAULT_STATE_VARIABLE_NAME}"
            )))
            .respond_with(move |_req: &Request| {
                let guard = get_backend.value.lock().unwrap();
                match guard.as_ref() {
                    Some(val) => ResponseTemplate::new(200).set_body_json(json!({
                        "name": DEFAULT_STATE_VARIABLE_NAME,
                        "value": val,
                    })),
                    None => {
                        ResponseTemplate::new(404).set_body_json(json!({"message": "Not Found"}))
                    }
                }
            })
            .mount(server)
            .await;

        let post_backend = self.clone();
        Mock::given(method("POST"))
            .and(path("/repos/acme/secondchair/actions/variables"))
            .respond_with(move |req: &Request| {
                if let Some(status) = *post_backend.fail_post_status.lock().unwrap() {
                    return ResponseTemplate::new(status).set_body_json(
                        json!({"message": "injected failure", "secret": WRITE_TOKEN}),
                    );
                }
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let val = body["value"].as_str().unwrap().to_owned();
                let mut guard = post_backend.value.lock().unwrap();
                if guard.is_some() {
                    return ResponseTemplate::new(409);
                }
                *guard = Some(val.clone());
                post_backend
                    .history
                    .lock()
                    .unwrap()
                    .push(("POST".to_owned(), val));
                ResponseTemplate::new(201)
            })
            .mount(server)
            .await;

        let patch_backend = self.clone();
        Mock::given(method("PATCH"))
            .and(path(format!(
                "/repos/acme/secondchair/actions/variables/{DEFAULT_STATE_VARIABLE_NAME}"
            )))
            .respond_with(move |req: &Request| {
                if let Some(status) = *patch_backend.fail_patch_status.lock().unwrap() {
                    return ResponseTemplate::new(status).set_body_json(
                        json!({"message": "injected failure", "secret": WRITE_TOKEN}),
                    );
                }
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let val = body["value"].as_str().unwrap().to_owned();
                let mut guard = patch_backend.value.lock().unwrap();
                if guard.is_none() {
                    return ResponseTemplate::new(404);
                }
                *guard = Some(val.clone());
                patch_backend
                    .history
                    .lock()
                    .unwrap()
                    .push(("PATCH".to_owned(), val));
                let mut resp = ResponseTemplate::new(204);
                if let Some(delay) = *patch_backend.patch_delay_after_apply.lock().unwrap() {
                    resp = resp.set_delay(delay);
                }
                resp
            })
            .mount(server)
            .await;
    }
}

struct StubAdapter {
    name: ProviderName,
    kind: ProviderKind,
    mode: TriggerMode,
    req: EvidenceRequirements,
    trigger_calls: AtomicUsize,
    trigger_results: Mutex<Vec<TriggerResult>>,
    probe_verdict: Mutex<ProbeVerdict>,
    poll_state: Mutex<RemotePollState>,
    poll_calls: AtomicUsize,
}

impl StubAdapter {
    fn new(name: &str, kind: ProviderKind, mode: TriggerMode, req: EvidenceRequirements) -> Self {
        Self {
            name: pname(name),
            kind,
            mode,
            req,
            trigger_calls: AtomicUsize::new(0),
            trigger_results: Mutex::new(Vec::new()),
            probe_verdict: Mutex::new(ProbeVerdict::Waiting),
            poll_state: Mutex::new(RemotePollState::NotRequested),
            poll_calls: AtomicUsize::new(0),
        }
    }

    fn push_trigger(&self, res: TriggerResult) {
        self.trigger_results.lock().unwrap().push(res);
    }

    fn set_probe(&self, verdict: ProbeVerdict) {
        *self.probe_verdict.lock().unwrap() = verdict;
    }

    fn set_poll(&self, state: RemotePollState) {
        *self.poll_state.lock().unwrap() = state;
    }

    fn triggers(&self) -> usize {
        self.trigger_calls.load(Ordering::SeqCst)
    }

    fn polls(&self) -> usize {
        self.poll_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PrAdapter for StubAdapter {
    fn name(&self) -> &ProviderName {
        &self.name
    }
    fn kind(&self) -> ProviderKind {
        self.kind
    }
    fn trigger_mode(&self) -> TriggerMode {
        self.mode
    }
    fn evidence_requirements(&self, _receipt: &PendingReceipt) -> EvidenceRequirements {
        self.req.clone()
    }
    async fn trigger(&self, _ctx: &PrDispatchContext, _rt: &PrRuntime) -> TriggerResult {
        self.trigger_calls.fetch_add(1, Ordering::SeqCst);
        self.trigger_results.lock().unwrap().remove(0)
    }
    async fn poll_remote(&self, _remote_review_id: &str, _rt: &PrRuntime) -> RemotePollState {
        self.poll_calls.fetch_add(1, Ordering::SeqCst);
        self.poll_state.lock().unwrap().clone()
    }
    fn probe(&self, _receipt: &PendingReceipt, _evidence: &PrEvidence) -> ProbeVerdict {
        self.probe_verdict.lock().unwrap().clone()
    }
}

struct SequenceResponder {
    responses: Mutex<Vec<ResponseTemplate>>,
}

impl SequenceResponder {
    fn new(responses: Vec<ResponseTemplate>) -> Self {
        Self {
            responses: Mutex::new(responses),
        }
    }
}

impl Respond for SequenceResponder {
    fn respond(&self, _request: &Request) -> ResponseTemplate {
        let mut guard = self.responses.lock().unwrap();
        if guard.len() > 1 {
            guard.remove(0)
        } else {
            guard
                .first()
                .cloned()
                .unwrap_or_else(|| ResponseTemplate::new(500))
        }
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

fn policy(name: &str, kind: ProviderKind, trigger_mode: TriggerMode) -> ProviderPolicy {
    ProviderPolicy {
        name: pname(name),
        kind,
        trigger_mode,
        enabled: true,
        breaker_scope: BreakerScope::ProviderAuthor,
        cooldown_minutes_fallback: 60,
        timeout_seconds: None,
        limits: QuotaLimits::default(),
    }
}

fn coderabbit_provider(name: &str) -> ConfiguredPrProvider {
    ConfiguredPrProvider::new(
        policy(name, ProviderKind::CodeRabbit, TriggerMode::Comment),
        Arc::new(CodeRabbitAdapter::with_defaults(pname(name))),
    )
    .unwrap()
}

fn build_harness(uri: &str, clock: &StepClock) -> (PrRuntime, GithubActionsVarStore) {
    let cfg = GitHubClientConfig::with_insecure_loopback_url_for_tests(uri)
        .timeouts(Duration::from_millis(250), Duration::from_millis(250))
        .clock(Arc::new(clock.clone()))
        .validate()
        .unwrap();
    let read = Arc::new(GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap());
    let write = Arc::new(GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap());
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
        http: build_default_http_client().unwrap(),
        env: Arc::new(TestEnv::empty()),
    };
    (rt, store)
}

#[allow(clippy::too_many_arguments)]
fn pr_json(
    number: u64,
    repo_id: u64,
    head_sha: &CommitSha,
    author: Option<&str>,
    state: &str,
    merged: bool,
    draft: bool,
    is_fork: bool,
    labels: &[&str],
    base_ref: &str,
) -> Value {
    let head_repo_id = if is_fork { repo_id + 1 } else { repo_id };
    json!({
        "number": number,
        "state": state,
        "merged": merged,
        "draft": draft,
        "user": author.map(|login| json!({"id": 7, "login": login, "type": "User"})),
        "labels": labels.iter().map(|name| json!({"name": name})).collect::<Vec<_>>(),
        "head": {
            "sha": head_sha.as_str(),
            "repo": { "id": head_repo_id }
        },
        "base": {
            "ref": base_ref,
            "repo": { "id": repo_id }
        }
    })
}

async fn mount_open_pr(server: &MockServer, number: u64, head_sha: &CommitSha, author: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/repos/acme/secondchair/pulls/{number}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(
            number,
            REPO_ID,
            head_sha,
            Some(author),
            "open",
            false,
            false,
            false,
            &[],
            "main",
        )))
        .mount(server)
        .await;
}

async fn mount_user(server: &MockServer, login: &str) {
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 42,
            "login": login,
            "type": "User"
        })))
        .mount(server)
        .await;
}

async fn mount_comments(server: &MockServer, pr_num: u64, items: Value) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/issues/{pr_num}/comments"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(items))
        .mount(server)
        .await;
}

async fn mount_reviews(server: &MockServer, pr_num: u64, items: Value) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/pulls/{pr_num}/reviews"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(items))
        .mount(server)
        .await;
}

async fn mount_check_runs(server: &MockServer, head_sha: &CommitSha, body: Value) {
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head_sha}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(server)
        .await;
}

#[allow(clippy::too_many_arguments)]
fn make_pending_state(
    pr_num: u64,
    head_sha: &CommitSha,
    provider: &str,
    kind: ProviderKind,
    mode: TriggerMode,
    status: AttemptStatus,
    attempt: u32,
    author: &str,
    dispatched_at: DateTime<Utc>,
) -> PrState {
    let mut state = PrState::empty_for_repo(REPO_ID, dispatched_at);
    state.revision = 1;
    let p = pname(provider);
    let mut ps = PrProviderState::default();
    ps.dispatch_timestamps.push(dispatched_at);
    ps.last_dispatched_at = Some(dispatched_at);
    state.providers.insert(p.clone(), ps);
    state.pending_dispatches.insert(
        pr(pr_num),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(pr_num), head_sha, attempt),
            pr_number: pr(pr_num),
            sha: head_sha.clone(),
            provider: p.clone(),
            provider_kind: kind,
            trigger_mode: mode,
            attempt,
            status,
            pr_author: author.to_owned(),
            dispatched_at,
            first_in_progress_at: None,
            trigger_comment_id: (status == AttemptStatus::Pending && mode == TriggerMode::Comment)
                .then_some(500),
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: (mode == TriggerMode::Api).then(|| "rev-1".to_owned()),
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        },
    );
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(pr_num),
        sha: head_sha.clone(),
        last_attempt: attempt,
        attempted_providers: vec![p],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: dispatched_at,
    });
    state
}

// --- Tests ---

#[test]
fn config_validation_and_skip_rules_handle_edge_cases() {
    let cr = Arc::new(CodeRabbitAdapter::with_defaults(pname("coderabbit")));

    // Name, kind, trigger_mode mismatch and local kind rejected.
    assert!(matches!(
        ConfiguredPrProvider::new(
            policy("other", ProviderKind::CodeRabbit, TriggerMode::Comment),
            cr.clone()
        ),
        Err(ValidationError::ProviderAdapterMismatch { field: "name", .. })
    ));
    assert!(matches!(
        ConfiguredPrProvider::new(
            policy("coderabbit", ProviderKind::Greptile, TriggerMode::Comment),
            cr.clone()
        ),
        Err(ValidationError::ProviderAdapterMismatch { field: "kind", .. })
    ));
    assert!(matches!(
        ConfiguredPrProvider::new(
            policy("coderabbit", ProviderKind::CodeRabbit, TriggerMode::Api),
            cr.clone()
        ),
        Err(ValidationError::ProviderAdapterMismatch {
            field: "trigger_mode",
            ..
        })
    ));
    assert!(matches!(
        ConfiguredPrProvider::new(
            policy(
                "coderabbit",
                ProviderKind::CodeRabbitCli,
                TriggerMode::Comment
            ),
            cr
        ),
        Err(ValidationError::LocalProviderNotAllowedInPrEngine { .. })
    ));

    // Duplicate provider names rejected.
    let dup = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            coderabbit_provider("coderabbit"),
        ],
    );
    assert!(matches!(
        dup,
        Err(ValidationError::DuplicateProviderName { .. })
    ));

    // Timeout and compaction bounds enforced.
    let mut bad_routing = PrEngineRoutingConfig::default();
    bad_routing.policy.timeout_seconds = 10;
    assert!(matches!(
        PrEngineConfig::new(
            bad_routing,
            PrDispatchTriggerConfig::default(),
            CompactionConfig::default(),
            vec![]
        ),
        Err(ValidationError::InvalidTimeoutRange { .. })
    ));

    let bad_comp = CompactionConfig {
        max_bytes: 8_192,
        reserve_headroom_bytes: 2_048,
        ..CompactionConfig::default()
    };
    assert!(matches!(
        PrEngineConfig::new(
            PrEngineRoutingConfig::default(),
            PrDispatchTriggerConfig::default(),
            bad_comp,
            vec![]
        ),
        Err(ValidationError::InvalidReserveHeadroomBytes { .. })
    ));

    // Skip rules: None author is safe, logins & labels are ASCII case-insensitive.
    let triggers = PrDispatchTriggerConfig::default();
    let base_pr = GhPullRequest {
        number: pr(1),
        repo_id: REPO_ID,
        head_sha: sha('a'),
        state: "open".to_owned(),
        merged: false,
        draft: false,
        is_fork: false,
        author: None,
        labels: Vec::new(),
        base_ref: "main".to_owned(),
        additions: None,
        deletions: None,
        changed_files: None,
    };
    assert_eq!(evaluate_live_pr_skip_rules(&base_pr, &triggers), None);
    assert_eq!(
        evaluate_dispatch_skip_rules(&base_pr, Some("opened"), &triggers),
        None
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&base_pr, Some("reopened"), &triggers).map(|r| r.as_str()),
        Some("event_action_disabled")
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&base_pr, Some("labeled"), &triggers).map(|r| r.as_str()),
        Some("event_action_unsupported")
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&base_pr, None, &triggers),
        None
    );

    let mut bot_pr = base_pr.clone();
    bot_pr.author = Some(GhActor {
        id: 2,
        login: "Dependabot[BOT]".to_owned(),
        user_type: "Bot".to_owned(),
    });
    assert_eq!(
        evaluate_live_pr_skip_rules(&bot_pr, &triggers).map(|r| r.as_str()),
        Some("author_ignored")
    );

    let mut labeled_pr = base_pr.clone();
    labeled_pr.labels.push("NO-AI-REVIEW".to_owned());
    assert_eq!(
        evaluate_live_pr_skip_rules(&labeled_pr, &triggers).map(|r| r.as_str()),
        Some("label_ignored")
    );

    // Custom CodeRabbit config defaults match 04 §3.1.
    assert_eq!(CodeRabbitConfig::default().check_name, "CodeRabbit");
}

#[tokio::test]
async fn scenario_1_save_submitting_failure_makes_zero_vendor_calls() {
    let server = MockServer::start().await;
    let clock = StepClock::new(utc(12, 0, 0));
    let head = sha('a');

    // 1a. BudgetExceeded during begin_submit compaction (with valid 8192/2047 config).
    let mut full_state = PrState::empty_for_repo(REPO_ID, utc(11, 0, 0));
    full_state.revision = 5;
    let cr_name = pname("coderabbit");
    // 12 pending receipts (~7 KB) exceeds 8192 - 2047 = 6145 reserve-submitting limit.
    for n in 100..112 {
        let s = format!("{n:040x}").parse::<CommitSha>().unwrap();
        full_state.pending_dispatches.insert(
            pr(n),
            PendingReceipt {
                attempt_id: format_attempt_id(pr(n), &s, 1),
                pr_number: pr(n),
                sha: s.clone(),
                provider: cr_name.clone(),
                provider_kind: ProviderKind::CodeRabbit,
                trigger_mode: TriggerMode::Comment,
                attempt: 1,
                status: AttemptStatus::Pending,
                pr_author: "octocat".to_owned(),
                dispatched_at: utc(11, 0, 0),
                first_in_progress_at: None,
                trigger_comment_id: Some(n),
                baseline_check_run_id: None,
                baseline_status_id: None,
                baseline_review_id: None,
                remote_review_id: None,
                charged_window_start: None,
                charged_credits: 0,
                reservation_settled: false,
            },
        );
        full_state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr(n),
            sha: s,
            last_attempt: 1,
            attempted_providers: vec![cr_name.clone()],
            completed_provider: None,
            terminal_state: None,
            exhausted_notified: false,
            updated_at: utc(11, 0, 0),
        });
    }
    let vars = VarBackend::new(Some(&full_state));
    vars.mount(&server).await;
    mount_open_pr(&server, 1, &head, "octocat").await;
    mount_user(&server, "sc-bot").await;
    mount_comments(&server, 1, json!([])).await;

    let stub = Arc::new(StubAdapter::new(
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        EvidenceRequirements::default(),
    ));
    let config = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig {
            max_bytes: 8_192,
            reserve_headroom_bytes: 2_047,
            ..CompactionConfig::default()
        },
        vec![
            ConfiguredPrProvider::new(
                policy("coderabbit", ProviderKind::CodeRabbit, TriggerMode::Comment),
                stub.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt, store) = build_harness(&server.uri(), &clock);
    let err = dispatch_pr(
        &repo(),
        pr(1),
        &config,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        EngineError::State(StateError::BudgetExceeded { .. })
    ));
    assert_eq!(stub.triggers(), 0);
    assert_eq!(vars.write_count(), 0);

    // 1b. HTTP 500 and HTTP 409 on POST /actions/variables make 0 comment POSTs.
    for fail_status in [500u16, 409u16] {
        let srv = MockServer::start().await;
        let vb = VarBackend::new(None);
        vb.set_fail_post(Some(fail_status));
        vb.mount(&srv).await;
        mount_open_pr(&srv, 2, &head, "octocat").await;
        mount_user(&srv, "sc-bot").await;
        mount_comments(&srv, 2, json!([])).await;
        Mock::given(method("POST"))
            .and(path("/repos/acme/secondchair/issues/2/comments"))
            .respond_with(ResponseTemplate::new(201))
            .expect(0)
            .mount(&srv)
            .await;

        let cfg = PrEngineConfig::new(
            PrEngineRoutingConfig::default(),
            PrDispatchTriggerConfig::default(),
            CompactionConfig::default(),
            vec![coderabbit_provider("coderabbit")],
        )
        .unwrap();
        let (rt, store) = build_harness(&srv.uri(), &clock);
        let err = dispatch_pr(
            &repo(),
            pr(2),
            &cfg,
            &store,
            &rt,
            &clock,
            DispatchOptions::default(),
        )
        .await
        .unwrap_err();
        if fail_status == 409 {
            assert!(matches!(err, EngineError::State(StateError::Conflict)));
        } else {
            assert!(matches!(
                err,
                EngineError::State(StateError::GitHub(GitHubError::HttpStatus { status: 500 }))
            ));
        }
        assert_eq!(err.exit_code(), exit_code::RUNTIME);
    }
}

#[tokio::test]
async fn scenario_2_crash_after_post_recovers_submitting_and_settles_if_done() {
    let t0 = utc(12, 0, 0);
    let t_comment = utc(12, 0, 3);
    let t_review = utc(12, 0, 20);
    let head = sha('b');

    // 2a. Marker present, vendor still waiting -> Adopted with aligned dispatched_at, no second debit.
    let server = MockServer::start().await;
    let clock = StepClock::new(utc(12, 0, 30));
    let initial = make_pending_state(
        10,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Submitting,
        1,
        "octocat",
        t0,
    );
    let vars = VarBackend::new(Some(&initial));
    vars.mount(&server).await;
    mount_open_pr(&server, 10, &head, "octocat").await;
    mount_user(&server, "pat-bot").await;
    let marker_body =
        append_marker("@coderabbitai review", Some(&pname("coderabbit")), &head, 1).unwrap();
    mount_comments(
        &server,
        10,
        json!([{
            "id": 900,
            "body": marker_body,
            "created_at": t_comment.to_rfc3339(),
            "updated_at": t_comment.to_rfc3339(),
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        }]),
    )
    .await;
    mount_reviews(&server, 10, json!([])).await;
    mount_check_runs(&server, &head, json!({"total_count": 0, "check_runs": []})).await;

    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt, store) = build_harness(&server.uri(), &clock);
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
    assert!(outcome.cascade.is_none());
    let ReconcileSettlement::Adopted { receipt } = outcome.settlement else {
        panic!("expected Adopted, got {:?}", outcome.settlement);
    };
    assert_eq!(receipt.status, AttemptStatus::Pending);
    assert_eq!(receipt.trigger_comment_id, Some(900));
    assert_eq!(receipt.dispatched_at, t_comment);
    let saved = vars.state().unwrap();
    assert_eq!(
        saved.providers[&pname("coderabbit")].dispatch_timestamps,
        vec![t_comment],
        "no second debit; timestamp realigned to comment.created_at"
    );

    // 2b. Marker present AND companion PR review already arrived -> settles immediately in one cycle.
    let srv2 = MockServer::start().await;
    let vars2 = VarBackend::new(Some(&initial));
    vars2.mount(&srv2).await;
    mount_open_pr(&srv2, 10, &head, "octocat").await;
    mount_user(&srv2, "pat-bot").await;
    mount_comments(
        &srv2,
        10,
        json!([{
            "id": 900,
            "body": marker_body,
            "created_at": t_comment.to_rfc3339(),
            "updated_at": t_comment.to_rfc3339(),
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        }]),
    )
    .await;
    mount_reviews(
        &srv2,
        10,
        json!([{
            "id": 77,
            "user": {"id": 99, "login": "coderabbitai[bot]", "type": "Bot"},
            "state": "COMMENTED",
            "body": "Looks good",
            "commit_id": head.as_str(),
            "submitted_at": t_review.to_rfc3339()
        }]),
    )
    .await;
    mount_check_runs(&srv2, &head, json!({"total_count": 0, "check_runs": []})).await;

    let (rt2, store2) = build_harness(&srv2.uri(), &clock);
    let outcome2 = reconcile_pr(
        &repo(),
        pr(10),
        &cfg,
        &store2,
        &rt2,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        outcome2.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Succeeded { ref evidence, .. },
            ..
        } if evidence == "review_posted"
    ));
    let saved2 = vars2.state().unwrap();
    assert!(!saved2.pending_dispatches.contains_key(&pr(10)));
    assert_eq!(
        saved2
            .ledger_entry(pr(10), &head)
            .unwrap()
            .completed_provider,
        Some(pname("coderabbit"))
    );
    assert_eq!(vars2.write_count(), 1);
}

#[tokio::test]
async fn scenario_3_cascade_crash_marker_recovery_trust_and_watermarks() {
    let t0 = utc(12, 0, 0);
    let head = sha('c');
    let clock = StepClock::new(t0);

    // 3a. Existing ledger with `coderabbit` attempted; orphaned `cubic` marker (attempt 2) is adopted,
    // while `coderabbit` attempt 1 (already attempted), untrusted author attempt 5, and cleared watermark are ignored.
    let server = MockServer::start().await;
    let mut state = PrState::empty_for_repo(REPO_ID, t0);
    state.revision = 2;
    let mut cleared_ps = PrProviderState::default();
    cleared_ps
        .cleared_before_attempt
        .insert(ledger_key(pr(11), &head), 3);
    state.providers.insert(pname("cleared"), cleared_ps);
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(11),
        sha: head.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    let vars = VarBackend::new(Some(&state));
    vars.mount(&server).await;
    mount_open_pr(&server, 11, &head, "octocat").await;
    mount_user(&server, "pat-bot").await;
    mount_comments(
        &server,
        11,
        json!([
            {
                "id": 1,
                "body": append_marker("@coderabbitai review", Some(&pname("coderabbit")), &head, 1).unwrap(),
                "created_at": t0.to_rfc3339(),
                "updated_at": t0.to_rfc3339(),
                "user": {"id": 42, "login": "pat-bot", "type": "User"}
            },
            {
                "id": 2,
                "body": append_marker("@cleared review", Some(&pname("cleared")), &head, 3).unwrap(),
                "created_at": t0.to_rfc3339(),
                "updated_at": t0.to_rfc3339(),
                "user": {"id": 42, "login": "pat-bot", "type": "User"}
            },
            {
                "id": 3,
                "body": append_marker("@cubic review", Some(&pname("cubic")), &head, 2).unwrap(),
                "created_at": t0.to_rfc3339(),
                "updated_at": t0.to_rfc3339(),
                "user": {"id": 42, "login": "pat-bot", "type": "User"}
            },
            {
                "id": 4,
                "body": append_marker("spoof", Some(&pname("cleared")), &head, 9).unwrap(),
                "created_at": t0.to_rfc3339(),
                "updated_at": t0.to_rfc3339(),
                "user": {"id": 666, "login": "attacker", "type": "User"}
            }
        ]),
    )
    .await;

    let cubic = Arc::new(StubAdapter::new(
        "cubic",
        ProviderKind::Cubic,
        TriggerMode::Comment,
        EvidenceRequirements::default(),
    ));
    let cleared = Arc::new(StubAdapter::new(
        "cleared",
        ProviderKind::Sourcery,
        TriggerMode::Comment,
        EvidenceRequirements::default(),
    ));
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("cubic", ProviderKind::Cubic, TriggerMode::Comment),
                cubic.clone(),
            )
            .unwrap(),
            ConfiguredPrProvider::new(
                policy("cleared", ProviderKind::Sourcery, TriggerMode::Comment),
                cleared.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt, store) = build_harness(&server.uri(), &clock);
    let report = dispatch_pr(
        &repo(),
        pr(11),
        &cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions {
            event_action: Some("synchronize"),
            dry_run: false,
        },
    )
    .await
    .unwrap();
    let DispatchReport::AlreadyPending { receipt } = report else {
        panic!("expected AlreadyPending, got {report:?}");
    };
    assert_eq!(receipt.provider, pname("cubic"));
    assert_eq!(receipt.attempt, 2);
    assert_eq!(receipt.trigger_comment_id, Some(3));
    assert_eq!(cubic.triggers(), 0);
    assert_eq!(cleared.triggers(), 0);

    // 3b. `provider=none` marker records `exhausted_notified = true` without creating PendingReceipt.
    let srv_none = MockServer::start().await;
    let mut s_none = PrState::empty_for_repo(REPO_ID, t0);
    s_none.revision = 1;
    let p_cd = PrProviderState {
        cooldown_until: Some(t0 + TimeDelta::minutes(30)),
        cooldown_kind: Some(CooldownKind::RateLimit),
        ..Default::default()
    };
    s_none.providers.insert(pname("coderabbit"), p_cd);
    let vars_none = VarBackend::new(Some(&s_none));
    vars_none.mount(&srv_none).await;
    mount_open_pr(&srv_none, 12, &head, "octocat").await;
    mount_user(&srv_none, "pat-bot").await;
    mount_comments(
        &srv_none,
        12,
        json!([{
            "id": 50,
            "body": append_marker(EXHAUSTED_COMMENT_BODY, None, &head, 1).unwrap(),
            "created_at": t0.to_rfc3339(),
            "updated_at": t0.to_rfc3339(),
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        }]),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/12/comments"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&srv_none)
        .await;

    let routing_notify = PrEngineRoutingConfig {
        post_exhausted_comment: true,
        ..Default::default()
    };
    let cfg_none = PrEngineConfig::new(
        routing_notify,
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt_none, store_none) = build_harness(&srv_none.uri(), &clock);
    let rep_none = dispatch_pr(
        &repo(),
        pr(12),
        &cfg_none,
        &store_none,
        &rt_none,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        rep_none,
        DispatchReport::AllExhausted {
            notified: false,
            ..
        }
    ));
    let saved_none = vars_none.state().unwrap();
    assert!(saved_none.pending_dispatches.is_empty());
    assert!(
        saved_none
            .ledger_entry(pr(12), &head)
            .unwrap()
            .exhausted_notified
    );

    // 3c. GET /user returns 403 with empty trusted_marker_authors -> fails closed (ignores marker).
    let srv_403 = MockServer::start().await;
    let vars_403 = VarBackend::new(None);
    vars_403.mount(&srv_403).await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&srv_403)
        .await;
    let (rt_403, _) = build_harness(&srv_403.uri(), &clock);
    let trust = resolve_marker_trust_policy(
        rt_403.github_write.as_ref(),
        &PrEngineRoutingConfig::default(),
    )
    .await
    .unwrap();
    assert_eq!(trust, MarkerTrustPolicy::default());
    let sample_comment = GhIssueComment {
        id: 1,
        body: append_marker("@coderabbitai review", Some(&pname("coderabbit")), &head, 1).unwrap(),
        created_at: t0,
        updated_at: t0,
        user: Some(GhActor {
            id: 1,
            login: "my-app[bot]".to_owned(),
            user_type: "Bot".to_owned(),
        }),
        performed_via_github_app: None,
    };
    assert!(!trust.is_trusted_comment(&sample_comment));

    // When trusted_marker_authors includes "my-app[bot]", GET /user 403 still trusts it.
    let srv_app = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&srv_app)
        .await;
    let (rt_app, _) = build_harness(&srv_app.uri(), &clock);
    let routing_app = PrEngineRoutingConfig {
        trusted_marker_authors: vec!["my-app[bot]".to_owned()],
        ..Default::default()
    };
    let trust_app = resolve_marker_trust_policy(rt_app.github_write.as_ref(), &routing_app)
        .await
        .unwrap();
    assert!(trust_app.is_trusted_comment(&sample_comment));

    // Explicit proof `GhAuthenticatedUser` with Bot type is ignored even on 200.
    let bot_trust = MarkerTrustPolicy::from_authenticated_user(
        Some(&GhAuthenticatedUser {
            id: 1,
            login: "my-app[bot]".to_owned(),
            user_type: "Bot".to_owned(),
        }),
        Vec::<String>::new(),
    );
    assert!(!bot_trust.is_trusted_comment(&sample_comment));
}

#[tokio::test]
async fn scenario_4_coderabbit_passing_rate_limited_check_cascades_via_reconcile() {
    let server = MockServer::start().await;
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(utc(12, 0, 30));
    let head = sha('d');

    let initial = make_pending_state(
        14,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    let vars = VarBackend::new(Some(&initial));
    vars.mount(&server).await;
    mount_open_pr(&server, 14, &head, "octocat").await;
    mount_comments(&server, 14, json!([])).await;
    mount_reviews(&server, 14, json!([])).await;
    // Provisional/synthetic M0.3 payload: passing check run with "Review rate limited" title,
    // verifying the real HTTP request includes both `filter=all` and `check_name=CodeRabbit`.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", "CodeRabbit"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "check_runs": [{
                "id": 300,
                "name": "CodeRabbit",
                "head_sha": head.as_str(),
                "status": "completed",
                "conclusion": "success",
                "started_at": t0.to_rfc3339(),
                "completed_at": utc(12, 0, 15).to_rfc3339(),
                "output": {
                    "title": "Review rate limited — retry in 10 minutes",
                    "summary": "wait 24 hours"
                },
                "app": {"id": 10, "slug": "coderabbitai"}
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    // Cascade into fallback runs marker recovery.
    mount_user(&server, "pat-bot").await;

    let fallback = Arc::new(StubAdapter::new(
        "fallback",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements {
            remote_poll: true,
            ..EvidenceRequirements::default()
        },
    ));
    fallback.push_trigger(TriggerResult::Accepted {
        trigger_comment_id: None,
        dispatched_at_override: None,
        remote_review_id: Some("gr-1".to_owned()),
    });

    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("fallback", ProviderKind::Greptile, TriggerMode::Api),
                fallback.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();

    let (rt, store) = build_harness(&server.uri(), &clock);
    let outcome = reconcile_pr(
        &repo(),
        pr(14),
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
            disposition: AttemptDisposition::QuotaDenied {
                retry_after: Some(d),
                scope: LimitScope::RollingWindow,
                ref reason,
            },
            ..
        } if d == Duration::from_secs(585) && reason == "review_rate_limited"
    ));
    assert!(matches!(
        outcome.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. }) if receipt.provider == pname("fallback")
    ));
    assert_eq!(fallback.triggers(), 1);
}

#[tokio::test]
async fn scenario_5_reconcile_evicts_invalidated_prs_and_providers_without_breaker_or_cascade() {
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(utc(12, 0, 10));
    let head = sha('e');

    let pr_cases = [
        (
            "pr_merged",
            pr_json(
                1,
                REPO_ID,
                &head,
                Some("octocat"),
                "closed",
                true,
                false,
                false,
                &[],
                "main",
            ),
        ),
        (
            "pr_closed",
            pr_json(
                1,
                REPO_ID,
                &head,
                Some("octocat"),
                "closed",
                false,
                false,
                false,
                &[],
                "main",
            ),
        ),
        (
            "head_sha_changed",
            pr_json(
                1,
                REPO_ID,
                &sha('f'),
                Some("octocat"),
                "open",
                false,
                false,
                false,
                &[],
                "main",
            ),
        ),
        (
            "skip_rule_matched",
            pr_json(
                1,
                REPO_ID,
                &head,
                Some("octocat"),
                "open",
                false,
                true,
                false,
                &[],
                "main",
            ),
        ),
        (
            "skip_rule_matched",
            pr_json(
                1,
                REPO_ID,
                &head,
                Some("octocat"),
                "open",
                false,
                false,
                true,
                &[],
                "main",
            ),
        ),
        (
            "skip_rule_matched",
            pr_json(
                1,
                REPO_ID,
                &head,
                Some("dependabot[bot]"),
                "open",
                false,
                false,
                false,
                &[],
                "main",
            ),
        ),
        (
            "skip_rule_matched",
            pr_json(
                1,
                REPO_ID,
                &head,
                Some("octocat"),
                "open",
                false,
                false,
                false,
                &["secondchair-ignore"],
                "main",
            ),
        ),
        (
            "skip_rule_matched",
            pr_json(
                1,
                REPO_ID,
                &head,
                Some("octocat"),
                "open",
                false,
                false,
                false,
                &[],
                "release",
            ),
        ),
    ];

    let triggers = PrDispatchTriggerConfig {
        include_base_branches: vec!["main".to_owned()],
        ..Default::default()
    };

    for (expected_reason, body) in pr_cases {
        let srv = MockServer::start().await;
        let initial = make_pending_state(
            1,
            &head,
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Comment,
            AttemptStatus::Pending,
            1,
            "octocat",
            t0,
        );
        let vars = VarBackend::new(Some(&initial));
        vars.mount(&srv).await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/secondchair/pulls/1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&srv)
            .await;

        let cfg = PrEngineConfig::new(
            PrEngineRoutingConfig::default(),
            triggers.clone(),
            CompactionConfig::default(),
            vec![coderabbit_provider("coderabbit")],
        )
        .unwrap();
        let (rt, store) = build_harness(&srv.uri(), &clock);
        let out = reconcile_pr(
            &repo(),
            pr(1),
            &cfg,
            &store,
            &rt,
            &clock,
            ReconcileOptions::default(),
        )
        .await
        .unwrap();
        assert!(out.cascade.is_none());
        assert!(
            matches!(
                out.settlement,
                ReconcileSettlement::Evicted { ref reason, .. } if reason == expected_reason
            ),
            "expected {expected_reason}, got {:?}",
            out.settlement
        );
        let saved = vars.state().unwrap();
        assert!(saved.pending_dispatches.is_empty());
        assert_eq!(
            saved.providers[&pname("coderabbit")].consecutive_timeouts,
            0
        );
        assert!(
            saved.providers[&pname("coderabbit")]
                .cooldown_until
                .is_none()
        );
    }

    // Provider removed, disabled, and kind-changed.
    let mut disabled_policy = policy("coderabbit", ProviderKind::CodeRabbit, TriggerMode::Comment);
    disabled_policy.enabled = false;
    let disabled_provider = ConfiguredPrProvider::new(
        disabled_policy,
        Arc::new(CodeRabbitAdapter::with_defaults(pname("coderabbit"))),
    )
    .unwrap();
    let kind_changed = ConfiguredPrProvider::new(
        policy("coderabbit", ProviderKind::Greptile, TriggerMode::Api),
        Arc::new(StubAdapter::new(
            "coderabbit",
            ProviderKind::Greptile,
            TriggerMode::Api,
            EvidenceRequirements::default(),
        )),
    )
    .unwrap();
    let trigger_mode_changed = ConfiguredPrProvider::new(
        policy("coderabbit", ProviderKind::CodeRabbit, TriggerMode::Api),
        Arc::new(StubAdapter::new(
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Api,
            EvidenceRequirements::default(),
        )),
    )
    .unwrap();

    for (expected_reason, providers) in [
        ("provider_removed", vec![]),
        ("provider_disabled", vec![disabled_provider]),
        ("provider_kind_changed", vec![kind_changed]),
        ("provider_kind_changed", vec![trigger_mode_changed]),
    ] {
        let srv = MockServer::start().await;
        let initial = make_pending_state(
            1,
            &head,
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Comment,
            AttemptStatus::Pending,
            1,
            "octocat",
            t0,
        );
        let vars = VarBackend::new(Some(&initial));
        vars.mount(&srv).await;
        mount_open_pr(&srv, 1, &head, "octocat").await;

        let cfg = PrEngineConfig::new(
            PrEngineRoutingConfig::default(),
            PrDispatchTriggerConfig::default(),
            CompactionConfig::default(),
            providers,
        )
        .unwrap();
        let (rt, store) = build_harness(&srv.uri(), &clock);
        let out = reconcile_pr(
            &repo(),
            pr(1),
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
            ReconcileSettlement::Evicted { ref reason, .. } if reason == expected_reason
        ));
    }
}

#[tokio::test]
async fn scenario_6_ledger_short_circuits_superseded_eviction_and_manual_retry() {
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0);
    let old_sha = sha('1');
    let head = sha('2');

    // 6a. AlreadyCompleted short-circuits and evicts older-SHA pending receipt.
    let srv = MockServer::start().await;
    let mut state = make_pending_state(
        20,
        &old_sha,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(20),
        sha: head.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: Some(pname("coderabbit")),
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    let vars = VarBackend::new(Some(&state));
    vars.mount(&srv).await;
    mount_open_pr(&srv, 20, &head, "octocat").await;

    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt, store) = build_harness(&srv.uri(), &clock);
    let rep = dispatch_pr(
        &repo(),
        pr(20),
        &cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        rep,
        DispatchReport::AlreadyCompleted { ref provider, .. } if provider == &pname("coderabbit")
    ));
    assert!(
        !vars
            .state()
            .unwrap()
            .pending_dispatches
            .contains_key(&pr(20))
    );

    // 6b. NoOp terminal skipped even on manual dispatch; Uncertain skipped on auto, retried on manual.
    for (terminal, event_action, expect_skip) in [
        (LedgerTerminalState::NoOp, Some("opened"), true),
        (LedgerTerminalState::NoOp, None, true),
        (LedgerTerminalState::Uncertain, Some("opened"), true),
        (LedgerTerminalState::Uncertain, None, false),
    ] {
        let srv2 = MockServer::start().await;
        let mut s = PrState::empty_for_repo(REPO_ID, t0);
        s.revision = 1;
        s.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr(21),
            sha: head.clone(),
            last_attempt: 1,
            attempted_providers: vec![pname("coderabbit")],
            completed_provider: None,
            terminal_state: Some(terminal),
            exhausted_notified: false,
            updated_at: t0,
        });
        let vb = VarBackend::new(Some(&s));
        vb.mount(&srv2).await;
        mount_open_pr(&srv2, 21, &head, "octocat").await;
        if !expect_skip {
            mount_user(&srv2, "pat-bot").await;
            mount_comments(&srv2, 21, json!([])).await;
            mount_reviews(&srv2, 21, json!([])).await;
            mount_check_runs(&srv2, &head, json!({"total_count": 0, "check_runs": []})).await;
            Mock::given(method("POST"))
                .and(path("/repos/acme/secondchair/issues/21/comments"))
                .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                    "id": 700,
                    "body": "ok",
                    "created_at": t0.to_rfc3339(),
                    "updated_at": t0.to_rfc3339(),
                    "user": {"id": 42, "login": "pat-bot", "type": "User"}
                })))
                .mount(&srv2)
                .await;
        }
        let (rt2, store2) = build_harness(&srv2.uri(), &clock);
        let r = dispatch_pr(
            &repo(),
            pr(21),
            &cfg,
            &store2,
            &rt2,
            &clock,
            DispatchOptions {
                event_action,
                dry_run: false,
            },
        )
        .await
        .unwrap();
        if expect_skip {
            assert!(
                matches!(r, DispatchReport::Skipped { ref reason, .. } if reason == terminal.as_str())
            );
        } else {
            assert!(matches!(
                r,
                DispatchReport::Dispatched { ref receipt, .. } if receipt.attempt == 2
            ));
            assert!(
                vb.state()
                    .unwrap()
                    .ledger_entry(pr(21), &head)
                    .unwrap()
                    .terminal_state
                    .is_none()
            );
        }
    }

    // 6c. Manual dispatch retrying a provider that returns Rejected(TransientFailure) runs each once (no infinite loop).
    let srv3 = MockServer::start().await;
    let mut s3 = PrState::empty_for_repo(REPO_ID, t0);
    s3.revision = 1;
    s3.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(22),
        sha: head.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("p1")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    let vb3 = VarBackend::new(Some(&s3));
    vb3.mount(&srv3).await;
    mount_open_pr(&srv3, 22, &head, "octocat").await;
    let p1 = Arc::new(StubAdapter::new(
        "p1",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    p1.push_trigger(TriggerResult::Rejected(
        AttemptDisposition::TransientFailure {
            reason: "transient_failure".to_owned(),
        },
    ));
    let routing_no_marker = PrEngineRoutingConfig {
        comment_marker_idempotency: false,
        ..Default::default()
    };
    let cfg3 = PrEngineConfig::new(
        routing_no_marker,
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(
                policy("p1", ProviderKind::Greptile, TriggerMode::Api),
                p1.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt3, store3) = build_harness(&srv3.uri(), &clock);
    let r3 = dispatch_pr(
        &repo(),
        pr(22),
        &cfg3,
        &store3,
        &rt3,
        &clock,
        DispatchOptions {
            event_action: None,
            dry_run: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(p1.triggers(), 1);
    assert!(matches!(
        r3,
        DispatchReport::AllExhausted { ref skipped, .. }
            if skipped.len() == 1
                && matches!(skipped[0].reason, PrSkipReason::Rejected { .. })
    ));
}

#[tokio::test]
async fn scenario_7_timeout_escalation_provider_wide_and_reset_on_success() {
    let server = MockServer::start().await;
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0 + TimeDelta::seconds(300));
    let head = sha('7');

    // Seed 3 pending PRs from 3 distinct authors under BreakerScope::ProviderAuthor.
    let mut state = PrState::empty_for_repo(REPO_ID, t0);
    state.revision = 1;
    let mut ps = PrProviderState::default();
    for (n, author) in [(1, "alice"), (2, "bob"), (3, "carol")] {
        ps.dispatch_timestamps.push(t0);
        state.pending_dispatches.insert(
            pr(n),
            PendingReceipt {
                attempt_id: format_attempt_id(pr(n), &head, 1),
                pr_number: pr(n),
                sha: head.clone(),
                provider: pname("coderabbit"),
                provider_kind: ProviderKind::CodeRabbit,
                trigger_mode: TriggerMode::Comment,
                attempt: 1,
                status: AttemptStatus::Pending,
                pr_author: author.to_owned(),
                dispatched_at: t0,
                first_in_progress_at: None,
                trigger_comment_id: Some(n),
                baseline_check_run_id: None,
                baseline_status_id: None,
                baseline_review_id: None,
                remote_review_id: None,
                charged_window_start: None,
                charged_credits: 0,
                reservation_settled: false,
            },
        );
        state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr(n),
            sha: head.clone(),
            last_attempt: 1,
            attempted_providers: vec![pname("coderabbit")],
            completed_provider: None,
            terminal_state: None,
            exhausted_notified: false,
            updated_at: t0,
        });
        mount_open_pr(&server, n, &head, author).await;
        mount_comments(&server, n, json!([])).await;
        mount_reviews(&server, n, json!([])).await;
    }
    state.providers.insert(pname("coderabbit"), ps);
    let vars = VarBackend::new(Some(&state));
    vars.mount(&server).await;
    mount_check_runs(&server, &head, json!({"total_count": 0, "check_runs": []})).await;

    let routing = PrEngineRoutingConfig {
        comment_marker_idempotency: false,
        ..Default::default()
    };
    let cfg = PrEngineConfig::new(
        routing,
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt, store) = build_harness(&server.uri(), &clock);

    // 1st timeout (alice): breaker not tripped.
    let o1 = reconcile_pr(
        &repo(),
        pr(1),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        o1.settlement,
        ReconcileSettlement::TimedOut {
            breaker_tripped: false,
            ..
        }
    ));
    assert!(
        vars.state().unwrap().providers[&pname("coderabbit")]
            .cooldown_until
            .is_none()
    );

    // 2nd timeout (bob): breaker still not tripped.
    let o2 = reconcile_pr(
        &repo(),
        pr(2),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        o2.settlement,
        ReconcileSettlement::TimedOut {
            breaker_tripped: false,
            ..
        }
    ));
    assert!(
        vars.state().unwrap().providers[&pname("coderabbit")]
            .cooldown_until
            .is_none()
    );

    // 3rd consecutive timeout (carol): provider-wide Timeout cooldown trips despite ProviderAuthor scope.
    let o3 = reconcile_pr(
        &repo(),
        pr(3),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        o3.settlement,
        ReconcileSettlement::TimedOut {
            breaker_tripped: true,
            ..
        }
    ));
    let saved = vars.state().unwrap();
    let cr_state = &saved.providers[&pname("coderabbit")];
    assert_eq!(cr_state.consecutive_timeouts, 3);
    assert_eq!(cr_state.cooldown_kind, Some(CooldownKind::Timeout));
    assert!(cr_state.cooldown_until.is_some());
    assert!(cr_state.author_cooldowns.is_empty());

    // Succeeded resets consecutive_timeouts to 0.
    let srv_ok = MockServer::start().await;
    let mut s_ok = make_pending_state(
        4,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "dave",
        t0,
    );
    s_ok.providers
        .get_mut(&pname("coderabbit"))
        .unwrap()
        .consecutive_timeouts = 2;
    let vb_ok = VarBackend::new(Some(&s_ok));
    vb_ok.mount(&srv_ok).await;
    mount_open_pr(&srv_ok, 4, &head, "dave").await;
    mount_comments(&srv_ok, 4, json!([])).await;
    mount_reviews(&srv_ok, 4, json!([])).await;
    mount_check_runs(
        &srv_ok,
        &head,
        json!({
            "total_count": 1,
            "check_runs": [{
                "id": 1,
                "name": "CodeRabbit",
                "head_sha": head.as_str(),
                "status": "completed",
                "conclusion": "success",
                "completed_at": (t0 + TimeDelta::seconds(10)).to_rfc3339(),
                "app": {"id": 10, "slug": "coderabbitai"}
            }]
        }),
    )
    .await;
    let (rt_ok, store_ok) = build_harness(&srv_ok.uri(), &clock);
    reconcile_pr(
        &repo(),
        pr(4),
        &cfg,
        &store_ok,
        &rt_ok,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        vb_ok.state().unwrap().providers[&pname("coderabbit")].consecutive_timeouts,
        0
    );
}

#[tokio::test]
async fn scenario_8_incomplete_evidence_defers_then_uncertain_and_skips_undeclared_endpoints() {
    let t0 = utc(12, 0, 0);
    let head = sha('8');

    // 8a. Truncated check_runs (total_count > items.len()) defers at 300s, Uncertain at 1200s.
    let server = MockServer::start().await;
    let clock = StepClock::new(t0 + TimeDelta::seconds(300));
    let initial = make_pending_state(
        30,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    let vars = VarBackend::new(Some(&initial));
    vars.mount(&server).await;
    mount_open_pr(&server, 30, &head, "octocat").await;
    mount_comments(&server, 30, json!([])).await;
    mount_reviews(&server, 30, json!([])).await;
    mount_check_runs(&server, &head, json!({"total_count": 5, "check_runs": []})).await;
    // Undeclared endpoint: commit statuses must NEVER be requested for CodeRabbit.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/statuses"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(0)
        .mount(&server)
        .await;

    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt, store) = build_harness(&server.uri(), &clock);

    let o_defer = reconcile_pr(
        &repo(),
        pr(30),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(o_defer.cascade.is_none());
    assert!(matches!(
        o_defer.settlement,
        ReconcileSettlement::DeferredPollIncomplete { ref reason, .. } if reason == "check_runs_truncated"
    ));

    // Past provider_timeout (300) + hard_timeout_seconds (900) = 1200 -> Uncertain, no cascade, no breaker.
    clock.set(t0 + TimeDelta::seconds(1_200));
    let o_unc = reconcile_pr(
        &repo(),
        pr(30),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(o_unc.cascade.is_none());
    assert!(matches!(
        o_unc.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Uncertain { ref reason },
            ..
        } if reason == "incomplete_evidence_hard_timeout"
    ));
    assert_eq!(
        vars.state().unwrap().providers[&pname("coderabbit")].consecutive_timeouts,
        0
    );

    // 8b. Transient 500 on list_check_runs marks source missing -> DeferredPollIncomplete (not crash/breaker).
    let srv500 = MockServer::start().await;
    let clock500 = StepClock::new(t0 + TimeDelta::seconds(300));
    let vars500 = VarBackend::new(Some(&initial));
    vars500.mount(&srv500).await;
    mount_open_pr(&srv500, 30, &head, "octocat").await;
    mount_comments(&srv500, 30, json!([])).await;
    mount_reviews(&srv500, 30, json!([])).await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .respond_with(ResponseTemplate::new(500).set_body_string("upstream error"))
        .mount(&srv500)
        .await;
    let (rt500, store500) = build_harness(&srv500.uri(), &clock500);
    let o500 = reconcile_pr(
        &repo(),
        pr(30),
        &cfg,
        &store500,
        &rt500,
        &clock500,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        o500.settlement,
        ReconcileSettlement::DeferredPollIncomplete { ref reason, .. } if reason == "check_runs_missing"
    ));

    // 8c. Auth error (403) on list_check_runs propagates with exit code 5.
    let srv403 = MockServer::start().await;
    let vars403 = VarBackend::new(Some(&initial));
    vars403.mount(&srv403).await;
    mount_open_pr(&srv403, 30, &head, "octocat").await;
    mount_comments(&srv403, 30, json!([])).await;
    mount_reviews(&srv403, 30, json!([])).await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .respond_with(ResponseTemplate::new(403))
        .mount(&srv403)
        .await;
    let (rt403, store403) = build_harness(&srv403.uri(), &clock500);
    let err403 = reconcile_pr(
        &repo(),
        pr(30),
        &cfg,
        &store403,
        &rt403,
        &clock500,
        ReconcileOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(err403.exit_code(), exit_code::AUTH);

    // 8d. remote_poll-only adapter makes 0 GitHub list calls and calls poll_remote when remote_review_id is Some.
    let srv_api = MockServer::start().await;
    let s_api = make_pending_state(
        31,
        &head,
        "greptile",
        ProviderKind::Greptile,
        TriggerMode::Api,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    VarBackend::new(Some(&s_api)).mount(&srv_api).await;
    mount_open_pr(&srv_api, 31, &head, "octocat").await;
    let api_adapter = Arc::new(StubAdapter::new(
        "greptile",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements {
            remote_poll: true,
            ..EvidenceRequirements::default()
        },
    ));
    api_adapter.set_poll(RemotePollState::NotFound);
    api_adapter.set_probe(ProbeVerdict::Waiting);
    let cfg_api = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(
                policy("greptile", ProviderKind::Greptile, TriggerMode::Api),
                api_adapter.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let clock_early = StepClock::new(t0 + TimeDelta::seconds(10));
    let (rt_api, store_api) = build_harness(&srv_api.uri(), &clock_early);
    let out_api = reconcile_pr(
        &repo(),
        pr(31),
        &cfg_api,
        &store_api,
        &rt_api,
        &clock_early,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        out_api.settlement,
        ReconcileSettlement::Waiting { .. }
    ));
    assert_eq!(api_adapter.polls(), 1);
}

#[tokio::test]
async fn scenario_9_and_10_live_head_sha_repo_mismatch_and_same_sha_baselines() {
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0);
    let live_sha = sha('9');

    // 9a. Repository ID mismatch rejected with 0 writes and 0 vendor calls.
    let srv_mm = MockServer::start().await;
    let mut wrong_repo = PrState::empty_for_repo(999_999, t0);
    wrong_repo.revision = 3;
    let vars_mm = VarBackend::new(Some(&wrong_repo));
    vars_mm.mount(&srv_mm).await;
    mount_open_pr(&srv_mm, 40, &live_sha, "octocat").await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/40/comments"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&srv_mm)
        .await;
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt_mm, store_mm) = build_harness(&srv_mm.uri(), &clock);
    let err = dispatch_pr(
        &repo(),
        pr(40),
        &cfg,
        &store_mm,
        &rt_mm,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        EngineError::State(StateError::RepositoryMismatch {
            expected: REPO_ID,
            actual: 999_999
        })
    ));
    assert_eq!(vars_mm.write_count(), 0);

    // 9b. Attempt counter exceeding MAX_MARKER_ATTEMPT is rejected with 0 writes / 0 vendor calls.
    let srv_max = MockServer::start().await;
    let mut s_max = PrState::empty_for_repo(REPO_ID, t0);
    s_max.revision = 1;
    s_max.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(41),
        sha: live_sha.clone(),
        last_attempt: MAX_MARKER_ATTEMPT,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    let vars_max = VarBackend::new(Some(&s_max));
    vars_max.mount(&srv_max).await;
    mount_open_pr(&srv_max, 41, &live_sha, "octocat").await;
    let no_marker_routing = PrEngineRoutingConfig {
        comment_marker_idempotency: false,
        ..Default::default()
    };
    let cfg_no_marker = PrEngineConfig::new(
        no_marker_routing,
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt_max, store_max) = build_harness(&srv_max.uri(), &clock);
    let err_max = dispatch_pr(
        &repo(),
        pr(41),
        &cfg_no_marker,
        &store_max,
        &rt_max,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_max,
        EngineError::AttemptLimitExceeded {
            attempt: 1_000_000,
            max: 999_999,
            ..
        }
    ));
    assert_eq!(vars_max.write_count(), 0);

    // 10. Same-SHA re-dispatch (attempt > 1) captures BaselineIds (filter=all + check_name) before trigger
    // so prior-attempt review/check run do not falsely satisfy the new attempt.
    let srv_bl = MockServer::start().await;
    let mut s_bl = PrState::empty_for_repo(REPO_ID, t0);
    s_bl.revision = 1;
    s_bl.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(42),
        sha: live_sha.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    let vars_bl = VarBackend::new(Some(&s_bl));
    vars_bl.mount(&srv_bl).await;
    mount_open_pr(&srv_bl, 42, &live_sha, "octocat").await;
    mount_user(&srv_bl, "pat-bot").await;
    mount_comments(&srv_bl, 42, json!([])).await;
    mount_reviews(
        &srv_bl,
        42,
        json!([
            {
                "id": 10,
                "user": {"id": 99, "login": "coderabbitai[bot]", "type": "Bot"},
                "state": "COMMENTED",
                "body": "old",
                "commit_id": live_sha.as_str(),
                "submitted_at": t0.to_rfc3339()
            },
            {
                "id": 25,
                "user": {"id": 99, "login": "coderabbitai[bot]", "type": "Bot"},
                "state": "COMMENTED",
                "body": "old newer",
                "commit_id": live_sha.as_str(),
                "submitted_at": t0.to_rfc3339()
            }
        ]),
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{live_sha}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", "CodeRabbit"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "check_runs": [
                {
                    "id": 101,
                    "name": "CodeRabbit",
                    "head_sha": live_sha.as_str(),
                    "status": "completed",
                    "conclusion": "success",
                    // Same second as re-dispatch with id < baseline (202): must also be excluded
                    // by the `id <= baseline_check_run_id` watermark.
                    "completed_at": t0.to_rfc3339(),
                    "app": {"id": 10, "slug": "coderabbitai"}
                },
                {
                    "id": 202,
                    "name": "CodeRabbit",
                    "head_sha": live_sha.as_str(),
                    "status": "completed",
                    "conclusion": "success",
                    // Exact same second as re-dispatch: must be excluded by baseline_check_run_id = Some(202).
                    "completed_at": t0.to_rfc3339(),
                    "app": {"id": 10, "slug": "coderabbitai"}
                }
            ]
        })))
        .mount(&srv_bl)
        .await;
    // Undeclared commit_statuses never fetched during baseline capture.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{live_sha}/statuses"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(0)
        .mount(&srv_bl)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/42/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 800,
            "body": "ok",
            "created_at": t0.to_rfc3339(),
            "updated_at": t0.to_rfc3339(),
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        })))
        .mount(&srv_bl)
        .await;

    let (rt_bl, store_bl) = build_harness(&srv_bl.uri(), &clock);
    let rep = dispatch_pr(
        &repo(),
        pr(42),
        &cfg,
        &store_bl,
        &rt_bl,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    let DispatchReport::Dispatched { receipt, .. } = rep else {
        panic!("expected Dispatched, got {rep:?}");
    };
    assert_eq!(receipt.attempt, 2);
    assert_eq!(receipt.sha, live_sha);
    assert_eq!(receipt.baseline_check_run_id, Some(202));
    assert_eq!(receipt.baseline_review_id, Some(25));
    assert_eq!(receipt.baseline_status_id, None);

    // Reconcile immediately at t0 with the exact same prior-attempt review (id=25) and check run (id=202):
    // baselines prevent false completion -> stays Waiting!
    let rec = reconcile_pr(
        &repo(),
        pr(42),
        &cfg,
        &store_bl,
        &rt_bl,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        rec.settlement,
        ReconcileSettlement::Waiting { .. }
    ));
}

#[tokio::test]
async fn scenario_11_reconcile_cascade_unconfirmed_and_submitting_timeout() {
    let t0 = utc(12, 0, 0);
    let head = sha('5');

    // 11a. TimedOut cascades into second CodeRabbit provider whose POST returns 502 -> Unconfirmed.
    let srv = MockServer::start().await;
    let clock = StepClock::new(t0 + TimeDelta::seconds(300));
    let initial = make_pending_state(
        50,
        &head,
        "primary",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    let vars = VarBackend::new(Some(&initial));
    vars.mount(&srv).await;
    mount_open_pr(&srv, 50, &head, "octocat").await;
    mount_comments(&srv, 50, json!([])).await;
    mount_reviews(&srv, 50, json!([])).await;
    mount_check_runs(&srv, &head, json!({"total_count": 0, "check_runs": []})).await;
    mount_user(&srv, "pat-bot").await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/50/comments"))
        .respond_with(ResponseTemplate::new(502).set_body_string("bad gateway"))
        .expect(1)
        .mount(&srv)
        .await;

    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("primary"),
            coderabbit_provider("secondary"),
        ],
    )
    .unwrap();
    let (rt, store) = build_harness(&srv.uri(), &clock);
    let out = reconcile_pr(
        &repo(),
        pr(50),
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
        ReconcileSettlement::TimedOut { .. }
    ));
    assert!(matches!(
        out.cascade,
        Some(DispatchReport::Unconfirmed { ref receipt, ref reason, .. })
            if receipt.provider == pname("secondary")
                && receipt.status == AttemptStatus::Unconfirmed
                && reason == "transient_failure"
    ));

    // 11b. Unconfirmed past provider_timeout -> Uncertain (no cascade, no breaker).
    clock.advance_secs(300);
    let out2 = reconcile_pr(
        &repo(),
        pr(50),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(out2.cascade.is_none());
    assert!(matches!(
        out2.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Uncertain { ref reason },
            ..
        } if reason == "unconfirmed_submission_timeout"
    ));
    assert_eq!(
        vars.state().unwrap().providers[&pname("secondary")].consecutive_timeouts,
        0
    );

    // 11c. Dispatch with `Submitting` still on disk returns AlreadyPending (never triggers second provider).
    let srv_sub = MockServer::start().await;
    let s_sub = make_pending_state(
        51,
        &head,
        "primary",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Submitting,
        1,
        "octocat",
        t0,
    );
    VarBackend::new(Some(&s_sub)).mount(&srv_sub).await;
    mount_open_pr(&srv_sub, 51, &head, "octocat").await;
    let sec = Arc::new(StubAdapter::new(
        "secondary",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    let cfg_sub = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("primary"),
            ConfiguredPrProvider::new(
                policy("secondary", ProviderKind::Greptile, TriggerMode::Api),
                sec.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt_sub, store_sub) = build_harness(&srv_sub.uri(), &clock);
    let rep_sub = dispatch_pr(
        &repo(),
        pr(51),
        &cfg_sub,
        &store_sub,
        &rt_sub,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        rep_sub,
        DispatchReport::AlreadyPending { ref receipt } if receipt.status == AttemptStatus::Submitting
    ));
    assert_eq!(sec.triggers(), 0);
}

#[tokio::test]
async fn scenario_12_and_13_dry_run_and_exhausted_comment_idempotency() {
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0);
    let head = sha('6');

    // 12a. dispatch --dry-run makes 0 writes, 0 posts, 0 triggers.
    let srv = MockServer::start().await;
    let vars = VarBackend::new(None);
    vars.mount(&srv).await;
    mount_open_pr(&srv, 60, &head, "octocat").await;
    mount_user(&srv, "pat-bot").await;
    mount_comments(&srv, 60, json!([])).await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/60/comments"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&srv)
        .await;
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt, store) = build_harness(&srv.uri(), &clock);
    let dry = dispatch_pr(
        &repo(),
        pr(60),
        &cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions {
            event_action: Some("opened"),
            dry_run: true,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        dry,
        DispatchReport::DryRunSelected { ref provider, attempt: 1, .. } if provider == &pname("coderabbit")
    ));
    assert_eq!(vars.write_count(), 0);

    // 12b. reconcile --dry-run makes 0 writes, 0 posts, 0 cascades even when timed out.
    let srv_rec = MockServer::start().await;
    let initial = make_pending_state(
        61,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    let vars_rec = VarBackend::new(Some(&initial));
    vars_rec.mount(&srv_rec).await;
    mount_open_pr(&srv_rec, 61, &head, "octocat").await;
    mount_comments(&srv_rec, 61, json!([])).await;
    mount_reviews(&srv_rec, 61, json!([])).await;
    mount_check_runs(&srv_rec, &head, json!({"total_count": 0, "check_runs": []})).await;
    let fallback = Arc::new(StubAdapter::new(
        "fallback",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    let cfg_rec = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("fallback", ProviderKind::Greptile, TriggerMode::Api),
                fallback.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let clock_late = StepClock::new(t0 + TimeDelta::seconds(300));
    let (rt_rec, store_rec) = build_harness(&srv_rec.uri(), &clock_late);
    let dry_rec = reconcile_pr(
        &repo(),
        pr(61),
        &cfg_rec,
        &store_rec,
        &rt_rec,
        &clock_late,
        ReconcileOptions { dry_run: true },
    )
    .await
    .unwrap();
    assert!(matches!(
        dry_rec.settlement,
        ReconcileSettlement::TimedOut { .. }
    ));
    assert!(dry_rec.cascade.is_none());
    assert_eq!(vars_rec.write_count(), 0);
    assert_eq!(fallback.triggers(), 0);

    // 13. post_exhausted_comment posts once with provider=none and does not re-post.
    let srv_ex = MockServer::start().await;
    let mut s_ex = PrState::empty_for_repo(REPO_ID, t0);
    s_ex.revision = 1;
    let ps_cd = PrProviderState {
        cooldown_until: Some(t0 + TimeDelta::minutes(30)),
        cooldown_kind: Some(CooldownKind::RateLimit),
        ..Default::default()
    };
    s_ex.providers.insert(pname("coderabbit"), ps_cd);
    let vars_ex = VarBackend::new(Some(&s_ex));
    vars_ex.mount(&srv_ex).await;
    mount_open_pr(&srv_ex, 62, &head, "octocat").await;

    let posted_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let bodies_clone = Arc::clone(&posted_bodies);
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/62/comments"))
        .respond_with(move |req: &Request| {
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            bodies_clone
                .lock()
                .unwrap()
                .push(v["body"].as_str().unwrap().to_owned());
            ResponseTemplate::new(201).set_body_json(json!({
                "id": 999,
                "body": "ok",
                "created_at": t0.to_rfc3339(),
                "updated_at": t0.to_rfc3339(),
                "user": {"id": 42, "login": "pat-bot", "type": "User"}
            }))
        })
        .expect(1)
        .mount(&srv_ex)
        .await;

    let routing_ex = PrEngineRoutingConfig {
        comment_marker_idempotency: false,
        post_exhausted_comment: true,
        ..Default::default()
    };
    let cfg_ex = PrEngineConfig::new(
        routing_ex,
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt_ex, store_ex) = build_harness(&srv_ex.uri(), &clock);
    let first = dispatch_pr(
        &repo(),
        pr(62),
        &cfg_ex,
        &store_ex,
        &rt_ex,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        first,
        DispatchReport::AllExhausted { notified: true, .. }
    ));
    let expected_body = append_marker(EXHAUSTED_COMMENT_BODY, None, &head, 1).unwrap();
    assert_eq!(posted_bodies.lock().unwrap().as_slice(), &[expected_body]);
    assert!(
        vars_ex
            .state()
            .unwrap()
            .ledger_entry(pr(62), &head)
            .unwrap()
            .exhausted_notified
    );

    let second = dispatch_pr(
        &repo(),
        pr(62),
        &cfg_ex,
        &store_ex,
        &rt_ex,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        second,
        DispatchReport::AllExhausted {
            notified: false,
            ..
        }
    ));
    assert_eq!(posted_bodies.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn scenario_14_reconcile_all_pending_and_sha_isolate_errors_in_deterministic_order() {
    let server = MockServer::start().await;
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0 + TimeDelta::seconds(10));
    let sha_a = sha('a');
    let sha_b = sha('b');

    let mut state = PrState::empty_for_repo(REPO_ID, t0);
    state.revision = 1;
    for (n, s) in [(30u64, &sha_a), (10, &sha_a), (20, &sha_b)] {
        state.pending_dispatches.insert(
            pr(n),
            PendingReceipt {
                attempt_id: format_attempt_id(pr(n), s, 1),
                pr_number: pr(n),
                sha: s.clone(),
                provider: pname("coderabbit"),
                provider_kind: ProviderKind::CodeRabbit,
                trigger_mode: TriggerMode::Comment,
                attempt: 1,
                status: AttemptStatus::Pending,
                pr_author: "octocat".to_owned(),
                dispatched_at: t0,
                first_in_progress_at: None,
                trigger_comment_id: Some(n),
                baseline_check_run_id: None,
                baseline_status_id: None,
                baseline_review_id: None,
                remote_review_id: None,
                charged_window_start: None,
                charged_credits: 0,
                reservation_settled: false,
            },
        );
        state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr(n),
            sha: s.clone(),
            last_attempt: 1,
            attempted_providers: vec![pname("coderabbit")],
            completed_provider: None,
            terminal_state: None,
            exhausted_notified: false,
            updated_at: t0,
        });
    }
    VarBackend::new(Some(&state)).mount(&server).await;
    // PR 10: succeeds (Waiting).
    mount_open_pr(&server, 10, &sha_a, "octocat").await;
    mount_comments(&server, 10, json!([])).await;
    mount_reviews(&server, 10, json!([])).await;
    // PR 20: fails GET /pulls/20 with 404 (isolated into batch.errors).
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/20"))
        .respond_with(ResponseTemplate::new(404).set_body_string(READ_TOKEN))
        .mount(&server)
        .await;
    // PR 30: succeeds (Waiting).
    mount_open_pr(&server, 30, &sha_a, "octocat").await;
    mount_comments(&server, 30, json!([])).await;
    mount_reviews(&server, 30, json!([])).await;
    mount_check_runs(&server, &sha_a, json!({"total_count": 0, "check_runs": []})).await;

    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt, store) = build_harness(&server.uri(), &clock);

    let batch = reconcile_all_pending(
        &repo(),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(batch.errors.len(), 1);
    assert_eq!(batch.errors[0].pr_number, pr(20));
    assert_eq!(batch.errors[0].provider, Some(pname("coderabbit")));
    assert!(!batch.errors[0].message.contains(READ_TOKEN));
    assert!(!batch.errors[0].message.contains(WRITE_TOKEN));

    let result_prs: Vec<PrNumber> = batch
        .results
        .iter()
        .map(|o| match o.settlement {
            ReconcileSettlement::Waiting { pr_number, .. } => pr_number,
            ref other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(result_prs, vec![pr(10), pr(30)]);

    // reconcile_sha only touches PRs matching sha_a (10, 30) and never touches PR 20.
    let by_sha = reconcile_sha(
        &repo(),
        &sha_a,
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(by_sha.errors.is_empty());
    assert_eq!(by_sha.results.len(), 2);
}

#[tokio::test]
async fn scenario_15_sentinel_token_redaction_and_post_trigger_save_failure() {
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0);
    let head = sha('9');

    let server = MockServer::start().await;
    let vars = VarBackend::new(None);
    vars.mount(&server).await;
    // Fail PATCH after trigger() succeeds (with sentinel token echoed in HTTP body) so Submitting stays on disk.
    vars.set_fail_patch(Some(500));
    mount_open_pr(&server, 70, &head, "octocat").await;
    mount_user(&server, "pat-bot").await;
    mount_comments(&server, 70, json!([])).await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/70/comments"))
        .respond_with(SequenceResponder::new(vec![
            ResponseTemplate::new(201).set_body_json(json!({
                "id": 444,
                "body": "ok",
                "created_at": t0.to_rfc3339(),
                "updated_at": t0.to_rfc3339(),
                "user": {"id": 42, "login": "pat-bot", "type": "User"}
            })),
        ]))
        .mount(&server)
        .await;

    let fallback = Arc::new(StubAdapter::new(
        "fallback",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("fallback", ProviderKind::Greptile, TriggerMode::Api),
                fallback.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt, store) = build_harness(&server.uri(), &clock);

    let buf = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_max_level(tracing::Level::DEBUG)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let err = dispatch_pr(
        &repo(),
        pr(70),
        &cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    // Did NOT cascade to fallback; durable Submitting remains persisted on disk.
    assert_eq!(fallback.triggers(), 0);
    assert_eq!(
        vars.state().unwrap().pending_dispatches[&pr(70)].status,
        AttemptStatus::Submitting
    );

    // Also verify reports built from raw sentinel reasons never leak.
    let raw_ambig_report = DispatchReport::Unconfirmed {
        receipt: vars.state().unwrap().pending_dispatches[&pr(70)].clone(),
        reason: "transient_failure".to_owned(),
        skipped: vec![SkippedProvider {
            provider: pname("coderabbit"),
            reason: PrSkipReason::Rejected {
                disposition: AttemptDisposition::TransientFailure {
                    reason: format!("raw {READ_TOKEN} {WRITE_TOKEN}"),
                }
                .sanitized(),
            },
        }],
    };
    let outcome = ReconcileOutcome {
        settlement: ReconcileSettlement::NoPending,
        cascade: Some(raw_ambig_report),
    };

    let logs = buf.contents();
    let combined = format!(
        "{err} | {err:?} | {cfg:?} | {rt:?} | {store:?} | {outcome:?} | {} | {logs}",
        serde_json::to_string(&outcome).unwrap()
    );
    assert!(!combined.contains(READ_TOKEN), "READ_TOKEN leaked");
    assert!(!combined.contains(WRITE_TOKEN), "WRITE_TOKEN leaked");
}

#[tokio::test]
async fn extra_edge_cases_ghost_author_noop_superseded_cascade_exhausted_post_fail_and_unconfirmed_dry_run()
 {
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0);
    let old_sha = sha('0');
    let head = sha('1');

    // A. Ghost author (None -> "unknown"), older-SHA supersede preserved across A(Rejected) -> B(Accepted),
    // and Ambiguous raw secret reason is sanitized via classify_transient_reason.
    let srv = MockServer::start().await;
    let initial = make_pending_state(
        80,
        &old_sha,
        "a",
        ProviderKind::Greptile,
        TriggerMode::Api,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    let vars = VarBackend::new(Some(&initial));
    vars.mount(&srv).await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/80"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(
            80,
            REPO_ID,
            &head,
            None,
            "open",
            false,
            false,
            false,
            &[],
            "main",
        )))
        .mount(&srv)
        .await;
    let a = Arc::new(StubAdapter::new(
        "a",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    a.push_trigger(TriggerResult::Rejected(
        AttemptDisposition::TransientFailure {
            reason: "connect_error".to_owned(),
        },
    ));
    let b = Arc::new(StubAdapter::new(
        "b",
        ProviderKind::Cubic,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    b.push_trigger(TriggerResult::Accepted {
        trigger_comment_id: None,
        dispatched_at_override: None,
        remote_review_id: Some("b-1".to_owned()),
    });
    let routing = PrEngineRoutingConfig {
        comment_marker_idempotency: false,
        ..Default::default()
    };
    let cfg = PrEngineConfig::new(
        routing.clone(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(
                policy("a", ProviderKind::Greptile, TriggerMode::Api),
                a.clone(),
            )
            .unwrap(),
            ConfiguredPrProvider::new(
                policy("b", ProviderKind::Cubic, TriggerMode::Api),
                b.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt, store) = build_harness(&srv.uri(), &clock);
    let rep = dispatch_pr(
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
    let DispatchReport::Dispatched {
        receipt,
        superseded,
        skipped,
    } = rep
    else {
        panic!("expected Dispatched, got {rep:?}");
    };
    assert_eq!(receipt.provider, pname("b"));
    assert_eq!(receipt.pr_author, "unknown");
    assert_eq!(superseded.unwrap().sha, old_sha);
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].provider, pname("a"));

    // B. Raw secret inside Ambiguous trigger result is sanitized in DispatchReport::Unconfirmed.
    let srv_amb = MockServer::start().await;
    VarBackend::new(None).mount(&srv_amb).await;
    mount_open_pr(&srv_amb, 81, &head, "octocat").await;
    let amb = Arc::new(StubAdapter::new(
        "a",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    amb.push_trigger(TriggerResult::Ambiguous {
        reason: format!("leaked {READ_TOKEN} {WRITE_TOKEN}"),
    });
    let cfg_amb = PrEngineConfig::new(
        routing.clone(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(policy("a", ProviderKind::Greptile, TriggerMode::Api), amb)
                .unwrap(),
        ],
    )
    .unwrap();
    let (rt_amb, store_amb) = build_harness(&srv_amb.uri(), &clock);
    let rep_amb = dispatch_pr(
        &repo(),
        pr(81),
        &cfg_amb,
        &store_amb,
        &rt_amb,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    let amb_json = serde_json::to_string(&rep_amb).unwrap();
    assert!(!amb_json.contains(READ_TOKEN));
    assert!(!amb_json.contains(WRITE_TOKEN));
    assert!(matches!(
        rep_amb,
        DispatchReport::Unconfirmed { ref reason, .. } if reason == "transient_failure"
    ));

    // C. Rejected(NoOp) returns Skipped without cascading to second provider.
    let srv_noop = MockServer::start().await;
    VarBackend::new(None).mount(&srv_noop).await;
    mount_open_pr(&srv_noop, 82, &head, "octocat").await;
    let noop_a = Arc::new(StubAdapter::new(
        "a",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    noop_a.push_trigger(TriggerResult::Rejected(AttemptDisposition::NoOp {
        reason: "NO_REVIEWABLE_FILES".to_owned(),
    }));
    let noop_b = Arc::new(StubAdapter::new(
        "b",
        ProviderKind::Cubic,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    let cfg_noop = PrEngineConfig::new(
        routing.clone(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(
                policy("a", ProviderKind::Greptile, TriggerMode::Api),
                noop_a,
            )
            .unwrap(),
            ConfiguredPrProvider::new(
                policy("b", ProviderKind::Cubic, TriggerMode::Api),
                noop_b.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt_noop, store_noop) = build_harness(&srv_noop.uri(), &clock);
    let rep_noop = dispatch_pr(
        &repo(),
        pr(82),
        &cfg_noop,
        &store_noop,
        &rt_noop,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(noop_b.triggers(), 0);
    assert!(matches!(
        rep_noop,
        DispatchReport::Skipped { ref reason, .. } if reason == "NO_REVIEWABLE_FILES"
    ));

    // D. Failed POST for post_exhausted_comment returns notified=false without crashing.
    let srv_exf = MockServer::start().await;
    let mut s_exf = PrState::empty_for_repo(REPO_ID, t0);
    s_exf.revision = 1;
    let p_cd = PrProviderState {
        cooldown_until: Some(t0 + TimeDelta::minutes(10)),
        cooldown_kind: Some(CooldownKind::RateLimit),
        ..Default::default()
    };
    s_exf.providers.insert(pname("coderabbit"), p_cd);
    let vb_exf = VarBackend::new(Some(&s_exf));
    vb_exf.mount(&srv_exf).await;
    mount_open_pr(&srv_exf, 83, &head, "octocat").await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/83/comments"))
        .respond_with(ResponseTemplate::new(500).set_body_string(WRITE_TOKEN))
        .expect(1)
        .mount(&srv_exf)
        .await;
    let mut r_exf = routing.clone();
    r_exf.post_exhausted_comment = true;
    let cfg_exf = PrEngineConfig::new(
        r_exf,
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt_exf, store_exf) = build_harness(&srv_exf.uri(), &clock);
    let rep_exf = dispatch_pr(
        &repo(),
        pr(83),
        &cfg_exf,
        &store_exf,
        &rt_exf,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        rep_exf,
        DispatchReport::AllExhausted {
            notified: false,
            ..
        }
    ));
    assert!(
        vb_exf
            .state()
            .unwrap()
            .ledger_entry(pr(83), &head)
            .is_none()
    );

    // E. reconcile_all_pending with two Submitting receipts sharing a cached GET /user (expect(1)),
    // including a comment adapter that does NOT declare issue_comments (fetched with since: None),
    // and dry_run previewing immediate Succeeded settlement with 0 writes.
    let srv_u = MockServer::start().await;
    let mut s_u = make_pending_state(
        84,
        &head,
        "cubic",
        ProviderKind::Cubic,
        TriggerMode::Comment,
        AttemptStatus::Submitting,
        1,
        "octocat",
        t0,
    );
    s_u.pending_dispatches.insert(
        pr(85),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(85), &head, 1),
            pr_number: pr(85),
            sha: head.clone(),
            provider: pname("cubic"),
            provider_kind: ProviderKind::Cubic,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Submitting,
            pr_author: "octocat".to_owned(),
            dispatched_at: t0,
            first_in_progress_at: None,
            trigger_comment_id: None,
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        },
    );
    s_u.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(85),
        sha: head.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("cubic")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    let vb_u = VarBackend::new(Some(&s_u));
    vb_u.mount(&srv_u).await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 42, "login": "pat-bot", "type": "User"
        })))
        .expect(1)
        .mount(&srv_u)
        .await;
    let marker = append_marker("@cubic review", Some(&pname("cubic")), &head, 1).unwrap();
    for n in [84u64, 85] {
        mount_open_pr(&srv_u, n, &head, "octocat").await;
        Mock::given(method("GET"))
            .and(path(format!("/repos/acme/secondchair/issues/{n}/comments")))
            .and(query_param_is_missing("since"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
                "id": 900 + n,
                "body": marker,
                "created_at": (t0 + TimeDelta::seconds(2)).to_rfc3339(),
                "updated_at": (t0 + TimeDelta::seconds(2)).to_rfc3339(),
                "user": {"id": 42, "login": "pat-bot", "type": "User"}
            }])))
            .mount(&srv_u)
            .await;
    }
    let cubic = Arc::new(StubAdapter::new(
        "cubic",
        ProviderKind::Cubic,
        TriggerMode::Comment,
        EvidenceRequirements::default(),
    ));
    cubic.set_probe(ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
        evidence: "check_run_success".to_owned(),
        billable_credits: None,
    }));
    let cfg_u = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(
                policy("cubic", ProviderKind::Cubic, TriggerMode::Comment),
                cubic,
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let clock_u = StepClock::new(t0 + TimeDelta::seconds(10));
    let (rt_u, store_u) = build_harness(&srv_u.uri(), &clock_u);
    let batch_dry = reconcile_all_pending(
        &repo(),
        &cfg_u,
        &store_u,
        &rt_u,
        &clock_u,
        ReconcileOptions { dry_run: true },
    )
    .await
    .unwrap();
    assert!(batch_dry.errors.is_empty());
    assert_eq!(batch_dry.results.len(), 2);
    assert!(batch_dry.results.iter().all(|o| matches!(
        o.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Succeeded { .. },
            ..
        }
    )));
    assert_eq!(vb_u.write_count(), 0);

    // F. reconcile_all_pending propagates 401 auth errors and RepositoryMismatch immediately.
    let srv_fatal = MockServer::start().await;
    let s_fatal = make_pending_state(
        86,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    VarBackend::new(Some(&s_fatal)).mount(&srv_fatal).await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/86"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&srv_fatal)
        .await;
    let cfg_f = PrEngineConfig::new(
        routing,
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt_f, store_f) = build_harness(&srv_fatal.uri(), &clock_u);
    let err_f = reconcile_all_pending(
        &repo(),
        &cfg_f,
        &store_f,
        &rt_f,
        &clock_u,
        ReconcileOptions::default(),
    )
    .await
    .unwrap_err();
    assert_eq!(err_f.exit_code(), exit_code::AUTH);

    // G. reconcile_pr returns NoPending without calling GET /pulls/{n}.
    let srv_np = MockServer::start().await;
    VarBackend::new(None).mount(&srv_np).await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/99"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&srv_np)
        .await;
    let (rt_np, store_np) = build_harness(&srv_np.uri(), &clock_u);
    let np = reconcile_pr(
        &repo(),
        pr(99),
        &cfg_f,
        &store_np,
        &rt_np,
        &clock_u,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(np.settlement, ReconcileSettlement::NoPending);
    assert!(np.cascade.is_none());

    // H. Submitting with NO marker comment still settles immediately when companion review already arrived.
    let srv_nom = MockServer::start().await;
    let s_nom = make_pending_state(
        87,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Unconfirmed,
        1,
        "octocat",
        t0,
    );
    let vb_nom = VarBackend::new(Some(&s_nom));
    vb_nom.mount(&srv_nom).await;
    mount_open_pr(&srv_nom, 87, &head, "octocat").await;
    mount_user(&srv_nom, "pat-bot").await;
    mount_comments(&srv_nom, 87, json!([])).await;
    mount_reviews(
        &srv_nom,
        87,
        json!([{
            "id": 91,
            "user": {"id": 99, "login": "coderabbitai[bot]", "type": "Bot"},
            "state": "COMMENTED",
            "body": "Done",
            "commit_id": head.as_str(),
            "submitted_at": (t0 + TimeDelta::seconds(5)).to_rfc3339()
        }]),
    )
    .await;
    mount_check_runs(&srv_nom, &head, json!({"total_count": 0, "check_runs": []})).await;
    let cfg_default = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt_nom, store_nom) = build_harness(&srv_nom.uri(), &clock_u);
    let out_nom = reconcile_pr(
        &repo(),
        pr(87),
        &cfg_default,
        &store_nom,
        &rt_nom,
        &clock_u,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        out_nom.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Succeeded { .. },
            ..
        }
    ));
    assert_eq!(
        vb_nom
            .state()
            .unwrap()
            .ledger_entry(pr(87), &head)
            .unwrap()
            .completed_provider,
        Some(pname("coderabbit"))
    );

    // I. reconcile_all_pending propagates RepositoryMismatch immediately.
    let srv_rm = MockServer::start().await;
    let s_rm = make_pending_state(
        88,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    VarBackend::new(Some(&s_rm)).mount(&srv_rm).await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/88"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(
            88,
            REPO_ID + 1,
            &head,
            Some("octocat"),
            "open",
            false,
            false,
            false,
            &[],
            "main",
        )))
        .mount(&srv_rm)
        .await;
    let (rt_rm, store_rm) = build_harness(&srv_rm.uri(), &clock_u);
    let err_rm = reconcile_all_pending(
        &repo(),
        &cfg_f,
        &store_rm,
        &rt_rm,
        &clock_u,
        ReconcileOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err_rm,
        EngineError::State(StateError::RepositoryMismatch { .. })
    ));

    // J. Pending with InProgress sets first_in_progress_at once and times out at hard_timeout_seconds.
    let srv_ip = MockServer::start().await;
    let s_ip = make_pending_state(
        89,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    let vb_ip = VarBackend::new(Some(&s_ip));
    vb_ip.mount(&srv_ip).await;
    mount_open_pr(&srv_ip, 89, &head, "octocat").await;
    mount_comments(&srv_ip, 89, json!([])).await;
    mount_reviews(&srv_ip, 89, json!([])).await;
    mount_check_runs(
        &srv_ip,
        &head,
        json!({
            "total_count": 1,
            "check_runs": [{
                "id": 12,
                "name": "CodeRabbit",
                "head_sha": head.as_str(),
                "status": "in_progress",
                "started_at": (t0 + TimeDelta::seconds(5)).to_rfc3339(),
                "app": {"id": 10, "slug": "coderabbitai"}
            }]
        }),
    )
    .await;
    let clock_ip = StepClock::new(t0 + TimeDelta::seconds(10));
    let (rt_ip, store_ip) = build_harness(&srv_ip.uri(), &clock_ip);
    let o_ip1 = reconcile_pr(
        &repo(),
        pr(89),
        &cfg_f,
        &store_ip,
        &rt_ip,
        &clock_ip,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        o_ip1.settlement,
        ReconcileSettlement::InProgress { .. }
    ));
    assert_eq!(
        vb_ip.state().unwrap().pending_dispatches[&pr(89)].first_in_progress_at,
        Some(t0 + TimeDelta::seconds(10))
    );
    // Past provider_timeout (300s) but before hard_timeout (900s from first_in_progress_at) -> still InProgress.
    clock_ip.set(t0 + TimeDelta::seconds(500));
    let o_ip2 = reconcile_pr(
        &repo(),
        pr(89),
        &cfg_f,
        &store_ip,
        &rt_ip,
        &clock_ip,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        o_ip2.settlement,
        ReconcileSettlement::InProgress { .. }
    ));
    // At first_in_progress_at + 900s -> TimedOut.
    clock_ip.set(t0 + TimeDelta::seconds(910));
    let o_ip3 = reconcile_pr(
        &repo(),
        pr(89),
        &cfg_f,
        &store_ip,
        &rt_ip,
        &clock_ip,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        o_ip3.settlement,
        ReconcileSettlement::TimedOut { .. }
    ));

    // K. cleared_before_attempt > 0 triggers baseline capture even when attempt == 1.
    let srv_cb = MockServer::start().await;
    let mut s_cb = PrState::empty_for_repo(REPO_ID, t0);
    s_cb.revision = 1;
    let mut ps_cb = PrProviderState::default();
    ps_cb
        .cleared_before_attempt
        .insert(ledger_key(pr(90), &head), 1);
    s_cb.providers.insert(pname("coderabbit"), ps_cb);
    s_cb.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(90),
        sha: head.clone(),
        last_attempt: 0,
        attempted_providers: Vec::new(),
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    VarBackend::new(Some(&s_cb)).mount(&srv_cb).await;
    mount_open_pr(&srv_cb, 90, &head, "octocat").await;
    mount_reviews(
        &srv_cb,
        90,
        json!([{
            "id": 31,
            "user": {"id": 99, "login": "coderabbitai[bot]", "type": "Bot"},
            "state": "COMMENTED",
            "body": "old",
            "commit_id": head.as_str(),
            "submitted_at": t0.to_rfc3339()
        }]),
    )
    .await;
    mount_check_runs(
        &srv_cb,
        &head,
        json!({
            "total_count": 1,
            "check_runs": [{
                "id": 303,
                "name": "CodeRabbit",
                "head_sha": head.as_str(),
                "status": "completed",
                "conclusion": "success",
                "completed_at": t0.to_rfc3339(),
                "app": {"id": 10, "slug": "coderabbitai"}
            }]
        }),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/90/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 901,
            "body": "ok",
            "created_at": t0.to_rfc3339(),
            "updated_at": t0.to_rfc3339(),
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        })))
        .mount(&srv_cb)
        .await;
    let (rt_cb, store_cb) = build_harness(&srv_cb.uri(), &clock);
    let rep_cb = dispatch_pr(
        &repo(),
        pr(90),
        &cfg_f,
        &store_cb,
        &rt_cb,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    let DispatchReport::Dispatched { receipt: r_cb, .. } = rep_cb else {
        panic!("expected Dispatched, got {rep_cb:?}");
    };
    assert_eq!(r_cb.attempt, 1);
    assert_eq!(r_cb.baseline_check_run_id, Some(303));
    assert_eq!(r_cb.baseline_review_id, Some(31));
}

#[tokio::test]
async fn review_regressions_high_batch_patch_timeout_and_compaction_carryover() {
    let t0 = utc(12, 0, 0);
    let old_sha = sha('a');
    let new_sha = sha('b');

    // Finding #1: PR 1 PATCH succeeds remotely then times out -> batch MUST abort so PR 2
    // does not write stale state and resurrect PR 1's evicted receipt.
    let srv1 = MockServer::start().await;
    let mut s1 = make_pending_state(
        1,
        &old_sha,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "alice",
        t0,
    );
    s1.pending_dispatches.insert(
        pr(2),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(2), &old_sha, 1),
            pr_number: pr(2),
            sha: old_sha.clone(),
            provider: pname("coderabbit"),
            provider_kind: ProviderKind::CodeRabbit,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "bob".to_owned(),
            dispatched_at: t0,
            first_in_progress_at: None,
            trigger_comment_id: Some(501),
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        },
    );
    s1.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(2),
        sha: old_sha.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    let vars1 = VarBackend::new(Some(&s1));
    vars1.set_patch_delay_after_apply(Some(Duration::from_millis(450)));
    vars1.mount(&srv1).await;
    mount_open_pr(&srv1, 1, &new_sha, "alice").await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/2"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&srv1)
        .await;
    let clock = StepClock::new(t0 + TimeDelta::seconds(10));
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt1, store1) = build_harness(&srv1.uri(), &clock);
    let err = reconcile_all_pending(
        &repo(),
        &cfg,
        &store1,
        &rt1,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err,
        EngineError::State(StateError::GitHub(GitHubError::Transport {
            is_timeout: true,
            ..
        }))
    ));
    let remote = vars1.state().unwrap();
    assert!(!remote.pending_dispatches.contains_key(&pr(1)));
    assert!(remote.pending_dispatches.contains_key(&pr(2)));
    assert_eq!(vars1.write_count(), 1);

    // Finding #2a: max_ledger_entries = 1 with two pending PRs; PR 1 times out and compaction
    // evicts its ledger entry -> cascade MUST NOT redispatch `coderabbit`.
    let srv2 = MockServer::start().await;
    let vars2 = VarBackend::new(Some(&s1));
    vars2.mount(&srv2).await;
    mount_open_pr(&srv2, 1, &old_sha, "alice").await;
    mount_comments(&srv2, 1, json!([])).await;
    mount_reviews(&srv2, 1, json!([])).await;
    mount_check_runs(&srv2, &old_sha, json!({"total_count": 0, "check_runs": []})).await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/1/comments"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&srv2)
        .await;
    let tight_ledger = CompactionConfig {
        max_ledger_entries: 1,
        ..CompactionConfig::default()
    };
    let cfg_tight = PrEngineConfig::new(
        PrEngineRoutingConfig {
            comment_marker_idempotency: false,
            ..Default::default()
        },
        PrDispatchTriggerConfig::default(),
        tight_ledger,
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let clock_to = StepClock::new(t0 + TimeDelta::seconds(300));
    let (rt2, store2) = build_harness(&srv2.uri(), &clock_to);
    let out2 = reconcile_pr(
        &repo(),
        pr(1),
        &cfg_tight,
        &store2,
        &rt2,
        &clock_to,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        out2.settlement,
        ReconcileSettlement::TimedOut { .. }
    ));
    assert!(matches!(
        out2.cascade,
        Some(DispatchReport::AllExhausted { ref skipped, .. })
            if skipped.len() == 1
                && skipped[0].provider == pname("coderabbit")
                && matches!(skipped[0].reason, PrSkipReason::AlreadyAttempted)
    ));

    // Finding #2b: With a second provider under max_ledger_entries = 1, cascade preserves
    // attempted_providers and dispatches the fallback as attempt = 2 (not attempt = 1).
    let srv2b = MockServer::start().await;
    let vars2b = VarBackend::new(Some(&s1));
    vars2b.mount(&srv2b).await;
    mount_open_pr(&srv2b, 1, &old_sha, "alice").await;
    mount_comments(&srv2b, 1, json!([])).await;
    mount_reviews(&srv2b, 1, json!([])).await;
    mount_check_runs(
        &srv2b,
        &old_sha,
        json!({"total_count": 0, "check_runs": []}),
    )
    .await;
    let fb = Arc::new(StubAdapter::new(
        "greptile",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements {
            remote_poll: true,
            ..EvidenceRequirements::default()
        },
    ));
    fb.push_trigger(TriggerResult::Accepted {
        trigger_comment_id: None,
        dispatched_at_override: None,
        remote_review_id: Some("g-2".to_owned()),
    });
    let cfg_tight_fb = PrEngineConfig::new(
        PrEngineRoutingConfig {
            comment_marker_idempotency: false,
            ..Default::default()
        },
        PrDispatchTriggerConfig::default(),
        tight_ledger,
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("greptile", ProviderKind::Greptile, TriggerMode::Api),
                fb.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt2b, store2b) = build_harness(&srv2b.uri(), &clock_to);
    let out2b = reconcile_pr(
        &repo(),
        pr(1),
        &cfg_tight_fb,
        &store2b,
        &rt2b,
        &clock_to,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        out2b.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("greptile") && receipt.attempt == 2
    ));
    let saved2b = vars2b.state().unwrap();
    let entry2b = saved2b.ledger_entry(pr(1), &old_sha).unwrap();
    assert_eq!(entry2b.last_attempt, 2);
    assert_eq!(
        entry2b.attempted_providers,
        vec![pname("coderabbit"), pname("greptile")]
    );

    // Finding #2c: Direct dispatch under max_ledger_entries = 1 preserves attempt counter
    // when provider A rejects and cascades to provider B.
    let srv2c = MockServer::start().await;
    let only_pr2 = make_pending_state(
        2,
        &old_sha,
        "a",
        ProviderKind::Greptile,
        TriggerMode::Api,
        AttemptStatus::Pending,
        1,
        "bob",
        t0,
    );
    VarBackend::new(Some(&only_pr2)).mount(&srv2c).await;
    mount_open_pr(&srv2c, 3, &old_sha, "carol").await;
    let a = Arc::new(StubAdapter::new(
        "a",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    a.push_trigger(TriggerResult::Rejected(
        AttemptDisposition::TransientFailure {
            reason: "connect_error".to_owned(),
        },
    ));
    let b = Arc::new(StubAdapter::new(
        "b",
        ProviderKind::Cubic,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    b.push_trigger(TriggerResult::Accepted {
        trigger_comment_id: None,
        dispatched_at_override: None,
        remote_review_id: Some("b-2".to_owned()),
    });
    let cfg_2c = PrEngineConfig::new(
        PrEngineRoutingConfig {
            comment_marker_idempotency: false,
            ..Default::default()
        },
        PrDispatchTriggerConfig::default(),
        tight_ledger,
        vec![
            ConfiguredPrProvider::new(policy("a", ProviderKind::Greptile, TriggerMode::Api), a)
                .unwrap(),
            ConfiguredPrProvider::new(policy("b", ProviderKind::Cubic, TriggerMode::Api), b)
                .unwrap(),
        ],
    )
    .unwrap();
    let (rt2c, store2c) = build_harness(&srv2c.uri(), &clock);
    let rep2c = dispatch_pr(
        &repo(),
        pr(3),
        &cfg_2c,
        &store2c,
        &rt2c,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        rep2c,
        DispatchReport::Dispatched { ref receipt, .. }
            if receipt.provider == pname("b") && receipt.attempt == 2
    ));
}

#[tokio::test]
async fn review_regressions_medium_and_low_findings() {
    let t0 = utc(12, 0, 0);
    let head = sha('d');

    // Finding #3: Same-second lower-ID check run & commit status are excluded, while
    // in-place updates at t0 + 1s remain accepted.
    let srv3 = MockServer::start().await;
    let mut s3 = make_pending_state(
        10,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        2,
        "octocat",
        t0,
    );
    s3.pending_dispatches
        .get_mut(&pr(10))
        .unwrap()
        .baseline_check_run_id = Some(202);
    VarBackend::new(Some(&s3)).mount(&srv3).await;
    mount_open_pr(&srv3, 10, &head, "octocat").await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/10/comments"))
        .and(query_param(
            "since",
            (t0 - TimeDelta::seconds(1)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&srv3)
        .await;
    mount_reviews(&srv3, 10, json!([])).await;
    mount_check_runs(
        &srv3,
        &head,
        json!({
            "total_count": 2,
            "check_runs": [
                {
                    "id": 101,
                    "name": "CodeRabbit",
                    "head_sha": head.as_str(),
                    "status": "completed",
                    "conclusion": "success",
                    "completed_at": t0.to_rfc3339(),
                    "app": {"id": 10, "slug": "coderabbitai"}
                },
                {
                    "id": 202,
                    "name": "CodeRabbit",
                    "head_sha": head.as_str(),
                    "status": "completed",
                    "conclusion": "success",
                    "completed_at": (t0 + TimeDelta::seconds(1)).to_rfc3339(),
                    "app": {"id": 10, "slug": "coderabbitai"}
                }
            ]
        }),
    )
    .await;
    let clock3 = StepClock::new(t0 + TimeDelta::seconds(5));
    let cfg_default = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt3, store3) = build_harness(&srv3.uri(), &clock3);
    let out3 = reconcile_pr(
        &repo(),
        pr(10),
        &cfg_default,
        &store3,
        &rt3,
        &clock3,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        out3.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Succeeded { .. },
            ..
        }
    ));

    // Finding #4: Clock skew (runner 30s ahead of GitHub) — Submitting comment receipt fetches
    // comments with `since: None`, finds the marker, aligns `dispatched_at`, and settles review.
    let srv4 = MockServer::start().await;
    let runner_t0 = t0 + TimeDelta::seconds(30);
    let s4 = make_pending_state(
        11,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Submitting,
        1,
        "octocat",
        runner_t0,
    );
    VarBackend::new(Some(&s4)).mount(&srv4).await;
    mount_open_pr(&srv4, 11, &head, "octocat").await;
    mount_user(&srv4, "pat-bot").await;
    let marker4 =
        append_marker("@coderabbitai review", Some(&pname("coderabbit")), &head, 1).unwrap();
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/11/comments"))
        .and(query_param_is_missing("since"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "id": 700,
            "body": marker4,
            "created_at": t0.to_rfc3339(),
            "updated_at": t0.to_rfc3339(),
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        }])))
        .expect(1)
        .mount(&srv4)
        .await;
    mount_reviews(
        &srv4,
        11,
        json!([{
            "id": 701,
            "user": {"id": 99, "login": "coderabbitai[bot]", "type": "Bot"},
            "state": "COMMENTED",
            "body": "ok",
            "commit_id": head.as_str(),
            "submitted_at": (t0 + TimeDelta::seconds(5)).to_rfc3339()
        }]),
    )
    .await;
    mount_check_runs(&srv4, &head, json!({"total_count": 0, "check_runs": []})).await;
    let clock4 = StepClock::new(runner_t0 + TimeDelta::seconds(300));
    let (rt4, store4) = build_harness(&srv4.uri(), &clock4);
    let out4 = reconcile_pr(
        &repo(),
        pr(11),
        &cfg_default,
        &store4,
        &rt4,
        &clock4,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        out4.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Succeeded { .. },
            ..
        }
    ));

    // Finding #5: Under max_ledger_entries = 1 (1 other pending PR), a trusted `provider=none`
    // marker suppresses duplicate exhaustion POSTs across consecutive dispatches.
    let srv5 = MockServer::start().await;
    let mut s5 = make_pending_state(
        99,
        &sha('9'),
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "other",
        t0,
    );
    let cr_ps = s5.providers.get_mut(&pname("coderabbit")).unwrap();
    cr_ps.cooldown_until = Some(t0 + TimeDelta::minutes(30));
    cr_ps.cooldown_kind = Some(CooldownKind::RateLimit);
    let vars5 = VarBackend::new(Some(&s5));
    vars5.mount(&srv5).await;
    mount_open_pr(&srv5, 12, &head, "octocat").await;
    mount_user(&srv5, "pat-bot").await;
    mount_comments(
        &srv5,
        12,
        json!([{
            "id": 800,
            "body": append_marker(EXHAUSTED_COMMENT_BODY, None, &head, 1).unwrap(),
            "created_at": t0.to_rfc3339(),
            "updated_at": t0.to_rfc3339(),
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        }]),
    )
    .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/12/comments"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&srv5)
        .await;
    let cfg5 = PrEngineConfig::new(
        PrEngineRoutingConfig {
            post_exhausted_comment: true,
            ..Default::default()
        },
        PrDispatchTriggerConfig::default(),
        CompactionConfig {
            max_ledger_entries: 1,
            ..CompactionConfig::default()
        },
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let clock0 = StepClock::new(t0);
    let (rt5, store5) = build_harness(&srv5.uri(), &clock0);
    for _ in 0..2 {
        let rep = dispatch_pr(
            &repo(),
            pr(12),
            &cfg5,
            &store5,
            &rt5,
            &clock0,
            DispatchOptions::default(),
        )
        .await
        .unwrap();
        assert!(matches!(
            rep,
            DispatchReport::AllExhausted {
                notified: false,
                ..
            }
        ));
    }
    assert_eq!(vars5.write_count(), 0);

    // Finding #7: Non-auth GET /user failure (404) is cached across batched pending PRs.
    let srv7 = MockServer::start().await;
    let mut s7 = make_pending_state(
        13,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Submitting,
        1,
        "alice",
        t0,
    );
    s7.pending_dispatches.insert(
        pr(14),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(14), &head, 1),
            pr_number: pr(14),
            sha: head.clone(),
            provider: pname("coderabbit"),
            provider_kind: ProviderKind::CodeRabbit,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Submitting,
            pr_author: "bob".to_owned(),
            dispatched_at: t0,
            first_in_progress_at: None,
            trigger_comment_id: None,
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        },
    );
    s7.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(14),
        sha: head.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    VarBackend::new(Some(&s7)).mount(&srv7).await;
    for n in [13u64, 14] {
        mount_open_pr(&srv7, n, &head, "alice").await;
        mount_comments(&srv7, n, json!([])).await;
        mount_reviews(&srv7, n, json!([])).await;
    }
    mount_check_runs(&srv7, &head, json!({"total_count": 0, "check_runs": []})).await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&srv7)
        .await;
    let (rt7, store7) = build_harness(&srv7.uri(), &clock0);
    let batch7 = reconcile_all_pending(
        &repo(),
        &cfg_default,
        &store7,
        &rt7,
        &clock0,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(batch7.errors.len(), 2);

    // Finding #8: All enabled providers returning 403 -> EngineError::AuthFailed (exit 5),
    // rejection persisted, and no exhaustion comment posted.
    let srv8 = MockServer::start().await;
    let vars8 = VarBackend::new(None);
    vars8.mount(&srv8).await;
    mount_open_pr(&srv8, 15, &head, "octocat").await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/15/comments"))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&srv8)
        .await;
    let mut disabled_pol = policy("disabled", ProviderKind::CodeRabbit, TriggerMode::Comment);
    disabled_pol.enabled = false;
    let cfg8 = PrEngineConfig::new(
        PrEngineRoutingConfig {
            comment_marker_idempotency: false,
            post_exhausted_comment: true,
            ..Default::default()
        },
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                disabled_pol,
                Arc::new(CodeRabbitAdapter::with_defaults(pname("disabled"))),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt8, store8) = build_harness(&srv8.uri(), &clock0);
    let err8 = dispatch_pr(
        &repo(),
        pr(15),
        &cfg8,
        &store8,
        &rt8,
        &clock0,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err8, EngineError::AuthFailed));
    assert_eq!(err8.exit_code(), exit_code::AUTH);
    assert!(vars8.state().unwrap().pending_dispatches.is_empty());

    // Finding #8b: Mixed [auth_rejected, cooldown] stays AllExhausted (not AuthFailed).
    let srv8b = MockServer::start().await;
    let mut s8b = PrState::empty_for_repo(REPO_ID, t0);
    s8b.revision = 1;
    s8b.providers.insert(
        pname("backup"),
        PrProviderState {
            cooldown_until: Some(t0 + TimeDelta::minutes(10)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            ..Default::default()
        },
    );
    VarBackend::new(Some(&s8b)).mount(&srv8b).await;
    mount_open_pr(&srv8b, 16, &head, "octocat").await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/16/comments"))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&srv8b)
        .await;
    let cfg8b = PrEngineConfig::new(
        PrEngineRoutingConfig {
            comment_marker_idempotency: false,
            ..Default::default()
        },
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            coderabbit_provider("backup"),
        ],
    )
    .unwrap();
    let (rt8b, store8b) = build_harness(&srv8b.uri(), &clock0);
    let rep8b = dispatch_pr(
        &repo(),
        pr(16),
        &cfg8b,
        &store8b,
        &rt8b,
        &clock0,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(rep8b, DispatchReport::AllExhausted { .. }));

    // Finding #9: dispatch_pr rejects empty provider list with zero HTTP calls.
    let srv9 = MockServer::start().await;
    let cfg_empty = PrEngineConfig::default();
    let (rt9, store9) = build_harness(&srv9.uri(), &clock0);
    let err9 = dispatch_pr(
        &repo(),
        pr(17),
        &cfg_empty,
        &store9,
        &rt9,
        &clock0,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        err9,
        EngineError::Config(ConfigError::Validation(
            ValidationError::NoProvidersConfigured
        ))
    ));
    assert_eq!(err9.exit_code(), exit_code::USAGE_OR_VALIDATION);

    // Finding #10: AttemptLimitExceeded with a trusted `provider=none` marker performs 0 writes,
    // and also rejects in dry_run mode.
    let srv10 = MockServer::start().await;
    let mut s10 = PrState::empty_for_repo(REPO_ID, t0);
    s10.revision = 1;
    s10.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(18),
        sha: head.clone(),
        last_attempt: MAX_MARKER_ATTEMPT,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    let vars10 = VarBackend::new(Some(&s10));
    vars10.mount(&srv10).await;
    mount_open_pr(&srv10, 18, &head, "octocat").await;
    mount_user(&srv10, "pat-bot").await;
    mount_comments(
        &srv10,
        18,
        json!([{
            "id": 900,
            "body": append_marker(EXHAUSTED_COMMENT_BODY, None, &head, 1).unwrap(),
            "created_at": t0.to_rfc3339(),
            "updated_at": t0.to_rfc3339(),
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        }]),
    )
    .await;
    let (rt10, store10) = build_harness(&srv10.uri(), &clock0);
    for dry_run in [false, true] {
        let err10 = dispatch_pr(
            &repo(),
            pr(18),
            &cfg_default,
            &store10,
            &rt10,
            &clock0,
            DispatchOptions {
                event_action: None,
                dry_run,
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err10,
            EngineError::AttemptLimitExceeded {
                attempt: 1_000_000,
                max: 999_999,
                ..
            }
        ));
    }
    assert_eq!(vars10.write_count(), 0);

    // Finding #11: Store targeting a different repository is rejected at entry with 0 HTTP calls.
    let srv11 = MockServer::start().await;
    let (rt11, _) = build_harness(&srv11.uri(), &clock0);
    let wrong_store = GithubActionsVarStore::with_clock(
        Arc::clone(&rt11.github_write),
        "other/repo".parse().unwrap(),
        DEFAULT_STATE_VARIABLE_NAME,
        Arc::new(clock0.clone()),
    )
    .unwrap();
    let e_d = dispatch_pr(
        &repo(),
        pr(19),
        &cfg_default,
        &wrong_store,
        &rt11,
        &clock0,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    let e_r = reconcile_pr(
        &repo(),
        pr(19),
        &cfg_default,
        &wrong_store,
        &rt11,
        &clock0,
        ReconcileOptions::default(),
    )
    .await
    .unwrap_err();
    let e_s = reconcile_sha(
        &repo(),
        &head,
        &cfg_default,
        &wrong_store,
        &rt11,
        &clock0,
        ReconcileOptions::default(),
    )
    .await
    .unwrap_err();
    let e_a = reconcile_all_pending(
        &repo(),
        &cfg_default,
        &wrong_store,
        &rt11,
        &clock0,
        ReconcileOptions::default(),
    )
    .await
    .unwrap_err();
    for err in [e_d, e_r, e_s, e_a] {
        assert!(matches!(
            err,
            EngineError::Config(ConfigError::Validation(
                ValidationError::StoreRepositoryMismatch { .. }
            ))
        ));
        assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION);
    }
}

#[tokio::test]
async fn issue_38_coderabbit_auto_review_disabled_skip_waits_and_settles_cleanly() {
    let t0 = Utc.with_ymd_and_hms(2026, 12, 26, 5, 11, 30).unwrap();
    let t_skip = Utc.with_ymd_and_hms(2026, 12, 26, 5, 11, 32).unwrap();
    let t_done = Utc.with_ymd_and_hms(2026, 12, 26, 5, 11, 40).unwrap();
    let head: CommitSha = "0123456789abcdef0123456789abcdef01234567".parse().unwrap();
    let skipped_only = || {
        json!({
            "total_count": 1,
            "check_runs": [{
                "id": 900_000_000_102u64,
                "name": "CodeRabbit",
                "head_sha": head.as_str(),
                "status": "completed",
                "conclusion": "skipped",
                "started_at": t0.to_rfc3339(),
                "completed_at": t_skip.to_rfc3339(),
                "output": {
                    "title": "Review skipped: automatic reviews are disabled",
                    "summary": "Result: Skipped"
                },
                "app": {"id": 347_564, "slug": "coderabbitai"}
            }]
        })
    };
    let finished_plus_skipped = || {
        json!({
            "total_count": 2,
            "check_runs": [
                {
                    "id": 900_000_000_101u64,
                    "name": "CodeRabbit",
                    "head_sha": head.as_str(),
                    "status": "completed",
                    "conclusion": "success",
                    "started_at": t0.to_rfc3339(),
                    "completed_at": t_done.to_rfc3339(),
                    "output": {
                        "title": "Finished",
                        "summary": "Review completed."
                    },
                    "app": {"id": 347_564, "slug": "coderabbitai"}
                },
                {
                    "id": 900_000_000_102u64,
                    "name": "CodeRabbit",
                    "head_sha": head.as_str(),
                    "status": "completed",
                    "conclusion": "skipped",
                    "started_at": t0.to_rfc3339(),
                    "completed_at": t_skip.to_rfc3339(),
                    "output": {
                        "title": "Review skipped: automatic reviews are disabled",
                        "summary": "Result: Skipped"
                    },
                    "app": {"id": 347_564, "slug": "coderabbitai"}
                }
            ]
        })
    };

    // Direct probe check: attempt == 1 with only auto-review-disabled skipped run returns Waiting.
    let adapter = CodeRabbitAdapter::with_defaults(pname("coderabbit"));
    let receipt = make_pending_state(
        38,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    )
    .pending_dispatches
    .remove(&pr(38))
    .unwrap();
    let skip_only_ev = PrEvidence {
        repo: repo(),
        pr_number: pr(38),
        head_sha: head.clone(),
        captured_at: t_skip,
        issue_comments: Some(secondchair::pr::PagedResult {
            items: Vec::new(),
            truncated: false,
        }),
        reviews: Some(secondchair::pr::PagedResult {
            items: Vec::new(),
            truncated: false,
        }),
        check_runs: Some(secondchair::pr::PagedResult {
            items: vec![secondchair::github::GhCheckRun {
                id: 900_000_000_102,
                name: "CodeRabbit".to_owned(),
                head_sha: head.clone(),
                status: "completed".to_owned(),
                conclusion: Some("skipped".to_owned()),
                started_at: Some(t0),
                completed_at: Some(t_skip),
                output_title: Some("Review skipped: automatic reviews are disabled".to_owned()),
                output_summary: Some("Result: Skipped".to_owned()),
                app: Some(GhApp {
                    id: 347_564,
                    slug: "coderabbitai".to_owned(),
                }),
            }],
            truncated: false,
        }),
        commit_statuses: None,
        remote_poll: RemotePollState::NotRequested,
    };
    assert_eq!(
        adapter.probe(&receipt, &skip_only_ev),
        ProbeVerdict::Waiting
    );

    // 1a. Fresh dispatch (attempt == 1, no pre-dispatch check-runs baseline call) -> Waiting on
    // skipped-only run -> settles cleanly as Succeeded when companion Finished run arrives.
    let srv_finish = MockServer::start().await;
    let clock = StepClock::new(t0);
    let vars = VarBackend::new(None);
    vars.mount(&srv_finish).await;
    mount_open_pr(&srv_finish, 38, &head, "octocat").await;
    mount_user(&srv_finish, "pat-bot").await;
    mount_comments(&srv_finish, 38, json!([])).await;
    mount_reviews(&srv_finish, 38, json!([])).await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/38/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 501,
            "body": "@coderabbitai review",
            "created_at": t0.to_rfc3339(),
            "updated_at": t0.to_rfc3339(),
            "user": {"id": 42, "login": "pat-bot", "type": "User"}
        })))
        .expect(1)
        .mount(&srv_finish)
        .await;
    // Expect exactly 2 check-runs reads (both from reconcile_pr, zero from attempt == 1 dispatch).
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", "CodeRabbit"))
        .respond_with(SequenceResponder::new(vec![
            ResponseTemplate::new(200).set_body_json(skipped_only()),
            ResponseTemplate::new(200).set_body_json(finished_plus_skipped()),
        ]))
        .expect(2)
        .mount(&srv_finish)
        .await;

    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();
    let (rt, store) = build_harness(&srv_finish.uri(), &clock);
    let dispatched = dispatch_pr(
        &repo(),
        pr(38),
        &cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(dispatched, DispatchReport::Dispatched { .. }));

    clock.set(t_skip);
    let waiting = reconcile_pr(
        &repo(),
        pr(38),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(waiting.cascade.is_none());
    assert!(matches!(
        waiting.settlement,
        ReconcileSettlement::Waiting { .. }
    ));
    let mid_state = vars.state().unwrap();
    assert!(mid_state.pending_dispatches.contains_key(&pr(38)));
    assert_eq!(
        mid_state
            .ledger_entry(pr(38), &head)
            .unwrap()
            .terminal_state,
        None
    );

    clock.set(t_done);
    let finished = reconcile_pr(
        &repo(),
        pr(38),
        &cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        finished.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::Succeeded { ref evidence, .. },
            ..
        } if evidence == "check_run_success"
    ));

    // 1b. In-place rate-limit comment edit alongside skipped-only check run -> QuotaDenied + cascade.
    let srv_rl = MockServer::start().await;
    let clock_rl = StepClock::new(Utc.with_ymd_and_hms(2026, 12, 26, 5, 12, 0).unwrap());
    let initial_rl = make_pending_state(
        39,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    let vars_rl = VarBackend::new(Some(&initial_rl));
    vars_rl.mount(&srv_rl).await;
    mount_open_pr(&srv_rl, 39, &head, "octocat").await;
    mount_user(&srv_rl, "pat-bot").await;
    mount_reviews(&srv_rl, 39, json!([])).await;
    mount_check_runs(&srv_rl, &head, skipped_only()).await;
    let edited_body = format!(
        concat!(
            "<!-- coderabbit-ai-generated:v1 -->\n",
            "<!-- This is an auto-generated comment: summarize by coderabbit.ai -->\n",
            "<!-- This is an auto-generated comment: rate limited by coderabbit.ai -->\n\n",
            "> [!WARNING]\n",
            "> ## Review limit reached\n",
            ">\n",
            "> **Next included review available in 12 minutes.**\n\n",
            "<details>\n",
            "<summary>Run configuration</summary>\n",
            "- **Commit**: [0123456](<https://github.com/acme/secondchair/commit/{head}>)\n",
            "</details>\n"
        ),
        head = head.as_str()
    );
    mount_comments(
        &srv_rl,
        39,
        json!([{
            "id": 700,
            "body": edited_body,
            "created_at": Utc.with_ymd_and_hms(2026, 12, 26, 5, 11, 20).unwrap().to_rfc3339(),
            "updated_at": Utc.with_ymd_and_hms(2026, 12, 26, 5, 11, 37).unwrap().to_rfc3339(),
            "user": {"id": 136_622_811, "login": "coderabbitai[bot]", "type": "Bot"}
        }]),
    )
    .await;
    let fb_rl = Arc::new(StubAdapter::new(
        "fallback",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements {
            remote_poll: true,
            ..EvidenceRequirements::default()
        },
    ));
    fb_rl.push_trigger(TriggerResult::Accepted {
        trigger_comment_id: None,
        dispatched_at_override: None,
        remote_review_id: Some("gr-rl".to_owned()),
    });
    let cfg_with_fb = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("fallback", ProviderKind::Greptile, TriggerMode::Api),
                fb_rl.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt_rl, store_rl) = build_harness(&srv_rl.uri(), &clock_rl);
    let out_rl = reconcile_pr(
        &repo(),
        pr(39),
        &cfg_with_fb,
        &store_rl,
        &rt_rl,
        &clock_rl,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        out_rl.settlement,
        ReconcileSettlement::Resolved {
            disposition: AttemptDisposition::QuotaDenied {
                scope: LimitScope::RollingWindow,
                ref reason,
                ..
            },
            ..
        } if reason == "review_rate_limited"
    ));
    assert!(matches!(
        out_rl.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. }) if receipt.provider == pname("fallback")
    ));
    assert_eq!(fb_rl.triggers(), 1);

    // 1c. Only skipped run exists until timeout_seconds elapses -> TimedOut + cascade cleanly.
    let srv_to = MockServer::start().await;
    let timeout_secs = PrEngineRoutingConfig::default().policy.timeout_seconds;
    let clock_to = StepClock::new(t0 + TimeDelta::seconds(timeout_secs as i64 + 1));
    let initial_to = make_pending_state(
        40,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    let vars_to = VarBackend::new(Some(&initial_to));
    vars_to.mount(&srv_to).await;
    mount_open_pr(&srv_to, 40, &head, "octocat").await;
    mount_user(&srv_to, "pat-bot").await;
    mount_comments(&srv_to, 40, json!([])).await;
    mount_reviews(&srv_to, 40, json!([])).await;
    mount_check_runs(&srv_to, &head, skipped_only()).await;
    let fb_to = Arc::new(StubAdapter::new(
        "fallback",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements {
            remote_poll: true,
            ..EvidenceRequirements::default()
        },
    ));
    fb_to.push_trigger(TriggerResult::Accepted {
        trigger_comment_id: None,
        dispatched_at_override: None,
        remote_review_id: Some("gr-to".to_owned()),
    });
    let cfg_to = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("fallback", ProviderKind::Greptile, TriggerMode::Api),
                fb_to.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt_to, store_to) = build_harness(&srv_to.uri(), &clock_to);
    let out_to = reconcile_pr(
        &repo(),
        pr(40),
        &cfg_to,
        &store_to,
        &rt_to,
        &clock_to,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        out_to.settlement,
        ReconcileSettlement::TimedOut { .. }
    ));
    assert!(matches!(
        out_to.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. }) if receipt.provider == pname("fallback")
    ));
    assert_eq!(fb_to.triggers(), 1);
}

#[tokio::test]
async fn issue_38_replays_itemize_m02d_fixture_in_all_timestamp_and_id_orders() {
    let raw: Value = serde_json::from_str(include_str!(
        "fixtures/coderabbit/itemize_m02d_check_runs.json"
    ))
    .unwrap();
    let t0 = Utc.with_ymd_and_hms(2026, 12, 26, 5, 11, 30).unwrap();
    let t_later = Utc.with_ymd_and_hms(2026, 12, 26, 5, 11, 32).unwrap();
    let head: CommitSha = raw["check_runs"][0]["head_sha"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    let base_finished = raw["check_runs"][0].clone();
    let base_skipped = raw["check_runs"][1].clone();
    assert_eq!(base_finished["output"]["title"], "Finished");
    assert_eq!(base_finished["conclusion"], "success");
    assert_eq!(base_skipped["conclusion"], "skipped");
    assert_eq!(
        base_skipped["output"]["title"],
        "Review skipped: automatic reviews are disabled"
    );

    // 1. As stored in fixture: skipped newer than Finished (and higher id).
    let mut skipped_newer = raw.clone();
    // 2. Finished newer than skipped.
    let mut finished_newer = raw.clone();
    finished_newer["check_runs"][0]["completed_at"] = json!(t_later.to_rfc3339());
    finished_newer["check_runs"][1]["completed_at"] = json!(t0.to_rfc3339());
    // 3. Same-second tie with higher id on skipped.
    let mut same_second_skipped_higher_id = raw;
    same_second_skipped_higher_id["check_runs"][0]["completed_at"] = json!(t_later.to_rfc3339());
    same_second_skipped_higher_id["check_runs"][1]["completed_at"] = json!(t_later.to_rfc3339());
    assert!(
        same_second_skipped_higher_id["check_runs"][1]["id"]
            .as_u64()
            .unwrap()
            > same_second_skipped_higher_id["check_runs"][0]["id"]
                .as_u64()
                .unwrap()
    );
    skipped_newer["check_runs"][0]["completed_at"] = json!(t0.to_rfc3339());
    skipped_newer["check_runs"][1]["completed_at"] = json!(t_later.to_rfc3339());

    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    )
    .unwrap();

    for (label, payload) in [
        ("skipped_newer", skipped_newer),
        ("finished_newer", finished_newer),
        (
            "same_second_skipped_higher_id",
            same_second_skipped_higher_id,
        ),
    ] {
        let srv = MockServer::start().await;
        let clock = StepClock::new(t_later);
        let initial = make_pending_state(
            41,
            &head,
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Comment,
            AttemptStatus::Pending,
            1,
            "octocat",
            t0,
        );
        let vars = VarBackend::new(Some(&initial));
        vars.mount(&srv).await;
        mount_open_pr(&srv, 41, &head, "octocat").await;
        mount_comments(&srv, 41, json!([])).await;
        mount_reviews(&srv, 41, json!([])).await;
        mount_check_runs(&srv, &head, payload).await;

        let (rt, store) = build_harness(&srv.uri(), &clock);
        let outcome = reconcile_pr(
            &repo(),
            pr(41),
            &cfg,
            &store,
            &rt,
            &clock,
            ReconcileOptions::default(),
        )
        .await
        .unwrap();
        assert!(outcome.cascade.is_none(), "{label}");
        assert!(
            matches!(
                outcome.settlement,
                ReconcileSettlement::Resolved {
                    disposition: AttemptDisposition::Succeeded { ref evidence, billable_credits: None },
                    ..
                } if evidence == "check_run_success"
            ),
            "{label}: expected Succeeded, got {:?}",
            outcome.settlement
        );
        let saved = vars.state().unwrap();
        let entry = saved.ledger_entry(pr(41), &head).unwrap();
        assert_eq!(
            entry.completed_provider,
            Some(pname("coderabbit")),
            "{label}"
        );
        assert_eq!(entry.terminal_state, None, "{label}");
    }
}

#[tokio::test]
async fn issue_38_genuine_noop_headers_settle_noop_and_bare_skipped_waits() {
    let t0 = utc(12, 0, 0);
    let t1 = utc(12, 0, 10);
    let head = sha('7');

    let fallback = Arc::new(StubAdapter::new(
        "fallback",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements {
            remote_poll: true,
            ..EvidenceRequirements::default()
        },
    ));
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("fallback", ProviderKind::Greptile, TriggerMode::Api),
                fallback.clone(),
            )
            .unwrap(),
        ],
    )
    .unwrap();

    for title in [
        "No reviewable changes",
        "No reviewable files",
        "No review needed",
    ] {
        let srv = MockServer::start().await;
        let clock = StepClock::new(t1);
        let initial = make_pending_state(
            42,
            &head,
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Comment,
            AttemptStatus::Pending,
            1,
            "octocat",
            t0,
        );
        let vars = VarBackend::new(Some(&initial));
        vars.mount(&srv).await;
        mount_open_pr(&srv, 42, &head, "octocat").await;
        mount_comments(&srv, 42, json!([])).await;
        mount_reviews(&srv, 42, json!([])).await;
        mount_check_runs(
            &srv,
            &head,
            json!({
                "total_count": 1,
                "check_runs": [{
                    "id": 800,
                    "name": "CodeRabbit",
                    "head_sha": head.as_str(),
                    "status": "completed",
                    "conclusion": "skipped",
                    "started_at": t0.to_rfc3339(),
                    "completed_at": t1.to_rfc3339(),
                    "output": { "title": title, "summary": null },
                    "app": {"id": 347_564, "slug": "coderabbitai"}
                }]
            }),
        )
        .await;

        let (rt, store) = build_harness(&srv.uri(), &clock);
        let out = reconcile_pr(
            &repo(),
            pr(42),
            &cfg,
            &store,
            &rt,
            &clock,
            ReconcileOptions::default(),
        )
        .await
        .unwrap();
        assert!(out.cascade.is_none(), "{title}");
        assert!(
            matches!(
                out.settlement,
                ReconcileSettlement::Resolved {
                    disposition: AttemptDisposition::NoOp { ref reason },
                    ..
                } if reason == "no_op"
            ),
            "{title}: got {:?}",
            out.settlement
        );
        let saved = vars.state().unwrap();
        assert_eq!(
            saved.ledger_entry(pr(42), &head).unwrap().terminal_state,
            Some(LedgerTerminalState::NoOp),
            "{title}"
        );
        assert_eq!(fallback.triggers(), 0, "{title}");
    }

    // Bare output.title: "Skipped" with conclusion: "skipped" returns Waiting (never NoOp).
    let srv_bare = MockServer::start().await;
    let clock_bare = StepClock::new(t1);
    let initial_bare = make_pending_state(
        43,
        &head,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        AttemptStatus::Pending,
        1,
        "octocat",
        t0,
    );
    let vars_bare = VarBackend::new(Some(&initial_bare));
    vars_bare.mount(&srv_bare).await;
    mount_open_pr(&srv_bare, 43, &head, "octocat").await;
    mount_comments(&srv_bare, 43, json!([])).await;
    mount_reviews(&srv_bare, 43, json!([])).await;
    mount_check_runs(
        &srv_bare,
        &head,
        json!({
            "total_count": 1,
            "check_runs": [{
                "id": 801,
                "name": "CodeRabbit",
                "head_sha": head.as_str(),
                "status": "completed",
                "conclusion": "skipped",
                "started_at": t0.to_rfc3339(),
                "completed_at": t1.to_rfc3339(),
                "output": { "title": "Skipped", "summary": null },
                "app": {"id": 347_564, "slug": "coderabbitai"}
            }]
        }),
    )
    .await;

    let (rt_bare, store_bare) = build_harness(&srv_bare.uri(), &clock_bare);
    let out_bare = reconcile_pr(
        &repo(),
        pr(43),
        &cfg,
        &store_bare,
        &rt_bare,
        &clock_bare,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(out_bare.cascade.is_none());
    assert!(matches!(
        out_bare.settlement,
        ReconcileSettlement::Waiting { .. }
    ));
    let saved_bare = vars_bare.state().unwrap();
    assert!(saved_bare.pending_dispatches.contains_key(&pr(43)));
    assert_eq!(
        saved_bare
            .ledger_entry(pr(43), &head)
            .unwrap()
            .terminal_state,
        None
    );
}

#[test]
fn coderabbit_probe_subtracts_elapsed_retry_after_for_comments_and_check_runs() {
    let adapter = CodeRabbitAdapter::with_defaults(pname("coderabbit"));
    let t0 = utc(14, 0, 0);
    let signal_ts = utc(14, 0, 10);
    let after_5m = utc(14, 5, 10);
    let after_42m = utc(14, 42, 10);
    let head = sha('e');
    let receipt = PendingReceipt {
        attempt_id: format_attempt_id(pr(22), &head, 1),
        pr_number: pr(22),
        sha: head.clone(),
        provider: pname("coderabbit"),
        provider_kind: ProviderKind::CodeRabbit,
        trigger_mode: TriggerMode::Comment,
        attempt: 1,
        status: AttemptStatus::Pending,
        pr_author: "dev".to_owned(),
        dispatched_at: t0,
        first_in_progress_at: None,
        trigger_comment_id: Some(10),
        baseline_check_run_id: None,
        baseline_status_id: None,
        baseline_review_id: None,
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    };

    let make_comment_ev = |captured_at| PrEvidence {
        repo: repo(),
        pr_number: pr(22),
        head_sha: head.clone(),
        captured_at,
        issue_comments: Some(secondchair::pr::PagedResult {
            items: vec![GhIssueComment {
                id: 50,
                body: "Review rate limited — retry in 12 minutes.".to_owned(),
                created_at: signal_ts,
                updated_at: signal_ts,
                user: Some(GhActor {
                    id: 10,
                    login: "coderabbitai[bot]".to_owned(),
                    user_type: "Bot".to_owned(),
                }),
                performed_via_github_app: None,
            }],
            truncated: false,
        }),
        reviews: Some(secondchair::pr::PagedResult {
            items: Vec::new(),
            truncated: false,
        }),
        check_runs: Some(secondchair::pr::PagedResult {
            items: Vec::new(),
            truncated: false,
        }),
        commit_statuses: None,
        remote_poll: RemotePollState::NotRequested,
    };

    let make_check_ev = |captured_at| PrEvidence {
        repo: repo(),
        pr_number: pr(22),
        head_sha: head.clone(),
        captured_at,
        issue_comments: Some(secondchair::pr::PagedResult {
            items: Vec::new(),
            truncated: false,
        }),
        reviews: Some(secondchair::pr::PagedResult {
            items: Vec::new(),
            truncated: false,
        }),
        check_runs: Some(secondchair::pr::PagedResult {
            items: vec![secondchair::github::GhCheckRun {
                id: 60,
                name: "CodeRabbit".to_owned(),
                head_sha: head.clone(),
                status: "completed".to_owned(),
                conclusion: Some("success".to_owned()),
                started_at: Some(t0),
                completed_at: Some(signal_ts),
                output_title: Some("Review rate limited — retry in 12 minutes".to_owned()),
                output_summary: None,
                app: Some(GhApp {
                    id: 10,
                    slug: "coderabbitai".to_owned(),
                }),
            }],
            truncated: false,
        }),
        commit_statuses: None,
        remote_poll: RemotePollState::NotRequested,
    };

    for (label, ev_5m, ev_42m) in [
        (
            "comment",
            make_comment_ev(after_5m),
            make_comment_ev(after_42m),
        ),
        (
            "check_run",
            make_check_ev(after_5m),
            make_check_ev(after_42m),
        ),
    ] {
        assert_eq!(
            adapter.probe(&receipt, &ev_5m),
            ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
                retry_after: Some(Duration::from_secs(7 * 60)),
                scope: LimitScope::RollingWindow,
                reason: "review_rate_limited".to_owned(),
            }),
            "{label} at +5m"
        );
        assert_eq!(
            adapter.probe(&receipt, &ev_42m),
            ProbeVerdict::Resolved(AttemptDisposition::Ineligible {
                reason: "review_rate_limited".to_owned(),
            }),
            "{label} at +42m"
        );
    }
}

#[tokio::test]
async fn trigger_mention_comment_emits_sanitized_warn_diagnostics_with_hints() {
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0);
    let head = sha('e');

    let cases: &[(u16, Option<&str>, &str, &str, &str)] = &[
        (
            403,
            None,
            "forbidden",
            "auth_rejected",
            "Pull requests: write",
        ),
        (401, None, "unauthorized", "auth_rejected", "status=401"),
        (404, None, "not_found", "config_error", "status=404"),
        (422, None, "unexpected_status", "config_error", "status=422"),
        (
            302,
            Some("https://evil.example/steal"),
            "cross_host_redirect",
            "config_error",
            "cross_host_redirect",
        ),
    ];

    for (idx, &(status, location, expected_cause, expected_reason, expected_detail)) in
        cases.iter().enumerate()
    {
        let server = MockServer::start().await;
        let pr_num = pr(800 + idx as u64);
        let mut resp = ResponseTemplate::new(status).set_body_string(format!(
            r#"{{"message":"raw body echoing {READ_TOKEN} and {WRITE_TOKEN}"}}"#
        ));
        if let Some(loc) = location {
            resp = resp.insert_header("location", loc);
        }
        Mock::given(method("POST"))
            .and(path(format!(
                "/repos/acme/secondchair/issues/{pr_num}/comments"
            )))
            .respond_with(resp)
            .expect(1)
            .mount(&server)
            .await;

        let (rt, _store) = build_harness(&server.uri(), &clock);
        let adapter = CodeRabbitAdapter::with_defaults(pname("coderabbit"));
        let ctx = PrDispatchContext {
            repo: repo(),
            repository_id: REPO_ID,
            pr_number: pr_num,
            head_sha: head.clone(),
            pr_author: "octocat".to_owned(),
            attempt: 1,
            attempt_id: format_attempt_id(pr_num, &head, 1),
        };

        let buf = SharedLogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_max_level(tracing::Level::WARN)
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        let result = adapter.trigger(&ctx, &rt).await;
        assert_eq!(
            result,
            TriggerResult::Rejected(AttemptDisposition::ConfigError {
                reason: expected_reason.to_owned(),
                billing_inactive: false,
            }),
            "status={status}"
        );

        let logs = buf.contents();
        assert!(logs.contains("WARN"), "status={status} logs={logs}");
        assert!(
            logs.contains("provider=\"coderabbit\""),
            "status={status} logs={logs}"
        );
        assert!(
            logs.contains("endpoint=\"create_issue_comment\""),
            "status={status} logs={logs}"
        );
        assert!(
            logs.contains(&format!("cause=\"{expected_cause}\"")),
            "status={status} logs={logs}"
        );
        assert!(
            logs.contains(&format!("reason=\"{expected_reason}\"")),
            "status={status} logs={logs}"
        );
        assert!(
            logs.contains(expected_detail),
            "status={status} expected_detail={expected_detail} logs={logs}"
        );
        assert!(
            !logs.contains(READ_TOKEN) && !logs.contains(WRITE_TOKEN),
            "status={status} leaked token in logs={logs}"
        );
    }

    // 429 GitHub API throttling emits sanitized WARN while staying TransientFailure.
    let rl_server = MockServer::start().await;
    let rl_pr = pr(810);
    Mock::given(method("POST"))
        .and(path(format!(
            "/repos/acme/secondchair/issues/{rl_pr}/comments"
        )))
        .respond_with(
            ResponseTemplate::new(429)
                .insert_header("retry-after", "60")
                .set_body_string(format!(r#"{{"message":"throttled {WRITE_TOKEN}"}}"#)),
        )
        .expect(1)
        .mount(&rl_server)
        .await;
    let (rl_rt, _store) = build_harness(&rl_server.uri(), &clock);
    let adapter = CodeRabbitAdapter::with_defaults(pname("coderabbit"));
    let rl_ctx = PrDispatchContext {
        repo: repo(),
        repository_id: REPO_ID,
        pr_number: rl_pr,
        head_sha: head.clone(),
        pr_author: "octocat".to_owned(),
        attempt: 1,
        attempt_id: format_attempt_id(rl_pr, &head, 1),
    };
    let rl_buf = SharedLogBuffer::default();
    let rl_subscriber = tracing_subscriber::fmt()
        .with_writer(rl_buf.clone())
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .finish();
    let _rl_guard = tracing::subscriber::set_default(rl_subscriber);
    let rl_result = adapter.trigger(&rl_ctx, &rl_rt).await;
    assert_eq!(
        rl_result,
        TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "transient_failure".to_owned(),
        })
    );
    let rl_logs = rl_buf.contents();
    assert!(rl_logs.contains("WARN"), "logs={rl_logs}");
    assert!(
        rl_logs.contains("provider=\"coderabbit\""),
        "logs={rl_logs}"
    );
    assert!(
        rl_logs.contains("endpoint=\"create_issue_comment\""),
        "logs={rl_logs}"
    );
    assert!(rl_logs.contains("cause=\"rate_limited\""), "logs={rl_logs}");
    assert!(
        rl_logs.contains("reason=\"transient_failure\""),
        "logs={rl_logs}"
    );
    assert!(rl_logs.contains("2026-12-18T12:01:00"), "logs={rl_logs}");
    assert!(
        !rl_logs.contains(READ_TOKEN) && !rl_logs.contains(WRITE_TOKEN),
        "leaked token in logs={rl_logs}"
    );
}

#[tokio::test]
async fn dispatch_returns_auth_failed_when_non_billing_exhausted_providers_all_fail_auth() {
    let t0 = utc(12, 0, 0);
    let clock = StepClock::new(t0);
    let head = sha('f');
    let no_req = EvidenceRequirements::default();

    // 1. Run 1 (MageKnight reproduction): coderabbit (403) + greptile (billing_denied,
    // billing_inactive=true) + cubic (403) -> EngineError::AuthFailed (exit 5),
    // greptile billing breaker persisted, and permission hint logged at WARN.
    let srv1 = MockServer::start().await;
    let vars1 = VarBackend::new(None);
    vars1.mount(&srv1).await;
    mount_open_pr(&srv1, 1683, &head, "octocat").await;
    mount_reviews(&srv1, 1683, json!([])).await;
    mount_check_runs(&srv1, &head, json!({"total_count": 0, "check_runs": []})).await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/1683/comments"))
        .respond_with(ResponseTemplate::new(403))
        .expect(2)
        .mount(&srv1)
        .await;

    let greptile_stub1 = Arc::new(StubAdapter::new(
        "greptile",
        ProviderKind::Greptile,
        TriggerMode::Api,
        no_req.clone(),
    ));
    greptile_stub1.push_trigger(TriggerResult::Rejected(AttemptDisposition::ConfigError {
        reason: "billing_denied".to_owned(),
        billing_inactive: true,
    }));

    let cfg1 = PrEngineConfig::new(
        PrEngineRoutingConfig {
            comment_marker_idempotency: false,
            post_exhausted_comment: true,
            ..Default::default()
        },
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("greptile", ProviderKind::Greptile, TriggerMode::Api),
                Arc::clone(&greptile_stub1) as _,
            )
            .unwrap(),
            ConfiguredPrProvider::new(
                policy("cubic", ProviderKind::Cubic, TriggerMode::Comment),
                Arc::new(secondchair::pr::cubic::CubicAdapter::with_defaults(pname(
                    "cubic",
                ))),
            )
            .unwrap(),
        ],
    )
    .unwrap();

    let (rt1, store1) = build_harness(&srv1.uri(), &clock);
    let buf = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let err1 = dispatch_pr(
        &repo(),
        pr(1683),
        &cfg1,
        &store1,
        &rt1,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err1, EngineError::AuthFailed));
    assert_eq!(err1.exit_code(), exit_code::AUTH);

    let persisted1 = vars1.state().expect("state persisted");
    assert!(persisted1.pending_dispatches.is_empty());
    assert_eq!(
        persisted1.providers[&pname("greptile")]
            .exhausted_reason
            .as_deref(),
        Some("billing_denied")
    );
    let logs = buf.contents();
    assert!(logs.contains("provider=\"coderabbit\""), "{logs}");
    assert!(logs.contains("provider=\"cubic\""), "{logs}");
    assert!(logs.contains("Pull requests: write"), "{logs}");

    // 2. Run 2 (persisted BillingCycleExhausted): a new PR skips greptile via
    // BillingCycleExhausted and hits 403 on coderabbit + cubic -> still AuthFailed (exit 5).
    let srv2 = MockServer::start().await;
    let vars2 = VarBackend::new(Some(&persisted1));
    vars2.mount(&srv2).await;
    mount_open_pr(&srv2, 1684, &head, "octocat").await;
    mount_reviews(&srv2, 1684, json!([])).await;
    mount_check_runs(&srv2, &head, json!({"total_count": 0, "check_runs": []})).await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/1684/comments"))
        .respond_with(ResponseTemplate::new(403))
        .expect(2)
        .mount(&srv2)
        .await;

    let greptile_stub2 = Arc::new(StubAdapter::new(
        "greptile",
        ProviderKind::Greptile,
        TriggerMode::Api,
        no_req.clone(),
    ));
    let cfg2 = PrEngineConfig::new(
        PrEngineRoutingConfig {
            comment_marker_idempotency: false,
            ..Default::default()
        },
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            coderabbit_provider("coderabbit"),
            ConfiguredPrProvider::new(
                policy("greptile", ProviderKind::Greptile, TriggerMode::Api),
                Arc::clone(&greptile_stub2) as _,
            )
            .unwrap(),
            ConfiguredPrProvider::new(
                policy("cubic", ProviderKind::Cubic, TriggerMode::Comment),
                Arc::new(secondchair::pr::cubic::CubicAdapter::with_defaults(pname(
                    "cubic",
                ))),
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt2, store2) = build_harness(&srv2.uri(), &clock);
    let err2 = dispatch_pr(
        &repo(),
        pr(1684),
        &cfg2,
        &store2,
        &rt2,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err2, EngineError::AuthFailed));
    assert_eq!(greptile_stub2.triggers(), 0);

    // 3. Billing-only exhaustion without any auth_rejected stays AllExhausted (not AuthFailed).
    let srv3 = MockServer::start().await;
    VarBackend::new(Some(&persisted1)).mount(&srv3).await;
    mount_open_pr(&srv3, 1685, &head, "octocat").await;
    let greptile_stub3 = Arc::new(StubAdapter::new(
        "greptile",
        ProviderKind::Greptile,
        TriggerMode::Api,
        no_req.clone(),
    ));
    let cfg3 = PrEngineConfig::new(
        PrEngineRoutingConfig {
            comment_marker_idempotency: false,
            ..Default::default()
        },
        PrDispatchTriggerConfig::default(),
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(
                policy("greptile", ProviderKind::Greptile, TriggerMode::Api),
                Arc::clone(&greptile_stub3) as _,
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt3, store3) = build_harness(&srv3.uri(), &clock);
    let rep3 = dispatch_pr(
        &repo(),
        pr(1685),
        &cfg3,
        &store3,
        &rt3,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(rep3, DispatchReport::AllExhausted { .. }));

    // 4. QuotaDenied BillingCycle + auth_rejected -> AuthFailed;
    //    QuotaDenied RollingWindow + auth_rejected -> AllExhausted.
    for (scope, expect_auth_failed, pr_num) in [
        (LimitScope::BillingCycle, true, 1686),
        (LimitScope::RollingWindow, false, 1687),
    ] {
        let srv = MockServer::start().await;
        VarBackend::new(None).mount(&srv).await;
        mount_open_pr(&srv, pr_num, &head, "octocat").await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/repos/acme/secondchair/issues/{pr_num}/comments"
            )))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&srv)
            .await;
        let q_stub = Arc::new(StubAdapter::new(
            "greptile",
            ProviderKind::Greptile,
            TriggerMode::Api,
            no_req.clone(),
        ));
        q_stub.push_trigger(TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope,
            reason: if scope == LimitScope::BillingCycle {
                "CREDITS_EXHAUSTED".to_owned()
            } else {
                "rate_limited".to_owned()
            },
        }));
        let cfg = PrEngineConfig::new(
            PrEngineRoutingConfig {
                comment_marker_idempotency: false,
                ..Default::default()
            },
            PrDispatchTriggerConfig::default(),
            CompactionConfig::default(),
            vec![
                coderabbit_provider("coderabbit"),
                ConfiguredPrProvider::new(
                    policy("greptile", ProviderKind::Greptile, TriggerMode::Api),
                    Arc::clone(&q_stub) as _,
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let (rt, store) = build_harness(&srv.uri(), &clock);
        let res = dispatch_pr(
            &repo(),
            pr(pr_num),
            &cfg,
            &store,
            &rt,
            &clock,
            DispatchOptions::default(),
        )
        .await;
        if expect_auth_failed {
            assert!(matches!(res, Err(EngineError::AuthFailed)), "{scope:?}");
        } else {
            assert!(
                matches!(res, Ok(DispatchReport::AllExhausted { .. })),
                "{scope:?}"
            );
        }
    }

    // 5. Reconcile cascade isolation: if provider 1 is AlreadyAttempted on (pr, sha),
    // provider 2 is BillingCycleExhausted, and provider 3 fails with 403, non-manual
    // dispatch stays AllExhausted so reconcile --all-pending is not aborted.
    let srv5 = MockServer::start().await;
    let mut s5 = persisted1.clone();
    s5.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(1688),
        sha: head.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: t0,
    });
    VarBackend::new(Some(&s5)).mount(&srv5).await;
    mount_open_pr(&srv5, 1688, &head, "octocat").await;
    mount_reviews(&srv5, 1688, json!([])).await;
    mount_check_runs(&srv5, &head, json!({"total_count": 0, "check_runs": []})).await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/1688/comments"))
        .respond_with(ResponseTemplate::new(403))
        .expect(1)
        .mount(&srv5)
        .await;
    let (rt5, store5) = build_harness(&srv5.uri(), &clock);
    let rep5 = dispatch_pr(
        &repo(),
        pr(1688),
        &cfg2,
        &store5,
        &rt5,
        &clock,
        DispatchOptions {
            event_action: Some("opened"),
            dry_run: false,
        },
    )
    .await
    .unwrap();
    assert!(matches!(rep5, DispatchReport::AllExhausted { .. }));

    // 6. MonthlyCapExceeded + auth_rejected -> AuthFailed (exit 5), while
    //    HourlyCapExceeded + auth_rejected stays AllExhausted.
    for (is_monthly, pr_num) in [(true, 1689u64), (false, 1690u64)] {
        let srv = MockServer::start().await;
        let mut s = PrState::empty_for_repo(REPO_ID, t0);
        s.revision = 1;
        let mut gp_state = PrProviderState::default();
        if is_monthly {
            gp_state.monthly_window_start =
                Some(Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap());
            gp_state.monthly_count = 1;
        } else {
            gp_state
                .dispatch_timestamps
                .push(t0 - TimeDelta::minutes(5));
        }
        s.providers.insert(pname("greptile"), gp_state);
        VarBackend::new(Some(&s)).mount(&srv).await;
        mount_open_pr(&srv, pr_num, &head, "octocat").await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/repos/acme/secondchair/issues/{pr_num}/comments"
            )))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&srv)
            .await;

        let mut gp_pol = policy("greptile", ProviderKind::Greptile, TriggerMode::Api);
        if is_monthly {
            gp_pol.limits.monthly_cap = Some(std::num::NonZeroU32::new(1).unwrap());
        } else {
            gp_pol.limits.hourly_cap = Some(std::num::NonZeroU32::new(1).unwrap());
        }
        let gp_stub = Arc::new(StubAdapter::new(
            "greptile",
            ProviderKind::Greptile,
            TriggerMode::Api,
            no_req.clone(),
        ));
        let cfg = PrEngineConfig::new(
            PrEngineRoutingConfig {
                comment_marker_idempotency: false,
                ..Default::default()
            },
            PrDispatchTriggerConfig::default(),
            CompactionConfig::default(),
            vec![
                coderabbit_provider("coderabbit"),
                ConfiguredPrProvider::new(gp_pol, Arc::clone(&gp_stub) as _).unwrap(),
            ],
        )
        .unwrap();
        let (rt, store) = build_harness(&srv.uri(), &clock);
        let res = dispatch_pr(
            &repo(),
            pr(pr_num),
            &cfg,
            &store,
            &rt,
            &clock,
            DispatchOptions::default(),
        )
        .await;
        assert_eq!(gp_stub.triggers(), 0);
        if is_monthly {
            assert!(
                matches!(res, Err(EngineError::AuthFailed)),
                "MonthlyCapExceeded + auth_rejected must return AuthFailed"
            );
        } else {
            assert!(
                matches!(res, Ok(DispatchReport::AllExhausted { .. })),
                "HourlyCapExceeded + auth_rejected must stay AllExhausted"
            );
        }
    }
}

#[tokio::test]
async fn diff_line_skip_rules_apply_only_on_dispatch_not_reconcile_or_cascade() {
    let head = sha('d');
    let triggers = PrDispatchTriggerConfig {
        min_diff_lines: Some(10),
        max_diff_lines: Some(100),
        ..Default::default()
    };

    // Pure boundary checks, missing counts, saturation, and event_action precedence.
    let make_pr = |additions: Option<u64>, deletions: Option<u64>| GhPullRequest {
        number: pr(77),
        repo_id: REPO_ID,
        head_sha: head.clone(),
        state: "open".to_owned(),
        merged: false,
        draft: false,
        is_fork: false,
        author: Some(GhActor {
            id: 1,
            login: "octocat".to_owned(),
            user_type: "User".to_owned(),
        }),
        labels: Vec::new(),
        base_ref: "main".to_owned(),
        additions,
        deletions,
        changed_files: Some(1),
    };

    assert_eq!(
        evaluate_dispatch_skip_rules(&make_pr(None, Some(1)), Some("opened"), &triggers),
        None
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&make_pr(Some(1), None), Some("opened"), &triggers),
        None
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&make_pr(Some(4), Some(5)), Some("opened"), &triggers)
            .map(|r| r.as_str()),
        Some("diff_too_small")
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&make_pr(Some(5), Some(5)), Some("opened"), &triggers),
        None
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&make_pr(Some(60), Some(40)), Some("opened"), &triggers),
        None
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&make_pr(Some(60), Some(41)), Some("opened"), &triggers)
            .map(|r| r.as_str()),
        Some("diff_too_large")
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&make_pr(Some(u64::MAX), Some(5)), Some("opened"), &triggers)
            .map(|r| r.as_str()),
        Some("diff_too_large")
    );
    assert_eq!(
        evaluate_dispatch_skip_rules(&make_pr(Some(1), Some(0)), Some("reopened"), &triggers)
            .map(|r| r.as_str()),
        Some("event_action_disabled")
    );
    assert_eq!(
        evaluate_live_pr_skip_rules(&make_pr(Some(1), Some(0)), &triggers),
        None
    );

    // Invalid min > max fails PrEngineConfig validation.
    let invalid = PrEngineConfig::new(
        PrEngineRoutingConfig::default(),
        PrDispatchTriggerConfig {
            min_diff_lines: Some(25),
            max_diff_lines: Some(10),
            ..Default::default()
        },
        CompactionConfig::default(),
        vec![coderabbit_provider("coderabbit")],
    );
    assert!(matches!(
        invalid,
        Err(ValidationError::InvalidDiffLineRange { min: 25, max: 10 })
    ));

    // Wiremock: dispatch skips too-small / too-large PRs with zero vendor calls.
    for (pr_num, additions, deletions, expected) in [
        (78u64, 1u64, 2u64, "diff_too_small"),
        (79u64, 150u64, 5u64, "diff_too_large"),
    ] {
        let srv = MockServer::start().await;
        let clock = StepClock::new(utc(12, 0, 0));
        VarBackend::new(None).mount(&srv).await;
        Mock::given(method("GET"))
            .and(path(format!("/repos/acme/secondchair/pulls/{pr_num}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "number": pr_num,
                "state": "open",
                "draft": false,
                "user": { "id": 1, "login": "octocat", "type": "User" },
                "labels": [],
                "head": { "sha": head.as_str(), "repo": { "id": REPO_ID } },
                "base": { "ref": "main", "repo": { "id": REPO_ID } },
                "additions": additions,
                "deletions": deletions,
                "changed_files": 1
            })))
            .mount(&srv)
            .await;

        let stub = Arc::new(StubAdapter::new(
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Comment,
            EvidenceRequirements::default(),
        ));
        let cfg = PrEngineConfig::new(
            PrEngineRoutingConfig {
                comment_marker_idempotency: false,
                ..Default::default()
            },
            triggers.clone(),
            CompactionConfig::default(),
            vec![
                ConfiguredPrProvider::new(
                    policy("coderabbit", ProviderKind::CodeRabbit, TriggerMode::Comment),
                    Arc::clone(&stub) as _,
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let (rt, store) = build_harness(&srv.uri(), &clock);
        let report = dispatch_pr(
            &repo(),
            pr(pr_num),
            &cfg,
            &store,
            &rt,
            &clock,
            DispatchOptions {
                event_action: Some("opened"),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(stub.triggers(), 0);
        assert!(matches!(
            report,
            DispatchReport::Skipped { reason, .. } if reason == expected
        ));
    }

    // Wiremock: reconcile on an active pending receipt outside diff bounds does NOT evict,
    // and its timeout cascade (DispatchMode::Cascade) does NOT skip on diff lines.
    let srv = MockServer::start().await;
    let clock = StepClock::new(utc(12, 10, 0));
    let mut state = PrState::empty_for_repo(REPO_ID, utc(12, 0, 0));
    state.revision = 1;
    state.pending_dispatches.insert(
        pr(80),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(80), &head, 1),
            pr_number: pr(80),
            sha: head.clone(),
            provider: pname("coderabbit"),
            provider_kind: ProviderKind::CodeRabbit,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "octocat".to_owned(),
            dispatched_at: utc(12, 0, 0),
            first_in_progress_at: None,
            trigger_comment_id: Some(10),
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        },
    );
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(80),
        sha: head.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("coderabbit")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: utc(12, 0, 0),
    });
    let backend = VarBackend::new(Some(&state));
    backend.mount(&srv).await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/80"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 80,
            "state": "open",
            "draft": false,
            "user": { "id": 1, "login": "octocat", "type": "User" },
            "labels": [],
            "head": { "sha": head.as_str(), "repo": { "id": REPO_ID } },
            "base": { "ref": "main", "repo": { "id": REPO_ID } },
            "additions": 1,
            "deletions": 0,
            "changed_files": 1
        })))
        .mount(&srv)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/80/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&srv)
        .await;

    let cr_stub = Arc::new(StubAdapter::new(
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        EvidenceRequirements::default(),
    ));
    let gp_stub = Arc::new(StubAdapter::new(
        "greptile",
        ProviderKind::Greptile,
        TriggerMode::Api,
        EvidenceRequirements::default(),
    ));
    gp_stub.push_trigger(TriggerResult::Accepted {
        trigger_comment_id: None,
        dispatched_at_override: None,
        remote_review_id: Some("rev-cascade-80".to_owned()),
    });
    let cfg = PrEngineConfig::new(
        PrEngineRoutingConfig {
            comment_marker_idempotency: false,
            ..Default::default()
        },
        triggers,
        CompactionConfig::default(),
        vec![
            ConfiguredPrProvider::new(
                policy("coderabbit", ProviderKind::CodeRabbit, TriggerMode::Comment),
                Arc::clone(&cr_stub) as _,
            )
            .unwrap(),
            ConfiguredPrProvider::new(
                policy("greptile", ProviderKind::Greptile, TriggerMode::Api),
                Arc::clone(&gp_stub) as _,
            )
            .unwrap(),
        ],
    )
    .unwrap();
    let (rt, store) = build_harness(&srv.uri(), &clock);
    let outcome = reconcile_pr(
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
        outcome.settlement,
        ReconcileSettlement::TimedOut { .. }
    ));
    assert_eq!(gp_stub.triggers(), 1);
    assert!(matches!(
        outcome.cascade.as_ref(),
        Some(DispatchReport::Dispatched { receipt, .. }) if receipt.provider == pname("greptile")
    ));
}
