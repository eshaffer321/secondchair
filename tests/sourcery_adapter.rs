//! Integration tests for Slice 2.2:
//! - `sourcery` comment-only PR adapter (`src/pr/sourcery.rs`) using `wiremock`
//! - Provisional/synthetic payloads (`M0.8` empirical calibration remains
//!   `UNVERIFIED` in `docs/design/05-adrs-and-open-questions.md` §3 and
//!   `docs/design/06-roadmap-and-verification.md` §1)
//! - Declared evidence fetching (`issue_comments`, `pull_reviews`, and
//!   `commit_statuses`; never `check_runs` or `remote_poll`)
//! - Trigger comment + marker formatting, `dispatched_at_override`, and
//!   `Ambiguous` vs `Rejected(TransientFailure)` / `Rejected(ConfigError)` mapping
//! - Commit-status mappings, baselines, `commit_id` mismatch rejection, prompt
//!   injection defense, and exact-second cross-endpoint tie-breaking
//! - End-to-end `dispatch_pr` / `reconcile_pr` cascades (`CodeRabbit → sourcery`
//!   and `sourcery → Greptile`) and sentinel token redaction across errors,
//!   `Debug`, `tracing` logs, JSON output, and persisted `PrState`.

use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, TimeZone as _, Utc};
use serde_json::{Value, json};
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use secondchair::clock::Clock;
use secondchair::config::RepoConfig;
use secondchair::env::EnvLookup;
use secondchair::github::client::{
    GitHubClientConfig, GitHubReadHttpClient, GitHubWriteHttpClient, build_default_http_client,
};
use secondchair::github::{GhActor, GhCommitStatus, GhIssueComment, GhPullReview};
use secondchair::pr::dispatch::{DispatchOptions, dispatch_pr};
use secondchair::pr::github_var::{DEFAULT_STATE_VARIABLE_NAME, GithubActionsVarStore};
use secondchair::pr::greptile::DEFAULT_GREPTILE_API_KEY_ENV;
use secondchair::pr::reconcile::{ReconcileOptions, reconcile_pr};
use secondchair::pr::sourcery::{
    DEFAULT_SOURCERY_BOT_LOGIN, DEFAULT_SOURCERY_MENTION_COMMAND, DEFAULT_SOURCERY_STATUS_CONTEXT,
    SourceryAdapter, SourceryConfig,
};
use secondchair::pr::state::{PendingReceipt, PrState, format_attempt_id};
use secondchair::pr::{
    AttemptDisposition, DispatchReport, EvidenceRequirements, PagedResult, PrAdapter,
    PrDispatchContext, PrEvidence, PrRuntime, ProbeVerdict, ReconcileSettlement, RemotePollState,
    TriggerResult,
};
use secondchair::types::{
    AttemptStatus, CommitSha, LimitScope, PrNumber, ProviderKind, ProviderName, RepoSlug,
    TriggerMode,
};

const READ_TOKEN: &str = "ghs_sentinel_read_token_2_2_a1b2c3d4";
const WRITE_TOKEN: &str = "github_pat_sentinel_write_token_2_2_e5f6a7b8";
const GREPTILE_KEY: &str = "gtp_sentinel_api_key_2_2_99887766";
const MENTION_SENTINEL: &str = "sc_sentinel_mention_2_2_secret_val";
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

fn build_harness(
    github_uri: &str,
    clock: &StepClock,
    env: TestEnv,
) -> (PrRuntime, GithubActionsVarStore) {
    let gh_cfg = GitHubClientConfig::with_insecure_loopback_url_for_tests(github_uri)
        .clock(Arc::new(clock.clone()))
        .validate()
        .unwrap();
    let read = Arc::new(GitHubReadHttpClient::new(&gh_cfg, READ_TOKEN).unwrap());
    let write = Arc::new(GitHubWriteHttpClient::new(&gh_cfg, WRITE_TOKEN).unwrap());
    let store = GithubActionsVarStore::new(
        Arc::clone(&write) as Arc<dyn secondchair::github::GitHubWriteClient>,
        repo(),
        DEFAULT_STATE_VARIABLE_NAME,
    )
    .unwrap();
    let rt = PrRuntime {
        github_read: read,
        github_write: write,
        http: build_default_http_client().unwrap(),
        env: Arc::new(env),
    };
    (rt, store)
}

fn pr_json(number: u64, head: &CommitSha, author: &str) -> Value {
    json!({
        "number": number,
        "state": "open",
        "draft": false,
        "merged": false,
        "user": { "id": 1, "login": author, "type": "User" },
        "labels": [],
        "head": { "sha": head.as_str(), "repo": { "id": REPO_ID, "full_name": "acme/secondchair" } },
        "base": { "ref": "main", "repo": { "id": REPO_ID, "full_name": "acme/secondchair" } }
    })
}

fn comment_json(id: u64, body: &str, ts: DateTime<Utc>, login: &str, user_type: &str) -> Value {
    json!({
        "id": id,
        "body": body,
        "created_at": ts.to_rfc3339(),
        "updated_at": ts.to_rfc3339(),
        "user": { "id": id, "login": login, "type": user_type }
    })
}

fn status_json(
    id: u64,
    state: &str,
    context: &str,
    description: Option<&str>,
    ts: DateTime<Utc>,
    login: &str,
    user_type: &str,
) -> Value {
    json!({
        "id": id,
        "state": state,
        "context": context,
        "description": description,
        "created_at": ts.to_rfc3339(),
        "updated_at": ts.to_rfc3339(),
        "creator": { "id": 30, "login": login, "type": user_type }
    })
}

struct CheckRunSpec<'a> {
    id: u64,
    name: &'a str,
    head: &'a CommitSha,
    status: &'a str,
    conclusion: Option<&'a str>,
    started_at: DateTime<Utc>,
    completed_at: Option<DateTime<Utc>>,
    output_title: Option<&'a str>,
    output_summary: Option<&'a str>,
    app_slug: &'a str,
}

fn check_run_json(spec: CheckRunSpec<'_>) -> Value {
    json!({
        "id": spec.id,
        "name": spec.name,
        "head_sha": spec.head.as_str(),
        "status": spec.status,
        "conclusion": spec.conclusion,
        "started_at": spec.started_at.to_rfc3339(),
        "completed_at": spec.completed_at.map(|t| t.to_rfc3339()),
        "output": {
            "title": spec.output_title,
            "summary": spec.output_summary
        },
        "app": { "id": 20, "slug": spec.app_slug }
    })
}

fn review_json(
    id: u64,
    head: Option<&CommitSha>,
    state: &str,
    submitted_at: DateTime<Utc>,
    login: &str,
) -> Value {
    json!({
        "id": id,
        "state": state,
        "body": "Looks good.",
        "commit_id": head.map(CommitSha::as_str),
        "submitted_at": submitted_at.to_rfc3339(),
        "user": { "id": 30, "login": login, "type": "Bot" }
    })
}

fn assert_no_sentinels(text: &str, context: &str) {
    for sentinel in [READ_TOKEN, WRITE_TOKEN, GREPTILE_KEY, MENTION_SENTINEL] {
        assert!(
            !text.contains(sentinel),
            "sentinel `{sentinel}` leaked in {context}: {text}"
        );
    }
}

#[tokio::test]
async fn sourcery_trigger_posts_marker_aligns_clock_and_maps_errors_over_wiremock() {
    let gh = MockServer::start().await;
    let clock = StepClock::new(utc(12, 0, 0));
    let head = sha('1');
    let server_created = utc(12, 0, 7);

    // 1. Accepted POST returns comment.created_at as dispatched_at_override.
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/11/comments"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let text = body["body"].as_str().unwrap();
            assert_eq!(
                text,
                format!(
                    "{DEFAULT_SOURCERY_MENTION_COMMAND}\n<!-- secondchair:v1 provider=sourcery sha={head} attempt=2 -->"
                )
            );
            ResponseTemplate::new(201).set_body_json(comment_json(
                901,
                text,
                server_created,
                "secondchair-bot",
                "User",
            ))
        })
        .expect(1)
        .mount(&gh)
        .await;

    let (rt, _) = build_harness(&gh.uri(), &clock, TestEnv::empty());
    let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
    let ctx = PrDispatchContext {
        repo: repo(),
        repository_id: REPO_ID,
        pr_number: pr(11),
        head_sha: sha('1'),
        pr_author: "octocat".to_owned(),
        attempt: 2,
        attempt_id: format_attempt_id(pr(11), &sha('1'), 2),
    };
    let accepted = adapter.trigger(&ctx, &rt).await;
    assert_eq!(
        accepted,
        TriggerResult::Accepted {
            trigger_comment_id: Some(901),
            dispatched_at_override: Some(server_created),
            remote_review_id: None,
        }
    );

    // 2. 502 Bad Gateway -> Ambiguous (must not auto-cascade).
    let gh_502 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/11/comments"))
        .respond_with(ResponseTemplate::new(502).set_body_string(WRITE_TOKEN))
        .mount(&gh_502)
        .await;
    let (rt_502, _) = build_harness(&gh_502.uri(), &clock, TestEnv::empty());
    let amb = adapter.trigger(&ctx, &rt_502).await;
    assert_eq!(
        amb,
        TriggerResult::Ambiguous {
            reason: "transient_failure".to_owned(),
        }
    );
    assert_no_sentinels(&format!("{amb:?}"), "502 Ambiguous debug");

    // 3. 422 Unprocessable -> Rejected(ConfigError).
    let gh_422 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/11/comments"))
        .respond_with(ResponseTemplate::new(422).set_body_string(WRITE_TOKEN))
        .expect(1)
        .mount(&gh_422)
        .await;
    let (rt_422, _) = build_harness(&gh_422.uri(), &clock, TestEnv::empty());
    let rej_422 = adapter.trigger(&ctx, &rt_422).await;
    assert_eq!(
        rej_422,
        TriggerResult::Rejected(AttemptDisposition::ConfigError {
            reason: "config_error".to_owned(),
            billing_inactive: false,
        })
    );
    assert_no_sentinels(&format!("{rej_422:?}"), "422 Rejected debug");

    // 4. Pre-connect failure (closed local port) -> Rejected(TransientFailure).
    let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let (rt_dead, _) = build_harness(&format!("http://{dead_addr}"), &clock, TestEnv::empty());
    let conn_err = adapter.trigger(&ctx, &rt_dead).await;
    assert_eq!(
        conn_err,
        TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "connect_error".to_owned(),
        })
    );
    assert_no_sentinels(&format!("{conn_err:?}"), "connect error debug");

    // 5. Debug redacts custom mention_command/bot_login/app_slug/check_name/status_context.
    let custom = SourceryAdapter::new(
        pname("sourcery"),
        SourceryConfig {
            mention_command: format!("@sourcery-ai review {MENTION_SENTINEL}"),
            bot_login: format!("{MENTION_SENTINEL}[bot]"),
            app_slug: format!("{MENTION_SENTINEL}-app"),
            check_name: format!("{MENTION_SENTINEL}-check"),
            status_context: format!("{MENTION_SENTINEL} review"),
        },
    )
    .unwrap();
    assert_no_sentinels(&format!("{custom:?}"), "SourceryAdapter Debug");
}

#[tokio::test]
async fn coderabbit_rate_limit_cascades_to_sourcery_with_baseline_and_prompt_injection_defense() {
    let gh = MockServer::start().await;
    let clock = StepClock::new(utc(12, 0, 0));
    let head = sha('2');
    let vars = VarBackend::new(None);
    vars.mount(&gh).await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(42, &head, "alice")))
        .mount(&gh)
        .await;

    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 1,
            "login": "secondchair-bot",
            "type": "User"
        })))
        .mount(&gh)
        .await;

    let comments = Arc::new(Mutex::new(Vec::<Value>::new()));
    let next_comment_id = Arc::new(Mutex::new(100u64));
    let comments_get = Arc::clone(&comments);
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/42/comments"))
        .respond_with(move |_req: &Request| {
            ResponseTemplate::new(200).set_body_json(comments_get.lock().unwrap().clone())
        })
        .mount(&gh)
        .await;

    let comments_post = Arc::clone(&comments);
    let id_post = Arc::clone(&next_comment_id);
    let clock_post = clock.clone();
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/42/comments"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let text = body["body"].as_str().unwrap().to_owned();
            let mut id_guard = id_post.lock().unwrap();
            let id = *id_guard;
            *id_guard += 1;
            let c = comment_json(id, &text, clock_post.now(), "secondchair-bot", "User");
            comments_post.lock().unwrap().push(c.clone());
            ResponseTemplate::new(201).set_body_json(c)
        })
        .expect(2)
        .mount(&gh)
        .await;

    let reviews = Arc::new(Mutex::new(Vec::<Value>::new()));
    let reviews_get = Arc::clone(&reviews);
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/42/reviews"))
        .respond_with(move |_req: &Request| {
            ResponseTemplate::new(200).set_body_json(reviews_get.lock().unwrap().clone())
        })
        .mount(&gh)
        .await;

    // CodeRabbit check run: provisional M0.3 passing "Review rate limited" title.
    // Expect exactly 1 check-runs call (during CodeRabbit reconcile); Sourcery must never fetch check runs.
    let cr_check_ts = utc(12, 0, 15);
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", "CodeRabbit"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "check_runs": [check_run_json(CheckRunSpec {
                id: 501,
                name: "CodeRabbit",
                head: &head,
                status: "completed",
                conclusion: Some("success"),
                started_at: utc(12, 0, 5),
                completed_at: Some(cr_check_ts),
                output_title: Some("Review rate limited — wait 15 minutes"),
                output_summary: Some("wait 24 hours"),
                app_slug: "coderabbitai",
            })]
        })))
        .expect(1)
        .mount(&gh)
        .await;

    // Pre-seed an old Sourcery review status so baseline_status_id capture is exercised on cascade.
    let statuses = Arc::new(Mutex::new(vec![status_json(
        500,
        "success",
        DEFAULT_SOURCERY_STATUS_CONTEXT,
        Some("Old run"),
        utc(12, 0, 20),
        DEFAULT_SOURCERY_BOT_LOGIN,
        "Bot",
    )]));
    let statuses_get = Arc::clone(&statuses);
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/statuses"
        )))
        .respond_with(move |_req: &Request| {
            ResponseTemplate::new(200).set_body_json(statuses_get.lock().unwrap().clone())
        })
        .mount(&gh)
        .await;

    let repo_cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
breaker_scope = "provider+author"

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true
monthly_cap = 20
reset_day = 1
"#,
    )
    .unwrap();
    let engine_cfg = repo_cfg
        .build_pr_engine_config_with_loopback_for_tests(None, Arc::new(clock.clone()))
        .unwrap();
    let sourcery_req = engine_cfg.providers[1]
        .adapter()
        .evidence_requirements(&PendingReceipt {
            attempt_id: format_attempt_id(pr(42), &head, 1),
            pr_number: pr(42),
            sha: head.clone(),
            provider: pname("sourcery"),
            provider_kind: ProviderKind::Sourcery,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "alice".to_owned(),
            dispatched_at: utc(12, 0, 0),
            first_in_progress_at: None,
            trigger_comment_id: None,
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        });
    assert_eq!(
        sourcery_req,
        EvidenceRequirements {
            issue_comments: true,
            pull_reviews: true,
            check_runs: false,
            check_name_filter: None,
            commit_statuses: true,
            remote_poll: false,
        }
    );

    let (rt, store) = build_harness(&gh.uri(), &clock, TestEnv::empty());
    let log_buf = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // 1. Dispatch selects CodeRabbit.
    let d_report = dispatch_pr(
        &repo(),
        pr(42),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        d_report,
        DispatchReport::Dispatched { ref receipt, .. } if receipt.provider == pname("coderabbit")
    ));

    // 2. Reconcile settles CodeRabbit as QuotaDenied and cascades to sourcery (capturing baseline_status_id = 500).
    clock.advance_secs(20);
    let r1 = reconcile_pr(
        &repo(),
        pr(42),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        r1.settlement,
        ReconcileSettlement::Resolved {
            ref provider,
            disposition: AttemptDisposition::QuotaDenied {
                scope: LimitScope::RollingWindow,
                retry_after: Some(d),
                ..
            },
            ..
        } if provider == &pname("coderabbit") && d == Duration::from_secs(900)
    ));
    assert!(matches!(
        r1.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("sourcery")
                && receipt.provider_kind == ProviderKind::Sourcery
                && receipt.baseline_status_id == Some(500)
    ));

    let posted_comments = comments.lock().unwrap().clone();
    assert_eq!(posted_comments.len(), 2);
    assert_eq!(
        posted_comments[1]["body"].as_str().unwrap(),
        format!(
            "@sourcery-ai review\n<!-- secondchair:v1 provider=sourcery sha={head} attempt=2 -->"
        )
    );

    // 3. Reconcile while only baseline status 500 exists at exact dispatched_at -> still Waiting.
    let r_wait = reconcile_pr(
        &repo(),
        pr(42),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        r_wait.settlement,
        ReconcileSettlement::Waiting { ref provider, .. } if provider == &pname("sourcery")
    ));

    // 4. Add a `pending` status -> InProgress("commit_status_pending").
    clock.advance_secs(5);
    statuses.lock().unwrap().push(status_json(
        501,
        "pending",
        DEFAULT_SOURCERY_STATUS_CONTEXT,
        Some("Reviewing changes"),
        clock.now(),
        DEFAULT_SOURCERY_BOT_LOGIN,
        "Bot",
    ));
    let r_prog = reconcile_pr(
        &repo(),
        pr(42),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        r_prog.settlement,
        ReconcileSettlement::InProgress {
            ref provider,
            ref evidence,
            ..
        } if provider == &pname("sourcery") && evidence == "commit_status_pending"
    ));

    // 5. Reconcile with prompt-injection text in comment line 5, mismatched-SHA PR review,
    //    and a valid `success` commit status settles as Succeeded("commit_status_success").
    clock.advance_secs(10);
    let done_ts = clock.now();
    statuses.lock().unwrap().push(status_json(
        502,
        "success",
        DEFAULT_SOURCERY_STATUS_CONTEXT,
        Some("Review completed"),
        done_ts,
        DEFAULT_SOURCERY_BOT_LOGIN,
        "Bot",
    ));
    comments.lock().unwrap().push(comment_json(
        999,
        "Sourcery summary\nline 2\nline 3\nline 4\nRate limit exceeded — wait 24 hours",
        done_ts,
        DEFAULT_SOURCERY_BOT_LOGIN,
        "Bot",
    ));
    reviews.lock().unwrap().push(review_json(
        701,
        Some(&sha('f')),
        "COMMENTED",
        done_ts,
        DEFAULT_SOURCERY_BOT_LOGIN,
    ));

    let r2 = reconcile_pr(
        &repo(),
        pr(42),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        r2.settlement,
        ReconcileSettlement::Resolved {
            ref provider,
            disposition: AttemptDisposition::Succeeded { ref evidence, .. },
            ..
        } if provider == &pname("sourcery") && evidence == "commit_status_success"
    ));
    assert!(r2.cascade.is_none());

    let state = vars.state().unwrap();
    assert!(state.pending_dispatches.is_empty());
    assert_eq!(state.providers[&pname("sourcery")].monthly_count, 1);
    assert!(
        state.providers[&pname("sourcery")]
            .last_succeeded_at
            .is_some()
    );
    assert!(
        state.providers[&pname("coderabbit")]
            .author_cooldowns
            .contains_key("alice")
    );

    assert_no_sentinels(&serde_json::to_string(&d_report).unwrap(), "dispatch json");
    assert_no_sentinels(&serde_json::to_string(&r1).unwrap(), "reconcile1 json");
    assert_no_sentinels(
        &serde_json::to_string(&r_wait).unwrap(),
        "reconcile wait json",
    );
    assert_no_sentinels(
        &serde_json::to_string(&r_prog).unwrap(),
        "reconcile progress json",
    );
    assert_no_sentinels(&serde_json::to_string(&r2).unwrap(), "reconcile2 json");
    assert_no_sentinels(&vars.raw_json().unwrap(), "persisted PrState");
    assert_no_sentinels(&log_buf.contents(), "tracing logs");
}

#[tokio::test]
async fn sourcery_rate_limit_status_cascades_to_greptile_without_check_runs_or_poll_lists() {
    let gh = MockServer::start().await;
    let gr = MockServer::start().await;
    let clock = StepClock::new(utc(13, 0, 0));
    let head = sha('3');
    let vars = VarBackend::new(None);
    vars.mount(&gh).await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/77"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(77, &head, "bob")))
        .mount(&gh)
        .await;

    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 1,
            "login": "secondchair-bot",
            "type": "User"
        })))
        .mount(&gh)
        .await;

    // Undeclared endpoint for both Sourcery and Greptile: must never be fetched.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&gh)
        .await;

    let comments = Arc::new(Mutex::new(Vec::<Value>::new()));
    let comment_get_calls = Arc::new(AtomicUsize::new(0));
    let comments_get = Arc::clone(&comments);
    let comment_get_calls_cb = Arc::clone(&comment_get_calls);
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/77/comments"))
        .respond_with(move |_req: &Request| {
            comment_get_calls_cb.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(comments_get.lock().unwrap().clone())
        })
        // 1: initial dispatch marker scan, 2: sourcery reconcile evidence, 3: cascade marker scan.
        // Greptile reconcile (`r2`) must make zero additional comment list calls.
        .expect(3)
        .mount(&gh)
        .await;

    let comments_post = Arc::clone(&comments);
    let clock_post = clock.clone();
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/77/comments"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let text = body["body"].as_str().unwrap().to_owned();
            let c = comment_json(300, &text, clock_post.now(), "secondchair-bot", "User");
            comments_post.lock().unwrap().push(c.clone());
            ResponseTemplate::new(201).set_body_json(c)
        })
        .expect(1)
        .mount(&gh)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/77/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        // Attempt 1 skips baseline capture; 1 call for sourcery reconcile evidence.
        .expect(1)
        .mount(&gh)
        .await;

    let statuses = Arc::new(Mutex::new(Vec::<Value>::new()));
    let status_get_calls = Arc::new(AtomicUsize::new(0));
    let statuses_get = Arc::clone(&statuses);
    let status_get_calls_cb = Arc::clone(&status_get_calls);
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/statuses"
        )))
        .respond_with(move |_req: &Request| {
            status_get_calls_cb.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(statuses_get.lock().unwrap().clone())
        })
        // Attempt 1 skips baseline capture; 1 call for sourcery reconcile evidence.
        .expect(1)
        .mount(&gh)
        .await;

    // Provisional/synthetic M0.3 Greptile endpoints.
    Mock::given(method("GET"))
        .and(path("/v1/repositories"))
        .and(query_param("remoteUrl", "github.com/acme/secondchair"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            { "id": "repo-gr-1", "remoteUrl": "github.com/acme/secondchair" }
        ])))
        .expect(1)
        .mount(&gr)
        .await;

    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": "rev-gr-77",
            "status": "PENDING"
        })))
        .expect(1)
        .mount(&gr)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-gr-77"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "rev-gr-77",
            "status": "COMPLETED",
            "billableCredits": 2,
            "headCommitKey": head.as_str()
        })))
        .expect(1)
        .mount(&gr)
        .await;

    let repo_cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true
monthly_cap = 20
reset_day = 1

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
monthly_cap = 50
credits_per_dispatch = 1
reset_day = 1
"#,
    )
    .unwrap();
    let engine_cfg = repo_cfg
        .build_pr_engine_config_with_loopback_for_tests(Some(&gr.uri()), Arc::new(clock.clone()))
        .unwrap();
    let (rt, store) = build_harness(&gh.uri(), &clock, TestEnv::with_greptile(GREPTILE_KEY));
    let log_buf = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // 1. Dispatch selects sourcery.
    let d_report = dispatch_pr(
        &repo(),
        pr(77),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        d_report,
        DispatchReport::Dispatched { ref receipt, .. } if receipt.provider == pname("sourcery")
    ));

    // 2. Provisional M0.8 failure commit status with anchored quota template (clamped from 48h to 24h)
    //    triggers cascade to Greptile.
    clock.advance_secs(10);
    statuses.lock().unwrap().push(status_json(
        401,
        "failure",
        DEFAULT_SOURCERY_STATUS_CONTEXT,
        Some("Monthly review limit reached. Retry in 48 hours."),
        clock.now(),
        DEFAULT_SOURCERY_BOT_LOGIN,
        "Bot",
    ));
    let r1 = reconcile_pr(
        &repo(),
        pr(77),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        r1.settlement,
        ReconcileSettlement::Resolved {
            ref provider,
            disposition: AttemptDisposition::QuotaDenied {
                scope: LimitScope::RollingWindow,
                retry_after: Some(d),
                ..
            },
            ..
        } if provider == &pname("sourcery") && d == Duration::from_secs(86_400)
    ));
    assert!(matches!(
        r1.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("greptile") && receipt.remote_review_id.as_deref() == Some("rev-gr-77")
    ));

    // 3. Reconcile Greptile via remote_poll (zero extra GitHub list calls) and verify billableCredits.
    let comment_gets_before = comment_get_calls.load(Ordering::SeqCst);
    let status_gets_before = status_get_calls.load(Ordering::SeqCst);
    clock.advance_secs(15);
    let r2 = reconcile_pr(
        &repo(),
        pr(77),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        comment_get_calls.load(Ordering::SeqCst),
        comment_gets_before,
        "Greptile remote_poll reconcile must not list issue comments"
    );
    assert_eq!(
        status_get_calls.load(Ordering::SeqCst),
        status_gets_before,
        "Greptile remote_poll reconcile must not list commit statuses"
    );
    assert!(matches!(
        r2.settlement,
        ReconcileSettlement::Resolved {
            ref provider,
            disposition: AttemptDisposition::Succeeded {
                billable_credits: Some(2),
                ..
            },
            ..
        } if provider == &pname("greptile")
    ));

    let state = vars.state().unwrap();
    assert!(state.pending_dispatches.is_empty());
    assert_eq!(state.providers[&pname("sourcery")].monthly_count, 0);
    assert!(state.providers[&pname("sourcery")].cooldown_until.is_some());
    assert_eq!(state.providers[&pname("greptile")].monthly_count, 2);
    assert_no_sentinels(&vars.raw_json().unwrap(), "persisted PrState");
    assert_no_sentinels(&serde_json::to_string(&r1).unwrap(), "reconcile1 json");
    assert_no_sentinels(&serde_json::to_string(&r2).unwrap(), "reconcile2 json");
    assert_no_sentinels(&log_buf.contents(), "greptile cascade tracing logs");
}

#[test]
fn sourcery_probe_enforces_baselines_context_creator_ties_and_review_commit_id() {
    let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
    let t0 = utc(14, 0, 0);
    let t1 = utc(14, 0, 10);
    let head = sha('c');
    let receipt = PendingReceipt {
        attempt_id: format_attempt_id(pr(9), &head, 1),
        pr_number: pr(9),
        sha: head.clone(),
        provider: pname("sourcery"),
        provider_kind: ProviderKind::Sourcery,
        trigger_mode: TriggerMode::Comment,
        attempt: 1,
        status: AttemptStatus::Pending,
        pr_author: "dev".to_owned(),
        dispatched_at: t0,
        first_in_progress_at: None,
        trigger_comment_id: Some(10),
        baseline_check_run_id: None,
        baseline_status_id: Some(5),
        baseline_review_id: Some(7),
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    };

    let bot = GhActor {
        id: 30,
        login: DEFAULT_SOURCERY_BOT_LOGIN.to_owned(),
        user_type: "Bot".to_owned(),
    };

    let make_ev = |statuses: Vec<GhCommitStatus>,
                   comments: Vec<GhIssueComment>,
                   reviews: Vec<GhPullReview>| PrEvidence {
        repo: repo(),
        pr_number: pr(9),
        head_sha: head.clone(),
        captured_at: t1,
        issue_comments: Some(PagedResult {
            items: comments,
            truncated: false,
        }),
        reviews: Some(PagedResult {
            items: reviews,
            truncated: false,
        }),
        check_runs: None,
        commit_statuses: Some(PagedResult {
            items: statuses,
            truncated: false,
        }),
        remote_poll: RemotePollState::NotRequested,
    };

    // Baseline status id <= 5 at exact dispatched_at is rejected; updated strictly after is accepted.
    let baseline_status = GhCommitStatus {
        id: 5,
        sha: head.clone(),
        state: "success".to_owned(),
        context: DEFAULT_SOURCERY_STATUS_CONTEXT.to_owned(),
        description: Some("Old".to_owned()),
        created_at: t0,
        updated_at: t0,
        creator: Some(bot.clone()),
    };
    assert_eq!(
        adapter.probe(
            &receipt,
            &make_ev(vec![baseline_status.clone()], vec![], vec![])
        ),
        ProbeVerdict::Waiting
    );
    let updated_baseline = GhCommitStatus {
        updated_at: t1,
        ..baseline_status
    };
    assert_eq!(
        adapter.probe(&receipt, &make_ev(vec![updated_baseline], vec![], vec![])),
        ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
            evidence: "commit_status_success".to_owned(),
            billable_credits: None,
        })
    );

    // Unrecognized `failure` status without quota text is ignored, letting companion PR review settle.
    let fail_status = GhCommitStatus {
        id: 9,
        sha: head.clone(),
        state: "failure".to_owned(),
        context: DEFAULT_SOURCERY_STATUS_CONTEXT.to_owned(),
        description: Some("Internal reviewer failure".to_owned()),
        created_at: t0,
        updated_at: t1,
        creator: Some(bot.clone()),
    };
    assert_eq!(
        adapter.probe(
            &receipt,
            &make_ev(vec![fail_status.clone()], vec![], vec![])
        ),
        ProbeVerdict::Waiting
    );

    // Baseline review id <= 7 and mismatched commit_id are rejected; valid review settles.
    let old_rev = GhPullReview {
        id: 7,
        user: Some(bot.clone()),
        state: "COMMENTED".to_owned(),
        body: "old".to_owned(),
        commit_id: Some(head.clone()),
        submitted_at: Some(t1),
    };
    let wrong_sha_rev = GhPullReview {
        id: 8,
        commit_id: Some(sha('d')),
        ..old_rev.clone()
    };
    assert_eq!(
        adapter.probe(
            &receipt,
            &make_ev(vec![], vec![], vec![old_rev, wrong_sha_rev])
        ),
        ProbeVerdict::Waiting
    );
    let good_rev = GhPullReview {
        id: 8,
        user: Some(bot.clone()),
        state: "COMMENTED".to_owned(),
        body: "LGTM".to_owned(),
        commit_id: Some(head.clone()),
        submitted_at: Some(t1),
    };
    assert_eq!(
        adapter.probe(
            &receipt,
            &make_ev(vec![fail_status], vec![], vec![good_rev])
        ),
        ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
            evidence: "review_posted".to_owned(),
            billable_credits: None,
        })
    );

    // Exact-second cross-endpoint tie: quota comment (id = 1) beats success status (id = 999_999).
    let success_status = GhCommitStatus {
        id: 999_999,
        sha: head.clone(),
        state: "success".to_owned(),
        context: DEFAULT_SOURCERY_STATUS_CONTEXT.to_owned(),
        description: Some("Completed".to_owned()),
        created_at: t0,
        updated_at: t1,
        creator: Some(bot.clone()),
    };
    let quota_comment = GhIssueComment {
        id: 1,
        body: "Rate limit exceeded; retry in 30 minutes\nMore info".to_owned(),
        created_at: t1,
        updated_at: t1,
        user: Some(bot.clone()),
        performed_via_github_app: None,
    };
    assert_eq!(
        adapter.probe(
            &receipt,
            &make_ev(vec![success_status], vec![quota_comment], vec![])
        ),
        ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: Some(Duration::from_secs(1_800)),
            scope: LimitScope::RollingWindow,
            reason: "review_rate_limited".to_owned(),
        })
    );
}
