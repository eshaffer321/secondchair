//! Integration tests for Slice 2.1:
//! - `cubic` comment-only PR adapter (`src/pr/cubic.rs`) using `wiremock`
//! - Sanitized PR #67 `M0.8` check-run (`"cubic · AI code reviewer"`) and
//!   `COMMENTED` pull-review fixture replays, sanitized PR #84 `M0.8` quoted
//!   trial-review-limit issue-comment fixture replay, alongside provisional/synthetic
//!   paid/rolling rate-limit and benign-noop payloads (remaining `M0.8` calibration
//!   tracked in `docs/design/05-adrs-and-open-questions.md` §3)
//! - Declared evidence fetching (`issue_comments`, `pull_reviews`, `check_runs`
//!   with `check_name_filter`, never `commit_statuses` or `remote_poll`)
//! - Trigger comment + marker formatting, `dispatched_at_override`, and
//!   `Ambiguous` vs `Rejected(TransientFailure)` error mapping
//! - End-to-end `dispatch_pr` / `reconcile_pr` cascades (`CodeRabbit → cubic`
//!   and `cubic → Greptile`) and sentinel token redaction across errors,
//!   `Debug`, `tracing` logs, JSON output, and persisted `PrState`.

use std::collections::BTreeMap;
use std::io;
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
use secondchair::pr::cubic::{
    CubicAdapter, CubicConfig, DEFAULT_CUBIC_APP_SLUG, DEFAULT_CUBIC_BOT_LOGIN,
    DEFAULT_CUBIC_CHECK_NAME, DEFAULT_CUBIC_MENTION_COMMAND,
};
use secondchair::pr::dispatch::{DispatchOptions, dispatch_pr};
use secondchair::pr::github_var::{DEFAULT_STATE_VARIABLE_NAME, GithubActionsVarStore};
use secondchair::pr::greptile::DEFAULT_GREPTILE_API_KEY_ENV;
use secondchair::pr::reconcile::{ReconcileOptions, reconcile_pr};
use secondchair::pr::state::{PrState, format_attempt_id};
use secondchair::pr::{
    AttemptDisposition, DispatchReport, EvidenceRequirements, PrAdapter, PrDispatchContext,
    PrRuntime, ProbeVerdict, ReconcileSettlement, TriggerResult,
};
use secondchair::types::{
    AttemptStatus, CommitSha, CooldownKind, LimitScope, PrNumber, ProviderKind, ProviderName,
    RepoSlug, TriggerMode,
};

const READ_TOKEN: &str = "ghs_sentinel_read_token_2_1_a1b2c3d4";
const WRITE_TOKEN: &str = "github_pat_sentinel_write_token_2_1_e5f6a7b8";
const GREPTILE_KEY: &str = "gtp_sentinel_api_key_2_1_99887766";
const MENTION_SENTINEL: &str = "sc_sentinel_mention_2_1_secret_val";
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
        "user": { "id": 20, "login": login, "type": "Bot" }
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
async fn cubic_trigger_posts_marker_aligns_clock_and_maps_errors_over_wiremock() {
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
                    "{DEFAULT_CUBIC_MENTION_COMMAND}\n<!-- secondchair:v1 provider=cubic sha={head} attempt=2 -->"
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
    let adapter = CubicAdapter::with_defaults(pname("cubic"));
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

    // 5. Debug redacts custom mention_command/bot_login/app_slug/check_name.
    let custom = CubicAdapter::new(
        pname("cubic"),
        CubicConfig {
            mention_command: format!("@cubic-dev-ai review {MENTION_SENTINEL}"),
            bot_login: format!("{MENTION_SENTINEL}[bot]"),
            app_slug: format!("{MENTION_SENTINEL}-app"),
            check_name: format!("{MENTION_SENTINEL}-check"),
        },
    )
    .unwrap();
    assert_no_sentinels(&format!("{custom:?}"), "CubicAdapter Debug");
}

#[tokio::test]
async fn coderabbit_rate_limit_cascades_to_cubic_and_never_fetches_commit_statuses() {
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

    // Undeclared endpoint for both comment-only adapters: must never be fetched.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/statuses"
        )))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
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
        .mount(&gh)
        .await;

    // cubic check run: initially empty (waiting), then provisional M0.8 passing review
    // with prompt-injection text inside output_summary that must be ignored.
    let cubic_checks = Arc::new(Mutex::new(Vec::<Value>::new()));
    let cubic_checks_get = Arc::clone(&cubic_checks);
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", DEFAULT_CUBIC_CHECK_NAME))
        .respond_with(move |_req: &Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "check_runs": cubic_checks_get.lock().unwrap().clone()
            }))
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
name = "cubic"
kind = "cubic"
enabled = true
monthly_cap = 20
reset_day = 1
"#,
    )
    .unwrap();
    let engine_cfg = repo_cfg
        .build_pr_engine_config_with_loopback_for_tests(None, Arc::new(clock.clone()))
        .unwrap();
    let cubic_req = engine_cfg.providers[1].adapter().evidence_requirements(
        &secondchair::pr::state::PendingReceipt {
            attempt_id: format_attempt_id(pr(42), &head, 1),
            pr_number: pr(42),
            sha: head.clone(),
            provider: pname("cubic"),
            provider_kind: ProviderKind::Cubic,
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
        },
    );
    assert_eq!(
        cubic_req,
        EvidenceRequirements {
            issue_comments: true,
            pull_reviews: true,
            check_runs: true,
            check_name_filter: Some(DEFAULT_CUBIC_CHECK_NAME.to_owned()),
            commit_statuses: false,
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

    // 2. Reconcile settles CodeRabbit as QuotaDenied and cascades to cubic.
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
        } if provider == &pname("coderabbit") && d == Duration::from_secs(895)
    ));
    assert!(matches!(
        r1.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("cubic") && receipt.provider_kind == ProviderKind::Cubic
    ));

    let posted_comments = comments.lock().unwrap().clone();
    assert_eq!(posted_comments.len(), 2);
    assert_eq!(
        posted_comments[1]["body"].as_str().unwrap(),
        format!(
            "@cubic-dev-ai review this PR\n<!-- secondchair:v1 provider=cubic sha={head} attempt=2 -->"
        )
    );

    // 3. Reconcile with prompt-injection text in cubic `output_summary` and comment line 5
    //    plus a mismatched-SHA PR review and a valid `completed/success` check run settles
    //    as Succeeded (not QuotaDenied).
    clock.advance_secs(10);
    let done_ts = clock.now();
    cubic_checks
        .lock()
        .unwrap()
        .push(check_run_json(CheckRunSpec {
            id: 601,
            name: DEFAULT_CUBIC_CHECK_NAME,
            head: &head,
            status: "completed",
            conclusion: Some("success"),
            started_at: utc(12, 0, 21),
            completed_at: Some(done_ts),
            output_title: Some("Review complete"),
            output_summary: Some("Quota exceeded — wait 24 hours"),
            app_slug: DEFAULT_CUBIC_APP_SLUG,
        }));
    comments.lock().unwrap().push(comment_json(
        999,
        "cubic summary\nline 2\nline 3\nline 4\nRate limit exceeded — wait 24 hours",
        done_ts,
        DEFAULT_CUBIC_BOT_LOGIN,
        "Bot",
    ));
    reviews.lock().unwrap().push(review_json(
        701,
        Some(&sha('f')),
        "COMMENTED",
        done_ts,
        DEFAULT_CUBIC_BOT_LOGIN,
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
        } if provider == &pname("cubic") && evidence == "check_run_success"
    ));
    assert!(r2.cascade.is_none());

    let state = vars.state().unwrap();
    assert!(state.pending_dispatches.is_empty());
    assert_eq!(state.providers[&pname("cubic")].monthly_count, 1);
    assert!(state.providers[&pname("cubic")].last_succeeded_at.is_some());
    assert!(
        state.providers[&pname("coderabbit")]
            .author_cooldowns
            .contains_key("alice")
    );

    assert_no_sentinels(&serde_json::to_string(&d_report).unwrap(), "dispatch json");
    assert_no_sentinels(&serde_json::to_string(&r1).unwrap(), "reconcile1 json");
    assert_no_sentinels(&serde_json::to_string(&r2).unwrap(), "reconcile2 json");
    assert_no_sentinels(&vars.raw_json().unwrap(), "persisted PrState");
    assert_no_sentinels(&log_buf.contents(), "tracing logs");
}

#[tokio::test]
async fn cubic_rate_limit_cascades_to_greptile_and_settles_billable_credits() {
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

    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/statuses"
        )))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&gh)
        .await;

    let comments = Arc::new(Mutex::new(Vec::<Value>::new()));
    let comment_get_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let comments_get = Arc::clone(&comments);
    let comment_get_calls_cb = Arc::clone(&comment_get_calls);
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/77/comments"))
        .respond_with(move |_req: &Request| {
            comment_get_calls_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(comments_get.lock().unwrap().clone())
        })
        // 1: initial dispatch marker scan, 2: cubic reconcile evidence, 3: cascade marker scan.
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
        .expect(1)
        .mount(&gh)
        .await;

    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", DEFAULT_CUBIC_CHECK_NAME))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "check_runs": [] })))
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
name = "cubic"
kind = "cubic"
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

    // 1. Dispatch selects cubic.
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
        DispatchReport::Dispatched { ref receipt, .. } if receipt.provider == pname("cubic")
    ));

    // 2. Provisional M0.8 anchored rate-limit comment from cubic triggers cascade to Greptile.
    clock.advance_secs(10);
    comments.lock().unwrap().push(comment_json(
        301,
        "Monthly review limit reached. Retry in 2 hours.\nUpgrade your plan for more reviews.",
        clock.now(),
        DEFAULT_CUBIC_BOT_LOGIN,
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
        } if provider == &pname("cubic") && d == Duration::from_secs(7_200)
    ));
    assert!(matches!(
        r1.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("greptile") && receipt.remote_review_id.as_deref() == Some("rev-gr-77")
    ));

    // 3. Reconcile Greptile via remote_poll (zero extra GitHub list calls) and verify billableCredits.
    let comment_gets_before_greptile_poll =
        comment_get_calls.load(std::sync::atomic::Ordering::SeqCst);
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
        comment_get_calls.load(std::sync::atomic::Ordering::SeqCst),
        comment_gets_before_greptile_poll,
        "Greptile remote_poll reconcile must not list issue comments"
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
    assert_eq!(state.providers[&pname("cubic")].monthly_count, 0);
    assert!(state.providers[&pname("cubic")].cooldown_until.is_some());
    assert_eq!(state.providers[&pname("greptile")].monthly_count, 2);
    assert_no_sentinels(&vars.raw_json().unwrap(), "persisted PrState");
    assert_no_sentinels(&serde_json::to_string(&r1).unwrap(), "reconcile1 json");
    assert_no_sentinels(&serde_json::to_string(&r2).unwrap(), "reconcile2 json");
    assert_no_sentinels(&log_buf.contents(), "greptile cascade tracing logs");
}

#[test]
fn cubic_probe_enforces_baselines_commit_id_and_companion_review() {
    let adapter = CubicAdapter::with_defaults(pname("cubic"));
    let t0 = utc(14, 0, 0);
    let t1 = utc(14, 0, 10);
    let head = sha('c');
    let receipt = secondchair::pr::state::PendingReceipt {
        attempt_id: format_attempt_id(pr(9), &head, 1),
        pr_number: pr(9),
        sha: head.clone(),
        provider: pname("cubic"),
        provider_kind: ProviderKind::Cubic,
        trigger_mode: TriggerMode::Comment,
        attempt: 1,
        status: AttemptStatus::Pending,
        pr_author: "dev".to_owned(),
        dispatched_at: t0,
        first_in_progress_at: None,
        trigger_comment_id: Some(10),
        baseline_check_run_id: Some(5),
        baseline_status_id: None,
        baseline_review_id: Some(7),
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    };

    let make_ev = |check_runs: Vec<secondchair::github::GhCheckRun>,
                   reviews: Vec<secondchair::github::GhPullReview>| {
        secondchair::pr::PrEvidence {
            repo: repo(),
            pr_number: pr(9),
            head_sha: head.clone(),
            captured_at: t1,
            issue_comments: Some(secondchair::pr::PagedResult {
                items: Vec::new(),
                truncated: false,
            }),
            reviews: Some(secondchair::pr::PagedResult {
                items: reviews,
                truncated: false,
            }),
            check_runs: Some(secondchair::pr::PagedResult {
                items: check_runs,
                truncated: false,
            }),
            commit_statuses: None,
            remote_poll: secondchair::pr::RemotePollState::NotRequested,
        }
    };

    // Baseline check run at exact dispatched_at is rejected; newer run accepted.
    let baseline_run = secondchair::github::GhCheckRun {
        id: 5,
        name: DEFAULT_CUBIC_CHECK_NAME.to_owned(),
        head_sha: head.clone(),
        status: "completed".to_owned(),
        conclusion: Some("success".to_owned()),
        started_at: Some(t0),
        completed_at: Some(t0),
        output_title: Some("Old run".to_owned()),
        output_summary: None,
        app: Some(secondchair::github::GhApp {
            id: 20,
            slug: DEFAULT_CUBIC_APP_SLUG.to_owned(),
        }),
    };
    assert_eq!(
        adapter.probe(&receipt, &make_ev(vec![baseline_run], vec![])),
        ProbeVerdict::Waiting
    );

    // Baseline review id <= 7 and mismatched commit_id are rejected.
    let old_rev = secondchair::github::GhPullReview {
        id: 7,
        user: Some(secondchair::github::GhActor {
            id: 20,
            login: DEFAULT_CUBIC_BOT_LOGIN.to_owned(),
            user_type: "Bot".to_owned(),
        }),
        state: "COMMENTED".to_owned(),
        body: "old".to_owned(),
        commit_id: Some(head.clone()),
        submitted_at: Some(t1),
    };
    let wrong_sha_rev = secondchair::github::GhPullReview {
        id: 8,
        commit_id: Some(sha('d')),
        ..old_rev.clone()
    };
    assert_eq!(
        adapter.probe(&receipt, &make_ev(vec![], vec![old_rev, wrong_sha_rev])),
        ProbeVerdict::Waiting
    );

    // Companion valid PR review settles even alongside `completed/failure` check run.
    let fail_run = secondchair::github::GhCheckRun {
        id: 9,
        name: DEFAULT_CUBIC_CHECK_NAME.to_owned(),
        head_sha: head.clone(),
        status: "completed".to_owned(),
        conclusion: Some("failure".to_owned()),
        started_at: Some(t0),
        completed_at: Some(t1),
        output_title: Some("Transient issue".to_owned()),
        output_summary: None,
        app: Some(secondchair::github::GhApp {
            id: 20,
            slug: DEFAULT_CUBIC_APP_SLUG.to_owned(),
        }),
    };
    let good_rev = secondchair::github::GhPullReview {
        id: 8,
        user: Some(secondchair::github::GhActor {
            id: 20,
            login: DEFAULT_CUBIC_BOT_LOGIN.to_owned(),
            user_type: "Bot".to_owned(),
        }),
        state: "COMMENTED".to_owned(),
        body: "LGTM".to_owned(),
        commit_id: Some(head.clone()),
        submitted_at: Some(t1),
    };
    assert_eq!(
        adapter.probe(&receipt, &make_ev(vec![fail_run], vec![good_rev])),
        ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
            evidence: "review_posted".to_owned(),
            billable_credits: None,
        })
    );
}

#[test]
fn cubic_probe_subtracts_elapsed_retry_after_for_comments_and_check_runs() {
    let adapter = CubicAdapter::with_defaults(pname("cubic"));
    let t0 = utc(14, 0, 0);
    let signal_ts = utc(14, 0, 10);
    let after_5m = utc(14, 5, 10);
    let after_42m = utc(14, 42, 10);
    let head = sha('e');
    let receipt = secondchair::pr::state::PendingReceipt {
        attempt_id: format_attempt_id(pr(19), &head, 1),
        pr_number: pr(19),
        sha: head.clone(),
        provider: pname("cubic"),
        provider_kind: ProviderKind::Cubic,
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

    let make_comment_ev = |captured_at| secondchair::pr::PrEvidence {
        repo: repo(),
        pr_number: pr(19),
        head_sha: head.clone(),
        captured_at,
        issue_comments: Some(secondchair::pr::PagedResult {
            items: vec![secondchair::github::GhIssueComment {
                id: 50,
                body: "Review rate limited — retry in 12 minutes.".to_owned(),
                created_at: signal_ts,
                updated_at: signal_ts,
                user: Some(secondchair::github::GhActor {
                    id: 20,
                    login: DEFAULT_CUBIC_BOT_LOGIN.to_owned(),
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
        remote_poll: secondchair::pr::RemotePollState::NotRequested,
    };

    let make_check_ev = |captured_at| secondchair::pr::PrEvidence {
        repo: repo(),
        pr_number: pr(19),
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
                name: DEFAULT_CUBIC_CHECK_NAME.to_owned(),
                head_sha: head.clone(),
                status: "completed".to_owned(),
                conclusion: Some("success".to_owned()),
                started_at: Some(t0),
                completed_at: Some(signal_ts),
                output_title: Some("Review rate limited — retry in 12 minutes".to_owned()),
                output_summary: None,
                app: Some(secondchair::github::GhApp {
                    id: 20,
                    slug: DEFAULT_CUBIC_APP_SLUG.to_owned(),
                }),
            }],
            truncated: false,
        }),
        commit_statuses: None,
        remote_poll: secondchair::pr::RemotePollState::NotRequested,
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
async fn cubic_replays_pr67_live_check_run_and_pull_review_fixtures() {
    const CHECK_RUNS_FIXTURE: &str = include_str!("fixtures/cubic/pr67_5e4c135_check_runs.json");
    const PULL_REVIEWS_FIXTURE: &str =
        include_str!("fixtures/cubic/pr67_5e4c135_pull_reviews.json");

    let head: CommitSha = "5e4c135b1374ecb6aff88e38e97c210a76c66336".parse().unwrap();
    let check_runs_json: Value = serde_json::from_str(CHECK_RUNS_FIXTURE).unwrap();
    let pull_reviews_json: Value = serde_json::from_str(PULL_REVIEWS_FIXTURE).unwrap();

    // Verify fixture carries the live UTF-8 middle-dot check name, app slug, and bot login.
    assert_eq!(
        check_runs_json["check_runs"][0]["name"].as_str(),
        Some("cubic · AI code reviewer")
    );
    assert_eq!(
        check_runs_json["check_runs"][0]["app"]["slug"].as_str(),
        Some(DEFAULT_CUBIC_APP_SLUG)
    );
    assert_eq!(
        pull_reviews_json[0]["user"]["login"].as_str(),
        Some(DEFAULT_CUBIC_BOT_LOGIN)
    );

    // Replay over wiremock to verify `check_name = "cubic · AI code reviewer"` (non-ASCII `·`)
    // URL-encodes and matches GitHub's `check-runs?filter=all&check_name=...` query end to end.
    let repo_cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1

[[providers]]
name = "cubic"
kind = "cubic"
enabled = true
"#,
    )
    .unwrap();
    let pr_num = pr(67);
    let dispatched_at = Utc.with_ymd_and_hms(2026, 12, 28, 3, 28, 0).unwrap();

    for (include_check_run, expected_evidence) in
        [(true, "check_run_success"), (false, "review_posted")]
    {
        let gh = MockServer::start().await;
        let clock = StepClock::new(dispatched_at);
        let vars = VarBackend::new(None);
        vars.mount(&gh).await;

        Mock::given(method("GET"))
            .and(path("/repos/acme/secondchair/pulls/67"))
            .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(67, &head, "octocat")))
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

        let posted_comments = Arc::new(Mutex::new(Vec::<Value>::new()));
        let comments_get = Arc::clone(&posted_comments);
        Mock::given(method("GET"))
            .and(path("/repos/acme/secondchair/issues/67/comments"))
            .respond_with(move |_req: &Request| {
                ResponseTemplate::new(200).set_body_json(comments_get.lock().unwrap().clone())
            })
            .mount(&gh)
            .await;
        let comments_post = Arc::clone(&posted_comments);
        Mock::given(method("POST"))
            .and(path("/repos/acme/secondchair/issues/67/comments"))
            .respond_with(move |req: &Request| {
                let body: Value = serde_json::from_slice(&req.body).unwrap();
                let text = body["body"].as_str().unwrap().to_owned();
                let c = comment_json(100, &text, dispatched_at, "secondchair-bot", "User");
                comments_post.lock().unwrap().push(c.clone());
                ResponseTemplate::new(201).set_body_json(c)
            })
            .expect(1)
            .mount(&gh)
            .await;

        let reviews_ready = Arc::new(Mutex::new(Vec::<Value>::new()));
        let reviews_get = Arc::clone(&reviews_ready);
        Mock::given(method("GET"))
            .and(path("/repos/acme/secondchair/pulls/67/reviews"))
            .respond_with(move |_req: &Request| {
                ResponseTemplate::new(200).set_body_json(reviews_get.lock().unwrap().clone())
            })
            .mount(&gh)
            .await;

        let checks_ready = Arc::new(Mutex::new(json!({ "check_runs": [] })));
        let checks_get = Arc::clone(&checks_ready);
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/secondchair/commits/{head}/check-runs"
            )))
            .and(query_param("filter", "all"))
            .and(query_param("check_name", "cubic · AI code reviewer"))
            .respond_with(move |_req: &Request| {
                ResponseTemplate::new(200).set_body_json(checks_get.lock().unwrap().clone())
            })
            .expect(1)
            .mount(&gh)
            .await;

        let engine_cfg = repo_cfg
            .build_pr_engine_config_with_loopback_for_tests(None, Arc::new(clock.clone()))
            .unwrap();
        let (rt, store) = build_harness(&gh.uri(), &clock, TestEnv::empty());

        let d_report = dispatch_pr(
            &repo(),
            pr_num,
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
            DispatchReport::Dispatched { ref receipt, .. }
                if receipt.provider == pname("cubic") && receipt.provider_kind == ProviderKind::Cubic
        ));

        // Deliver the live PR #67 fixture payloads after dispatch and reconcile.
        clock.advance_secs(95); // 03:29:35Z, after review (03:29:24Z) and check run (03:29:29Z)
        *reviews_ready.lock().unwrap() = pull_reviews_json.as_array().unwrap().clone();
        if include_check_run {
            *checks_ready.lock().unwrap() = check_runs_json.clone();
        }

        let report = reconcile_pr(
            &repo(),
            pr_num,
            &engine_cfg,
            &store,
            &rt,
            &clock,
            ReconcileOptions::default(),
        )
        .await
        .unwrap();
        assert!(matches!(
            report.settlement,
            ReconcileSettlement::Resolved {
                ref provider,
                disposition: AttemptDisposition::Succeeded { ref evidence, .. },
                ..
            } if provider == &pname("cubic") && evidence == expected_evidence
        ));
        assert!(report.cascade.is_none());
        assert!(vars.state().unwrap().pending_dispatches.is_empty());
    }
}

#[test]
fn cubic_probe_classifies_pr84_trial_review_limit_fixture_and_rejects_non_reply_prose() {
    const PR84_COMMENTS_FIXTURE: &str =
        include_str!("fixtures/cubic/pr84_0a12cfa_issue_comments.json");

    let head: CommitSha = "0a12cfa697c3a5cceee3cd3265f000481c995740".parse().unwrap();
    let comments: Vec<secondchair::github::GhIssueComment> =
        serde_json::from_str(PR84_COMMENTS_FIXTURE).unwrap();
    assert_eq!(comments.len(), 1);
    assert_eq!(
        comments[0].user.as_ref().map(|u| u.login.as_str()),
        Some(DEFAULT_CUBIC_BOT_LOGIN)
    );

    let dispatched_at = Utc.with_ymd_and_hms(2026, 12, 29, 15, 16, 41).unwrap();
    let captured_at = Utc.with_ymd_and_hms(2026, 12, 29, 15, 16, 48).unwrap();
    let receipt = secondchair::pr::state::PendingReceipt {
        attempt_id: format_attempt_id(pr(84), &head, 1),
        pr_number: pr(84),
        sha: head.clone(),
        provider: pname("cubic"),
        provider_kind: ProviderKind::Cubic,
        trigger_mode: TriggerMode::Comment,
        attempt: 1,
        status: AttemptStatus::Pending,
        pr_author: "octocat".to_owned(),
        dispatched_at,
        first_in_progress_at: None,
        trigger_comment_id: Some(8_190_146_650),
        baseline_check_run_id: None,
        baseline_status_id: None,
        baseline_review_id: None,
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    };

    let make_ev = |items: Vec<secondchair::github::GhIssueComment>| secondchair::pr::PrEvidence {
        repo: repo(),
        pr_number: pr(84),
        head_sha: head.clone(),
        captured_at,
        issue_comments: Some(secondchair::pr::PagedResult {
            items,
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
        remote_poll: secondchair::pr::RemotePollState::NotRequested,
    };

    let adapter = CubicAdapter::with_defaults(pname("cubic"));

    // Positive: exact sanitized PR #84 reply with zero check runs and zero reviews.
    assert_eq!(
        adapter.probe(&receipt, &make_ev(comments.clone())),
        ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::RollingWindow,
            reason: "review_rate_limited".to_owned(),
        })
    );

    // Negative: same sentence after normal review prose, echoed inside a blockquote,
    // missing `@<handle> `, authored by a human/wrong bot, or PR #68 acknowledgement reply.
    let base = comments[0].clone();
    let negative_comments = [
        secondchair::github::GhIssueComment {
            body: format!("Here is my review summary.\n\n{}", base.body),
            ..base.clone()
        },
        secondchair::github::GhIssueComment {
            body: "> @octocat cubic can't start this review because you've reached your trial's review limit.".to_owned(),
            ..base.clone()
        },
        secondchair::github::GhIssueComment {
            body: "> @cubic-dev-ai review this PR\n\ncubic can't start this review because you've reached your trial's review limit.".to_owned(),
            ..base.clone()
        },
        secondchair::github::GhIssueComment {
            body: "> @cubic-dev-ai review this PR\n> <!-- secondchair:v1 provider=cubic sha=0a12cfa697c3a5cceee3cd3265f000481c995740 attempt=1 -->\n\n@octocat I have started the AI code review. It will take a few minutes to complete.".to_owned(),
            ..base.clone()
        },
        secondchair::github::GhIssueComment {
            user: Some(secondchair::github::GhActor {
                id: 99,
                login: "octocat".to_owned(),
                user_type: "User".to_owned(),
            }),
            ..base.clone()
        },
        secondchair::github::GhIssueComment {
            user: Some(secondchair::github::GhActor {
                id: 100,
                login: "other-reviewer[bot]".to_owned(),
                user_type: "Bot".to_owned(),
            }),
            ..base
        },
    ];
    for negative in negative_comments {
        assert_eq!(
            adapter.probe(&receipt, &make_ev(vec![negative.clone()])),
            ProbeVerdict::Waiting,
            "negative comment unexpectedly triggered verdict: {negative:?}"
        );
    }

    // Delayed reply quoting an earlier SHA or earlier attempt (even when created after the
    // current dispatch) must not settle or refund the current attempt.
    let newer_sha = sha('b');
    let newer_sha_receipt = secondchair::pr::state::PendingReceipt {
        attempt_id: format_attempt_id(pr(84), &newer_sha, 1),
        sha: newer_sha.clone(),
        ..receipt.clone()
    };
    let mut newer_sha_ev = make_ev(comments.clone());
    newer_sha_ev.head_sha = newer_sha;
    assert_eq!(
        adapter.probe(&newer_sha_receipt, &newer_sha_ev),
        ProbeVerdict::Waiting
    );

    let newer_attempt_receipt = secondchair::pr::state::PendingReceipt {
        attempt_id: format_attempt_id(pr(84), &head, 2),
        attempt: 2,
        ..receipt
    };
    assert_eq!(
        adapter.probe(&newer_attempt_receipt, &make_ev(comments)),
        ProbeVerdict::Waiting
    );
}

#[tokio::test]
async fn cubic_pr84_trial_limit_fixture_records_cooldown_and_cascades_immediately() {
    const PR84_COMMENTS_FIXTURE: &str =
        include_str!("fixtures/cubic/pr84_0a12cfa_issue_comments.json");

    let head: CommitSha = "0a12cfa697c3a5cceee3cd3265f000481c995740".parse().unwrap();
    let fixture_comments: Vec<Value> = serde_json::from_str(PR84_COMMENTS_FIXTURE).unwrap();
    assert_eq!(fixture_comments.len(), 1);

    let dispatched_at = Utc.with_ymd_and_hms(2026, 12, 29, 15, 16, 41).unwrap();
    let gh = MockServer::start().await;
    let clock = StepClock::new(dispatched_at);
    let vars = VarBackend::new(None);
    vars.mount(&gh).await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/84"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(84, &head, "octocat")))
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

    // Undeclared endpoint for both comment-only adapters: must never be fetched.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/statuses"
        )))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&gh)
        .await;

    let comments = Arc::new(Mutex::new(Vec::<Value>::new()));
    let next_comment_id = Arc::new(Mutex::new(8_190_146_650u64));
    let comments_get = Arc::clone(&comments);
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/84/comments"))
        .respond_with(move |_req: &Request| {
            ResponseTemplate::new(200).set_body_json(comments_get.lock().unwrap().clone())
        })
        .mount(&gh)
        .await;

    let comments_post = Arc::clone(&comments);
    let id_post = Arc::clone(&next_comment_id);
    let clock_post = clock.clone();
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/84/comments"))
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

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/84/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh)
        .await;

    // Zero cubic check runs — matching live PR #84 / PR #85 behavior.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", DEFAULT_CUBIC_CHECK_NAME))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "check_runs": [] })))
        .expect(1)
        .mount(&gh)
        .await;

    // Baseline check-runs query during immediate cascade to CodeRabbit.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", "CodeRabbit"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "check_runs": [] })))
        .expect(1)
        .mount(&gh)
        .await;

    let repo_cfg = RepoConfig::from_toml_str(
        r#"
schema_version = 1

[[providers]]
name = "cubic"
kind = "cubic"
enabled = true
monthly_cap = 20
reset_day = 1
cooldown_minutes_fallback = 60

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
breaker_scope = "provider+author"
cooldown_minutes_fallback = 60
"#,
    )
    .unwrap();
    let engine_cfg = repo_cfg
        .build_pr_engine_config_with_loopback_for_tests(None, Arc::new(clock.clone()))
        .unwrap();
    let (rt, store) = build_harness(&gh.uri(), &clock, TestEnv::empty());
    let log_buf = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    // 1. Dispatch selects cubic first and reserves 1 credit.
    let d_report = dispatch_pr(
        &repo(),
        pr(84),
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
        DispatchReport::Dispatched { ref receipt, .. }
            if receipt.provider == pname("cubic") && receipt.provider_kind == ProviderKind::Cubic
    ));
    assert_eq!(
        vars.state().unwrap().providers[&pname("cubic")].monthly_count,
        1
    );

    // 2. cubic replies 5s later with the sanitized PR #84 trial-limit comment and zero check runs.
    clock.advance_secs(7); // 15:16:48Z
    let reconcile_now = clock.now();
    comments.lock().unwrap().push(fixture_comments[0].clone());

    let r_report = reconcile_pr(
        &repo(),
        pr(84),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        r_report.settlement,
        ReconcileSettlement::Resolved {
            ref provider,
            disposition: AttemptDisposition::QuotaDenied {
                retry_after: None,
                scope: LimitScope::RollingWindow,
                ref reason,
            },
            ..
        } if provider == &pname("cubic") && reason == "review_rate_limited"
    ));
    assert!(matches!(
        r_report.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("coderabbit")
                && receipt.provider_kind == ProviderKind::CodeRabbit
                && receipt.attempt == 2
    ));

    // Verify cubic reservation was refunded, fallback 60m RollingWindow cooldown recorded,
    // no BillingCycle exhaustion installed, and CodeRabbit trigger comment posted.
    let state = vars.state().unwrap();
    state.validate().unwrap();
    let cubic_state = &state.providers[&pname("cubic")];
    assert_eq!(cubic_state.monthly_count, 0);
    assert_eq!(
        cubic_state.cooldown_until,
        Some(reconcile_now + TimeDelta::minutes(60))
    );
    assert_eq!(cubic_state.cooldown_kind, Some(CooldownKind::RateLimit));
    assert_eq!(
        cubic_state.cooldown_reason.as_deref(),
        Some("review_rate_limited")
    );
    assert!(cubic_state.exhausted_until.is_none());
    assert!(cubic_state.exhausted_reason.is_none());
    assert_eq!(
        state.pending_dispatches[&pr(84)].provider,
        pname("coderabbit")
    );

    let posted_comments = comments.lock().unwrap().clone();
    assert_eq!(posted_comments.len(), 3);
    assert_eq!(
        posted_comments[2]["body"].as_str().unwrap(),
        format!(
            "@coderabbitai review\n<!-- secondchair:v1 provider=coderabbit sha={head} attempt=2 -->"
        )
    );

    assert_no_sentinels(&serde_json::to_string(&d_report).unwrap(), "dispatch json");
    assert_no_sentinels(&serde_json::to_string(&r_report).unwrap(), "reconcile json");
    assert_no_sentinels(&vars.raw_json().unwrap(), "persisted PrState");
    assert_no_sentinels(&log_buf.contents(), "tracing logs");
}
