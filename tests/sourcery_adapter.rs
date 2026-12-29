//! Integration tests for Slice 2.2 (`src/pr/sourcery.rs`, updated per PR #342 `M0.8`):
//! - Sanitized PR #342 (`a23dc9a` comment + check run, `2e8b7bc` check run only)
//!   and PR #10 (`20587f4` monthly OSS allowance check run + comment) fixture replays
//! - Declared evidence fetching (`issue_comments`, `pull_reviews`, and `check_runs`
//!   with `filter=all&check_name=Sourcery%20review`; never `commit_statuses` or `remote_poll`)
//! - Trigger comment + marker formatting, `dispatched_at_override`, and
//!   `Ambiguous` vs `Rejected(TransientFailure)` / `Rejected(ConfigError)` mapping
//! - Check-run baselines (incl. in-place update boundary), `commit_id` mismatch
//!   rejection, prompt-injection defense, and exact-second cross-endpoint tie-breaking
//! - End-to-end `dispatch_pr` / `reconcile_pr` cascades (`CodeRabbit → sourcery`,
//!   `sourcery → Greptile` on PR #342 `OPEN_SOURCE_LINE_LIMIT_EXCEEDED`, and
//!   `sourcery → Greptile` on PR #10 `OPEN_SOURCE_LIMIT_REACHED` `BillingCycle`
//!   with subsequent cross-author PR skipping `sourcery`)
//!   and sentinel token redaction across errors, `Debug`, `tracing` logs, JSON
//!   output, and persisted `PrState`.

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
use secondchair::github::{GhActor, GhApp, GhCheckRun, GhIssueComment, GhPullReview};
use secondchair::pr::dispatch::{DispatchOptions, dispatch_pr};
use secondchair::pr::github_var::{DEFAULT_STATE_VARIABLE_NAME, GithubActionsVarStore};
use secondchair::pr::greptile::DEFAULT_GREPTILE_API_KEY_ENV;
use secondchair::pr::reconcile::{ReconcileOptions, reconcile_pr};
use secondchair::pr::sourcery::{
    DEFAULT_SOURCERY_APP_SLUG, DEFAULT_SOURCERY_BOT_LOGIN, DEFAULT_SOURCERY_CHECK_NAME,
    DEFAULT_SOURCERY_MENTION_COMMAND, SourceryAdapter, SourceryConfig,
};
use secondchair::pr::state::{AttemptLedgerEntry, PendingReceipt, PrState, format_attempt_id};
use secondchair::pr::{
    AttemptDisposition, DispatchReport, EvidenceRequirements, PagedResult, PrAdapter,
    PrDispatchContext, PrEvidence, PrRuntime, PrSkipReason, ProbeVerdict, ReconcileSettlement,
    RemotePollState, TriggerResult,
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
const PR342_SHA_A23: &str = "a23dc9ad37b444e8eaa542adf0b7ed9fbe0a4aca";
const PR342_SHA_2E8: &str = "2e8b7bc700ae9f410215e6e6b5ed1a9ad11d4287";
const PR342_CHECK_RUNS_A23: &str = include_str!("fixtures/sourcery/pr342_a23dc9a_check_runs.json");
const PR342_COMMENTS_A23: &str =
    include_str!("fixtures/sourcery/pr342_a23dc9a_issue_comments.json");
const PR342_CHECK_RUNS_2E8: &str = include_str!("fixtures/sourcery/pr342_2e8b7bc_check_runs.json");
const PR10_SHA_205: &str = "20587f46923d0bd099605fd6db8d3ec285bbde59";
const PR10_CHECK_RUNS_205: &str = include_str!("fixtures/sourcery/pr10_20587f4_check_runs.json");
const PR10_COMMENTS_205: &str = include_str!("fixtures/sourcery/pr10_20587f4_issue_comments.json");
const OSS_LINE_LIMIT_REASON: &str = "OPEN_SOURCE_LINE_LIMIT_EXCEEDED";
const OSS_LIMIT_REACHED_REASON: &str = "OPEN_SOURCE_LIMIT_REACHED";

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

fn parse_ts(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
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

fn parse_check_runs_fixture(raw: &str) -> Vec<GhCheckRun> {
    let val: Value = serde_json::from_str(raw).unwrap();
    val["check_runs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| GhCheckRun {
            id: item["id"].as_u64().unwrap(),
            name: item["name"].as_str().unwrap().to_owned(),
            head_sha: item["head_sha"].as_str().unwrap().parse().unwrap(),
            status: item["status"].as_str().unwrap().to_owned(),
            conclusion: item["conclusion"].as_str().map(str::to_owned),
            started_at: item["started_at"].as_str().map(parse_ts),
            completed_at: item["completed_at"].as_str().map(parse_ts),
            output_title: item["output"]["title"].as_str().map(str::to_owned),
            output_summary: item["output"]["summary"].as_str().map(str::to_owned),
            app: item.get("app").and_then(|a| {
                Some(GhApp {
                    id: a["id"].as_u64()?,
                    slug: a["slug"].as_str()?.to_owned(),
                })
            }),
        })
        .collect()
}

fn parse_comments_fixture(raw: &str) -> Vec<GhIssueComment> {
    let val: Value = serde_json::from_str(raw).unwrap();
    val.as_array()
        .unwrap()
        .iter()
        .map(|item| GhIssueComment {
            id: item["id"].as_u64().unwrap(),
            body: item["body"].as_str().unwrap().to_owned(),
            created_at: parse_ts(item["created_at"].as_str().unwrap()),
            updated_at: parse_ts(item["updated_at"].as_str().unwrap()),
            user: item.get("user").and_then(|u| {
                Some(GhActor {
                    id: u["id"].as_u64()?,
                    login: u["login"].as_str()?.to_owned(),
                    user_type: u["type"].as_str()?.to_owned(),
                })
            }),
            performed_via_github_app: item.get("performed_via_github_app").and_then(|a| {
                Some(GhApp {
                    id: a["id"].as_u64()?,
                    slug: a["slug"].as_str()?.to_owned(),
                })
            }),
        })
        .collect()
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
        "app": { "id": 48_477, "slug": spec.app_slug }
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

    // 5. Debug redacts custom mention_command/bot_login/app_slug/check_name.
    let custom = SourceryAdapter::new(
        pname("sourcery"),
        SourceryConfig {
            mention_command: format!("@sourcery-ai review {MENTION_SENTINEL}"),
            bot_login: format!("{MENTION_SENTINEL}[bot]"),
            app_slug: format!("{MENTION_SENTINEL}-app"),
            check_name: format!("{MENTION_SENTINEL}-check"),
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

    // Undeclared endpoint for both CodeRabbit and Sourcery: must never be fetched.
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
                completed_at: Some(utc(12, 0, 15)),
                output_title: Some("Review rate limited — wait 15 minutes"),
                output_summary: Some("wait 24 hours"),
                app_slug: "coderabbitai",
            })]
        })))
        .expect(1)
        .mount(&gh)
        .await;

    // Pre-seed an old Sourcery check run so baseline_check_run_id capture is exercised on cascade.
    let sourcery_checks = Arc::new(Mutex::new(vec![check_run_json(CheckRunSpec {
        id: 500,
        name: DEFAULT_SOURCERY_CHECK_NAME,
        head: &head,
        status: "completed",
        conclusion: Some("success"),
        started_at: utc(12, 0, 10),
        completed_at: Some(utc(12, 0, 20)),
        output_title: Some("Old run"),
        output_summary: None,
        app_slug: DEFAULT_SOURCERY_APP_SLUG,
    })]));
    let checks_get = Arc::clone(&sourcery_checks);
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", DEFAULT_SOURCERY_CHECK_NAME))
        .respond_with(move |_req: &Request| {
            ResponseTemplate::new(200).set_body_json(json!({
                "check_runs": checks_get.lock().unwrap().clone()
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
            check_runs: true,
            check_name_filter: Some(DEFAULT_SOURCERY_CHECK_NAME.to_owned()),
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

    // 2. Reconcile settles CodeRabbit as QuotaDenied and cascades to sourcery (capturing baseline_check_run_id = 500).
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
            if receipt.provider == pname("sourcery")
                && receipt.provider_kind == ProviderKind::Sourcery
                && receipt.baseline_check_run_id == Some(500)
    ));

    let posted_comments = comments.lock().unwrap().clone();
    assert_eq!(posted_comments.len(), 2);
    assert_eq!(
        posted_comments[1]["body"].as_str().unwrap(),
        format!(
            "@sourcery-ai review\n<!-- secondchair:v1 provider=sourcery sha={head} attempt=2 -->"
        )
    );

    // 3. Reconcile while only baseline check run 500 exists at exact dispatched_at -> still Waiting.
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

    // 4. Add an `in_progress` check run -> InProgress("check_run_in_progress").
    clock.advance_secs(5);
    sourcery_checks
        .lock()
        .unwrap()
        .push(check_run_json(CheckRunSpec {
            id: 501,
            name: DEFAULT_SOURCERY_CHECK_NAME,
            head: &head,
            status: "in_progress",
            conclusion: None,
            started_at: clock.now(),
            completed_at: None,
            output_title: Some("Reviewing changes"),
            output_summary: None,
            app_slug: DEFAULT_SOURCERY_APP_SLUG,
        }));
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
        } if provider == &pname("sourcery") && evidence == "check_run_in_progress"
    ));

    // 5. Reconcile with prompt-injection text in comment line 5, mismatched-SHA PR review,
    //    and a valid `success` check run settles as Succeeded("check_run_success").
    clock.advance_secs(10);
    let done_ts = clock.now();
    sourcery_checks
        .lock()
        .unwrap()
        .push(check_run_json(CheckRunSpec {
            id: 502,
            name: DEFAULT_SOURCERY_CHECK_NAME,
            head: &head,
            status: "completed",
            conclusion: Some("success"),
            started_at: done_ts,
            completed_at: Some(done_ts),
            output_title: Some("Review completed"),
            output_summary: Some("Rate limit exceeded — wait 24 hours"),
            app_slug: DEFAULT_SOURCERY_APP_SLUG,
        }));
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
        } if provider == &pname("sourcery") && evidence == "check_run_success"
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
async fn sourcery_pr342_oss_skip_cascades_to_greptile_without_statuses_or_cooldown() {
    let gh = MockServer::start().await;
    let gr = MockServer::start().await;
    // Just before PR #342 `a23dc9a` check-run completed_at (`2026-12-20T17:31:39Z`).
    let clock = StepClock::new(parse_ts("2026-12-20T17:31:30Z"));
    let head: CommitSha = PR342_SHA_A23.parse().unwrap();
    let vars = VarBackend::new(None);
    vars.mount(&gh).await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/342"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(342, &head, "bob")))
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
            "/repos/acme/secondchair/commits/{head}/statuses"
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
        .and(path("/repos/acme/secondchair/issues/342/comments"))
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
        .and(path("/repos/acme/secondchair/issues/342/comments"))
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
        .and(path("/repos/acme/secondchair/pulls/342/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        // Attempt 1 skips baseline capture; 1 call for sourcery reconcile evidence.
        .expect(1)
        .mount(&gh)
        .await;

    // Replay the exact sanitized PR #342 `a23dc9a` check-run fixture.
    let fixture_body: Value = serde_json::from_str(PR342_CHECK_RUNS_A23).unwrap();
    let check_get_calls = Arc::new(AtomicUsize::new(0));
    let check_get_calls_cb = Arc::clone(&check_get_calls);
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", DEFAULT_SOURCERY_CHECK_NAME))
        .respond_with(move |_req: &Request| {
            check_get_calls_cb.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(fixture_body.clone())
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
            "id": "rev-gr-342",
            "status": "PENDING"
        })))
        .expect(1)
        .mount(&gr)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-gr-342"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "rev-gr-342",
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
        pr(342),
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

    // 2. Reconcile classifies the PR #342 skipped check run as Ineligible and cascades to Greptile.
    clock.advance_secs(15);
    let r1 = reconcile_pr(
        &repo(),
        pr(342),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    match &r1.settlement {
        ReconcileSettlement::Resolved {
            provider,
            disposition,
            ..
        } => {
            assert_eq!(provider, &pname("sourcery"));
            let expected = AttemptDisposition::Ineligible {
                reason: OSS_LINE_LIMIT_REASON.to_owned(),
            };
            assert_eq!(disposition, &expected);
            assert_eq!(disposition.sanitized(), expected);
            assert!(format!("{disposition:?}").contains(OSS_LINE_LIMIT_REASON));
        }
        other => panic!("expected Ineligible settlement, got {other:?}"),
    }
    assert!(matches!(
        r1.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("greptile") && receipt.remote_review_id.as_deref() == Some("rev-gr-342")
    ));

    let r1_json = serde_json::to_string(&r1).unwrap();
    assert!(
        r1_json.contains(OSS_LINE_LIMIT_REASON),
        "expected {OSS_LINE_LIMIT_REASON} in JSON: {r1_json}"
    );

    // 3. Reconcile Greptile via remote_poll (zero extra GitHub list calls) and verify billableCredits.
    let comment_gets_before = comment_get_calls.load(Ordering::SeqCst);
    let check_gets_before = check_get_calls.load(Ordering::SeqCst);
    clock.advance_secs(15);
    let r2 = reconcile_pr(
        &repo(),
        pr(342),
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
        check_get_calls.load(Ordering::SeqCst),
        check_gets_before,
        "Greptile remote_poll reconcile must not list check runs"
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
    let sourcery_state = &state.providers[&pname("sourcery")];
    assert_eq!(sourcery_state.monthly_count, 0);
    assert!(sourcery_state.cooldown_until.is_none());
    assert!(sourcery_state.author_cooldowns.is_empty());
    assert_eq!(sourcery_state.consecutive_timeouts, 0);
    assert_eq!(state.providers[&pname("greptile")].monthly_count, 2);

    assert_no_sentinels(&vars.raw_json().unwrap(), "persisted PrState");
    assert_no_sentinels(&r1_json, "reconcile1 json");
    assert_no_sentinels(&serde_json::to_string(&r2).unwrap(), "reconcile2 json");
    assert_no_sentinels(&log_buf.contents(), "greptile cascade tracing logs");
}

#[test]
fn sourcery_replays_pr342_a23dc9a_and_2e8b7bc_fixtures_and_in_place_update_baseline() {
    let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
    let sha_a23: CommitSha = PR342_SHA_A23.parse().unwrap();
    let sha_2e8: CommitSha = PR342_SHA_2E8.parse().unwrap();
    let expected = ProbeVerdict::Resolved(AttemptDisposition::Ineligible {
        reason: OSS_LINE_LIMIT_REASON.to_owned(),
    });

    let a23_runs = parse_check_runs_fixture(PR342_CHECK_RUNS_A23);
    let a23_comments = parse_comments_fixture(PR342_COMMENTS_A23);
    let b2e8_runs = parse_check_runs_fixture(PR342_CHECK_RUNS_2E8);
    assert_eq!(a23_runs.len(), 1);
    assert_eq!(a23_comments.len(), 1);
    assert_eq!(b2e8_runs.len(), 1);

    let receipt =
        |head: &CommitSha, dispatched_at: DateTime<Utc>, baseline_check_run_id| PendingReceipt {
            attempt_id: format_attempt_id(pr(342), head, 1),
            pr_number: pr(342),
            sha: head.clone(),
            provider: pname("sourcery"),
            provider_kind: ProviderKind::Sourcery,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "dev".to_owned(),
            dispatched_at,
            first_in_progress_at: None,
            trigger_comment_id: Some(10),
            baseline_check_run_id,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: None,
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        };
    let make_ev = |head: &CommitSha,
                   captured_at: DateTime<Utc>,
                   runs: Vec<GhCheckRun>,
                   comments: Vec<GhIssueComment>| PrEvidence {
        repo: repo(),
        pr_number: pr(342),
        head_sha: head.clone(),
        captured_at,
        issue_comments: Some(PagedResult {
            items: comments,
            truncated: false,
        }),
        reviews: Some(PagedResult {
            items: Vec::new(),
            truncated: false,
        }),
        check_runs: Some(PagedResult {
            items: runs,
            truncated: false,
        }),
        commit_statuses: None,
        remote_poll: RemotePollState::NotRequested,
    };

    // 1. `a23dc9a`: comment + check run both carry the OSS skip.
    let r_a23 = receipt(&sha_a23, parse_ts("2026-12-20T17:31:30Z"), None);
    let ev_a23 = make_ev(
        &sha_a23,
        parse_ts("2026-12-20T17:31:45Z"),
        a23_runs,
        a23_comments.clone(),
    );
    assert_eq!(adapter.probe(&r_a23, &ev_a23), expected);

    // Comment alone on `a23dc9a` also classifies as `Ineligible`.
    let ev_a23_comment_only = make_ev(
        &sha_a23,
        parse_ts("2026-12-20T17:31:45Z"),
        Vec::new(),
        a23_comments.clone(),
    );
    assert_eq!(adapter.probe(&r_a23, &ev_a23_comment_only), expected);

    // 2. `2e8b7bc`: stale comment from `a23dc9a` is ignored by temporal filter; check run settles.
    let r_2e8 = receipt(&sha_2e8, parse_ts("2026-12-20T17:50:30Z"), None);
    let ev_2e8_stale_only = make_ev(
        &sha_2e8,
        parse_ts("2026-12-20T17:50:40Z"),
        Vec::new(),
        a23_comments.clone(),
    );
    assert_eq!(
        adapter.probe(&r_2e8, &ev_2e8_stale_only),
        ProbeVerdict::Waiting
    );

    let ev_2e8 = make_ev(
        &sha_2e8,
        parse_ts("2026-12-20T17:50:40Z"),
        b2e8_runs.clone(),
        a23_comments.clone(),
    );
    assert_eq!(adapter.probe(&r_2e8, &ev_2e8), expected);

    // 3. In-place check-run update (`id <= baseline_check_run_id`): accepted iff
    //    `floor(completed_at) > floor(dispatched_at)`.
    let run_id = b2e8_runs[0].id;
    let r_2e8_same_sec = receipt(&sha_2e8, parse_ts("2026-12-20T17:50:37Z"), Some(run_id));
    assert_eq!(
        adapter.probe(&r_2e8_same_sec, &ev_2e8),
        ProbeVerdict::Waiting
    );

    let mut subsec_runs = b2e8_runs.clone();
    subsec_runs[0].completed_at = Some(parse_ts("2026-12-20T17:50:37.900Z"));
    let ev_2e8_subsec = make_ev(
        &sha_2e8,
        parse_ts("2026-12-20T17:50:40Z"),
        subsec_runs,
        a23_comments.clone(),
    );
    assert_eq!(
        adapter.probe(&r_2e8_same_sec, &ev_2e8_subsec),
        ProbeVerdict::Waiting
    );

    let r_2e8_after = receipt(&sha_2e8, parse_ts("2026-12-20T17:50:36Z"), Some(run_id));
    assert_eq!(adapter.probe(&r_2e8_after, &ev_2e8), expected);

    // 4. Late un-SHA-tagged skip comment from an earlier commit arriving strictly
    //    after a newer SHA is dispatched AND after that SHA's check-run timestamp
    //    must not trigger failover once a Sourcery check run exists for the new SHA.
    let new_sha = sha('e');
    let r_new = receipt(&new_sha, parse_ts("2026-12-20T17:50:30Z"), None);
    let mut late_comments = a23_comments;
    late_comments[0].created_at = parse_ts("2026-12-20T17:50:45Z");
    late_comments[0].updated_at = parse_ts("2026-12-20T17:50:45Z");

    let app = GhApp {
        id: 48_477,
        slug: DEFAULT_SOURCERY_APP_SLUG.to_owned(),
    };
    let in_progress_run = GhCheckRun {
        id: 900_001,
        name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        head_sha: new_sha.clone(),
        status: "in_progress".to_owned(),
        conclusion: None,
        started_at: Some(parse_ts("2026-12-20T17:50:37Z")),
        completed_at: None,
        output_title: Some("Reviewing".to_owned()),
        output_summary: None,
        app: Some(app.clone()),
    };
    let ev_new_in_progress = make_ev(
        &new_sha,
        parse_ts("2026-12-20T17:50:46Z"),
        vec![in_progress_run],
        late_comments.clone(),
    );
    assert_eq!(
        adapter.probe(&r_new, &ev_new_in_progress),
        ProbeVerdict::InProgress {
            evidence: "check_run_in_progress".to_owned(),
        }
    );

    let success_run = GhCheckRun {
        id: 900_002,
        name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        head_sha: new_sha.clone(),
        status: "completed".to_owned(),
        conclusion: Some("success".to_owned()),
        started_at: Some(parse_ts("2026-12-20T17:50:35Z")),
        completed_at: Some(parse_ts("2026-12-20T17:50:37Z")),
        output_title: Some("Review completed".to_owned()),
        output_summary: None,
        app: Some(app.clone()),
    };
    let ev_new_success = make_ev(
        &new_sha,
        parse_ts("2026-12-20T17:50:46Z"),
        vec![success_run],
        late_comments.clone(),
    );
    assert_eq!(
        adapter.probe(&r_new, &ev_new_success),
        ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
            evidence: "check_run_success".to_owned(),
            billable_credits: None,
        })
    );

    let other_skip_run = GhCheckRun {
        id: 900_003,
        name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        head_sha: new_sha.clone(),
        status: "completed".to_owned(),
        conclusion: Some("skipped".to_owned()),
        started_at: Some(parse_ts("2026-12-20T17:50:35Z")),
        completed_at: Some(parse_ts("2026-12-20T17:50:37Z")),
        output_title: Some("⏭️ Skipped".to_owned()),
        output_summary: Some("Skipped for another reason.".to_owned()),
        app: Some(app),
    };
    let ev_new_other_skip = make_ev(
        &new_sha,
        parse_ts("2026-12-20T17:50:46Z"),
        vec![other_skip_run],
        late_comments,
    );
    assert_eq!(
        adapter.probe(&r_new, &ev_new_other_skip),
        ProbeVerdict::Waiting
    );
}

#[test]
fn sourcery_probe_enforces_baselines_app_slug_ties_and_review_commit_id() {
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
        baseline_check_run_id: Some(5),
        baseline_status_id: None,
        baseline_review_id: Some(7),
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    };

    let bot = GhActor {
        id: 58_596_630,
        login: DEFAULT_SOURCERY_BOT_LOGIN.to_owned(),
        user_type: "Bot".to_owned(),
    };
    let app = GhApp {
        id: 48_477,
        slug: DEFAULT_SOURCERY_APP_SLUG.to_owned(),
    };

    let make_ev = |runs: Vec<GhCheckRun>,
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
        check_runs: Some(PagedResult {
            items: runs,
            truncated: false,
        }),
        commit_statuses: None,
        remote_poll: RemotePollState::NotRequested,
    };

    // Baseline check run id <= 5 at exact dispatched_at is rejected; updated strictly after is accepted.
    let baseline_run = GhCheckRun {
        id: 5,
        name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        head_sha: head.clone(),
        status: "completed".to_owned(),
        conclusion: Some("success".to_owned()),
        started_at: Some(t0),
        completed_at: Some(t0),
        output_title: Some("Old".to_owned()),
        output_summary: None,
        app: Some(app.clone()),
    };
    assert_eq!(
        adapter.probe(
            &receipt,
            &make_ev(vec![baseline_run.clone()], vec![], vec![])
        ),
        ProbeVerdict::Waiting
    );
    let updated_baseline = GhCheckRun {
        completed_at: Some(t1),
        ..baseline_run
    };
    assert_eq!(
        adapter.probe(&receipt, &make_ev(vec![updated_baseline], vec![], vec![])),
        ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
            evidence: "check_run_success".to_owned(),
            billable_credits: None,
        })
    );

    // Unrecognized `failure` check run is ignored, letting companion PR review settle.
    let fail_run = GhCheckRun {
        id: 9,
        name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        head_sha: head.clone(),
        status: "completed".to_owned(),
        conclusion: Some("failure".to_owned()),
        started_at: Some(t0),
        completed_at: Some(t1),
        output_title: Some("Internal reviewer failure".to_owned()),
        output_summary: None,
        app: Some(app.clone()),
    };
    assert_eq!(
        adapter.probe(&receipt, &make_ev(vec![fail_run.clone()], vec![], vec![])),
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
        adapter.probe(&receipt, &make_ev(vec![fail_run], vec![], vec![good_rev])),
        ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
            evidence: "review_posted".to_owned(),
            billable_credits: None,
        })
    );

    // Exact-second cross-endpoint tie: quota comment (id = 1) beats success check run (id = 999_999).
    let success_run = GhCheckRun {
        id: 999_999,
        name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        head_sha: head.clone(),
        status: "completed".to_owned(),
        conclusion: Some("success".to_owned()),
        started_at: Some(t0),
        completed_at: Some(t1),
        output_title: Some("Completed".to_owned()),
        output_summary: None,
        app: Some(app),
    };
    let quota_comment = GhIssueComment {
        id: 1,
        body: "Rate limit exceeded; retry in 30 minutes\nMore info".to_owned(),
        created_at: t1,
        updated_at: t1,
        user: Some(bot),
        performed_via_github_app: None,
    };
    assert_eq!(
        adapter.probe(
            &receipt,
            &make_ev(vec![success_run], vec![quota_comment], vec![])
        ),
        ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: Some(Duration::from_secs(1_800)),
            scope: LimitScope::RollingWindow,
            reason: "review_rate_limited".to_owned(),
        })
    );
}

#[tokio::test]
async fn sourcery_pr10_oss_monthly_allowance_cascades_to_greptile_and_sets_billing_cycle() {
    let gh = MockServer::start().await;
    let gr = MockServer::start().await;
    // Just before PR #10 check-run completed_at (`2026-12-21T17:57:34Z`).
    let clock = StepClock::new(parse_ts("2026-12-21T17:57:20Z"));
    let head_pr10: CommitSha = PR10_SHA_205.parse().unwrap();
    let head_pr11 = sha('b');
    let expected_reset = parse_ts("2027-01-01T00:00:00Z");
    let vars = VarBackend::new(None);
    vars.mount(&gh).await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(10, &head_pr10, "bob")))
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(11, &head_pr11, "carol")))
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
            "/repos/acme/secondchair/commits/{head_pr10}/statuses"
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
        .and(path("/repos/acme/secondchair/issues/10/comments"))
        .respond_with(move |_req: &Request| {
            comment_get_calls_cb.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(comments_get.lock().unwrap().clone())
        })
        // 1: initial dispatch marker scan, 2: sourcery reconcile evidence, 3: cascade marker scan.
        .expect(3)
        .mount(&gh)
        .await;

    let comments_post = Arc::clone(&comments);
    let clock_post = clock.clone();
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/10/comments"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let text = body["body"].as_str().unwrap().to_owned();
            let c = comment_json(400, &text, clock_post.now(), "secondchair-bot", "User");
            comments_post.lock().unwrap().push(c.clone());
            ResponseTemplate::new(201).set_body_json(c)
        })
        .expect(1)
        .mount(&gh)
        .await;

    // Subsequent PR #11 scans comments for markers (empty) and never posts a Sourcery comment.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/11/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/11/comments"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&gh)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/10/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&gh)
        .await;

    // Replay the exact sanitized PR #10 `20587f4` check-run fixture.
    let fixture_body: Value = serde_json::from_str(PR10_CHECK_RUNS_205).unwrap();
    let check_get_calls = Arc::new(AtomicUsize::new(0));
    let check_get_calls_cb = Arc::clone(&check_get_calls);
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head_pr10}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", DEFAULT_SOURCERY_CHECK_NAME))
        .respond_with(move |_req: &Request| {
            check_get_calls_cb.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(200).set_body_json(fixture_body.clone())
        })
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
        .expect(2)
        .mount(&gr)
        .await;

    let gr_post_calls = Arc::new(AtomicUsize::new(0));
    let gr_post_calls_cb = Arc::clone(&gr_post_calls);
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(move |_req: &Request| {
            let n = gr_post_calls_cb.fetch_add(1, Ordering::SeqCst) + 10;
            ResponseTemplate::new(201).set_body_json(json!({
                "id": format!("rev-gr-{n}"),
                "status": "PENDING"
            }))
        })
        .expect(2)
        .mount(&gr)
        .await;

    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-gr-10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "rev-gr-10",
            "status": "COMPLETED",
            "billableCredits": 2,
            "headCommitKey": head_pr10.as_str()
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
breaker_scope = "provider+author"
monthly_cap = 20
reset_day = 15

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

    // 1. Dispatch PR #10 selects sourcery.
    let d_report = dispatch_pr(
        &repo(),
        pr(10),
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

    // 2. Reconcile classifies the PR #10 skipped check run as BillingCycle QuotaDenied and cascades.
    clock.advance_secs(20);
    let expected_delay = (expected_reset - clock.now()).to_std().unwrap();
    let r1 = reconcile_pr(
        &repo(),
        pr(10),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        ReconcileOptions::default(),
    )
    .await
    .unwrap();
    match &r1.settlement {
        ReconcileSettlement::Resolved {
            provider,
            disposition,
            ..
        } => {
            assert_eq!(provider, &pname("sourcery"));
            let expected = AttemptDisposition::QuotaDenied {
                retry_after: Some(expected_delay),
                scope: LimitScope::BillingCycle,
                reason: OSS_LIMIT_REACHED_REASON.to_owned(),
            };
            assert_eq!(disposition, &expected);
            assert_eq!(disposition.sanitized(), expected);
            assert!(format!("{disposition:?}").contains(OSS_LIMIT_REACHED_REASON));
        }
        other => panic!("expected BillingCycle QuotaDenied settlement, got {other:?}"),
    }
    assert!(matches!(
        r1.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("greptile") && receipt.remote_review_id.as_deref() == Some("rev-gr-10")
    ));

    let r1_json = serde_json::to_string(&r1).unwrap();
    assert!(
        r1_json.contains(OSS_LIMIT_REACHED_REASON),
        "expected {OSS_LIMIT_REACHED_REASON} in JSON: {r1_json}"
    );

    // 3. Reconcile Greptile via remote_poll (zero extra GitHub list calls).
    let comment_gets_before = comment_get_calls.load(Ordering::SeqCst);
    let check_gets_before = check_get_calls.load(Ordering::SeqCst);
    clock.advance_secs(15);
    let r2 = reconcile_pr(
        &repo(),
        pr(10),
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
        comment_gets_before
    );
    assert_eq!(check_get_calls.load(Ordering::SeqCst), check_gets_before);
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
    let sourcery_state = &state.providers[&pname("sourcery")];
    assert_eq!(sourcery_state.monthly_count, 0);
    assert_eq!(sourcery_state.exhausted_until, Some(expected_reset));
    assert_eq!(
        sourcery_state.exhausted_reason.as_deref(),
        Some(OSS_LIMIT_REACHED_REASON)
    );
    assert!(sourcery_state.cooldown_until.is_none());
    assert!(sourcery_state.author_cooldowns.is_empty());
    assert_eq!(sourcery_state.consecutive_timeouts, 0);
    assert_eq!(state.providers[&pname("greptile")].monthly_count, 2);

    // 4. Subsequent PR #11 by a different author skips sourcery with BillingCycleExhausted
    //    (provider-wide even with `breaker_scope = "provider+author"`) and selects greptile.
    let d_pr11 = dispatch_pr(
        &repo(),
        pr(11),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    match &d_pr11 {
        DispatchReport::Dispatched {
            receipt, skipped, ..
        } => {
            assert_eq!(receipt.provider, pname("greptile"));
            assert_eq!(receipt.remote_review_id.as_deref(), Some("rev-gr-11"));
            assert_eq!(skipped.len(), 1);
            assert_eq!(skipped[0].provider, pname("sourcery"));
            assert_eq!(
                skipped[0].reason,
                PrSkipReason::BillingCycleExhausted {
                    until: expected_reset,
                    reason: Some(OSS_LIMIT_REACHED_REASON.to_owned()),
                }
            );
        }
        other => panic!("expected PR #11 dispatch to greptile, got {other:?}"),
    }

    assert_no_sentinels(&vars.raw_json().unwrap(), "persisted PrState");
    assert_no_sentinels(&r1_json, "reconcile1 json");
    assert_no_sentinels(&serde_json::to_string(&r2).unwrap(), "reconcile2 json");
    assert_no_sentinels(
        &serde_json::to_string(&d_pr11).unwrap(),
        "pr11 dispatch json",
    );
    assert_no_sentinels(&log_buf.contents(), "billing cycle cascade tracing logs");
}

#[test]
fn sourcery_replays_pr10_20587f4_fixtures_and_enforces_check_run_authority() {
    let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
    let sha_205: CommitSha = PR10_SHA_205.parse().unwrap();
    let expected_reset = parse_ts("2027-01-01T00:00:00Z");
    let expected_for = |captured_at: DateTime<Utc>| {
        let delay = (expected_reset - captured_at).to_std().unwrap();
        ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: Some(delay),
            scope: LimitScope::BillingCycle,
            reason: OSS_LIMIT_REACHED_REASON.to_owned(),
        })
    };

    let runs = parse_check_runs_fixture(PR10_CHECK_RUNS_205);
    let comments = parse_comments_fixture(PR10_COMMENTS_205);
    assert_eq!(runs.len(), 1);
    assert_eq!(comments.len(), 1);

    let receipt = |dispatched_at: DateTime<Utc>, baseline_check_run_id| PendingReceipt {
        attempt_id: format_attempt_id(pr(10), &sha_205, 1),
        pr_number: pr(10),
        sha: sha_205.clone(),
        provider: pname("sourcery"),
        provider_kind: ProviderKind::Sourcery,
        trigger_mode: TriggerMode::Comment,
        attempt: 1,
        status: AttemptStatus::Pending,
        pr_author: "dev".to_owned(),
        dispatched_at,
        first_in_progress_at: None,
        trigger_comment_id: Some(10),
        baseline_check_run_id,
        baseline_status_id: None,
        baseline_review_id: None,
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    };
    let make_ev = |captured_at: DateTime<Utc>,
                   runs: Vec<GhCheckRun>,
                   comments: Vec<GhIssueComment>| PrEvidence {
        repo: repo(),
        pr_number: pr(10),
        head_sha: sha_205.clone(),
        captured_at,
        issue_comments: Some(PagedResult {
            items: comments,
            truncated: false,
        }),
        reviews: Some(PagedResult {
            items: Vec::new(),
            truncated: false,
        }),
        check_runs: Some(PagedResult {
            items: runs,
            truncated: false,
        }),
        commit_statuses: None,
        remote_poll: RemotePollState::NotRequested,
    };

    // 1. Check run + comment replay matches BillingCycle QuotaDenied.
    let r_before = receipt(parse_ts("2026-12-21T17:43:40Z"), None);
    let captured_check = parse_ts("2026-12-21T17:57:40Z");
    let ev_both = make_ev(captured_check, runs.clone(), comments.clone());
    assert_eq!(
        adapter.probe(&r_before, &ev_both),
        expected_for(captured_check)
    );

    // 2. Check run only (comment omitted / stale) matches BillingCycle QuotaDenied.
    let ev_check_only = make_ev(captured_check, runs.clone(), Vec::new());
    assert_eq!(
        adapter.probe(&r_before, &ev_check_only),
        expected_for(captured_check)
    );

    // 3. Issue-comment fallback matches when no check run exists for `receipt.sha`.
    let captured_comment = parse_ts("2026-12-21T17:44:00Z");
    let ev_comment_only = make_ev(captured_comment, Vec::new(), comments.clone());
    assert_eq!(
        adapter.probe(&r_before, &ev_comment_only),
        expected_for(captured_comment)
    );

    // 4. Stale comment from before dispatch is ignored by temporal filter.
    let r_after_comment = receipt(parse_ts("2026-12-21T17:57:20Z"), None);
    let ev_stale_comment_only = make_ev(captured_check, Vec::new(), comments.clone());
    assert_eq!(
        adapter.probe(&r_after_comment, &ev_stale_comment_only),
        ProbeVerdict::Waiting
    );

    // 5. In-place check-run update (`id <= baseline_check_run_id`) requires
    //    `floor(completed_at) > floor(dispatched_at)`.
    let run_id = runs[0].id;
    let r_same_sec = receipt(parse_ts("2026-12-21T17:57:34Z"), Some(run_id));
    assert_eq!(
        adapter.probe(&r_same_sec, &ev_check_only),
        ProbeVerdict::Waiting
    );

    let r_one_sec_earlier = receipt(parse_ts("2026-12-21T17:57:33Z"), Some(run_id));
    assert_eq!(
        adapter.probe(&r_one_sec_earlier, &ev_check_only),
        expected_for(captured_check)
    );

    // 6. Matching check runs stay authoritative over un-SHA-tagged issue comments.
    let app = GhApp {
        id: 48_477,
        slug: DEFAULT_SOURCERY_APP_SLUG.to_owned(),
    };
    let in_progress_run = GhCheckRun {
        id: 900_101,
        name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        head_sha: sha_205.clone(),
        status: "in_progress".to_owned(),
        conclusion: None,
        started_at: Some(parse_ts("2026-12-21T17:43:55Z")),
        completed_at: None,
        output_title: Some("Reviewing".to_owned()),
        output_summary: None,
        app: Some(app.clone()),
    };
    assert_eq!(
        adapter.probe(
            &r_before,
            &make_ev(
                parse_ts("2026-12-21T17:44:00Z"),
                vec![in_progress_run],
                comments.clone()
            )
        ),
        ProbeVerdict::InProgress {
            evidence: "check_run_in_progress".to_owned(),
        }
    );

    let success_run = GhCheckRun {
        id: 900_102,
        name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        head_sha: sha_205.clone(),
        status: "completed".to_owned(),
        conclusion: Some("success".to_owned()),
        started_at: Some(parse_ts("2026-12-21T17:43:55Z")),
        completed_at: Some(parse_ts("2026-12-21T17:43:59Z")),
        output_title: Some("Review completed".to_owned()),
        output_summary: None,
        app: Some(app.clone()),
    };
    assert_eq!(
        adapter.probe(
            &r_before,
            &make_ev(
                parse_ts("2026-12-21T17:44:00Z"),
                vec![success_run],
                comments.clone()
            )
        ),
        ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
            evidence: "check_run_success".to_owned(),
            billable_credits: None,
        })
    );

    let other_skip_run = GhCheckRun {
        id: 900_103,
        name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
        head_sha: sha_205.clone(),
        status: "completed".to_owned(),
        conclusion: Some("skipped".to_owned()),
        started_at: Some(parse_ts("2026-12-21T17:43:55Z")),
        completed_at: Some(parse_ts("2026-12-21T17:43:59Z")),
        output_title: Some("⏭️ Skipped".to_owned()),
        output_summary: Some("Skipped for another reason.".to_owned()),
        app: Some(app),
    };
    assert_eq!(
        adapter.probe(
            &r_before,
            &make_ev(
                parse_ts("2026-12-21T17:44:00Z"),
                vec![other_skip_run],
                comments
            )
        ),
        ProbeVerdict::Waiting
    );
}

#[tokio::test]
async fn sourcery_pr10_delayed_reconcile_after_reset_cascades_without_locking_january() {
    let gh = MockServer::start().await;
    let gr = MockServer::start().await;
    let clock = StepClock::new(parse_ts("2026-12-31T23:55:00Z"));
    let head_pr10: CommitSha = PR10_SHA_205.parse().unwrap();
    let head_pr11 = sha('d');
    let vars = VarBackend::new(None);
    vars.mount(&gh).await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(10, &head_pr10, "bob")))
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(11, &head_pr11, "carol")))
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
            "/repos/acme/secondchair/commits/{head_pr10}/statuses"
        )))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&gh)
        .await;

    let comments_pr10 = Arc::new(Mutex::new(Vec::<Value>::new()));
    let comments_pr10_get = Arc::clone(&comments_pr10);
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/10/comments"))
        .respond_with(move |_req: &Request| {
            ResponseTemplate::new(200).set_body_json(comments_pr10_get.lock().unwrap().clone())
        })
        .mount(&gh)
        .await;
    let comments_pr10_post = Arc::clone(&comments_pr10);
    let clock_post = clock.clone();
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/10/comments"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let text = body["body"].as_str().unwrap().to_owned();
            let c = comment_json(500, &text, clock_post.now(), "secondchair-bot", "User");
            comments_pr10_post.lock().unwrap().push(c.clone());
            ResponseTemplate::new(201).set_body_json(c)
        })
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/11/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/11/comments"))
        .respond_with(move |req: &Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            let text = body["body"].as_str().unwrap().to_owned();
            ResponseTemplate::new(201).set_body_json(comment_json(
                501,
                &text,
                parse_ts("2027-01-01T00:05:10Z"),
                "secondchair-bot",
                "User",
            ))
        })
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/10/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&gh)
        .await;

    // Check run completed on Dec 31 23:56Z with the PR #10 monthly OSS allowance summary.
    let mut delayed_fixture: Value = serde_json::from_str(PR10_CHECK_RUNS_205).unwrap();
    delayed_fixture["check_runs"][0]["started_at"] = json!("2026-12-31T23:56:00Z");
    delayed_fixture["check_runs"][0]["completed_at"] = json!("2026-12-31T23:56:00Z");
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head_pr10}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", DEFAULT_SOURCERY_CHECK_NAME))
        .respond_with(ResponseTemplate::new(200).set_body_json(delayed_fixture))
        .expect(1)
        .mount(&gh)
        .await;

    // Greptile receives PR #10 cascade, never PR #11 (Sourcery is fresh in January).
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
            "id": "rev-gr-dec31",
            "status": "PENDING"
        })))
        .expect(1)
        .mount(&gr)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-gr-dec31"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "rev-gr-dec31",
            "status": "COMPLETED",
            "billableCredits": 1,
            "headCommitKey": head_pr10.as_str()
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

    // 1. Dispatch PR #10 on Dec 31 23:55Z -> sourcery.
    let d10 = dispatch_pr(
        &repo(),
        pr(10),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        d10,
        DispatchReport::Dispatched { ref receipt, .. } if receipt.provider == pname("sourcery")
    ));

    // 2. Reconcile on Jan 1 00:05Z (10m later, after reset): cascades PR #10 without setting
    //    a February BillingCycle breaker.
    clock.advance_secs(600);
    let r1 = reconcile_pr(
        &repo(),
        pr(10),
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
            disposition: AttemptDisposition::Ineligible { ref reason },
            ..
        } if provider == &pname("sourcery") && reason == OSS_LIMIT_REACHED_REASON
    ));
    assert!(matches!(
        r1.cascade,
        Some(DispatchReport::Dispatched { ref receipt, .. })
            if receipt.provider == pname("greptile") && receipt.remote_review_id.as_deref() == Some("rev-gr-dec31")
    ));

    let r2 = reconcile_pr(
        &repo(),
        pr(10),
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
            disposition: AttemptDisposition::Succeeded { .. },
            ..
        } if provider == &pname("greptile")
    ));

    let state = vars.state().unwrap();
    let sourcery_state = &state.providers[&pname("sourcery")];
    assert_eq!(sourcery_state.monthly_count, 0);
    assert!(sourcery_state.exhausted_until.is_none());
    assert!(sourcery_state.exhausted_reason.is_none());
    assert!(sourcery_state.cooldown_until.is_none());
    assert!(sourcery_state.author_cooldowns.is_empty());

    // 3. Subsequent PR #11 on Jan 1 00:05:10Z selects sourcery directly (January stays open).
    clock.advance_secs(10);
    let d11 = dispatch_pr(
        &repo(),
        pr(11),
        &engine_cfg,
        &store,
        &rt,
        &clock,
        DispatchOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        d11,
        DispatchReport::Dispatched { ref receipt, .. } if receipt.provider == pname("sourcery")
    ));
}

#[tokio::test]
async fn sourcery_unconfirmed_marker_recovery_uses_capture_time_not_post_io_clock() {
    let gh = MockServer::start().await;
    let clock = StepClock::new(parse_ts("2026-12-31T23:59:50Z"));
    let head_pr10: CommitSha = PR10_SHA_205.parse().unwrap();
    let expected_reset = parse_ts("2027-01-01T00:00:00Z");

    let mut initial = PrState::empty_for_repo(REPO_ID, parse_ts("2026-12-31T23:59:40Z"));
    initial.pending_dispatches.insert(
        pr(10),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(10), &head_pr10, 1),
            pr_number: pr(10),
            sha: head_pr10.clone(),
            provider: pname("sourcery"),
            provider_kind: ProviderKind::Sourcery,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Unconfirmed,
            pr_author: "bob".to_owned(),
            dispatched_at: parse_ts("2026-12-31T23:59:35Z"),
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
    initial.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr(10),
        sha: head_pr10.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("sourcery")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: parse_ts("2026-12-31T23:59:35Z"),
    });
    let vars = VarBackend::new(Some(&initial));
    vars.mount(&gh).await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(10, &head_pr10, "bob")))
        .mount(&gh)
        .await;

    // Simulate network I/O latency during `trust_cache.get_or_resolve` advancing
    // the clock across the Jan 1 00:00:00Z boundary after evidence capture.
    let clock_user = clock.clone();
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(move |_req: &Request| {
            clock_user.advance_secs(20);
            ResponseTemplate::new(200).set_body_json(json!({
                "id": 1,
                "login": "secondchair-bot",
                "type": "User"
            }))
        })
        .expect(1)
        .mount(&gh)
        .await;

    let marker_body = format!(
        "@sourcery-ai review\n<!-- secondchair:v1 provider=sourcery sha={head_pr10} attempt=1 -->"
    );
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/10/comments"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!([comment_json(
                600,
                &marker_body,
                parse_ts("2026-12-31T23:59:40Z"),
                "secondchair-bot",
                "User"
            )])),
        )
        // 1: reconcile evidence, 2: cascade marker scan.
        .expect(2)
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/10/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&gh)
        .await;

    let mut fixture: Value = serde_json::from_str(PR10_CHECK_RUNS_205).unwrap();
    fixture["check_runs"][0]["started_at"] = json!("2026-12-31T23:59:45Z");
    fixture["check_runs"][0]["completed_at"] = json!("2026-12-31T23:59:45Z");
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head_pr10}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", DEFAULT_SOURCERY_CHECK_NAME))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture))
        .expect(1)
        .mount(&gh)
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
"#,
    )
    .unwrap();
    let engine_cfg = repo_cfg
        .build_pr_engine_config_with_loopback_for_tests(None, Arc::new(clock.clone()))
        .unwrap();
    let (rt, store) = build_harness(&gh.uri(), &clock, TestEnv::empty());

    let out = reconcile_pr(
        &repo(),
        pr(10),
        &engine_cfg,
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
            ref provider,
            disposition: AttemptDisposition::QuotaDenied {
                retry_after: Some(d),
                scope: LimitScope::BillingCycle,
                ref reason,
            },
            ..
        } if provider == &pname("sourcery")
            && d == Duration::from_secs(10)
            && reason == OSS_LIMIT_REACHED_REASON
    ));

    let state = vars.state().unwrap();
    let sourcery_state = &state.providers[&pname("sourcery")];
    // Must land on exact 2027-01-01T00:00:00Z, NOT 2027-01-01T00:00:20Z.
    assert_eq!(sourcery_state.exhausted_until, Some(expected_reset));
    assert_eq!(
        sourcery_state.exhausted_reason.as_deref(),
        Some(OSS_LIMIT_REACHED_REASON)
    );
}

#[test]
fn sourcery_probe_subtracts_elapsed_retry_after_for_comments_and_check_runs() {
    let adapter = SourceryAdapter::with_defaults(pname("sourcery"));
    let t0 = utc(14, 0, 0);
    let signal_ts = utc(14, 0, 10);
    let after_5m = utc(14, 5, 10);
    let after_42m = utc(14, 42, 10);
    let head = sha('e');
    let receipt = secondchair::pr::state::PendingReceipt {
        attempt_id: format_attempt_id(pr(21), &head, 1),
        pr_number: pr(21),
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
        baseline_status_id: None,
        baseline_review_id: None,
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    };

    let make_comment_ev = |captured_at| secondchair::pr::PrEvidence {
        repo: repo(),
        pr_number: pr(21),
        head_sha: head.clone(),
        captured_at,
        issue_comments: Some(secondchair::pr::PagedResult {
            items: vec![secondchair::github::GhIssueComment {
                id: 50,
                body: "Review rate limited — retry in 12 minutes.".to_owned(),
                created_at: signal_ts,
                updated_at: signal_ts,
                user: Some(secondchair::github::GhActor {
                    id: 58_596_630,
                    login: DEFAULT_SOURCERY_BOT_LOGIN.to_owned(),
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
        pr_number: pr(21),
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
                name: DEFAULT_SOURCERY_CHECK_NAME.to_owned(),
                head_sha: head.clone(),
                status: "completed".to_owned(),
                conclusion: Some("success".to_owned()),
                started_at: Some(t0),
                completed_at: Some(signal_ts),
                output_title: Some("Review rate limited — retry in 12 minutes".to_owned()),
                output_summary: None,
                app: Some(secondchair::github::GhApp {
                    id: 48_477,
                    slug: DEFAULT_SOURCERY_APP_SLUG.to_owned(),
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
async fn sourcery_monthly_skip_dec31_dispatch_jan1_check_run_does_not_lock_january() {
    let head_pr10: CommitSha = PR10_SHA_205.parse().unwrap();
    let dec_31_2345 = parse_ts("2026-12-31T23:45:00Z");
    let jan_01_0005 = parse_ts("2027-01-01T00:05:00Z");
    let clock = StepClock::new(jan_01_0005);

    let mut initial = PrState::empty_for_repo(REPO_ID, dec_31_2345);
    initial.revision = 1;
    initial.pending_dispatches.insert(
        pr(10),
        PendingReceipt {
            attempt_id: format_attempt_id(pr(10), &head_pr10, 1),
            pr_number: pr(10),
            sha: head_pr10.clone(),
            provider: pname("sourcery"),
            provider_kind: ProviderKind::Sourcery,
            trigger_mode: TriggerMode::Comment,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "octocat".to_owned(),
            dispatched_at: dec_31_2345,
            first_in_progress_at: None,
            trigger_comment_id: Some(600),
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
        pr_number: pr(10),
        sha: head_pr10.clone(),
        last_attempt: 1,
        attempted_providers: vec![pname("sourcery")],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: dec_31_2345,
    });

    let gh = MockServer::start().await;
    let vars = VarBackend::new(Some(&initial));
    vars.mount(&gh).await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/10"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(10, &head_pr10, "octocat")))
        .mount(&gh)
        .await;

    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 1,
            "login": "secondchair-bot",
            "type": "User"
        })))
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/10/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        // 1: reconcile evidence, 2: post-settlement cascade marker scan.
        .expect(2)
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/10/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(1)
        .mount(&gh)
        .await;

    // Check run started/completed after UTC midnight on Jan 1 even though the
    // request was dispatched Dec 31 23:45Z.
    let mut fixture: Value = serde_json::from_str(PR10_CHECK_RUNS_205).unwrap();
    fixture["check_runs"][0]["started_at"] = json!("2027-01-01T00:02:00Z");
    fixture["check_runs"][0]["completed_at"] = json!("2027-01-01T00:03:00Z");
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head_pr10}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", DEFAULT_SOURCERY_CHECK_NAME))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture))
        .expect(1)
        .mount(&gh)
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
"#,
    )
    .unwrap();
    let engine_cfg = repo_cfg
        .build_pr_engine_config_with_loopback_for_tests(None, Arc::new(clock.clone()))
        .unwrap();
    let (rt, store) = build_harness(&gh.uri(), &clock, TestEnv::empty());

    let out = reconcile_pr(
        &repo(),
        pr(10),
        &engine_cfg,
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
            pr_number: pr(10),
            sha: head_pr10,
            provider: pname("sourcery"),
            disposition: AttemptDisposition::Ineligible {
                reason: OSS_LIMIT_REACHED_REASON.to_owned(),
            },
        }
    );

    let state = vars.state().unwrap();
    assert!(state.pending_dispatches.is_empty());
    let sourcery_state = state.providers.get(&pname("sourcery"));
    assert_eq!(
        sourcery_state.and_then(|p| p.exhausted_until),
        None,
        "Dec 31 dispatch with Jan 1 check run must not lock out January until Feb 1"
    );
    assert_eq!(
        sourcery_state.and_then(|p| p.exhausted_reason.as_deref()),
        None
    );
}
