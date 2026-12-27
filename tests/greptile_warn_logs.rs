//! Dedicated integration test binary verifying `GreptileAdapter`'s `warn!`-level
//! diagnostic logs and sentinel token redaction at the default CLI `warn` level.
//!
//! Lives in its own test binary because `tests/greptile_adapter.rs` already
//! installs a global `tracing` subscriber in
//! `test_10_sentinel_redaction_across_outputs_state_and_tracing_logs`.

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeZone as _, Utc};
use serde_json::json;
use tracing_subscriber::EnvFilter;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use secondchair::clock::Clock;
use secondchair::env::EnvLookup;
use secondchair::github::client::{
    GitHubClientConfig, GitHubReadHttpClient, GitHubWriteHttpClient, build_http_client,
};
use secondchair::pr::greptile::{DEFAULT_GREPTILE_API_KEY_ENV, GreptileAdapter, GreptileConfig};
use secondchair::pr::state::format_attempt_id;
use secondchair::pr::{
    AttemptDisposition, PrAdapter, PrDispatchContext, PrRuntime, RemotePollState, TriggerResult,
};
use secondchair::types::{CommitSha, PrNumber, ProviderName, RepoSlug};

const READ_TOKEN: &str = "ghs_warn_test_read_token";
const WRITE_TOKEN: &str = "github_pat_warn_test_write_token";
const SENTINEL_KEY: &str = "gtp_WarnSentinelMixed9988";

#[derive(Clone)]
struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

struct TestEnv(BTreeMap<String, String>);

impl TestEnv {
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
    fn take(&self) -> String {
        let mut guard = self.0.lock().unwrap();
        let text = String::from_utf8_lossy(&guard).into_owned();
        guard.clear();
        text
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

fn utc(h: u32, m: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 26, h, m, s).unwrap()
}

fn dispatch_ctx(pr_number: u64) -> PrDispatchContext {
    let pr = PrNumber::try_from(pr_number).unwrap();
    let sha: CommitSha = "a".repeat(40).parse().unwrap();
    let repo: RepoSlug = "acme/secondchair".parse().unwrap();
    PrDispatchContext {
        repo,
        repository_id: 42,
        pr_number: pr,
        head_sha: sha.clone(),
        pr_author: "octocat".to_owned(),
        attempt: 1,
        attempt_id: format_attempt_id(pr, &sha, 1),
    }
}

fn runtime_for(gh_uri: &str, clock: &FixedClock, env: TestEnv) -> PrRuntime {
    let cfg = GitHubClientConfig::with_insecure_loopback_url_for_tests(gh_uri)
        .timeouts(Duration::from_secs(2), Duration::from_secs(2))
        .clock(Arc::new(clock.clone()))
        .validate()
        .unwrap();
    PrRuntime {
        github_read: Arc::new(GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap()),
        github_write: Arc::new(GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap()),
        http: build_http_client(Duration::from_secs(2), Duration::from_secs(2)).unwrap(),
        env: Arc::new(env),
    }
}

fn adapter_for(uri: &str, repository_id: Option<&str>, clock: &FixedClock) -> GreptileAdapter {
    let mut cfg = GreptileConfig::with_insecure_loopback_url_for_tests(uri);
    cfg.repository_id = repository_id.map(str::to_owned);
    let name: ProviderName = "greptile".parse().unwrap();
    GreptileAdapter::with_clock(name, cfg, Arc::new(clock.clone())).unwrap()
}

#[tokio::test]
async fn warn_logs_diagnose_greptile_failures_without_leaking_secrets() {
    let logs = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(EnvFilter::new("warn"))
        .with_writer(logs.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber)
        .expect("single global subscriber in greptile_warn_logs");

    let clock = FixedClock(utc(21, 5, 0));
    let sentinel_lower = SENTINEL_KEY.to_ascii_lowercase();

    // 1. 403 billing_denied logs endpoint, status, cause, reason, billing_inactive, problem_type.
    let srv_bd = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("content-type", "application/problem+json")
                .set_body_string(format!(
                    r#"{{"type":"https://docs.greptile.com/errors/billing_denied","title":"Billing {SENTINEL_KEY}","detail":"key {sentinel_lower}","permission":"{SENTINEL_KEY}","status":403}}"#
                )),
        )
        .mount(&srv_bd)
        .await;
    let res = adapter_for(&srv_bd.uri(), Some("repo-1"), &clock)
        .trigger(
            &dispatch_ctx(1),
            &runtime_for(&srv_bd.uri(), &clock, TestEnv::with_greptile(SENTINEL_KEY)),
        )
        .await;
    assert_eq!(
        res,
        TriggerResult::Rejected(AttemptDisposition::ConfigError {
            reason: "billing_denied".to_owned(),
            billing_inactive: true,
        })
    );
    let out = logs.take();
    assert!(out.contains("WARN"), "{out}");
    assert!(out.contains("endpoint=\"create_code_review\""), "{out}");
    assert!(out.contains("status=403"), "{out}");
    assert!(out.contains("cause=\"forbidden\""), "{out}");
    assert!(out.contains("reason=\"billing_denied\""), "{out}");
    assert!(out.contains("billing_inactive=true"), "{out}");
    assert!(out.contains("problem_type=\"billing_denied\""), "{out}");
    assert!(!out.contains(SENTINEL_KEY), "{out}");
    assert!(!out.contains(&sentinel_lower), "{out}");

    // 2. 402 with billing_denied `type` stays `config_error` AND logs status=402 + slug.
    let srv_402 = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(
            ResponseTemplate::new(402)
                .insert_header("content-type", "application/problem+json")
                .set_body_string(
                    r#"{"type":"https://docs.greptile.com/errors/billing_denied","status":402}"#,
                ),
        )
        .mount(&srv_402)
        .await;
    let res_402 = adapter_for(&srv_402.uri(), Some("repo-1"), &clock)
        .trigger(
            &dispatch_ctx(2),
            &runtime_for(&srv_402.uri(), &clock, TestEnv::with_greptile(SENTINEL_KEY)),
        )
        .await;
    assert_eq!(
        res_402,
        TriggerResult::Rejected(AttemptDisposition::ConfigError {
            reason: "config_error".to_owned(),
            billing_inactive: false,
        })
    );
    let out = logs.take();
    assert!(out.contains("status=402"), "{out}");
    assert!(out.contains("cause=\"unexpected_status\""), "{out}");
    assert!(out.contains("reason=\"config_error\""), "{out}");
    assert!(out.contains("problem_type=\"billing_denied\""), "{out}");

    // 3. GET /v1/repositories miss variants emit distinct causes and accurate ambiguous count.
    for (body, expected_cause, extra) in [
        (json!([]), "cause=\"empty_repository_list\"", None),
        (
            json!([{"id": "   "}]),
            "cause=\"no_valid_repository_id\"",
            None,
        ),
        (
            json!([{"id": "r1", "remoteUrl": "github.com/acme/other"}]),
            "cause=\"no_matching_remote_url\"",
            None,
        ),
        (
            json!([{"id": "r1"}, {"id": "r2"}, {"id": "r3"}]),
            "cause=\"ambiguous_repository_ids\"",
            Some("count=3"),
        ),
    ] {
        let srv = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/repositories"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&srv)
            .await;
        let _ = adapter_for(&srv.uri(), None, &clock)
            .trigger(
                &dispatch_ctx(3),
                &runtime_for(&srv.uri(), &clock, TestEnv::with_greptile(SENTINEL_KEY)),
            )
            .await;
        let out = logs.take();
        assert!(out.contains("endpoint=\"list_repositories\""), "{out}");
        assert!(out.contains(expected_cause), "{out}");
        if let Some(extra_needle) = extra {
            assert!(out.contains(extra_needle), "{out}");
        }
    }

    // 4. trigger() redirect logs config_error; followed cross-origin redirect logs ambiguous/transient_failure.
    let srv_redir = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", "/elsewhere"))
        .mount(&srv_redir)
        .await;
    let _ = adapter_for(&srv_redir.uri(), Some("repo-1"), &clock)
        .trigger(
            &dispatch_ctx(4),
            &runtime_for(
                &srv_redir.uri(),
                &clock,
                TestEnv::with_greptile(SENTINEL_KEY),
            ),
        )
        .await;
    let out = logs.take();
    assert!(out.contains("cause=\"redirect\""), "{out}");
    assert!(out.contains("reason=\"config_error\""), "{out}");

    let srv_follow = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/code-reviews"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", "/moved"))
        .mount(&srv_follow)
        .await;
    Mock::given(method("POST"))
        .and(path("/moved"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "rev-moved"})))
        .mount(&srv_follow)
        .await;
    let mut rt_follow = runtime_for(
        &srv_follow.uri(),
        &clock,
        TestEnv::with_greptile(SENTINEL_KEY),
    );
    rt_follow.http = reqwest::Client::new();
    let res_follow = adapter_for(&srv_follow.uri(), Some("repo-1"), &clock)
        .trigger(&dispatch_ctx(5), &rt_follow)
        .await;
    assert_eq!(
        res_follow,
        TriggerResult::Ambiguous {
            reason: "transient_failure".to_owned(),
        }
    );
    let out = logs.take();
    assert!(out.contains("cause=\"origin_mismatch\""), "{out}");
    assert!(out.contains("reason=\"transient_failure\""), "{out}");
    assert!(out.contains("outcome=\"ambiguous\""), "{out}");

    // 5. Unmapped docs URI slug vs non-docs URI vs empty/non-JSON body vs echoed sentinel.
    for (body, expected_problem_type) in [
        (
            r#"{"type":"https://docs.greptile.com/errors/future_billing_code"}"#.to_owned(),
            "problem_type=\"future_billing_code\"",
        ),
        (
            r#"{"type":"https://evil.example/errors/future_billing_code"}"#.to_owned(),
            "problem_type=\"unmapped\"",
        ),
        ("not-json".to_owned(), "problem_type=\"none\""),
        (
            format!(r#"{{"type":"https://docs.greptile.com/errors/{sentinel_lower}"}}"#),
            "problem_type=\"unmapped\"",
        ),
        (
            format!(r#"{{"code":"{SENTINEL_KEY}"}}"#),
            "problem_type=\"unmapped\"",
        ),
    ] {
        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/code-reviews"))
            .respond_with(ResponseTemplate::new(403).set_body_string(body))
            .mount(&srv)
            .await;
        let _ = adapter_for(&srv.uri(), Some("repo-1"), &clock)
            .trigger(
                &dispatch_ctx(6),
                &runtime_for(&srv.uri(), &clock, TestEnv::with_greptile(SENTINEL_KEY)),
            )
            .await;
        let out = logs.take();
        assert!(out.contains(expected_problem_type), "{out}");
        assert!(!out.contains(SENTINEL_KEY), "{out}");
        assert!(!out.contains(&sentinel_lower), "{out}");
    }

    // 6. poll_remote 403 emits sanitized warn! while preserving FailedTransient.
    let srv_poll = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-9"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("content-type", "application/problem+json")
                .set_body_string(format!(
                    r#"{{"type":"https://docs.greptile.com/errors/permission_required","detail":"{SENTINEL_KEY}"}}"#
                )),
        )
        .mount(&srv_poll)
        .await;
    let poll_state = adapter_for(&srv_poll.uri(), Some("repo-1"), &clock)
        .poll_remote(
            "rev-9",
            &runtime_for(
                &srv_poll.uri(),
                &clock,
                TestEnv::with_greptile(SENTINEL_KEY),
            ),
        )
        .await;
    assert_eq!(
        poll_state,
        RemotePollState::FailedTransient("transient_failure".to_owned())
    );
    let out = logs.take();
    assert!(out.contains("endpoint=\"get_code_review\""), "{out}");
    assert!(out.contains("status=403"), "{out}");
    assert!(out.contains("cause=\"forbidden\""), "{out}");
    assert!(
        out.contains("problem_type=\"permission_required\""),
        "{out}"
    );
    assert!(out.contains("outcome=\"failed_transient\""), "{out}");
    assert!(!out.contains(SENTINEL_KEY), "{out}");
}
