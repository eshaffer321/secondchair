//! Integration and unit tests for Slice 1B.2:
//! - Dual-token GitHub REST client (`wiremock`)
//! - `GithubActionsVarStore` and exclusive-CI-writer guard
//! - Strict `secondchair:v1` marker format/parse and selection
//! - `probe_helpers` authenticity/temporal filters, precedence, and anchored templates
//! - Linear ASCII `duration` parser

use std::collections::BTreeMap;
use std::error::Error as _;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeDelta, TimeZone as _, Timelike as _, Utc};
use serde_json::json;
use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
use wiremock::{Mock, MockServer, ResponseTemplate};

use secondchair::clock::Clock;
use secondchair::duration::{MAX_HUMAN_DURATION_SECONDS, parse_human_duration};
use secondchair::env::EnvLookup;
use secondchair::error::{GitHubError, RemoteWriteTarget, StateError, ValidationError, exit_code};
use secondchair::github::client::{
    DEFAULT_GITHUB_API_VERSION, GITHUB_USER_AGENT, GitHubClientConfig, GitHubReadHttpClient,
    GitHubWriteHttpClient, ValidatedGitHubClientConfig, build_default_http_client, parse_base_url,
};
use secondchair::github::retry::{
    MAX_RETRY_AFTER_SECONDS, parse_rate_limit_reset, parse_retry_after,
};
use secondchair::github::{
    DispatchMarker, GhActor, GhApp, GhAuthenticatedUser, GhCheckRun, GhCommitStatus,
    GhIssueComment, GhPullReview, GitHubReadClient as _, GitHubWriteClient as _, MarkerTrustPolicy,
    append_marker, format_marker, parse_marker, parse_markers_in_body, select_latest_marker,
};
use secondchair::pr::compact::MAX_MAX_BYTES;
use secondchair::pr::github_var::{
    DEFAULT_STATE_VARIABLE_NAME, GithubActionsVarStore, is_valid_actions_variable_name,
    require_ci_for_remote_write,
};
use secondchair::pr::probe_helpers::{
    RankedSignal, SignalSource, check_run_header_matches_any, check_run_signal_timestamp,
    comment_signal_timestamp, commit_status_description_matches_any,
    commit_status_signal_timestamp, floor_second, issue_comment_matched_first_line,
    matches_anchored_prefix, matches_check_run, matches_commit_status, matches_issue_comment,
    matches_pull_review, parse_retry_after_from_check_run, parse_retry_after_from_commit_status,
    review_signal_timestamp, select_winning_verdict, sort_signals,
};
use secondchair::pr::state::{PendingReceipt, PrState};
use secondchair::pr::{AttemptDisposition, PrRuntime, ProbeVerdict};
use secondchair::types::{
    AttemptStatus, CommitSha, LimitScope, PrNumber, ProviderKind, ProviderName, RepoSlug,
    TriggerMode,
};

const READ_TOKEN: &str = "ghs_sentinel_read_token_9f8e7d6c";
const WRITE_TOKEN: &str = "github_pat_sentinel_write_token_1a2b3c4d";

fn mock_cfg(uri: impl Into<String>) -> GitHubClientConfig {
    GitHubClientConfig::with_insecure_loopback_url_for_tests(uri)
}

fn validated_mock_cfg(uri: impl Into<String>) -> ValidatedGitHubClientConfig {
    mock_cfg(uri).validate().unwrap()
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

struct TestClock(DateTime<Utc>);

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

struct TestEnv(BTreeMap<String, String>);

impl TestEnv {
    fn new(pairs: &[(&str, &str)]) -> Self {
        Self(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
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

fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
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

fn actor(id: u64, login: &str, user_type: &str) -> GhActor {
    GhActor {
        id,
        login: login.to_owned(),
        user_type: user_type.to_owned(),
    }
}

fn comment_json(id: u64, body: &str, created_at: &str) -> serde_json::Value {
    json!({
        "id": id,
        "body": body,
        "created_at": created_at,
        "updated_at": created_at,
        "user": { "id": 10, "login": "coderabbitai[bot]", "type": "Bot" },
        "performed_via_github_app": { "id": 99, "slug": "coderabbitai" }
    })
}

fn review_json(
    id: u64,
    commit_id: Option<&str>,
    body: Option<&str>,
    submitted_at: Option<&str>,
) -> serde_json::Value {
    json!({
        "id": id,
        "user": { "id": 10, "login": "coderabbitai[bot]", "type": "Bot" },
        "state": "COMMENTED",
        "body": body,
        "commit_id": commit_id,
        "submitted_at": submitted_at
    })
}

fn assert_no_secret_in_error(err: &dyn std::error::Error, secrets: &[&str]) {
    let mut current: Option<&dyn std::error::Error> = Some(err);
    while let Some(e) = current {
        let rendered = format!("{e} | {e:?}");
        for secret in secrets {
            assert!(
                !rendered.contains(secret),
                "secret {secret:?} leaked into error: {rendered}"
            );
        }
        current = e.source();
    }
}

fn sample_receipt(dispatched_at: DateTime<Utc>, target_sha: CommitSha) -> PendingReceipt {
    PendingReceipt {
        attempt_id: format!("pr42-{}-a1", target_sha.short()),
        pr_number: pr(42),
        sha: target_sha,
        provider: pname("coderabbit"),
        provider_kind: ProviderKind::CodeRabbit,
        trigger_mode: TriggerMode::Comment,
        attempt: 1,
        status: AttemptStatus::Pending,
        pr_author: "octocat".to_owned(),
        dispatched_at,
        first_in_progress_at: None,
        trigger_comment_id: Some(100),
        baseline_check_run_id: Some(200),
        baseline_status_id: Some(300),
        baseline_review_id: Some(400),
        remote_review_id: None,
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    }
}

// ---------------------------------------------------------------------------
// GithubActionsVarStore tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn var_store_404_load_then_post_then_patch_lifecycle() {
    let server = MockServer::start().await;
    let now = utc(2026, 12, 18, 10, 0, 0);
    let cfg = validated_mock_cfg(server.uri());
    let write = Arc::new(GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap());
    let store = GithubActionsVarStore::with_clock(
        write,
        repo(),
        DEFAULT_STATE_VARIABLE_NAME,
        Arc::new(TestClock(now)),
    )
    .unwrap();

    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/secondchair/actions/variables/SECONDCHAIR_STATE",
        ))
        .and(header(
            "authorization",
            format!("Bearer {WRITE_TOKEN}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;

    let mut state = store.load().await.unwrap();
    assert_eq!(state.revision, 0);
    assert_eq!(state.repository_id, 0);
    assert_eq!(state.updated_at, now);
    assert!(!store.exists());

    state.repository_id = 777;
    state.revision = 1;
    let expected_payload = state.to_json_string().unwrap();

    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/actions/variables"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    store.save(&state).await.unwrap();
    assert!(store.exists());

    // Subsequent save uses PATCH (204).
    state.revision = 2;
    Mock::given(method("PATCH"))
        .and(path(
            "/repos/acme/secondchair/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    store.save(&state).await.unwrap();
    assert!(store.exists());

    // Confirm POST carried compact single-line JSON matching state.
    let received = server.received_requests().await.unwrap();
    let post_body: serde_json::Value = received[1].body_json().unwrap();
    assert_eq!(post_body["name"], "SECONDCHAIR_STATE");
    assert_eq!(post_body["value"], expected_payload);
}

#[tokio::test]
async fn var_store_post_409_and_422_return_conflict_without_patch_fallback() {
    for status in [409u16, 422u16] {
        let server = MockServer::start().await;
        let cfg = validated_mock_cfg(server.uri());
        let write = Arc::new(GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap());
        let store = GithubActionsVarStore::new(write, repo(), "SECONDCHAIR_STATE").unwrap();

        Mock::given(method("POST"))
            .and(path("/repos/acme/secondchair/actions/variables"))
            .respond_with(ResponseTemplate::new(status))
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;

        let err = store
            .save(&PrState::empty(utc(2026, 12, 18, 10, 0, 0)))
            .await
            .unwrap_err();
        assert!(
            matches!(err, StateError::Conflict),
            "status={status}, got {err:?}"
        );
        assert_eq!(err.exit_code(), exit_code::RUNTIME);
        assert!(!store.exists());
    }
}

#[tokio::test]
async fn var_store_patch_404_retries_once_with_post() {
    let server = MockServer::start().await;
    let now = utc(2026, 12, 18, 10, 0, 0);
    let mut existing = PrState::empty_for_repo(123, now);
    existing.revision = 3;
    let raw_json = existing.to_json_string().unwrap();

    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/secondchair/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "SECONDCHAIR_STATE",
            "value": raw_json
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("PATCH"))
        .and(path(
            "/repos/acme/secondchair/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/actions/variables"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&server)
        .await;

    let cfg = validated_mock_cfg(server.uri());
    let write = Arc::new(GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap());
    let store = GithubActionsVarStore::new(write, repo(), "SECONDCHAIR_STATE").unwrap();

    let loaded = store.load().await.unwrap();
    assert_eq!(loaded.revision, 3);
    assert!(store.exists());

    store.save(&loaded).await.unwrap();
    assert!(store.exists());

    // If the fallback POST itself returns 409, report Conflict without looping.
    let server2 = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "SECONDCHAIR_STATE",
            "value": raw_json
        })))
        .expect(1)
        .mount(&server2)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&server2)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(409))
        .expect(1)
        .mount(&server2)
        .await;

    let cfg2 = validated_mock_cfg(server2.uri());
    let write2 = Arc::new(GitHubWriteHttpClient::new(&cfg2, WRITE_TOKEN).unwrap());
    let store2 = GithubActionsVarStore::new(write2, repo(), "SECONDCHAIR_STATE").unwrap();
    let _ = store2.load().await.unwrap();
    assert!(matches!(
        store2.save(&loaded).await,
        Err(StateError::Conflict)
    ));
}

#[tokio::test]
async fn var_store_validates_name_auth_exit_code_and_corrupt_json_and_budget() {
    let server = MockServer::start().await;
    let cfg = validated_mock_cfg(server.uri());
    let write = Arc::new(GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap());

    for bad in [
        "",
        "GITHUB_TOKEN",
        "GITHUB_STATE",
        "lowercase",
        "A-B",
        "../X",
    ] {
        assert!(!is_valid_actions_variable_name(bad));
        let err = GithubActionsVarStore::new(Arc::clone(&write) as _, repo(), bad).unwrap_err();
        assert_eq!(err, ValidationError::InvalidVariableName);
        if !bad.is_empty() {
            assert!(!format!("{err} | {err:?}").contains(bad));
        }
    }
    assert!(is_valid_actions_variable_name("SECONDCHAIR_STATE"));
    assert!(is_valid_actions_variable_name("_CUSTOM_1"));

    // Corrupt JSON returns sanitized StateError::Serialize.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/actions/variables/STATE_BAD"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "STATE_BAD",
            "value": "{\"schema_version\": 1, \"leaked\": \"sentinel-corrupt-xyz"
        })))
        .mount(&server)
        .await;

    let store_bad =
        GithubActionsVarStore::new(Arc::clone(&write) as _, repo(), "STATE_BAD").unwrap();
    let err = store_bad.load().await.unwrap_err();
    assert!(matches!(err, StateError::Serialize { .. }));
    assert_no_secret_in_error(&err, &["sentinel-corrupt-xyz", WRITE_TOKEN]);

    // 403 without Retry-After maps to exit code 5.
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/secondchair/actions/variables/STATE_FORBIDDEN",
        ))
        .respond_with(ResponseTemplate::new(403).set_body_string(format!("raw {WRITE_TOKEN}")))
        .mount(&server)
        .await;
    let store_403 =
        GithubActionsVarStore::new(Arc::clone(&write) as _, repo(), "STATE_FORBIDDEN").unwrap();
    let err = store_403.load().await.unwrap_err();
    assert_eq!(err.exit_code(), exit_code::AUTH);
    assert_no_secret_in_error(&err, &[WRITE_TOKEN]);

    // Oversized state fails before making any HTTP call.
    let mut huge = PrState::empty(utc(2026, 12, 18, 10, 0, 0));
    let mut entry = secondchair::pr::state::PrProviderState::default();
    let base = utc(2026, 12, 18, 10, 0, 0);
    for i in 0..2_500i64 {
        entry.dispatch_timestamps.push(base + TimeDelta::seconds(i));
    }
    huge.providers.insert(pname("coderabbit"), entry);
    let err = store_403.save(&huge).await.unwrap_err();
    assert!(
        matches!(err, StateError::BudgetExceeded { bytes, max_bytes } if bytes > MAX_MAX_BYTES && max_bytes == MAX_MAX_BYTES)
    );
}

// ---------------------------------------------------------------------------
// Headers, DTO normalization, redirects & Link validation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn client_sends_required_headers_and_normalizes_pull_request_and_user() {
    let server = MockServer::start().await;
    let head = sha('a');

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/128"))
        .and(header("accept", "application/vnd.github+json"))
        .and(header("x-github-api-version", DEFAULT_GITHUB_API_VERSION))
        .and(header("user-agent", GITHUB_USER_AGENT))
        .and(header(
            "authorization",
            format!("Bearer {READ_TOKEN}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 128,
            "state": "open",
            "draft": false,
            "merged": false,
            "merged_at": null,
            "user": { "id": 7, "login": "octocat", "type": "User" },
            "labels": [{ "name": "enhancement" }, { "name": "rust" }],
            "head": { "sha": head.as_str(), "repo": { "id": 999 } },
            "base": { "ref": "main", "repo": { "id": 123 } }
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/user"))
        .and(header(
            "authorization",
            format!("Bearer {WRITE_TOKEN}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 55,
            "login": "secondchair-bot-pat",
            "type": "User"
        })))
        .expect(1)
        .mount(&server)
        .await;

    let cfg = validated_mock_cfg(server.uri());
    let read = GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap();
    let write = GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap();

    let fetched = read.get_pull_request(&repo(), pr(128)).await.unwrap();
    assert_eq!(fetched.number, pr(128));
    assert_eq!(fetched.repo_id, 123);
    assert_eq!(fetched.head_sha, head);
    assert!(fetched.is_open());
    assert!(!fetched.merged);
    assert!(!fetched.draft);
    assert!(fetched.is_fork);
    assert_eq!(fetched.author, Some(actor(7, "octocat", "User")));
    assert_eq!(fetched.labels, vec!["enhancement", "rust"]);
    assert_eq!(fetched.base_ref, "main");

    let user = write.get_authenticated_user().await.unwrap();
    assert_eq!(
        user,
        GhAuthenticatedUser {
            id: 55,
            login: "secondchair-bot-pat".to_owned(),
            user_type: "User".to_owned(),
        }
    );
}

#[tokio::test]
async fn cross_host_redirects_and_link_headers_are_rejected_and_same_host_redirect_works() {
    let server = MockServer::start().await;
    let evil = MockServer::start().await;

    // `evil` must NEVER receive any request (and therefore never see the Bearer token).
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&evil)
        .await;

    // 302 to different port (different mock server).
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/1"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", format!("{}/steal", evil.uri())),
        )
        .mount(&server)
        .await;

    // 302 to external domain.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/2"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "https://evil.example/steal"),
        )
        .mount(&server)
        .await;

    // 302 same-host relative redirect on GET succeeds when PR identity matches.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/3"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "/repositories/10/pulls/3"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repositories/10/pulls/3"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 3,
            "state": "open",
            "head": { "sha": sha('b').as_str(), "repo": { "id": 10 } },
            "base": { "ref": "main", "repo": { "id": 10 } }
        })))
        .mount(&server)
        .await;

    // 302 same-host redirect returning a DIFFERENT PR number is rejected.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/5"))
        .respond_with(
            ResponseTemplate::new(302).insert_header("location", "/repos/acme/secondchair/pulls/6"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/6"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 6,
            "state": "open",
            "head": { "sha": sha('c').as_str(), "repo": { "id": 10 } },
            "base": { "ref": "main", "repo": { "id": 10 } }
        })))
        .mount(&server)
        .await;

    let cfg = validated_mock_cfg(server.uri());
    let read = GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap();

    assert_eq!(
        read.get_pull_request(&repo(), pr(1)).await.unwrap_err(),
        GitHubError::CrossHostRedirect
    );
    assert_eq!(
        read.get_pull_request(&repo(), pr(2)).await.unwrap_err(),
        GitHubError::CrossHostRedirect
    );
    let redirected = read.get_pull_request(&repo(), pr(3)).await.unwrap();
    assert_eq!(redirected.number, pr(3));
    assert!(!redirected.is_fork);

    let substituted = read.get_pull_request(&repo(), pr(5)).await.unwrap_err();
    assert!(
        matches!(
            substituted,
            GitHubError::Transport {
                is_connect: false,
                is_timeout: false,
                is_retryable: false,
                ..
            }
        ),
        "expected mismatched PR rejection, got {substituted:?}"
    );

    // Cross-host Link headers across next / last / prev, scheme mismatch, protocol-relative, userinfo.
    let bad_links = [
        (
            10u64,
            format!("<{}/page2?page=2>; rel=\"next\"", evil.uri()),
        ),
        (
            11u64,
            format!("<{}/page5?page=5>; rel=\"last\"", evil.uri()),
        ),
        (
            12u64,
            format!("<{}/page1?page=1>; rel=\"prev\"", evil.uri()),
        ),
        (
            13u64,
            format!(
                "<{}/page2?page=2>; rel=\"next\"",
                server.uri().replacen("http://", "https://", 1)
            ),
        ),
        (
            14u64,
            "<//evil.example/page2?page=2>; rel=\"next\"".to_owned(),
        ),
        (
            15u64,
            format!(
                "<http://attacker:secret@{}/page2?page=2>; rel=\"next\"",
                server.address()
            ),
        ),
    ];

    for (num, link) in bad_links {
        Mock::given(method("GET"))
            .and(path(format!(
                "/repos/acme/secondchair/issues/{num}/comments"
            )))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("link", link.as_str())
                    .set_body_json(json!([])),
            )
            .mount(&server)
            .await;

        let err = read
            .list_issue_comments(&repo(), pr(num), None)
            .await
            .unwrap_err();
        assert_eq!(err, GitHubError::CrossHostRedirect, "pr={num}, link={link}");
    }

    // Production config strictly requires https:// (including rejecting plaintext
    // loopback URLs) and rejects embedded credentials/query/fragment without echoing raw URLs.
    for bad_url in [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
        "http://api.github.com",
        "https://user:supersecret@api.github.com",
        "https://api.github.com?token=supersecret",
        "https://api.github.com#frag",
        "ftp://api.github.com",
        "",
    ] {
        let err = parse_base_url(bad_url).unwrap_err();
        assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION);
        assert!(matches!(
            err,
            ValidationError::InvalidGithubApiBaseUrl { .. }
        ));
        let cfg_err = GitHubClientConfig::with_base_url(bad_url)
            .validate()
            .unwrap_err();
        assert_eq!(cfg_err.exit_code(), exit_code::USAGE_OR_VALIDATION);
        assert!(matches!(
            cfg_err,
            ValidationError::InvalidGithubApiBaseUrl { .. }
        ));
        assert!(!format!("{cfg_err} | {cfg_err:?}").contains("supersecret"));
    }

    // Even the test-only loopback constructor rejects non-loopback http:// and userinfo.
    for bad_test_url in [
        "http://api.github.com",
        "http://user:supersecret@127.0.0.1:8080",
        "http://127.0.0.1:8080?x=1",
    ] {
        let err = GitHubClientConfig::with_insecure_loopback_url_for_tests(bad_test_url)
            .validate()
            .unwrap_err();
        assert!(matches!(
            err,
            ValidationError::InvalidGithubApiBaseUrl { .. }
        ));
    }

    // Invalid max_pages, api_version, and zero timeouts surface as ValidationError (exit 2).
    for bad_pages in [0usize, 51] {
        let err = GitHubClientConfig::default()
            .max_pages(bad_pages)
            .validate()
            .unwrap_err();
        assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION);
        assert!(matches!(err, ValidationError::InvalidMaxGithubPages { .. }));
    }
    let bad_ver = GitHubClientConfig::default()
        .api_version("2026-03-10\r\nX-Injected: 1")
        .validate()
        .unwrap_err();
    assert_eq!(bad_ver, ValidationError::InvalidGithubApiVersion);
    assert_eq!(bad_ver.exit_code(), exit_code::USAGE_OR_VALIDATION);
    let zero_req = GitHubClientConfig::default()
        .timeouts(Duration::ZERO, Duration::from_secs(1))
        .validate()
        .unwrap_err();
    assert!(matches!(
        zero_req,
        ValidationError::InvalidClientTimeout { .. }
    ));
    let zero_conn = GitHubClientConfig::default()
        .timeouts(Duration::from_secs(1), Duration::ZERO)
        .validate()
        .unwrap_err();
    assert!(matches!(
        zero_conn,
        ValidationError::InvalidClientTimeout { .. }
    ));
}

// ---------------------------------------------------------------------------
// Pagination & query parameter tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pagination_since_minus_one_backward_rel_last_filter_all_and_independent_truncation() {
    let server = MockServer::start().await;
    let base = server.uri();

    // `issue_comments`: since = floor(t) - 1s, max_pages = 2, last = 5 -> hits pages 1, 5, 4 only.
    let since_input = utc(2026, 12, 18, 12, 0, 5)
        .with_nanosecond(987_000_000)
        .unwrap();
    let expected_since = "2026-12-18T12:00:04Z";

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/50/comments"))
        .and(query_param("per_page", "100"))
        .and(query_param("since", expected_since))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/issues/50/comments?per_page=100&since={expected_since}&page=2>; rel=\"next\", \
                         <{base}/repos/acme/secondchair/issues/50/comments?per_page=100&since={expected_since}&page=5>; rel=\"last\""
                    ),
                )
                .set_body_json(json!([comment_json(1, "p1", "2026-12-18T12:00:05Z")])),
        )
        .expect(1)
        .mount(&server)
        .await;

    for skipped_page in ["2", "3"] {
        Mock::given(method("GET"))
            .and(path("/repos/acme/secondchair/issues/50/comments"))
            .and(query_param("page", skipped_page))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
            .expect(0)
            .mount(&server)
            .await;
    }

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/50/comments"))
        .and(query_param("page", "5"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/issues/50/comments?per_page=100&since={expected_since}&page=4>; rel=\"prev\""
                    ),
                )
                .set_body_json(json!([comment_json(5, "p5", "2026-12-18T12:05:00Z")])),
        )
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/50/comments"))
        .and(query_param("page", "4"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/issues/50/comments?per_page=100&since={expected_since}&page=3>; rel=\"prev\""
                    ),
                )
                .set_body_json(json!([comment_json(4, "p4", "2026-12-18T12:04:00Z")])),
        )
        .expect(1)
        .mount(&server)
        .await;

    // `pull_reviews`: max_pages = 2, last = 3 -> visits pages 1, 3, 2; handles null body & commit_id.
    let head = sha('c');
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/50/reviews"))
        .and(query_param("per_page", "100"))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/pulls/50/reviews?per_page=100&page=3>; rel=\"last\""
                    ),
                )
                .set_body_json(json!([review_json(10, Some(head.as_str()), None, None)])),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/50/reviews"))
        .and(query_param("page", "3"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/pulls/50/reviews?per_page=100&page=2>; rel=\"prev\""
                    ),
                )
                .set_body_json(json!([review_json(
                    30,
                    None,
                    None,
                    Some("2026-12-18T12:03:00Z")
                )])),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/50/reviews"))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([review_json(
            20,
            Some(head.as_str()),
            Some("LGTM"),
            Some("2026-12-18T12:02:00Z")
        )])))
        .expect(1)
        .mount(&server)
        .await;

    // `check_runs`: filter=all and check_name=CodeRabbit, 2 pages within max_pages=2 -> NOT truncated.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("per_page", "100"))
        .and(query_param("filter", "all"))
        .and(query_param("check_name", "CodeRabbit"))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/commits/{head}/check-runs?per_page=100&filter=all&check_name=CodeRabbit&page=2>; rel=\"next\""
                    ),
                )
                .set_body_json(json!({
                    "total_count": 2,
                    "check_runs": [{
                        "id": 101,
                        "name": "CodeRabbit",
                        "head_sha": head.as_str(),
                        "status": "completed",
                        "conclusion": "success",
                        "started_at": "2026-12-18T12:00:10Z",
                        "completed_at": "2026-12-18T12:01:00Z",
                        "output": { "title": "Review finished", "summary": "details" },
                        "app": { "id": 99, "slug": "coderabbitai" }
                    }]
                })),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("page", "2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 2,
            "check_runs": [{
                "id": 102,
                "name": "CodeRabbit",
                "head_sha": head.as_str(),
                "status": "queued",
                "conclusion": null,
                "started_at": null,
                "completed_at": null,
                "output": null,
                "app": { "id": 99, "slug": "coderabbitai" }
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;

    // `commit_statuses`: newest-first, rel="next" with 3 pages -> capped at 2, truncated = true.
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/statuses"
        )))
        .and(query_param("per_page", "100"))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/commits/{head}/statuses?per_page=100&page=2>; rel=\"next\""
                    ),
                )
                .set_body_json(json!([{
                    "id": 900,
                    "state": "success",
                    "context": "Sourcery review",
                    "description": "Looks good",
                    "created_at": "2026-12-18T12:03:00Z",
                    "updated_at": "2026-12-18T12:03:00Z",
                    "creator": { "id": 22, "login": "sourcery-ai[bot]", "type": "Bot" }
                }])),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/statuses"
        )))
        .and(query_param("page", "2"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/commits/{head}/statuses?per_page=100&page=3>; rel=\"next\""
                    ),
                )
                .set_body_json(json!([{
                    "id": 800,
                    "state": "pending",
                    "context": "Sourcery review",
                    "description": null,
                    "created_at": "2026-12-18T12:02:00Z",
                    "updated_at": "2026-12-18T12:02:00Z",
                    "creator": { "id": 22, "login": "sourcery-ai[bot]", "type": "Bot" }
                }])),
        )
        .expect(1)
        .mount(&server)
        .await;

    let cfg = mock_cfg(base).max_pages(2).validate().unwrap();
    let read = GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap();

    let comments = read
        .list_issue_comments(&repo(), pr(50), Some(since_input))
        .await
        .unwrap();
    assert!(comments.truncated);
    let comment_ids: Vec<u64> = comments.items.iter().map(|c| c.id).collect();
    assert_eq!(comment_ids, vec![4, 5]);

    let reviews = read.list_pull_reviews(&repo(), pr(50)).await.unwrap();
    assert!(reviews.truncated);
    assert_eq!(reviews.items.len(), 2);
    assert_eq!(reviews.items[0].id, 20);
    assert_eq!(reviews.items[0].body, "LGTM");
    assert_eq!(reviews.items[0].commit_id.as_ref(), Some(&head));
    assert_eq!(reviews.items[1].id, 30);
    assert_eq!(reviews.items[1].body, "");
    assert_eq!(reviews.items[1].commit_id, None);

    let checks = read
        .list_check_runs(&repo(), &head, Some("CodeRabbit"))
        .await
        .unwrap();
    assert!(!checks.truncated);
    assert_eq!(checks.items.len(), 2);
    assert_eq!(
        checks.items[0].output_title.as_deref(),
        Some("Review finished")
    );
    assert_eq!(checks.items[0].output_summary.as_deref(), Some("details"));
    assert_eq!(checks.items[1].output_title, None);

    let statuses = read.list_commit_statuses(&repo(), &head).await.unwrap();
    assert!(statuses.truncated);
    assert_eq!(statuses.items.len(), 2);
    assert_eq!(statuses.items[0].id, 900);
    assert_eq!(statuses.items[0].sha, head);
    assert_eq!(statuses.items[1].id, 800);
}

#[tokio::test]
async fn check_runs_omits_check_name_when_none_and_sends_filter_all() {
    let server = MockServer::start().await;
    let head = sha('d');

    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .and(query_param("filter", "all"))
        .and(query_param_is_missing("check_name"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "check_runs": [] })))
        .expect(1)
        .mount(&server)
        .await;

    let cfg = validated_mock_cfg(server.uri());
    let read = GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap();
    let res = read.list_check_runs(&repo(), &head, None).await.unwrap();
    assert!(res.items.is_empty());
    assert!(!res.truncated);
}

// ---------------------------------------------------------------------------
// Retry tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn retry_behavior_for_get_patch_and_zero_retry_for_post() {
    let server = MockServer::start().await;
    let now = utc(2026, 12, 18, 12, 0, 0);

    // GET 503 twice then 200 -> 3 requests total, succeeds.
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(2)
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 1,
            "login": "octocat",
            "type": "User"
        })))
        .expect(1)
        .mount(&server)
        .await;

    // GET 429 with Retry-After: 0 then 200 -> 2 requests total.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/1"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 1,
            "state": "open",
            "head": { "sha": sha('e').as_str(), "repo": { "id": 1 } },
            "base": { "ref": "main", "repo": { "id": 1 } }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // GET 403 with Retry-After: 0 then 200 -> 2 requests total.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/2"))
        .respond_with(ResponseTemplate::new(403).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 2,
            "state": "open",
            "head": { "sha": sha('e').as_str(), "repo": { "id": 1 } },
            "base": { "ref": "main", "repo": { "id": 1 } }
        })))
        .expect(1)
        .mount(&server)
        .await;

    // GET 429 with Retry-After: 16 (> 15s) -> NO retry, returns RateLimited immediately.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/3"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "16"))
        .expect(1)
        .mount(&server)
        .await;

    // GET 403 with X-RateLimit-Remaining: 0 and X-RateLimit-Reset -> NO retry, RateLimited.
    let reset_ts = now + TimeDelta::minutes(5);
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/4"))
        .respond_with(
            ResponseTemplate::new(403)
                .insert_header("x-ratelimit-remaining", "0")
                .insert_header("x-ratelimit-reset", reset_ts.timestamp().to_string()),
        )
        .expect(1)
        .mount(&server)
        .await;

    // PATCH 502 twice then 204 -> 3 requests total, succeeds.
    Mock::given(method("PATCH"))
        .and(path("/repos/acme/secondchair/actions/variables/RETRY_OK"))
        .respond_with(ResponseTemplate::new(502))
        .up_to_n_times(2)
        .expect(2)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/acme/secondchair/actions/variables/RETRY_OK"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    // PATCH 429 with Retry-After: 0 -> NO retry (PATCH retries on 5xx only).
    Mock::given(method("PATCH"))
        .and(path(
            "/repos/acme/secondchair/actions/variables/NO_RETRY_429",
        ))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
        .expect(1)
        .mount(&server)
        .await;

    // POST comment 500 -> NO retry (1 request).
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/1/comments"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount(&server)
        .await;

    // POST variable 500 -> NO retry (1 request).
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/actions/variables"))
        .respond_with(ResponseTemplate::new(500))
        .expect(1)
        .mount(&server)
        .await;

    let cfg = mock_cfg(server.uri())
        .clock(Arc::new(TestClock(now)))
        .validate()
        .unwrap();
    let read = GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap();
    let write = GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap();

    assert_eq!(
        write.get_authenticated_user().await.unwrap().login,
        "octocat"
    );
    assert_eq!(
        read.get_pull_request(&repo(), pr(1)).await.unwrap().number,
        pr(1)
    );
    assert_eq!(
        read.get_pull_request(&repo(), pr(2)).await.unwrap().number,
        pr(2)
    );

    assert_eq!(
        read.get_pull_request(&repo(), pr(3)).await.unwrap_err(),
        GitHubError::RateLimited {
            reset_at: Some(now + TimeDelta::seconds(16))
        }
    );
    assert_eq!(
        read.get_pull_request(&repo(), pr(4)).await.unwrap_err(),
        GitHubError::RateLimited {
            reset_at: Some(reset_ts)
        }
    );

    write
        .update_actions_variable(&repo(), "RETRY_OK", "{}")
        .await
        .unwrap();
    assert!(matches!(
        write
            .update_actions_variable(&repo(), "NO_RETRY_429", "{}")
            .await,
        Err(GitHubError::RateLimited { .. })
    ));

    assert_eq!(
        write
            .create_issue_comment(&repo(), pr(1), "hi")
            .await
            .unwrap_err(),
        GitHubError::HttpStatus { status: 500 }
    );
    assert_eq!(
        write
            .create_actions_variable(&repo(), "NEW_VAR", "{}")
            .await
            .unwrap_err(),
        GitHubError::HttpStatus { status: 500 }
    );
}

#[tokio::test]
async fn post_timeout_never_retries_and_reports_ambiguous_transport_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/9/comments"))
        .respond_with(ResponseTemplate::new(201).set_delay(Duration::from_millis(250)))
        .expect(1)
        .mount(&server)
        .await;

    let cfg = mock_cfg(server.uri())
        .timeouts(Duration::from_millis(60), Duration::from_secs(2))
        .validate()
        .unwrap();
    let write = GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap();
    let err = write
        .create_issue_comment(&repo(), pr(9), "hello")
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            GitHubError::Transport {
                is_connect: false,
                is_timeout: true,
                is_retryable: true,
                ..
            }
        ),
        "got {err:?}"
    );
    assert_no_secret_in_error(&err, &[WRITE_TOKEN]);
}

#[tokio::test(flavor = "current_thread")]
async fn sentinel_tokens_are_redacted_across_debug_display_errors_variables_and_tracing() {
    let server = MockServer::start().await;
    let body_secret = "body-secret-sentinel-777";
    let link_secret = "link-secret-sentinel-888";
    let redirect_path_secret = "redirect-path-sentinel-444";
    let link_path_secret = "link-path-sentinel-555";
    let var_value_secret = "var-value-sentinel-666";

    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(401).set_body_string(body_secret))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/1"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(format!("{{not-json {body_secret} {READ_TOKEN}")),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/1/comments"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("link", format!("not-a-link {link_secret}"))
                .set_body_json(json!([])),
        )
        .mount(&server)
        .await;
    // Same-origin redirect whose path contains a sentinel, plus 503 retry then 200.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/77"))
        .respond_with(ResponseTemplate::new(302).insert_header(
            "location",
            format!("/repositories/{redirect_path_secret}/77"),
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/repositories/{redirect_path_secret}/77")))
        .respond_with(ResponseTemplate::new(503))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/repositories/{redirect_path_secret}/77")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 77,
            "state": "open",
            "head": { "sha": sha('a').as_str(), "repo": { "id": 1 } },
            "base": { "ref": "main", "repo": { "id": 1 } }
        })))
        .mount(&server)
        .await;
    // Pagination Link URL whose path contains a sentinel.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/77/comments"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{}/pages/{link_path_secret}?page=2>; rel=\"next\"",
                        server.uri()
                    ),
                )
                .set_body_json(json!([])),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/pages/{link_path_secret}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server)
        .await;
    // Successful variable response containing a sentinel value.
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/secondchair/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "SECONDCHAIR_STATE",
            "value": var_value_secret
        })))
        .mount(&server)
        .await;

    let log_buf = SharedLogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_buf.clone())
        .with_env_filter(tracing_subscriber::EnvFilter::new("secondchair=trace"))
        .with_ansi(false)
        .finish();
    // Install as the process-wide subscriber for this integration test binary
    // (no other test in this file sets one) so parallel tests cannot race
    // thread-local callsite interest caching.
    tracing::subscriber::set_global_default(subscriber)
        .expect("no other test in github_client installs a global tracing subscriber");

    let cfg = validated_mock_cfg(server.uri());
    let read = Arc::new(GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap());
    let write = Arc::new(GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap());
    let store =
        GithubActionsVarStore::new(Arc::clone(&write) as _, repo(), "SECONDCHAIR_STATE").unwrap();
    let rt = PrRuntime {
        github_read: Arc::clone(&read) as _,
        github_write: Arc::clone(&write) as _,
        http: build_default_http_client().unwrap(),
        env: Arc::new(TestEnv::new(&[("SECRET", WRITE_TOKEN)])),
    };

    let var = write
        .get_actions_variable(&repo(), "SECONDCHAIR_STATE")
        .await
        .unwrap();
    assert_eq!(var.value, var_value_secret);

    let dirty_cfg =
        GitHubClientConfig::with_base_url(format!("https://user:{WRITE_TOKEN}@api.github.com"));

    let debug_dumps = [
        format!("{read:?}"),
        format!("{write:?}"),
        format!("{store:?}"),
        format!("{rt:?}"),
        format!("{dirty_cfg:?}"),
        format!("{var:?}"),
    ];
    for dump in debug_dumps {
        assert!(!dump.contains(READ_TOKEN), "leaked read token: {dump}");
        assert!(!dump.contains(WRITE_TOKEN), "leaked write token: {dump}");
        assert!(
            !dump.contains(var_value_secret),
            "leaked variable value: {dump}"
        );
        assert!(dump.contains("REDACTED"), "missing REDACTED marker: {dump}");
    }

    // Invalid token rejected with Unauthorized and no leak.
    let bad_tok = "bad\ntoken-sentinel-xyz";
    let tok_err = GitHubReadHttpClient::new(&cfg, bad_tok).unwrap_err();
    assert_eq!(tok_err, GitHubError::Unauthorized);
    assert_no_secret_in_error(&tok_err, &[bad_tok]);

    let secrets = [
        READ_TOKEN,
        WRITE_TOKEN,
        body_secret,
        link_secret,
        redirect_path_secret,
        link_path_secret,
        var_value_secret,
    ];
    let e1 = write.get_authenticated_user().await.unwrap_err();
    assert_eq!(e1.exit_code(), exit_code::AUTH);
    assert!(e1.source().is_none());
    assert_no_secret_in_error(&e1, &secrets);

    let e2 = read.get_pull_request(&repo(), pr(1)).await.unwrap_err();
    assert_no_secret_in_error(&e2, &secrets);

    let e3 = read
        .list_issue_comments(&repo(), pr(1), None)
        .await
        .unwrap_err();
    assert_no_secret_in_error(&e3, &secrets);

    // Exercise redirect + retry + Link pagination paths under captured tracing.
    let fetched = read.get_pull_request(&repo(), pr(77)).await.unwrap();
    assert_eq!(fetched.number, pr(77));
    let _ = read
        .list_issue_comments(&repo(), pr(77), None)
        .await
        .unwrap();

    let logs = log_buf.contents();
    assert!(
        !logs.is_empty(),
        "expected tracing output to be captured (max_level={:?})",
        tracing::level_filters::LevelFilter::current()
    );
    assert!(logs.contains("get_pull_request"), "logs={logs}");
    assert!(logs.contains("list_issue_comments"), "logs={logs}");
    assert!(logs.contains("get_actions_variable"), "logs={logs}");
    for secret in secrets {
        assert!(
            !logs.contains(secret),
            "secret {secret:?} leaked into tracing logs: {logs}"
        );
    }
}

#[tokio::test]
async fn create_issue_comment_201_sends_write_token_and_returns_clock_alignment_fields() {
    let server = MockServer::start().await;
    let target_sha = sha('9');
    let body = append_marker(
        "@coderabbitai review",
        Some(&pname("coderabbit")),
        &target_sha,
        1,
    )
    .unwrap();
    let created = utc(2026, 12, 18, 14, 22, 33);

    Mock::given(method("POST"))
        .and(path("/repos/acme/secondchair/issues/42/comments"))
        .and(header(
            "authorization",
            format!("Bearer {WRITE_TOKEN}").as_str(),
        ))
        .and(wiremock::matchers::body_json(json!({ "body": body })))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 2_551_009_912u64,
            "body": body,
            "created_at": "2026-12-18T14:22:33Z",
            "updated_at": "2026-12-18T14:22:33Z",
            "user": { "id": 1, "login": "secondchair-pat", "type": "User" }
        })))
        .expect(1)
        .mount(&server)
        .await;

    let cfg = validated_mock_cfg(server.uri());
    let write = GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap();
    let posted = write
        .create_issue_comment(&repo(), pr(42), &body)
        .await
        .unwrap();
    assert_eq!(posted.id, 2_551_009_912);
    assert_eq!(posted.created_at, created);
    assert_eq!(posted.body, body);
}

#[tokio::test]
async fn var_store_save_rejects_invalid_state_with_zero_writes() {
    let server = MockServer::start().await;
    let now = utc(2026, 12, 18, 10, 0, 0);
    let valid_json = PrState::empty_for_repo(123, now).to_json_string().unwrap();
    let reason_secret = "non-allowlisted-secret-reason-999";

    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/secondchair/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "SECONDCHAIR_STATE",
            "value": valid_json
        })))
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(204))
        .expect(0)
        .mount(&server)
        .await;

    let cfg = validated_mock_cfg(server.uri());
    let write = Arc::new(GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap());
    let store = GithubActionsVarStore::new(write, repo(), "SECONDCHAIR_STATE").unwrap();

    // 1. Invalid schema version (when exists == false -> would POST).
    let mut bad_schema = PrState::empty(now);
    bad_schema.schema_version = 99;
    assert!(matches!(
        store.save(&bad_schema).await,
        Err(StateError::UnsupportedSchemaVersion(99))
    ));

    // 2. Non-allowlisted cooldown reason containing secret text.
    let mut bad_reason = PrState::empty(now);
    bad_reason.providers.insert(
        pname("coderabbit"),
        secondchair::pr::state::PrProviderState {
            cooldown_until: Some(now + TimeDelta::minutes(10)),
            cooldown_kind: Some(secondchair::types::CooldownKind::RateLimit),
            cooldown_reason: Some(reason_secret.to_owned()),
            ..Default::default()
        },
    );
    let err = store.save(&bad_reason).await.unwrap_err();
    assert!(matches!(err, StateError::Serialize { .. }));
    assert_no_secret_in_error(&err, &[reason_secret]);

    // 3. Orphan pending_dispatches entry without matching attempt_ledger (when exists == true -> would PATCH).
    let mut loaded = store.load().await.unwrap();
    assert!(store.exists());
    loaded
        .pending_dispatches
        .insert(pr(42), sample_receipt(now, sha('a')));
    assert!(matches!(
        store.save(&loaded).await,
        Err(StateError::Serialize { .. })
    ));
}

#[tokio::test]
async fn get_actions_variable_rejects_mismatched_name_after_redirect() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/secondchair/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(302).insert_header(
            "location",
            "/repos/acme/secondchair/actions/variables/OTHER_VAR",
        ))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/actions/variables/OTHER_VAR"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "OTHER_VAR",
            "value": "{}"
        })))
        .mount(&server)
        .await;

    let cfg = validated_mock_cfg(server.uri());
    let write = GitHubWriteHttpClient::new(&cfg, WRITE_TOKEN).unwrap();
    let err = write
        .get_actions_variable(&repo(), "SECONDCHAIR_STATE")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        GitHubError::Transport {
            is_retryable: false,
            ..
        }
    ));
}

#[tokio::test]
async fn get_pull_request_deserializes_optional_diff_line_counts() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/70"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 70,
            "state": "open",
            "head": { "sha": sha('a').as_str(), "repo": { "id": 10 } },
            "base": { "ref": "main", "repo": { "id": 10 } }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/pulls/71"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 71,
            "state": "open",
            "head": { "sha": sha('b').as_str(), "repo": { "id": 10 } },
            "base": { "ref": "main", "repo": { "id": 10 } },
            "additions": 12,
            "deletions": 8,
            "changed_files": 3
        })))
        .mount(&server)
        .await;

    let cfg = validated_mock_cfg(server.uri());
    let read = GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap();

    let missing = read.get_pull_request(&repo(), pr(70)).await.unwrap();
    assert_eq!(missing.additions, None);
    assert_eq!(missing.deletions, None);
    assert_eq!(missing.changed_files, None);

    let present = read.get_pull_request(&repo(), pr(71)).await.unwrap();
    assert_eq!(present.additions, Some(12));
    assert_eq!(present.deletions, Some(8));
    assert_eq!(present.changed_files, Some(3));
}

#[tokio::test]
async fn pagination_rel_last_without_next_traverses_or_reports_truncated() {
    let server = MockServer::start().await;
    let base = server.uri();

    // Case A: max_pages = 5, rel="last" page=3 (no rel="next"), pages 3 -> 2 -> 1 connect cleanly.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/60/comments"))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/issues/60/comments?per_page=100&page=3>; rel=\"last\""
                    ),
                )
                .set_body_json(json!([comment_json(1, "p1", "2026-12-18T12:01:00Z")])),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/60/comments"))
        .and(query_param("page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .expect(0)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/60/comments"))
        .and(query_param("page", "3"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/issues/60/comments?per_page=100&page=2>; rel=\"prev\""
                    ),
                )
                .set_body_json(json!([comment_json(3, "p3", "2026-12-18T12:03:00Z")])),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/60/comments"))
        .and(query_param("page", "2"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/issues/60/comments?per_page=100&page=1>; rel=\"prev\""
                    ),
                )
                .set_body_json(json!([comment_json(2, "p2", "2026-12-18T12:02:00Z")])),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Case B: max_pages = 5, rel="last" page=3 (no rel="next"), page 3 drops rel="prev" -> truncated = true.
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/61/comments"))
        .and(query_param_is_missing("page"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/issues/61/comments?per_page=100&page=3>; rel=\"last\""
                    ),
                )
                .set_body_json(json!([comment_json(1, "p1", "2026-12-18T12:01:00Z")])),
        )
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/secondchair/issues/61/comments"))
        .and(query_param("page", "3"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!([comment_json(
                3,
                "p3",
                "2026-12-18T12:03:00Z"
            )])),
        )
        .expect(1)
        .mount(&server)
        .await;

    // Case C: forward pagination stops short of advertised rel="last" page=3 -> truncated = true.
    let head = sha('8');
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head}/check-runs"
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "link",
                    format!(
                        "<{base}/repos/acme/secondchair/commits/{head}/check-runs?per_page=100&filter=all&page=3>; rel=\"last\""
                    ),
                )
                .set_body_json(json!({ "check_runs": [] })),
        )
        .expect(1)
        .mount(&server)
        .await;

    let cfg = mock_cfg(base).max_pages(5).validate().unwrap();
    let read = GitHubReadHttpClient::new(&cfg, READ_TOKEN).unwrap();

    let complete = read
        .list_issue_comments(&repo(), pr(60), None)
        .await
        .unwrap();
    assert!(!complete.truncated);
    assert_eq!(
        complete.items.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );

    let broken_chain = read
        .list_issue_comments(&repo(), pr(61), None)
        .await
        .unwrap();
    assert!(broken_chain.truncated);
    assert_eq!(
        broken_chain.items.iter().map(|c| c.id).collect::<Vec<_>>(),
        vec![1, 3]
    );

    let incomplete_checks = read.list_check_runs(&repo(), &head, None).await.unwrap();
    assert!(incomplete_checks.truncated);

    // Case D: check-runs response reports total_count > returned items with no Link header -> truncated = true.
    let head_tc = sha('7');
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head_tc}/check-runs"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 3,
            "check_runs": [{
                "id": 501,
                "name": "CodeRabbit",
                "head_sha": head_tc.as_str(),
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-12-18T12:00:00Z",
                "completed_at": "2026-12-18T12:01:00Z"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let short_checks = read.list_check_runs(&repo(), &head_tc, None).await.unwrap();
    assert_eq!(short_checks.items.len(), 1);
    assert!(short_checks.truncated);

    // Matching total_count with no Link header stays truncated = false.
    let head_ok = sha('6');
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/secondchair/commits/{head_ok}/check-runs"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 1,
            "check_runs": [{
                "id": 502,
                "name": "CodeRabbit",
                "head_sha": head_ok.as_str(),
                "status": "completed",
                "conclusion": "success",
                "started_at": "2026-12-18T12:00:00Z",
                "completed_at": "2026-12-18T12:01:00Z"
            }]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let exact_checks = read.list_check_runs(&repo(), &head_ok, None).await.unwrap();
    assert_eq!(exact_checks.items.len(), 1);
    assert!(!exact_checks.truncated);
}

// ---------------------------------------------------------------------------
// Retry header sanity checks (re-verifying public API & bounds)
// ---------------------------------------------------------------------------

#[test]
fn retry_header_public_helpers_clamp_safely() {
    let now = utc(2026, 12, 18, 12, 0, 0);
    assert_eq!(
        parse_retry_after("99999999999", now).unwrap().delay,
        Duration::from_secs(MAX_RETRY_AFTER_SECONDS)
    );
    assert_eq!(
        parse_rate_limit_reset("99999999999999999", now).unwrap(),
        now + TimeDelta::days(31)
    );
}

// ---------------------------------------------------------------------------
// Exclusive-CI-writer guard unit tests
// ---------------------------------------------------------------------------

#[test]
fn require_ci_for_remote_write_enforces_github_actions_and_dry_run() {
    let local = TestEnv::new(&[]);
    let local_false = TestEnv::new(&[("GITHUB_ACTIONS", "false")]);
    let local_upper = TestEnv::new(&[("GITHUB_ACTIONS", "TRUE")]);
    let ci = TestEnv::new(&[("GITHUB_ACTIONS", "true")]);

    let dispatch = RemoteWriteTarget::Dispatch {
        repo: repo(),
        pr: pr(42),
    };
    let reconcile = RemoteWriteTarget::Reconcile {
        repo: repo(),
        pr: Some(pr(42)),
        sha: None,
    };
    let reset = RemoteWriteTarget::Reset {
        repo: repo(),
        provider: Some(pname("coderabbit")),
        clear_pending: true,
    };

    for env in [&local, &local_false, &local_upper] {
        for target in [&dispatch, &reconcile, &reset] {
            let err = require_ci_for_remote_write(target, false, env).unwrap_err();
            assert_eq!(
                err,
                ValidationError::RemoteWriteRequiresCi {
                    target: target.clone()
                }
            );
            assert_eq!(err.exit_code(), 2);
        }
        assert!(require_ci_for_remote_write(&dispatch, true, env).is_ok());
        assert!(require_ci_for_remote_write(&reconcile, true, env).is_ok());
    }

    for target in [&dispatch, &reconcile, &reset] {
        assert!(require_ci_for_remote_write(target, false, &ci).is_ok());
    }
}

// ---------------------------------------------------------------------------
// Marker format, parse & selection tests
// ---------------------------------------------------------------------------

#[test]
fn marker_format_and_parse_are_strict() {
    let sha1 = sha('1');
    let sha256: CommitSha = "f".repeat(64).parse().unwrap();
    let cr = pname("coderabbit");

    let line = format_marker(Some(&cr), &sha1, 1).unwrap();
    assert_eq!(
        line,
        format!("<!-- secondchair:v1 provider=coderabbit sha={sha1} attempt=1 -->")
    );
    assert_eq!(
        parse_marker(&line),
        Some(DispatchMarker {
            provider: Some(cr.clone()),
            sha: sha1.clone(),
            attempt: 1,
        })
    );

    let none_line = format_marker(None, &sha256, 999_999).unwrap();
    let parsed_none = parse_marker(&none_line).unwrap();
    assert!(parsed_none.is_exhaustion());
    assert_eq!(parsed_none.provider, None);
    assert_eq!(parsed_none.sha, sha256);
    assert_eq!(parsed_none.attempt, 999_999);

    assert_eq!(format_marker(Some(&cr), &sha1, 0), None);
    assert_eq!(format_marker(Some(&cr), &sha1, 1_000_000), None);

    let body = append_marker("@coderabbitai review", Some(&cr), &sha1, 2).unwrap();
    assert_eq!(body.lines().count(), 2);
    assert_eq!(parse_markers_in_body(&body).len(), 1);

    let invalid = [
        format!("<!-- secondchair:v1 provider=coderabbit sha={sha1} attempt=0 -->"),
        format!("<!-- secondchair:v1 provider=coderabbit sha={sha1} attempt=1000000 -->"),
        format!("<!-- secondchair:v1 provider=coderabbit sha={sha1} attempt=01 -->"),
        format!("<!-- secondchair:v1 provider=coderabbit sha={sha1} attempt=+1 -->"),
        format!("<!-- secondchair:v1 provider=CodeRabbit sha={sha1} attempt=1 -->"),
        "<!-- secondchair:v1 provider=coderabbit sha=deadbeef attempt=1 -->".to_owned(),
        format!("<!-- secondchair:v1 sha={sha1} provider=coderabbit attempt=1 -->"),
        format!("<!-- secondchair:v1 provider=coderabbit  sha={sha1} attempt=1 -->"),
        format!("<!-- secondchair:v1 provider=coderabbit sha={sha1} attempt=1 extra=1 -->"),
        format!("<!-- secondchair:v2 provider=coderabbit sha={sha1} attempt=1 -->"),
        format!("> <!-- secondchair:v1 provider=coderabbit sha={sha1} attempt=1 -->"),
        format!("prefix <!-- secondchair:v1 provider=coderabbit sha={sha1} attempt=1 -->"),
    ];
    for bad in invalid {
        assert_eq!(parse_marker(&bad), None, "expected None for {bad:?}");
    }

    // Fenced code blocks are ignored by parse_markers_in_body.
    let fenced = format!("```markdown\n{line}\n```\n~~~\n{line}\n~~~");
    assert!(parse_markers_in_body(&fenced).is_empty());
}

#[test]
fn marker_selection_respects_trust_cleared_before_attempt_tiebreak_and_provider_none() {
    let target_sha = sha('a');
    let other_sha = sha('b');
    let t = utc(2026, 12, 18, 12, 0, 0);
    let cr = pname("coderabbit");
    let gr = pname("greptile");

    let mk = |id: u64, user: Option<GhActor>, body: String| GhIssueComment {
        id,
        body,
        created_at: t,
        updated_at: t,
        user,
        performed_via_github_app: None,
    };

    let pat_user = GhAuthenticatedUser {
        id: 1,
        login: "Maintainer".to_owned(),
        user_type: "User".to_owned(),
    };
    let trust =
        MarkerTrustPolicy::from_authenticated_user(Some(&pat_user), vec!["my-app[bot]".to_owned()]);

    // Empty trust policy fails closed.
    let empty_trust = MarkerTrustPolicy::default();
    let c1 = mk(
        10,
        Some(actor(1, "maintainer", "User")),
        append_marker("@coderabbitai review", Some(&cr), &target_sha, 1).unwrap(),
    );
    assert_eq!(
        select_latest_marker(std::slice::from_ref(&c1), &target_sha, &empty_trust, |_| 0),
        None
    );

    // Bot claiming PAT user's login is NOT trusted via authenticated_user_login.
    let spoofed_bot = mk(
        99,
        Some(actor(2, "Maintainer", "Bot")),
        append_marker("@coderabbitai review", Some(&cr), &target_sha, 50).unwrap(),
    );
    // Untrusted human commenter is NOT trusted.
    let attacker = mk(
        98,
        Some(actor(3, "attacker", "User")),
        append_marker("@coderabbitai review", Some(&cr), &target_sha, 49).unwrap(),
    );
    // Wrong SHA is ignored.
    let wrong_sha = mk(
        97,
        Some(actor(1, "maintainer", "User")),
        append_marker("@coderabbitai review", Some(&cr), &other_sha, 48).unwrap(),
    );
    // Trusted GitHub App bot at attempt 1, higher comment id -> wins tie over c1.
    let c2 = mk(
        20,
        Some(actor(4, "my-app[bot]", "Bot")),
        append_marker("@greptile review", Some(&gr), &target_sha, 1).unwrap(),
    );
    // Higher attempt 2 for coderabbit -> wins unless cleared.
    let c3 = mk(
        15,
        Some(actor(1, "maintainer", "User")),
        append_marker("@coderabbitai review", Some(&cr), &target_sha, 2).unwrap(),
    );

    let comments = vec![c1, c2.clone(), c3.clone(), spoofed_bot, attacker, wrong_sha];

    let selected = select_latest_marker(&comments, &target_sha, &trust, |_| 0).unwrap();
    assert_eq!(selected.comment_id, 15);
    assert_eq!(selected.marker.provider, Some(cr.clone()));
    assert_eq!(selected.marker.attempt, 2);

    // Clearing coderabbit up to attempt 2 leaves greptile's attempt 1 intact!
    let selected_after_clear =
        select_latest_marker(
            &comments,
            &target_sha,
            &trust,
            |p| {
                if p == &cr { 2 } else { 0 }
            },
        )
        .unwrap();
    assert_eq!(selected_after_clear.comment_id, 20);
    assert_eq!(selected_after_clear.marker.provider, Some(gr.clone()));

    // `provider=none` exhaustion marker is not blocked by provider watermarks.
    let exh = mk(
        30,
        Some(actor(4, "my-app[bot]", "Bot")),
        append_marker("All exhausted", None, &target_sha, 2).unwrap(),
    );
    let mut with_exh = comments;
    with_exh.push(exh);
    let selected_exh = select_latest_marker(&with_exh, &target_sha, &trust, |_| 10).unwrap();
    assert_eq!(selected_exh.comment_id, 30);
    assert!(selected_exh.marker.is_exhaustion());
}

// ---------------------------------------------------------------------------
// probe_helpers & duration tests
// ---------------------------------------------------------------------------

#[test]
fn probe_helpers_filter_authenticity_time_commit_and_baselines() {
    let dispatched = utc(2026, 12, 18, 12, 0, 10)
        .with_nanosecond(900_000_000)
        .unwrap();
    let target_sha = sha('a');
    let receipt = sample_receipt(dispatched, target_sha.clone());
    assert_eq!(floor_second(dispatched), utc(2026, 12, 18, 12, 0, 10));

    // Issue comments: same whole second OK, 1s earlier rejected, trigger_comment_id rejected, User rejected.
    let mut c = GhIssueComment {
        id: 101,
        body: "ok".to_owned(),
        created_at: utc(2026, 12, 18, 12, 0, 10),
        updated_at: utc(2026, 12, 18, 12, 0, 10),
        user: Some(actor(1, "CodeRabbitAI[bot]", "Bot")),
        performed_via_github_app: None,
    };
    assert!(matches_issue_comment(&c, &receipt, "coderabbitai[bot]"));
    assert_eq!(comment_signal_timestamp(&c), utc(2026, 12, 18, 12, 0, 10));

    c.id = 100; // trigger_comment_id
    assert!(!matches_issue_comment(&c, &receipt, "coderabbitai[bot]"));
    c.id = 101;
    c.created_at = utc(2026, 12, 18, 12, 0, 9);
    assert!(!matches_issue_comment(&c, &receipt, "coderabbitai[bot]"));
    c.created_at = utc(2026, 12, 18, 12, 0, 10);
    c.user = Some(actor(1, "coderabbitai[bot]", "User"));
    assert!(!matches_issue_comment(&c, &receipt, "coderabbitai[bot]"));

    // Pull reviews: reject missing commit_id, wrong SHA, missing submitted_at, id <= baseline.
    let mut r = GhPullReview {
        id: 401,
        user: Some(actor(1, "coderabbitai[bot]", "Bot")),
        state: "COMMENTED".to_owned(),
        body: String::new(),
        commit_id: Some(target_sha.clone()),
        submitted_at: Some(utc(2026, 12, 18, 12, 0, 10)),
    };
    assert!(matches_pull_review(&r, &receipt, "coderabbitai[bot]"));
    assert_eq!(
        review_signal_timestamp(&r),
        Some(utc(2026, 12, 18, 12, 0, 10))
    );

    r.commit_id = None;
    assert!(!matches_pull_review(&r, &receipt, "coderabbitai[bot]"));
    r.commit_id = Some(sha('b'));
    assert!(!matches_pull_review(&r, &receipt, "coderabbitai[bot]"));
    r.commit_id = Some(target_sha.clone());
    r.id = 400; // baseline_review_id
    assert!(!matches_pull_review(&r, &receipt, "coderabbitai[bot]"));
    r.id = 401;
    r.submitted_at = None;
    assert!(!matches_pull_review(&r, &receipt, "coderabbitai[bot]"));

    // Check runs: baseline allowed iff completed_at > dispatched_at strictly; queued without timestamps allowed.
    let mut run = GhCheckRun {
        id: 200,
        name: "CodeRabbit".to_owned(),
        head_sha: target_sha.clone(),
        status: "completed".to_owned(),
        conclusion: Some("success".to_owned()),
        started_at: Some(utc(2026, 12, 18, 12, 0, 0)),
        completed_at: Some(utc(2026, 12, 18, 12, 0, 10)),
        output_title: None,
        output_summary: None,
        app: Some(GhApp {
            id: 9,
            slug: "CodeRabbitAI".to_owned(),
        }),
    };
    assert!(!matches_check_run(
        &run,
        &receipt,
        "coderabbitai",
        "coderabbit"
    ));
    run.completed_at = Some(utc(2026, 12, 18, 12, 0, 11));
    assert!(matches_check_run(
        &run,
        &receipt,
        "coderabbitai",
        "coderabbit"
    ));
    assert_eq!(
        check_run_signal_timestamp(&run),
        Some(utc(2026, 12, 18, 12, 0, 11))
    );
    // Lower-ID preexisting check run at the exact dispatch second is also excluded,
    // while an in-place update or restart strictly after dispatch is accepted.
    run.id = 150;
    run.completed_at = Some(utc(2026, 12, 18, 12, 0, 10));
    assert!(!matches_check_run(
        &run,
        &receipt,
        "coderabbitai",
        "coderabbit"
    ));
    run.completed_at = Some(utc(2026, 12, 18, 12, 0, 11));
    assert!(matches_check_run(
        &run,
        &receipt,
        "coderabbitai",
        "coderabbit"
    ));
    run.status = "queued".to_owned();
    run.started_at = None;
    run.completed_at = None;
    assert!(!matches_check_run(
        &run,
        &receipt,
        "coderabbitai",
        "coderabbit"
    ));
    run.started_at = Some(utc(2026, 12, 18, 12, 0, 11));
    assert!(matches_check_run(
        &run,
        &receipt,
        "coderabbitai",
        "coderabbit"
    ));

    // Queued check run with neither timestamp set.
    run.id = 201;
    run.status = "queued".to_owned();
    run.started_at = None;
    run.completed_at = None;
    assert!(matches_check_run(
        &run,
        &receipt,
        "coderabbitai",
        "CodeRabbit"
    ));
    assert_eq!(check_run_signal_timestamp(&run), None);

    // In-progress check run started before dispatch rejected.
    run.started_at = Some(utc(2026, 12, 18, 12, 0, 9));
    assert!(!matches_check_run(
        &run,
        &receipt,
        "coderabbitai",
        "CodeRabbit"
    ));

    // Commit status: exact context match, baseline requires updated_at > dispatched_at strictly.
    let mut st = GhCommitStatus {
        id: 300,
        sha: target_sha,
        state: "success".to_owned(),
        context: "Sourcery review".to_owned(),
        description: Some("ok".to_owned()),
        created_at: utc(2026, 12, 18, 12, 0, 0),
        updated_at: utc(2026, 12, 18, 12, 0, 10),
        creator: Some(actor(2, "sourcery-ai[bot]", "Bot")),
    };
    assert!(!matches_commit_status(
        &st,
        &receipt,
        "sourcery-ai[bot]",
        "Sourcery review"
    ));
    st.updated_at = utc(2026, 12, 18, 12, 0, 11);
    assert!(matches_commit_status(
        &st,
        &receipt,
        "sourcery-ai[bot]",
        "Sourcery review"
    ));
    assert_eq!(
        commit_status_signal_timestamp(&st),
        utc(2026, 12, 18, 12, 0, 11)
    );
    // Lower-ID preexisting commit status at the exact dispatch second is also excluded.
    st.id = 250;
    st.updated_at = utc(2026, 12, 18, 12, 0, 10);
    assert!(!matches_commit_status(
        &st,
        &receipt,
        "sourcery-ai[bot]",
        "Sourcery review"
    ));
    st.updated_at = utc(2026, 12, 18, 12, 0, 11);
    assert!(matches_commit_status(
        &st,
        &receipt,
        "sourcery-ai[bot]",
        "Sourcery review"
    ));
    // Context comparison is exact (case-sensitive).
    assert!(!matches_commit_status(
        &st,
        &receipt,
        "sourcery-ai[bot]",
        "sourcery review"
    ));
}

#[test]
fn probe_helpers_ignore_echoed_rate_limit_in_comment_line_5_and_output_summary() {
    let t = utc(2026, 12, 18, 12, 0, 0);
    let templates = &["Review rate limited", "Rate limit exceeded"];

    // Echoed injection on line 5 is ignored.
    let injected_comment = GhIssueComment {
        id: 1,
        body: "Summary of PR changes\n\n- updated foo.rs\n- quoting test:\nRate limit exceeded: wait 24 hours\n"
            .to_owned(),
        created_at: t,
        updated_at: t,
        user: Some(actor(1, "coderabbitai[bot]", "Bot")),
        performed_via_github_app: None,
    };
    assert_eq!(
        issue_comment_matched_first_line(&injected_comment, templates),
        None
    );

    // Leading blank lines skipped; first non-empty line matches anchored template.
    let real_comment = GhIssueComment {
        id: 2,
        body: "\n   \nRate limit exceeded: please wait 15 minutes before retrying.\nwait 24 hours"
            .to_owned(),
        created_at: t,
        updated_at: t,
        user: Some(actor(1, "coderabbitai[bot]", "Bot")),
        performed_via_github_app: None,
    };
    assert_eq!(
        issue_comment_matched_first_line(&real_comment, templates),
        Some("Rate limit exceeded: please wait 15 minutes before retrying.")
    );

    // Quoted first line does not match anchored template.
    let quoted_comment = GhIssueComment {
        id: 3,
        body: "> Rate limit exceeded: wait 24 hours".to_owned(),
        created_at: t,
        updated_at: t,
        user: Some(actor(1, "coderabbitai[bot]", "Bot")),
        performed_via_github_app: None,
    };
    assert_eq!(
        issue_comment_matched_first_line(&quoted_comment, templates),
        None
    );

    // Echoed text in check run `output_summary` is ignored.
    let mut run = GhCheckRun {
        id: 10,
        name: "CodeRabbit".to_owned(),
        head_sha: sha('a'),
        status: "completed".to_owned(),
        conclusion: Some("success".to_owned()),
        started_at: Some(t),
        completed_at: Some(t),
        output_title: Some("Review completed".to_owned()),
        output_summary: Some("Review rate limited: wait 24 hours".to_owned()),
        app: Some(GhApp {
            id: 1,
            slug: "coderabbitai".to_owned(),
        }),
    };
    assert!(!check_run_header_matches_any(&run, templates));
    assert_eq!(parse_retry_after_from_check_run(&run, templates), None);

    // Matching `output_title` is accepted.
    run.output_title = Some("Review rate limited - retry in 10m".to_owned());
    assert!(check_run_header_matches_any(&run, templates));
    assert_eq!(
        parse_retry_after_from_check_run(&run, templates),
        Some(Duration::from_secs(600))
    );

    // Commit status description.
    let st = GhCommitStatus {
        id: 20,
        sha: sha('a'),
        state: "failure".to_owned(),
        context: "Sourcery review".to_owned(),
        description: Some("Rate limit exceeded; try again after 5 minutes".to_owned()),
        created_at: t,
        updated_at: t,
        creator: Some(actor(2, "sourcery-ai[bot]", "Bot")),
    };
    assert!(commit_status_description_matches_any(&st, templates));
    assert_eq!(
        parse_retry_after_from_commit_status(&st, templates),
        Some(Duration::from_secs(300))
    );

    // Word-boundary and empty-template guards.
    assert!(matches_anchored_prefix("rate limit: wait 1m", "rate limit"));
    assert!(!matches_anchored_prefix("rate limitation", "rate limit"));
    assert!(!matches_anchored_prefix("anything", ""));
}

#[test]
fn probe_helpers_cross_endpoint_precedence_and_same_endpoint_id_tiebreak() {
    let t = utc(2026, 12, 18, 12, 0, 10);
    let t_sub = t.with_nanosecond(999_000_000).unwrap();
    let t_older = utc(2026, 12, 18, 12, 0, 9);

    let ordered_verdicts = [
        ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: Some(Duration::from_secs(60)),
            scope: LimitScope::RollingWindow,
            reason: "rate_limited".to_owned(),
        }),
        ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
            evidence: "check_run_success".to_owned(),
            billable_credits: None,
        }),
        ProbeVerdict::Resolved(AttemptDisposition::NoOp {
            reason: "no_op".to_owned(),
        }),
        ProbeVerdict::Resolved(AttemptDisposition::Ineligible {
            reason: "ineligible".to_owned(),
        }),
        ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
            reason: "transient_failure".to_owned(),
        }),
        ProbeVerdict::Resolved(AttemptDisposition::ConfigError {
            reason: "config_error".to_owned(),
            billing_inactive: false,
        }),
        ProbeVerdict::Resolved(AttemptDisposition::Uncertain {
            reason: "uncertain".to_owned(),
        }),
        ProbeVerdict::InProgress {
            evidence: "in_progress".to_owned(),
        },
    ];

    let sources = [
        SignalSource::IssueComment,
        SignalSource::PullReview,
        SignalSource::CheckRun,
        SignalSource::CommitStatus,
    ];

    // Cross-endpoint exact-second ties obey full disposition precedence across
    // distinct endpoints even when the lower-precedence endpoint has id = u64::MAX.
    for window in ordered_verdicts.windows(2) {
        let higher = RankedSignal {
            source: SignalSource::CommitStatus,
            id: 1,
            timestamp: Some(t),
            verdict: window[0].clone(),
        };
        let lower = RankedSignal {
            source: SignalSource::IssueComment,
            id: u64::MAX,
            timestamp: Some(t_sub),
            verdict: window[1].clone(),
        };
        let mut pair = [lower.clone(), higher.clone()];
        sort_signals(&mut pair);
        assert_eq!(pair[0].verdict, window[0]);
        assert_eq!(pair[1].verdict, window[1]);
        assert_eq!(select_winning_verdict(&[lower, higher]), window[0]);
    }

    // 4-endpoint exact-second mix + older QuotaDenied + timestamp: None queued run.
    let mut signals: Vec<RankedSignal> = (0..4)
        .rev()
        .map(|rank| RankedSignal {
            source: sources[rank],
            id: (rank as u64 + 1) * 1_000_000_000,
            timestamp: Some(if rank % 2 == 0 { t } else { t_sub }),
            verdict: ordered_verdicts[rank].clone(),
        })
        .collect();
    signals.push(RankedSignal {
        source: SignalSource::CheckRun,
        id: u64::MAX,
        timestamp: Some(t_older),
        verdict: ordered_verdicts[0].clone(),
    });
    signals.push(RankedSignal {
        source: SignalSource::CheckRun,
        id: u64::MAX,
        timestamp: None,
        verdict: ordered_verdicts[7].clone(),
    });

    sort_signals(&mut signals);
    for (idx, expected) in ordered_verdicts.iter().take(4).enumerate() {
        assert_eq!(&signals[idx].verdict, expected, "rank mismatch at {idx}");
    }
    assert_eq!(signals[4].timestamp, Some(t_older));
    assert_eq!(signals[5].timestamp, None);
    assert_eq!(select_winning_verdict(&signals), ordered_verdicts[0]);
    assert_eq!(select_winning_verdict(&[]), ProbeVerdict::Waiting);

    // Same-endpoint mixed-disposition tie: newer (higher ID) supersedes obsolete denial (04 §1.2).
    let older_denial = RankedSignal {
        source: SignalSource::CheckRun,
        id: 100,
        timestamp: Some(t),
        verdict: ordered_verdicts[0].clone(),
    };
    let newer_success = RankedSignal {
        source: SignalSource::CheckRun,
        id: 101,
        timestamp: Some(t),
        verdict: ordered_verdicts[1].clone(),
    };
    for mut order in [
        vec![older_denial.clone(), newer_success.clone()],
        vec![newer_success.clone(), older_denial.clone()],
    ] {
        assert_eq!(select_winning_verdict(&order), newer_success.verdict);
        sort_signals(&mut order);
        assert_eq!(order[0].id, 101);
        assert_eq!(order[0].verdict, newer_success.verdict);
    }

    // Same-endpoint exact-second same-disposition tie uses higher numeric ID.
    let low = RankedSignal {
        source: SignalSource::IssueComment,
        id: 10,
        timestamp: Some(t),
        verdict: ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: Some(Duration::from_secs(60)),
            scope: LimitScope::RollingWindow,
            reason: "rate_limited".to_owned(),
        }),
    };
    let high = RankedSignal {
        source: SignalSource::IssueComment,
        id: 20,
        timestamp: Some(t),
        verdict: ProbeVerdict::Resolved(AttemptDisposition::QuotaDenied {
            retry_after: Some(Duration::from_secs(300)),
            scope: LimitScope::RollingWindow,
            reason: "rate_limited".to_owned(),
        }),
    };
    assert_eq!(select_winning_verdict(&[low, high.clone()]), high.verdict);

    // Verify cross-endpoint same-disposition ties ignore numeric IDs (source wins).
    let comment_low_id = RankedSignal {
        source: SignalSource::IssueComment,
        id: 1,
        timestamp: Some(t),
        verdict: ordered_verdicts[1].clone(),
    };
    let check_huge_id = RankedSignal {
        source: SignalSource::CheckRun,
        id: u64::MAX,
        timestamp: Some(t),
        verdict: ordered_verdicts[1].clone(),
    };
    let mut pair = [check_huge_id, comment_low_id];
    sort_signals(&mut pair);
    assert_eq!(pair[0].source, SignalSource::IssueComment);

    // Permutation-invariance on a 3-way same-second mix that would cycle under
    // naive pairwise ordering: CheckRun winner is id=99 (InProgress), which
    // loses cross-endpoint to IssueComment id=50 (NoOp).
    let a = RankedSignal {
        source: SignalSource::CheckRun,
        id: 1,
        timestamp: Some(t),
        verdict: ordered_verdicts[1].clone(),
    };
    let b = RankedSignal {
        source: SignalSource::CheckRun,
        id: 99,
        timestamp: Some(t),
        verdict: ordered_verdicts[7].clone(),
    };
    let c = RankedSignal {
        source: SignalSource::IssueComment,
        id: 50,
        timestamp: Some(t),
        verdict: ordered_verdicts[2].clone(),
    };
    let perms = [
        [a.clone(), b.clone(), c.clone()],
        [a.clone(), c.clone(), b.clone()],
        [b.clone(), a.clone(), c.clone()],
        [b.clone(), c.clone(), a.clone()],
        [c.clone(), a.clone(), b.clone()],
        [c.clone(), b.clone(), a],
    ];
    for mut perm in perms {
        assert_eq!(select_winning_verdict(&perm), ordered_verdicts[2]);
        sort_signals(&mut perm);
        assert_eq!(perm[0].id, 50);
        assert_eq!(perm[1].id, 99);
        assert_eq!(perm[2].id, 1);
    }
}

#[test]
fn duration_parser_handles_cues_compounds_rejections_and_24h_clamp() {
    assert_eq!(MAX_HUMAN_DURATION_SECONDS, 86_400);

    let cases: &[(&str, Option<u64>)] = &[
        ("30s", Some(30)),
        ("15 seconds", Some(15)),
        ("1 second", Some(1)),
        ("5m", Some(300)),
        ("5 min", Some(300)),
        ("1 minute", Some(60)),
        ("2h", Some(7_200)),
        ("1 hr", Some(3_600)),
        ("1h 30m", Some(5_400)),
        ("1h, 30m", Some(5_400)),
        ("1h, 30m, 15s", Some(5_415)),
        ("1h, 30m, 45m", Some(5_400)),
        ("1h, 2d", Some(3_600)),
        ("1h 30m, 2h", Some(5_400)),
        ("1h30m", Some(5_400)),
        ("1h2m3s", Some(3_723)),
        ("2 hours, 15 minutes, and 10 seconds", Some(8_110)),
        ("1 hour and 0 minutes", Some(3_600)),
        ("Please WAIT 12 mins before trying again.", Some(720)),
        ("Try again in 4m.", Some(240)),
        ("Try again after 90 secs.", Some(90)),
        ("Paused for 3 minutes.", Some(180)),
        ("Retry in 7 minutes.", Some(420)),
        ("10m.", Some(600)),
        ("10m)", Some(600)),
        ("10m—", Some(600)),
        ("Rate limited. 5m", Some(300)),
        // Comma-separated non-descending clauses stop cleanly before the comma.
        ("retry in 5m, 15m rolling window", Some(300)),
        ("wait 15m, 2h window", Some(900)),
        ("for 1d window, wait 15 minutes", Some(900)),
        ("for 1d, 2d, wait 15 minutes", Some(900)),
        // Cue preference over earlier unpreferred duration.
        ("Limit of 3/1h exceeded; wait 20 minutes", Some(1_200)),
        ("10m window hit; in 2m you can retry", Some(120)),
        // `retry in` preferred over earlier weaker cue.
        ("Rate limit reached for 10m, retry in 3m", Some(180)),
        ("wait 5m, retry in 15m", Some(900)),
        ("3 requests in 1h; retry in 5m", Some(300)),
        // Clamp to 24 hours (86_400 s).
        ("wait 24 hours", Some(86_400)),
        ("wait 25 hours", Some(86_400)),
        ("wait 1 day", Some(86_400)),
        ("wait 3 days", Some(86_400)),
        ("wait 1 week", Some(86_400)),
        ("wait 999999999999999999999999999 hours", Some(86_400)),
        // Zero rejected (and next valid duration still found).
        ("wait 0s", None),
        ("wait 0 minutes", None),
        ("wait 0h 0m 0s", None),
        ("wait 000000000000000000000s", None),
        ("wait 0s, retry in 5m", Some(300)),
        // Duplicate units rejected as a whole compound.
        ("1h 2h", None),
        ("wait 1h 2h", None),
        ("wait 5m 10min", None),
        ("1h and 2h", None),
        ("1h, and 2h", None),
        ("1h, 30m and 45m", None),
        ("wait 1 hour and 2 hours", None),
        ("wait 1h 2m 3h", None),
        ("wait 1h 999999999999999999999999h", None),
        // Non-duration / disqualifying prefixes rejected.
        ("no duration here", None),
        ("wait -5m", None),
        ("wait 2.5s", None),
        (".5m", None),
        ("wait .5m", None),
        ("v2m", None),
        ("10ms", None),
        ("10mo", None),
        ("10mé", None),
        ("10m_ago", None),
        ("at 12:30", None),
        // Non-ASCII UTF-8 bytes handled cleanly.
        ("⏳ wait 4m — merci", Some(240)),
    ];

    for &(input, expected_secs) in cases {
        assert_eq!(
            parse_human_duration(input),
            expected_secs.map(Duration::from_secs),
            "input={input:?}"
        );
    }

    // Large adversarial input finishes swiftly (strictly linear, no backtracking).
    let mut big = "1h 2h; ".repeat(20_000);
    big.push_str("retry in 42s");
    assert_eq!(parse_human_duration(&big), Some(Duration::from_secs(42)));
    let mut big_comma = "1h, 2h; ".repeat(20_000);
    big_comma.push_str("retry in 42s");
    assert_eq!(
        parse_human_duration(&big_comma),
        Some(Duration::from_secs(42))
    );
}
