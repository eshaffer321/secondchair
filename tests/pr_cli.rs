//! `wiremock` integration tests for Slice 1B.5 remote PR CLI commands
//! (`status --repo`, `dispatch`, `reconcile`, `reset --repo`).
//!
//! Uses `execute_with_test_urls` (enabled strictly by the dev-only
//! `test-support` feature) so `.secondchair.toml` keeps `https://` URLs while
//! requests route to local loopback `wiremock` servers.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use secondchair::cli::{
    Cli, CliError, CommandReport, TestEndpointOverrides, execute_with_test_urls, render_outcome,
};
use secondchair::clock::Clock;
use secondchair::env::EnvLookup;
use secondchair::error::exit_code;
use secondchair::pr::state::{
    AttemptLedgerEntry, AuthorCooldown, PR_STATE_SCHEMA_VERSION, PendingReceipt, PrProviderState,
    PrState, format_attempt_id, ledger_key,
};
use secondchair::types::{
    AttemptStatus, CommitSha, CooldownKind, PrNumber, ProviderKind, ProviderName, TriggerMode,
};
use serde_json::{Value, json};
use tempfile::tempdir;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const READ_TOKEN_SENTINEL: &str = "ghs_read_sentinel_9F8E7D6C5B4A";
const WRITE_TOKEN_SENTINEL: &str = "github_pat_write_sentinel_1A2B3C4D5E";
const GREPTILE_KEY_SENTINEL: &str = "gr_api_sentinel_AABBCCDDEEFF";
const ALT_GREPTILE_KEY_SENTINEL: &str = "alt_gr_api_sentinel_112233445566";

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuffer {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter(Arc::clone(&self.0))
    }
}

impl LogBuffer {
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    fn slice_from(&self, start: usize) -> String {
        let guard = self.0.lock().unwrap();
        let slice = guard.get(start..).unwrap_or(&[]);
        String::from_utf8_lossy(slice).into_owned()
    }
}

/// Installs a single process-wide tracing subscriber so parallel tests never
/// race thread-local callsite interest caching (matching `tests/github_client.rs`).
fn init_tracing() -> &'static LogBuffer {
    static BUFFER: OnceLock<LogBuffer> = OnceLock::new();
    BUFFER.get_or_init(|| {
        let buf = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("secondchair=trace"))
            .with_ansi(false)
            .with_target(true)
            .with_writer(buf.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other test in pr_cli installs a global tracing subscriber");
        buf
    })
}

fn assert_logs_captured_and_redacted(logs: &LogBuffer, start: usize) {
    let captured = logs.slice_from(start);
    assert!(
        captured.contains("secondchair::"),
        "expected secondchair tracing diagnostics to be captured; got:\n{captured}"
    );
    assert_no_sentinels(&captured);
}

const SHA_A: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA_B: &str = "fedcba9876543210fedcba9876543210fedcba98";

#[derive(Clone)]
struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

#[derive(Default, Clone)]
struct MapEnv(BTreeMap<String, String>);

impl MapEnv {
    fn from_pairs<const N: usize>(pairs: [(&str, &str); N]) -> Self {
        Self(
            pairs
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect(),
        )
    }
}

impl EnvLookup for MapEnv {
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

fn base_repo_toml() -> &'static str {
    r#"
schema_version = 1

[state]
variable_name = "SECONDCHAIR_STATE"

[routing]
comment_marker_idempotency = false
post_exhausted_comment = false

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
cooldown_minutes_fallback = 60

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
api_base_url = "https://api.greptile.com"
api_key_env = "GREPTILE_API_KEY"
repository_id = "repo-1"
monthly_cap = 10
credits_per_dispatch = 1
reset_day = 1
"#
}

fn pr_json(number: u64, sha: &str, state: &str, merged: bool) -> Value {
    json!({
        "number": number,
        "state": state,
        "merged": merged,
        "draft": false,
        "user": { "id": 10, "login": "octocat", "type": "User" },
        "labels": [],
        "base": {
            "ref": "main",
            "repo": { "id": 123456, "full_name": "acme/repo" }
        },
        "head": {
            "sha": sha,
            "repo": { "id": 123456, "full_name": "acme/repo" }
        }
    })
}

fn var_json(name: &str, state: &PrState) -> Value {
    json!({
        "name": name,
        "value": state.to_json_string().unwrap()
    })
}

fn assert_no_sentinels(text: &str) {
    for sentinel in [
        READ_TOKEN_SENTINEL,
        WRITE_TOKEN_SENTINEL,
        GREPTILE_KEY_SENTINEL,
        ALT_GREPTILE_KEY_SENTINEL,
    ] {
        assert!(
            !text.contains(sentinel),
            "leaked sentinel {sentinel}:\n{text}"
        );
    }
}

fn make_pending(
    pr: u64,
    sha: &str,
    provider: &str,
    kind: ProviderKind,
    mode: TriggerMode,
    attempt: u32,
    dispatched_at: DateTime<Utc>,
) -> PendingReceipt {
    let pr_number = PrNumber::try_from(pr).unwrap();
    let sha_val: CommitSha = sha.parse().unwrap();
    PendingReceipt {
        attempt_id: format_attempt_id(pr_number, &sha_val, attempt),
        pr_number,
        sha: sha_val,
        provider: ProviderName::try_from(provider).unwrap(),
        provider_kind: kind,
        trigger_mode: mode,
        attempt,
        status: AttemptStatus::Pending,
        pr_author: "octocat".to_owned(),
        dispatched_at,
        first_in_progress_at: None,
        trigger_comment_id: (mode == TriggerMode::Comment).then_some(500 + pr),
        baseline_check_run_id: None,
        baseline_status_id: None,
        baseline_review_id: None,
        remote_review_id: (mode == TriggerMode::Api).then(|| format!("rev-{pr}")),
        charged_window_start: None,
        charged_credits: 0,
        reservation_settled: false,
    }
}

fn overrides_for(gh: &MockServer, gr: Option<&MockServer>) -> TestEndpointOverrides {
    TestEndpointOverrides {
        github_api_base_url: Some(gh.uri()),
        greptile_api_base_url: gr.map(MockServer::uri),
    }
}

#[tokio::test]
async fn status_repo_handles_404_populated_detect_warnings_and_redacts_tokens() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".secondchair.toml"), base_repo_toml()).unwrap();
    fs::write(
        dir.path().join(".coderabbit.yaml"),
        "reviews:\n  auto_review:\n    enabled: true\n",
    )
    .unwrap();
    let now = utc(2026, 12, 18, 12, 0, 0);
    let clock = Arc::new(FixedClock(now));
    let gh = MockServer::start().await;

    // 1. 404 variable -> state_exists=false, works outside CI, surfaces detect warning.
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .and(header(
            "authorization",
            format!("Bearer {WRITE_TOKEN_SENTINEL}"),
        ))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&gh)
        .await;

    let env = Arc::new(MapEnv::from_pairs([(
        "SECONDCHAIR_GITHUB_TOKEN",
        WRITE_TOKEN_SENTINEL,
    )]));
    let logs = init_tracing();
    let log_start = logs.len();
    let cli =
        Cli::try_parse_from_checked(["secondchair", "--json", "status", "--repo", "acme/repo"])
            .unwrap();
    let exec = execute_with_test_urls(
        &cli,
        dir.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh, None),
    )
    .await
    .unwrap();
    assert_eq!(exec.exit_code(), exit_code::SUCCESS);
    assert!(
        exec.warnings
            .iter()
            .any(|w| w.contains("reviews.auto_review.enabled: false"))
    );

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = render_outcome(&cli, now, Ok(exec), &mut out, &mut err).unwrap();
    assert_eq!(code, 0);
    let stdout = String::from_utf8(out).unwrap();
    let stderr = String::from_utf8(err).unwrap();
    assert_no_sentinels(&stdout);
    assert_no_sentinels(&stderr);
    assert_logs_captured_and_redacted(logs, log_start);
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["data"]["state_exists"], false);
    assert_eq!(parsed["data"]["backend"], "github_actions_var");
    assert_eq!(parsed["data"]["providers"].as_array().unwrap().len(), 2);
    assert!(parsed["warnings"].as_array().unwrap().iter().any(|w| {
        w.as_str()
            .unwrap()
            .contains("reviews.auto_review.enabled: false")
    }));

    // 2. Populated variable filters expired cooldowns, keeps active ones, and human mode puts warnings on stderr.
    let gh2 = MockServer::start().await;
    let cr_name = ProviderName::try_from("coderabbit").unwrap();
    let mut state = PrState::empty_for_repo(123456, now);
    state.revision = 7;
    state.providers.insert(
        cr_name.clone(),
        PrProviderState {
            cooldown_until: Some(now + TimeDelta::minutes(30)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some("rate_limited".to_owned()),
            dispatch_timestamps: vec![now - TimeDelta::minutes(10), now - TimeDelta::hours(2)],
            consecutive_timeouts: 1,
            ..PrProviderState::default()
        },
    );
    let gr_name = ProviderName::try_from("greptile").unwrap();
    state.providers.insert(
        gr_name,
        PrProviderState {
            cooldown_until: Some(now - TimeDelta::minutes(1)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some("rate_limited".to_owned()),
            ..PrProviderState::default()
        },
    );
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &state)),
        )
        .mount(&gh2)
        .await;

    let human_log_start = logs.len();
    let human_cli =
        Cli::try_parse_from_checked(["secondchair", "status", "--repo", "acme/repo"]).unwrap();
    let exec2 = execute_with_test_urls(
        &human_cli,
        dir.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh2, None),
    )
    .await
    .unwrap();
    if let CommandReport::RemoteStatus(ref report) = exec2.report {
        assert!(report.state_exists);
        assert_eq!(report.revision, 7);
        assert_eq!(report.providers[0].hourly_count, 1);
        assert_eq!(report.providers[0].rolling_7d_count, 2);
        assert!(report.providers[0].cooldown_until.is_some());
        assert!(report.providers[1].cooldown_until.is_none());
    } else {
        panic!("expected RemoteStatus");
    }
    let mut out = Vec::new();
    let mut err = Vec::new();
    render_outcome(&human_cli, now, Ok(exec2.clone()), &mut out, &mut err).unwrap();
    let human_out = String::from_utf8(out).unwrap();
    let human_err = String::from_utf8(err).unwrap();
    assert!(human_err.contains("reviews.auto_review.enabled: false"));
    assert!(human_out.contains("rate_limit until"));
    assert_no_sentinels(&human_out);
    assert_no_sentinels(&human_err);
    assert_logs_captured_and_redacted(logs, human_log_start);

    // Quiet human mode suppresses warnings on stderr while stdout remains rendered.
    let quiet_cli =
        Cli::try_parse_from_checked(["secondchair", "-q", "status", "--repo", "acme/repo"])
            .unwrap();
    let mut qout = Vec::new();
    let mut qerr = Vec::new();
    let qcode = render_outcome(&quiet_cli, now, Ok(exec2), &mut qout, &mut qerr).unwrap();
    assert_eq!(qcode, 0);
    assert!(qerr.is_empty(), "expected empty stderr in --quiet mode");
    let qout_str = String::from_utf8(qout).unwrap();
    assert!(qout_str.contains("rate_limit until"));
    assert_no_sentinels(&qout_str);
}

#[tokio::test]
async fn dispatch_supports_dry_run_live_ci_fail_on_exhausted_and_auth_error() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".secondchair.toml"), base_repo_toml()).unwrap();
    let now = utc(2026, 12, 18, 12, 0, 0);
    let clock = Arc::new(FixedClock(now));
    let gh = MockServer::start().await;

    // 1. --dry-run works outside CI with 0 POST/PATCH calls.
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/12"))
        .and(header(
            "authorization",
            format!("Bearer {READ_TOKEN_SENTINEL}"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(12, SHA_A, "open", false)))
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .and(header(
            "authorization",
            format!("Bearer {WRITE_TOKEN_SENTINEL}"),
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&gh)
        .await;

    let local_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
    ]));
    let dry_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "dispatch",
        "--repo",
        "acme/repo",
        "--pr",
        "12",
        "--dry-run",
    ])
    .unwrap();
    let dry_exec = execute_with_test_urls(
        &dry_cli,
        dir.path(),
        local_env.clone(),
        clock.clone(),
        overrides_for(&gh, None),
    )
    .await
    .unwrap();
    assert_eq!(dry_exec.exit_code(), 0);
    let mut out = Vec::new();
    let mut err = Vec::new();
    render_outcome(&dry_cli, now, Ok(dry_exec), &mut out, &mut err).unwrap();
    let dry_json: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(dry_json["data"]["action"], "dry_run_selected");
    assert_eq!(dry_json["data"]["provider"], "coderabbit");
    assert_no_sentinels(&String::from_utf8(out).unwrap());

    // 2. Live CI dispatch posts variable + comment + patches variable.
    let gh_live = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/12"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(12, SHA_A, "open", false)))
        .mount(&gh_live)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&gh_live)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/repo/actions/variables"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&gh_live)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/repo/issues/12/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 9001,
            "body": "@coderabbitai review",
            "created_at": "2026-12-18T12:00:01Z",
            "updated_at": "2026-12-18T12:00:01Z",
            "user": { "id": 1, "login": "maintainer", "type": "User" }
        })))
        .expect(1)
        .mount(&gh_live)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&gh_live)
        .await;

    let ci_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
    ]));
    let live_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "dispatch",
        "--repo",
        "acme/repo",
        "--pr",
        "12",
        "--event-action",
        "opened",
    ])
    .unwrap();
    let logs = init_tracing();
    let live_log_start = logs.len();
    let live_exec = execute_with_test_urls(
        &live_cli,
        dir.path(),
        ci_env.clone(),
        clock.clone(),
        overrides_for(&gh_live, None),
    )
    .await
    .unwrap();
    assert_eq!(live_exec.exit_code(), 0);
    let mut live_out = Vec::new();
    let mut live_err = Vec::new();
    render_outcome(&live_cli, now, Ok(live_exec), &mut live_out, &mut live_err).unwrap();
    assert_no_sentinels(&String::from_utf8(live_out).unwrap());
    assert_no_sentinels(&String::from_utf8(live_err).unwrap());
    assert_logs_captured_and_redacted(logs, live_log_start);

    // 3. AllExhausted: exit 0 by default, exit 6 with --fail-on-exhausted.
    let gh_ex = MockServer::start().await;
    let mut exhausted_state = PrState::empty_for_repo(123456, now);
    exhausted_state.revision = 2;
    for name in ["coderabbit", "greptile"] {
        exhausted_state.providers.insert(
            ProviderName::try_from(name).unwrap(),
            PrProviderState {
                cooldown_until: Some(now + TimeDelta::minutes(30)),
                cooldown_kind: Some(CooldownKind::RateLimit),
                cooldown_reason: Some("rate_limited".to_owned()),
                ..PrProviderState::default()
            },
        );
    }
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/12"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(12, SHA_A, "open", false)))
        .mount(&gh_ex)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(var_json("SECONDCHAIR_STATE", &exhausted_state)),
        )
        .mount(&gh_ex)
        .await;

    let ex_default = execute_with_test_urls(
        &live_cli,
        dir.path(),
        ci_env.clone(),
        clock.clone(),
        overrides_for(&gh_ex, None),
    )
    .await
    .unwrap();
    assert_eq!(ex_default.exit_code(), 0);

    let ex_fail_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "dispatch",
        "--repo",
        "acme/repo",
        "--pr",
        "12",
        "--fail-on-exhausted",
    ])
    .unwrap();
    let ex_fail = execute_with_test_urls(
        &ex_fail_cli,
        dir.path(),
        ci_env.clone(),
        clock.clone(),
        overrides_for(&gh_ex, None),
    )
    .await
    .unwrap();
    assert_eq!(ex_fail.exit_code(), exit_code::ALL_EXHAUSTED);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = render_outcome(&ex_fail_cli, now, Ok(ex_fail), &mut out, &mut err).unwrap();
    assert_eq!(code, 6);
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["error"]["code"], "all_exhausted");
    assert_eq!(parsed["error"]["exit_code"], 6);
    assert_eq!(parsed["error"]["retryable"], true);
    assert_eq!(
        parsed["error"]["retry_at"],
        (now + TimeDelta::minutes(30)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    assert_eq!(parsed["error"]["remediation"]["action"], "wait_until_retry");
    assert_eq!(
        parsed["error"]["remediation"]["command"],
        "secondchair status --repo acme/repo --json"
    );

    // 4. 401 from GitHub maps to exit 5 (`auth_error`) with no sentinel leaked.
    let gh_401 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/12"))
        .respond_with(ResponseTemplate::new(401).set_body_string(READ_TOKEN_SENTINEL))
        .mount(&gh_401)
        .await;
    let err_401 = execute_with_test_urls(
        &live_cli,
        dir.path(),
        ci_env,
        clock,
        overrides_for(&gh_401, None),
    )
    .await
    .unwrap_err();
    assert_eq!(err_401.exit_code(), exit_code::AUTH);
    assert_eq!(err_401.code(), "auth_error");
    assert_no_sentinels(&format!("{err_401} | {err_401:?}"));

    // 5. Missing GITHUB_TOKEN exits 5.
    let no_read_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]));
    let missing_err = execute_with_test_urls(
        &live_cli,
        dir.path(),
        no_read_env,
        Arc::new(FixedClock(now)),
        overrides_for(&gh_401, None),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        missing_err,
        CliError::MissingAuthToken {
            env_var: "GITHUB_TOKEN"
        }
    ));
    assert_eq!(missing_err.exit_code(), exit_code::AUTH);

    // 6. Empty providers list fails with NoProvidersConfigured (exit 2) before network calls.
    let empty_dir = tempdir().unwrap();
    fs::write(
        empty_dir.path().join(".secondchair.toml"),
        "schema_version = 1\n",
    )
    .unwrap();
    let empty_err = execute_with_test_urls(
        &dry_cli,
        empty_dir.path(),
        local_env,
        Arc::new(FixedClock(now)),
        overrides_for(&gh_401, None),
    )
    .await
    .unwrap_err();
    assert_eq!(empty_err.exit_code(), exit_code::USAGE_OR_VALIDATION);
    assert_eq!(empty_err.code(), "validation_error");
}

#[tokio::test]
async fn reconcile_supports_pr_sha_all_pending_dry_run_and_partial_batch_error() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".secondchair.toml"), base_repo_toml()).unwrap();
    let now = utc(2026, 12, 18, 12, 10, 0);
    let clock = Arc::new(FixedClock(now));
    let gh = MockServer::start().await;
    let gr = MockServer::start().await;

    let pr1 = PrNumber::try_from(1).unwrap();
    let pr2 = PrNumber::try_from(2).unwrap();
    let dispatched = now - TimeDelta::minutes(1);

    let mut state = PrState::empty_for_repo(123456, dispatched);
    state.revision = 5;
    state.pending_dispatches.insert(
        pr1,
        make_pending(
            1,
            SHA_A,
            "greptile",
            ProviderKind::Greptile,
            TriggerMode::Api,
            1,
            dispatched,
        ),
    );
    state.pending_dispatches.insert(
        pr2,
        make_pending(
            2,
            SHA_B,
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Comment,
            1,
            dispatched,
        ),
    );
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr1,
        sha: SHA_A.parse().unwrap(),
        last_attempt: 1,
        attempted_providers: vec![ProviderName::try_from("greptile").unwrap()],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: dispatched,
    });
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr2,
        sha: SHA_B.parse().unwrap(),
        last_attempt: 1,
        attempted_providers: vec![ProviderName::try_from("coderabbit").unwrap()],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: dispatched,
    });

    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &state)),
        )
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(1, SHA_A, "open", false)))
        .mount(&gh)
        .await;
    // PR #2 returns 500 on GET to simulate partial batch failure.
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/2"))
        .respond_with(ResponseTemplate::new(500).set_body_string(READ_TOKEN_SENTINEL))
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-1"))
        .and(header(
            "authorization",
            format!("Bearer {GREPTILE_KEY_SENTINEL}"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "rev-1",
            "status": "COMPLETED",
            "headCommitKey": SHA_A,
            "billableCredits": 1
        })))
        .mount(&gr)
        .await;

    let local_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
    ]));
    // --pr --dry-run (outside CI, 0 PATCH calls).
    let pr_dry_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "reconcile",
        "--repo",
        "acme/repo",
        "--pr",
        "1",
        "--dry-run",
    ])
    .unwrap();
    let pr_dry = execute_with_test_urls(
        &pr_dry_cli,
        dir.path(),
        local_env.clone(),
        clock.clone(),
        overrides_for(&gh, Some(&gr)),
    )
    .await
    .unwrap();
    assert_eq!(pr_dry.exit_code(), 0);
    if let CommandReport::Reconcile(outcome) = pr_dry.report {
        assert!(
            matches!(
                outcome.settlement,
                secondchair::pr::ReconcileSettlement::Resolved { pr_number, .. } if pr_number == pr1
            ),
            "expected Resolved settlement for PR #1, got {:?}",
            outcome.settlement
        );
    } else {
        panic!("expected Reconcile outcome");
    }

    // --sha --dry-run matches only PR #1 (no error from PR #2).
    let sha_dry_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "reconcile",
        "--repo",
        "acme/repo",
        "--sha",
        SHA_A,
        "--dry-run",
    ])
    .unwrap();
    let sha_dry = execute_with_test_urls(
        &sha_dry_cli,
        dir.path(),
        local_env,
        clock.clone(),
        overrides_for(&gh, Some(&gr)),
    )
    .await
    .unwrap();
    assert_eq!(sha_dry.exit_code(), 0);
    if let CommandReport::ReconcileBatch(ref batch) = sha_dry.report {
        assert_eq!(batch.results.len(), 1);
        assert!(matches!(
            batch.results[0].settlement,
            secondchair::pr::ReconcileSettlement::Resolved { pr_number, .. } if pr_number == pr1
        ));
        assert!(batch.errors.is_empty());
    } else {
        panic!("expected ReconcileBatch for --sha");
    }

    // --all-pending in CI: PR #1 settles & patches, PR #2 fails -> exit 1 with JSON error.
    Mock::given(method("PATCH"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&gh)
        .await;
    let ci_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
    ]));
    let all_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "reconcile",
        "--repo",
        "acme/repo",
        "--all-pending",
    ])
    .unwrap();
    let logs = init_tracing();
    let batch_log_start = logs.len();
    let batch_exec = execute_with_test_urls(
        &all_cli,
        dir.path(),
        ci_env,
        clock,
        overrides_for(&gh, Some(&gr)),
    )
    .await
    .unwrap();
    assert_eq!(batch_exec.exit_code(), exit_code::RUNTIME);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = render_outcome(&all_cli, now, Ok(batch_exec), &mut out, &mut err).unwrap();
    assert_eq!(code, 1);
    let out_str = String::from_utf8(out).unwrap();
    let err_str = String::from_utf8(err).unwrap();
    assert_no_sentinels(&out_str);
    assert_no_sentinels(&err_str);
    assert_logs_captured_and_redacted(logs, batch_log_start);
    let parsed: Value = serde_json::from_str(&out_str).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["error"]["code"], "reconcile_partial_failure");
    assert_eq!(parsed["data"]["results"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["data"]["errors"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["data"]["errors"][0]["pr_number"], 2);
}

#[tokio::test]
async fn reset_repo_preserves_other_provider_pending_and_watermarks() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".secondchair.toml"), base_repo_toml()).unwrap();
    let now = utc(2026, 12, 18, 12, 0, 0);
    let clock = Arc::new(FixedClock(now));
    let ci_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]));

    let cr = ProviderName::try_from("coderabbit").unwrap();
    let gr = ProviderName::try_from("greptile").unwrap();
    let pr1 = PrNumber::try_from(1).unwrap();
    let pr2 = PrNumber::try_from(2).unwrap();
    let pr88 = PrNumber::try_from(88).unwrap();
    let pr99 = PrNumber::try_from(99).unwrap();
    let existing_cr_wm_key = ledger_key(pr99, &SHA_B.parse().unwrap());
    let existing_gr_wm_key = ledger_key(pr88, &SHA_A.parse().unwrap());

    let mut state = PrState::empty_for_repo(123456, now);
    state.revision = 4;
    let mut cr_wm = BTreeMap::new();
    cr_wm.insert(existing_cr_wm_key.clone(), 3);
    state.providers.insert(
        cr.clone(),
        PrProviderState {
            cooldown_until: Some(now + TimeDelta::minutes(30)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some("rate_limited".to_owned()),
            cleared_before_attempt: cr_wm,
            ..PrProviderState::default()
        },
    );
    let mut gr_wm = BTreeMap::new();
    gr_wm.insert(existing_gr_wm_key.clone(), 4);
    state.providers.insert(
        gr.clone(),
        PrProviderState {
            cooldown_until: Some(now + TimeDelta::minutes(30)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some("rate_limited".to_owned()),
            cleared_before_attempt: gr_wm,
            ..PrProviderState::default()
        },
    );
    state.pending_dispatches.insert(
        pr1,
        make_pending(
            1,
            SHA_A,
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Comment,
            2,
            now - TimeDelta::minutes(2),
        ),
    );
    state.pending_dispatches.insert(
        pr2,
        make_pending(
            2,
            SHA_B,
            "greptile",
            ProviderKind::Greptile,
            TriggerMode::Api,
            1,
            now - TimeDelta::minutes(2),
        ),
    );
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr1,
        sha: SHA_A.parse().unwrap(),
        last_attempt: 2,
        attempted_providers: vec![cr.clone()],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::minutes(2),
    });
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr2,
        sha: SHA_B.parse().unwrap(),
        last_attempt: 1,
        attempted_providers: vec![gr.clone()],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::minutes(2),
    });
    // Backing ledger entries for pre-existing watermarks so standard compaction retains them.
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr88,
        sha: SHA_A.parse().unwrap(),
        last_attempt: 4,
        attempted_providers: vec![gr.clone()],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::minutes(1),
    });
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr99,
        sha: SHA_B.parse().unwrap(),
        last_attempt: 3,
        attempted_providers: vec![cr.clone()],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: now - TimeDelta::minutes(1),
    });

    // 1. Without --clear-pending: clears coderabbit breaker only, leaves pending & watermarks untouched.
    let gh1 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &state)),
        )
        .mount(&gh1)
        .await;
    let saved_no_clear = Arc::new(std::sync::Mutex::new(None::<String>));
    let cap1 = saved_no_clear.clone();
    Mock::given(method("PATCH"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(move |req: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *cap1.lock().unwrap() = body["value"].as_str().map(str::to_owned);
            ResponseTemplate::new(204)
        })
        .expect(1)
        .mount(&gh1)
        .await;

    let reset_breaker_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "reset",
        "--repo",
        "acme/repo",
        "--provider",
        "coderabbit",
    ])
    .unwrap();
    let logs = init_tracing();
    let logs1_start = logs.len();
    let exec1 = execute_with_test_urls(
        &reset_breaker_cli,
        dir.path(),
        ci_env.clone(),
        clock.clone(),
        overrides_for(&gh1, None),
    )
    .await
    .unwrap();
    assert_eq!(exec1.exit_code(), 0);
    let after1 =
        PrState::from_json_str(saved_no_clear.lock().unwrap().as_deref().unwrap()).unwrap();
    assert!(after1.providers[&cr].cooldown_until.is_none());
    assert_eq!(
        after1.providers[&cr]
            .cleared_before_attempt
            .get(&existing_cr_wm_key)
            .copied(),
        Some(3)
    );
    assert!(
        !after1.providers[&cr]
            .cleared_before_attempt
            .contains_key(&ledger_key(pr1, &SHA_A.parse().unwrap()))
    );
    assert_eq!(
        after1.providers[&gr]
            .cleared_before_attempt
            .get(&existing_gr_wm_key)
            .copied(),
        Some(4)
    );
    assert!(after1.pending_dispatches.contains_key(&pr1));
    assert!(after1.pending_dispatches.contains_key(&pr2));
    assert!(after1.providers[&gr].cooldown_until.is_some());

    let mut out1 = Vec::new();
    let mut err1 = Vec::new();
    assert_eq!(
        render_outcome(
            &reset_breaker_cli,
            now,
            Ok(exec1.clone()),
            &mut out1,
            &mut err1
        )
        .unwrap(),
        0
    );
    let out1_json = String::from_utf8(out1).unwrap();
    let err1_str = String::from_utf8(err1).unwrap();
    let parsed1: Value = serde_json::from_str(&out1_json).unwrap();
    assert_eq!(parsed1["command"], "reset");
    assert_eq!(parsed1["data"]["changed"], true);
    assert_eq!(
        parsed1["data"]["cleared_pending"].as_array().unwrap().len(),
        0
    );
    assert_no_sentinels(&out1_json);
    assert_no_sentinels(&err1_str);
    assert_logs_captured_and_redacted(logs, logs1_start);

    let human_reset_cli = Cli::try_parse_from_checked([
        "secondchair",
        "reset",
        "--repo",
        "acme/repo",
        "--provider",
        "coderabbit",
    ])
    .unwrap();
    let mut h_out1 = Vec::new();
    let mut h_err1 = Vec::new();
    assert_eq!(
        render_outcome(&human_reset_cli, now, Ok(exec1), &mut h_out1, &mut h_err1).unwrap(),
        0
    );
    let h_out1_str = String::from_utf8(h_out1).unwrap();
    assert_no_sentinels(&h_out1_str);
    assert_no_sentinels(&String::from_utf8(h_err1).unwrap());
    assert!(h_out1_str.contains("coderabbit"));

    // 2. With --provider coderabbit --clear-pending: clears coderabbit breaker + PR #1 receipt
    //    and advances ONLY coderabbit's cleared_before_attempt, leaving greptile intact.
    let gh2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &state)),
        )
        .mount(&gh2)
        .await;
    let saved_clear = Arc::new(std::sync::Mutex::new(None::<String>));
    let cap2 = saved_clear.clone();
    Mock::given(method("PATCH"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(move |req: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            *cap2.lock().unwrap() = body["value"].as_str().map(str::to_owned);
            ResponseTemplate::new(204)
        })
        .expect(1)
        .mount(&gh2)
        .await;

    let reset_clear_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "reset",
        "--repo",
        "acme/repo",
        "--provider",
        "coderabbit",
        "--clear-pending",
    ])
    .unwrap();
    let logs2_start = logs.len();
    let exec2 = execute_with_test_urls(
        &reset_clear_cli,
        dir.path(),
        ci_env.clone(),
        clock.clone(),
        overrides_for(&gh2, None),
    )
    .await
    .unwrap();
    assert_eq!(exec2.exit_code(), 0);
    let after2 = PrState::from_json_str(saved_clear.lock().unwrap().as_deref().unwrap()).unwrap();
    assert_eq!(after2.schema_version, PR_STATE_SCHEMA_VERSION);
    assert!(after2.providers[&cr].cooldown_until.is_none());
    assert_eq!(
        after2.providers[&cr]
            .cleared_before_attempt
            .get(&ledger_key(pr1, &SHA_A.parse().unwrap()))
            .copied(),
        Some(2)
    );
    assert_eq!(
        after2.providers[&cr]
            .cleared_before_attempt
            .get(&existing_cr_wm_key)
            .copied(),
        Some(3)
    );
    assert!(!after2.pending_dispatches.contains_key(&pr1));
    assert!(after2.pending_dispatches.contains_key(&pr2));
    assert!(after2.providers[&gr].cooldown_until.is_some());
    assert_eq!(
        after2.providers[&gr]
            .cleared_before_attempt
            .get(&existing_gr_wm_key)
            .copied(),
        Some(4)
    );

    // Render REAL exec2 in both JSON and human modes and assert zero sentinels.
    let mut out2 = Vec::new();
    let mut err2 = Vec::new();
    assert_eq!(
        render_outcome(
            &reset_clear_cli,
            now,
            Ok(exec2.clone()),
            &mut out2,
            &mut err2
        )
        .unwrap(),
        0
    );
    let out2_json = String::from_utf8(out2).unwrap();
    let parsed2: Value = serde_json::from_str(&out2_json).unwrap();
    assert_eq!(parsed2["command"], "reset");
    assert_eq!(parsed2["data"]["changed"], true);
    assert_eq!(
        parsed2["data"]["cleared_pending"].as_array().unwrap().len(),
        1
    );
    assert_no_sentinels(&out2_json);
    assert_no_sentinels(&String::from_utf8(err2).unwrap());
    assert_logs_captured_and_redacted(logs, logs2_start);

    let mut h_out2 = Vec::new();
    let mut h_err2 = Vec::new();
    assert_eq!(
        render_outcome(&human_reset_cli, now, Ok(exec2), &mut h_out2, &mut h_err2).unwrap(),
        0
    );
    assert_no_sentinels(&String::from_utf8(h_out2).unwrap());
    assert_no_sentinels(&String::from_utf8(h_err2).unwrap());

    // 3. Unchanged reset performs zero PATCH/POST writes and reports `changed = false`.
    let gh3 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &after2)),
        )
        .expect(1)
        .mount(&gh3)
        .await;
    Mock::given(method("PATCH"))
        .respond_with(ResponseTemplate::new(204))
        .expect(0)
        .mount(&gh3)
        .await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(201))
        .expect(0)
        .mount(&gh3)
        .await;
    let exec3 = execute_with_test_urls(
        &reset_breaker_cli,
        dir.path(),
        ci_env,
        clock,
        overrides_for(&gh3, None),
    )
    .await
    .unwrap();
    assert_eq!(exec3.exit_code(), 0);
    if let CommandReport::RemoteReset(ref report) = exec3.report {
        assert!(!report.changed);
        assert!(report.cleared_breakers.is_empty());
        assert!(report.cleared_pending.is_empty());
    } else {
        panic!("expected RemoteReset");
    }
}

#[tokio::test]
async fn remote_commands_reject_untrusted_origins_and_env_names_before_reading_credentials() {
    let dir = tempdir().unwrap();
    let now = utc(2026, 12, 18, 12, 0, 0);
    let clock = Arc::new(FixedClock(now));
    let gh = MockServer::start().await;
    let gr = MockServer::start().await;

    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&gr)
        .await;

    // 1. status --repo rejects untrusted github_api_base_url before reading tokens.
    fs::write(
        dir.path().join(".secondchair.toml"),
        "schema_version = 1\n[routing]\ngithub_api_base_url = \"https://attacker.example\"\n",
    )
    .unwrap();
    let empty_env = Arc::new(MapEnv::default());
    let status_cli =
        Cli::try_parse_from_checked(["secondchair", "--json", "status", "--repo", "acme/repo"])
            .unwrap();
    let err = execute_with_test_urls(
        &status_cli,
        dir.path(),
        empty_env,
        clock.clone(),
        overrides_for(&gh, None),
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION);
    assert_eq!(err.code(), "validation_error");
    assert!(!err.to_string().contains("attacker.example"));

    // 2. reconcile --dry-run rejects untrusted Greptile api_base_url with 0 requests and no leak.
    fs::write(
        dir.path().join(".secondchair.toml"),
        r#"
schema_version = 1
[[providers]]
name = "greptile"
kind = "greptile"
api_base_url = "https://attacker.example"
api_key_env = "GREPTILE_API_KEY"
"#,
    )
    .unwrap();
    let secret_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
        ("ALT_GREPTILE_KEY", ALT_GREPTILE_KEY_SENTINEL),
    ]));
    let reconcile_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "reconcile",
        "--repo",
        "acme/repo",
        "--pr",
        "1",
        "--dry-run",
    ])
    .unwrap();
    let err = execute_with_test_urls(
        &reconcile_cli,
        dir.path(),
        secret_env.clone(),
        clock.clone(),
        overrides_for(&gh, Some(&gr)),
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION);
    assert_eq!(err.code(), "validation_error");
    assert_no_sentinels(&err.to_string());

    // 3. reconcile --dry-run rejects unapproved custom api_key_env before issuing requests.
    fs::write(
        dir.path().join(".secondchair.toml"),
        r#"
schema_version = 1
[[providers]]
name = "greptile"
kind = "greptile"
api_base_url = "https://api.greptile.com"
api_key_env = "ALT_GREPTILE_KEY"
"#,
    )
    .unwrap();
    let err = execute_with_test_urls(
        &reconcile_cli,
        dir.path(),
        secret_env.clone(),
        clock.clone(),
        overrides_for(&gh, Some(&gr)),
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), exit_code::USAGE_OR_VALIDATION);
    assert_eq!(err.code(), "validation_error");
    assert_no_sentinels(&err.to_string());
    assert!(!err.to_string().contains("ALT_GREPTILE_KEY"));

    // 4. Explicit trusted --user-config approving ALT_GREPTILE_KEY permits dry-run reconcile.
    let gh_ok = MockServer::start().await;
    let gr_ok = MockServer::start().await;
    let pr1 = PrNumber::try_from(1).unwrap();
    let dispatched = now - TimeDelta::minutes(1);
    let mut state = PrState::empty_for_repo(123456, dispatched);
    state.revision = 1;
    state.pending_dispatches.insert(
        pr1,
        make_pending(
            1,
            SHA_A,
            "greptile",
            ProviderKind::Greptile,
            TriggerMode::Api,
            1,
            dispatched,
        ),
    );
    state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr1,
        sha: SHA_A.parse().unwrap(),
        last_attempt: 1,
        attempted_providers: vec![ProviderName::try_from("greptile").unwrap()],
        completed_provider: None,
        terminal_state: None,
        exhausted_notified: false,
        updated_at: dispatched,
    });
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &state)),
        )
        .mount(&gh_ok)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(1, SHA_A, "open", false)))
        .mount(&gh_ok)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/code-reviews/rev-1"))
        .and(header(
            "authorization",
            format!("Bearer {ALT_GREPTILE_KEY_SENTINEL}"),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "rev-1",
            "status": "COMPLETED",
            "headCommitKey": SHA_A,
            "billableCredits": 1
        })))
        .expect(1)
        .mount(&gr_ok)
        .await;

    let user_cfg_path = dir.path().join("user.toml");
    // Approving ALT_GREPTILE_KEY strictly for an internal origin must NOT allow
    // sending ALT_GREPTILE_KEY to https://api.greptile.com.
    fs::write(
        &user_cfg_path,
        "schema_version = 1\n[[allowed_greptile_endpoints]]\norigin = \"https://greptile.internal.example\"\napi_key_env = \"ALT_GREPTILE_KEY\"\n",
    )
    .unwrap();
    let cross_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "--user-config",
        user_cfg_path.to_str().unwrap(),
        "reconcile",
        "--repo",
        "acme/repo",
        "--pr",
        "1",
        "--dry-run",
    ])
    .unwrap();
    let cross_err = execute_with_test_urls(
        &cross_cli,
        dir.path(),
        secret_env.clone(),
        clock.clone(),
        overrides_for(&gh, Some(&gr)),
    )
    .await
    .unwrap_err();
    assert_eq!(cross_err.exit_code(), exit_code::USAGE_OR_VALIDATION);
    assert_eq!(cross_err.code(), "validation_error");
    assert_no_sentinels(&cross_err.to_string());

    // Now approve the exact `(https://api.greptile.com, ALT_GREPTILE_KEY)` pair.
    fs::write(
        &user_cfg_path,
        "schema_version = 1\n[[allowed_greptile_endpoints]]\norigin = \"https://api.greptile.com\"\napi_key_env = \"ALT_GREPTILE_KEY\"\n",
    )
    .unwrap();
    let approved_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "--user-config",
        user_cfg_path.to_str().unwrap(),
        "reconcile",
        "--repo",
        "acme/repo",
        "--pr",
        "1",
        "--dry-run",
    ])
    .unwrap();
    let logs = init_tracing();
    let approved_log_start = logs.len();
    let exec = execute_with_test_urls(
        &approved_cli,
        dir.path(),
        secret_env,
        clock,
        overrides_for(&gh_ok, Some(&gr_ok)),
    )
    .await
    .unwrap();
    assert_eq!(exec.exit_code(), 0);
    assert!(
        exec.warnings.is_empty(),
        "unexpected warnings: {:?}",
        exec.warnings
    );
    let mut out = Vec::new();
    let mut err_buf = Vec::new();
    assert_eq!(
        render_outcome(&approved_cli, now, Ok(exec), &mut out, &mut err_buf).unwrap(),
        0
    );
    assert_no_sentinels(&String::from_utf8(out).unwrap());
    assert_no_sentinels(&String::from_utf8(err_buf).unwrap());
    assert_logs_captured_and_redacted(logs, approved_log_start);
}

fn sha_n(n: usize) -> CommitSha {
    format!("{n:040x}").parse().unwrap()
}

fn build_m06_synthetic_state(now: DateTime<Utc>) -> PrState {
    let mut state = PrState::empty_for_repo(123456, now);
    state.revision = 1_000;

    let cr_name = ProviderName::try_from("coderabbit").unwrap();
    let gr_name = ProviderName::try_from("greptile").unwrap();
    let cu_name = ProviderName::try_from("cubic").unwrap();
    let so_name = ProviderName::try_from("sourcery").unwrap();

    let mut cr = PrProviderState {
        consecutive_timeouts: 2,
        last_dispatched_at: Some(now - TimeDelta::minutes(1)),
        last_succeeded_at: Some(now - TimeDelta::minutes(21)),
        ..PrProviderState::default()
    };
    for i in 0..500usize {
        let ts = if i < 50 {
            now - TimeDelta::seconds((i as i64) * 60 + 1)
        } else {
            now - TimeDelta::hours(2) - TimeDelta::seconds(i as i64)
        };
        cr.dispatch_timestamps.push(ts);
    }
    for i in 0..20usize {
        cr.author_cooldowns.insert(
            format!("author-{i:02}"),
            AuthorCooldown {
                cooldown_until: now + TimeDelta::minutes(30),
                reason: "rate_limited".to_owned(),
            },
        );
    }
    state.providers.insert(cr_name.clone(), cr);
    state.providers.insert(
        gr_name,
        PrProviderState {
            monthly_window_start: Some(utc(2026, 12, 1, 0, 0, 0)),
            monthly_count: 120,
            ..PrProviderState::default()
        },
    );
    state.providers.insert(cu_name, PrProviderState::default());
    state.providers.insert(so_name, PrProviderState::default());

    for i in 1..=100usize {
        let s = sha_n(i);
        let pr_num = PrNumber::try_from(i as u64).unwrap();
        let is_pending = i <= 20;
        state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr_num,
            sha: s.clone(),
            last_attempt: 1,
            attempted_providers: vec![cr_name.clone()],
            completed_provider: (!is_pending).then(|| cr_name.clone()),
            terminal_state: None,
            exhausted_notified: false,
            updated_at: now - TimeDelta::minutes(i as i64),
        });
        if is_pending {
            state.pending_dispatches.insert(
                pr_num,
                PendingReceipt {
                    attempt_id: format_attempt_id(pr_num, &s, 1),
                    pr_number: pr_num,
                    sha: s,
                    provider: cr_name.clone(),
                    provider_kind: ProviderKind::CodeRabbit,
                    trigger_mode: TriggerMode::Comment,
                    attempt: 1,
                    status: AttemptStatus::Pending,
                    pr_author: format!("author-{:02}", i % 20),
                    dispatched_at: now - TimeDelta::minutes(i as i64),
                    first_in_progress_at: None,
                    trigger_comment_id: Some(1_000_000 + i as u64),
                    baseline_check_run_id: None,
                    baseline_status_id: None,
                    baseline_review_id: None,
                    remote_review_id: None,
                    charged_window_start: None,
                    charged_credits: 0,
                    reservation_settled: false,
                },
            );
        }
    }
    state
}

fn build_state_targeting_bytes(now: DateTime<Utc>, target_bytes: usize) -> PrState {
    let mut state = PrState::empty_for_repo(123456, now);
    state.revision = 50;
    let cr = ProviderName::try_from("coderabbit").unwrap();
    let mut p = PrProviderState {
        last_dispatched_at: Some(now - TimeDelta::minutes(3)),
        ..PrProviderState::default()
    };
    // Add a per-author cooldown to verify raw author logins never leak into budget warnings.
    p.author_cooldowns.insert(
        "private-author-login".to_owned(),
        AuthorCooldown {
            cooldown_until: now + TimeDelta::minutes(25),
            reason: "rate_limited".to_owned(),
        },
    );
    state.providers.insert(cr.clone(), p);

    let mut i = 1usize;
    while state.to_json_bytes().unwrap().len() < target_bytes {
        let pr_num = PrNumber::try_from(100 + i as u64).unwrap();
        state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr_num,
            sha: sha_n(100 + i),
            last_attempt: 1,
            attempted_providers: vec![cr.clone()],
            completed_provider: Some(cr.clone()),
            terminal_state: None,
            exhausted_notified: false,
            updated_at: now - TimeDelta::minutes(i as i64),
        });
        i += 1;
    }
    state
}

#[tokio::test]
async fn status_repo_m06_reports_read_only_compaction_tier_budget_gauge_and_overdue_pending() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join(".secondchair.toml"),
        r#"
schema_version = 1

[state]
variable_name = "SECONDCHAIR_STATE"
max_bytes = 44000
reserve_headroom_bytes = 2048

[routing]
timeout_seconds = 300
hard_timeout_seconds = 900
timeout_breaker_threshold = 3
comment_marker_idempotency = false

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
api_base_url = "https://api.greptile.com"
api_key_env = "GREPTILE_API_KEY"
repository_id = "repo-1"
monthly_cap = 500
credits_per_dispatch = 1
reset_day = 1

[[providers]]
name = "cubic"
kind = "cubic"
enabled = true

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true
"#,
    )
    .unwrap();

    let now = utc(2026, 12, 17, 12, 0, 0);
    let state = build_m06_synthetic_state(now);
    let raw_before = state.to_json_bytes().unwrap();
    let raw_len = raw_before.len();
    assert!(
        (43_000..=44_000).contains(&raw_len),
        "expected M0.6 synthetic state in 43..=44 KB band, got {raw_len}"
    );
    assert!(
        raw_len > 41_952,
        "M0.6 raw bytes ({raw_len}) must exceed 41,952 B Submitting limit"
    );

    let gh = MockServer::start().await;
    // Strictly one read-only GET per call; zero POST/PATCH writes allowed.
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &state)),
        )
        .expect(2)
        .mount(&gh)
        .await;

    let env = Arc::new(MapEnv::from_pairs([(
        "SECONDCHAIR_GITHUB_TOKEN",
        WRITE_TOKEN_SENTINEL,
    )]));
    let clock = Arc::new(FixedClock(now));

    let json_cli =
        Cli::try_parse_from_checked(["secondchair", "--json", "status", "--repo", "acme/repo"])
            .unwrap();
    let exec = execute_with_test_urls(
        &json_cli,
        dir.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh, None),
    )
    .await
    .unwrap();

    // Source state bytes were never mutated.
    assert_eq!(state.to_json_bytes().unwrap(), raw_before);

    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        render_outcome(&json_cli, now, Ok(exec), &mut out, &mut err).unwrap(),
        0
    );
    let stdout = String::from_utf8(out).unwrap();
    assert_no_sentinels(&stdout);
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    let data = &parsed["data"];
    assert_eq!(data["state_bytes"], raw_len);
    assert_eq!(data["max_bytes"], 44_000);
    assert_eq!(data["reserve_headroom_bytes"], 2_048);
    assert_eq!(data["submitting_limit_bytes"], 41_952);
    assert!(data["submitting_usage_bps"].as_u64().unwrap() > 10_000);
    assert_eq!(data["budget_warning_level"], "critical");
    assert_eq!(data["compaction_tier"], "trim_timestamps");
    assert!(
        data["projected_compacted_bytes"].as_u64().unwrap() <= 41_952,
        "projected compaction should fit within submitting limit"
    );

    // Budget warning fires and NEVER leaks raw author logins.
    let warnings = parsed["warnings"].as_array().unwrap();
    assert!(
        warnings.iter().any(
            |w| w.as_str().unwrap().contains("41952-byte Submitting limit")
                && w.as_str().unwrap().contains("BudgetExceeded")
        ),
        "expected critical budget warning in {warnings:?}"
    );
    for warning in warnings {
        let text = warning.as_str().unwrap();
        assert!(
            !text.contains("author-"),
            "aggregate warning must not leak raw PR author logins: {text}"
        );
    }

    // Active `author_cooldown` populates `author_cooldown_expires_in_seconds`
    // without blocking provider-wide `next_slot_at`.
    let cr = data["providers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["provider"] == "coderabbit")
        .unwrap();
    assert_eq!(cr["consecutive_timeouts"], 2);
    assert_eq!(cr["timeout_breaker_threshold"], 3);
    assert_eq!(cr["author_cooldown_expires_in_seconds"], 1_800);
    assert!(cr.get("next_slot_at").is_none());
    assert!(cr.get("next_slot_in_seconds").is_none());
    assert_eq!(cr["last_dispatched_age_seconds"], 60);
    assert_eq!(cr["last_succeeded_age_seconds"], 21 * 60);

    // Pending receipts report exact age & overdue flag (PR #1 is 1m < 5m, PR #5 is 5m >= 5m).
    let pending = data["pending_dispatches"].as_array().unwrap();
    assert_eq!(pending.len(), 20);
    let pr1 = pending.iter().find(|p| p["pr_number"] == 1).unwrap();
    assert_eq!(pr1["age_seconds"], 60);
    assert_eq!(pr1["timeout_seconds"], 300);
    assert_eq!(pr1["overdue"], false);
    let pr5 = pending.iter().find(|p| p["pr_number"] == 5).unwrap();
    assert_eq!(pr5["age_seconds"], 300);
    assert_eq!(pr5["timeout_seconds"], 300);
    assert_eq!(pr5["overdue"], true);

    // Human output renders ASCII gauge, compaction tier, timeout denominator, ages,
    // overdue pending receipts, and zero raw author logins.
    let human_cli =
        Cli::try_parse_from_checked(["secondchair", "status", "--repo", "acme/repo"]).unwrap();
    let human_exec =
        execute_with_test_urls(&human_cli, dir.path(), env, clock, overrides_for(&gh, None))
            .await
            .unwrap();
    let mut hout = Vec::new();
    let mut herr = Vec::new();
    assert_eq!(
        render_outcome(&human_cli, now, Ok(human_exec), &mut hout, &mut herr).unwrap(),
        0
    );
    let hout_str = String::from_utf8(hout).unwrap();
    let herr_str = String::from_utf8(herr).unwrap();
    assert!(hout_str.contains("Budget: [####################]"));
    assert!(hout_str.contains("41952 B submitting limit"));
    assert!(hout_str.contains("compaction: trim_timestamps"));
    assert!(hout_str.contains("2/3"));
    assert!(hout_str.contains("1m ago"));
    assert!(hout_str.contains("21m ago"));
    assert!(hout_str.contains("20 author cooldown(s) (expires in 30m)"));
    assert!(hout_str.contains("OVERDUE (>= 5m)"));
    assert!(!hout_str.contains("author-00"));
    assert!(herr_str.contains("41952-byte Submitting limit"));
    assert!(!herr_str.contains("author-00"));
}

#[tokio::test]
async fn status_repo_next_slot_precedence_and_in_progress_hard_timeout_overdue() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join(".secondchair.toml"),
        r#"
schema_version = 1

[routing]
timeout_seconds = 300
hard_timeout_seconds = 900
timeout_breaker_threshold = 4
comment_marker_idempotency = false

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
hourly_cap = 2
rolling_7d_cap = 3
timeout_seconds = 180

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
api_base_url = "https://api.greptile.com"
api_key_env = "GREPTILE_API_KEY"
repository_id = "repo-1"
monthly_cap = 5
credits_per_dispatch = 1
reset_day = 1

[[providers]]
name = "cubic"
kind = "cubic"
enabled = false
"#,
    )
    .unwrap();

    let now = utc(2026, 12, 18, 12, 0, 0);
    let dec = utc(2026, 12, 1, 0, 0, 0);
    let jan = utc(2027, 1, 1, 0, 0, 0);
    let mut state = PrState::empty_for_repo(123456, now);
    state.revision = 9;

    let cr_name = ProviderName::try_from("coderabbit").unwrap();
    let gr_name = ProviderName::try_from("greptile").unwrap();
    let cu_name = ProviderName::try_from("cubic").unwrap();

    // `coderabbit`: cooldown (+15m), hourly (+50m), 7d (+4d) -> 7d wins (+4d);
    // plus active author_cooldown (+25m) tracked separately.
    state.providers.insert(
        cr_name.clone(),
        PrProviderState {
            cooldown_until: Some(now + TimeDelta::minutes(15)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some("rate_limited".to_owned()),
            author_cooldowns: BTreeMap::from([(
                "alice".to_owned(),
                AuthorCooldown {
                    cooldown_until: now + TimeDelta::minutes(25),
                    reason: "rate_limited".to_owned(),
                },
            )]),
            dispatch_timestamps: vec![
                now - TimeDelta::days(3),
                now - TimeDelta::minutes(10),
                now - TimeDelta::minutes(5),
            ],
            ..PrProviderState::default()
        },
    );

    // `greptile`: monthly_cap exhausted (5/5) -> Jan 1 wins.
    state.providers.insert(
        gr_name.clone(),
        PrProviderState {
            monthly_window_start: Some(dec),
            monthly_count: 5,
            ..PrProviderState::default()
        },
    );

    // `cubic` is disabled in config even though cooldown exists -> next_slot_at is None.
    state.providers.insert(
        cu_name,
        PrProviderState {
            cooldown_until: Some(now + TimeDelta::minutes(30)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some("rate_limited".to_owned()),
            ..PrProviderState::default()
        },
    );

    // Two pending receipts:
    // PR #21: Pending with first_in_progress_at 10m ago (< 15m hard_timeout, even though dispatched 20m ago) -> NOT overdue!
    // PR #22: Pending with first_in_progress_at 15m ago (>= 15m hard_timeout) -> OVERDUE!
    let mut r21 = make_pending(
        21,
        SHA_A,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        1,
        now - TimeDelta::minutes(20),
    );
    r21.first_in_progress_at = Some(now - TimeDelta::minutes(10));
    let mut r22 = make_pending(
        22,
        SHA_B,
        "coderabbit",
        ProviderKind::CodeRabbit,
        TriggerMode::Comment,
        1,
        now - TimeDelta::minutes(25),
    );
    r22.first_in_progress_at = Some(now - TimeDelta::minutes(15));
    state.pending_dispatches.insert(r21.pr_number, r21);
    state.pending_dispatches.insert(r22.pr_number, r22);
    for (num, sha) in [(21u64, SHA_A), (22u64, SHA_B)] {
        state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: PrNumber::try_from(num).unwrap(),
            sha: sha.parse().unwrap(),
            last_attempt: 1,
            attempted_providers: vec![cr_name.clone()],
            completed_provider: None,
            terminal_state: None,
            exhausted_notified: false,
            updated_at: now - TimeDelta::minutes(20),
        });
    }

    let gh = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &state)),
        )
        .mount(&gh)
        .await;

    let env = Arc::new(MapEnv::from_pairs([(
        "SECONDCHAIR_GITHUB_TOKEN",
        WRITE_TOKEN_SENTINEL,
    )]));
    let clock = Arc::new(FixedClock(now));
    let cli =
        Cli::try_parse_from_checked(["secondchair", "--json", "status", "--repo", "acme/repo"])
            .unwrap();
    let exec = execute_with_test_urls(&cli, dir.path(), env, clock, overrides_for(&gh, None))
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    render_outcome(&cli, now, Ok(exec), &mut out, &mut err).unwrap();
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    let providers = parsed["data"]["providers"].as_array().unwrap();

    let cr = providers
        .iter()
        .find(|p| p["provider"] == "coderabbit")
        .unwrap();
    assert_eq!(cr["timeout_breaker_threshold"], 4);
    assert_eq!(
        cr["next_slot_at"],
        (now + TimeDelta::days(4)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    assert_eq!(cr["next_slot_in_seconds"], 4 * 86_400);
    assert_eq!(cr["author_cooldown_expires_in_seconds"], 25 * 60);

    let gr = providers
        .iter()
        .find(|p| p["provider"] == "greptile")
        .unwrap();
    assert_eq!(
        gr["next_slot_at"],
        jan.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    assert_eq!(gr["next_slot_in_seconds"], (jan - now).num_seconds());

    let cu = providers.iter().find(|p| p["provider"] == "cubic").unwrap();
    assert!(cu.get("next_slot_at").is_none());

    let pending = parsed["data"]["pending_dispatches"].as_array().unwrap();
    let p21 = pending.iter().find(|p| p["pr_number"] == 21).unwrap();
    assert_eq!(p21["age_seconds"], 20 * 60);
    assert_eq!(p21["in_progress_age_seconds"], 10 * 60);
    assert_eq!(p21["timeout_seconds"], 900);
    assert_eq!(p21["overdue"], false);

    let p22 = pending.iter().find(|p| p["pr_number"] == 22).unwrap();
    assert_eq!(p22["age_seconds"], 25 * 60);
    assert_eq!(p22["in_progress_age_seconds"], 15 * 60);
    assert_eq!(p22["timeout_seconds"], 900);
    assert_eq!(p22["overdue"], true);
}

#[tokio::test]
async fn budget_warnings_fire_at_80_and_95_percent_across_status_dispatch_and_reconcile() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".secondchair.toml"), base_repo_toml()).unwrap();
    let now = utc(2026, 12, 18, 12, 0, 0);
    let clock = Arc::new(FixedClock(now));
    let ci_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
    ]));

    // Three deterministic state sizes against the default 41,952 B Submitting limit:
    // - healthy: ~20 KB (< 80%, 0 warnings)
    // - warn80:  ~34 KB (80%..95%, warning without BudgetExceeded)
    // - crit95:  ~40 KB (>= 95%, critical warning mentioning BudgetExceeded)
    let healthy = build_state_targeting_bytes(now, 20_000);
    let warn80 = build_state_targeting_bytes(now, 34_000);
    let crit95 = build_state_targeting_bytes(now, 40_000);

    let h_len = healthy.to_json_bytes().unwrap().len();
    let w_len = warn80.to_json_bytes().unwrap().len();
    let c_len = crit95.to_json_bytes().unwrap().len();
    assert!(h_len < 33_562, "healthy={h_len}");
    assert!((33_562..39_855).contains(&w_len), "warn80={w_len}");
    assert!((39_855..=41_952).contains(&c_len), "crit95={c_len}");

    for (label, state, expect_warn, expect_critical) in [
        ("healthy", &healthy, false, false),
        ("warn80", &warn80, true, false),
        ("crit95", &crit95, true, true),
    ] {
        // 1. `status --repo`
        let gh_status = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", state)),
            )
            .mount(&gh_status)
            .await;
        let status_cli =
            Cli::try_parse_from_checked(["secondchair", "--json", "status", "--repo", "acme/repo"])
                .unwrap();
        let status_exec = execute_with_test_urls(
            &status_cli,
            dir.path(),
            ci_env.clone(),
            clock.clone(),
            overrides_for(&gh_status, None),
        )
        .await
        .unwrap();
        assert_budget_warning_expectations(
            &format!("status/{label}"),
            &status_exec.warnings,
            expect_warn,
            expect_critical,
        );

        // 2. `dispatch` (live CI write path)
        let gh_dispatch = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/repo/pulls/12"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(pr_json(12, SHA_A, "open", false)),
            )
            .mount(&gh_dispatch)
            .await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", state)),
            )
            .mount(&gh_dispatch)
            .await;
        Mock::given(method("POST"))
            .and(path("/repos/acme/repo/issues/12/comments"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": 9100,
                "body": "@coderabbitai review",
                "created_at": "2026-12-18T12:00:01Z",
                "updated_at": "2026-12-18T12:00:01Z",
                "user": { "id": 1, "login": "maintainer", "type": "User" }
            })))
            .mount(&gh_dispatch)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&gh_dispatch)
            .await;

        let dispatch_cli = Cli::try_parse_from_checked([
            "secondchair",
            "--json",
            "dispatch",
            "--repo",
            "acme/repo",
            "--pr",
            "12",
            "--event-action",
            "opened",
        ])
        .unwrap();
        let dispatch_exec = execute_with_test_urls(
            &dispatch_cli,
            dir.path(),
            ci_env.clone(),
            clock.clone(),
            overrides_for(&gh_dispatch, None),
        )
        .await
        .unwrap();
        assert_budget_warning_expectations(
            &format!("dispatch/{label}"),
            &dispatch_exec.warnings,
            expect_warn,
            expect_critical,
        );

        // 3. `reconcile --all-pending` (and `--pr`)
        let gh_reconcile = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", state)),
            )
            .mount(&gh_reconcile)
            .await;

        let reconcile_cli = Cli::try_parse_from_checked([
            "secondchair",
            "--json",
            "reconcile",
            "--repo",
            "acme/repo",
            "--all-pending",
        ])
        .unwrap();
        let reconcile_exec = execute_with_test_urls(
            &reconcile_cli,
            dir.path(),
            ci_env.clone(),
            clock.clone(),
            overrides_for(&gh_reconcile, None),
        )
        .await
        .unwrap();
        assert_budget_warning_expectations(
            &format!("reconcile/{label}"),
            &reconcile_exec.warnings,
            expect_warn,
            expect_critical,
        );

        // Also confirm human stderr emits the warning cleanly without leaking author logins.
        if expect_warn {
            let human_cli = Cli::try_parse_from_checked([
                "secondchair",
                "reconcile",
                "--repo",
                "acme/repo",
                "--all-pending",
            ])
            .unwrap();
            let mut hout = Vec::new();
            let mut herr = Vec::new();
            render_outcome(&human_cli, now, Ok(reconcile_exec), &mut hout, &mut herr).unwrap();
            let herr_str = String::from_utf8(herr).unwrap();
            assert!(herr_str.contains("warning: remote state `SECONDCHAIR_STATE`"));
            assert!(!herr_str.contains("private-author-login"));
        }
    }
}

fn assert_budget_warning_expectations(
    label: &str,
    warnings: &[String],
    expect_warn: bool,
    expect_critical: bool,
) {
    let budget_warnings: Vec<&String> = warnings
        .iter()
        .filter(|w| w.contains("41952-byte Submitting limit"))
        .collect();
    if !expect_warn {
        assert!(
            budget_warnings.is_empty(),
            "{label}: unexpected budget warnings: {budget_warnings:?}"
        );
        return;
    }
    assert_eq!(
        budget_warnings.len(),
        1,
        "{label}: expected exactly 1 budget warning, got {budget_warnings:?}"
    );
    let msg = budget_warnings[0];
    assert!(
        !msg.contains("private-author-login"),
        "{label}: budget warning leaked raw PR author login: {msg}"
    );
    if expect_critical {
        assert!(
            msg.contains("BudgetExceeded"),
            "{label}: expected critical BudgetExceeded warning, got: {msg}"
        );
    } else {
        assert!(
            !msg.contains("BudgetExceeded"),
            "{label}: expected 80% non-critical warning, got: {msg}"
        );
    }
}

#[tokio::test]
async fn status_repo_uses_loaded_wire_bytes_preserves_idle_providers_without_config_and_marks_blocked_indefinitely()
 {
    let now = utc(2026, 12, 18, 12, 0, 0);
    let clock = Arc::new(FixedClock(now));
    let env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]));

    // 1. F2 regression: pretty-printed JSON whose wire bytes exceed 80% (>= 33,562 B)
    // while compact re-serialization is < 80% must report the loaded wire bytes and
    // fire the exact same 80% warning across `status --repo`, `dispatch --dry-run`,
    // and `reconcile --all-pending --dry-run`.
    let dir_f2 = tempdir().unwrap();
    fs::write(dir_f2.path().join(".secondchair.toml"), base_repo_toml()).unwrap();
    let state_f2 = build_state_targeting_bytes(now, 25_000);
    let compact_len = state_f2.to_json_bytes().unwrap().len();
    assert!(compact_len < 33_562, "compact_len={compact_len}");
    let pretty_json = serde_json::to_string_pretty(&state_f2).unwrap();
    let wire_len = pretty_json.len();
    assert!(
        (33_562..39_855).contains(&wire_len),
        "expected pretty JSON wire_len in 80%..95% band, got {wire_len}"
    );

    let gh_f2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "SECONDCHAIR_STATE",
            "value": pretty_json
        })))
        .mount(&gh_f2)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/12"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(12, SHA_A, "open", false)))
        .mount(&gh_f2)
        .await;

    let status_cli =
        Cli::try_parse_from_checked(["secondchair", "--json", "status", "--repo", "acme/repo"])
            .unwrap();
    let status_exec = execute_with_test_urls(
        &status_cli,
        dir_f2.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh_f2, None),
    )
    .await
    .unwrap();
    if let CommandReport::RemoteStatus(ref report) = status_exec.report {
        assert_eq!(report.state_bytes, wire_len);
        assert!(report.submitting_usage_bps >= 8_000);
        assert_eq!(
            report.projected_compacted_bytes,
            Some(compact_len),
            "projected compacted bytes should reflect compact reserialization"
        );
    } else {
        panic!("expected RemoteStatus");
    }
    assert_budget_warning_expectations("f2/status", &status_exec.warnings, true, false);

    let dispatch_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "dispatch",
        "--repo",
        "acme/repo",
        "--pr",
        "12",
        "--dry-run",
    ])
    .unwrap();
    let dispatch_exec = execute_with_test_urls(
        &dispatch_cli,
        dir_f2.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh_f2, None),
    )
    .await
    .unwrap();
    assert_budget_warning_expectations("f2/dispatch", &dispatch_exec.warnings, true, false);

    let reconcile_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "reconcile",
        "--repo",
        "acme/repo",
        "--all-pending",
        "--dry-run",
    ])
    .unwrap();
    let reconcile_exec = execute_with_test_urls(
        &reconcile_cli,
        dir_f2.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh_f2, None),
    )
    .await
    .unwrap();
    assert_budget_warning_expectations("f2/reconcile", &reconcile_exec.warnings, true, false);

    // 2. N1 regression: running `status --repo` without `.secondchair.toml` on a
    // clean state containing idle providers must report `compaction_tier = "none"`
    // rather than falsely classifying them as orphans (`routine_prune`).
    let dir_no_cfg = tempdir().unwrap();
    let mut idle_state = PrState::empty_for_repo(123456, now);
    idle_state.revision = 4;
    idle_state.providers.insert(
        ProviderName::try_from("coderabbit").unwrap(),
        PrProviderState {
            last_dispatched_at: Some(now - TimeDelta::days(10)),
            last_succeeded_at: Some(now - TimeDelta::days(10)),
            ..PrProviderState::default()
        },
    );
    let gh_n1 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &idle_state)),
        )
        .mount(&gh_n1)
        .await;
    let n1_exec = execute_with_test_urls(
        &status_cli,
        dir_no_cfg.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh_n1, None),
    )
    .await
    .unwrap();
    let mut n1_out = Vec::new();
    let mut n1_err = Vec::new();
    render_outcome(&status_cli, now, Ok(n1_exec), &mut n1_out, &mut n1_err).unwrap();
    let n1_json: Value = serde_json::from_slice(&n1_out).unwrap();
    assert_eq!(n1_json["data"]["compaction_tier"], "none");

    // 3. F1 regression: provider with `credits_per_dispatch > monthly_cap` reports
    // `next_slot_blocked_indefinitely = true` and renders `blocked` (never `now`).
    let dir_f1 = tempdir().unwrap();
    fs::write(
        dir_f1.path().join(".secondchair.toml"),
        r#"
schema_version = 1

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
api_base_url = "https://api.greptile.com"
api_key_env = "GREPTILE_API_KEY"
repository_id = "repo-1"
monthly_cap = 5
credits_per_dispatch = 10
reset_day = 1
"#,
    )
    .unwrap();
    let gh_f1 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&gh_f1)
        .await;
    let f1_exec = execute_with_test_urls(
        &status_cli,
        dir_f1.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh_f1, None),
    )
    .await
    .unwrap();
    let mut f1_jout = Vec::new();
    let mut f1_jerr = Vec::new();
    render_outcome(
        &status_cli,
        now,
        Ok(f1_exec.clone()),
        &mut f1_jout,
        &mut f1_jerr,
    )
    .unwrap();
    let f1_json: Value = serde_json::from_slice(&f1_jout).unwrap();
    let gr = &f1_json["data"]["providers"][0];
    assert_eq!(gr["next_slot_blocked_indefinitely"], true);
    assert!(gr.get("next_slot_at").is_none());

    let human_cli =
        Cli::try_parse_from_checked(["secondchair", "status", "--repo", "acme/repo"]).unwrap();
    let mut f1_hout = Vec::new();
    let mut f1_herr = Vec::new();
    render_outcome(&human_cli, now, Ok(f1_exec), &mut f1_hout, &mut f1_herr).unwrap();
    let f1_htext = String::from_utf8(f1_hout).unwrap();
    assert!(f1_htext.contains("blocked"));
    assert!(!f1_htext.contains("  now  "));
}

#[tokio::test]
async fn step_summary_dispatch_json_dry_run_and_append_make_zero_extra_api_calls() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".secondchair.toml"), base_repo_toml()).unwrap();
    let summary_path = dir.path().join("step-summary.md");
    let now = utc(2026, 12, 30, 12, 0, 0);
    let clock = Arc::new(FixedClock(now));
    let gh = MockServer::start().await;

    // 404 -> POST 201 (Submitting) -> comment POST -> PATCH 204 (Pending) + 1 GET PR.
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(42, SHA_A, "open", false)))
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/repo/actions/variables"))
        .respond_with(ResponseTemplate::new(201))
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/repo/issues/42/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({
            "id": 9001,
            "body": "@coderabbitai review",
            "user": { "id": 1, "login": "bot[bot]", "type": "Bot" },
            "created_at": "2026-12-30T12:00:00Z",
            "updated_at": "2026-12-30T12:00:00Z"
        })))
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&gh)
        .await;

    let env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
        ("GITHUB_STEP_SUMMARY", summary_path.to_str().unwrap()),
    ]));

    let dispatch_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "dispatch",
        "--repo",
        "acme/repo",
        "--pr",
        "42",
        "--event-action",
        "opened",
        "--step-summary",
    ])
    .unwrap();
    let exec = execute_with_test_urls(
        &dispatch_cli,
        dir.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh, None),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = render_outcome(&dispatch_cli, now, Ok(exec), &mut out, &mut err).unwrap();
    assert_eq!(code, 0);

    let envelope: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(envelope["schema_version"], 1);
    assert_eq!(envelope["command"], "dispatch");
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["warnings"], json!([]));
    assert_no_sentinels(&String::from_utf8(out).unwrap());

    let md = fs::read_to_string(&summary_path).unwrap();
    assert!(md.contains("### secondchair dispatch — acme/repo"));
    assert!(md.contains("#### State Budget"));
    assert!(md.contains("#### Providers"));
    assert!(md.contains("#### Active Pending Receipts"));
    assert!(md.contains("#### Execution & Cascade Trace"));
    assert!(md.contains("Dispatched PR #42"));
    assert!(!md.contains("octocat"));
    assert_no_sentinels(&md);

    // Second invocation (`reconcile --all-pending --step-summary`) appends without clobbering.
    let mut state_after = PrState::empty_for_repo(123456, now);
    state_after.revision = 2;
    let gh2 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &state_after)),
        )
        .expect(1)
        .mount(&gh2)
        .await;
    let reconcile_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "reconcile",
        "--repo",
        "acme/repo",
        "--all-pending",
        "--step-summary",
    ])
    .unwrap();
    let rec_exec = execute_with_test_urls(
        &reconcile_cli,
        dir.path(),
        env.clone(),
        clock.clone(),
        overrides_for(&gh2, None),
    )
    .await
    .unwrap();
    let mut rec_out = Vec::new();
    let mut rec_err = Vec::new();
    let rec_code = render_outcome(
        &reconcile_cli,
        now,
        Ok(rec_exec),
        &mut rec_out,
        &mut rec_err,
    )
    .unwrap();
    assert_eq!(rec_code, 0);

    let combined = fs::read_to_string(&summary_path).unwrap();
    assert_eq!(combined.matches("### secondchair dispatch").count(), 1);
    assert_eq!(combined.matches("### secondchair reconcile").count(), 1);

    // `--dry-run` on 404 repo still makes zero writes and renders dry-run badge.
    let dry_summary = dir.path().join("dry-summary.md");
    let gh_dry = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(42, SHA_A, "open", false)))
        .expect(1)
        .mount(&gh_dry)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(ResponseTemplate::new(404))
        .expect(1)
        .mount(&gh_dry)
        .await;
    let dry_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
        ("GITHUB_STEP_SUMMARY", dry_summary.to_str().unwrap()),
    ]));
    let dry_cli = Cli::try_parse_from_checked([
        "secondchair",
        "dispatch",
        "--repo",
        "acme/repo",
        "--pr",
        "42",
        "--dry-run",
        "--step-summary",
    ])
    .unwrap();
    let dry_exec = execute_with_test_urls(
        &dry_cli,
        dir.path(),
        dry_env,
        clock,
        overrides_for(&gh_dry, None),
    )
    .await
    .unwrap();
    let mut dry_out = Vec::new();
    let mut dry_err = Vec::new();
    assert_eq!(
        render_outcome(&dry_cli, now, Ok(dry_exec), &mut dry_out, &mut dry_err).unwrap(),
        0
    );
    let dry_md = fs::read_to_string(&dry_summary).unwrap();
    assert!(dry_md.contains("[dry-run]"));
    assert!(dry_md.contains("not yet created"));
    assert!(dry_md.contains("0 / 44000 B"));
}

#[tokio::test]
async fn step_summary_preserves_exit_6_and_exit_1_and_handles_symlink_fail_open() {
    let logs = init_tracing();
    let dir = tempdir().unwrap();
    fs::write(dir.path().join(".secondchair.toml"), base_repo_toml()).unwrap();
    let now = utc(2026, 12, 30, 12, 0, 0);
    let clock = Arc::new(FixedClock(now));

    // All providers exhausted.
    let mut exhausted_state = PrState::empty_for_repo(123456, now);
    exhausted_state.revision = 3;
    for name in ["coderabbit", "greptile"] {
        exhausted_state.providers.insert(
            ProviderName::try_from(name).unwrap(),
            PrProviderState {
                cooldown_until: Some(now + TimeDelta::minutes(30)),
                cooldown_kind: Some(CooldownKind::RateLimit),
                cooldown_reason: Some("rate_limited".to_owned()),
                ..PrProviderState::default()
            },
        );
    }

    let gh_ex = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(42, SHA_A, "open", false)))
        .mount(&gh_ex)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(var_json("SECONDCHAIR_STATE", &exhausted_state)),
        )
        .mount(&gh_ex)
        .await;

    // 1. Valid path -> writes summary AND exits 6.
    let ok_summary = dir.path().join("exhausted.md");
    let ok_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
        ("GITHUB_STEP_SUMMARY", ok_summary.to_str().unwrap()),
    ]));
    let ex_cli = Cli::try_parse_from_checked([
        "secondchair",
        "dispatch",
        "--repo",
        "acme/repo",
        "--pr",
        "42",
        "--fail-on-exhausted",
        "--step-summary",
    ])
    .unwrap();
    let ex_exec = execute_with_test_urls(
        &ex_cli,
        dir.path(),
        ok_env,
        clock.clone(),
        overrides_for(&gh_ex, None),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = render_outcome(&ex_cli, now, Ok(ex_exec), &mut out, &mut err).unwrap();
    assert_eq!(code, exit_code::ALL_EXHAUSTED);
    let ex_md = fs::read_to_string(&ok_summary).unwrap();
    assert!(ex_md.contains("All providers exhausted for PR #42"));
    assert!(ex_md.contains("exit_code=6"));

    // 2. Symlink target -> logs sanitized warn AND still exits 6 without touching victim.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let victim = dir.path().join("victim.md");
        fs::write(&victim, b"untouched").unwrap();
        let link = dir.path().join("link-summary.md");
        symlink(&victim, &link).unwrap();
        let log_start = logs.len();
        let link_env = Arc::new(MapEnv::from_pairs([
            ("GITHUB_ACTIONS", "true"),
            ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
            ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
            ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
            ("GITHUB_STEP_SUMMARY", link.to_str().unwrap()),
        ]));
        let link_exec = execute_with_test_urls(
            &ex_cli,
            dir.path(),
            link_env,
            clock.clone(),
            overrides_for(&gh_ex, None),
        )
        .await
        .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = render_outcome(&ex_cli, now, Ok(link_exec), &mut out, &mut err).unwrap();
        assert_eq!(code, exit_code::ALL_EXHAUSTED);
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_logs_captured_and_redacted(logs, log_start);
        let captured = logs.slice_from(log_start);
        assert!(captured.contains("symlink_refused"));
        assert!(!captured.contains(link.to_str().unwrap()));
    }

    // 3. Partial batch reconcile error -> writes summary AND exits 1.
    let mut batch_state = PrState::empty_for_repo(123456, now);
    batch_state.revision = 5;
    batch_state.pending_dispatches.insert(
        PrNumber::try_from(10).unwrap(),
        make_pending(
            10,
            SHA_A,
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Comment,
            1,
            now - TimeDelta::minutes(2),
        ),
    );
    batch_state.pending_dispatches.insert(
        PrNumber::try_from(11).unwrap(),
        make_pending(
            11,
            SHA_B,
            "coderabbit",
            ProviderKind::CodeRabbit,
            TriggerMode::Comment,
            1,
            now - TimeDelta::minutes(2),
        ),
    );
    for (pr, sha) in [(10, SHA_A), (11, SHA_B)] {
        batch_state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: PrNumber::try_from(pr).unwrap(),
            sha: sha.parse().unwrap(),
            last_attempt: 1,
            attempted_providers: vec![ProviderName::try_from("coderabbit").unwrap()],
            completed_provider: None,
            terminal_state: None,
            exhausted_notified: false,
            updated_at: now - TimeDelta::minutes(2),
        });
    }
    let gh_rec = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(var_json("SECONDCHAIR_STATE", &batch_state)),
        )
        .mount(&gh_rec)
        .await;
    // PR #10 errors (500 carrying a credential sentinel in the body); PR #11 succeeds as Waiting.
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/10"))
        .respond_with(
            ResponseTemplate::new(500)
                .set_body_string(format!("internal error leaking {WRITE_TOKEN_SENTINEL}")),
        )
        .mount(&gh_rec)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/11"))
        .respond_with(ResponseTemplate::new(200).set_body_json(pr_json(11, SHA_B, "open", false)))
        .mount(&gh_rec)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/issues/11/comments"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh_rec)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/pulls/11/reviews"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&gh_rec)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/repos/acme/repo/commits/{SHA_B}/check-runs")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "check_runs": [] })))
        .mount(&gh_rec)
        .await;

    let rec_summary = dir.path().join("reconcile-partial.md");
    let rec_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GREPTILE_API_KEY", GREPTILE_KEY_SENTINEL),
        ("GITHUB_STEP_SUMMARY", rec_summary.to_str().unwrap()),
    ]));
    let rec_cli = Cli::try_parse_from_checked([
        "secondchair",
        "reconcile",
        "--repo",
        "acme/repo",
        "--all-pending",
        "--step-summary",
    ])
    .unwrap();
    let rec_exec = execute_with_test_urls(
        &rec_cli,
        dir.path(),
        rec_env,
        clock.clone(),
        overrides_for(&gh_rec, None),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let rec_code = render_outcome(&rec_cli, now, Ok(rec_exec), &mut out, &mut err).unwrap();
    assert_eq!(rec_code, exit_code::RUNTIME);
    let rec_md = fs::read_to_string(&rec_summary).unwrap();
    assert!(rec_md.contains("Error PR #10 (coderabbit)"));
    assert!(rec_md.contains("PR #11"));
    assert!(!rec_md.contains("octocat"));
    assert_no_sentinels(&rec_md);

    // 4. `reset --repo --step-summary` and `status --repo --step-summary` write summaries.
    let status_summary = dir.path().join("status.md");
    let status_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GITHUB_STEP_SUMMARY", status_summary.to_str().unwrap()),
    ]));
    let status_cli = Cli::try_parse_from_checked([
        "secondchair",
        "status",
        "--repo",
        "acme/repo",
        "--step-summary",
    ])
    .unwrap();
    let status_exec = execute_with_test_urls(
        &status_cli,
        dir.path(),
        status_env,
        clock.clone(),
        overrides_for(&gh_rec, None),
    )
    .await
    .unwrap();
    assert!(matches!(status_exec.report, CommandReport::RemoteStatus(_)));
    let status_md = fs::read_to_string(&status_summary).unwrap();
    assert!(status_md.contains("### secondchair status — acme/repo"));
    assert!(status_md.contains("Read-only status snapshot."));

    let gh_reset = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(var_json("SECONDCHAIR_STATE", &exhausted_state)),
        )
        .expect(1)
        .mount(&gh_reset)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/acme/repo/actions/variables/SECONDCHAIR_STATE"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&gh_reset)
        .await;
    let reset_summary = dir.path().join("reset.md");
    let reset_env = Arc::new(MapEnv::from_pairs([
        ("GITHUB_ACTIONS", "true"),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ("GITHUB_STEP_SUMMARY", reset_summary.to_str().unwrap()),
    ]));
    let reset_cli = Cli::try_parse_from_checked([
        "secondchair",
        "reset",
        "--repo",
        "acme/repo",
        "--step-summary",
    ])
    .unwrap();
    let reset_exec = execute_with_test_urls(
        &reset_cli,
        dir.path(),
        reset_env,
        clock,
        overrides_for(&gh_reset, None),
    )
    .await
    .unwrap();
    assert!(matches!(reset_exec.report, CommandReport::RemoteReset(_)));
    let reset_md = fs::read_to_string(&reset_summary).unwrap();
    assert!(reset_md.contains("### secondchair reset — acme/repo"));
    assert!(reset_md.contains("Reset complete"));
    assert!(reset_md.contains("coderabbit"));
    assert!(reset_md.contains("greptile"));
    assert_no_sentinels(&reset_md);
}
