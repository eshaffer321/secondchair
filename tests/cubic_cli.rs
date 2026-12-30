//! Integration tests for the first-class `cubic-cli` local adapter:
//! - Live `cubic` CLI v1.14.2 fixture replays (`stream-json` and `--json`)
//! - Exit-`1` findings (`outcome: "issues"`) completing without cascading
//! - Streaming line-observer capture past the `10 MiB` `stdout_truncated` cap
//! - Empty-diff (`review_skipped: true`), rate-limit, billing, and auth/config classification
//! - `--instructions` inline `--prompt=<TEXT>` forwarding (`24 KiB` UTF-8 cap,
//!   `.coderabbit.yaml` exclusion, symlink exit `3`, `-p`/`--prompt` conflict exit `2`)
//! - `--fresh` native freshness, `--json` progress-frame stripping vs `--raw-stdout`,
//!   and `secondchair doctor` integration.

#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU32;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;
use tempfile::tempdir;

use secondchair::clock::Clock;
use secondchair::config::{CubicCliProfile, LocalProfileConfig};
use secondchair::env::EnvLookup;
use secondchair::error::exit_code;
use secondchair::local::cubic_cli::{CubicCliAdapter, MAX_CUBIC_PROMPT_BYTES};
use secondchair::local::state::{FileLocalStore, SkipReason};
use secondchair::local::{
    LocalAdapter, LocalAttemptOutcome, LocalOutcome, LocalRunOptions, LocalRunReport, LocalRuntime,
    run_local,
};
use secondchair::types::{BucketId, LimitScope, ProviderName, ResetDay};

const FIXTURE_STREAM_ISSUES: &str = include_str!("fixtures/cubic/cli_stream_issues.ndjson");
const FIXTURE_STREAM_CLEAN: &str = include_str!("fixtures/cubic/cli_stream_clean.ndjson");
const FIXTURE_STREAM_UNAUTH: &str =
    include_str!("fixtures/cubic/cli_stream_unauthenticated.ndjson");
const FIXTURE_STREAM_EMPTY: &str = include_str!("fixtures/cubic/cli_stream_empty.ndjson");
const FIXTURE_JSON_UNAUTH: &str = include_str!("fixtures/cubic/cli_json_unauthenticated.json");
const FIXTURE_JSON_EMPTY: &str = include_str!("fixtures/cubic/cli_json_empty.json");

#[derive(Default, Clone)]
struct MapEnv(BTreeMap<String, String>);

impl MapEnv {
    fn base_unix() -> Self {
        let mut map = BTreeMap::new();
        let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
        map.insert("PATH".to_owned(), path);
        if let Ok(home) = std::env::var("HOME") {
            map.insert("HOME".to_owned(), home);
        }
        map.insert("TMPDIR".to_owned(), "/tmp".to_owned());
        Self(map)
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

#[derive(Clone)]
struct FixedClock(Arc<Mutex<DateTime<Utc>>>);

impl FixedClock {
    fn new(ts: DateTime<Utc>) -> Self {
        Self(Arc::new(Mutex::new(ts)))
    }
}

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().expect("clock mutex not poisoned")
    }
}

fn utc(y: i32, m: u32, d: u32, h: u32, min: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, min, s).unwrap()
}

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_secondchair"));
    cmd.env_remove("GITHUB_ACTIONS");
    cmd
}

fn write_script(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    let content = format!("#!/bin/sh\nset -eu\n{body}\n");
    common::write_executable(&path, &content);
    path.to_str().unwrap().to_owned()
}

fn write_fixture_script(dir: &Path, name: &str, stdout_body: &str, exit_status: i32) -> String {
    let payload_path = dir.join(format!("{name}.payload"));
    fs::write(&payload_path, stdout_body).unwrap();
    write_script(
        dir,
        name,
        &format!("cat {}\nexit {exit_status}", sh_quote(&payload_path)),
    )
}

fn sh_quote(path: &Path) -> String {
    let s = path.to_str().unwrap();
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn toml_path(path: &str) -> String {
    serde_json::to_string(path).unwrap()
}

fn parse_envelope(out: &std::process::Output) -> Value {
    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    serde_json::from_str(&stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout ({err}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn runtime_with_instructions(repo: &Path, instructions: Vec<String>) -> LocalRuntime {
    LocalRuntime {
        worktree_root: repo.to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::base_unix()),
        fresh: false,
        instructions,
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        cubic_instructions: None,
        review_ignore: Vec::new(),
    }
}

fn cubic_profile(bucket: &str, argv: Vec<String>) -> CubicCliProfile {
    CubicCliProfile {
        bucket: BucketId::try_from(bucket).unwrap(),
        argv,
        hourly_cap: None,
        rolling_7d_cap: None,
        monthly_cap: None,
        reset_day: ResetDay::default(),
        credits_per_dispatch: NonZeroU32::MIN,
        cooldown_minutes_fallback: 60,
        timeout_seconds: 600,
        api_key_env: None,
        env_passthrough: Vec::new(),
    }
}

#[tokio::test]
async fn live_fixtures_classify_issues_clean_empty_and_unauthenticated_correctly() {
    let dir = tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0)));
    let rt = runtime_with_instructions(dir.path(), Vec::new());

    // 1. stream-json with findings (EXIT=1) -> Completed (exit_code=1, debits quota, no cascade).
    let issues_script = write_fixture_script(dir.path(), "stream_issues", FIXTURE_STREAM_ISSUES, 1);
    let fallback_called = dir.path().join("fallback.called");
    let fallback_script = write_script(
        dir.path(),
        "fallback",
        &format!("touch {}\necho ok", sh_quote(&fallback_called)),
    );
    let store = FileLocalStore::with_clock(dir.path().join("issues-state.json"), clock.clone());
    let p_cubic = LocalProfileConfig::CubicCli(cubic_profile(
        "cubic-cli",
        vec![
            issues_script,
            "review".to_owned(),
            "--output-format".to_owned(),
            "stream-json".to_owned(),
        ],
    ));
    let p_fb = LocalProfileConfig::CubicCli(cubic_profile(
        "fallback",
        vec![
            fallback_script,
            "review".to_owned(),
            "--output-format".to_owned(),
            "stream-json".to_owned(),
        ],
    ));
    let id_cubic = ProviderName::try_from("cubic-cli").unwrap();
    let id_fb = ProviderName::try_from("fallback").unwrap();
    let report = run_local(
        &[(&id_cubic, &p_cubic), (&id_fb, &p_fb)],
        &store,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(report.exit_code(), exit_code::SUCCESS);
    assert!(
        !fallback_called.exists(),
        "findings (exit 1) must NOT cascade to fallback"
    );
    match report {
        LocalRunReport::Completed {
            exit_code: code,
            review_skipped,
            stdout,
            ..
        } => {
            assert_eq!(code, 1);
            assert!(!review_skipped);
            assert!(stdout.contains("Reintroduces ETXTBSY risk"));
        }
        other => panic!("expected Completed for issues fixture, got {other:?}"),
    }
    let state = store.load().await.unwrap();
    assert_eq!(state.buckets["cubic-cli"].dispatch_timestamps.len(), 1);

    // 2. stream-json clean (EXIT=0) -> Completed (exit_code=0, debits quota).
    let clean_script = write_fixture_script(dir.path(), "stream_clean", FIXTURE_STREAM_CLEAN, 0);
    let clean_adapter = CubicCliAdapter::new(
        id_cubic.clone(),
        cubic_profile(
            "cubic-cli",
            vec![
                clean_script,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock.clone(),
    );
    assert!(matches!(
        clean_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed {
            exit_code: 0,
            review_skipped: false,
            reused: false,
            ..
        }
    ));

    // 3. stream-json empty uncommitted diff (EXIT=1) -> Completed { review_skipped: true } (releases quota, no cascade).
    let empty_script = write_fixture_script(dir.path(), "stream_empty", FIXTURE_STREAM_EMPTY, 1);
    let store_empty =
        FileLocalStore::with_clock(dir.path().join("empty-state.json"), clock.clone());
    let p_empty = LocalProfileConfig::CubicCli(cubic_profile(
        "cubic-empty",
        vec![
            empty_script,
            "review".to_owned(),
            "--output-format".to_owned(),
            "stream-json".to_owned(),
        ],
    ));
    let report_empty = run_local(
        &[(&id_cubic, &p_empty), (&id_fb, &p_fb)],
        &store_empty,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(report_empty.exit_code(), exit_code::SUCCESS);
    assert!(
        !fallback_called.exists(),
        "empty diff must NOT cascade to fallback"
    );
    assert!(matches!(
        report_empty,
        LocalRunReport::Completed {
            review_skipped: true,
            ..
        }
    ));
    let empty_state = store_empty.load().await.unwrap();
    assert!(
        empty_state
            .buckets
            .get("cubic-empty")
            .is_none_or(|b| b.dispatch_timestamps.is_empty()),
        "empty diff must release quota reservation"
    );

    // 4. stream-json unauthenticated (EXIT=1) -> FailedConfig (static reason, never echoes message).
    let unauth_script = write_fixture_script(dir.path(), "stream_unauth", FIXTURE_STREAM_UNAUTH, 1);
    let unauth_adapter = CubicCliAdapter::new(
        id_cubic.clone(),
        cubic_profile(
            "cubic-cli",
            vec![
                unauth_script,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock.clone(),
    );
    match unauth_adapter.run(&rt, Duration::from_secs(10)).await {
        LocalOutcome::FailedConfig { reason } => {
            assert!(!reason.contains("CUBIC_API_KEY"));
            assert!(reason.contains("authentication"));
        }
        other => panic!("expected FailedConfig for unauthenticated stream fixture, got {other:?}"),
    }

    // 5. --json unauthenticated (EXIT=1, has BOTH `"issues": []` and `"error": "..."`) -> FailedConfig (NOT Completed!).
    let json_unauth_script =
        write_fixture_script(dir.path(), "json_unauth", FIXTURE_JSON_UNAUTH, 1);
    let json_unauth_adapter = CubicCliAdapter::new(
        id_cubic.clone(),
        cubic_profile(
            "cubic-cli",
            vec![json_unauth_script, "review".to_owned(), "--json".to_owned()],
        ),
        clock.clone(),
    );
    assert!(matches!(
        json_unauth_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::FailedConfig { .. }
    ));

    // 6. --json empty uncommitted diff (EXIT=1, `"issues": []` + `"error": "No uncommitted changes..."`) -> Completed { review_skipped: true }.
    let json_empty_script = write_fixture_script(dir.path(), "json_empty", FIXTURE_JSON_EMPTY, 1);
    let json_empty_adapter = CubicCliAdapter::new(
        id_cubic,
        cubic_profile(
            "cubic-cli",
            vec![json_empty_script, "review".to_owned(), "--json".to_owned()],
        ),
        clock,
    );
    assert!(matches!(
        json_empty_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed {
            exit_code: 1,
            review_skipped: true,
            ..
        }
    ));
}

#[tokio::test]
async fn stream_json_truncation_past_10mib_still_completes_exit_1_and_preserves_findings() {
    let dir = tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0)));
    let rt = runtime_with_instructions(dir.path(), Vec::new());

    // Emit `review.started`, >10 MiB of `item.started` frames, then `review.completed`
    // (`outcome: "issues"`) and exit `1`.
    let script = write_script(
        dir.path(),
        "big_stream",
        r#"
printf '%s\n' '{"type":"review.started","schema_version":1,"review_id":"big-1"}'
pad="$(printf '%01024d' 0)"
i=0
while [ "$i" -lt 10500 ]; do
  printf '{"type":"item.started","id":%d,"label":"%s"}\n' "$i" "$pad"
  i=$((i + 1))
done
printf '%s\n' '{"type":"review.completed","outcome":"issues","issues":[{"priority":"P0","file":"src/auth.rs","line":42,"title":"Captured past 10 MiB"}]}'
exit 1
"#,
    );
    let adapter = CubicCliAdapter::new(
        ProviderName::try_from("cubic-cli").unwrap(),
        cubic_profile(
            "cubic-cli",
            vec![
                script,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock,
    );
    match adapter.run(&rt, Duration::from_secs(30)).await {
        LocalOutcome::Completed {
            exit_code: code,
            stdout,
            review_skipped,
            ..
        } => {
            assert_eq!(code, 1);
            assert!(!review_skipped);
            assert!(
                stdout.contains("review.started"),
                "expected preserved review.started in synthesized stdout: {stdout}"
            );
            assert!(
                stdout.contains("Captured past 10 MiB"),
                "expected preserved findings past 10 MiB cap: {stdout}"
            );
        }
        other => panic!("expected Completed past 10 MiB cap, got {other:?}"),
    }

    // Also verify a >10 MiB truncated stream that exits 0 WITHOUT emitting a
    // terminal event fails closed as FailedTransient (since the line observer
    // scans past 10 MiB, missing a terminal event indicates an aborted stream
    // or an uncaptured >2 MiB terminal line).
    let truncated_no_terminal = write_script(
        dir.path(),
        "big_stream_no_terminal",
        r#"
printf '%s\n' '{"type":"review.started","schema_version":1,"review_id":"big-2"}'
pad="$(printf '%01024d' 0)"
i=0
while [ "$i" -lt 10500 ]; do
  printf '{"type":"item.started","id":%d,"label":"%s"}\n' "$i" "$pad"
  i=$((i + 1))
done
exit 0
"#,
    );
    let fail_closed_adapter = CubicCliAdapter::new(
        ProviderName::try_from("cubic-cli").unwrap(),
        cubic_profile(
            "cubic-cli",
            vec![
                truncated_no_terminal,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0))),
    );
    assert!(matches!(
        fail_closed_adapter.run(&rt, Duration::from_secs(30)).await,
        LocalOutcome::FailedTransient {
            partial_stdout_truncated: true,
            ..
        }
    ));

    // F2 regression: a single-line `review.completed` event sized between
    // `MAX_OBSERVED_LINE_BYTES` (2 MiB) and `MAX_OUTPUT_BYTES` (10 MiB) is
    // skipped by `feed_line_observer` yet fully retained in `stdout`. Verify
    // `classify_stream_json` falls back to scanning retained `stdout` so exit-1
    // findings are still classified as Completed and never lost.
    let oversized_line_script = write_script(
        dir.path(),
        "oversized_single_line_stream",
        r#"
printf '%s\n' '{"type":"review.started","schema_version":1,"review_id":"wide-1"}'
printf '{"type":"review.completed","outcome":"issues","issues":[{"priority":"P1","file":"src/big.rs","line":1,"title":"Wide line preserved","description":"'
dd if=/dev/zero bs=1024 count=2200 2>/dev/null | tr '\0' 'x'
printf '"}]}\n'
exit 1
"#,
    );
    let wide_adapter = CubicCliAdapter::new(
        ProviderName::try_from("cubic-cli").unwrap(),
        cubic_profile(
            "cubic-cli",
            vec![
                oversized_line_script,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0))),
    );
    match wide_adapter.run(&rt, Duration::from_secs(30)).await {
        LocalOutcome::Completed {
            exit_code: code,
            stdout,
            review_skipped,
            ..
        } => {
            assert_eq!(code, 1);
            assert!(!review_skipped);
            assert!(stdout.contains("Wide line preserved"));
        }
        other => {
            panic!("expected Completed for 2.2 MiB single-line review.completed, got {other:?}")
        }
    }

    // Pass-2 review regression 1: small `review.completed` (`clean`) followed by
    // >10 MiB of progress frames followed by `review.completed` (`issues`) + exit 1
    // must synthesize output containing the selected `issues` completion (not the
    // earlier retained `clean` completion).
    let two_completions_script = write_script(
        dir.path(),
        "two_completions_past_10mib",
        r#"
printf '%s\n' '{"type":"review.started","schema_version":1,"review_id":"two-1"}'
printf '%s\n' '{"type":"review.completed","outcome":"clean","issues":[]}'
pad="$(printf '%01024d' 0)"
i=0
while [ "$i" -lt 10500 ]; do
  printf '{"type":"item.started","id":%d,"label":"%s"}\n' "$i" "$pad"
  i=$((i + 1))
done
printf '%s\n' '{"type":"review.completed","outcome":"issues","issues":[{"priority":"P1","file":"src/late.rs","line":9,"title":"Late issues preserved"}]}'
exit 1
"#,
    );
    let two_comp_adapter = CubicCliAdapter::new(
        ProviderName::try_from("cubic-cli").unwrap(),
        cubic_profile(
            "cubic-cli",
            vec![
                two_completions_script,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0))),
    );
    match two_comp_adapter.run(&rt, Duration::from_secs(30)).await {
        LocalOutcome::Completed {
            exit_code: code,
            stdout,
            ..
        } => {
            assert_eq!(code, 1);
            assert!(
                stdout.contains("Late issues preserved"),
                "expected selected later issues completion, got: {stdout}"
            );
            assert!(
                !stdout.contains("\"outcome\":\"clean\""),
                "should reconstruct from selected completion instead of returning earlier clean completion"
            );
        }
        other => panic!("expected Completed with late issues, got {other:?}"),
    }

    // Pass-2 review regression 2: small `review.completed` followed by a >2 MiB
    // `review.failed` event and exit 0 must still fail closed (not return Completed).
    let completed_then_wide_fail = write_script(
        dir.path(),
        "completed_then_wide_fail",
        r#"
printf '%s\n' '{"type":"review.started","schema_version":1}'
printf '%s\n' '{"type":"review.completed","outcome":"clean","issues":[]}'
printf '{"type":"review.failed","outcome":"failed","error":{"code":"review_failed","message":"boom '
dd if=/dev/zero bs=1024 count=2200 2>/dev/null | tr '\0' 'z'
printf '"}}\n'
exit 0
"#,
    );
    let wide_fail_adapter = CubicCliAdapter::new(
        ProviderName::try_from("cubic-cli").unwrap(),
        cubic_profile(
            "cubic-cli",
            vec![
                completed_then_wide_fail,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0))),
    );
    assert!(matches!(
        wide_fail_adapter.run(&rt, Duration::from_secs(30)).await,
        LocalOutcome::FailedTransient { .. }
    ));

    // PR review regression 1: small `issues` #1, then a 2.2 MiB `issues` #2
    // inside the 10 MiB prefix (skipped by the line observer), then >10 MiB of
    // progress frames must preserve the newer 2.2 MiB `issues` #2 findings
    // instead of letting the earlier observer capture overwrite it.
    let prefix_order_script = write_script(
        dir.path(),
        "prefix_order_2mib_over_small",
        r#"
printf '%s\n' '{"type":"review.started","schema_version":1,"review_id":"ord-1"}'
printf '%s\n' '{"type":"review.completed","outcome":"issues","issues":[{"priority":"P2","title":"Older smaller finding"}]}'
printf '{"type":"review.completed","outcome":"issues","issues":[{"priority":"P0","title":"Newer wide finding","description":"'
dd if=/dev/zero bs=1024 count=2200 2>/dev/null | tr '\0' 'w'
printf '"}]}\n'
pad="$(printf '%01024d' 0)"
i=0
while [ "$i" -lt 8500 ]; do
  printf '{"type":"item.started","id":%d,"label":"%s"}\n' "$i" "$pad"
  i=$((i + 1))
done
exit 1
"#,
    );
    let prefix_order_adapter = CubicCliAdapter::new(
        ProviderName::try_from("cubic-cli").unwrap(),
        cubic_profile(
            "cubic-cli",
            vec![
                prefix_order_script,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0))),
    );
    match prefix_order_adapter.run(&rt, Duration::from_secs(30)).await {
        LocalOutcome::Completed {
            exit_code: code,
            stdout,
            ..
        } => {
            assert_eq!(code, 1);
            assert!(
                stdout.contains("Newer wide finding"),
                "expected newer 2.2 MiB retained completion to be preserved over earlier observer completion"
            );
        }
        other => panic!("expected Completed preserving newer 2.2 MiB completion, got {other:?}"),
    }

    // PR review regression 2: recognized `review.failed` with non-string
    // optional fields (`message: {}`, `code: 500`) after a valid `review.completed`
    // and exit 0 must still fail closed rather than discarding the failure.
    let malformed_failed_fields = write_fixture_script(
        dir.path(),
        "malformed_failed_fields",
        concat!(
            "{\"type\":\"review.completed\",\"outcome\":\"clean\",\"issues\":[]}\n",
            "{\"type\":\"review.failed\",\"message\":{},\"code\":500}\n"
        ),
        0,
    );
    let malformed_fail_adapter = CubicCliAdapter::new(
        ProviderName::try_from("cubic-cli").unwrap(),
        cubic_profile(
            "cubic-cli",
            vec![
                malformed_failed_fields,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0))),
    );
    assert!(matches!(
        malformed_fail_adapter
            .run(&rt, Duration::from_secs(10))
            .await,
        LocalOutcome::FailedTransient { .. }
    ));
}

#[tokio::test]
async fn stream_json_truth_table_precedence_rate_limits_billing_and_secret_hygiene() {
    let dir = tempdir().unwrap();
    let now = utc(2026, 12, 25, 12, 0, 0);
    let clock = Arc::new(FixedClock::new(now));
    let secret = "sk-cubic-sentinel-NEVER-LEAK-42";
    let mut env = MapEnv::base_unix();
    env.0.insert("CUBIC_TEST_KEY".to_owned(), secret.to_owned());
    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(env),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        cubic_instructions: None,
        review_ignore: Vec::new(),
    };
    let id = ProviderName::try_from("cubic-cli").unwrap();

    // 1. Findings mentioning "rate limit exceeded" / "http 429" / "insufficient credits" stay Completed!
    let findings_with_rl_prose = write_fixture_script(
        dir.path(),
        "findings_rl_prose",
        concat!(
            "{\"type\":\"review.started\",\"schema_version\":1}\n",
            "{\"type\":\"review.completed\",\"outcome\":\"issues\",\"issues\":[{\"priority\":\"P1\",\"title\":\"Handle HTTP 429 rate limit exceeded and insufficient credits\"}]}\n"
        ),
        1,
    );
    let adapter = CubicCliAdapter::new(
        id.clone(),
        cubic_profile(
            "cubic-cli",
            vec![
                findings_with_rl_prose,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock.clone(),
    );
    assert!(matches!(
        adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed { exit_code: 1, .. }
    ));

    // 2. review.completed followed by review.failed (even on exit 0) stays failed!
    let failed_after_completed = write_fixture_script(
        dir.path(),
        "failed_after_completed",
        concat!(
            "{\"type\":\"review.completed\",\"outcome\":\"clean\",\"issues\":[]}\n",
            "{\"type\":\"review.failed\",\"outcome\":\"failed\",\"error\":{\"code\":\"rate_limited\",\"message\":\"Rate limit exceeded. Retry after 45s\"}}\n"
        ),
        0,
    );
    let adapter = CubicCliAdapter::new(
        id.clone(),
        cubic_profile(
            "cubic-cli",
            vec![
                failed_after_completed,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock.clone(),
    );
    assert!(matches!(
        adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::RateLimited {
            scope: LimitScope::RollingWindow,
            retry_after: Some(d),
            ..
        } if d == Duration::from_secs(45)
    ));

    // 3. review.failed followed by review.completed (exit 0) stays failed!
    let completed_after_failed = write_fixture_script(
        dir.path(),
        "completed_after_failed",
        concat!(
            "{\"type\":\"review.failed\",\"outcome\":\"failed\",\"error\":{\"code\":\"http_429\",\"message\":\"HTTP 429 Too Many Requests. Retry after Fri, 25 Dec 2026 12:02:00 GMT.\"}}\n",
            "{\"type\":\"review.completed\",\"outcome\":\"clean\",\"issues\":[]}\n"
        ),
        0,
    );
    let adapter = CubicCliAdapter::new(
        id.clone(),
        cubic_profile(
            "cubic-cli",
            vec![
                completed_after_failed,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock.clone(),
    );
    assert!(matches!(
        adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::RateLimited {
            scope: LimitScope::RollingWindow,
            retry_after: Some(d),
            ..
        } if d == Duration::from_secs(120)
    ));

    // 4. Trial review limit maps to RollingWindow (NOT 31-day BillingCycle), matching src/pr/cubic.rs.
    let trial_script = write_fixture_script(
        dir.path(),
        "trial_limit",
        "{\"type\":\"review.failed\",\"outcome\":\"failed\",\"error\":{\"message\":\"You've reached your trial's review limit.\"}}\n",
        1,
    );
    let adapter = CubicCliAdapter::new(
        id.clone(),
        cubic_profile(
            "cubic-cli",
            vec![
                trial_script,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock.clone(),
    );
    assert!(matches!(
        adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::RateLimited {
            scope: LimitScope::RollingWindow,
            retry_after: None,
            ..
        }
    ));

    // 5. Unambiguous monthly/credits exhaustion maps to BillingCycle.
    let billing_script = write_fixture_script(
        dir.path(),
        "billing_exhausted",
        "{\"type\":\"review.failed\",\"outcome\":\"failed\",\"error\":{\"message\":\"Insufficient credits to run review.\"}}\n",
        1,
    );
    let adapter = CubicCliAdapter::new(
        id.clone(),
        cubic_profile(
            "cubic-cli",
            vec![
                billing_script,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock.clone(),
    );
    assert!(matches!(
        adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::RateLimited {
            scope: LimitScope::BillingCycle,
            retry_after: None,
            ..
        }
    ));

    // 6. Bare "429" (e.g. "crash at line 429") does NOT false-match rate limit, and secrets never leak into `reason`.
    let bare_429_script = write_fixture_script(
        dir.path(),
        "bare_429",
        &format!(
            "{{\"type\":\"review.failed\",\"outcome\":\"failed\",\"error\":{{\"message\":\"parse error at line 429 for key {secret}\"}}}}\n"
        ),
        1,
    );
    let mut prof_with_key = cubic_profile(
        "cubic-cli",
        vec![
            bare_429_script,
            "review".to_owned(),
            "--output-format".to_owned(),
            "stream-json".to_owned(),
        ],
    );
    prof_with_key.api_key_env = Some("CUBIC_TEST_KEY".to_owned());
    let store = FileLocalStore::with_clock(dir.path().join("redact-state.json"), clock.clone());
    let prof_cfg = LocalProfileConfig::CubicCli(prof_with_key);
    let report = run_local(&[(&id, &prof_cfg)], &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    match report {
        LocalRunReport::AllFailed { attempts, .. } => {
            assert_eq!(attempts.len(), 1);
            match &attempts[0].outcome {
                LocalAttemptOutcome::FailedTransient {
                    reason,
                    partial_stdout,
                    ..
                } => {
                    assert!(!reason.contains(secret), "reason leaked secret: {reason}");
                    let ps = partial_stdout.as_deref().unwrap_or("");
                    assert!(
                        !ps.contains(secret),
                        "partial_stdout leaked unredacted secret: {ps}"
                    );
                    assert!(ps.contains("[REDACTED]"));
                }
                other => panic!("expected FailedTransient for bare line 429, got {other:?}"),
            }
        }
        other => panic!("expected AllFailed, got {other:?}"),
    }

    // 7. Fail closed on: unknown outcome, clean + exit 1, issues + exit 2, exit 0 without terminal event.
    for (name, body, status) in [
        (
            "unknown_outcome",
            "{\"type\":\"review.completed\",\"outcome\":\"mystery\"}\n",
            0,
        ),
        (
            "clean_exit_1",
            "{\"type\":\"review.completed\",\"outcome\":\"clean\",\"issues\":[]}\n",
            1,
        ),
        (
            "issues_exit_2",
            "{\"type\":\"review.completed\",\"outcome\":\"issues\",\"issues\":[]}\n",
            2,
        ),
        (
            "no_terminal_exit_0",
            "{\"type\":\"review.started\",\"schema_version\":1}\n",
            0,
        ),
    ] {
        let script = write_fixture_script(dir.path(), name, body, status);
        let adapter = CubicCliAdapter::new(
            id.clone(),
            cubic_profile(
                "cubic-cli",
                vec![
                    script,
                    "review".to_owned(),
                    "--output-format".to_owned(),
                    "stream-json".to_owned(),
                ],
            ),
            clock.clone(),
        );
        assert!(
            matches!(
                adapter.run(&rt, Duration::from_secs(10)).await,
                LocalOutcome::FailedTransient { .. }
            ),
            "expected fail-closed FailedTransient for case {name}"
        );
    }

    // 8. Conflicting --json and --output-format fails closed with FailedConfig before spawning!
    let marker = dir.path().join("conflict.spawned");
    let conflict_script = write_script(
        dir.path(),
        "conflict_script",
        &format!("touch {}\nexit 0", sh_quote(&marker)),
    );
    let conflict_adapter = CubicCliAdapter::new(
        id,
        cubic_profile(
            "cubic-cli",
            vec![
                conflict_script,
                "review".to_owned(),
                "--json".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock,
    );
    assert!(matches!(
        conflict_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::FailedConfig { .. }
    ));
    assert!(
        !marker.exists(),
        "conflicting output format flags must fail before spawning child"
    );
}

#[tokio::test]
async fn json_and_plain_text_modes_handle_issues_errors_and_fail_closed_exits() {
    let dir = tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0)));
    let rt = runtime_with_instructions(dir.path(), Vec::new());
    let id = ProviderName::try_from("cubic-cli").unwrap();

    // --json with issues (exit 1) -> Completed.
    let json_issues = write_fixture_script(
        dir.path(),
        "json_issues",
        r#"{"issues":[{"priority":"P2","file":"src/lib.rs","line":10,"title":"Check rate limit 429"}]}"#,
        1,
    );
    let adapter = CubicCliAdapter::new(
        id.clone(),
        cubic_profile(
            "cubic-cli",
            vec![json_issues, "review".to_owned(), "--json".to_owned()],
        ),
        clock.clone(),
    );
    assert!(matches!(
        adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed {
            exit_code: 1,
            review_skipped: false,
            ..
        }
    ));

    // --json with rate-limit string error alongside `"issues": []` -> RateLimited.
    let json_rl = write_fixture_script(
        dir.path(),
        "json_rl",
        r#"{"issues":[],"error":"Rate limit exceeded. Try again in 30s."}"#,
        1,
    );
    let adapter = CubicCliAdapter::new(
        id.clone(),
        cubic_profile(
            "cubic-cli",
            vec![json_rl, "review".to_owned(), "-j".to_owned()],
        ),
        clock.clone(),
    );
    assert!(matches!(
        adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::RateLimited {
            scope: LimitScope::RollingWindow,
            retry_after: Some(d),
            ..
        } if d == Duration::from_secs(30)
    ));

    // Plain-text fallback: exit 0 -> Completed; exit 1 generic -> FailedTransient; exit 1 empty -> review_skipped.
    let text_ok = write_fixture_script(dir.path(), "text_ok", "No issues found.\n", 0);
    let text_fail = write_fixture_script(dir.path(), "text_fail", "Found issue X\n", 1);
    let text_empty = write_fixture_script(
        dir.path(),
        "text_empty",
        "Error: No uncommitted changes to review.\n",
        1,
    );

    let a_ok = CubicCliAdapter::new(
        id.clone(),
        cubic_profile("cubic-cli", vec![text_ok, "review".to_owned()]),
        clock.clone(),
    );
    assert!(matches!(
        a_ok.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed {
            exit_code: 0,
            review_skipped: false,
            ..
        }
    ));

    let a_fail = CubicCliAdapter::new(
        id.clone(),
        cubic_profile("cubic-cli", vec![text_fail, "review".to_owned()]),
        clock.clone(),
    );
    assert!(matches!(
        a_fail.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::FailedTransient { .. }
    ));

    let a_empty = CubicCliAdapter::new(
        id.clone(),
        cubic_profile("cubic-cli", vec![text_empty, "review".to_owned()]),
        clock.clone(),
    );
    assert!(matches!(
        a_empty.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed {
            exit_code: 1,
            review_skipped: true,
            ..
        }
    ));

    // F1 regressions: unanchored prose on stdout (item.started labels in
    // stream-json crash, plain-text findings, or truncated --json findings)
    // must NEVER trigger false BillingCycle lockouts, FailedConfig, or
    // review_skipped — only `FailedTransient`!
    let stream_crash_with_billing_label = write_fixture_script(
        dir.path(),
        "stream_crash_billing_label",
        concat!(
            "{\"type\":\"review.started\",\"schema_version\":1}\n",
            "{\"type\":\"item.started\",\"id\":1,\"tool\":\"grep\",\"label\":\"Search for insufficient credits and nothing to review\"}\n"
        ),
        1,
    );
    let a_stream_crash = CubicCliAdapter::new(
        id.clone(),
        cubic_profile(
            "cubic-cli",
            vec![
                stream_crash_with_billing_label,
                "review".to_owned(),
                "--output-format".to_owned(),
                "stream-json".to_owned(),
            ],
        ),
        clock.clone(),
    );
    assert!(matches!(
        a_stream_crash.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::FailedTransient { .. }
    ));

    let text_findings_with_keywords = write_fixture_script(
        dir.path(),
        "text_findings_keywords",
        "1. src/billing.rs:42 - Handle insufficient credits and unauthorized responses cleanly.\n2. Nothing to review comment is misleading.\n",
        1,
    );
    let a_text_keywords = CubicCliAdapter::new(
        id.clone(),
        cubic_profile(
            "cubic-cli",
            vec![text_findings_with_keywords, "review".to_owned()],
        ),
        clock.clone(),
    );
    assert!(matches!(
        a_text_keywords.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::FailedTransient { .. }
    ));

    // F3 regressions: `--json` exiting 1 with empty `"issues": []` and absent,
    // null, or blank `"error"` must fail closed (and still respect stderr
    // classification) rather than falsely returning Completed.
    for (name, body) in [
        ("json_empty_no_err_exit1", r#"{"issues":[]}"#),
        ("json_empty_null_err_exit1", r#"{"issues":[],"error":null}"#),
        (
            "json_empty_blank_err_exit1",
            r#"{"issues":[],"error":"  "}"#,
        ),
    ] {
        let script = write_fixture_script(dir.path(), name, body, 1);
        let a = CubicCliAdapter::new(
            id.clone(),
            cubic_profile(
                "cubic-cli",
                vec![script, "review".to_owned(), "--json".to_owned()],
            ),
            clock.clone(),
        );
        assert!(
            matches!(
                a.run(&rt, Duration::from_secs(10)).await,
                LocalOutcome::FailedTransient { .. }
            ),
            "expected fail-closed FailedTransient for {name}"
        );
    }

    // F4 regression: `--json` exceeding 10 MiB cap on exit 0 (truncated/unparseable
    // JSON) must fail closed as FailedTransient rather than Completed.
    let truncated_json_ok = write_script(
        dir.path(),
        "truncated_json_exit0",
        r#"
printf '{"issues":[{"title":"'
dd if=/dev/zero bs=1024 count=10500 2>/dev/null | tr '\0' 'a'
printf '"}]}'
exit 0
"#,
    );
    let a_trunc_json = CubicCliAdapter::new(
        id,
        cubic_profile(
            "cubic-cli",
            vec![truncated_json_ok, "review".to_owned(), "--json".to_owned()],
        ),
        clock,
    );
    assert!(matches!(
        a_trunc_json.run(&rt, Duration::from_secs(30)).await,
        LocalOutcome::FailedTransient {
            partial_stdout_truncated: true,
            ..
        }
    ));
}

#[test]
fn cli_end_to_end_strips_progress_handles_raw_stdout_fresh_instructions_and_doctor() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    common::run_git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "hello\n").unwrap();
    fs::write(repo.join(".coderabbit.yaml"), "version: 3\n").unwrap();
    fs::write(
        repo.join("rules.md"),
        "- Check concurrency hazards\n- Verify error handling\n",
    )
    .unwrap();
    fs::write(repo.join("huge.md"), "x".repeat(MAX_CUBIC_PROMPT_BYTES + 5)).unwrap();
    symlink(repo.join("rules.md"), repo.join("link.md")).unwrap();
    common::run_git(&repo, &["add", "README.md", "rules.md", ".coderabbit.yaml"]);
    common::run_git(&repo, &["commit", "-m", "init"]);

    let argv_dump = dir.path().join("argv.log");
    let payload_file = dir.path().join("issues.ndjson");
    let payload_with_heartbeat = format!(
        "{}{}",
        "{\"type\":\"review.heartbeat\",\"elapsed_ms\":47364}\n", FIXTURE_STREAM_ISSUES
    );
    fs::write(&payload_file, payload_with_heartbeat).unwrap();

    let fake_cubic = write_script(
        dir.path(),
        "cubic",
        &format!(
            r#"
if [ "${{1:-}}" = "--version" ]; then
  echo "1.14.2"
  exit 0
fi
: > {dump}
for a in "$@"; do
  printf '%s\n' "$a" >> {dump}
done
printf 'noisy stderr trace\n' >&2
cat {payload}
exit 1
"#,
            dump = sh_quote(&argv_dump),
            payload = sh_quote(&payload_file)
        ),
    );

    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"
schema_version = 1
default_order = ["cubic-cli"]

[profiles.cubic-cli]
kind = "cubic-cli"
bucket = "cubic-cli"
argv = [{bin}, "review", "--base", "{{base}}", "--output-format", "stream-json"]
"#,
            bin = toml_path(&fake_cubic)
        ),
    )
    .unwrap();
    let state_file = dir.path().join("state.json");

    // 1. Default `--json` run with `--fresh` and `--instructions` (leading `- ` markdown + `.coderabbit.yaml` excluded):
    //    exits 0, zero warnings, strips `item.started`/`item.completed`, clears stderr, forwards `--prompt=<TEXT>`.
    let out = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--json",
            "run",
            "--base",
            "main",
            "--fresh",
            "--instructions",
            ".coderabbit.yaml",
            "--instructions",
            "rules.md",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let env = parse_envelope(&out);
    assert_eq!(env["ok"], true);
    assert_eq!(env["warnings"].as_array().unwrap().len(), 0);
    assert_eq!(env["data"]["action"], "completed");
    assert_eq!(env["data"]["exit_code"], 1);
    assert_eq!(env["data"]["stderr"], "");
    let stdout_str = env["data"]["stdout"].as_str().unwrap();
    assert!(stdout_str.contains("review.started"));
    assert!(stdout_str.contains("review.completed"));
    assert!(stdout_str.contains("Reintroduces ETXTBSY risk"));
    assert!(
        !stdout_str.contains("item.started")
            && !stdout_str.contains("item.completed")
            && !stdout_str.contains("review.heartbeat"),
        "expected item.* and review.heartbeat progress frames stripped by default: {stdout_str}"
    );
    let recorded_argv = fs::read_to_string(&argv_dump).unwrap();
    assert!(
        recorded_argv.contains("--prompt=- Check concurrency hazards\n- Verify error handling"),
        "expected single --prompt=<TEXT> arg excluding .coderabbit.yaml, got:\n{recorded_argv}"
    );
    assert!(!recorded_argv.contains("version: 3"));

    // 2. `--raw-stdout` + `--include-stderr` preserves item.* frames and stderr.
    let raw_out = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--json",
            "run",
            "--base",
            "main",
            "--raw-stdout",
            "--include-stderr",
        ])
        .output()
        .unwrap();
    assert_eq!(raw_out.status.code(), Some(0));
    let raw_env = parse_envelope(&raw_out);
    let raw_stdout = raw_env["data"]["stdout"].as_str().unwrap();
    assert!(raw_stdout.contains("item.started"));
    assert!(raw_stdout.contains("item.completed"));
    assert!(raw_stdout.contains("review.heartbeat"));
    assert!(
        raw_env["data"]["stderr"]
            .as_str()
            .unwrap()
            .contains("noisy stderr trace")
    );

    // 3. Oversized `--instructions` (>24 KiB) warns in `--json` `warnings[]` and omits `--prompt`.
    let over_out = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--json",
            "run",
            "--base",
            "main",
            "--instructions",
            "huge.md",
        ])
        .output()
        .unwrap();
    assert_eq!(over_out.status.code(), Some(0));
    let over_env = parse_envelope(&over_out);
    let warnings = over_env["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "warnings={warnings:?}");
    let w = warnings[0].as_str().unwrap();
    assert!(
        w.contains("omitted `--instructions` for `cubic-cli`"),
        "{w}"
    );
    assert!(w.contains("24576-byte limit"), "{w}");
    let recorded_over_argv = fs::read_to_string(&argv_dump).unwrap();
    assert!(!recorded_over_argv.contains("--prompt"));

    // 4. Symlinked `--instructions` fails closed with exit 3 before spawning.
    let sym_out = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--json",
            "run",
            "--base",
            "main",
            "--instructions",
            "link.md",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sym_out.status.code(),
        Some(i32::from(exit_code::OVERWRITE_OR_SYMLINK))
    );

    // 5. Profile `argv` already specifying `-p` / `--prompt` fails closed with exit 2.
    let conflict_cfg = dir.path().join("conflict.toml");
    fs::write(
        &conflict_cfg,
        format!(
            r#"
schema_version = 1
default_order = ["cubic-cli"]

[profiles.cubic-cli]
kind = "cubic-cli"
bucket = "cubic-cli"
argv = [{bin}, "review", "--base", "{{base}}", "--output-format", "stream-json", "-p", "custom"]
"#,
            bin = toml_path(&fake_cubic)
        ),
    )
    .unwrap();
    let conflict_out = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            conflict_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--json",
            "run",
            "--base",
            "main",
            "--instructions",
            "rules.md",
        ])
        .output()
        .unwrap();
    assert_eq!(
        conflict_out.status.code(),
        Some(i32::from(exit_code::USAGE_OR_VALIDATION))
    );
    let conflict_env = parse_envelope(&conflict_out);
    assert!(
        conflict_env["error"]["message"]
            .as_str()
            .unwrap()
            .contains("-p`/`--prompt")
    );

    // 6. `secondchair doctor --json` recognizes `cubic-cli` and probes `--version`.
    let doc_out = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--json",
            "doctor",
        ])
        .output()
        .unwrap();
    assert_eq!(
        doc_out.status.code(),
        Some(0),
        "doctor stderr: {}",
        String::from_utf8_lossy(&doc_out.stderr)
    );
    let doc_env = parse_envelope(&doc_out);
    let profiles = doc_env["data"]["local"]["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["kind"], "cubic-cli");
    assert_eq!(profiles[0]["version"], "1.14.2");
}

#[tokio::test]
async fn rate_limited_cubic_cascades_and_records_cooldown_in_store() {
    let dir = tempdir().unwrap();
    let clock = Arc::new(FixedClock::new(utc(2026, 12, 29, 20, 0, 0)));
    let rt = runtime_with_instructions(dir.path(), Vec::new());

    let rl_script = write_fixture_script(
        dir.path(),
        "cubic_rl",
        "{\"type\":\"review.failed\",\"outcome\":\"failed\",\"error\":{\"code\":\"rate_limited\",\"message\":\"Rate limit exceeded. Retry after 10m\"}}\n",
        1,
    );
    let fb_script = write_fixture_script(dir.path(), "fb_ok", FIXTURE_STREAM_CLEAN, 0);

    let p_primary = LocalProfileConfig::CubicCli(cubic_profile(
        "cubic-primary",
        vec![
            rl_script,
            "review".to_owned(),
            "--output-format".to_owned(),
            "stream-json".to_owned(),
        ],
    ));
    let p_fb = LocalProfileConfig::CubicCli(cubic_profile(
        "cubic-fallback",
        vec![
            fb_script,
            "review".to_owned(),
            "--output-format".to_owned(),
            "stream-json".to_owned(),
        ],
    ));
    let id_primary = ProviderName::try_from("cubic-primary").unwrap();
    let id_fb = ProviderName::try_from("cubic-fallback").unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("cascade.json"), clock);

    let report = run_local(
        &[(&id_primary, &p_primary), (&id_fb, &p_fb)],
        &store,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(report.exit_code(), exit_code::SUCCESS);
    match report {
        LocalRunReport::Completed {
            profile, attempts, ..
        } => {
            assert_eq!(profile.as_str(), "cubic-fallback");
            assert_eq!(attempts.len(), 2);
            assert!(matches!(
                attempts[0].outcome,
                LocalAttemptOutcome::RateLimited {
                    scope: LimitScope::RollingWindow,
                    retry_after_seconds: Some(600),
                    ..
                }
            ));
        }
        other => panic!("expected cascade Completed on fallback, got {other:?}"),
    }

    // Second dry-run skips primary due to cooldown.
    let dry = run_local(
        &[(&id_primary, &p_primary), (&id_fb, &p_fb)],
        &store,
        &rt,
        LocalRunOptions { dry_run: true },
    )
    .await
    .unwrap();
    match dry {
        LocalRunReport::DryRunSelected {
            profile, skipped, ..
        } => {
            assert_eq!(profile.as_str(), "cubic-fallback");
            assert_eq!(skipped.len(), 1);
            assert!(matches!(skipped[0].reason, SkipReason::Cooldown { .. }));
        }
        other => panic!("expected DryRunSelected on fallback, got {other:?}"),
    }
}
