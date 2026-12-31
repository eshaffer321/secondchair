//! End-to-end integration tests for the `codex-cli` local adapter,
//! sanitized `codex-cli 0.179.0` fixture replays, and failover cascades.

#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use chrono::{DateTime, TimeZone, Utc};
use secondchair::clock::Clock;
use secondchair::config::{
    DEFAULT_CODEX_BINARY, DEFAULT_CODEX_TIMEOUT_SECONDS, LocalProfileConfig, RepoConfig,
    UserConfig, resolve_local_profiles,
};
use secondchair::env::EnvLookup;
use secondchair::error::{ConfigError, ValidationError, exit_code};
use secondchair::local::state::{CooldownReason, FileLocalStore};
use secondchair::local::subprocess::MAX_OUTPUT_BYTES;
use secondchair::local::{
    LocalAttemptOutcome, LocalRunOptions, LocalRunReport, LocalRuntime, run_local,
};
use secondchair::types::{BucketId, LimitScope, ProviderKind};
use tempfile::tempdir;

const STREAM_CLEAN_FIXTURE: &str = include_str!("fixtures/codex/stream_clean.ndjson");
const STREAM_FINDINGS_FIXTURE: &str = include_str!("fixtures/codex/stream_findings.ndjson");
const INVALID_MODEL_FIXTURE: &str = include_str!("fixtures/codex/invalid_model.ndjson");
const UNAUTHENTICATED_STDERR_FIXTURE: &str = include_str!("fixtures/codex/unauthenticated.stderr");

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
        if let Ok(user) = std::env::var("USER") {
            map.insert("USER".to_owned(), user);
        }
        map.insert("TMPDIR".to_owned(), "/tmp".to_owned());
        Self(map)
    }

    fn with(mut self, key: &str, value: &str) -> Self {
        self.0.insert(key.to_owned(), value.to_owned());
        self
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
struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

fn fixed_clock() -> Arc<dyn Clock> {
    Arc::new(FixedClock(
        Utc.with_ymd_and_hms(2026, 12, 31, 4, 0, 0).unwrap(),
    ))
}

fn write_script(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    let content = format!("#!/bin/sh\nset -eu\n{body}\n");
    common::write_executable(&path, &content);
    path.to_str().unwrap().to_owned()
}

fn init_git_repo(dir: &Path, add_change: bool) {
    common::init_git_repo(dir, "main", "lib.rs", "pub fn alpha() -> i32 { 1 }\n");
    if add_change {
        fs::write(
            dir.join("lib.rs"),
            "pub fn alpha() -> i32 { 2 }\npub fn beta() -> i32 { 3 }\n",
        )
        .unwrap();
    }
}

fn runtime_for(repo: &Path, env: MapEnv) -> LocalRuntime {
    LocalRuntime {
        worktree_root: repo.to_path_buf(),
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
    }
}

#[test]
fn config_defaults_validation_redacted_debug_and_repo_rejection() {
    let toml = r#"
schema_version = 1
default_order = ["codex"]

[profiles.codex]
kind = "codex-cli"
bucket = "codex-personal"
"#;
    let cfg = UserConfig::from_toml_str(toml).unwrap();
    let prof = &cfg.profiles["codex"];
    assert_eq!(prof.kind(), ProviderKind::CodexCli);
    assert_eq!(prof.program(), Some(DEFAULT_CODEX_BINARY));
    assert_eq!(prof.argv(), None);
    assert_eq!(prof.timeout_seconds(), DEFAULT_CODEX_TIMEOUT_SECONDS);
    let LocalProfileConfig::CodexCli(codex) = prof else {
        panic!("expected CodexCli profile");
    };
    assert_eq!(codex.model, None);
    assert_eq!(codex.prompt, None);

    // Redacted Debug never prints binary, prompt, api_key_env, or env_passthrough.
    let secret_toml = r#"
schema_version = 1
[profiles.codex]
kind = "codex-cli"
bucket = "codex-personal"
binary = "/opt/sentinel-bin/codex"
model = "gpt-test-model"
prompt = "sentinel-prompt-text"
api_key_env = "SENTINEL_CODEX_KEY_NAME"
env_passthrough = ["SENTINEL_PASSTHROUGH"]
"#;
    let secret_cfg = UserConfig::from_toml_str(secret_toml).unwrap();
    let dbg = format!("{:?}", secret_cfg.profiles["codex"]);
    for needle in [
        "sentinel-bin",
        "sentinel-prompt-text",
        "SENTINEL_CODEX_KEY_NAME",
        "SENTINEL_PASSTHROUGH",
    ] {
        assert!(!dbg.contains(needle), "Debug leaked `{needle}`: {dbg}");
    }
    assert!(dbg.contains("gpt-test-model"));

    // Rejects invalid binary / forbidden shell / invalid model / invalid prompt / unknown field / bad stdin cap.
    for (label, extra, expected_variant) in [
        ("forbidden shell", r#"binary = "/bin/sh""#, "shell"),
        ("whitespace binary", r#"binary = " codex ""#, "binary"),
        ("leading-dash model", r#"model = "--json""#, "model"),
        ("whitespace model", r#"model = "gpt 5""#, "model"),
        ("empty model", r#"model = """#, "model"),
        ("blank prompt", r#"prompt = "   ""#, "prompt"),
        ("zero stdin cap", "max_stdin_bytes = 0", "stdin"),
        ("unknown field", "bogus = true", "unknown"),
    ] {
        let bad = format!(
            "schema_version = 1\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"b\"\n{extra}\n"
        );
        let err = UserConfig::from_toml_str(&bad).expect_err(label);
        match expected_variant {
            "shell" => assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::ShellCommandForbidden { .. })
                ),
                "{label}: {err:?}"
            ),
            "binary" => assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidCodexBinary { .. })
                ),
                "{label}: {err:?}"
            ),
            "model" => assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidCodexModel { .. })
                ),
                "{label}: {err:?}"
            ),
            "prompt" => assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidCodexPrompt { .. })
                ),
                "{label}: {err:?}"
            ),
            "stdin" => assert!(
                matches!(
                    err,
                    ConfigError::Validation(ValidationError::InvalidMaxStdinBytes { .. })
                ),
                "{label}: {err:?}"
            ),
            "unknown" => assert!(
                matches!(err, ConfigError::TomlParse { .. }),
                "{label}: {err:?}"
            ),
            _ => unreachable!(),
        }
    }

    // RepoConfig rejects codex-cli under [[providers]] (ADR-006).
    let repo_toml = r#"
schema_version = 1
[[providers]]
name = "codex"
kind = "codex-cli"
"#;
    assert!(matches!(
        RepoConfig::from_toml_str(repo_toml),
        Err(ConfigError::TomlParse { .. })
    ));
}

#[tokio::test]
async fn stream_clean_fixture_unwraps_last_agent_message_and_verifies_exact_argv_and_stdin() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let argv_log = dir.path().join("argv.log");
    let stdin_log = dir.path().join("stdin.log");
    let fixture_path = dir.path().join("clean.ndjson");
    fs::write(&fixture_path, STREAM_CLEAN_FIXTURE).unwrap();

    let codex_bin = write_script(
        dir.path(),
        "codex-stub",
        &format!(
            "printf '%s\\n' \"$@\" > '{}'\ncat > '{}'\ncat '{}'\nprintf 'WARNING: noisy trace\\n' >&2",
            argv_log.display(),
            stdin_log.display(),
            fixture_path.display()
        ),
    );

    let toml = format!(
        r#"
schema_version = 1
default_order = ["codex"]

[profiles.codex]
kind = "codex-cli"
bucket = "codex-b"
binary = "{codex_bin}"
model = "model-with-{{base}}-literal"
"#
    );
    let cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&cfg, None).unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("state.json"), fixed_clock());

    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo, MapEnv::base_unix()),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    let LocalRunReport::Completed { stdout, stderr, .. } = report else {
        panic!("expected Completed, got {report:?}");
    };
    // Must unwrap the LAST agent_message, NOT the interim preamble.
    assert!(stdout.starts_with("No actionable issues found."));
    assert!(!stdout.contains("Checking transport error constructors"));
    assert!(stderr.contains("WARNING: noisy trace"));

    // Verify exact argv ordering: -m <model> (no placeholder substitution!) before `-`.
    let recorded_argv: Vec<String> = fs::read_to_string(&argv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        recorded_argv,
        vec![
            "exec",
            "--sandbox",
            "read-only",
            "--ephemeral",
            "--ignore-user-config",
            "--ignore-rules",
            "--no-subagents",
            "--json",
            "-m",
            "model-with-{base}-literal",
            "-",
        ]
    );

    // Verify stdin carries default read-only/no-build prompt, base ref, and untrusted diff.
    let stdin_text = fs::read_to_string(&stdin_log).unwrap();
    assert!(stdin_text.contains("Do NOT modify files and do NOT run build or test commands"));
    assert!(stdin_text.contains("Base ref: main"));
    assert!(stdin_text.contains("pub fn beta() -> i32 { 3 }"));
}

#[tokio::test]
async fn stream_findings_fixture_completes_and_review_prose_with_rate_limit_does_not_fail() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let findings_path = dir.path().join("findings.ndjson");
    fs::write(&findings_path, STREAM_FINDINGS_FIXTURE).unwrap();

    let bin = write_script(
        dir.path(),
        "codex-findings",
        &format!("cat >/dev/null\ncat '{}'", findings_path.display()),
    );
    let toml = format!(
        "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"cb\"\nbinary = \"{bin}\"\n"
    );
    let cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&cfg, None).unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("state.json"), fixed_clock());

    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo, MapEnv::base_unix()),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    let LocalRunReport::Completed { stdout, .. } = report else {
        panic!("expected Completed, got {report:?}");
    };
    assert!(stdout.contains("Incorrect receipt eviction guarantee"));
    assert!(!stdout.contains("Inspecting reconcile and receipt eviction paths"));

    // Even if exit 0 fails with missing turn.completed, prose mentioning "rate limit 429"
    // must NOT be classified as RateLimited.
    let prose_path = dir.path().join("prose_rl.ndjson");
    fs::write(
        &prose_path,
        concat!(
            "{\"type\":\"turn.started\"}\n",
            "{\"type\":\"item.completed\",\"item\":{\"id\":\"i1\",\"type\":\"agent_message\",\"text\":\"Bug: rate limit 429 quota exceeded handling is broken\"}}\n",
        ),
    )
    .unwrap();
    let prose_bin = write_script(
        dir.path(),
        "codex-prose",
        &format!("cat >/dev/null\ncat '{}'", prose_path.display()),
    );
    let prose_toml = format!(
        "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"cb2\"\nbinary = \"{prose_bin}\"\n"
    );
    let cfg2 = UserConfig::from_toml_str(&prose_toml).unwrap();
    let profiles2 = resolve_local_profiles(&cfg2, None).unwrap();
    let report2 = run_local(
        &profiles2,
        &store,
        &runtime_for(&repo, MapEnv::base_unix()),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        report2,
        LocalRunReport::AllFailed { ref attempts, .. }
            if matches!(
                attempts[0].outcome,
                LocalAttemptOutcome::FailedTransient { ref reason, .. }
                    if reason.contains("without emitting turn.completed")
            )
    ));
}

#[tokio::test]
async fn empty_diff_skips_subprocess_and_releases_quota() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, false);

    let marker = dir.path().join("invoked");
    let bin = write_script(
        dir.path(),
        "codex-empty",
        &format!("touch '{}'\nexit 1", marker.display()),
    );
    let toml = format!(
        "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"cb\"\nhourly_cap = 1\nbinary = \"{bin}\"\n"
    );
    let cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&cfg, None).unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("state.json"), fixed_clock());

    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo, MapEnv::base_unix()),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(
        report,
        LocalRunReport::Completed {
            review_skipped: true,
            exit_code: 0,
            ..
        }
    ));
    assert!(
        !marker.exists(),
        "codex must not be spawned on an empty diff"
    );
    let state = store.load().await.unwrap();
    let bucket_id = BucketId::try_from("cb").unwrap();
    assert_eq!(
        state
            .buckets
            .get(&bucket_id)
            .map_or(0, |b| b.dispatch_timestamps.len()),
        0,
        "empty-diff skip must release quota reservation"
    );
}

#[tokio::test]
async fn filtered_diff_includes_omitted_metadata_in_stdin_payload() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);
    fs::write(repo.join("ignored.gen.rs"), "pub fn generated() {}\n").unwrap();

    let stdin_log = dir.path().join("stdin.log");
    let fixture_path = dir.path().join("clean.ndjson");
    fs::write(&fixture_path, STREAM_CLEAN_FIXTURE).unwrap();
    let bin = write_script(
        dir.path(),
        "codex-filter",
        &format!(
            "cat > '{}'\ncat '{}'",
            stdin_log.display(),
            fixture_path.display()
        ),
    );
    let toml = format!(
        "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"cb\"\nbinary = \"{bin}\"\n"
    );
    let cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&cfg, None).unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("state.json"), fixed_clock());

    // Untracked files aren't in `git diff main`, so stage & modify a tracked ignored file
    // plus a tracked minified file (>16 KiB single line) to exercise both filter branches.
    fs::write(repo.join("bundle.min.js"), "var a=1;\n").unwrap();
    common::run_git(&repo, &["add", "ignored.gen.rs", "bundle.min.js"]);
    common::run_git(&repo, &["commit", "-m", "add generated"]);
    fs::write(repo.join("ignored.gen.rs"), "pub fn generated_v2() {}\n").unwrap();
    fs::write(
        repo.join("bundle.min.js"),
        format!("var a='{}';\n", "x".repeat(20 * 1024)),
    )
    .unwrap();

    let mut rt = runtime_for(&repo, MapEnv::base_unix());
    rt.review_ignore = vec!["*.gen.rs".to_owned()];

    let report = run_local(&profiles, &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    assert!(matches!(report, LocalRunReport::Completed { .. }));
    let stdin_text = fs::read_to_string(&stdin_log).unwrap();
    assert!(!stdin_text.contains("generated_v2"));
    assert!(stdin_text.contains("pub fn beta() -> i32 { 3 }"));
    assert!(stdin_text.contains("ignored.gen.rs"));
    assert!(stdin_text.contains("bundle.min.js"));
    if let LocalRunReport::Completed { attempts, .. } = report {
        let df = attempts[0]
            .diff_filter
            .as_ref()
            .expect("diff_filter summary recorded");
        assert!(df.ignored_files_count >= 1);
        assert!(df.omitted_files_count >= 1);
    }
}

#[tokio::test]
async fn oversized_final_agent_message_line_under_10mib_is_not_dropped_and_turn_failed_beats_warning()
 {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    // F1: interim <2 MiB preamble + final >2 MiB agent_message + turn.completed (total <10 MiB).
    let oversized_text = format!("FINAL_LARGE_REVIEW: {}", "a".repeat(2 * 1024 * 1024 + 4096));
    let ndjson_path = dir.path().join("oversized_line.ndjson");
    let lines = format!(
        "{}\n{}\n{}\n",
        serde_json::json!({
            "type": "item.completed",
            "item": { "id": "i1", "type": "agent_message", "text": "interim preamble" }
        }),
        serde_json::json!({
            "type": "item.completed",
            "item": { "id": "i2", "type": "agent_message", "text": oversized_text }
        }),
        serde_json::json!({ "type": "turn.completed" }),
    );
    fs::write(&ndjson_path, lines).unwrap();
    let big_msg_bin = write_script(
        dir.path(),
        "codex-big-msg",
        &format!("cat >/dev/null\ncat '{}'", ndjson_path.display()),
    );
    let cfg = UserConfig::from_toml_str(&format!(
        "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"b1\"\nbinary = \"{big_msg_bin}\"\n"
    ))
    .unwrap();
    let profiles = resolve_local_profiles(&cfg, None).unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("state.json"), fixed_clock());
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo, MapEnv::base_unix()),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    let LocalRunReport::Completed { stdout, .. } = report else {
        panic!("expected Completed, got {report:?}");
    };
    assert!(stdout.starts_with("FINAL_LARGE_REVIEW: "));
    assert!(!stdout.contains("interim preamble"));

    // F2: non-fatal `error` mentioning "rate limit" must NOT override terminal `turn.failed` config error.
    let f2_bin = write_script(
        dir.path(),
        "codex-f2",
        "cat >/dev/null\n\
         printf '{\"type\":\"error\",\"message\":\"reconnecting after rate limit\"}\\n'\n\
         printf '{\"type\":\"turn.failed\",\"error\":{\"message\":\"The bad-model model is not supported when using Codex with a ChatGPT account.\"}}\\n'\n\
         exit 1",
    );
    let cfg2 = UserConfig::from_toml_str(&format!(
        "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"b2\"\nbinary = \"{f2_bin}\"\n"
    ))
    .unwrap();
    let profiles2 = resolve_local_profiles(&cfg2, None).unwrap();
    let report2 = run_local(
        &profiles2,
        &store,
        &runtime_for(&repo, MapEnv::base_unix()),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            report2,
            LocalRunReport::AllFailed { ref attempts, .. }
                if matches!(attempts[0].outcome, LocalAttemptOutcome::FailedConfig { .. })
        ),
        "expected FailedConfig from terminal turn.failed, got {report2:?}"
    );

    // F2b: quoted model name containing `rate_limit` must still classify as FailedConfig.
    let quoted_bin = write_script(
        dir.path(),
        "codex-quoted-rl",
        "cat >/dev/null\n\
         printf '{\"type\":\"turn.failed\",\"error\":{\"message\":\"The '\''rate_limit-model'\'' model is not supported when using Codex with a ChatGPT account.\"}}\\n'\n\
         exit 1",
    );
    let cfg3 = UserConfig::from_toml_str(&format!(
        "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"b3\"\nbinary = \"{quoted_bin}\"\n"
    ))
    .unwrap();
    let profiles3 = resolve_local_profiles(&cfg3, None).unwrap();
    let report3 = run_local(
        &profiles3,
        &store,
        &runtime_for(&repo, MapEnv::base_unix()),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            report3,
            LocalRunReport::AllFailed { ref attempts, .. }
                if matches!(attempts[0].outcome, LocalAttemptOutcome::FailedConfig { .. })
        ),
        "expected FailedConfig for quoted model name containing rate_limit, got {report3:?}"
    );
}

#[tokio::test]
async fn oversized_final_message_past_10mib_fails_closed_instead_of_returning_preamble() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let ndjson_path = dir.path().join("truncated_oversized_final.ndjson");
    let big_tool_pad = "x".repeat(1024);
    let mut content = String::new();
    content.push_str(
        "{\"type\":\"item.completed\",\"item\":{\"id\":\"i1\",\"type\":\"agent_message\",\"text\":\"interim preamble\"}}\n",
    );
    for idx in 0..((MAX_OUTPUT_BYTES / 1024) + 128) {
        content.push_str(&format!(
            "{{\"type\":\"item.completed\",\"item\":{{\"id\":\"c{idx}\",\"type\":\"command_execution\",\"aggregated_output\":\"{big_tool_pad}\"}}}}\n"
        ));
    }
    let oversized_text = "a".repeat(2 * 1024 * 1024 + 4096);
    content.push_str(&format!(
        "{}\n",
        serde_json::json!({
            "type": "item.completed",
            "item": { "id": "i2", "type": "agent_message", "text": oversized_text }
        })
    ));
    content.push_str("{\"type\":\"turn.completed\"}\n");
    fs::write(&ndjson_path, content).unwrap();

    let bin = write_script(
        dir.path(),
        "codex-trunc-drop",
        &format!("cat >/dev/null\ncat '{}'", ndjson_path.display()),
    );
    let cfg = UserConfig::from_toml_str(&format!(
        "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"b-drop\"\nbinary = \"{bin}\"\n"
    ))
    .unwrap();
    let profiles = resolve_local_profiles(&cfg, None).unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("state.json"), fixed_clock());
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo, MapEnv::base_unix()),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(
            report,
            LocalRunReport::AllFailed { ref attempts, .. }
                if matches!(
                    attempts[0].outcome,
                    LocalAttemptOutcome::FailedTransient { ref reason, .. }
                        if reason.contains("oversized final review message")
                )
        ),
        "expected FailedTransient when final >2MiB message dropped past 10MiB, got {report:?}"
    );
}

#[tokio::test]
async fn large_stdout_past_10mib_still_unwraps_terminal_agent_message() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let big_line_count = (MAX_OUTPUT_BYTES / 1024) + 512;
    let bin = write_script(
        dir.path(),
        "codex-big",
        &format!(
            "cat >/dev/null\n\
             pad=$(printf '%01024d' 0)\n\
             i=0\n\
             while [ \"$i\" -lt {big_line_count} ]; do\n\
               printf '{{\"type\":\"item.completed\",\"item\":{{\"id\":\"x\",\"type\":\"command_execution\",\"aggregated_output\":\"%s\"}}}}\\n' \"$pad\"\n\
               i=$((i + 1))\n\
             done\n\
             printf '{{\"type\":\"item.completed\",\"item\":{{\"id\":\"final\",\"type\":\"agent_message\",\"text\":\"Final review survived >10MiB stream.\"}}}}\\n'\n\
             printf '{{\"type\":\"turn.completed\"}}\\n'"
        ),
    );
    let toml = format!(
        "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"cb\"\nbinary = \"{bin}\"\n"
    );
    let cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&cfg, None).unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("state.json"), fixed_clock());

    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo, MapEnv::base_unix()),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    let LocalRunReport::Completed { stdout, .. } = report else {
        panic!("expected Completed past 10MiB, got {report:?}");
    };
    assert_eq!(stdout, "Final review survived >10MiB stream.\n");
}

#[tokio::test]
async fn fixtures_and_fail_closed_cases_cascade_and_redact_sentinels() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let invalid_model_path = dir.path().join("invalid_model.ndjson");
    fs::write(&invalid_model_path, INVALID_MODEL_FIXTURE).unwrap();
    let unauth_path = dir.path().join("unauth.stderr");
    fs::write(&unauth_path, UNAUTHENTICATED_STDERR_FIXTURE).unwrap();
    let clean_path = dir.path().join("clean.ndjson");
    fs::write(&clean_path, STREAM_CLEAN_FIXTURE).unwrap();

    let inv_bin = write_script(
        dir.path(),
        "codex-inv",
        &format!(
            "cat >/dev/null\ncat '{}'\nexit 1",
            invalid_model_path.display()
        ),
    );
    let unauth_bin = write_script(
        dir.path(),
        "codex-unauth",
        &format!(
            "cat >/dev/null\ncat '{}' >&2\nexit 1",
            unauth_path.display()
        ),
    );
    let rl_bin = write_script(
        dir.path(),
        "codex-rl",
        "cat >/dev/null\n\
         printf '{\"type\":\"turn.failed\",\"error\":{\"message\":\"Rate limit exceeded for sk-sentinel-secret. Retry after 15 minutes.\"}}\\n'\n\
         exit 1",
    );
    let turn_failed_exit0_bin = write_script(
        dir.path(),
        "codex-tf0",
        "cat >/dev/null\n\
         printf '{\"type\":\"item.completed\",\"item\":{\"id\":\"a\",\"type\":\"agent_message\",\"text\":\"interim\"}}\\n'\n\
         printf '{\"type\":\"turn.failed\",\"error\":{\"message\":\"unexpected backend abort\"}}\\n'\n\
         exit 0",
    );
    let empty_agent_bin = write_script(
        dir.path(),
        "codex-empty-msg",
        "cat >/dev/null\nprintf '{\"type\":\"turn.completed\"}\\n'",
    );
    let fallback_bin = write_script(
        dir.path(),
        "codex-fb",
        &format!("cat >/dev/null\ncat '{}'", clean_path.display()),
    );

    let toml = format!(
        r#"
schema_version = 1
default_order = ["inv", "unauth", "rl", "tf0", "empty", "fb"]

[profiles.inv]
kind = "codex-cli"
bucket = "b-inv"
binary = "{inv_bin}"

[profiles.unauth]
kind = "codex-cli"
bucket = "b-unauth"
binary = "{unauth_bin}"

[profiles.rl]
kind = "codex-cli"
bucket = "b-rl"
binary = "{rl_bin}"
api_key_env = "CODEX_API_KEY"

[profiles.tf0]
kind = "codex-cli"
bucket = "b-tf0"
binary = "{turn_failed_exit0_bin}"

[profiles.empty]
kind = "codex-cli"
bucket = "b-empty"
binary = "{empty_agent_bin}"

[profiles.fb]
kind = "codex-cli"
bucket = "b-fb"
binary = "{fallback_bin}"
"#
    );
    let cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&cfg, None).unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("state.json"), fixed_clock());

    let env = MapEnv::base_unix().with("CODEX_API_KEY", "sk-sentinel-secret");
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo, env),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    let LocalRunReport::Completed {
        attempts, stdout, ..
    } = report
    else {
        panic!("expected Completed via fallback, got {report:?}");
    };
    assert_eq!(attempts.len(), 6);
    assert!(matches!(
        attempts[0].outcome,
        LocalAttemptOutcome::FailedConfig { .. }
    ));
    assert!(matches!(
        attempts[1].outcome,
        LocalAttemptOutcome::FailedConfig { .. }
    ));
    assert!(matches!(
        attempts[2].outcome,
        LocalAttemptOutcome::RateLimited {
            scope: LimitScope::RollingWindow,
            retry_after_seconds: Some(900),
            ..
        }
    ));
    assert!(matches!(
        attempts[3].outcome,
        LocalAttemptOutcome::FailedTransient { ref reason, .. }
            if reason.contains("turn.failed")
    ));
    assert!(matches!(
        attempts[4].outcome,
        LocalAttemptOutcome::FailedTransient { ref reason, .. }
            if reason.contains("empty review response")
    ));
    assert!(matches!(
        attempts[5].outcome,
        LocalAttemptOutcome::Completed { .. }
    ));
    assert!(stdout.starts_with("No actionable issues found."));

    // Sentinel secret never leaks in serialized JSON report.
    let json = serde_json::to_string(&attempts).unwrap();
    assert!(
        !json.contains("sk-sentinel-secret"),
        "leaked secret: {json}"
    );

    // Confirm rate-limit cooldown persisted.
    let state = store.load().await.unwrap();
    let rl_bucket = BucketId::try_from("b-rl").unwrap();
    assert_eq!(
        state.buckets[&rl_bucket].cooldown_reason,
        Some(CooldownReason::RateLimited)
    );
    assert!(state.buckets[&rl_bucket].cooldown_until.is_some());
}

#[test]
fn cli_fresh_instructions_coderabbit_yaml_exclusion_and_symlink_refusal() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    fs::write(
        repo.join(".coderabbit.yaml"),
        "reviews:\n  auto_review:\n    enabled: false\n",
    )
    .unwrap();
    fs::create_dir_all(repo.join(".coderabbit/instructions")).unwrap();
    fs::write(
        repo.join(".coderabbit/instructions/rust.md"),
        "Enforce BTreeMap only.\n",
    )
    .unwrap();
    std::os::unix::fs::symlink("/etc/hosts", repo.join(".coderabbit/instructions/link.md"))
        .unwrap();

    let argv_log = dir.path().join("argv.log");
    let stdin_log = dir.path().join("stdin.log");
    let clean_path = dir.path().join("clean.ndjson");
    fs::write(&clean_path, STREAM_CLEAN_FIXTURE).unwrap();

    let bin = write_script(
        dir.path(),
        "codex-cli-bin",
        &format!(
            "printf '%s\\n' \"$@\" > '{}'\ncat > '{}'\ncat '{}'",
            argv_log.display(),
            stdin_log.display(),
            clean_path.display()
        ),
    );
    let user_cfg = dir.path().join("config.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"codex\"]\n[profiles.codex]\nkind = \"codex-cli\"\nbucket = \"cb\"\nbinary = \"{bin}\"\n"
        ),
    )
    .unwrap();
    let state_file = dir.path().join("state.json");
    let exe = env!("CARGO_BIN_EXE_secondchair");

    // 1. `--fresh` + `--instructions` with both `.coderabbit.yaml` and a real rule file:
    //    succeeds with zero warnings, excludes `.coderabbit.yaml`, and keeps instructions off argv.
    let ok = Command::new(exe)
        .current_dir(&repo)
        .env_remove("GITHUB_ACTIONS")
        .args([
            "run",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--base",
            "main",
            "--fresh",
            "--instructions",
            ".coderabbit.yaml",
            "--instructions",
            ".coderabbit/instructions/rust.md",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    let envelope: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(envelope["ok"], true);
    assert_eq!(envelope["warnings"], serde_json::json!([]));
    let stdin_text = fs::read_to_string(&stdin_log).unwrap();
    assert!(stdin_text.contains("Enforce BTreeMap only."));
    assert!(!stdin_text.contains("auto_review"));
    let argv_text = fs::read_to_string(&argv_log).unwrap();
    assert!(!argv_text.contains("BTreeMap"));

    // 2. Symlink instruction file is refused with exit 3.
    let sym = Command::new(exe)
        .current_dir(&repo)
        .env_remove("GITHUB_ACTIONS")
        .args([
            "run",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--base",
            "main",
            "--instructions",
            ".coderabbit/instructions/link.md",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sym.status.code(),
        Some(i32::from(exit_code::OVERWRITE_OR_SYMLINK))
    );
}
