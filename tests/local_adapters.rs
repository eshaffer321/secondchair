//! Stub-script and integration tests proving Slice 1A.3 invariants from
//! `docs/design/06-roadmap-and-verification.md` (§3 and §5 scenarios 11–12).

#[cfg(unix)]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::num::NonZeroU32;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeDelta, TimeZone, Utc};
use secondchair::clock::Clock;
use secondchair::config::{
    CodeRabbitCliProfile, CommandProfile, DEFAULT_MAX_STDIN_BYTES, LocalProfileConfig, StdinMode,
};
use secondchair::env::EnvLookup;
#[cfg(unix)]
use secondchair::env::OsEnv;
use secondchair::error::exit_code;
use secondchair::local::coderabbit_cli::{CodeRabbitCliAdapter, PAID_CREDITS_CONFIRMATION_REASON};
use secondchair::local::command::CommandAdapter;
use secondchair::local::state::{BucketCandidate, CooldownReason, FileLocalStore, SkipReason};
use secondchair::local::subprocess::{
    MAX_OUTPUT_BYTES, Placeholders, SubprocessOutcome, SubprocessSpec, resolve_argv, run_subprocess,
};
use secondchair::local::{
    LocalAdapter, LocalAttemptOutcome, LocalOutcome, LocalRunOptions, LocalRunReport, LocalRuntime,
    run_local,
};
use secondchair::types::{
    BucketId, CommitSha, CooldownKind, LimitScope, PrNumber, ProviderName, RepoSlug, ResetDay,
};
use tempfile::tempdir;

#[derive(Default, Clone)]
struct MapEnv(BTreeMap<String, String>);

impl MapEnv {
    fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self(
            pairs
                .into_iter()
                .map(|(k, v)| (k.into(), v.into()))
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

#[cfg(unix)]
fn system_path() -> String {
    std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_owned())
}

#[cfg(unix)]
fn write_script(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    common::write_executable(&path, &format!("#!/bin/sh\nset -eu\n{body}\n"));
    path.to_str().unwrap().to_owned()
}

#[cfg(unix)]
fn write_raw_script(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    common::write_executable(&path, &format!("#!/bin/sh\n{body}\n"));
    path.to_str().unwrap().to_owned()
}

#[cfg(unix)]
fn command_profile(bucket: &str, argv: Vec<String>) -> CommandProfile {
    CommandProfile {
        bucket: BucketId::try_from(bucket).unwrap(),
        argv,
        stdin_mode: StdinMode::None,
        max_stdin_bytes: DEFAULT_MAX_STDIN_BYTES,
        hourly_cap: Some(NonZeroU32::new(10).unwrap()),
        rolling_7d_cap: None,
        monthly_cap: Some(NonZeroU32::new(100).unwrap()),
        reset_day: ResetDay::default(),
        credits_per_dispatch: NonZeroU32::MIN,
        cooldown_minutes_fallback: 60,
        timeout_seconds: 30,
        api_key_env: None,
        env_passthrough: vec![],
        rate_limit_exit_codes: vec![],
        rate_limit_patterns: vec![],
    }
}

#[cfg(unix)]
fn coderabbit_profile(bucket: &str, argv: Vec<String>) -> CodeRabbitCliProfile {
    CodeRabbitCliProfile {
        bucket: BucketId::try_from(bucket).unwrap(),
        argv,
        hourly_cap: Some(NonZeroU32::new(10).unwrap()),
        rolling_7d_cap: None,
        monthly_cap: Some(NonZeroU32::new(100).unwrap()),
        reset_day: ResetDay::default(),
        credits_per_dispatch: NonZeroU32::MIN,
        cooldown_minutes_fallback: 60,
        timeout_seconds: 900,
        api_key_env: None,
        env_passthrough: vec![],
    }
}

#[cfg(unix)]
fn init_git_repo(dir: &Path, home: &Path) {
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", system_path())
            .env("HOME", home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-q", "-b", "main"]);
    fs::write(dir.join("hello.txt"), "initial line\n").unwrap();
    run_git(&["add", "hello.txt"]);
    run_git(&[
        "-c",
        "user.name=Test",
        "-c",
        "user.email=test@example.com",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "-m",
        "init",
    ]);
}

#[cfg(unix)]
fn assert_pid_dead_eventually(raw_pid: i32) {
    let pid = rustix::process::Pid::from_raw(raw_pid).expect("positive pid");
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if matches!(
            rustix::process::test_kill_process(pid),
            Err(rustix::io::Errno::SRCH)
        ) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "descendant process {raw_pid} is still alive after kill_process_group"
        );
        std::thread::sleep(Duration::from_millis(15));
    }
}

#[test]
fn placeholder_substitution_handles_pr_repo_sha_base_and_preserves_braces() {
    let repo = RepoSlug::try_from("acme/secondchair").unwrap();
    let sha = CommitSha::try_from("0123456789abcdef0123456789abcdef01234567").unwrap();
    let pr = PrNumber::try_from(128u64).unwrap();
    let placeholders = Placeholders {
        pr: Some(pr),
        repo: Some(&repo),
        head_sha: Some(&sha),
        base: "feat/my branch with spaces",
    };
    let argv = vec![
        "claude".to_owned(),
        "--settings".to_owned(),
        r#"{"disableAllHooks": true}"#.to_owned(),
        "PR {pr} on {repo} ({head_sha}) vs {base}".to_owned(),
    ];
    let (program, args) = resolve_argv(&argv, &placeholders).unwrap();
    assert_eq!(program, "claude");
    assert_eq!(args.len(), 3);
    assert_eq!(args[0], "--settings");
    assert_eq!(args[1], r#"{"disableAllHooks": true}"#);
    assert_eq!(
        args[2],
        format!("PR 128 on acme/secondchair ({sha}) vs feat/my branch with spaces")
    );
}

/// Consolidated Slice 1B.2 / 3.1 / 3.2 manifest and lockfile invariant contract.
#[test]
fn slice_1b2_manifest_contract() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest: toml::Value =
        toml::from_str(&fs::read_to_string(manifest_path).unwrap()).unwrap();

    let pkg = manifest["package"].as_table().unwrap();
    assert_eq!(
        pkg.get("edition").and_then(toml::Value::as_str),
        Some("2024")
    );
    assert_eq!(
        pkg.get("rust-version").and_then(toml::Value::as_str),
        Some("1.89")
    );
    assert_eq!(
        pkg.get("publish").and_then(toml::Value::as_bool),
        Some(false)
    );

    // `test-support` must exist as an opt-in empty feature and must never be enabled by `default`.
    let features_tbl = manifest["features"].as_table().unwrap();
    let expected_feature_keys: BTreeSet<&str> = ["test-support"].into_iter().collect();
    let actual_feature_keys: BTreeSet<&str> = features_tbl.keys().map(String::as_str).collect();
    assert_eq!(actual_feature_keys, expected_feature_keys);
    assert!(
        features_tbl["test-support"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "`test-support` feature must not pull in extra dependencies"
    );

    let deps = manifest["dependencies"].as_table().unwrap();
    let reqwest_tbl = deps
        .get("reqwest")
        .and_then(toml::Value::as_table)
        .expect("`reqwest` inline table must exist in [dependencies]");
    assert_eq!(
        reqwest_tbl.get("version").and_then(toml::Value::as_str),
        Some("0.13")
    );
    assert_eq!(
        reqwest_tbl
            .get("default-features")
            .and_then(toml::Value::as_bool),
        Some(false),
        "`reqwest` must set `default-features = false`"
    );
    let actual_reqwest_features: BTreeSet<&str> = reqwest_tbl
        .get("features")
        .and_then(toml::Value::as_array)
        .expect("`reqwest` must declare features")
        .iter()
        .map(|v| v.as_str().expect("feature name must be a string"))
        .collect();
    let expected_reqwest_features: BTreeSet<&str> = [
        "rustls",
        "json",
        "query",
        "http2",
        "charset",
        "system-proxy",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        actual_reqwest_features, expected_reqwest_features,
        "`reqwest` feature set must match 01 §2 exactly"
    );

    let dev_deps = manifest["dev-dependencies"].as_table().unwrap();
    fn dep_version<'a>(
        table: &'a toml::map::Map<String, toml::Value>,
        name: &str,
    ) -> Option<&'a str> {
        table.get(name).and_then(|v| {
            v.as_str().or_else(|| {
                v.as_table()
                    .and_then(|t| t.get("version"))
                    .and_then(toml::Value::as_str)
            })
        })
    }
    assert_eq!(dep_version(dev_deps, "proptest"), Some("1"));
    assert_eq!(dep_version(dev_deps, "wiremock"), Some("0.6"));
    let self_dev = dev_deps
        .get("secondchair")
        .and_then(toml::Value::as_table)
        .expect("self dev-dependency must activate `test-support` for integration tests");
    assert_eq!(
        self_dev.get("path").and_then(toml::Value::as_str),
        Some(".")
    );
    assert_eq!(
        self_dev
            .get("features")
            .and_then(toml::Value::as_array)
            .map(|arr| arr
                .iter()
                .filter_map(toml::Value::as_str)
                .collect::<Vec<_>>()),
        Some(vec!["test-support"])
    );

    assert_eq!(
        deps.get("sha2").and_then(toml::Value::as_str),
        Some("0.10"),
        "`sha2 = \"0.10\"` (default features) must exist in [dependencies]"
    );

    let saphyr_tbl = deps
        .get("serde-saphyr")
        .and_then(toml::Value::as_table)
        .expect("`serde-saphyr` inline table must exist in [dependencies]");
    assert_eq!(
        saphyr_tbl.get("version").and_then(toml::Value::as_str),
        Some("3.1")
    );
    assert_eq!(
        saphyr_tbl
            .get("default-features")
            .and_then(toml::Value::as_bool),
        Some(false),
        "`serde-saphyr` must set `default-features = false` (serialize-only)"
    );
    let actual_saphyr_features: BTreeSet<&str> = saphyr_tbl
        .get("features")
        .and_then(toml::Value::as_array)
        .expect("`serde-saphyr` must declare features")
        .iter()
        .map(|v| v.as_str().expect("feature name must be a string"))
        .collect();
    assert_eq!(
        actual_saphyr_features,
        BTreeSet::from(["serialize"]),
        "`serde-saphyr` must enable strictly `[\"serialize\"]` (never `deserialize`)"
    );

    let similar_tbl = deps
        .get("similar")
        .and_then(toml::Value::as_table)
        .expect("`similar` inline table must exist in [dependencies]");
    assert_eq!(
        similar_tbl.get("version").and_then(toml::Value::as_str),
        Some("3.2")
    );
    let actual_similar_features: BTreeSet<&str> = similar_tbl
        .get("features")
        .and_then(toml::Value::as_array)
        .expect("`similar` must declare features")
        .iter()
        .map(|v| v.as_str().expect("feature name must be a string"))
        .collect();
    assert_eq!(
        actual_similar_features,
        BTreeSet::from(["inline", "text"]),
        "`similar` must enable strictly `[\"inline\", \"text\"]`"
    );

    let check_table = |label: &str, section: &str, table: &toml::map::Map<String, toml::Value>| {
        for dep_only in ["reqwest", "serde-saphyr", "sha2", "similar"] {
            if table.contains_key(dep_only) {
                assert_eq!(
                    label, "dependencies",
                    "`{dep_only}` is allowed only in [dependencies], not [{label}]"
                );
            }
        }
        if section != "dev-dependencies" {
            for dev_only in ["proptest", "wiremock", "secondchair"] {
                assert!(
                    !table.contains_key(dev_only),
                    "`{dev_only}` is allowed only in [dev-dependencies], not [{label}]"
                );
            }
        }
        if let Some(serde_json) = table.get("serde_json").and_then(toml::Value::as_table)
            && let Some(features) = serde_json.get("features").and_then(toml::Value::as_array)
        {
            assert!(
                !features
                    .iter()
                    .any(|f| f.as_str() == Some("preserve_order")),
                "serde_json must not enable `preserve_order`"
            );
        }
    };
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(table) = manifest.get(section).and_then(toml::Value::as_table) {
            check_table(section, section, table);
        }
    }
    if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
        for (target_name, target_cfg) in targets {
            if let Some(target_table) = target_cfg.as_table() {
                for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(table) = target_table.get(section).and_then(toml::Value::as_table) {
                        check_table(&format!("target.{target_name}.{section}"), section, table);
                    }
                }
            }
        }
    }

    let lock_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock");
    let lock_text = fs::read_to_string(lock_path).unwrap();
    for required_locked in ["serde-saphyr", "similar", "sha2"] {
        let needle = format!("name = \"{required_locked}\"");
        assert!(
            lock_text.contains(&needle),
            "`{required_locked}` must be locked in Cargo.lock"
        );
    }
    assert!(
        !lock_text.contains("name = \"granit-parser\""),
        "`granit-parser` (serde-saphyr `deserialize` backend) must not appear in Cargo.lock"
    );
    let deps = manifest["dependencies"].as_table().unwrap();
    for required in ["async-trait", "tracing", "clap", "tracing-subscriber"] {
        assert!(deps.contains_key(required), "missing M1A dep `{required}`");
    }
    let tokio_features: Vec<&str> = deps["tokio"]["features"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(toml::Value::as_str)
        .collect();
    for feat in [
        "rt",
        "rt-multi-thread",
        "macros",
        "signal",
        "process",
        "time",
        "io-util",
    ] {
        assert!(
            tokio_features.contains(&feat),
            "tokio missing expected M1A feature `{feat}`"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn env_allowlist_strips_secrets_and_passes_only_allowed_vars_to_subprocess() {
    let dir = tempdir().unwrap();
    let script = write_script(dir.path(), "dump-env", "env | LC_ALL=C sort");

    let env = MapEnv::from_pairs([
        ("PATH", system_path()),
        ("HOME", "/tmp/fake-home".to_owned()),
        ("USER", "reviewer".to_owned()),
        ("LANG", "C.UTF-8".to_owned()),
        ("LC_ALL", "C".to_owned()),
        ("LC_TIME", "C".to_owned()),
        ("TERM", "dumb".to_owned()),
        ("TMPDIR", "/tmp".to_owned()),
        ("XDG_CONFIG_HOME", "/tmp/xdg-cfg".to_owned()),
        ("XDG_STATE_HOME", "/tmp/xdg-state".to_owned()),
        (
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
            "oidc-secret-must-be-stripped".to_owned(),
        ),
        ("AWS_ACCESS_KEY_ID", "AKIA-MUST-BE-STRIPPED".to_owned()),
        ("AWS_SECRET_ACCESS_KEY", "aws-secret-stripped".to_owned()),
        ("AWS_SESSION_TOKEN", "aws-session-stripped".to_owned()),
        ("CUSTOM_PASS", "passed-value".to_owned()),
        ("PROFILE_A_KEY", "secret-for-a".to_owned()),
        ("PROFILE_B_KEY", "secret-for-b-must-not-leak".to_owned()),
    ]);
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
        review_ignore: Vec::new(),
    };

    let mut profile = command_profile("bucket-a", vec![script]);
    profile.env_passthrough = vec!["CUSTOM_PASS".to_owned()];
    profile.api_key_env = Some("PROFILE_A_KEY".to_owned());

    let adapter = CommandAdapter::new(ProviderName::try_from("prof-a").unwrap(), profile);
    let outcome = adapter.run(&rt, Duration::from_secs(10)).await;
    let LocalOutcome::Completed { stdout, .. } = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };

    let seen: BTreeMap<&str, &str> = stdout
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();
    assert_eq!(seen.get("HOME"), Some(&"/tmp/fake-home"));
    assert_eq!(seen.get("LC_ALL"), Some(&"C"));
    assert_eq!(seen.get("LC_TIME"), Some(&"C"));
    assert_eq!(seen.get("XDG_CONFIG_HOME"), Some(&"/tmp/xdg-cfg"));
    assert_eq!(seen.get("XDG_STATE_HOME"), Some(&"/tmp/xdg-state"));
    assert_eq!(seen.get("CUSTOM_PASS"), Some(&"passed-value"));
    assert_eq!(seen.get("PROFILE_A_KEY"), Some(&"secret-for-a"));
    assert!(!seen.contains_key("ACTIONS_ID_TOKEN_REQUEST_TOKEN"));
    assert!(!seen.contains_key("AWS_ACCESS_KEY_ID"));
    assert!(!seen.contains_key("AWS_SECRET_ACCESS_KEY"));
    assert!(!seen.contains_key("AWS_SESSION_TOKEN"));
    assert!(!seen.contains_key("PROFILE_B_KEY"));
}

#[cfg(unix)]
#[tokio::test]
async fn placeholder_substitution_in_subprocess_does_not_split_words_or_mangle_json() {
    let dir = tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "print-args",
        "printf '%d\\n' \"$#\"\nfor a in \"$@\"; do printf '[%s]\\n' \"$a\"; done",
    );

    let repo = RepoSlug::try_from("octo/secondchair").unwrap();
    let sha = CommitSha::try_from("0123456789abcdef0123456789abcdef01234567").unwrap();
    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "feat/two words; $(id) {repo}".to_owned(),
        head_sha: Some(sha.clone()),
        repo: Some(repo),
        env: Arc::new(MapEnv::from_pairs([("PATH", system_path())])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    let profile = command_profile(
        "bucket-args",
        vec![
            script,
            "--settings".to_owned(),
            r#"{"disableAllHooks": true}"#.to_owned(),
            "Review {repo}@{head_sha} against {base}".to_owned(),
        ],
    );
    let adapter = CommandAdapter::new(ProviderName::try_from("args").unwrap(), profile);
    let LocalOutcome::Completed { stdout, .. } = adapter.run(&rt, Duration::from_secs(10)).await
    else {
        panic!("expected Completed");
    };
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "3", "must not word-split substituted elements");
    assert_eq!(lines[1], "[--settings]");
    assert_eq!(lines[2], r#"[{"disableAllHooks": true}]"#);
    assert_eq!(
        lines[3],
        format!("[Review octo/secondchair@{sha} against feat/two words; $(id) {{repo}}]")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn missing_api_key_env_returns_failed_config_refunds_and_cascades() {
    let dir = tempdir().unwrap();
    let state_path = dir.path().join("local-state.json");
    let now = utc(2026, 12, 17, 12, 0, 0);
    let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));

    let first_marker = dir.path().join("first-ran");
    let first_script = write_script(
        dir.path(),
        "first-tool",
        &format!("touch '{}' && echo first", first_marker.display()),
    );
    let second_script = write_script(dir.path(), "second-tool", "printf 'second-ok\\n'");

    let mut p1 = command_profile("b1", vec![first_script]);
    let aws_like_key = "AKIAIOSFODNN7EXAMPLE";
    p1.api_key_env = Some(aws_like_key.to_owned());
    let p2 = command_profile("b2", vec![second_script]);

    let id1 = ProviderName::try_from("primary").unwrap();
    let id2 = ProviderName::try_from("fallback").unwrap();
    let cfg1 = LocalProfileConfig::Command(p1);
    let cfg2 = LocalProfileConfig::Command(p2);

    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([("PATH", system_path())])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    let report = run_local(
        &[(&id1, &cfg1), (&id2, &cfg2)],
        &store,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(report.exit_code(), exit_code::SUCCESS);
    assert!(
        !first_marker.exists(),
        "first subprocess must not be spawned when api_key_env is missing"
    );
    let report_json = serde_json::to_string(&report).unwrap();
    assert!(
        !report_json.contains(aws_like_key),
        "api_key_env name must not leak into serialized report"
    );
    let LocalRunReport::Completed {
        profile, attempts, ..
    } = report
    else {
        panic!("expected Completed, got {report:?}");
    };
    assert_eq!(profile.as_str(), "fallback");
    assert!(matches!(
        &attempts[0].outcome,
        LocalAttemptOutcome::FailedConfig { reason }
            if reason.contains("api_key_env") && !reason.contains(aws_like_key)
    ));

    let state = store.load().await.unwrap();
    assert!(state.active_reservations.is_empty());
    assert!(state.buckets["b1"].dispatch_timestamps.is_empty());
    assert_eq!(state.buckets["b1"].monthly_count, 0);
    assert_eq!(state.buckets["b1"].cooldown_until, None);
    assert_eq!(state.buckets["b2"].dispatch_timestamps.len(), 1);
    assert_eq!(state.buckets["b2"].monthly_count, 1);
}

#[cfg(unix)]
#[tokio::test]
async fn git_diff_stdin_mode_pipes_diff_enforces_limit_and_handles_early_exit() {
    let dir = tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    let home_dir = dir.path().join("home");
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    init_git_repo(&repo_dir, &home_dir);

    fs::write(
        repo_dir.join("hello.txt"),
        "initial line\nadded reviewable line\n",
    )
    .unwrap();

    let cat_script = write_script(&bin_dir, "cat-stdin", "cat");
    let marker = dir.path().join("should-not-run");
    let guarded_script = write_script(
        &bin_dir,
        "guarded",
        &format!("touch '{}'", marker.display()),
    );
    let early_exit_script = write_raw_script(&bin_dir, "early-exit", "exit 75");

    let rt = LocalRuntime {
        worktree_root: repo_dir.clone(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([
            ("PATH", system_path()),
            ("HOME", home_dir.to_str().unwrap().to_owned()),
            ("PROFILE_SECRET", "must-not-reach-git".to_owned()),
        ])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    // Normal diff piped on stdin.
    let mut p = command_profile("diff-ok", vec![cat_script.clone()]);
    p.stdin_mode = StdinMode::GitDiff;
    p.max_stdin_bytes = 64 * 1024;
    p.api_key_env = Some("PROFILE_SECRET".to_owned());
    let adapter = CommandAdapter::new(ProviderName::try_from("diff-ok").unwrap(), p);
    let LocalOutcome::Completed { stdout, .. } = adapter.run(&rt, Duration::from_secs(10)).await
    else {
        panic!("expected Completed");
    };
    assert!(stdout.contains("+added reviewable line"), "stdout={stdout}");
    let exact_len = stdout.len();

    // Exact max_stdin_bytes succeeds.
    let mut p_exact = command_profile("diff-exact", vec![cat_script]);
    p_exact.stdin_mode = StdinMode::GitDiff;
    p_exact.max_stdin_bytes = exact_len;
    let exact_adapter = CommandAdapter::new(ProviderName::try_from("diff-exact").unwrap(), p_exact);
    assert!(matches!(
        exact_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed { .. }
    ));

    // One byte under max_stdin_bytes fails cleanly without running child.
    let mut p_small = command_profile("diff-small", vec![guarded_script]);
    p_small.stdin_mode = StdinMode::GitDiff;
    p_small.max_stdin_bytes = exact_len - 1;
    let small_adapter = CommandAdapter::new(ProviderName::try_from("diff-small").unwrap(), p_small);
    let over = small_adapter.run(&rt, Duration::from_secs(10)).await;
    assert!(
        matches!(over, LocalOutcome::FailedConfig { ref reason } if reason.contains("max_stdin_bytes")),
        "got {over:?}"
    );
    assert!(!marker.exists());

    // Option-like base_ref is rejected before invoking git.
    let bad_rt = LocalRuntime {
        worktree_root: repo_dir.clone(),
        base_ref: "--output=/tmp/should-not-exist".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::clone(&rt.env),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };
    assert!(matches!(
        exact_adapter.run(&bad_rt, Duration::from_secs(10)).await,
        LocalOutcome::FailedConfig { .. }
    ));

    // Child exiting early without reading a large diff still reports its exit code (no BrokenPipe failure).
    // Use multi-line text (~213 KiB, 60-byte lines) so it exceeds the OS pipe buffer without triggering
    // the 256 KiB per-file or 16 KiB minified-line diff omission guard.
    fs::write(
        repo_dir.join("hello.txt"),
        format!("{}\n", "x".repeat(60)).repeat(3500),
    )
    .unwrap();
    let mut p_early = command_profile("diff-early", vec![early_exit_script]);
    p_early.stdin_mode = StdinMode::GitDiff;
    p_early.max_stdin_bytes = 1024 * 1024;
    p_early.rate_limit_exit_codes = vec![75];
    let early_adapter = CommandAdapter::new(ProviderName::try_from("diff-early").unwrap(), p_early);
    assert!(matches!(
        early_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::RateLimited { .. }
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn command_adapter_exit_zero_stays_completed_and_nonzero_rate_limit_sets_cooldown() {
    let dir = tempdir().unwrap();
    let state_path = dir.path().join("local-state.json");
    let now = utc(2026, 12, 17, 12, 0, 0);
    let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));

    let ok_mentions_rl = write_script(
        dir.path(),
        "ok-rl",
        "echo 'Review: handle rate limit 429 properly'\necho 'rate limit note' >&2",
    );
    let stderr_secret = "sk-stderr-secret-must-not-persist";
    let rl_by_stderr = write_raw_script(
        dir.path(),
        "rl-stderr",
        &format!("echo 'Error: RATE LIMIT HIT ({stderr_secret})' >&2\nexit 1"),
    );
    let rl_by_code = write_raw_script(dir.path(), "rl-code", "echo 'busy' >&2\nexit 42");
    let stdout_only = write_raw_script(
        dir.path(),
        "stdout-only",
        "echo 'rate limit hit on stdout'\necho 'plain failure' >&2\nexit 1",
    );

    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([("PATH", system_path())])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    // Exit 0 mentioning "rate limit" stays Completed.
    let mut p_ok = command_profile("b-ok", vec![ok_mentions_rl]);
    p_ok.rate_limit_patterns = vec!["rate limit".to_owned(), "429".to_owned()];
    let a_ok = CommandAdapter::new(ProviderName::try_from("ok").unwrap(), p_ok);
    assert!(matches!(
        a_ok.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed { exit_code: 0, .. }
    ));

    // Non-zero matching stderr pattern and exit code set cooldowns and refund;
    // stdout-only pattern falls through as FailedTransient (so overall AllFailed = exit 7).
    let mut p1 = command_profile("b-stderr", vec![rl_by_stderr]);
    p1.rate_limit_patterns = vec!["rate limit hit".to_owned()];
    p1.cooldown_minutes_fallback = 20;
    let mut p2 = command_profile("b-code", vec![rl_by_code]);
    p2.rate_limit_exit_codes = vec![42];
    p2.cooldown_minutes_fallback = 15;
    let mut p3 = command_profile("b-stdout", vec![stdout_only]);
    p3.rate_limit_patterns = vec!["rate limit hit".to_owned()];

    let (id1, id2, id3) = (
        ProviderName::try_from("p1").unwrap(),
        ProviderName::try_from("p2").unwrap(),
        ProviderName::try_from("p3").unwrap(),
    );
    let (c1, c2, c3) = (
        LocalProfileConfig::Command(p1),
        LocalProfileConfig::Command(p2),
        LocalProfileConfig::Command(p3),
    );

    let report = run_local(
        &[(&id1, &c1), (&id2, &c2), (&id3, &c3)],
        &store,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(report.exit_code(), exit_code::ALL_PROVIDERS_FAILED);

    let raw_state = fs::read_to_string(&state_path).unwrap();
    assert!(!raw_state.contains(stderr_secret));
    let report_json = serde_json::to_string(&report).unwrap();
    assert!(!report_json.contains(stderr_secret));

    let state = store.load().await.unwrap();
    assert_eq!(
        state.buckets["b-stderr"].cooldown_until,
        Some(now + TimeDelta::minutes(20))
    );
    assert_eq!(
        state.buckets["b-stderr"].cooldown_kind,
        Some(CooldownKind::RateLimit)
    );
    assert_eq!(
        state.buckets["b-code"].cooldown_until,
        Some(now + TimeDelta::minutes(15))
    );
    assert_eq!(state.buckets["b-stdout"].cooldown_until, None);
    for b in ["b-stderr", "b-code", "b-stdout"] {
        assert!(state.buckets[b].dispatch_timestamps.is_empty());
        assert_eq!(state.buckets[b].monthly_count, 0);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn coderabbit_cli_ndjson_and_agentless_fallback_invariants() {
    let dir = tempdir().unwrap();
    let now = utc(2026, 12, 17, 12, 0, 0);
    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([("PATH", system_path())])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    let fallback_marker = dir.path().join("fallback-ran");
    let fallback_script = write_script(
        dir.path(),
        "fallback",
        &format!("touch '{}'\necho fallback-ok", fallback_marker.display()),
    );

    // 1. review_completed (reused=false) keeps debit; reused=true & review_skipped release debit; none cascade.
    for (name, ndjson, expect_debit) in [
        (
            "completed",
            r#"{"type":"heartbeat"}
{"type":"complete","status":"review_completed","reused":false}"#,
            1u32,
        ),
        (
            "reused",
            r#"{"type":"heartbeat"}
{"type":"complete","status":"review_completed","reused":true}"#,
            0u32,
        ),
        (
            "skipped",
            r#"{"type":"complete","status":"review_skipped"}"#,
            0u32,
        ),
    ] {
        let _ = fs::remove_file(&fallback_marker);
        let script = write_script(
            dir.path(),
            &format!("cr-{name}"),
            &format!("cat <<'EOF'\n{ndjson}\nEOF"),
        );
        let state_path = dir.path().join(format!("{name}-state.json"));
        let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));
        let cr = LocalProfileConfig::CodeRabbitCli(coderabbit_profile(
            "cr",
            vec![script, "review".to_owned(), "--agent".to_owned()],
        ));
        let fb = LocalProfileConfig::Command(command_profile("fb", vec![fallback_script.clone()]));
        let id_cr = ProviderName::try_from("cr").unwrap();
        let id_fb = ProviderName::try_from("fb").unwrap();

        let report = run_local(
            &[(&id_cr, &cr), (&id_fb, &fb)],
            &store,
            &rt,
            LocalRunOptions::default(),
        )
        .await
        .unwrap();
        assert_eq!(report.exit_code(), exit_code::SUCCESS, "case {name}");
        assert!(!fallback_marker.exists(), "case {name} must not cascade");
        let state = store.load().await.unwrap();
        assert_eq!(
            state.buckets["cr"].dispatch_timestamps.len(),
            expect_debit as usize,
            "case {name}"
        );
        assert_eq!(
            state.buckets["cr"].monthly_count, expect_debit,
            "case {name}"
        );
    }

    // 2. --gate exit 2 -> GateFailed (exit 2), keeps debit, does NOT cascade.
    let _ = fs::remove_file(&fallback_marker);
    let gate_script = write_raw_script(
        dir.path(),
        "cr-gate",
        "echo '{\"type\":\"complete\",\"status\":\"review_completed\"}'\nexit 2",
    );
    let gate_store = FileLocalStore::with_clock(
        dir.path().join("gate-state.json"),
        Arc::new(FixedClock::new(now)),
    );
    let cr_gate = LocalProfileConfig::CodeRabbitCli(coderabbit_profile(
        "cr",
        vec![
            gate_script,
            "review".to_owned(),
            "--agent".to_owned(),
            "--gate".to_owned(),
            "major".to_owned(),
        ],
    ));
    let fb = LocalProfileConfig::Command(command_profile("fb", vec![fallback_script.clone()]));
    let id_cr = ProviderName::try_from("cr").unwrap();
    let id_fb = ProviderName::try_from("fb").unwrap();
    let gate_report = run_local(
        &[(&id_cr, &cr_gate), (&id_fb, &fb)],
        &gate_store,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(gate_report.exit_code(), exit_code::USAGE_OR_VALIDATION);
    assert!(matches!(
        gate_report,
        LocalRunReport::GateFailed { exit_code: 2, .. }
    ));
    assert!(!fallback_marker.exists());
    let gate_state = gate_store.load().await.unwrap();
    assert_eq!(gate_state.buckets["cr"].dispatch_timestamps.len(), 1);
    assert_eq!(gate_state.buckets["cr"].monthly_count, 1);

    // 3. action_required (awaiting_confirmation) -> cascades as RateLimited with PaidCreditsConfirmationRequired & refund.
    let _ = fs::remove_file(&fallback_marker);
    let action_script = write_script(
        dir.path(),
        "cr-action",
        "echo '{\"type\":\"action_required\",\"status\":\"awaiting_confirmation\"}'",
    );
    let action_store = FileLocalStore::with_clock(
        dir.path().join("action-state.json"),
        Arc::new(FixedClock::new(now)),
    );
    let cr_action = LocalProfileConfig::CodeRabbitCli(coderabbit_profile(
        "cr",
        vec![action_script, "review".to_owned(), "--agent".to_owned()],
    ));
    let action_report = run_local(
        &[(&id_cr, &cr_action), (&id_fb, &fb)],
        &action_store,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(action_report.exit_code(), exit_code::SUCCESS);
    assert!(fallback_marker.exists(), "action_required must cascade");
    let action_state = action_store.load().await.unwrap();
    assert!(action_state.buckets["cr"].dispatch_timestamps.is_empty());
    assert_eq!(action_state.buckets["cr"].monthly_count, 0);
    assert_eq!(
        action_state.buckets["cr"].cooldown_reason,
        Some(CooldownReason::PaidCreditsConfirmationRequired)
    );
    let LocalRunReport::Completed { attempts, .. } = action_report else {
        panic!("expected Completed, got {action_report:?}");
    };
    assert!(matches!(
        &attempts[0].outcome,
        LocalAttemptOutcome::RateLimited { reason, scope: LimitScope::RollingWindow, .. }
            if reason == PAID_CREDITS_CONFIRMATION_REASON
    ));

    // 3b. Unknown `complete` status (e.g. `review_failed`) -> FailedTransient, refund, cascade.
    let _ = fs::remove_file(&fallback_marker);
    let unknown_script = write_script(
        dir.path(),
        "cr-unknown-complete",
        "echo '{\"type\":\"complete\",\"status\":\"review_failed\"}'",
    );
    let unknown_store = FileLocalStore::with_clock(
        dir.path().join("unknown-complete-state.json"),
        Arc::new(FixedClock::new(now)),
    );
    let cr_unknown = LocalProfileConfig::CodeRabbitCli(coderabbit_profile(
        "cr",
        vec![unknown_script, "review".to_owned(), "--agent".to_owned()],
    ));
    let unknown_report = run_local(
        &[(&id_cr, &cr_unknown), (&id_fb, &fb)],
        &unknown_store,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(unknown_report.exit_code(), exit_code::SUCCESS);
    assert!(
        fallback_marker.exists(),
        "unknown complete status must cascade"
    );
    let LocalRunReport::Completed { attempts, .. } = unknown_report else {
        panic!("expected Completed, got {unknown_report:?}");
    };
    assert!(matches!(
        &attempts[0].outcome,
        LocalAttemptOutcome::FailedTransient {
            has_partial_stdout: true,
            ..
        }
    ));
    let unknown_state = unknown_store.load().await.unwrap();
    assert!(unknown_state.buckets["cr"].dispatch_timestamps.is_empty());
    assert_eq!(unknown_state.buckets["cr"].monthly_count, 0);

    // 4. type: "error" / exit 1 preserves partial_stdout on FailedTransient; anchored rate limit -> RateLimited.
    let err_script = write_raw_script(
        dir.path(),
        "cr-err",
        "echo 'stderr-diagnostic-line' >&2\necho '{\"type\":\"finding\",\"id\":99}'\necho '{\"type\":\"error\",\"message\":\"upstream timeout\"}'\nexit 1",
    );
    let err_adapter = CodeRabbitCliAdapter::new(
        id_cr.clone(),
        coderabbit_profile("cr", vec![err_script, "--agent".to_owned()]),
    );
    let err_out = err_adapter.run(&rt, Duration::from_secs(10)).await;
    assert!(matches!(
        err_out,
        LocalOutcome::FailedTransient {
            partial_stdout: Some(ref s),
            partial_stdout_truncated: false,
            stderr: Some(ref err),
            stderr_truncated: false,
            ..
        } if s.contains("\"id\":99") && err.contains("stderr-diagnostic-line")
    ));

    let billing_script = write_raw_script(
        dir.path(),
        "cr-billing",
        "echo 'Error: Monthly limit reached for account' >&2\nexit 1",
    );
    let billing_adapter = CodeRabbitCliAdapter::new(
        id_cr.clone(),
        coderabbit_profile("cr", vec![billing_script, "--agent".to_owned()]),
    );
    assert!(matches!(
        billing_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::RateLimited {
            scope: LimitScope::BillingCycle,
            ..
        }
    ));

    // 5. --agent-less fallback: 0 = Completed, 2 = GateFailed, 1 + anchored rate limit = RateLimited.
    let plain_ok = write_script(dir.path(), "cr-plain-ok", "echo 'all good'");
    let plain_gate = write_raw_script(dir.path(), "cr-plain-gate", "echo 'issues'\nexit 2");
    let plain_rl = write_raw_script(
        dir.path(),
        "cr-plain-rl",
        "echo 'Rate limit exceeded: wait a bit' >&2\nexit 1",
    );
    let plain_unanchored = write_raw_script(
        dir.path(),
        "cr-plain-unanchored",
        "echo 'line 1 finding'\necho 'rate limit exceeded'\nexit 1",
    );

    assert!(matches!(
        CodeRabbitCliAdapter::new(
            id_cr.clone(),
            coderabbit_profile("cr", vec![plain_ok, "review".to_owned()]),
        )
        .run(&rt, Duration::from_secs(10))
        .await,
        LocalOutcome::Completed {
            reused: false,
            review_skipped: false,
            ..
        }
    ));
    assert!(matches!(
        CodeRabbitCliAdapter::new(
            id_cr.clone(),
            coderabbit_profile("cr", vec![plain_gate, "review".to_owned()]),
        )
        .run(&rt, Duration::from_secs(10))
        .await,
        LocalOutcome::GateFailed { exit_code: 2, .. }
    ));
    assert!(matches!(
        CodeRabbitCliAdapter::new(
            id_cr.clone(),
            coderabbit_profile("cr", vec![plain_rl, "review".to_owned()]),
        )
        .run(&rt, Duration::from_secs(10))
        .await,
        LocalOutcome::RateLimited {
            scope: LimitScope::RollingWindow,
            ..
        }
    ));
    assert!(matches!(
        CodeRabbitCliAdapter::new(
            id_cr,
            coderabbit_profile("cr", vec![plain_unanchored, "review".to_owned()]),
        )
        .run(&rt, Duration::from_secs(10))
        .await,
        LocalOutcome::FailedTransient { .. }
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn coderabbit_cli_rate_limit_fixture_sets_waittime_cooldown_cascades_and_redacts() {
    use chrono::Timelike as _;
    let dir = tempdir().unwrap();
    let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/coderabbit_cli_rate_limit.ndjson");
    let now = Utc
        .with_ymd_and_hms(2026, 12, 20, 17, 30, 21)
        .unwrap()
        .with_nanosecond(789_000_000)
        .unwrap();
    let expected_until = secondchair::quota::truncate_seconds(now) + TimeDelta::minutes(14);
    let state_path = dir.path().join("local-state.json");
    let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));

    let rl_script = write_raw_script(dir.path(), "cr-rate-limit", "cat \"$FIXTURE_PATH\"\nexit 1");
    let fallback_script = write_script(dir.path(), "fb-ok", "echo fallback-ok");

    let mut cr_profile = coderabbit_profile(
        "cr",
        vec![rl_script, "review".to_owned(), "--agent".to_owned()],
    );
    cr_profile.env_passthrough = vec!["FIXTURE_PATH".to_owned()];
    cr_profile.cooldown_minutes_fallback = 60;
    let cr = LocalProfileConfig::CodeRabbitCli(cr_profile);
    let fb = LocalProfileConfig::Command(command_profile("fb", vec![fallback_script]));
    let id_cr = ProviderName::try_from("cr").unwrap();
    let id_fb = ProviderName::try_from("fb").unwrap();

    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([
            ("PATH", system_path()),
            ("FIXTURE_PATH", fixture_path.to_str().unwrap().to_owned()),
        ])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    let report = run_local(
        &[(&id_cr, &cr), (&id_fb, &fb)],
        &store,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(report.exit_code(), exit_code::SUCCESS);
    let report_json = serde_json::to_string(&report).unwrap();
    for forbidden in [
        "policyGuidance",
        "<redacted>",
        "Limit details",
        "14 minutes",
        "Rate limit exceeded",
    ] {
        assert!(
            !report_json.contains(forbidden),
            "report JSON leaked {forbidden:?}: {report_json}"
        );
    }

    let LocalRunReport::Completed {
        profile, attempts, ..
    } = report
    else {
        panic!("expected Completed, got {report:?}");
    };
    assert_eq!(profile.as_str(), "fb");
    assert_eq!(attempts.len(), 2);
    assert!(matches!(
        &attempts[0].outcome,
        LocalAttemptOutcome::RateLimited {
            scope: LimitScope::RollingWindow,
            retry_after_seconds: Some(840),
            cooldown_until: Some(until),
            reason,
        } if *until == expected_until && reason == "rate limited by coderabbit-cli"
    ));

    let raw_state = fs::read_to_string(&state_path).unwrap();
    for forbidden in [
        "policyGuidance",
        "<redacted>",
        "Limit details",
        "14 minutes",
        "Rate limit exceeded",
    ] {
        assert!(
            !raw_state.contains(forbidden),
            "local-state.json leaked {forbidden:?}: {raw_state}"
        );
    }

    let state = store.load().await.unwrap();
    let bucket = &state.buckets["cr"];
    assert_eq!(bucket.cooldown_until, Some(expected_until));
    assert_eq!(bucket.cooldown_kind, Some(CooldownKind::RateLimit));
    assert_eq!(bucket.cooldown_reason, Some(CooldownReason::RateLimited));
    assert!(bucket.dispatch_timestamps.is_empty());
    assert_eq!(bucket.monthly_count, 0);
}

#[cfg(unix)]
#[tokio::test]
async fn timeout_kills_surviving_descendant_holding_pipes_open_and_preserves_partial_stdout() {
    let dir = tempdir().unwrap();
    let pid_file = dir.path().join("parent-waits.pid");
    let script = write_raw_script(
        dir.path(),
        "hang-parent-waits",
        "sleep 60 &\nchild=$!\nprintf '%s' \"$child\" > \"$PID_FILE.tmp\"\nmv \"$PID_FILE.tmp\" \"$PID_FILE\"\nprintf 'partial-parent-waits\\n'\nprintf 'partial-stderr-waits\\n' >&2\nwait",
    );

    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([
            ("PATH", system_path()),
            ("PID_FILE", pid_file.to_str().unwrap().to_owned()),
        ])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };
    let argv = vec![script];
    let passthrough = vec!["PID_FILE".to_owned()];
    let spec = SubprocessSpec {
        argv: &argv,
        extra_args: &[],
        stdin_mode: StdinMode::None,
        max_stdin_bytes: 0,
        env_passthrough: &passthrough,
        api_key_env: None,
    };

    let started = Instant::now();
    let outcome = run_subprocess(&spec, &rt, Duration::from_millis(500)).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "timeout hung instead of returning promptly: {elapsed:?}"
    );
    let SubprocessOutcome::TimedOut {
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        ..
    } = outcome
    else {
        panic!("expected TimedOut, got {outcome:?}");
    };
    assert!(!stdout_truncated);
    assert!(!stderr_truncated);
    assert!(
        stdout.contains("partial-parent-waits"),
        "expected partial stdout, got {stdout:?}"
    );
    assert!(
        stderr.contains("partial-stderr-waits"),
        "expected partial stderr, got {stderr:?}"
    );

    let raw_pid: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(raw_pid > 0);
    assert_pid_dead_eventually(raw_pid);
}

#[cfg(unix)]
#[tokio::test]
async fn finished_child_with_lingering_descendant_returns_exited_promptly_and_kills_descendant() {
    let dir = tempdir().unwrap();
    let pid_file = dir.path().join("parent-exits-early.pid");
    let script = write_raw_script(
        dir.path(),
        "hang-parent-exits-early",
        "sleep 60 &\nchild=$!\nprintf '%s' \"$child\" > \"$PID_FILE.tmp\"\nmv \"$PID_FILE.tmp\" \"$PID_FILE\"\nprintf 'finished-before-descendant\\n'\nexit 0",
    );

    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([
            ("PATH", system_path()),
            ("PID_FILE", pid_file.to_str().unwrap().to_owned()),
        ])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };
    let argv = vec![script];
    let passthrough = vec!["PID_FILE".to_owned()];
    let spec = SubprocessSpec {
        argv: &argv,
        extra_args: &[],
        stdin_mode: StdinMode::None,
        max_stdin_bytes: 0,
        env_passthrough: &passthrough,
        api_key_env: None,
    };

    // Long 30s timeout proves the runner stops after the short post-exit drain
    // grace window rather than waiting out the full timeout and misreporting TimedOut.
    let started = Instant::now();
    let outcome = run_subprocess(&spec, &rt, Duration::from_secs(30)).await;
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "finished child waited for full timeout instead of drain grace: {elapsed:?}"
    );
    let SubprocessOutcome::Exited {
        exit_code, stdout, ..
    } = outcome
    else {
        panic!("expected Exited, got {outcome:?}");
    };
    assert_eq!(exit_code, Some(0));
    assert!(
        stdout.contains("finished-before-descendant"),
        "expected stdout, got {stdout:?}"
    );

    let raw_pid: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(raw_pid > 0);
    assert_pid_dead_eventually(raw_pid);
}

#[cfg(unix)]
const ENV_WORKER_FLAG: &str = "SECONDCHAIR_TEST_ENV_ALLOWLIST_WORKER";

/// Child-process worker verifying `env_clear()` + `OsEnv` against real
/// inherited OS environment variables without calling `std::env::set_var`.
#[cfg(unix)]
#[test]
#[ignore = "invoked as a child process by env_allowlist_strips_real_inherited_os_env"]
fn env_allowlist_worker() {
    if std::env::var_os(ENV_WORKER_FLAG).is_none() {
        return;
    }

    // Confirm sensitive variables actually exist in this worker's inherited OS env.
    for forbidden in [
        "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "SECONDCHAIR_UNRELATED_HOST_SECRET",
        "PROFILE_B_KEY",
    ] {
        assert!(
            std::env::var_os(forbidden).is_some(),
            "worker missing expected inherited variable {forbidden}"
        );
    }

    let expected_keys: BTreeSet<String> = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .filter_map(|(k, _)| {
            let allowed = matches!(
                k.as_str(),
                "PATH"
                    | "HOME"
                    | "USER"
                    | "LANG"
                    | "TERM"
                    | "TMPDIR"
                    | "CUSTOM_PASS"
                    | "PROFILE_A_KEY"
            ) || (k.starts_with("LC_") && k.len() > 3)
                || (k.starts_with("XDG_") && k.len() > 4);
            allowed.then_some(k)
        })
        .collect();

    let dir = tempdir().unwrap();
    let env_bin = if Path::new("/usr/bin/env").exists() {
        "/usr/bin/env".to_owned()
    } else {
        "env".to_owned()
    };
    let mut profile = command_profile("real-env", vec![env_bin]);
    profile.env_passthrough = vec!["CUSTOM_PASS".to_owned()];
    profile.api_key_env = Some("PROFILE_A_KEY".to_owned());

    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(OsEnv),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };
    let adapter = CommandAdapter::new(ProviderName::try_from("real-env").unwrap(), profile);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let outcome = runtime.block_on(adapter.run(&rt, Duration::from_secs(10)));
    let LocalOutcome::Completed { stdout, .. } = outcome else {
        panic!("expected Completed, got {outcome:?}");
    };

    let seen_keys: BTreeSet<String> = stdout
        .lines()
        .filter_map(|line| line.split_once('=').map(|(k, _)| k.to_owned()))
        .collect();
    assert_eq!(seen_keys, expected_keys);
}

#[cfg(unix)]
#[test]
fn env_allowlist_strips_real_inherited_os_env() {
    let exe = std::env::current_exe().expect("resolve current test binary");
    let output = std::process::Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "env_allowlist_worker",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(ENV_WORKER_FLAG, "1")
        .env("PATH", system_path())
        .env("LC_ALL", "C")
        .env("XDG_CONFIG_HOME", "/tmp/xdg-real-test")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc-real-secret")
        .env("AWS_ACCESS_KEY_ID", "AKIA-REAL-TEST")
        .env("AWS_SECRET_ACCESS_KEY", "aws-real-secret")
        .env("AWS_SESSION_TOKEN", "aws-real-session")
        .env("SECONDCHAIR_UNRELATED_HOST_SECRET", "unrelated-real-secret")
        .env("CUSTOM_PASS", "passed-real-value")
        .env("PROFILE_A_KEY", "secret-real-a")
        .env("PROFILE_B_KEY", "secret-real-b")
        .output()
        .expect("spawn env_allowlist_worker");
    assert!(
        output.status.success(),
        "env_allowlist_worker failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn cancelling_subprocess_future_kills_surviving_descendant() {
    let dir = tempdir().unwrap();
    let pid_file = dir.path().join("cancel.pid");
    let script = write_raw_script(
        dir.path(),
        "hang-cancel",
        "sleep 60 &\nchild=$!\nprintf '%s' \"$child\" > \"$PID_FILE.tmp\"\nmv \"$PID_FILE.tmp\" \"$PID_FILE\"\nwait",
    );

    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([
            ("PATH", system_path()),
            ("PID_FILE", pid_file.to_str().unwrap().to_owned()),
        ])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };
    let argv = vec![script];
    let passthrough = vec!["PID_FILE".to_owned()];
    let spec = SubprocessSpec {
        argv: &argv,
        extra_args: &[],
        stdin_mode: StdinMode::None,
        max_stdin_bytes: 0,
        env_passthrough: &passthrough,
        api_key_env: None,
    };

    {
        let fut = run_subprocess(&spec, &rt, Duration::from_secs(30));
        tokio::pin!(fut);
        let pid_file_wait = pid_file.clone();
        tokio::select! {
            out = &mut fut => panic!("subprocess exited unexpectedly: {out:?}"),
            () = async {
                while !pid_file_wait.exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            } => {}
        }
        // Leaving this block drops the pinned future and runs `ProcessGroupGuard::drop`.
    }

    let raw_pid: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(raw_pid > 0);
    assert_pid_dead_eventually(raw_pid);
}

#[cfg(unix)]
#[tokio::test]
async fn output_exceeding_10_mib_per_stream_is_capped_without_deadlocking() {
    let dir = tempdir().unwrap();
    // 176 * 64 KiB = 11 MiB on both stdout and stderr concurrently.
    let script = write_script(
        dir.path(),
        "flood",
        "dd if=/dev/zero bs=65536 count=176 2>/dev/null | tr '\\0' 'a' &\ndd if=/dev/zero bs=65536 count=176 2>/dev/null | tr '\\0' 'b' >&2 &\nwait",
    );
    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([("PATH", system_path())])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };
    let argv = vec![script];
    let spec = SubprocessSpec {
        argv: &argv,
        extra_args: &[],
        stdin_mode: StdinMode::None,
        max_stdin_bytes: 0,
        env_passthrough: &[],
        api_key_env: None,
    };

    let outcome = run_subprocess(&spec, &rt, Duration::from_secs(30)).await;
    let SubprocessOutcome::Exited {
        exit_code,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        ..
    } = outcome
    else {
        panic!("expected Exited, got {outcome:?}");
    };
    assert_eq!(exit_code, Some(0));
    assert!(stdout_truncated);
    assert!(stderr_truncated);
    assert_eq!(stdout.len(), MAX_OUTPUT_BYTES);
    assert_eq!(stderr.len(), MAX_OUTPUT_BYTES);
    assert!(stdout.bytes().all(|b| b == b'a'));
    assert!(stderr.bytes().all(|b| b == b'b'));
}

#[cfg(unix)]
#[tokio::test]
async fn run_local_dry_run_writes_nothing_and_cascade_persists_per_profile_expires_at() {
    let dir = tempdir().unwrap();
    let state_path = dir.path().join("nested").join("local-state.json");
    let now = utc(2026, 12, 17, 12, 0, 0);
    let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));

    let spawned_marker = dir.path().join("spawned");
    let ready_marker = dir.path().join("ready");
    let go_marker = dir.path().join("go");
    let script = write_script(
        dir.path(),
        "tool",
        &format!(
            "touch '{}'\ntouch '{}'\nwhile [ ! -f '{}' ]; do sleep 0.01; done\necho done",
            spawned_marker.display(),
            ready_marker.display(),
            go_marker.display(),
        ),
    );
    let mut p = command_profile("primary", vec![script]);
    p.timeout_seconds = 123;
    p.hourly_cap = Some(NonZeroU32::new(1).unwrap());
    let id = ProviderName::try_from("primary").unwrap();
    let cfg = LocalProfileConfig::Command(p.clone());

    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([("PATH", system_path())])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    // Dry run creates neither state directory, state file, lock file, nor subprocess.
    let dry = run_local(
        &[(&id, &cfg)],
        &store,
        &rt,
        LocalRunOptions { dry_run: true },
    )
    .await
    .unwrap();
    assert_eq!(dry.exit_code(), exit_code::SUCCESS);
    assert!(matches!(dry, LocalRunReport::DryRunSelected { .. }));
    assert!(!state_path.exists());
    assert!(!store.lock_path().exists());
    assert!(!state_path.parent().unwrap().exists());
    assert!(!spawned_marker.exists());

    // Live run reserves unlocked with per-profile `expires_at = created_at + 123 * 2`.
    let store_bg = store.clone();
    let cfg_bg = cfg.clone();
    let id_bg = id.clone();
    let run_handle = tokio::spawn(async move {
        run_local(
            &[(&id_bg, &cfg_bg)],
            &store_bg,
            &rt,
            LocalRunOptions::default(),
        )
        .await
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    while !ready_marker.exists() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for tool start"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Lock is NOT held while the subprocess runs, and `expires_at` matches `now + 246s`.
    let mid_state = store.load().await.unwrap();
    assert_eq!(mid_state.active_reservations.len(), 1);
    let res = mid_state.active_reservations.values().next().unwrap();
    assert_eq!(res.expires_at, Some(now + TimeDelta::seconds(246)));

    // Verify a concurrent `reserve` does not block on the in-flight subprocess.
    let other_cand = BucketCandidate::from_profile(&cfg);
    let concurrent = tokio::time::timeout(
        Duration::from_secs(2),
        store.reserve(vec![other_cand], Duration::from_secs(30)),
    )
    .await
    .expect("file lock must not be held during subprocess execution")
    .unwrap();
    assert!(concurrent.reserved.is_none());
    assert!(matches!(
        concurrent.skipped.first().map(|s| &s.2),
        Some(SkipReason::HourlyCapExceeded { .. })
    ));

    fs::write(&go_marker, b"go").unwrap();
    let report = run_handle.await.unwrap().unwrap();
    assert_eq!(report.exit_code(), exit_code::SUCCESS);
    let final_state = store.load().await.unwrap();
    assert!(final_state.active_reservations.is_empty());
    assert_eq!(final_state.buckets["primary"].dispatch_timestamps.len(), 1);
}

#[cfg(unix)]
#[tokio::test]
async fn run_local_cascade_skips_exhausted_cooling_down_and_failed_profiles_and_never_reruns() {
    let dir = tempdir().unwrap();
    let state_path = dir.path().join("local-state.json");
    let now = utc(2026, 12, 17, 12, 0, 0);
    let store = FileLocalStore::with_clock(&state_path, Arc::new(FixedClock::new(now)));

    let counter_file = dir.path().join("fail-count.log");
    let exhausted_script = write_script(dir.path(), "exhausted", "echo exhausted-ok");
    let cooldown_script = write_raw_script(dir.path(), "cooldown", "echo 'busy' >&2\nexit 42");
    let failing_script = write_raw_script(
        dir.path(),
        "failing",
        &format!("echo x >> '{}'\nexit 1", counter_file.display()),
    );
    let winner_script = write_script(dir.path(), "winner", "echo winner-ok");

    let mut p_ex = command_profile("b-ex", vec![exhausted_script]);
    p_ex.hourly_cap = Some(NonZeroU32::new(1).unwrap());
    let mut p_cd = command_profile("b-cd", vec![cooldown_script]);
    p_cd.rate_limit_exit_codes = vec![42];
    let p_fail = command_profile("b-fail", vec![failing_script]);
    let p_win = command_profile("b-win", vec![winner_script]);

    let (id_ex, id_cd, id_fail, id_win) = (
        ProviderName::try_from("exhausted").unwrap(),
        ProviderName::try_from("cooldown").unwrap(),
        ProviderName::try_from("failing").unwrap(),
        ProviderName::try_from("winner").unwrap(),
    );
    let (c_ex, c_cd, c_fail, c_win) = (
        LocalProfileConfig::Command(p_ex),
        LocalProfileConfig::Command(p_cd),
        LocalProfileConfig::Command(p_fail),
        LocalProfileConfig::Command(p_win),
    );
    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([("PATH", system_path())])),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    // Seed `b-ex` to hourly cap 1, and put `b-cd` into cooldown.
    let first = run_local(&[(&id_ex, &c_ex)], &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    assert_eq!(first.exit_code(), exit_code::SUCCESS);
    let second = run_local(&[(&id_cd, &c_cd)], &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    assert_eq!(second.exit_code(), exit_code::ALL_EXHAUSTED);

    // Dry run over only the two blocked profiles reports DryRunAllExhausted without writing state.
    let before_bytes = fs::read(&state_path).unwrap();
    let dry_all = run_local(
        &[(&id_ex, &c_ex), (&id_cd, &c_cd)],
        &store,
        &rt,
        LocalRunOptions { dry_run: true },
    )
    .await
    .unwrap();
    assert_eq!(dry_all.exit_code(), exit_code::ALL_EXHAUSTED);
    assert!(
        matches!(dry_all, LocalRunReport::DryRunAllExhausted { ref skipped } if skipped.len() == 2)
    );
    assert_eq!(fs::read(&state_path).unwrap(), before_bytes);

    // Cascade passes `[exhausted, cooldown, failing, failing, winner]`:
    // skips first two, runs `failing` strictly once, then completes on `winner`.
    let report = run_local(
        &[
            (&id_ex, &c_ex),
            (&id_cd, &c_cd),
            (&id_fail, &c_fail),
            (&id_fail, &c_fail),
            (&id_win, &c_win),
        ],
        &store,
        &rt,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(report.exit_code(), exit_code::SUCCESS);
    let LocalRunReport::Completed {
        profile,
        skipped,
        attempts,
        stdout,
        ..
    } = report
    else {
        panic!("expected Completed, got {report:?}");
    };
    assert_eq!(profile.as_str(), "winner");
    assert_eq!(stdout.trim(), "winner-ok");
    assert_eq!(skipped.len(), 2);
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0].profile.as_str(), "failing");
    assert_eq!(attempts[1].profile.as_str(), "winner");
    assert_eq!(
        fs::read_to_string(&counter_file).unwrap().lines().count(),
        1,
        "already-attempted profile must never be re-run in a single run_local() call"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn coderabbit_cli_splices_extra_args_before_double_dash_and_command_ignores_them() {
    let dir = tempdir().unwrap();
    let script = write_script(
        dir.path(),
        "cr-args",
        "for a in \"$@\"; do printf '%s\\n' \"$a\"; done\nprintf '{\"type\":\"complete\",\"status\":\"review_completed\",\"reused\":false}\\n'",
    );
    let rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::from_pairs([("PATH", system_path())])),
        fresh: true,
        instructions: vec![".coderabbit.yaml".to_owned(), "doc-{base}.md".to_owned()],
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };

    // 1. Splices before `--` and leaves literal `{base}` untouched.
    let profile = CodeRabbitCliProfile {
        bucket: BucketId::try_from("cr").unwrap(),
        argv: vec![
            script.clone(),
            "review".to_owned(),
            "--agent".to_owned(),
            "--base".to_owned(),
            "{base}".to_owned(),
            "--".to_owned(),
            "src/lib.rs".to_owned(),
        ],
        hourly_cap: None,
        rolling_7d_cap: None,
        monthly_cap: None,
        reset_day: ResetDay::default(),
        credits_per_dispatch: NonZeroU32::MIN,
        cooldown_minutes_fallback: 60,
        timeout_seconds: 60,
        api_key_env: None,
        env_passthrough: vec![],
    };
    let adapter = CodeRabbitCliAdapter::new(ProviderName::try_from("cr").unwrap(), profile.clone());
    let LocalOutcome::Completed { stdout, .. } = adapter.run(&rt, Duration::from_secs(10)).await
    else {
        panic!("expected Completed");
    };
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        vec![
            "review",
            "--agent",
            "--base",
            "main",
            "--fresh",
            "-c",
            ".coderabbit.yaml",
            "doc-{base}.md",
            "--",
            "src/lib.rs",
            r#"{"type":"complete","status":"review_completed","reused":false}"#,
        ]
    );

    // 2. Existing `--config=` before `--` returns FailedConfig without spawning.
    let mut conflict = profile;
    conflict.argv = vec![
        script.clone(),
        "review".to_owned(),
        "--agent".to_owned(),
        "--config=existing.yaml".to_owned(),
    ];
    let conflict_adapter =
        CodeRabbitCliAdapter::new(ProviderName::try_from("cr").unwrap(), conflict);
    assert!(matches!(
        conflict_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::FailedConfig { ref reason } if !reason.contains("existing.yaml")
    ));

    // 3. NUL byte in runtime instructions returns FailedConfig without spawning.
    let nul_rt = LocalRuntime {
        worktree_root: dir.path().to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::clone(&rt.env),
        fresh: false,
        instructions: vec!["bad\0secret.md".to_owned()],
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    };
    assert!(matches!(
        adapter.run(&nul_rt, Duration::from_secs(10)).await,
        LocalOutcome::FailedConfig { ref reason } if reason.contains("NUL") && !reason.contains("secret")
    ));

    // 4. `CommandAdapter` ignores `rt.fresh` and `rt.instructions`.
    let cmd_script = write_script(
        dir.path(),
        "cmd-args",
        "for a in \"$@\"; do printf '%s\\n' \"$a\"; done",
    );
    let cmd_adapter = CommandAdapter::new(
        ProviderName::try_from("cmd").unwrap(),
        command_profile(
            "cmd",
            vec![cmd_script, "--base".to_owned(), "{base}".to_owned()],
        ),
    );
    let LocalOutcome::Completed { stdout, .. } =
        cmd_adapter.run(&rt, Duration::from_secs(10)).await
    else {
        panic!("expected Completed");
    };
    assert_eq!(stdout.lines().collect::<Vec<_>>(), vec!["--base", "main"]);
}
