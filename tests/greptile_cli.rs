//! Integration tests for the dedicated `greptile-cli` local adapter,
//! `--instructions` inline forwarding and 2,000-UTF-16-code-unit warn-and-omit
//! contract, `greptile` CLI v4.1.0 exit/stderr classification, and cascades.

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
use secondchair::config::{GreptileCliProfile, LocalProfileConfig};
use secondchair::env::EnvLookup;
use secondchair::error::exit_code;
use secondchair::local::greptile_cli::GreptileCliAdapter;
use secondchair::local::state::{CooldownReason, FileLocalStore, SkipReason};
use secondchair::local::{
    LocalAdapter, LocalAttemptOutcome, LocalOutcome, LocalRunOptions, LocalRunReport, LocalRuntime,
    run_local,
};
use secondchair::types::{BucketId, LimitScope, ProviderName, ResetDay};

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

fn init_git_repo(dir: &Path, home: &Path, branch: &str) {
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("HOME", home)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };

    run_git(&["init", "-b", branch]);
    fs::write(dir.join("lib.rs"), "pub fn initial() -> i32 { 1 }\n").unwrap();
    run_git(&["add", "lib.rs"]);
    run_git(&["commit", "-m", "initial"]);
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
        review_ignore: Vec::new(),
    }
}

fn greptile_profile(bucket: &str, argv: Vec<String>) -> GreptileCliProfile {
    GreptileCliProfile {
        bucket: BucketId::try_from(bucket).unwrap(),
        argv,
        hourly_cap: None,
        rolling_7d_cap: None,
        monthly_cap: None,
        reset_day: ResetDay::default(),
        credits_per_dispatch: NonZeroU32::MIN,
        cooldown_minutes_fallback: 60,
        timeout_seconds: 60,
        api_key_env: None,
        env_passthrough: vec![],
    }
}

#[tokio::test]
async fn adapter_forwards_joined_instructions_verbatim_before_double_dash_and_blocks_conflicts() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join(".coderabbit.yaml"), "SECRET_CR_YAML\n").unwrap();
    fs::write(repo.join("a.md"), "\u{FEFF}- Always check {base} errors\n").unwrap();
    fs::write(repo.join("b.md"), "  Watch {repo} concurrency\r\n").unwrap();

    let argv_log = dir.path().join("argv.log");
    let script = write_script(
        dir.path(),
        "gp-dump",
        &format!("printf '%s\\0' \"$@\" > {}\necho ok", sh_quote(&argv_log)),
    );
    let clock = Arc::new(FixedClock::new(utc(2026, 12, 25, 12, 0, 0)));
    let adapter = GreptileCliAdapter::new(
        ProviderName::try_from("greptile-cli").unwrap(),
        greptile_profile(
            "greptile-cli",
            vec![
                script.clone(),
                "review".to_owned(),
                "--agent".to_owned(),
                "--target-branch".to_owned(),
                "{base}".to_owned(),
                "--".to_owned(),
                "extra".to_owned(),
            ],
        ),
        clock.clone(),
    );

    let rt = runtime_with_instructions(
        &repo,
        vec![
            ".coderabbit.yaml".to_owned(),
            "a.md".to_owned(),
            "b.md".to_owned(),
        ],
    );
    let outcome = adapter.run(&rt, Duration::from_secs(10)).await;
    assert!(matches!(
        outcome,
        LocalOutcome::Completed { exit_code: 0, .. }
    ));

    let raw = fs::read_to_string(&argv_log).unwrap();
    let args: Vec<&str> = raw.split('\0').filter(|s| !s.is_empty()).collect();
    assert_eq!(
        args,
        vec![
            "review",
            "--agent",
            "--target-branch",
            "main",
            "--instructions=- Always check {base} errors\n\nWatch {repo} concurrency",
            "--",
            "extra",
        ]
    );

    // Existing `--instructions` or `--instructions=` before `--` fails upfront.
    for conflict_arg in ["--instructions", "--instructions=existing"] {
        let conflict_adapter = GreptileCliAdapter::new(
            ProviderName::try_from("gp").unwrap(),
            greptile_profile(
                "gp",
                vec![script.clone(), "review".to_owned(), conflict_arg.to_owned()],
            ),
            clock.clone(),
        );
        let out = conflict_adapter.run(&rt, Duration::from_secs(10)).await;
        assert!(matches!(
            out,
            LocalOutcome::FailedConfig { ref reason } if !reason.contains("existing")
        ));
    }

    // `--instructions` after `--` does NOT conflict.
    let after_dd_adapter = GreptileCliAdapter::new(
        ProviderName::try_from("gp").unwrap(),
        greptile_profile(
            "gp",
            vec![
                script,
                "review".to_owned(),
                "--".to_owned(),
                "--instructions".to_owned(),
            ],
        ),
        clock,
    );
    assert!(matches!(
        after_dd_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed { .. }
    ));
}

#[tokio::test]
async fn adapter_classifies_greptile_v4_1_exit_codes_and_stderr_templates() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let now = utc(2026, 12, 25, 12, 0, 0);
    let clock = Arc::new(FixedClock::new(now));
    let rt = runtime_with_instructions(&repo, Vec::new());

    // Exit 0 mentioning "rate limit" in stdout stays Completed.
    let ok_script = write_script(
        dir.path(),
        "gp-ok",
        "echo 'Finding: daily review limit reached for your organization'",
    );
    let ok_adapter = GreptileCliAdapter::new(
        ProviderName::try_from("gp").unwrap(),
        greptile_profile("gp", vec![ok_script]),
        clock.clone(),
    );
    assert!(matches!(
        ok_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed {
            exit_code: 0,
            review_skipped: false,
            ..
        }
    ));

    // Exit 1 empty diff -> Completed { review_skipped: true } and releases reservation.
    let empty_script = write_script(
        dir.path(),
        "gp-empty",
        "echo 'error: there are no committed code changes to review against main' >&2\nexit 1",
    );
    let state_file = dir.path().join("empty-state.json");
    let store = FileLocalStore::with_clock(state_file.clone(), clock.clone());
    let profile_cfg = LocalProfileConfig::GreptileCli(greptile_profile("gp", vec![empty_script]));
    let pid = ProviderName::try_from("gp").unwrap();
    let report = run_local(
        &[(&pid, &profile_cfg)],
        &store,
        &rt,
        LocalRunOptions { dry_run: false },
    )
    .await
    .unwrap();
    assert!(matches!(
        report,
        LocalRunReport::Completed {
            review_skipped: true,
            ..
        }
    ));
    let loaded = store.load().await.unwrap();
    assert!(
        loaded
            .buckets
            .get(&BucketId::try_from("gp").unwrap())
            .is_none_or(|b| b.dispatch_timestamps.is_empty()),
        "review_skipped must release reservation without debiting quota"
    );

    // ANSI-colored 429 with `Retry in 90 seconds.` -> RollingWindow + Some(90s).
    let rl_secs = write_script(
        dir.path(),
        "gp-rl-secs",
        "printf '\\033[31merror: daily review limit reached for your organization. Retry in 90 seconds.\\033[39m\\n' >&2\nexit 1",
    );
    let rl_secs_adapter = GreptileCliAdapter::new(
        pid.clone(),
        greptile_profile("gp", vec![rl_secs]),
        clock.clone(),
    );
    assert!(matches!(
        rl_secs_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::RateLimited {
            scope: LimitScope::RollingWindow,
            retry_after: Some(d),
            ..
        } if d == Duration::from_secs(90)
    ));

    // `Retry after <IMF-fixdate>.` with trailing period -> parsed exact delta.
    let rl_date = write_script(
        dir.path(),
        "gp-rl-date",
        "echo 'error: daily review limit reached for your organization. Retry after Fri, 25 Dec 2026 12:02:00 GMT.' >&2\nexit 1",
    );
    let rl_date_adapter = GreptileCliAdapter::new(
        pid.clone(),
        greptile_profile("gp", vec![rl_date]),
        clock.clone(),
    );
    assert!(matches!(
        rl_date_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::RateLimited {
            scope: LimitScope::RollingWindow,
            retry_after: Some(d),
            ..
        } if d == Duration::from_secs(120)
    ));

    // Credits / flex / trial exhaustion -> BillingCycle.
    for (idx, msg) in [
        "error: your organization has insufficient credits for this review.",
        "error: this CLI review would exceed your organization's monthly flex usage limit.",
        "error: you've used all 10 trial reviews for this account.",
    ]
    .into_iter()
    .enumerate()
    {
        let script = write_script(
            dir.path(),
            &format!("gp-bill-{idx}"),
            &format!("echo \"{msg}\" >&2\nexit 1"),
        );
        let adapter = GreptileCliAdapter::new(
            pid.clone(),
            greptile_profile("gp", vec![script]),
            clock.clone(),
        );
        assert!(
            matches!(
                adapter.run(&rt, Duration::from_secs(10)).await,
                LocalOutcome::RateLimited {
                    scope: LimitScope::BillingCycle,
                    retry_after: None,
                    ..
                }
            ),
            "msg={msg}"
        );
    }

    // Auth / repo / exit 2 / exit 6 -> FailedConfig (redacted).
    for (idx, (code, msg)) in [
        (1, "error: not signed in."),
        (1, "error: API key invalid or revoked. secret-sentinel"),
        (
            1,
            "error: this repository is not connected to Greptile yet.",
        ),
        (2, "error: --instructions invalid secret-sentinel"),
        (6, "notice: tier not enabled secret-sentinel"),
    ]
    .into_iter()
    .enumerate()
    {
        let script = write_script(
            dir.path(),
            &format!("gp-cfg-{idx}"),
            &format!("echo \"{msg}\" >&2\nexit {code}"),
        );
        let adapter = GreptileCliAdapter::new(
            pid.clone(),
            greptile_profile("gp", vec![script]),
            clock.clone(),
        );
        assert!(
            matches!(
                adapter.run(&rt, Duration::from_secs(10)).await,
                LocalOutcome::FailedConfig { ref reason } if !reason.contains("secret-sentinel")
            ),
            "code={code} msg={msg}"
        );
    }

    // Exit 4 / 5 -> FailedTransient.
    for code in [4, 5] {
        let script = write_script(
            dir.path(),
            &format!("gp-tr-{code}"),
            &format!("echo 'review failed' >&2\nexit {code}"),
        );
        let adapter = GreptileCliAdapter::new(
            pid.clone(),
            greptile_profile("gp", vec![script]),
            clock.clone(),
        );
        let out = adapter.run(&rt, Duration::from_secs(10)).await;
        assert!(matches!(out, LocalOutcome::FailedTransient { .. }));
    }

    // End-to-end cascade check via run_local report.
    let fail_script = write_script(dir.path(), "gp-fail", "echo 'boom' >&2\nexit 5");
    let ok2_script = write_script(dir.path(), "gp-ok2", "echo 'ok'");
    let p1 = LocalProfileConfig::GreptileCli(greptile_profile("b1", vec![fail_script]));
    let p2 = LocalProfileConfig::GreptileCli(greptile_profile("b2", vec![ok2_script]));
    let id1 = ProviderName::try_from("gp1").unwrap();
    let id2 = ProviderName::try_from("gp2").unwrap();
    let store2 = FileLocalStore::with_clock(dir.path().join("cascade.json"), clock);
    let cascade = run_local(
        &[(&id1, &p1), (&id2, &p2)],
        &store2,
        &rt,
        LocalRunOptions { dry_run: false },
    )
    .await
    .unwrap();
    assert!(matches!(
        cascade,
        LocalRunReport::Completed { ref profile, ref attempts, .. }
            if profile == &id2 && matches!(attempts[0].outcome, LocalAttemptOutcome::FailedTransient { .. })
    ));
}

#[test]
fn cli_greptile_only_accepts_instructions_ignores_symlinked_coderabbit_and_rejects_fresh() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    let outside = dir.path().join("outside");
    let state_file = dir.path().join("state").join("local-state.json");
    let argv_log = dir.path().join("gp-argv.log");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();
    init_git_repo(&repo, &home, "main");
    fs::write(repo.join("rules.md"), "Focus on error handling.\n").unwrap();
    fs::write(outside.join("cr.yaml"), "version: 3\n").unwrap();
    symlink(outside.join("cr.yaml"), repo.join(".coderabbit.yaml")).unwrap();

    let gp_stub = write_script(
        dir.path(),
        "gp-stub",
        &format!(
            "printf '%s\\0' \"$@\" > {}\necho gp-ok",
            sh_quote(&argv_log)
        ),
    );
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"gp\"]\n\n[profiles.gp]\nkind = \"greptile-cli\"\nbucket = \"gp\"\nargv = [{}, \"review\", \"--agent\", \"--target-branch\", \"{{base}}\"]\n",
            toml_path(&gp_stub)
        ),
    )
    .unwrap();

    // `--instructions` works even with symlinked `.coderabbit.yaml`!
    let out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--instructions",
            "rules.md",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let env = parse_envelope(&out);
    assert_eq!(env["ok"], true);
    assert_eq!(env["warnings"], serde_json::json!([]));
    let raw = fs::read_to_string(&argv_log).unwrap();
    let args: Vec<&str> = raw.split('\0').filter(|s| !s.is_empty()).collect();
    assert_eq!(
        args,
        vec![
            "review",
            "--agent",
            "--target-branch",
            "main",
            "--instructions=Focus on error handling.",
        ]
    );

    // `--fresh` still requires a `coderabbit-cli` profile (exit 2).
    let fresh_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--fresh",
        ])
        .output()
        .unwrap();
    assert_eq!(
        fresh_out.status.code(),
        Some(i32::from(exit_code::USAGE_OR_VALIDATION))
    );

    // `--dry-run` with >2,000-char instruction file warns without spawning or creating new state.
    let long_sentinel = "LONG_SECRET_SENTINEL";
    fs::write(
        repo.join("long.md"),
        format!("{long_sentinel}{}", "x".repeat(2_000)),
    )
    .unwrap();
    let dry_state = dir.path().join("dry-state.json");
    let dry_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            dry_state.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--dry-run",
            "--instructions",
            "long.md",
        ])
        .output()
        .unwrap();
    assert_eq!(dry_out.status.code(), Some(0));
    let dry_env = parse_envelope(&dry_out);
    let warnings = dry_env["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "warnings={warnings:?}");
    let w = warnings[0].as_str().unwrap();
    assert!(w.contains("omitted `--instructions`"), "warning={w}");
    assert!(w.contains("2020 UTF-16 code units"), "warning={w}");
    assert!(!w.contains(long_sentinel), "warning leaked content: {w}");
    assert!(!dry_state.exists());
}

#[test]
fn cli_cascade_coderabbit_greptile_command_and_no_spurious_warning() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo, &home, "main");
    fs::write(repo.join("rules.md"), "Check boundary conditions.\n").unwrap();
    fs::write(repo.join("long.md"), "z".repeat(2_100)).unwrap();

    let gp_argv_log = dir.path().join("gp-argv.log");
    let cmd_argv_log = dir.path().join("cmd-argv.log");
    let cr_ok = write_script(
        dir.path(),
        "cr-ok",
        "printf '{\"type\":\"complete\",\"status\":\"review_completed\",\"reused\":false}\\n'",
    );
    let cr_rl = write_script(
        dir.path(),
        "cr-rl",
        "echo 'Error: Review rate limited' >&2\nexit 1",
    );
    let gp_ok = write_script(
        dir.path(),
        "gp-ok",
        &format!(
            "printf '%s\\0' \"$@\" > {}\necho gp-ok",
            sh_quote(&gp_argv_log)
        ),
    );
    let gp_rl = write_script(
        dir.path(),
        "gp-rl",
        "echo 'error: daily review limit reached for your organization. Retry in 60 seconds.' >&2\nexit 1",
    );
    let cmd_ok = write_script(
        dir.path(),
        "cmd-ok",
        &format!(
            "printf '%s\\0' \"$@\" > {}\necho cmd-ok",
            sh_quote(&cmd_argv_log)
        ),
    );

    // 1. coderabbit-cli succeeds with >2,000-char file -> zero Greptile omission warning.
    let cfg1 = dir.path().join("cfg1.toml");
    fs::write(
        &cfg1,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\", \"gp\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\"]\n\n[profiles.gp]\nkind = \"greptile-cli\"\nbucket = \"gp\"\nargv = [{}, \"review\", \"--agent\"]\n",
            toml_path(&cr_ok),
            toml_path(&gp_ok)
        ),
    )
    .unwrap();
    let out1 = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            cfg1.to_str().unwrap(),
            "--state-file",
            dir.path().join("s1.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--instructions",
            "long.md",
        ])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(0));
    let env1 = parse_envelope(&out1);
    assert_eq!(env1["data"]["profile"], "cr");
    assert_eq!(env1["warnings"], serde_json::json!([]));

    // 2. coderabbit-cli rate-limits -> greptile-cli receives `--instructions=<TEXT>`, warns only about `--fresh`.
    let cfg2 = dir.path().join("cfg2.toml");
    fs::write(
        &cfg2,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\", \"gp\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\"]\n\n[profiles.gp]\nkind = \"greptile-cli\"\nbucket = \"gp\"\nargv = [{}, \"review\", \"--agent\"]\n",
            toml_path(&cr_rl),
            toml_path(&gp_ok)
        ),
    )
    .unwrap();
    let out2 = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            cfg2.to_str().unwrap(),
            "--state-file",
            dir.path().join("s2.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--fresh",
            "--instructions",
            "rules.md",
        ])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(0));
    let env2 = parse_envelope(&out2);
    assert_eq!(env2["data"]["profile"], "gp");
    assert_eq!(
        env2["warnings"],
        serde_json::json!(["fell back to non-`coderabbit-cli` profile `gp`; ignored `--fresh`"])
    );
    let gp_raw = fs::read_to_string(&gp_argv_log).unwrap();
    assert!(gp_raw.contains("--instructions=Check boundary conditions."));

    // 3. coderabbit-cli + greptile-cli both rate-limit -> command gets split warnings.
    let cfg3 = dir.path().join("cfg3.toml");
    fs::write(
        &cfg3,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\", \"gp\", \"cmd\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\"]\n\n[profiles.gp]\nkind = \"greptile-cli\"\nbucket = \"gp\"\nargv = [{}, \"review\", \"--agent\"]\n\n[profiles.cmd]\nkind = \"command\"\nbucket = \"cmd\"\nargv = [{}, \"--base\", \"{{base}}\"]\n",
            toml_path(&cr_rl),
            toml_path(&gp_rl),
            toml_path(&cmd_ok)
        ),
    )
    .unwrap();
    let out3 = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            cfg3.to_str().unwrap(),
            "--state-file",
            dir.path().join("s3.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--fresh",
            "--instructions",
            "rules.md",
        ])
        .output()
        .unwrap();
    assert_eq!(out3.status.code(), Some(0));
    let env3 = parse_envelope(&out3);
    assert_eq!(env3["data"]["profile"], "cmd");
    assert_eq!(
        env3["warnings"],
        serde_json::json!([
            "fell back to non-`coderabbit-cli` profiles `gp`, `cmd`; ignored `--fresh`",
            "fell back to profile `cmd` without `--instructions` support; ignored `--instructions`"
        ])
    );
}

#[tokio::test]
async fn billing_required_fixture_sets_billing_cycle_cooldown_and_skips_repeat_runs() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let now = utc(2026, 12, 25, 12, 0, 0);
    let clock = Arc::new(FixedClock::new(now));
    let rt = runtime_with_instructions(&repo, Vec::new());

    let fixture = include_str!("fixtures/greptile/cli_billing_required.stderr");
    let fixture_path = dir.path().join("billing.stderr");
    fs::write(&fixture_path, fixture).unwrap();

    // Direct adapter classification on exit 1 and exit 4 (fixture, ANSI-colored, and tail phrase).
    let pid = ProviderName::try_from("greptile-cli").unwrap();
    for (idx, (code, body)) in [
        (1, format!("cat {} >&2", sh_quote(&fixture_path))),
        (4, format!("cat {} >&2", sh_quote(&fixture_path))),
        (
            1,
            "printf '\\033[31merror: Billing required: Add credits in billing settings\\033[39m\\n' >&2"
                .to_owned(),
        ),
        (
            1,
            "echo 'error: Add credits in billing settings to continue.' >&2".to_owned(),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let script = write_script(
            dir.path(),
            &format!("gp-billing-req-{idx}"),
            &format!("{body}\nexit {code}"),
        );
        let adapter = GreptileCliAdapter::new(
            pid.clone(),
            greptile_profile("greptile-cli", vec![script]),
            clock.clone(),
        );
        assert!(
            matches!(
                adapter.run(&rt, Duration::from_secs(10)).await,
                LocalOutcome::RateLimited {
                    scope: LimitScope::BillingCycle,
                    retry_after: None,
                    ..
                }
            ),
            "case={idx} code={code}"
        );
    }

    // Exit 0 mentioning "Billing required" in stdout/stderr must still stay Completed.
    let ok_script = write_script(
        dir.path(),
        "gp-billing-exit0",
        &format!(
            "cat {} >&2\ncat {}",
            sh_quote(&fixture_path),
            sh_quote(&fixture_path)
        ),
    );
    let ok_adapter = GreptileCliAdapter::new(
        pid.clone(),
        greptile_profile("greptile-cli", vec![ok_script]),
        clock.clone(),
    );
    assert!(matches!(
        ok_adapter.run(&rt, Duration::from_secs(10)).await,
        LocalOutcome::Completed {
            exit_code: 0,
            review_skipped: false,
            ..
        }
    ));

    // Negative cases: `Billing required:` prefixing plan/access/pause errors must stay
    // FailedConfig (never shadowed into a month-long BillingCycle cooldown), and generic
    // non-credit `Billing required:` must not install a BillingCycle cooldown.
    for (idx, msg) in [
        "error: Billing required: CLI reviews require a paid plan.",
        "error: Billing required: Reviews are paused because billing access is restricted.",
        "error: Billing required: The free plan includes PR reviews only.",
    ]
    .into_iter()
    .enumerate()
    {
        let script = write_script(
            dir.path(),
            &format!("gp-billing-cfg-{idx}"),
            &format!("echo \"{msg}\" >&2\nexit 1"),
        );
        let adapter = GreptileCliAdapter::new(
            pid.clone(),
            greptile_profile("greptile-cli", vec![script]),
            clock.clone(),
        );
        assert!(
            matches!(
                adapter.run(&rt, Duration::from_secs(10)).await,
                LocalOutcome::FailedConfig { .. }
            ),
            "msg={msg}"
        );
    }

    for (idx, msg) in [
        "error: Billing required: Update payment method.",
        "error: Billing required: Update your credit card.",
    ]
    .into_iter()
    .enumerate()
    {
        let generic_billing_script = write_script(
            dir.path(),
            &format!("gp-billing-generic-{idx}"),
            &format!("echo '{msg}' >&2\nexit 1"),
        );
        let generic_adapter = GreptileCliAdapter::new(
            pid.clone(),
            greptile_profile("greptile-cli", vec![generic_billing_script]),
            clock.clone(),
        );
        assert!(
            matches!(
                generic_adapter.run(&rt, Duration::from_secs(10)).await,
                LocalOutcome::FailedTransient { .. }
            ),
            "msg={msg}"
        );
    }

    // End-to-end two-run cascade:
    // Run 1: greptile-cli hits billing_required fixture -> cascades to fallback & sets
    //        BillingCycleExhausted until 2027-01-01T00:00:00Z (reset_day = 1).
    // Run 2: greptile-cli is skipped immediately without spawning the script again.
    let call_log = dir.path().join("gp-calls.log");
    let gp_billing_script = write_script(
        dir.path(),
        "gp-billing-counted",
        &format!(
            "echo call >> {}\ncat {} >&2\nexit 1",
            sh_quote(&call_log),
            sh_quote(&fixture_path)
        ),
    );
    let fallback_script = write_script(dir.path(), "fallback-ok", "echo fallback-review-ok");

    let p_gp =
        LocalProfileConfig::GreptileCli(greptile_profile("greptile-cli", vec![gp_billing_script]));
    let p_fb = LocalProfileConfig::GreptileCli(greptile_profile("fallback", vec![fallback_script]));
    let fb_id = ProviderName::try_from("fallback").unwrap();
    let store = FileLocalStore::with_clock(dir.path().join("billing-state.json"), clock);

    let run1 = run_local(
        &[(&pid, &p_gp), (&fb_id, &p_fb)],
        &store,
        &rt,
        LocalRunOptions { dry_run: false },
    )
    .await
    .unwrap();
    assert!(matches!(
        run1,
        LocalRunReport::Completed {
            ref profile,
            ref attempts,
            ..
        } if profile == &fb_id
            && attempts.len() == 2
            && matches!(
                attempts[0].outcome,
                LocalAttemptOutcome::RateLimited {
                    scope: LimitScope::BillingCycle,
                    retry_after_seconds: None,
                    cooldown_until: Some(until),
                    ..
                } if until == utc(2027, 1, 1, 0, 0, 0)
            )
    ));
    let state_after_1 = store.load().await.unwrap();
    let gp_bucket = &state_after_1.buckets[&BucketId::try_from("greptile-cli").unwrap()];
    assert!(gp_bucket.dispatch_timestamps.is_empty());
    assert_eq!(gp_bucket.monthly_count, 0);
    assert_eq!(gp_bucket.cooldown_until, Some(utc(2027, 1, 1, 0, 0, 0)));
    assert_eq!(
        gp_bucket.cooldown_reason,
        Some(CooldownReason::BillingCycleExhausted)
    );
    assert_eq!(fs::read_to_string(&call_log).unwrap().lines().count(), 1);

    let run2 = run_local(
        &[(&pid, &p_gp), (&fb_id, &p_fb)],
        &store,
        &rt,
        LocalRunOptions { dry_run: false },
    )
    .await
    .unwrap();
    assert!(matches!(
        run2,
        LocalRunReport::Completed {
            ref profile,
            ref skipped,
            ref attempts,
            ..
        } if profile == &fb_id
            && attempts.len() == 1
            && skipped.len() == 1
            && skipped[0].profile == pid
            && matches!(
                skipped[0].reason,
                SkipReason::Cooldown {
                    until,
                    reason: Some(CooldownReason::BillingCycleExhausted),
                    ..
                } if until == utc(2027, 1, 1, 0, 0, 0)
            )
    ));
    assert_eq!(
        fs::read_to_string(&call_log).unwrap().lines().count(),
        1,
        "greptile-cli must not be re-invoked while BillingCycleExhausted"
    );
}
