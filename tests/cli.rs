//! End-to-end binary integration tests for Slice 1A.4 (`secondchair` local CLI).

#[cfg(unix)]
mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
#[cfg(unix)]
use std::thread;
#[cfg(unix)]
use std::time::{Duration, Instant};

use chrono::{TimeDelta, Utc};
use secondchair::error::exit_code;
use secondchair::local::state::{
    CooldownReason, LOCAL_STATE_SCHEMA_VERSION, LocalBucketState, LocalReservation, LocalState,
};
use secondchair::quota::truncate_seconds;
use secondchair::types::{BucketId, CooldownKind};
use serde_json::Value;
use tempfile::tempdir;

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_secondchair"));
    cmd.env_clear();
    if let Ok(path) = std::env::var("PATH") {
        cmd.env("PATH", path);
    }
    #[cfg(windows)]
    for key in ["SYSTEMROOT", "COMSPEC", "TEMP", "TMP"] {
        if let Ok(val) = std::env::var(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

fn toml_path(path: &Path) -> String {
    serde_json::to_string(&path.to_string_lossy().into_owned()).unwrap()
}

fn parse_envelope(output: &Output) -> Value {
    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout must be UTF-8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected strictly one JSON line on stdout, got {} lines.\nstdout:\n{stdout}\nstderr:\n{}",
        lines.len(),
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_str(lines[0]).expect("stdout line must be valid JSON");
    let obj = parsed
        .as_object()
        .expect("JSON envelope must be a JSON object");
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = [
        "schema_version",
        "command",
        "ok",
        "timestamp",
        "data",
        "warnings",
        "error",
    ]
    .into_iter()
    .collect();
    assert_eq!(keys, expected, "unexpected JSON envelope keys: {obj:?}");
    assert_eq!(obj["schema_version"], 1);
    assert!(obj["timestamp"].as_str().unwrap().ends_with('Z'));
    assert!(obj["warnings"].is_array());
    parsed
}

fn exit_status_code(output: &Output) -> i32 {
    output.status.code().expect("process exited without signal")
}

#[cfg(unix)]
fn sh_quote(path: &Path) -> String {
    let raw = path.to_str().expect("UTF-8 test path");
    format!("'{}'", raw.replace('\'', "'\\''"))
}

#[cfg(unix)]
fn write_script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    common::write_executable(&path, &format!("#!/bin/sh\nset -eu\n{body}\n"));
    path
}

#[cfg(unix)]
fn system_path() -> String {
    std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_owned())
}

#[cfg(unix)]
fn init_git_repo(dir: &Path, initial_branch: &str) -> String {
    common::init_git_repo(dir, initial_branch, "file.txt", "hello\n")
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
            "expected pid {raw_pid} to terminate within deadline"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn help_version_and_usage_errors_emit_expected_codes_and_json() {
    let help = bin().arg("--help").output().unwrap();
    assert_eq!(exit_status_code(&help), 0);
    let help_text = String::from_utf8(help.stdout).unwrap();
    assert!(help_text.contains("run"));
    assert!(help_text.contains("status"));
    assert!(help_text.contains("reset"));
    assert!(help_text.contains("dispatch"));
    assert!(help_text.contains("reconcile"));
    assert!(help_text.contains("init"));
    assert!(help_text.contains("sync"));

    let version = bin().arg("--version").output().unwrap();
    assert_eq!(exit_status_code(&version), 0);

    let missing_sub = bin().output().unwrap();
    assert_eq!(
        exit_status_code(&missing_sub),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );

    for (args, expected_cmd) in [
        (vec!["--json", "--unknown"], "secondchair"),
        (vec!["--json", "run", "--bogus"], "run"),
        (vec!["dispatch", "--json"], "dispatch"),
        (vec!["reconcile", "--json"], "reconcile"),
        (vec!["init", "--bogus", "--json"], "init"),
        (vec!["sync", "--bogus", "--json"], "sync"),
        (vec!["sync", "--check", "--dry-run", "--json"], "sync"),
        (vec!["sync", "--check", "--force", "--json"], "sync"),
        (vec!["sync", "--check", "--backup", "--json"], "sync"),
        (vec!["sync", "--check", "--prune", "--json"], "sync"),
        (vec!["sync", "--fail-on-obsolete", "--json"], "sync"),
        (
            vec!["sync", "--check", "--fail-on-obsolete", "--prune", "--json"],
            "sync",
        ),
        (vec!["sync", "--backup", "--json"], "sync"),
        (vec!["sync", "--dry-run", "--backup", "--json"], "sync"),
        (vec!["unknown-cmd", "--json"], "secondchair"),
        (vec!["reset", "--bucket", "none", "--json"], "reset"),
        (vec!["--json", "-v", "status", "-q"], "status"),
    ] {
        let out = bin().args(&args).output().unwrap();
        assert_eq!(
            exit_status_code(&out),
            i32::from(exit_code::USAGE_OR_VALIDATION),
            "args={args:?}"
        );
        let env = parse_envelope(&out);
        assert_eq!(env["command"], expected_cmd);
        assert_eq!(env["ok"], false);
        assert!(env["data"].is_null());
        assert_eq!(env["error"]["code"], "usage_error");
        assert_eq!(env["error"]["exit_code"], 2);
        assert_eq!(env["error"]["retryable"], false);
        assert!(env["error"].get("retry_at").is_none());
        assert!(env["error"].get("remediation").is_none());
    }

    // `status --repo` is now accepted by clap and fails cleanly with exit 5 when unauthenticated.
    let unauth_status = bin()
        .args(["status", "--repo", "acme/repo", "--json"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&unauth_status), i32::from(exit_code::AUTH));
    let env = parse_envelope(&unauth_status);
    assert_eq!(env["command"], "status");
    assert_eq!(env["ok"], false);
    assert_eq!(env["error"]["code"], "auth_error");
    assert_eq!(env["error"]["exit_code"], 5);
}

#[test]
fn backend_and_ci_matrix_rejects_disallowed_combinations() {
    let dir = tempdir().unwrap();
    let state_file = dir.path().join("state.json");

    // `run --state-backend github_actions_var` -> exit 2.
    let out = bin()
        .args([
            "--json",
            "run",
            "--state-backend",
            "github_actions_var",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&out), 2);
    let env = parse_envelope(&out);
    assert_eq!(env["command"], "run");
    assert_eq!(env["ok"], false);
    assert_eq!(env["error"]["code"], "validation_error");

    // `run` under GITHUB_ACTIONS=true -> exit 2 (even with --dry-run).
    let ci_run = bin()
        .env("GITHUB_ACTIONS", "true")
        .args(["--json", "run", "--dry-run", "--base", "main"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ci_run), 2);
    let env = parse_envelope(&ci_run);
    assert_eq!(env["ok"], false);
    assert!(
        env["error"]["message"]
            .as_str()
            .unwrap()
            .contains("GITHUB_ACTIONS")
    );

    // Local `status` and `reset` reject `github_actions_var` (exit 2).
    for sub in ["status", "reset"] {
        let bad = bin()
            .args(["--json", "--state-backend", "github_actions_var", sub])
            .output()
            .unwrap();
        assert_eq!(exit_status_code(&bad), 2, "sub={sub}");
        let env = parse_envelope(&bad);
        assert_eq!(env["command"], sub);
        assert_eq!(env["ok"], false);
        assert_eq!(env["error"]["code"], "validation_error");
    }

    // Local `status` and `reset` succeed inside GITHUB_ACTIONS=true with file backend.
    let ci_status = bin()
        .env("GITHUB_ACTIONS", "true")
        .args([
            "--json",
            "--state-backend",
            "file",
            "--state-file",
            state_file.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ci_status), 0);
    let env = parse_envelope(&ci_status);
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["state_exists"], false);
    assert!(!state_file.exists());

    let ci_reset = bin()
        .env("GITHUB_ACTIONS", "true")
        .args([
            "--json",
            "--state-file",
            state_file.to_str().unwrap(),
            "reset",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ci_reset), 0);
    let env = parse_envelope(&ci_reset);
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["changed"], false);
}

#[test]
fn missing_or_invalid_paths_and_corrupt_state_fail_closed_without_leaking_secrets() {
    let dir = tempdir().unwrap();

    // Unresolvable default user config (no HOME/XDG_CONFIG_HOME) -> exit 2.
    let no_home_run = bin()
        .current_dir(dir.path())
        .args(["--json", "run", "--base", "main"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&no_home_run), 2);
    assert_eq!(parse_envelope(&no_home_run)["ok"], false);

    // Relative HOME=. (and APPDATA=. on Windows) fails closed -> exit 2.
    let mut rel_cmd = bin();
    rel_cmd.current_dir(dir.path()).env("HOME", ".");
    #[cfg(windows)]
    rel_cmd.env("APPDATA", ".");
    let rel_home_run = rel_cmd
        .args(["--json", "run", "--base", "main"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&rel_home_run), 2);

    // Unresolvable default state path for status and reset -> exit 2.
    for sub in ["status", "reset"] {
        let out = bin().args(["--json", sub]).output().unwrap();
        assert_eq!(exit_status_code(&out), 2, "sub={sub}");
        assert_eq!(parse_envelope(&out)["error"]["code"], "validation_error");
    }

    // Empty/root --state-file -> exit 2.
    for bad in ["", "/"] {
        let out = bin()
            .args(["--json", "--state-file", bad, "status"])
            .output()
            .unwrap();
        assert_eq!(exit_status_code(&out), 2, "bad={bad:?}");
    }

    // Invalid --base values -> exit 2.
    let valid_user = dir.path().join("user.toml");
    fs::write(&valid_user, "schema_version = 1\ndefault_order = []\n").unwrap();
    for bad_base in ["", "   ", "-evil", "main\nnext"] {
        let out = bin()
            .current_dir(dir.path())
            .args([
                "--json",
                "--user-config",
                valid_user.to_str().unwrap(),
                "--state-file",
                dir.path().join("s.json").to_str().unwrap(),
                "run",
                "--base",
                bad_base,
            ])
            .output()
            .unwrap();
        assert_eq!(exit_status_code(&out), 2, "bad_base={bad_base:?}");
    }

    // Missing explicit --config -> exit 2.
    let missing_repo = bin()
        .current_dir(dir.path())
        .args([
            "--json",
            "--user-config",
            valid_user.to_str().unwrap(),
            "--config",
            dir.path().join("nope.toml").to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&missing_repo), 2);
    assert_eq!(
        parse_envelope(&missing_repo)["error"]["code"],
        "config_error"
    );

    // Unknown profile in .secondchair.toml -> exit 2.
    let bad_repo = dir.path().join("bad-repo.toml");
    fs::write(
        &bad_repo,
        "schema_version = 1\n[local]\nprofiles = [\"does-not-exist\"]\n",
    )
    .unwrap();
    let unknown_prof = bin()
        .current_dir(dir.path())
        .args([
            "--json",
            "--user-config",
            valid_user.to_str().unwrap(),
            "--config",
            bad_repo.to_str().unwrap(),
            "--state-file",
            dir.path().join("s.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&unknown_prof), 2);
    assert_eq!(
        parse_envelope(&unknown_prof)["error"]["code"],
        "validation_error"
    );

    // Rejected pasted secret in user config never leaks into stdout or stderr.
    let secret = "sk-ant-cli-sentinel-do-not-leak-42";
    let bad_user = dir.path().join("bad-user.toml");
    fs::write(
        &bad_user,
        format!(
            "schema_version = 1\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nargv = [\"claude\"]\napi_key_env = \"{secret}\"\n"
        ),
    )
    .unwrap();
    let leaked_check = bin()
        .args([
            "--json",
            "-vv",
            "--user-config",
            bad_user.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&leaked_check), 2);
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&leaked_check.stdout),
        String::from_utf8_lossy(&leaked_check.stderr)
    );
    assert!(!combined.contains(secret), "secret leaked: {combined}");

    // Corrupt local state -> exit 1, file untouched, sentinel never leaked.
    let corrupt_state = dir.path().join("corrupt.json");
    let corrupt_body = format!("{{\"schema_version\": 1, \"secret\": \"{secret}");
    fs::write(&corrupt_state, &corrupt_body).unwrap();
    for sub in ["status", "reset"] {
        let out = bin()
            .args([
                "--json",
                "-vv",
                "--state-file",
                corrupt_state.to_str().unwrap(),
                sub,
            ])
            .output()
            .unwrap();
        assert_eq!(
            exit_status_code(&out),
            i32::from(exit_code::RUNTIME),
            "sub={sub}"
        );
        let env = parse_envelope(&out);
        assert_eq!(env["ok"], false);
        assert_eq!(env["error"]["code"], "state_error");
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!combined.contains(secret), "secret leaked in {sub}");
        assert_eq!(fs::read_to_string(&corrupt_state).unwrap(), corrupt_body);
    }

    // Empty default_order -> exit 6 with warning.
    let empty_run = bin()
        .current_dir(dir.path())
        .args([
            "--json",
            "--user-config",
            valid_user.to_str().unwrap(),
            "--state-file",
            dir.path().join("empty-state.json").to_str().unwrap(),
            "run",
            "--dry-run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&empty_run),
        i32::from(exit_code::ALL_EXHAUSTED)
    );
    let env = parse_envelope(&empty_run);
    assert_eq!(env["ok"], false);
    assert_eq!(env["data"]["action"], "dry_run_all_exhausted");
    assert!(!env["warnings"].as_array().unwrap().is_empty());
}

#[cfg(unix)]
#[test]
fn run_covers_exit_codes_0_2_6_7_dry_run_and_stderr_only_logs() {
    let dir = tempdir().unwrap();
    let scripts = dir.path().join("bin");
    fs::create_dir(&scripts).unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();

    let marker = dir.path().join("dry-run-marker");
    let ok_script = write_script(
        &scripts,
        "ok-review",
        &format!(
            "touch {}\nprintf 'review-ok base=%s\\n' \"$1\"\nprintf 'child-stderr-note\\n' >&2",
            sh_quote(&marker)
        ),
    );
    let gate_script = write_script(
        &scripts,
        "gate-cr",
        "printf '{\"type\":\"complete\",\"status\":\"review_completed\"}\\n'\nexit 2",
    );
    let plain_cr_script = write_script(
        &scripts,
        "plain-cr",
        "printf 'plain-coderabbit-output\\n'\nexit 0",
    );
    let rl_script = write_script(&scripts, "rl-review", "exit 42");
    let fail_script = write_script(&scripts, "fail-review", "echo boom >&2\nexit 1");

    let api_env_name = "MY_PRIVATE_REVIEW_API_KEY";
    let passthrough_name = "MY_PRIVATE_PASSTHROUGH_VAR";
    let secret_val = "sk-runtime-env-sentinel-987654";

    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"
schema_version = 1
default_order = ["ok"]

[profiles.ok]
kind = "command"
bucket = "b-ok"
hourly_cap = 1
monthly_cap = 10
api_key_env = "{api_env_name}"
env_passthrough = ["{passthrough_name}"]
argv = [{ok}, "{{base}}"]

[profiles.gate]
kind = "coderabbit-cli"
bucket = "b-gate"
argv = [{gate}, "review", "--agent", "--base", "{{base}}"]

[profiles.plain-cr]
kind = "coderabbit-cli"
bucket = "b-plain"
argv = [{plain_cr}, "review", "--base", "{{base}}"]

[profiles.rl]
kind = "command"
bucket = "b-rl"
rate_limit_exit_codes = [42]
argv = [{rl}]

[profiles.fail]
kind = "command"
bucket = "b-fail"
argv = [{fail}]
"#,
            ok = toml_path(&ok_script),
            gate = toml_path(&gate_script),
            plain_cr = toml_path(&plain_cr_script),
            rl = toml_path(&rl_script),
            fail = toml_path(&fail_script),
        ),
    )
    .unwrap();

    let state_file = dir.path().join("nested").join("local-state.json");

    // 1. --dry-run does not execute script or create state dir/file.
    let dry = bin()
        .current_dir(&work)
        .args([
            "--json",
            "-vv",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--dry-run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&dry), 0);
    let env = parse_envelope(&dry);
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["action"], "dry_run_selected");
    assert_eq!(env["data"]["profile"], "ok");
    assert!(!marker.exists());
    assert!(!state_file.exists());
    assert!(!state_file.parent().unwrap().exists());
    // Verbose tracing diagnostics go to stderr, never stdout.
    assert!(!dry.stderr.is_empty());

    // 2. Exit 0 completed (with verbose logs + secret env var, stdout stays pure JSON).
    let ok = bin()
        .current_dir(&work)
        .env(api_env_name, secret_val)
        .env(passthrough_name, "pt-sentinel-value")
        .env("RUST_LOG", "trace")
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ok), 0);
    let env = parse_envelope(&ok);
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["action"], "completed");
    assert_eq!(env["data"]["stdout"], "review-ok base=main\n");
    assert_eq!(env["data"]["stderr"], "");
    assert!(marker.exists());

    // 2b. `--include-stderr` preserves child stderr in `--json` output on success.
    let state_inc = dir.path().join("state-inc.json");
    let ok_inc = bin()
        .current_dir(&work)
        .env(api_env_name, secret_val)
        .env(passthrough_name, "pt-sentinel-value")
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_inc.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--include-stderr",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ok_inc), 0);
    let inc_env = parse_envelope(&ok_inc);
    assert_eq!(inc_env["data"]["stdout"], "review-ok base=main\n");
    assert_eq!(inc_env["data"]["stderr"], "child-stderr-note\n");

    // 2c. When a successful run writes only to stderr (empty/whitespace stdout), keep stderr.
    let stderr_only_script = write_script(
        dir.path(),
        "stderr-only.sh",
        "printf '   \\n'\nprintf 'stderr-only-review\\n' >&2",
    );
    let stderr_only_cfg = dir.path().join("user-stderr-only.toml");
    fs::write(
        &stderr_only_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"so\"]\n[profiles.so]\nkind = \"command\"\nbucket = \"so\"\nargv = [{}]\n",
            toml_path(&stderr_only_script)
        ),
    )
    .unwrap();
    let state_so = dir.path().join("state-so.json");
    let ok_so = bin()
        .current_dir(&work)
        .args([
            "--json",
            "--user-config",
            stderr_only_cfg.to_str().unwrap(),
            "--state-file",
            state_so.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ok_so), 0);
    let so_env = parse_envelope(&ok_so);
    assert_eq!(so_env["data"]["stderr"], "stderr-only-review\n");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(!combined.contains(secret_val));
    assert!(!combined.contains("pt-sentinel-value"));
    assert!(!combined.contains(api_env_name));
    assert!(!combined.contains(passthrough_name));

    // 3. Second run hits hourly_cap = 1 -> exit 6 (AllExhausted).
    let exhausted = bin()
        .current_dir(&work)
        .env(api_env_name, secret_val)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&exhausted),
        i32::from(exit_code::ALL_EXHAUSTED)
    );
    let env = parse_envelope(&exhausted);
    assert_eq!(env["ok"], false);
    assert_eq!(env["data"]["action"], "all_exhausted");
    assert_eq!(env["error"]["code"], "all_exhausted");
    assert_eq!(env["error"]["retryable"], true);
    assert!(env["error"]["retry_at"].as_str().is_some());
    assert_eq!(env["error"]["remediation"]["action"], "wait_until_retry");
    assert!(
        env["error"]["remediation"].get("command").is_none(),
        "custom --user-config/--state-file must omit command so callers are not sent to default state: {env}"
    );
    assert!(
        env["error"]["remediation"]["hint"]
            .as_str()
            .unwrap()
            .contains("--config/--user-config/--state-file")
    );

    // 4. coderabbit-cli without --agent emits tracing::warn! strictly on stderr, JSON stays clean.
    let plain_repo = dir.path().join("plain-repo.toml");
    fs::write(
        &plain_repo,
        "schema_version = 1\n[local]\nprofiles = [\"plain-cr\"]\n",
    )
    .unwrap();
    let plain_out = bin()
        .current_dir(&work)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--config",
            plain_repo.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&plain_out), 0);
    assert_eq!(parse_envelope(&plain_out)["data"]["action"], "completed");
    assert!(
        String::from_utf8_lossy(&plain_out.stderr).contains("--agent"),
        "expected tracing warning about missing --agent on stderr"
    );

    // 5. GateFailed -> exit 2 without cascading to fallback `fail`.
    let gate_repo = dir.path().join("gate-repo.toml");
    fs::write(
        &gate_repo,
        "schema_version = 1\n[local]\nprofiles = [\"gate\", \"fail\"]\n",
    )
    .unwrap();
    let gate_out = bin()
        .current_dir(&work)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--config",
            gate_repo.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&gate_out),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    let env = parse_envelope(&gate_out);
    assert_eq!(env["ok"], false);
    assert_eq!(env["data"]["action"], "gate_failed");
    assert_eq!(env["error"]["code"], "gate_failed");
    assert_eq!(env["data"]["attempts"].as_array().unwrap().len(), 1);

    // 6. Rate-limited then transient failure -> exit 7 (AllFailed), and `b-rl` gets cooldown.
    let fail_repo = dir.path().join("fail-repo.toml");
    fs::write(
        &fail_repo,
        "schema_version = 1\n[local]\nprofiles = [\"rl\", \"fail\"]\n",
    )
    .unwrap();
    let fail_out = bin()
        .current_dir(&work)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--config",
            fail_repo.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&fail_out),
        i32::from(exit_code::ALL_PROVIDERS_FAILED)
    );
    let env = parse_envelope(&fail_out);
    assert_eq!(env["ok"], false);
    assert_eq!(env["data"]["action"], "all_failed");
    assert_eq!(env["error"]["code"], "all_providers_failed");
    assert_eq!(env["error"]["retryable"], true);
    assert!(env["error"].get("retry_at").is_none());
    assert!(env["error"].get("remediation").is_none());

    // 6b. First-hit rate limit (skipped == [], attempts == [RateLimited]) keeps retry_at.
    let first_rl_repo = dir.path().join("first-rl-repo.toml");
    fs::write(
        &first_rl_repo,
        "schema_version = 1\n[local]\nprofiles = [\"rl\"]\n",
    )
    .unwrap();
    let first_rl_state = dir.path().join("first-rl-state.json");
    let first_rl_out = bin()
        .current_dir(&work)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--config",
            first_rl_repo.to_str().unwrap(),
            "--state-file",
            first_rl_state.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&first_rl_out),
        i32::from(exit_code::ALL_EXHAUSTED)
    );
    let first_rl_env = parse_envelope(&first_rl_out);
    assert_eq!(first_rl_env["data"]["skipped"], serde_json::json!([]));
    assert_eq!(first_rl_env["error"]["retryable"], true);
    assert!(first_rl_env["error"]["retry_at"].as_str().is_some());
    assert_eq!(
        first_rl_env["error"]["remediation"]["action"],
        "wait_until_retry"
    );
    assert!(
        first_rl_env["error"]["remediation"]
            .get("command")
            .is_none(),
        "custom --config/--user-config/--state-file must omit command: {first_rl_env}"
    );
    assert!(
        first_rl_env["error"]["remediation"]["hint"]
            .as_str()
            .unwrap()
            .contains("--config/--user-config/--state-file")
    );

    // 7. Human-mode run forwards child stdout verbatim and keeps summary on stderr.
    let human_ok = bin()
        .current_dir(&work)
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--config",
            plain_repo.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&human_ok), 0);
    assert_eq!(
        String::from_utf8(human_ok.stdout).unwrap(),
        "plain-coderabbit-output\n"
    );
    assert!(String::from_utf8_lossy(&human_ok.stderr).contains("completed profile `plain-cr`"));

    // 8. Quiet mode suppresses warning and summary line on stderr while keeping child stdout.
    let quiet_ok = bin()
        .current_dir(&work)
        .env("RUST_LOG", "trace")
        .args([
            "-q",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--config",
            plain_repo.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&quiet_ok), 0);
    assert_eq!(
        String::from_utf8(quiet_ok.stdout).unwrap(),
        "plain-coderabbit-output\n"
    );
    assert!(quiet_ok.stderr.is_empty());
}

#[cfg(unix)]
#[test]
fn default_base_resolution_follows_origin_head_main_master_and_strips_git_env() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let scripts = dir.path().join("bin");
    fs::create_dir(&scripts).unwrap();

    let echo_script = write_script(&scripts, "echo-base", "printf '%s' \"$1\"");
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"p\"]\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nargv = [{}, \"{{base}}\"]\n",
            toml_path(&echo_script)
        ),
    )
    .unwrap();
    let state_file = dir.path().join("state.json");

    let run_in = |repo_dir: &Path, extra_args: &[&str]| -> Output {
        bin()
            .current_dir(repo_dir)
            .env("HOME", &home)
            .args([
                "--json",
                "--user-config",
                user_cfg.to_str().unwrap(),
                "--state-file",
                state_file.to_str().unwrap(),
                "run",
            ])
            .args(extra_args)
            .output()
            .unwrap()
    };

    // 1. Only `develop` -> exit 2.
    let repo_dev = dir.path().join("repo-dev");
    fs::create_dir(&repo_dev).unwrap();
    init_git_repo(&repo_dev, "develop");
    let out = run_in(&repo_dev, &[]);
    assert_eq!(exit_status_code(&out), 2);
    assert_eq!(parse_envelope(&out)["error"]["code"], "validation_error");

    // Explicit --base overrides failure.
    let out = run_in(&repo_dev, &["--base", "develop"]);
    assert_eq!(exit_status_code(&out), 0);
    assert_eq!(parse_envelope(&out)["data"]["stdout"], "develop");

    // 2. Only `master` -> resolves to `master`.
    let repo_master = dir.path().join("repo-master");
    fs::create_dir(&repo_master).unwrap();
    init_git_repo(&repo_master, "master");
    let out = run_in(&repo_master, &[]);
    assert_eq!(exit_status_code(&out), 0);
    assert_eq!(parse_envelope(&out)["data"]["stdout"], "master");

    // 3. Both `main` and `master` -> resolves to `main`.
    common::run_git(&repo_master, &["branch", "main"]);
    let out = run_in(&repo_master, &[]);
    assert_eq!(exit_status_code(&out), 0);
    assert_eq!(parse_envelope(&out)["data"]["stdout"], "main");

    // 4. Dangling `origin/HEAD` falls through to `main`.
    common::run_git(
        &repo_master,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/missing",
        ],
    );
    let out = run_in(&repo_master, &[]);
    assert_eq!(exit_status_code(&out), 0);
    assert_eq!(parse_envelope(&out)["data"]["stdout"], "main");

    // 5. Valid `origin/HEAD` -> `origin/trunk` wins over `main` and `master`.
    let head_sha = common::run_git(&repo_master, &["rev-parse", "HEAD"]);
    common::run_git(
        &repo_master,
        &["update-ref", "refs/remotes/origin/trunk", &head_sha],
    );
    common::run_git(
        &repo_master,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/remotes/origin/trunk",
        ],
    );
    let out = run_in(&repo_master, &[]);
    assert_eq!(exit_status_code(&out), 0);
    assert_eq!(parse_envelope(&out)["data"]["stdout"], "origin/trunk");

    // 6. Running from a subdirectory finds repo-root `.secondchair.toml`.
    fs::write(
        repo_master.join(".secondchair.toml"),
        "schema_version = 1\n[local]\nprofiles = [\"missing-from-root\"]\n",
    )
    .unwrap();
    let subdir = repo_master.join("nested").join("dir");
    fs::create_dir_all(&subdir).unwrap();
    let out = run_in(&subdir, &[]);
    assert_eq!(exit_status_code(&out), 2);
    assert!(
        parse_envelope(&out)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("missing-from-root")
    );

    // 7. `git` invocation uses env_clear() + base allowlist (strips AWS_*/ACTIONS_*).
    let fake_bin = dir.path().join("fake-git-bin");
    fs::create_dir(&fake_bin).unwrap();
    let leak_log = dir.path().join("git-env.log");
    write_script(
        &fake_bin,
        "git",
        &format!(
            "printf 'aws=%s actions=%s\\n' \"${{AWS_SECRET_ACCESS_KEY:-}}\" \"${{ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}}\" > {}\nexit 1",
            sh_quote(&leak_log)
        ),
    );
    let clean_work = dir.path().join("clean-work");
    fs::create_dir(&clean_work).unwrap();
    let out = bin()
        .current_dir(&clean_work)
        .env("PATH", format!("{}:{}", fake_bin.display(), system_path()))
        .env("AWS_SECRET_ACCESS_KEY", "aws-secret-sentinel")
        .env("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "oidc-secret-sentinel")
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&out), 2);
    assert_eq!(fs::read_to_string(&leak_log).unwrap(), "aws= actions=\n");
}

#[test]
fn status_and_reset_report_counts_cooldowns_reservations_and_state_file_precedence() {
    let dir = tempdir().unwrap();
    let xdg_state = dir.path().join("xdg-state");
    let cfg_state = dir.path().join("cfg-state.json");
    let cli_state = dir.path().join("cli-state.json");

    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"
schema_version = 1
default_order = ["alpha", "beta"]
state_file = {cfg_state}

[profiles.alpha]
kind = "command"
bucket = "b-alpha"
hourly_cap = 3
rolling_7d_cap = 20
monthly_cap = 50
api_key_env = "ALPHA_SECRET_KEY_NAME"
env_passthrough = ["ALPHA_EXTRA_ENV_NAME"]
argv = ["claude"]

[profiles.beta]
kind = "command"
bucket = "b-beta"
hourly_cap = 5
argv = ["claude"]
"#,
            cfg_state = toml_path(&cfg_state),
        ),
    )
    .unwrap();

    // Populate `cfg_state` with active cooldowns on both buckets and one active reservation.
    let now = truncate_seconds(Utc::now());
    let mut state = LocalState {
        schema_version: LOCAL_STATE_SCHEMA_VERSION,
        updated_at: now,
        buckets: Default::default(),
        active_reservations: Default::default(),
    };
    state.buckets.insert(
        BucketId::try_from("b-alpha").unwrap(),
        LocalBucketState {
            cooldown_until: Some(now + TimeDelta::minutes(30)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some(CooldownReason::RateLimited),
            dispatch_timestamps: vec![now - TimeDelta::minutes(5), now - TimeDelta::days(2)],
            monthly_window_start: secondchair::quota::monthly_window_bounds(
                now,
                Default::default(),
            )
            .map(|(s, _)| s),
            monthly_count: 7,
            last_dispatched_at: Some(now - TimeDelta::minutes(5)),
            last_succeeded_at: None,
        },
    );
    state.buckets.insert(
        BucketId::try_from("b-beta").unwrap(),
        LocalBucketState {
            cooldown_until: Some(now + TimeDelta::minutes(45)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some(CooldownReason::FairUseLimited),
            ..Default::default()
        },
    );
    state.active_reservations.insert(
        "res-1".to_owned(),
        LocalReservation {
            id: "res-1".to_owned(),
            bucket: BucketId::try_from("b-alpha").unwrap(),
            created_at: now - TimeDelta::minutes(1),
            credits: 1,
            window_start: secondchair::quota::monthly_window_bounds(now, Default::default())
                .map(|(s, _)| s),
            pid: Some(std::process::id()),
            expires_at: Some(now + TimeDelta::minutes(10)),
        },
    );
    fs::write(&cfg_state, state.to_json_bytes().unwrap()).unwrap();

    // `user_config.state_file` wins over `XDG_STATE_HOME` / `LOCALAPPDATA`.
    let mut status_cmd = bin();
    status_cmd.env("XDG_STATE_HOME", &xdg_state);
    #[cfg(windows)]
    status_cmd.env("LOCALAPPDATA", &xdg_state);
    let status = status_cmd
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&status), 0);
    let env = parse_envelope(&status);
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["state_file"], cfg_state.to_str().unwrap());
    assert_eq!(env["data"]["state_exists"], true);
    assert_eq!(
        env["data"]["active_reservations"].as_array().unwrap().len(),
        1
    );
    let buckets = env["data"]["buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 2);
    assert_eq!(buckets[0]["bucket"], "b-alpha");
    assert_eq!(buckets[0]["hourly_count"], 1);
    assert_eq!(buckets[0]["hourly_cap"], 3);
    assert_eq!(buckets[0]["rolling_7d_count"], 2);
    assert_eq!(buckets[0]["rolling_7d_cap"], 20);
    assert_eq!(buckets[0]["monthly_count"], 7);
    assert_eq!(buckets[0]["monthly_cap"], 50);
    assert_eq!(buckets[0]["active_reservations"], 1);
    assert_eq!(buckets[0]["cooldown_reason"], "rate_limited");
    let raw_json = String::from_utf8_lossy(&status.stdout);
    assert!(!raw_json.contains("ALPHA_SECRET_KEY_NAME"));
    assert!(!raw_json.contains("ALPHA_EXTRA_ENV_NAME"));
    assert!(!raw_json.contains("claude"));

    // `--state-file` wins over `user_config.state_file`.
    let mut override_cmd = bin();
    override_cmd.env("XDG_STATE_HOME", &xdg_state);
    #[cfg(windows)]
    override_cmd.env("LOCALAPPDATA", &xdg_state);
    let override_status = override_cmd
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            cli_state.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&override_status), 0);
    assert_eq!(
        parse_envelope(&override_status)["data"]["state_exists"],
        false
    );
    assert!(!cli_state.exists());

    // Human `status` prints readable table and reservation.
    let human_status = bin()
        .args(["--user-config", user_cfg.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&human_status), 0);
    let text = String::from_utf8(human_status.stdout).unwrap();
    assert!(text.contains("b-alpha"));
    assert!(text.contains("1/3"));
    assert!(text.contains("2/20"));
    assert!(text.contains("7/50"));
    assert!(text.contains("res-1"));

    // Scoped `reset --bucket b-alpha` clears only `b-alpha` cooldown, keeps `b-beta` & reservation.
    let reset_a = bin()
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "reset",
            "--bucket",
            "b-alpha",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&reset_a), 0);
    let env = parse_envelope(&reset_a);
    assert_eq!(env["data"]["changed"], true);
    assert_eq!(
        env["data"]["cleared_cooldowns"],
        serde_json::json!(["b-alpha"])
    );
    assert_eq!(
        env["data"]["cleared_reservations"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let reloaded = LocalState::from_json_bytes(&fs::read(&cfg_state).unwrap()).unwrap();
    assert!(reloaded.buckets["b-alpha"].cooldown_until.is_none());
    assert!(reloaded.buckets["b-beta"].cooldown_until.is_some());
    assert_eq!(reloaded.active_reservations.len(), 1);
    assert_eq!(reloaded.buckets["b-alpha"].monthly_count, 7);

    // Unscoped `reset --clear-reservations` clears remaining cooldown & reservation, retains debit.
    let reset_all = bin()
        .args([
            "--json",
            "--state-file",
            cfg_state.to_str().unwrap(),
            "reset",
            "--clear-reservations",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&reset_all), 0);
    let env = parse_envelope(&reset_all);
    assert_eq!(env["data"]["changed"], true);
    assert_eq!(
        env["data"]["cleared_cooldowns"],
        serde_json::json!(["b-beta"])
    );
    assert_eq!(
        env["data"]["cleared_reservations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let reloaded = LocalState::from_json_bytes(&fs::read(&cfg_state).unwrap()).unwrap();
    assert!(reloaded.buckets["b-beta"].cooldown_until.is_none());
    assert!(reloaded.active_reservations.is_empty());
    assert_eq!(reloaded.buckets["b-alpha"].monthly_count, 7);
}

#[cfg(unix)]
#[test]
fn sigterm_drops_in_flight_run_and_kills_child_process_group() {
    let dir = tempdir().unwrap();
    let scripts = dir.path().join("bin");
    fs::create_dir(&scripts).unwrap();
    let pid_file = dir.path().join("grandchild.pid");
    let pid_tmp = dir.path().join("grandchild.pid.tmp");
    let sleeper = write_script(
        &scripts,
        "sleep-with-child",
        &format!(
            "sleep 30 &\necho $! > {}\nmv {} {}\nwait",
            sh_quote(&pid_tmp),
            sh_quote(&pid_tmp),
            sh_quote(&pid_file)
        ),
    );

    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"slow\"]\n[profiles.slow]\nkind = \"command\"\nbucket = \"b-slow\"\ntimeout_seconds = 60\nargv = [{}]\n",
            toml_path(&sleeper)
        ),
    )
    .unwrap();
    let state_file = dir.path().join("state.json");

    let child = bin()
        .current_dir(dir.path())
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let grandchild_pid: i32 = loop {
        if let Ok(text) = fs::read_to_string(&pid_file)
            && let Ok(pid) = text.trim().parse::<i32>()
            && pid > 0
        {
            break pid;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for grandchild pid"
        );
        thread::sleep(Duration::from_millis(20));
    };

    let cli_pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    rustix::process::kill_process(cli_pid, rustix::process::Signal::TERM).unwrap();

    let output = child.wait_with_output().unwrap();
    assert_eq!(exit_status_code(&output), 143);
    let env = parse_envelope(&output);
    assert_eq!(env["command"], "run");
    assert_eq!(env["ok"], false);
    assert_eq!(env["error"]["code"], "interrupted");
    assert_eq!(env["error"]["exit_code"], 143);

    assert_pid_dead_eventually(grandchild_pid);
}

#[test]
fn state_file_trailing_separator_tilde_and_explicit_config_on_status_reset_fail_closed() {
    let dir = tempdir().unwrap();
    let existing_dir = dir.path().join("existing-dir");
    fs::create_dir(&existing_dir).unwrap();
    let new_dir = dir.path().join("new-dir");

    // Trailing separators, trailing dot segments, and unexpanded `~` exit 2 without creating files.
    let trailing_existing = format!("{}/", existing_dir.display());
    let trailing_new = format!("{}/", new_dir.display());
    let dot_existing = format!("{}/.", existing_dir.display());
    let dotdot_existing = format!("{}/..", existing_dir.display());
    for bad in [
        trailing_existing.as_str(),
        trailing_new.as_str(),
        dot_existing.as_str(),
        dotdot_existing.as_str(),
        "~",
        "~/state.json",
    ] {
        for sub in ["status", "reset"] {
            let out = bin()
                .current_dir(dir.path())
                .args(["--json", "--state-file", bad, sub])
                .output()
                .unwrap();
            assert_eq!(exit_status_code(&out), 2, "sub={sub} bad={bad:?}");
            assert_eq!(parse_envelope(&out)["error"]["code"], "validation_error");
        }
    }
    assert!(!existing_dir.join(".lock").exists());
    assert!(!new_dir.exists());
    assert!(!dir.path().join("~").exists());

    // Existing directory (without trailing slash) exits 1 without creating a stray `.lock` file.
    let dir_reset = bin()
        .args([
            "--json",
            "--state-file",
            existing_dir.to_str().unwrap(),
            "reset",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&dir_reset), 1);
    assert_eq!(parse_envelope(&dir_reset)["error"]["code"], "state_error");
    assert!(!dir.path().join("existing-dir.lock").exists());

    // Non-file `UserConfig.state_file` (`/` or trailing slash) fails validation with exit 2.
    for bad_cfg_state in ["/", trailing_existing.as_str()] {
        let cfg = dir.path().join("bad-state-user.toml");
        fs::write(
            &cfg,
            format!(
                "schema_version = 1\nstate_file = {}\n",
                serde_json::to_string(bad_cfg_state).unwrap()
            ),
        )
        .unwrap();
        let out = bin()
            .args(["--json", "--user-config", cfg.to_str().unwrap(), "status"])
            .output()
            .unwrap();
        assert_eq!(exit_status_code(&out), 2, "state_file={bad_cfg_state:?}");
        assert_eq!(parse_envelope(&out)["error"]["code"], "config_error");
    }

    // Explicit `--config` on `status`/`reset` validates the file and warns when valid.
    let state_file = dir.path().join("state.json");
    let valid_repo = dir.path().join("valid-repo.toml");
    fs::write(&valid_repo, "schema_version = 1\n[local]\nprofiles = []\n").unwrap();
    let user_as_repo = dir.path().join("user-as-repo.toml");
    fs::write(&user_as_repo, "schema_version = 1\ndefault_order = []\n").unwrap();

    for sub in ["status", "reset"] {
        let missing = bin()
            .args([
                "--json",
                "--state-file",
                state_file.to_str().unwrap(),
                "--config",
                dir.path().join("missing.toml").to_str().unwrap(),
                sub,
            ])
            .output()
            .unwrap();
        assert_eq!(exit_status_code(&missing), 2, "sub={sub}");
        assert_eq!(parse_envelope(&missing)["error"]["code"], "config_error");

        let wrong_schema = bin()
            .args([
                "--json",
                "--state-file",
                state_file.to_str().unwrap(),
                "--config",
                user_as_repo.to_str().unwrap(),
                sub,
            ])
            .output()
            .unwrap();
        assert_eq!(exit_status_code(&wrong_schema), 2, "sub={sub}");

        let ok = bin()
            .args([
                "--json",
                "--state-file",
                state_file.to_str().unwrap(),
                "--config",
                valid_repo.to_str().unwrap(),
                sub,
            ])
            .output()
            .unwrap();
        assert_eq!(exit_status_code(&ok), 0, "sub={sub}");
        let env = parse_envelope(&ok);
        let warnings = env["warnings"].as_array().unwrap();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].as_str().unwrap().contains("--config"));
    }

    // `status` includes reservation-only buckets and succeeds with missing default user config.
    let now = truncate_seconds(Utc::now());
    let mut orphan_res_state = LocalState::empty(now);
    orphan_res_state.active_reservations.insert(
        "res-only".to_owned(),
        LocalReservation {
            id: "res-only".to_owned(),
            bucket: BucketId::try_from("ghost-bucket").unwrap(),
            created_at: now,
            credits: 0,
            window_start: None,
            pid: Some(std::process::id()),
            expires_at: Some(now + TimeDelta::minutes(5)),
        },
    );
    fs::write(&state_file, orphan_res_state.to_json_bytes().unwrap()).unwrap();
    let orphan_status = bin()
        .args([
            "--json",
            "--state-file",
            state_file.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&orphan_status), 0);
    let env = parse_envelope(&orphan_status);
    let buckets = env["data"]["buckets"].as_array().unwrap();
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0]["bucket"], "ghost-bucket");
    assert_eq!(buckets[0]["configured"], false);
    assert_eq!(buckets[0]["active_reservations"], 1);

    let default_state_root = dir.path().join("xdg-default");
    let mut default_status_cmd = bin();
    default_status_cmd.env("XDG_STATE_HOME", &default_state_root);
    default_status_cmd.env("HOME", dir.path());
    #[cfg(windows)]
    {
        default_status_cmd.env("LOCALAPPDATA", &default_state_root);
        default_status_cmd.env("APPDATA", dir.path());
    }
    let default_status = default_status_cmd
        .args(["--json", "status"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&default_status), 0);
    let env = parse_envelope(&default_status);
    assert_eq!(env["data"]["state_exists"], false);
    assert!(!default_state_root.exists());

    // `GITHUB_ACTIONS=false` does not block `run`.
    let ci_false = bin()
        .current_dir(dir.path())
        .env("GITHUB_ACTIONS", "false")
        .args([
            "--json",
            "--user-config",
            user_as_repo.to_str().unwrap(),
            "--state-file",
            dir.path().join("ci-false.json").to_str().unwrap(),
            "run",
            "--dry-run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ci_false), 6);
}

#[test]
fn json_usage_errors_match_clap_and_help_version_stay_plain_text() {
    for flag in ["--help", "--version"] {
        let out = bin().args(["--json", flag]).output().unwrap();
        assert_eq!(exit_status_code(&out), 0, "flag={flag}");
        assert!(serde_json::from_slice::<Value>(&out.stdout).is_err());
    }

    for (args, expected_cmd) in [
        (vec!["--json"], "secondchair"),
        (vec!["run", "--base", "--json"], "run"),
        (vec!["--config", "--json", "status"], "status"),
        (vec!["--base", "--json", "run"], "run"),
        (vec!["dispatch", "run", "--json"], "dispatch"),
        (vec!["sync", "run", "--json"], "sync"),
        (vec!["unknown-cmd", "run", "--json"], "secondchair"),
        (vec!["--json", "-q", "run", "-v"], "run"),
    ] {
        let out = bin().args(&args).output().unwrap();
        assert_eq!(exit_status_code(&out), 2, "args={args:?}");
        let env = parse_envelope(&out);
        assert_eq!(env["command"], expected_cmd, "args={args:?}");
        assert_eq!(env["ok"], false);
        assert_eq!(env["error"]["code"], "usage_error");
    }

    // `--` after a value-taking flag terminates option scanning; `--json` after `--` is not JSON mode.
    let after_dd = bin().args(["--config", "--", "--json"]).output().unwrap();
    assert_eq!(exit_status_code(&after_dd), 2);
    assert!(after_dd.stdout.is_empty());
}

#[test]
fn exclusive_ci_writer_guard_blocks_local_remote_writes_and_allows_dry_run_or_ci() {
    let blocked_cases: [(&[&str], &str, &str); 4] = [
        (
            &["--json", "dispatch", "--repo", "acme/repo", "--pr", "12"],
            "dispatch",
            "gh workflow run secondchair.yml -R acme/repo -f mode=dispatch -f pr=12",
        ),
        (
            &[
                "--json",
                "reconcile",
                "--repo",
                "acme/repo",
                "--all-pending",
            ],
            "reconcile",
            "gh workflow run secondchair.yml -R acme/repo -f mode=reconcile-all",
        ),
        (
            &["--json", "reset", "--repo", "acme/repo"],
            "reset",
            "gh workflow run secondchair.yml -R acme/repo -f mode=reset",
        ),
        (
            &[
                "--json",
                "reset",
                "--repo",
                "acme/repo",
                "--provider",
                "coderabbit",
                "--clear-pending",
            ],
            "reset",
            "gh workflow run secondchair.yml -R acme/repo -f mode=reset -f provider=coderabbit -f clear_pending=true",
        ),
    ];

    for (args, expected_cmd, expected_mode) in blocked_cases {
        // Outside CI (unset or `false`) -> RemoteWriteRequiresCi (exit 2).
        for ci_val in [None, Some("false")] {
            let mut cmd = bin();
            cmd.env_remove("GITHUB_ACTIONS");
            if let Some(val) = ci_val {
                cmd.env("GITHUB_ACTIONS", val);
            }
            let out = cmd.args(args).output().unwrap();
            assert_eq!(
                exit_status_code(&out),
                i32::from(exit_code::USAGE_OR_VALIDATION),
                "args={args:?}, ci={ci_val:?}"
            );
            let env = parse_envelope(&out);
            assert_eq!(env["command"], expected_cmd);
            assert_eq!(env["ok"], false);
            assert_eq!(env["error"]["code"], "validation_error");
            assert_eq!(env["error"]["retryable"], false);
            if expected_cmd == "reset" {
                assert!(
                    env["error"].get("remediation").is_none(),
                    "reset must never emit remediation: {env}"
                );
            } else {
                assert_eq!(
                    env["error"]["remediation"]["action"],
                    "run_workflow_dispatch"
                );
                assert_eq!(env["error"]["remediation"]["command"], expected_mode);
            }
            let msg = env["error"]["message"].as_str().unwrap();
            assert!(msg.contains("GITHUB_ACTIONS=true"), "msg={msg}");
            assert!(msg.contains(expected_mode), "msg={msg}");
        }

        // Inside CI (`GITHUB_ACTIONS=true`) -> guard passes (reaches config or auth check).
        let ci_dir = tempdir().unwrap();
        let ci_out = bin()
            .current_dir(ci_dir.path())
            .env("GITHUB_ACTIONS", "true")
            .args(args)
            .output()
            .unwrap();
        let env = parse_envelope(&ci_out);
        if expected_cmd == "reset" {
            assert_eq!(
                exit_status_code(&ci_out),
                i32::from(exit_code::AUTH),
                "expected auth failure in CI without token for {args:?}"
            );
            assert_eq!(env["error"]["code"], "auth_error");
        } else {
            assert_eq!(
                exit_status_code(&ci_out),
                i32::from(exit_code::USAGE_OR_VALIDATION),
                "expected config_error in CI without .secondchair.toml for {args:?}"
            );
            assert_eq!(env["error"]["code"], "config_error");
        }

        // Inside CI with `--state-backend file` -> rejected (exit 2).
        let bad_backend = bin()
            .env("GITHUB_ACTIONS", "true")
            .arg("--state-backend")
            .arg("file")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            exit_status_code(&bad_backend),
            i32::from(exit_code::USAGE_OR_VALIDATION),
            "expected file backend rejection for {args:?}"
        );
    }

    // `--dry-run` on `dispatch` and `reconcile` bypasses the guard outside CI (fails on missing token once config exists).
    let repo_dir = tempdir().unwrap();
    fs::write(
        repo_dir.path().join(".secondchair.toml"),
        "schema_version = 1\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    for args in [
        &[
            "--json",
            "dispatch",
            "--repo",
            "acme/repo",
            "--pr",
            "12",
            "--dry-run",
        ][..],
        &[
            "--json",
            "reconcile",
            "--repo",
            "acme/repo",
            "--pr",
            "12",
            "--dry-run",
        ][..],
    ] {
        let out = bin()
            .current_dir(repo_dir.path())
            .env_remove("GITHUB_ACTIONS")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            exit_status_code(&out),
            i32::from(exit_code::AUTH),
            "expected --dry-run guard bypass reaching auth check for {args:?}"
        );
        let env = parse_envelope(&out);
        assert_eq!(env["error"]["code"], "auth_error");
    }

    // `status --repo` rejects `--state-backend file` (exit 2).
    let bad_status_backend = bin()
        .args([
            "--json",
            "--state-backend",
            "file",
            "status",
            "--repo",
            "acme/repo",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&bad_status_backend), 2);
    assert_eq!(
        parse_envelope(&bad_status_backend)["error"]["code"],
        "validation_error"
    );

    // Mixing local `--bucket` with remote `--repo` fails usage validation (exit 2).
    let conflict = bin()
        .env("GITHUB_ACTIONS", "true")
        .args(["--json", "reset", "--repo", "acme/repo", "--bucket", "cr"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&conflict),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
}

#[cfg(unix)]
#[test]
fn symlinks_direct_origin_head_flag_symref_and_head_sha_behave_as_specified() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let scripts = dir.path().join("bin");
    fs::create_dir(&scripts).unwrap();

    let echo = write_script(&scripts, "echo-args", "printf '%s|%s' \"$1\" \"$2\"");
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"p\"]\n[profiles.p]\nkind = \"command\"\nbucket = \"b\"\nargv = [{}, \"{{base}}\", \"{{head_sha}}\"]\n",
            toml_path(&echo)
        ),
    )
    .unwrap();

    // Symlinked `.secondchair.toml` -> exit 2 on `run`, `status`, and `reset`.
    let target_cfg = dir.path().join("target.toml");
    fs::write(&target_cfg, "schema_version = 1\n").unwrap();
    let link_cfg = dir.path().join("link-repo.toml");
    symlink(&target_cfg, &link_cfg).unwrap();
    let state_file = dir.path().join("state.json");
    for sub in ["run", "status", "reset"] {
        let mut cmd = bin();
        cmd.current_dir(dir.path()).args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--config",
            link_cfg.to_str().unwrap(),
            sub,
        ]);
        if sub == "run" {
            cmd.args(["--base", "main"]);
        }
        let out = cmd.output().unwrap();
        assert_eq!(exit_status_code(&out), 2, "sub={sub}");
        assert_eq!(parse_envelope(&out)["error"]["code"], "config_error");
    }

    // Symlinked `--state-file` -> exit 1.
    let target_state = dir.path().join("target-state.json");
    fs::write(
        &target_state,
        LocalState::empty(Utc::now()).to_json_bytes().unwrap(),
    )
    .unwrap();
    let link_state = dir.path().join("link-state.json");
    symlink(&target_state, &link_state).unwrap();
    let sym_state = bin()
        .args([
            "--json",
            "--state-file",
            link_state.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&sym_state), 1);

    // Detached/direct `refs/remotes/origin/HEAD` resolves to `origin/HEAD` and populates `{head_sha}`.
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    let sha = init_git_repo(&repo, "develop");
    common::run_git(&repo, &["update-ref", "refs/remotes/origin/HEAD", &sha]);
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
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&out), 0);
    assert_eq!(
        parse_envelope(&out)["data"]["stdout"],
        format!("origin/HEAD|{sha}")
    );

    // Flag-like symbolic target (`-weird`) falls back to literal `origin/HEAD` when valid.
    common::run_git(&repo, &["update-ref", "refs/heads/-weird", &sha]);
    common::run_git(
        &repo,
        &[
            "symbolic-ref",
            "refs/remotes/origin/HEAD",
            "refs/heads/-weird",
        ],
    );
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
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&out), 0);
    assert_eq!(
        parse_envelope(&out)["data"]["stdout"],
        format!("origin/HEAD|{sha}")
    );
}

#[cfg(unix)]
#[test]
fn sigint_exits_130_and_kills_grandchild_and_sigterm_while_locked_does_not_hang_or_mutate() {
    use std::fs::OpenOptions;
    use std::io::{BufRead as _, BufReader};

    let dir = tempdir().unwrap();
    let scripts = dir.path().join("bin");
    fs::create_dir(&scripts).unwrap();
    let pid_file = dir.path().join("gc.pid");
    let pid_tmp = dir.path().join("gc.pid.tmp");
    let sleeper = write_script(
        &scripts,
        "sleep-gc",
        &format!(
            "sleep 30 &\necho $! > {}\nmv {} {}\nwait",
            sh_quote(&pid_tmp),
            sh_quote(&pid_tmp),
            sh_quote(&pid_file)
        ),
    );
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"slow\"]\n[profiles.slow]\nkind = \"command\"\nbucket = \"b-slow\"\ntimeout_seconds = 60\nargv = [{}]\n",
            toml_path(&sleeper)
        ),
    )
    .unwrap();
    let state_file = dir.path().join("state.json");

    // 1. SIGINT exits 130 and kills grandchild process group.
    let child = bin()
        .current_dir(dir.path())
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let gc_pid: i32 = loop {
        if let Ok(text) = fs::read_to_string(&pid_file)
            && let Ok(pid) = text.trim().parse::<i32>()
            && pid > 0
        {
            break pid;
        }
        assert!(Instant::now() < deadline, "timed out waiting for gc pid");
        thread::sleep(Duration::from_millis(20));
    };
    let cli_pid = rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap()).unwrap();
    rustix::process::kill_process(cli_pid, rustix::process::Signal::INT).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(exit_status_code(&output), 130);
    assert_eq!(parse_envelope(&output)["error"]["exit_code"], 130);
    assert_pid_dead_eventually(gc_pid);

    // 2. SIGTERM while `<state>.lock` is exclusively held exits 143 promptly without waiting
    //    for unlock and does not create `<state>` or mutate state.
    let locked_state = dir.path().join("locked.json");
    let lock_path = secondchair::local::state::lock_path_for(&locked_state);
    let holder = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    holder.lock().unwrap();

    let mut locked_child = bin()
        .current_dir(dir.path())
        .args([
            "--json",
            "-v",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            locked_state.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr = locked_child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let start_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 || line.contains("starting local run") {
            break;
        }
        assert!(
            Instant::now() < start_deadline,
            "timed out waiting for child to start local run"
        );
    }
    // Give the blocking task a brief moment to block inside `flock`.
    thread::sleep(Duration::from_millis(50));

    let locked_pid =
        rustix::process::Pid::from_raw(i32::try_from(locked_child.id()).unwrap()).unwrap();
    rustix::process::kill_process(locked_pid, rustix::process::Signal::TERM).unwrap();

    let exit_deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = locked_child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < exit_deadline,
            "secondchair hung on SIGTERM while blocked on state lock"
        );
        thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(143));

    holder.unlock().unwrap();
    assert!(
        !locked_state.exists(),
        "interrupted run must not write locked state file"
    );
    let mut stdout_bytes = Vec::new();
    std::io::Read::read_to_end(&mut locked_child.stdout.take().unwrap(), &mut stdout_bytes)
        .unwrap();
    let env = parse_envelope(&Output {
        status,
        stdout: stdout_bytes,
        stderr: Vec::new(),
    });
    assert_eq!(env["ok"], false);
    assert_eq!(env["error"]["code"], "interrupted");
    assert_eq!(env["error"]["exit_code"], 143);
}

#[test]
fn init_binary_writes_valid_config_workflow_warnings_and_refuses_overwrite_or_symlinks() {
    // 1. Pre-existing unmanaged vendor configs cause `init` without `--force` to exit 3
    //    before writing `.secondchair.toml` or `.github/`, leaving existing files intact.
    let existing_dir = tempdir().unwrap();
    let old_cr = "reviews:\n  auto_review:\n    enabled: true\n";
    let old_gr = r#"{"autoReview": ["open"]}"#;
    fs::write(existing_dir.path().join(".coderabbit.yaml"), old_cr).unwrap();
    fs::create_dir(existing_dir.path().join(".greptile")).unwrap();
    fs::write(existing_dir.path().join(".greptile/config.json"), old_gr).unwrap();

    let refused = bin()
        .current_dir(existing_dir.path())
        .args(["--json", "init"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&refused),
        i32::from(exit_code::OVERWRITE_OR_SYMLINK)
    );
    let refused_env = parse_envelope(&refused);
    assert_eq!(refused_env["ok"], false);
    assert_eq!(refused_env["error"]["code"], "overwrite_refused");
    assert!(!existing_dir.path().join(".secondchair.toml").exists());
    assert!(!existing_dir.path().join(".github").exists());
    assert!(!existing_dir.path().join(".secondchair").exists());
    assert_eq!(
        fs::read_to_string(existing_dir.path().join(".coderabbit.yaml")).unwrap(),
        old_cr
    );
    assert_eq!(
        fs::read_to_string(existing_dir.path().join(".greptile/config.json")).unwrap(),
        old_gr
    );

    // 2. `init --force` replaces the unmanaged vendor configs with compiled `auto_review: false`
    //    / `autoReview: []` configs, clearing active auto-review warnings while keeping the pin reminder.
    let forced = bin()
        .current_dir(existing_dir.path())
        .args(["--json", "init", "--force"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&forced), 0);
    let forced_env = parse_envelope(&forced);
    assert_eq!(forced_env["command"], "init");
    assert_eq!(forced_env["ok"], true);
    assert_eq!(forced_env["data"]["overwrote"], true);
    assert_eq!(forced_env["data"]["sync"]["enabled"], true);
    assert_eq!(forced_env["data"]["findings"], serde_json::json!([]));
    let forced_warnings = forced_env["warnings"].as_array().unwrap();
    assert!(
        !forced_warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("auto_review.enabled: false"))
    );
    assert!(
        !forced_warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("\"autoReview\": []"))
    );
    assert!(
        forced_warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("actions/checkout@v6"))
    );
    let check_after_init = bin()
        .current_dir(existing_dir.path())
        .args(["sync", "--check"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&check_after_init), 0);

    // 3. Clean `init` writes config, workflow, compiled vendor configs, and `.secondchair/sync.lock`.
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("greptile.json"), "{}").unwrap();
    let out = bin()
        .current_dir(dir.path())
        .args(["--json", "init"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&out), 0);
    let env = parse_envelope(&out);
    assert_eq!(env["command"], "init");
    assert_eq!(env["ok"], true);
    assert_eq!(
        env["data"]["files_written"],
        serde_json::json!([
            ".secondchair.toml",
            ".github/workflows/secondchair.yml",
            ".coderabbit.yaml",
            ".greptile/config.json",
            ".secondchair/sync.lock",
        ])
    );
    // Legacy `greptile.json` warning is emitted exactly once (deduplicated between `sync` and `detect`).
    let warnings = env["warnings"].as_array().unwrap();
    let legacy_count = warnings
        .iter()
        .filter(|w| w.as_str().unwrap().contains("greptile.json"))
        .count();
    assert_eq!(legacy_count, 1, "warnings={warnings:?}");
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap().contains("actions/checkout@v6"))
    );

    let cfg_text = fs::read_to_string(dir.path().join(".secondchair.toml")).unwrap();
    assert!(secondchair::config::RepoConfig::from_toml_str(&cfg_text).is_ok());
    let wf_text = fs::read_to_string(dir.path().join(".github/workflows/secondchair.yml")).unwrap();
    assert!(wf_text.contains("vars.SECONDCHAIR_STATE"));
    assert!(wf_text.contains("queue: max"));

    // Second init without --force exits 3 (`overwrite_refused`).
    let dup = bin()
        .current_dir(dir.path())
        .args(["--json", "init"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&dup),
        i32::from(exit_code::OVERWRITE_OR_SYMLINK)
    );
    let dup_env = parse_envelope(&dup);
    assert_eq!(dup_env["ok"], false);
    assert_eq!(dup_env["error"]["code"], "overwrite_refused");

    // 4. With `sync.enabled = false`, `init --config` skips `sync` and still surfaces
    //    native auto-review warnings (suppressed on stderr by `-q`).
    let nosync_dir = tempdir().unwrap();
    fs::write(nosync_dir.path().join(".coderabbit.yaml"), old_cr).unwrap();
    fs::create_dir(nosync_dir.path().join(".greptile")).unwrap();
    fs::write(nosync_dir.path().join(".greptile/config.json"), old_gr).unwrap();
    fs::write(
        nosync_dir.path().join(".secondchair.toml"),
        "schema_version = 1\n[sync]\nenabled = false\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n[[providers]]\nname = \"gr\"\nkind = \"greptile\"\n",
    )
    .unwrap();
    let human = bin()
        .current_dir(nosync_dir.path())
        .args(["--config", ".secondchair.toml", "init"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&human), 0);
    assert!(!nosync_dir.path().join(".secondchair").exists());
    let stderr_str = String::from_utf8_lossy(&human.stderr);
    assert!(stderr_str.contains("reviews.auto_review.enabled: false"));
    assert!(stderr_str.contains("\"autoReview\": []"));
    assert_eq!(
        fs::read_to_string(nosync_dir.path().join(".coderabbit.yaml")).unwrap(),
        old_cr
    );
    let quiet = bin()
        .current_dir(nosync_dir.path())
        .args(["-q", "--config", ".secondchair.toml", "init", "--force"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&quiet), 0);
    assert!(quiet.stderr.is_empty());

    // 5. Symlinked `.secondchair.toml` and symlinked `.coderabbit.yaml` are refused with exit 3
    //    even with `--force`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let victim = outside.path().join("victim.toml");
        fs::write(&victim, "keep-me").unwrap();
        symlink(&victim, sym_dir.path().join(".secondchair.toml")).unwrap();

        let sym_out = bin()
            .current_dir(sym_dir.path())
            .args(["--json", "init", "--force"])
            .output()
            .unwrap();
        assert_eq!(
            exit_status_code(&sym_out),
            i32::from(exit_code::OVERWRITE_OR_SYMLINK)
        );
        assert_eq!(parse_envelope(&sym_out)["error"]["code"], "symlink_refused");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-me");

        let sym_vendor_dir = tempdir().unwrap();
        symlink(&victim, sym_vendor_dir.path().join(".coderabbit.yaml")).unwrap();
        let sym_vendor_out = bin()
            .current_dir(sym_vendor_dir.path())
            .args(["--json", "init", "--force"])
            .output()
            .unwrap();
        assert_eq!(
            exit_status_code(&sym_vendor_out),
            i32::from(exit_code::OVERWRITE_OR_SYMLINK)
        );
        assert_eq!(
            parse_envelope(&sym_vendor_out)["error"]["code"],
            "symlink_refused"
        );
        assert!(!sym_vendor_dir.path().join(".secondchair.toml").exists());
        assert!(!sym_vendor_dir.path().join(".github").exists());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep-me");
    }
}

#[test]
fn init_config_preserves_custom_repo_config_and_cli_rejects_positional_providers_and_untrusted_origin()
 {
    let dir = tempdir().unwrap();
    let custom_cfg = r#"
schema_version = 1

[state]
variable_name = "CUSTOM_STATE"

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
bot_login = "custom-cr[bot]"
app_slug = "custom-cr"
"#;
    let cfg_path = dir.path().join(".secondchair.toml");
    fs::write(&cfg_path, custom_cfg).unwrap();

    // --config with --no-workflow fails with exit 2.
    let bad_combo = bin()
        .current_dir(dir.path())
        .args([
            "--json",
            "--config",
            ".secondchair.toml",
            "init",
            "--no-workflow",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&bad_combo),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    assert_eq!(
        parse_envelope(&bad_combo)["error"]["code"],
        "validation_error"
    );

    // --config with --force preserves custom config and updates workflow from it.
    let ok = bin()
        .current_dir(dir.path())
        .args(["--json", "--config", ".secondchair.toml", "init", "--force"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ok), 0);
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), custom_cfg);
    let wf = fs::read_to_string(dir.path().join(".github/workflows/secondchair.yml")).unwrap();
    assert!(wf.contains("vars.CUSTOM_STATE"));
    assert!(wf.contains("custom-cr[bot]"));
    assert!(!wf.contains("GREPTILE_API_KEY"));

    // Positional provider arrays are rejected with exit 2 before authentication.
    let pos_dir = tempdir().unwrap();
    fs::write(
        pos_dir.path().join(".secondchair.toml"),
        "schema_version = 1\nproviders = [[\"coderabbit\", \"cr\"]]\n",
    )
    .unwrap();
    let pos_out = bin()
        .current_dir(pos_dir.path())
        .env_remove("SECONDCHAIR_GITHUB_TOKEN")
        .args(["--json", "status", "--repo", "acme/repo"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&pos_out),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    assert_eq!(parse_envelope(&pos_out)["ok"], false);

    // Untrusted github_api_base_url fails with exit 2 before requiring any token.
    let untrusted_dir = tempdir().unwrap();
    fs::write(
        untrusted_dir.path().join(".secondchair.toml"),
        "schema_version = 1\n[routing]\ngithub_api_base_url = \"https://attacker.example\"\n",
    )
    .unwrap();
    let untrusted_out = bin()
        .current_dir(untrusted_dir.path())
        .env_remove("SECONDCHAIR_GITHUB_TOKEN")
        .args(["--json", "status", "--repo", "acme/repo"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&untrusted_out),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    let untrusted_env = parse_envelope(&untrusted_out);
    assert_eq!(untrusted_env["error"]["code"], "validation_error");
    assert!(!String::from_utf8_lossy(&untrusted_out.stdout).contains("attacker.example"));
}

#[test]
fn sync_binary_covers_apply_check_dry_run_force_backup_prune_disabled_and_user_config() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join(".secondchair.toml");
    let cfg_v1 = r#"
schema_version = 1

[local]
profiles = ["claude"]

[review]
language = "en-US"
verbosity = "balanced"
ignore = ["!*.lock", "dist/**"]

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
"#;
    fs::write(&cfg_path, cfg_v1).unwrap();

    // Missing default user config (no HOME/XDG_CONFIG_HOME) succeeds even with `[local].profiles`.
    let pre_check = bin()
        .current_dir(dir.path())
        .args(["--json", "sync", "--check"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&pre_check),
        i32::from(exit_code::SYNC_DRIFT)
    );
    let pre_env = parse_envelope(&pre_check);
    assert_eq!(pre_env["command"], "sync");
    assert_eq!(pre_env["ok"], false);
    assert_eq!(pre_env["error"]["code"], "drift_detected");
    assert!(!dir.path().join(".secondchair").exists());
    assert!(!dir.path().join(".greptile").exists());

    // `--dry-run` emits unified diffs on stdout with zero writes (both locally and in CI).
    let dry = bin()
        .current_dir(dir.path())
        .env("GITHUB_ACTIONS", "true")
        .args(["sync", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&dry), 0);
    let dry_stdout = String::from_utf8(dry.stdout).unwrap();
    assert!(dry_stdout.contains("--- /dev/null\n+++ b/.coderabbit.yaml\n"));
    assert!(dry_stdout.contains("--- /dev/null\n+++ b/.greptile/config.json\n"));
    assert!(!dir.path().join(".coderabbit.yaml").exists());
    assert!(!dir.path().join(".secondchair").exists());

    let dry_json = bin()
        .current_dir(dir.path())
        .args(["--json", "sync", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&dry_json), 0);
    let dry_env = parse_envelope(&dry_json);
    assert_eq!(dry_env["data"]["enabled"], true);
    assert_eq!(dry_env["data"]["dry_run"], true);
    assert_eq!(dry_env["data"]["diffs"].as_array().unwrap().len(), 2);
    assert_eq!(dry_env["data"]["diffs"][0]["status"], "create");

    // Clean write with `--json` populates `SyncReport` and `warnings`.
    let applied = bin()
        .current_dir(dir.path())
        .args(["--json", "sync"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&applied), 0);
    let app_env = parse_envelope(&applied);
    assert_eq!(app_env["ok"], true);
    assert_eq!(app_env["data"]["enabled"], true);
    assert_eq!(
        app_env["data"]["written"],
        serde_json::json!([".coderabbit.yaml", ".greptile/config.json"])
    );
    assert!(
        app_env["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("review.ignore[0]"))
    );
    assert!(!dir.path().join("REVIEW.md").exists());

    // `--check` exits 0 when clean (works in CI too).
    let ok_check = bin()
        .current_dir(dir.path())
        .env("GITHUB_ACTIONS", "true")
        .args(["--json", "sync", "--check"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ok_check), 0);
    let ok_env = parse_envelope(&ok_check);
    assert_eq!(ok_env["data"]["enabled"], true);
    assert_eq!(ok_env["data"]["clean"], true);

    // `--dry-run` when clean reports no changes.
    let clean_dry = bin()
        .current_dir(dir.path())
        .args(["sync", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&clean_dry), 0);
    assert!(String::from_utf8_lossy(&clean_dry.stdout).contains("no changes"));

    // Editing `.secondchair.toml` causes `--check` exit 4 and `--dry-run` update diff (0 writes).
    let cfg_v2 = cfg_v1.replace("balanced", "thorough");
    fs::write(&cfg_path, &cfg_v2).unwrap();
    let upd_dry = bin()
        .current_dir(dir.path())
        .args(["sync", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&upd_dry), 0);
    let upd_diff = String::from_utf8(upd_dry.stdout).unwrap();
    assert!(upd_diff.contains("--- a/.coderabbit.yaml\n+++ b/.coderabbit.yaml\n"));
    assert!(upd_diff.contains("-  profile: chill\n+  profile: assertive\n"));
    assert!(
        fs::read_to_string(dir.path().join(".coderabbit.yaml"))
            .unwrap()
            .contains("profile: chill")
    );
    let drift_check = bin()
        .current_dir(dir.path())
        .args(["sync", "--check"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&drift_check),
        i32::from(exit_code::SYNC_DRIFT)
    );
    assert_eq!(
        exit_status_code(
            &bin()
                .current_dir(dir.path())
                .args(["sync"])
                .output()
                .unwrap()
        ),
        0
    );

    // Hand-edit `.coderabbit.yaml` -> `--check` and `sync` exit 3; `--force --backup` succeeds.
    fs::write(dir.path().join(".coderabbit.yaml"), "# hand edited\n").unwrap();
    assert_eq!(
        exit_status_code(
            &bin()
                .current_dir(dir.path())
                .args(["sync", "--check"])
                .output()
                .unwrap()
        ),
        i32::from(exit_code::OVERWRITE_OR_SYMLINK)
    );
    let refuse_sync = bin()
        .current_dir(dir.path())
        .args(["--json", "sync"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&refuse_sync),
        i32::from(exit_code::OVERWRITE_OR_SYMLINK)
    );
    assert_eq!(
        parse_envelope(&refuse_sync)["error"]["code"],
        "overwrite_refused"
    );

    let forced = bin()
        .current_dir(dir.path())
        .args(["--json", "sync", "--force", "--backup"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&forced), 0);
    let forced_env = parse_envelope(&forced);
    let backups = forced_env["data"]["backups"].as_array().unwrap();
    assert_eq!(backups.len(), 1);
    let bak_name = backups[0].as_str().unwrap();
    assert!(bak_name.starts_with(".coderabbit.yaml.bak."));
    assert_eq!(
        fs::read_to_string(dir.path().join(bak_name)).unwrap(),
        "# hand edited\n"
    );

    // Disabling Greptile keeps `.greptile/config.json` without `--prune`, then removes it with `--prune`.
    let cfg_v3 = cfg_v2.replace(
        "kind = \"greptile\"\nenabled = true",
        "kind = \"greptile\"\nenabled = false",
    );
    fs::write(&cfg_path, &cfg_v3).unwrap();

    // `sync --check` exits 0, lists the obsolete target in `obsolete_kept`, and emits a warning.
    let obs_check_json = bin()
        .current_dir(dir.path())
        .args(["--json", "sync", "--check"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&obs_check_json), 0);
    let obs_env = parse_envelope(&obs_check_json);
    assert_eq!(obs_env["ok"], true);
    assert_eq!(obs_env["data"]["enabled"], true);
    assert_eq!(obs_env["data"]["clean"], true);
    assert_eq!(
        obs_env["data"]["obsolete_kept"],
        serde_json::json!([".greptile/config.json"])
    );
    assert!(
        obs_env["data"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains(".greptile/config.json"))
    );
    assert!(
        obs_env["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains(".greptile/config.json"))
    );

    let obs_check_human = bin()
        .current_dir(dir.path())
        .args(["sync", "--check"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&obs_check_human), 0);
    assert!(
        String::from_utf8_lossy(&obs_check_human.stdout)
            .contains("obsolete kept: .greptile/config.json")
    );
    assert!(String::from_utf8_lossy(&obs_check_human.stderr).contains(".greptile/config.json"));

    // `sync --check --fail-on-obsolete` exits 4 with zero writes.
    let lock_before = fs::read_to_string(dir.path().join(".secondchair/sync.lock")).unwrap();
    let fail_obs = bin()
        .current_dir(dir.path())
        .args(["--json", "sync", "--check", "--fail-on-obsolete"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&fail_obs),
        i32::from(exit_code::SYNC_DRIFT)
    );
    let fail_obs_env = parse_envelope(&fail_obs);
    assert_eq!(fail_obs_env["error"]["code"], "drift_detected");
    assert_eq!(fail_obs_env["error"]["retryable"], false);
    assert_eq!(
        fail_obs_env["error"]["remediation"]["action"],
        "preview_sync"
    );
    assert_eq!(
        fail_obs_env["error"]["remediation"]["command"],
        "secondchair sync --dry-run --json"
    );
    // Execute the exact suggested remediation command read-only and verify obsolete_kept surfaces without --prune.
    let dry_rem = bin()
        .current_dir(dir.path())
        .args(["sync", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&dry_rem), 0);
    let dry_rem_env = parse_envelope(&dry_rem);
    assert_eq!(
        dry_rem_env["data"]["obsolete_kept"],
        serde_json::json!([".greptile/config.json"])
    );
    assert!(dir.path().join(".greptile/config.json").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join(".secondchair/sync.lock")).unwrap(),
        lock_before
    );

    // Hand-edited obsolete target returns exit 3 precedence even with `--fail-on-obsolete`.
    let gr_path = dir.path().join(".greptile/config.json");
    let orig_gr = fs::read_to_string(&gr_path).unwrap();
    fs::write(&gr_path, "{\"hand\": true}\n").unwrap();
    let edited_obs = bin()
        .current_dir(dir.path())
        .args(["--json", "sync", "--check", "--fail-on-obsolete"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&edited_obs),
        i32::from(exit_code::OVERWRITE_OR_SYMLINK)
    );
    assert_eq!(
        parse_envelope(&edited_obs)["error"]["code"],
        "overwrite_refused"
    );
    fs::write(&gr_path, orig_gr).unwrap();

    let keep = bin()
        .current_dir(dir.path())
        .args(["--json", "sync"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&keep), 0);
    assert_eq!(
        parse_envelope(&keep)["data"]["obsolete_kept"],
        serde_json::json!([".greptile/config.json"])
    );
    assert!(dir.path().join(".greptile/config.json").exists());

    let prune_dry = bin()
        .current_dir(dir.path())
        .args(["sync", "--dry-run", "--prune"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&prune_dry), 0);
    assert!(
        String::from_utf8_lossy(&prune_dry.stdout)
            .contains("--- a/.greptile/config.json\n+++ /dev/null\n")
    );
    assert!(dir.path().join(".greptile/config.json").exists());

    let pruned = bin()
        .current_dir(dir.path())
        .args(["--json", "sync", "--prune"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&pruned), 0);
    assert_eq!(
        parse_envelope(&pruned)["data"]["pruned"],
        serde_json::json!([".greptile/config.json"])
    );
    assert!(!dir.path().join(".greptile/config.json").exists());

    // Explicit `--user-config` missing -> exit 2; present with Claude profile -> emits `REVIEW.md`
    // without leaking any `UserConfig` secret sentinel.
    let missing_uc = bin()
        .current_dir(dir.path())
        .args([
            "--json",
            "--user-config",
            "does-not-exist.toml",
            "sync",
            "--check",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&missing_uc),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    assert_eq!(parse_envelope(&missing_uc)["error"]["code"], "config_error");

    let user_dir = tempdir().unwrap();
    let user_cfg_path = user_dir.path().join("config.toml");
    let user_sentinel = "sk-user-secret-never-leak-321";
    fs::write(
        &user_cfg_path,
        format!(
            "schema_version = 1\ndefault_order = [\"claude\"]\n[profiles.claude]\nkind = \"command\"\nbucket = \"claude\"\nargv = [\"claude\", \"-p\", \"--token\", \"{user_sentinel}\"]\n"
        ),
    )
    .unwrap();
    fs::write(dir.path().join("CLAUDE.md"), "Keep CLAUDE.md\n").unwrap();
    let with_uc = bin()
        .current_dir(dir.path())
        .args([
            "--json",
            "--user-config",
            user_cfg_path.to_str().unwrap(),
            "sync",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&with_uc), 0);
    assert!(dir.path().join("REVIEW.md").exists());
    assert_eq!(
        fs::read_to_string(dir.path().join("CLAUDE.md")).unwrap(),
        "Keep CLAUDE.md\n"
    );
    assert!(!String::from_utf8_lossy(&with_uc.stdout).contains(user_sentinel));
    assert!(!String::from_utf8_lossy(&with_uc.stderr).contains(user_sentinel));
    assert!(
        !fs::read_to_string(dir.path().join("REVIEW.md"))
            .unwrap()
            .contains(user_sentinel)
    );

    // `init` with a trusted user config containing Claude also emits `REVIEW.md` and leaves `CLAUDE.md`.
    let init_uc_dir = tempdir().unwrap();
    fs::write(init_uc_dir.path().join("CLAUDE.md"), "Keep CLAUDE.md\n").unwrap();
    let init_uc = bin()
        .current_dir(init_uc_dir.path())
        .args([
            "--json",
            "--user-config",
            user_cfg_path.to_str().unwrap(),
            "init",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&init_uc), 0);
    assert!(init_uc_dir.path().join("REVIEW.md").exists());
    assert_eq!(
        fs::read_to_string(init_uc_dir.path().join("CLAUDE.md")).unwrap(),
        "Keep CLAUDE.md\n"
    );

    // `init --config` pointing directly at a planned sync target fails with exit 2 before writing.
    let conflict_dir = tempdir().unwrap();
    let conflict_cfg = conflict_dir.path().join("REVIEW.md");
    let conflict_body = "schema_version = 1\n[sync]\nclaude_review_md = \"always\"\n";
    fs::write(&conflict_cfg, conflict_body).unwrap();
    let conflict_out = bin()
        .current_dir(conflict_dir.path())
        .args(["--json", "--config", "REVIEW.md", "init", "--force"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&conflict_out),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    assert_eq!(
        parse_envelope(&conflict_out)["error"]["code"],
        "validation_error"
    );
    assert!(!conflict_dir.path().join(".github").exists());
    assert_eq!(fs::read_to_string(&conflict_cfg).unwrap(), conflict_body);

    // `sync --config` targeting a planned sync output also exits 2 before clobbering it.
    let sync_conflict = bin()
        .current_dir(conflict_dir.path())
        .args(["--json", "--config", "REVIEW.md", "sync", "--force"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&sync_conflict),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    assert_eq!(
        parse_envelope(&sync_conflict)["error"]["code"],
        "validation_error"
    );
    assert_eq!(fs::read_to_string(&conflict_cfg).unwrap(), conflict_body);

    // `sync.enabled = false` exits 0 for default, `--check`, and `--dry-run` with `"sync disabled"`,
    // even when an unrequested default user config is malformed.
    let bad_xdg = tempdir().unwrap();
    fs::create_dir_all(bad_xdg.path().join("secondchair")).unwrap();
    fs::write(
        bad_xdg.path().join("secondchair/config.toml"),
        "not = [valid",
    )
    .unwrap();
    let dis_dir = tempdir().unwrap();
    fs::write(
        dis_dir.path().join(".secondchair.toml"),
        "schema_version = 1\n[sync]\nenabled = false\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    for args in [
        vec!["sync"],
        vec!["sync", "--check"],
        vec!["sync", "--dry-run"],
    ] {
        let out = bin()
            .current_dir(dis_dir.path())
            .env("XDG_CONFIG_HOME", bad_xdg.path())
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(exit_status_code(&out), 0, "args={args:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("sync disabled"),
            "args={args:?}"
        );
        let mut json_args = vec!["--json"];
        json_args.extend(args);
        let jout = bin()
            .current_dir(dis_dir.path())
            .env("XDG_CONFIG_HOME", bad_xdg.path())
            .args(&json_args)
            .output()
            .unwrap();
        assert_eq!(exit_status_code(&jout), 0);
        assert_eq!(parse_envelope(&jout)["data"]["enabled"], false);
    }
    // `init` with `sync.enabled = false` also ignores a malformed unrequested default user config,
    // and checks `--config` + `--no-workflow` / existing `.secondchair.toml` before reading it.
    let init_dis = bin()
        .current_dir(dis_dir.path())
        .env("XDG_CONFIG_HOME", bad_xdg.path())
        .args(["--json", "--config", ".secondchair.toml", "init"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&init_dis), 0);
    assert!(
        dis_dir
            .path()
            .join(".github/workflows/secondchair.yml")
            .exists()
    );
    let init_nowf = bin()
        .current_dir(dis_dir.path())
        .env("XDG_CONFIG_HOME", bad_xdg.path())
        .args([
            "--json",
            "--config",
            ".secondchair.toml",
            "init",
            "--no-workflow",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&init_nowf), 2);
    assert_eq!(
        parse_envelope(&init_nowf)["error"]["code"],
        "validation_error"
    );
    let init_ow = bin()
        .current_dir(dis_dir.path())
        .env("XDG_CONFIG_HOME", bad_xdg.path())
        .args(["--json", "init"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&init_ow), 3);
    assert_eq!(
        parse_envelope(&init_ow)["error"]["code"],
        "overwrite_refused"
    );
    assert!(!dis_dir.path().join(".coderabbit.yaml").exists());
    assert!(!dis_dir.path().join(".secondchair").exists());

    // `tone_instructions > 250` exits 2 (`validation_error`) without leaking raw sentinel.
    let tone_dir = tempdir().unwrap();
    let tone_sentinel = "TONE_SECRET_999";
    let long_tone = format!("{tone_sentinel}{}", "z".repeat(251 - tone_sentinel.len()));
    fs::write(
        tone_dir.path().join(".secondchair.toml"),
        format!(
            "schema_version = 1\n[overrides.coderabbit.reviews]\ntone_instructions = \"{long_tone}\"\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n"
        ),
    )
    .unwrap();
    let tone_out = bin()
        .current_dir(tone_dir.path())
        .args(["--json", "sync"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&tone_out),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    let tone_env = parse_envelope(&tone_out);
    assert_eq!(tone_env["error"]["code"], "validation_error");
    assert!(!String::from_utf8_lossy(&tone_out.stdout).contains(tone_sentinel));
    assert!(!String::from_utf8_lossy(&tone_out.stderr).contains(tone_sentinel));

    // Unsupported `coderabbit_schema_version = 4` exits 2.
    let ver_dir = tempdir().unwrap();
    fs::write(
        ver_dir.path().join(".secondchair.toml"),
        "schema_version = 1\n[sync]\ncoderabbit_schema_version = 4\n",
    )
    .unwrap();
    let ver_out = bin()
        .current_dir(ver_dir.path())
        .args(["--json", "sync"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&ver_out),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );

    // `coderabbit_schema_version = 3` succeeds and emits schema v3 YAML.
    let v3_dir = tempdir().unwrap();
    fs::write(
        v3_dir.path().join(".secondchair.toml"),
        "schema_version = 1\n[sync]\ncoderabbit_schema_version = 3\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
    )
    .unwrap();
    let v3_out = bin()
        .current_dir(v3_dir.path())
        .args(["--json", "sync"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&v3_out), i32::from(exit_code::SUCCESS));
    let v3_yaml = fs::read_to_string(v3_dir.path().join(".coderabbit.yaml")).unwrap();
    assert!(v3_yaml.contains("schema.v3.json"));
    assert!(v3_yaml.contains("version: 3\n"));
    assert!(v3_yaml.contains("incremental_review: false\n"));

    // Symlinked `.secondchair.toml` exits 2; symlinked target exits 3 (even with `--force`/`--dry-run`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let outside = tempdir().unwrap();
        let real_cfg = outside.path().join("real.toml");
        fs::write(&real_cfg, "schema_version = 1\n").unwrap();
        let sym_cfg_dir = tempdir().unwrap();
        symlink(&real_cfg, sym_cfg_dir.path().join(".secondchair.toml")).unwrap();
        assert_eq!(
            exit_status_code(
                &bin()
                    .current_dir(sym_cfg_dir.path())
                    .args(["sync"])
                    .output()
                    .unwrap()
            ),
            i32::from(exit_code::USAGE_OR_VALIDATION)
        );

        let victim = outside.path().join("victim.yaml");
        fs::write(&victim, "keep\n").unwrap();
        let sym_tgt_dir = tempdir().unwrap();
        fs::write(
            sym_tgt_dir.path().join(".secondchair.toml"),
            "schema_version = 1\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n",
        )
        .unwrap();
        symlink(&victim, sym_tgt_dir.path().join(".coderabbit.yaml")).unwrap();
        for args in [vec!["sync", "--force"], vec!["sync", "--dry-run"]] {
            let out = bin()
                .current_dir(sym_tgt_dir.path())
                .args(&args)
                .output()
                .unwrap();
            assert_eq!(
                exit_status_code(&out),
                i32::from(exit_code::OVERWRITE_OR_SYMLINK),
                "args={args:?}"
            );
        }
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep\n");
    }
}

#[cfg(unix)]
#[test]
fn failed_attempts_surface_bounded_redacted_diagnostics_without_leaking_to_state_logs_or_rate_limited()
 {
    let dir = tempdir().unwrap();
    let work = dir.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let state_file = dir.path().join("local-state.json");

    let api_sentinel = "sk-api-key-sentinel-987654";
    let pass_sentinel = "pass-secret-sentinel-123456";
    let short_flag = "1";

    // 1. Failing child emitting multi-line diagnostics + secrets + short flag.
    let fail_script = write_script(
        dir.path(),
        "diag-fail.sh",
        "printf 'stdout-line-1\\nstdout-line-2 key=%s pass=%s flag=%s\\n' \"$DIAG_API_KEY\" \"$DIAG_PASS_SECRET\" \"$DIAG_SHORT_FLAG\"\n\
         printf 'stderr-line-1\\nstderr-line-2 key=%s pass=%s flag=%s\\n' \"$DIAG_API_KEY\" \"$DIAG_PASS_SECRET\" \"$DIAG_SHORT_FLAG\" >&2\n\
         exit 1",
    );
    // 2. Failing child writing > 10 MiB to stderr (upstream `read_capped` overflow).
    let big_script = write_script(
        dir.path(),
        "diag-big.sh",
        "head -c 10500000 /dev/zero | tr '\\0' 'A' >&2\n\
         printf '\\nTAIL_AFTER_CAP\\n' >&2\n\
         exit 1",
    );
    // 3. Hanging child printing ANSI + CR + NUL on stderr before timing out.
    let timeout_script = write_script(
        dir.path(),
        "diag-timeout.sh",
        "printf '\\033[31mtimeout-ansi-err\\033[0m\\r\\nwith-nul-\\000-byte key=%s\\n' \"$DIAG_API_KEY\" >&2\n\
         sleep 10",
    );
    // 4. Rate-limited child printing secret alongside matching stderr pattern.
    let rl_script = write_script(
        dir.path(),
        "diag-rl.sh",
        "printf 'Rate limit exceeded for key=%s pass=%s\\n' \"$DIAG_API_KEY\" \"$DIAG_PASS_SECRET\" >&2\n\
         exit 1",
    );

    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"schema_version = 1

[profiles.diag-fail]
kind = "command"
bucket = "b-diag-fail"
argv = [{fail_argv}]
api_key_env = "DIAG_API_KEY"
env_passthrough = ["DIAG_PASS_SECRET", "DIAG_SHORT_FLAG"]

[profiles.diag-big]
kind = "command"
bucket = "b-diag-big"
argv = [{big_argv}]

[profiles.diag-timeout]
kind = "command"
bucket = "b-diag-timeout"
argv = [{timeout_argv}]
api_key_env = "DIAG_API_KEY"
timeout_seconds = 1

[profiles.diag-rl]
kind = "command"
bucket = "b-diag-rl"
argv = [{rl_argv}]
api_key_env = "DIAG_API_KEY"
env_passthrough = ["DIAG_PASS_SECRET"]
rate_limit_patterns = ["rate limit exceeded"]
"#,
            fail_argv = toml_path(&fail_script),
            big_argv = toml_path(&big_script),
            timeout_argv = toml_path(&timeout_script),
            rl_argv = toml_path(&rl_script),
        ),
    )
    .unwrap();

    let repo_cfg = dir.path().join("repo.toml");
    fs::write(
        &repo_cfg,
        "schema_version = 1\n[local]\nprofiles = [\"diag-rl\", \"diag-fail\", \"diag-big\", \"diag-timeout\"]\n",
    )
    .unwrap();

    // JSON mode with RUST_LOG=trace to verify logs, stdout, and state file never leak secrets or snippet text.
    let json_out = bin()
        .current_dir(&work)
        .env("RUST_LOG", "trace")
        .env("DIAG_API_KEY", api_sentinel)
        .env("DIAG_PASS_SECRET", pass_sentinel)
        .env("DIAG_SHORT_FLAG", short_flag)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--config",
            repo_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&json_out),
        i32::from(exit_code::ALL_PROVIDERS_FAILED)
    );
    let env = parse_envelope(&json_out);
    assert_eq!(env["data"]["action"], "all_failed");
    let attempts = env["data"]["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 4);

    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let state_raw = fs::read_to_string(&state_file).unwrap();
    for (label, text) in [
        ("json stdout", json_stdout.as_ref()),
        ("json stderr logs", json_stderr.as_ref()),
        ("local-state.json", state_raw.as_str()),
    ] {
        assert!(
            !text.contains(api_sentinel),
            "api sentinel leaked in {label}"
        );
        assert!(
            !text.contains(pass_sentinel),
            "passthrough sentinel leaked in {label}"
        );
    }
    assert!(
        !json_stderr.contains("stderr-line-1"),
        "snippet leaked into tracing logs: {json_stderr}"
    );
    assert!(
        !state_raw.contains("stderr-line-1"),
        "snippet leaked into local-state.json: {state_raw}"
    );

    // Attempt 0: RateLimited stays silent with zero snippet fields.
    let rl_obj = attempts[0]["outcome"].as_object().unwrap();
    assert_eq!(rl_obj["status"], "rate_limited");
    assert!(!rl_obj.contains_key("stderr"));
    assert!(!rl_obj.contains_key("partial_stdout"));
    assert!(!rl_obj.contains_key("stderr_truncated"));
    assert!(!rl_obj.contains_key("partial_stdout_truncated"));

    // Attempt 1: FailedTransient preserves multi-line redacted snippets and short flag "1".
    let fail_obj = attempts[1]["outcome"].as_object().unwrap();
    assert_eq!(fail_obj["status"], "failed_transient");
    assert_eq!(fail_obj["has_partial_stdout"], true);
    let partial_stdout = fail_obj["partial_stdout"].as_str().unwrap();
    assert!(partial_stdout.contains("stdout-line-1\nstdout-line-2"));
    assert!(partial_stdout.contains("key=[REDACTED] pass=[REDACTED] flag=1"));
    let stderr_snippet = fail_obj["stderr"].as_str().unwrap();
    assert!(stderr_snippet.contains("stderr-line-1\nstderr-line-2"));
    assert!(stderr_snippet.contains("key=[REDACTED] pass=[REDACTED] flag=1"));
    assert!(!fail_obj.contains_key("stderr_truncated"));
    assert!(!fail_obj.contains_key("partial_stdout_truncated"));

    // Attempt 2: Upstream 10 MiB read_capped overflow keeps stderr_truncated = true
    // and reflects the retained 10 MiB prefix (not bytes past the cap).
    let big_obj = attempts[2]["outcome"].as_object().unwrap();
    assert_eq!(big_obj["status"], "failed_transient");
    assert_eq!(big_obj["has_partial_stdout"], false);
    assert_eq!(big_obj["stderr_truncated"], true);
    let big_stderr = big_obj["stderr"].as_str().unwrap();
    assert_eq!(big_stderr.len(), 4_096);
    assert!(big_stderr.chars().all(|c| c == 'A'));
    assert!(!big_stderr.contains("TAIL_AFTER_CAP"));

    // Attempt 3: TimedOut retains sanitized stderr without raw ESC/CR/NUL bytes.
    let timeout_obj = attempts[3]["outcome"].as_object().unwrap();
    assert_eq!(timeout_obj["status"], "failed_transient");
    assert_eq!(timeout_obj["reason"], "command timed out");
    let timeout_stderr = timeout_obj["stderr"].as_str().unwrap();
    assert!(timeout_stderr.contains("timeout-ansi-err\nwith-nul--byte key=[REDACTED]"));
    assert!(!timeout_stderr.contains('\x1b'));
    assert!(!timeout_stderr.contains('\r'));
    assert!(!timeout_stderr.contains('\0'));

    // Human mode prints snippets strictly on stderr with empty stdout and redacts secrets.
    let human_repo = dir.path().join("human-repo.toml");
    fs::write(
        &human_repo,
        "schema_version = 1\n[local]\nprofiles = [\"diag-fail\", \"diag-big\"]\n",
    )
    .unwrap();
    let human_out = bin()
        .current_dir(&work)
        .env("DIAG_API_KEY", api_sentinel)
        .env("DIAG_PASS_SECRET", pass_sentinel)
        .env("DIAG_SHORT_FLAG", short_flag)
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--config",
            human_repo.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&human_out),
        i32::from(exit_code::ALL_PROVIDERS_FAILED)
    );
    assert!(
        human_out.stdout.is_empty(),
        "expected empty stdout in human AllFailed mode, got: {}",
        String::from_utf8_lossy(&human_out.stdout)
    );
    let human_stderr = String::from_utf8_lossy(&human_out.stderr);
    assert!(!human_stderr.contains(api_sentinel));
    assert!(!human_stderr.contains(pass_sentinel));
    assert!(human_stderr.contains("    stderr:\n      stderr-line-1\n      stderr-line-2 key=[REDACTED] pass=[REDACTED] flag=1\n"));
    assert!(human_stderr.contains("    partial_stdout:\n      stdout-line-1\n      stdout-line-2 key=[REDACTED] pass=[REDACTED] flag=1\n"));
    let expected_big_block = format!("    stderr (truncated):\n      {}\n", "A".repeat(4_096));
    assert!(human_stderr.contains(&expected_big_block));
}

#[cfg(unix)]
#[test]
fn run_fresh_and_instructions_forward_exact_argv_dedup_splice_and_subdir_root() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    let subdir = repo.join("nested").join("pkg");
    let state_file = dir.path().join("state").join("local-state.json");
    let argv_log = dir.path().join("argv.log");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&subdir).unwrap();
    init_git_repo(&repo, "main");

    let instr_dir = repo.join(".coderabbit").join("instructions");
    fs::create_dir_all(&instr_dir).unwrap();
    fs::write(instr_dir.join("a.md"), "# A\n").unwrap();
    fs::write(instr_dir.join("b.md"), "# B\n").unwrap();
    fs::write(repo.join("doc-{base}.md"), "# Literal placeholder\n").unwrap();
    fs::write(repo.join(".coderabbit.yaml"), "version: 3\n").unwrap();

    let stub = write_script(
        dir.path(),
        "cr-stub",
        &format!(
            ": > {}\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> {}; done\nprintf '{{\"type\":\"complete\",\"status\":\"review_completed\",\"reused\":false}}\\n'",
            sh_quote(&argv_log),
            sh_quote(&argv_log),
        ),
    );
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\", \"--base\", \"{{base}}\"]\n",
            toml_path(&stub)
        ),
    )
    .unwrap();

    // 1. With `.coderabbit.yaml` present, duplicates & caller `.coderabbit.yaml`
    //    are deduplicated, `.coderabbit.yaml` is first, literal `{base}` is
    //    preserved verbatim, and running from a nested subdir resolves against
    //    `worktree_root`.
    let out = bin()
        .current_dir(&subdir)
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
            "--instructions",
            ".coderabbit/instructions/a.md",
            "--instructions",
            ".coderabbit/instructions/b.md",
            "--instructions",
            ".coderabbit/instructions/a.md",
            "--instructions",
            ".coderabbit.yaml",
            "--instructions",
            "doc-{base}.md",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&out),
        0,
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let env = parse_envelope(&out);
    assert_eq!(env["ok"], true);
    assert_eq!(env["warnings"].as_array().unwrap().len(), 0);
    let recorded: Vec<String> = fs::read_to_string(&argv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        recorded,
        vec![
            "review",
            "--agent",
            "--base",
            "main",
            "--fresh",
            "-c",
            ".coderabbit.yaml",
            ".coderabbit/instructions/a.md",
            ".coderabbit/instructions/b.md",
            "doc-{base}.md",
        ]
    );

    // 2. Without `.coderabbit.yaml`, omit it from `-c`.
    fs::remove_file(repo.join(".coderabbit.yaml")).unwrap();
    let out_no_cfg = bin()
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
            ".coderabbit/instructions/a.md",
            "--instructions",
            ".coderabbit/instructions/b.md",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&out_no_cfg), 0);
    let recorded_no_cfg: Vec<String> = fs::read_to_string(&argv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        recorded_no_cfg,
        vec![
            "review",
            "--agent",
            "--base",
            "main",
            "-c",
            ".coderabbit/instructions/a.md",
            ".coderabbit/instructions/b.md",
        ]
    );

    // 3. `profile.argv` with `--fresh` and `--` deduplicates `--fresh` and splices before `--`.
    let splice_cfg = dir.path().join("splice-user.toml");
    fs::write(
        &splice_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\", \"--fresh\", \"--base\", \"{{base}}\", \"--\", \"src/main.rs\"]\n",
            toml_path(&stub)
        ),
    )
    .unwrap();
    let out_splice = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            splice_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--fresh",
            "--instructions",
            ".coderabbit/instructions/a.md",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&out_splice), 0);
    let recorded_splice: Vec<String> = fs::read_to_string(&argv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        recorded_splice,
        vec![
            "review",
            "--agent",
            "--fresh",
            "--base",
            "main",
            "-c",
            ".coderabbit/instructions/a.md",
            "--",
            "src/main.rs",
        ]
    );

    // 4. Global `--config` continues to work alongside `--instructions` (and is
    //    provably loaded: user config defaults to a `command` profile, which
    //    would fail exit 2 without `--config` selecting `cr_alt`), while `-c`
    //    is rejected.
    let global_cfg_user = dir.path().join("global-cfg-user.toml");
    fs::write(
        &global_cfg_user,
        format!(
            "schema_version = 1\ndefault_order = [\"unused_cmd\"]\n\n[profiles.unused_cmd]\nkind = \"command\"\nbucket = \"unused_cmd\"\nargv = [{}]\n\n[profiles.cr_alt]\nkind = \"coderabbit-cli\"\nbucket = \"cr_alt\"\nargv = [{}, \"review\", \"--agent\", \"--base\", \"{{base}}\"]\n",
            toml_path(&stub),
            toml_path(&stub),
        ),
    )
    .unwrap();
    let repo_cfg = repo.join("custom-secondchair.toml");
    fs::write(
        &repo_cfg,
        "schema_version = 1\n[local]\nprofiles = [\"cr_alt\"]\n",
    )
    .unwrap();
    let out_global_cfg = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--config",
            repo_cfg.to_str().unwrap(),
            "--user-config",
            global_cfg_user.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--instructions",
            ".coderabbit/instructions/a.md",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&out_global_cfg),
        0,
        "stderr={}",
        String::from_utf8_lossy(&out_global_cfg.stderr)
    );
    let global_cfg_env = parse_envelope(&out_global_cfg);
    assert_eq!(global_cfg_env["data"]["profile"], "cr_alt");
    assert_eq!(global_cfg_env["warnings"].as_array().unwrap().len(), 0);
    let recorded_global_cfg: Vec<String> = fs::read_to_string(&argv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        recorded_global_cfg,
        vec![
            "review",
            "--agent",
            "--base",
            "main",
            "-c",
            ".coderabbit/instructions/a.md",
        ]
    );

    let short_c = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args(["--json", "run", "-c", ".coderabbit/instructions/a.md"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&short_c),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    let missing_val = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args(["run", "--instructions", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&missing_val),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    let missing_env = parse_envelope(&missing_val);
    assert_eq!(missing_env["command"], "run");
    assert_eq!(missing_env["error"]["code"], "usage_error");
}

#[cfg(unix)]
#[test]
fn run_cascade_never_forwards_fresh_or_instructions_to_command_and_warns() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    let state_file = dir.path().join("state").join("local-state.json");
    let cmd_argv_log = dir.path().join("cmd-argv.log");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo, "main");
    let instr_dir = repo.join(".coderabbit").join("instructions");
    fs::create_dir_all(&instr_dir).unwrap();
    fs::write(instr_dir.join("a.md"), "# A\n").unwrap();
    fs::write(repo.join(".coderabbit.yaml"), "version: 3\n").unwrap();

    let cr_stub = write_script(
        dir.path(),
        "cr-rl",
        "echo 'Error: Review rate limited' >&2\nexit 1",
    );
    let cmd_stub = write_script(
        dir.path(),
        "cmd-stub",
        &format!(
            ": > {}\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> {}; done\necho cmd-ok",
            sh_quote(&cmd_argv_log),
            sh_quote(&cmd_argv_log),
        ),
    );
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\", \"cmd\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\", \"--base\", \"{{base}}\"]\n\n[profiles.cmd]\nkind = \"command\"\nbucket = \"cmd\"\nargv = [{}, \"--base\", \"{{base}}\"]\n",
            toml_path(&cr_stub),
            toml_path(&cmd_stub)
        ),
    )
    .unwrap();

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
            "--fresh",
            "--instructions",
            ".coderabbit/instructions/a.md",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&out), 0);
    let env = parse_envelope(&out);
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["action"], "completed");
    assert_eq!(env["data"]["profile"], "cmd");
    let warnings = env["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "warnings={warnings:?}");
    let warning = warnings[0].as_str().unwrap();
    assert!(warning.contains("cmd"), "warning={warning}");
    assert!(warning.contains("--fresh"), "warning={warning}");
    assert!(warning.contains("--instructions"), "warning={warning}");

    let cmd_args: Vec<String> = fs::read_to_string(&cmd_argv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(cmd_args, vec!["--base", "main"]);
}

#[cfg(unix)]
#[test]
fn run_multi_hop_fallback_warning_names_all_attempted_non_coderabbit_profiles() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    let state_file = dir.path().join("state").join("local-state.json");
    let cmd1_argv_log = dir.path().join("cmd1-argv.log");
    let cmd2_argv_log = dir.path().join("cmd2-argv.log");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo, "main");

    let cr_stub = write_script(
        dir.path(),
        "cr-rl",
        "echo 'Error: Review rate limited' >&2\nexit 1",
    );
    let cmd1_stub = write_script(
        dir.path(),
        "cmd1-fail",
        &format!(
            ": > {}\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> {}; done\necho 'cli too old' >&2\nexit 2",
            sh_quote(&cmd1_argv_log),
            sh_quote(&cmd1_argv_log),
        ),
    );
    let cmd2_stub = write_script(
        dir.path(),
        "cmd2-ok",
        &format!(
            ": > {}\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> {}; done\necho cmd2-review-ok",
            sh_quote(&cmd2_argv_log),
            sh_quote(&cmd2_argv_log),
        ),
    );
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\", \"greptile-cli\", \"codex\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\", \"--base\", \"{{base}}\"]\n\n[profiles.greptile-cli]\nkind = \"command\"\nbucket = \"greptile-cli\"\nargv = [{}, \"--base\", \"{{base}}\"]\n\n[profiles.codex]\nkind = \"command\"\nbucket = \"codex-cli\"\nargv = [{}, \"--base\", \"{{base}}\"]\n",
            toml_path(&cr_stub),
            toml_path(&cmd1_stub),
            toml_path(&cmd2_stub),
        ),
    )
    .unwrap();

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
            "--fresh",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&out), 0);
    let env = parse_envelope(&out);
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["action"], "completed");
    assert_eq!(env["data"]["profile"], "codex");
    assert_eq!(
        env["warnings"],
        serde_json::json!([
            "fell back to non-`coderabbit-cli` profiles `greptile-cli`, `codex`; ignored `--fresh`"
        ])
    );

    let cmd1_args: Vec<String> = fs::read_to_string(&cmd1_argv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let cmd2_args: Vec<String> = fs::read_to_string(&cmd2_argv_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(cmd1_args, vec!["--base", "main"]);
    assert_eq!(cmd2_args, vec!["--base", "main"]);
}

#[cfg(unix)]
#[test]
fn run_instructions_validation_and_symlinks_fail_before_spawn_or_state_mutation() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    let outside = dir.path().join("outside");
    let state_file = dir.path().join("state").join("local-state.json");
    let spawn_marker = dir.path().join("spawned");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();
    init_git_repo(&repo, "main");

    fs::write(outside.join("secret.md"), "outside\n").unwrap();
    fs::create_dir_all(repo.join("dir_target")).unwrap();
    fs::write(repo.join("valid.md"), "# Valid\n").unwrap();
    let fifo_path = repo.join("pipe.md");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
    assert!(mkfifo_status.success(), "mkfifo failed");

    let stub = write_script(
        dir.path(),
        "cr-never",
        &format!(
            "touch {}\nprintf '{{\"type\":\"complete\",\"status\":\"review_completed\"}}\\n'",
            sh_quote(&spawn_marker)
        ),
    );
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\", \"--base\", \"{{base}}\"]\n",
            toml_path(&stub)
        ),
    )
    .unwrap();

    // Exit 2 validation failures (including `--instructions=-flag` bypass, FIFO,
    // directory, missing file, traversal, reserved paths), both live and `--dry-run`.
    for bad in [
        "../outside/secret.md",
        "a/../valid.md",
        "./valid.md",
        "/abs/path.md",
        "a\\b.md",
        "a:b.md",
        ".git/HEAD",
        ".secondchair/sync.lock",
        ".secondchair.toml",
        ".SecondChair.toml",
        "missing.md",
        ".coderabbit.yaml",
        "dir_target",
        "pipe.md",
        "-flag",
    ] {
        let flag = format!("--instructions={bad}");
        for extra in [vec![], vec!["--dry-run"]] {
            let mut cmd = bin();
            cmd.current_dir(&repo).env("HOME", &home).args([
                "--json",
                "--user-config",
                user_cfg.to_str().unwrap(),
                "--state-file",
                state_file.to_str().unwrap(),
                "run",
                "--base",
                "main",
                &flag,
            ]);
            cmd.args(&extra);
            let out = cmd.output().unwrap();
            assert_eq!(
                exit_status_code(&out),
                i32::from(exit_code::USAGE_OR_VALIDATION),
                "bad={bad:?} extra={extra:?} stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let env = parse_envelope(&out);
            assert_eq!(env["error"]["code"], "validation_error");
            assert_eq!(env["error"]["retryable"], false);
            assert!(env["error"].get("remediation").is_none());
            // Static rule text names the reserved `.secondchair.toml` constant
            // in lowercase; raw caller input (including `.SecondChair.toml`)
            // must never be echoed.
            if bad != ".secondchair.toml" {
                assert!(
                    !String::from_utf8_lossy(&out.stdout).contains(bad)
                        && !String::from_utf8_lossy(&out.stderr).contains(bad),
                    "raw rejected instruction payload leaked for bad={bad:?}"
                );
            }
            assert!(!spawn_marker.exists(), "spawned for bad={bad:?}");
            assert!(!state_file.exists(), "state created for bad={bad:?}");
        }
    }

    // No `coderabbit-cli` profile resolved -> exit 2 upfront for both `--fresh` and `--instructions`.
    let cmd_only_cfg = dir.path().join("cmd-only.toml");
    fs::write(
        &cmd_only_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cmd\"]\n\n[profiles.cmd]\nkind = \"command\"\nbucket = \"cmd\"\nargv = [{}]\n",
            toml_path(&stub)
        ),
    )
    .unwrap();
    for flags in [
        vec!["--fresh"],
        vec!["--instructions", "valid.md"],
        vec!["--fresh", "--dry-run"],
    ] {
        let out = bin()
            .current_dir(&repo)
            .env("HOME", &home)
            .args([
                "--json",
                "--user-config",
                cmd_only_cfg.to_str().unwrap(),
                "--state-file",
                state_file.to_str().unwrap(),
                "run",
                "--base",
                "main",
            ])
            .args(&flags)
            .output()
            .unwrap();
        assert_eq!(
            exit_status_code(&out),
            i32::from(exit_code::USAGE_OR_VALIDATION),
            "flags={flags:?}"
        );
        assert!(!spawn_marker.exists());
        assert!(!state_file.exists());
    }

    // `profile.argv` already containing `-c`/`--config`/`--config=` -> exit 2 for `--instructions` (and still allows `--fresh`).
    for (name, extra_argv) in [
        ("short", r#""-c", "secret-profile.yaml""#),
        ("long", r#""--config", "secret-profile.yaml""#),
        ("eq", r#""--config=secret-profile.yaml""#),
    ] {
        let conflict_cfg = dir.path().join(format!("conflict-{name}.toml"));
        fs::write(
            &conflict_cfg,
            format!(
                "schema_version = 1\ndefault_order = [\"cr\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\", {extra_argv}, \"--base\", \"{{base}}\"]\n",
                toml_path(&stub)
            ),
        )
        .unwrap();
        for mode in [vec![], vec!["--dry-run"]] {
            let out = bin()
                .current_dir(&repo)
                .env("HOME", &home)
                .args([
                    "--json",
                    "--user-config",
                    conflict_cfg.to_str().unwrap(),
                    "--state-file",
                    state_file.to_str().unwrap(),
                    "run",
                    "--base",
                    "main",
                    "--instructions",
                    "valid.md",
                ])
                .args(&mode)
                .output()
                .unwrap();
            assert_eq!(
                exit_status_code(&out),
                i32::from(exit_code::USAGE_OR_VALIDATION),
                "name={name} mode={mode:?}"
            );
            assert!(
                !String::from_utf8_lossy(&out.stdout).contains("secret-profile.yaml")
                    && !String::from_utf8_lossy(&out.stderr).contains("secret-profile.yaml")
            );
            assert!(!spawn_marker.exists());
            assert!(!state_file.exists());
        }
    }

    // Symlink refusals (Unix) -> exit 3 before spawn or state mutation.
    use std::os::unix::fs::symlink;
    symlink(outside.join("secret.md"), repo.join("sym-file.md")).unwrap();
    symlink(outside.join("does-not-exist.md"), repo.join("dangling.md")).unwrap();
    symlink(&outside, repo.join(".coderabbit")).unwrap();
    for bad in ["sym-file.md", "dangling.md", ".coderabbit/secret.md"] {
        for extra in [vec![], vec!["--dry-run"]] {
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
                    bad,
                ])
                .args(&extra)
                .output()
                .unwrap();
            assert_eq!(
                exit_status_code(&out),
                i32::from(exit_code::OVERWRITE_OR_SYMLINK),
                "bad={bad:?} extra={extra:?} stdout={} stderr={}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let env = parse_envelope(&out);
            assert_eq!(env["error"]["code"], "symlink_refused");
            assert!(!spawn_marker.exists());
            assert!(!state_file.exists());
        }
    }

    // Symlinked `.coderabbit.yaml` refuses `--instructions` (exit 3), while plain `--fresh` still runs.
    symlink(outside.join("secret.md"), repo.join(".coderabbit.yaml")).unwrap();
    let sym_cfg_out = bin()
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
            "valid.md",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&sym_cfg_out),
        i32::from(exit_code::OVERWRITE_OR_SYMLINK)
    );
    assert!(!spawn_marker.exists());
    assert!(!state_file.exists());

    let fresh_only = bin()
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
    assert_eq!(exit_status_code(&fresh_only), 0);
    assert!(spawn_marker.exists());

    // Non-regular `.coderabbit.yaml` (FIFO) refuses `--instructions` with exit 2.
    fs::remove_file(repo.join(".coderabbit.yaml")).unwrap();
    fs::remove_file(&spawn_marker).unwrap();
    fs::remove_file(&state_file).unwrap();
    let cfg_fifo = Command::new("mkfifo")
        .arg(repo.join(".coderabbit.yaml"))
        .status()
        .unwrap();
    assert!(cfg_fifo.success());
    let fifo_cfg_out = bin()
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
            "valid.md",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&fifo_cfg_out),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    assert!(!spawn_marker.exists());
    assert!(!state_file.exists());
}

#[cfg(unix)]
#[test]
fn run_agy_cli_instructions_fresh_fallback_and_validation() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    let state_file = dir.path().join("state").join("local-state.json");
    let agy_stdin = dir.path().join("agy-stdin.ndjson");
    let cr_argv = dir.path().join("cr-argv.log");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo, "main");
    // Uncommitted change to tracked file so `agy-cli` does not skip empty diff.
    fs::write(repo.join("file.txt"), "hello\nupdated\n").unwrap();
    fs::write(repo.join(".coderabbit.yaml"), "CR_ONLY_YAML: true\n").unwrap();
    fs::write(repo.join("GUIDE.md"), "CHECK_INVARIANTS_GUIDE\n").unwrap();
    fs::write(repo.join("binary.md"), [0xFFu8, 0xFEu8, 0x00u8]).unwrap();
    fs::write(repo.join("huge.md"), "x".repeat(256 * 1024 + 1)).unwrap();

    let cr_stub = write_script(
        dir.path(),
        "cr-rl",
        &format!(
            ": > {}\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> {}; done\necho 'Error: Review rate limited' >&2\nexit 1",
            sh_quote(&cr_argv),
            sh_quote(&cr_argv),
        ),
    );
    let agy_stub = write_script(
        dir.path(),
        "agy-stub",
        &format!(
            "cat > {}\nprintf '{{\"event\":\"result\",\"result\":{{\"status\":\"SUCCESS\",\"response\":\"AGY_REVIEW_OK\"}}}}\\n'",
            sh_quote(&agy_stdin),
        ),
    );

    // 1. `coderabbit-cli` rate-limited -> `agy-cli` fallback with `--fresh --instructions`:
    //    `coderabbit-cli` gets `.coderabbit.yaml` + `GUIDE.md`, `agy-cli` gets `GUIDE.md` only,
    //    and zero warnings are emitted.
    let cascade_cfg = dir.path().join("cr-agy.toml");
    fs::write(
        &cascade_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\", \"agy-claude\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\", \"--base\", \"{{base}}\"]\n\n[profiles.agy-claude]\nkind = \"agy-cli\"\nbucket = \"agy-3p\"\nbinary = {}\nmodel = \"claude-sonnet-5-5-high\"\nusage_check = \"off\"\n",
            toml_path(&cr_stub),
            toml_path(&agy_stub),
        ),
    )
    .unwrap();
    let out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            cascade_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--fresh",
            "--instructions",
            "GUIDE.md",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&out),
        0,
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let env = parse_envelope(&out);
    assert_eq!(env["ok"], true);
    assert_eq!(env["data"]["profile"], "agy-claude");
    assert_eq!(env["data"]["stdout"], "AGY_REVIEW_OK\n");
    assert_eq!(env["warnings"], serde_json::json!([]));

    let cr_args: Vec<String> = fs::read_to_string(&cr_argv)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        cr_args,
        vec![
            "review",
            "--agent",
            "--base",
            "main",
            "--fresh",
            "-c",
            ".coderabbit.yaml",
            "GUIDE.md",
        ]
    );

    let agy_payload: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&agy_stdin).unwrap().trim()).unwrap();
    let agy_content = agy_payload["message"]["content"].as_str().unwrap();
    assert!(agy_content.contains("CHECK_INVARIANTS_GUIDE"));
    assert!(!agy_content.contains("CR_ONLY_YAML"));

    // 2. `agy-cli`-only config accepts `--fresh --instructions` and rejects non-UTF-8 / >256 KiB
    //    with exit 2 on both live and `--dry-run`.
    let agy_only_cfg = dir.path().join("agy-only.toml");
    fs::write(
        &agy_only_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"agy-claude\"]\n\n[profiles.agy-claude]\nkind = \"agy-cli\"\nbucket = \"agy-3p\"\nbinary = {}\nmodel = \"claude-sonnet-5-5-high\"\nusage_check = \"off\"\n",
            toml_path(&agy_stub),
        ),
    )
    .unwrap();
    let ok_agy_only = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            agy_only_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--fresh",
            "--instructions",
            "GUIDE.md",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&ok_agy_only), 0);
    assert_eq!(
        parse_envelope(&ok_agy_only)["warnings"],
        serde_json::json!([])
    );

    // 3. Explicit `--instructions .coderabbit.yaml`:
    //    - with `coderabbit-cli` + `agy-cli`, `coderabbit-cli` still receives `-c .coderabbit.yaml`
    //      while `agy-cli` excludes it.
    //    - with `agy-cli` only, `.coderabbit.yaml` is excluded from the prompt.
    let yaml_state_file = dir.path().join("state").join("yaml-state.json");
    let cr_only_yaml = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            cascade_cfg.to_str().unwrap(),
            "--state-file",
            yaml_state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--instructions",
            ".coderabbit.yaml",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&cr_only_yaml), 0);
    let cr_yaml_args: Vec<String> = fs::read_to_string(&cr_argv)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        cr_yaml_args,
        vec![
            "review",
            "--agent",
            "--base",
            "main",
            "-c",
            ".coderabbit.yaml",
        ]
    );
    let agy_yaml_payload: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&agy_stdin).unwrap().trim()).unwrap();
    let agy_yaml_content = agy_yaml_payload["message"]["content"].as_str().unwrap();
    assert!(!agy_yaml_content.contains("CR_ONLY_YAML"));
    assert!(!agy_yaml_content.contains("BEGIN REPOSITORY REVIEW INSTRUCTIONS"));

    let agy_only_yaml = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            agy_only_cfg.to_str().unwrap(),
            "--state-file",
            yaml_state_file.to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--instructions",
            ".coderabbit.yaml",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&agy_only_yaml), 0);
    let agy_only_yaml_payload: serde_json::Value =
        serde_json::from_str(fs::read_to_string(&agy_stdin).unwrap().trim()).unwrap();
    let agy_only_yaml_content = agy_only_yaml_payload["message"]["content"]
        .as_str()
        .unwrap();
    assert!(!agy_only_yaml_content.contains("CR_ONLY_YAML"));
    assert!(!agy_only_yaml_content.contains("BEGIN REPOSITORY REVIEW INSTRUCTIONS"));

    for bad_file in ["binary.md", "huge.md"] {
        for extra in [vec![], vec!["--dry-run"]] {
            let bad_out = bin()
                .current_dir(&repo)
                .env("HOME", &home)
                .args([
                    "--json",
                    "--user-config",
                    agy_only_cfg.to_str().unwrap(),
                    "--state-file",
                    state_file.to_str().unwrap(),
                    "run",
                    "--base",
                    "main",
                    "--instructions",
                    bad_file,
                ])
                .args(&extra)
                .output()
                .unwrap();
            assert_eq!(
                exit_status_code(&bad_out),
                i32::from(exit_code::USAGE_OR_VALIDATION),
                "bad_file={bad_file} extra={extra:?}"
            );
            assert_eq!(
                parse_envelope(&bad_out)["error"]["code"],
                "validation_error"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn run_json_strips_coderabbit_heartbeat_lines_unless_raw_stdout() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    init_git_repo(&repo, "main");

    let cr_ok_stub = write_script(
        dir.path(),
        "cr-hb-ok",
        concat!(
            "printf '%s\\n' '{\"type\":\"heartbeat\",\"ts\":1}'\n",
            "printf '%s\\n' '{\"type\":\"finding\",\"id\":1}'\n",
            "printf '  %s\\r\\n' '{\"type\":\"heartbeat\",\"ts\":2}'\n",
            "printf '%s\\n' 'plain text line'\n",
            "printf '%s\\n' '{\"type\":\"other\",\"msg\":\"heartbeat\"}'\n",
            "printf '%s\\n' '{\"type\":\"complete\",\"status\":\"review_completed\",\"reused\":false}'\n",
            "printf 'cr-stderr-note\\n' >&2\n",
        ),
    );
    let expected_raw = concat!(
        "{\"type\":\"heartbeat\",\"ts\":1}\n",
        "{\"type\":\"finding\",\"id\":1}\n",
        "  {\"type\":\"heartbeat\",\"ts\":2}\r\n",
        "plain text line\n",
        "{\"type\":\"other\",\"msg\":\"heartbeat\"}\n",
        "{\"type\":\"complete\",\"status\":\"review_completed\",\"reused\":false}\n",
    );
    let expected_stripped = concat!(
        "{\"type\":\"finding\",\"id\":1}\n",
        "plain text line\n",
        "{\"type\":\"other\",\"msg\":\"heartbeat\"}\n",
        "{\"type\":\"complete\",\"status\":\"review_completed\",\"reused\":false}\n",
    );

    let cr_ok_cfg = dir.path().join("cr-ok.toml");
    fs::write(
        &cr_ok_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\", \"--base\", \"{{base}}\"]\n",
            toml_path(&cr_ok_stub),
        ),
    )
    .unwrap();

    // 1. Default `--json` (without `--fresh` or `--instructions`) strips heartbeat frames
    //    from `data.stdout` on `Completed` while preserving other lines and line endings.
    let stripped_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            cr_ok_cfg.to_str().unwrap(),
            "--state-file",
            dir.path().join("state-stripped.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&stripped_out), 0);
    let stripped_env = parse_envelope(&stripped_out);
    assert_eq!(stripped_env["ok"], true);
    assert_eq!(stripped_env["data"]["action"], "completed");
    assert_eq!(stripped_env["data"]["stdout"], expected_stripped);
    assert_eq!(stripped_env["data"]["stderr"], "");

    // 2. `--json --raw-stdout` keeps heartbeat frames verbatim.
    let raw_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            cr_ok_cfg.to_str().unwrap(),
            "--state-file",
            dir.path().join("state-raw.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
            "--raw-stdout",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&raw_out), 0);
    let raw_env = parse_envelope(&raw_out);
    assert_eq!(raw_env["data"]["action"], "completed");
    assert_eq!(raw_env["data"]["stdout"], expected_raw);
    assert_eq!(raw_env["data"]["stderr"], "");

    // 3. Non-`--json` human pipe output keeps heartbeat frames verbatim.
    let human_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--user-config",
            cr_ok_cfg.to_str().unwrap(),
            "--state-file",
            dir.path().join("state-human.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&human_out), 0);
    assert_eq!(String::from_utf8(human_out.stdout).unwrap(), expected_raw);

    // 4. `FailedTransient` retains `partial_stdout` heartbeat frames verbatim (with redaction).
    let api_env_name = "SECONDCHAIR_TEST_CR_HB_SECRET";
    let secret_val = "cr-hb-secret-sentinel";
    let cr_fail_stub = write_script(
        dir.path(),
        "cr-hb-fail",
        &format!(
            concat!(
                "printf '%s\\n' '{{\"type\":\"heartbeat\",\"ts\":1}}'\n",
                "printf '%s\\n' '{{\"type\":\"error\",\"message\":\"boom {secret}\"}}'\n",
                "exit 1\n",
            ),
            secret = secret_val,
        ),
    );
    let cr_fail_cfg = dir.path().join("cr-fail.toml");
    fs::write(
        &cr_fail_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\napi_key_env = \"{api_env_name}\"\nargv = [{}, \"review\", \"--agent\", \"--base\", \"{{base}}\"]\n",
            toml_path(&cr_fail_stub),
        ),
    )
    .unwrap();
    let fail_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .env(api_env_name, secret_val)
        .args([
            "--json",
            "--user-config",
            cr_fail_cfg.to_str().unwrap(),
            "--state-file",
            dir.path().join("state-fail.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&fail_out),
        i32::from(exit_code::ALL_PROVIDERS_FAILED)
    );
    let fail_env = parse_envelope(&fail_out);
    assert_eq!(fail_env["data"]["action"], "all_failed");
    assert_eq!(
        fail_env["data"]["attempts"][0]["outcome"]["status"],
        "failed_transient"
    );
    let partial = fail_env["data"]["attempts"][0]["outcome"]["partial_stdout"]
        .as_str()
        .unwrap();
    assert_eq!(
        partial,
        "{\"type\":\"heartbeat\",\"ts\":1}\n{\"type\":\"error\",\"message\":\"boom [REDACTED]\"}\n"
    );
    assert!(!partial.contains(secret_val));

    // 5. `GateFailed` (exit 2) keeps heartbeat frames verbatim in `data.stdout`.
    let cr_gate_stub = write_script(
        dir.path(),
        "cr-hb-gate",
        concat!(
            "printf '%s\\n' '{\"type\":\"heartbeat\",\"ts\":1}'\n",
            "printf '%s\\n' '{\"type\":\"complete\",\"status\":\"review_completed\"}'\n",
            "exit 2\n",
        ),
    );
    let cr_gate_cfg = dir.path().join("cr-gate.toml");
    fs::write(
        &cr_gate_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cr\"]\n\n[profiles.cr]\nkind = \"coderabbit-cli\"\nbucket = \"cr\"\nargv = [{}, \"review\", \"--agent\", \"--base\", \"{{base}}\"]\n",
            toml_path(&cr_gate_stub),
        ),
    )
    .unwrap();
    let gate_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            cr_gate_cfg.to_str().unwrap(),
            "--state-file",
            dir.path().join("state-gate.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&gate_out),
        i32::from(exit_code::USAGE_OR_VALIDATION)
    );
    let gate_env = parse_envelope(&gate_out);
    assert_eq!(gate_env["data"]["action"], "gate_failed");
    assert_eq!(
        gate_env["data"]["stdout"],
        "{\"type\":\"heartbeat\",\"ts\":1}\n{\"type\":\"complete\",\"status\":\"review_completed\"}\n"
    );

    // 6. Non-`coderabbit-cli` profiles keep heartbeat-shaped JSON lines verbatim.
    let cmd_stub = write_script(
        dir.path(),
        "cmd-hb",
        "printf '%s\\n' '{\"type\":\"heartbeat\",\"ts\":1}'\nprintf '%s\\n' 'review ok'\n",
    );
    let cmd_cfg = dir.path().join("cmd.toml");
    fs::write(
        &cmd_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"cmd\"]\n\n[profiles.cmd]\nkind = \"command\"\nbucket = \"cmd\"\nargv = [{}]\n",
            toml_path(&cmd_stub),
        ),
    )
    .unwrap();
    let cmd_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--json",
            "--user-config",
            cmd_cfg.to_str().unwrap(),
            "--state-file",
            dir.path().join("state-cmd.json").to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&cmd_out), 0);
    let cmd_env = parse_envelope(&cmd_out);
    assert_eq!(cmd_env["data"]["action"], "completed");
    assert_eq!(
        cmd_env["data"]["stdout"],
        "{\"type\":\"heartbeat\",\"ts\":1}\nreview ok\n"
    );
}

#[test]
fn init_workflow_upgrade_check_dry_run_and_fork_safety_lint_end_to_end() {
    use secondchair::cli::init::{
        DEFAULT_ACTION_REF, DEFAULT_ACTION_REPO, WORKFLOW_RELATIVE_PATH,
        render_starter_repo_config, render_workflow,
    };
    use secondchair::cli::workflow::{
        DEFAULT_WORKFLOW_CRON, WORKFLOW_TEMPLATE_HEADER, WorkflowLintKind, WorkflowLintSeverity,
        lint_workflow_and_config, scan_workflow,
    };
    use secondchair::config::RepoConfig;

    let checkout_sha = "d23441a48e516b6c34aea4fa41551a30e30af803";
    let action_sha = "e04269220b5d1945ee5afe0d9aa89ac2e300feea";

    // 1. Fresh `init` emits `# secondchair-workflow-template: v2` and off-minute cron
    //    `"7,22,37,52 * * * *"`, and `--check-workflow` immediately exits 0.
    let fresh_dir = tempdir().unwrap();
    let fresh_init = bin()
        .current_dir(fresh_dir.path())
        .args(["--json", "init"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&fresh_init), 0);
    let fresh_env = parse_envelope(&fresh_init);
    assert_eq!(fresh_env["data"]["workflow_template_version"], 2);
    assert_eq!(fresh_env["data"]["workflow_trigger_mode"], "pull_request");
    let fresh_wf = fs::read_to_string(fresh_dir.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();
    assert!(fresh_wf.starts_with(&format!("{WORKFLOW_TEMPLATE_HEADER}\nname: secondchair\n")));
    assert!(fresh_wf.contains(&format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\"\n")));
    assert!(!fresh_wf.contains("*/15 * * * *"));

    let fresh_check = bin()
        .current_dir(fresh_dir.path())
        .args(["--json", "init", "--check-workflow"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&fresh_check), 0);
    let fresh_check_env = parse_envelope(&fresh_check);
    assert_eq!(fresh_check_env["ok"], true);
    assert_eq!(fresh_check_env["data"]["mode"], "check_workflow");

    let fresh_check_human = bin()
        .current_dir(fresh_dir.path())
        .args(["init", "--check-workflow"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&fresh_check_human), 0);
    assert!(String::from_utf8_lossy(&fresh_check_human.stdout).contains(
        "workflow check: ok (.github/workflows/secondchair.yml is up to date, template v2)"
    ));

    // 2. `--upgrade-workflow --dry-run` on a v1 pinned workflow prints unified diff with
    //    zero writes; real `--upgrade-workflow` preserves both 40-char SHAs + comments,
    //    writes `.bak.<unix>`, and subsequent `--check-workflow` exits 0.
    let v1_dir = tempdir().unwrap();
    let starter = render_starter_repo_config();
    fs::write(v1_dir.path().join(".secondchair.toml"), starter).unwrap();
    let wf_dir = v1_dir.path().join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let wf_path = wf_dir.join("secondchair.yml");
    let starter_cfg = RepoConfig::from_toml_str(starter).unwrap();
    let v1_wf = render_workflow(&starter_cfg)
        .strip_prefix(&format!("{WORKFLOW_TEMPLATE_HEADER}\n"))
        .unwrap()
        .replace(
            &format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\""),
            "- cron: \"*/15 * * * *\"",
        )
        .replace(
            "uses: actions/checkout@v6 # Node 24; pin to full commit SHA in production",
            &format!("uses: actions/checkout@{checkout_sha} # v6.1.0"),
        )
        .replace(
            &format!("uses: {DEFAULT_ACTION_REPO}@{DEFAULT_ACTION_REF} # pin to full commit SHA in production"),
            &format!("uses: {DEFAULT_ACTION_REPO}@{action_sha} # v0.2.3"),
        );
    fs::write(&wf_path, &v1_wf).unwrap();

    // `--check-workflow` reports exit 4 (`workflow_drift`) with zero writes.
    let v1_check = bin()
        .current_dir(v1_dir.path())
        .args(["--json", "init", "--check-workflow"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&v1_check),
        i32::from(exit_code::SYNC_DRIFT)
    );
    let v1_check_env = parse_envelope(&v1_check);
    assert_eq!(v1_check_env["ok"], false);
    assert_eq!(v1_check_env["error"]["code"], "workflow_drift");
    assert_eq!(v1_check_env["error"]["retryable"], false);
    assert_eq!(
        v1_check_env["error"]["remediation"]["action"],
        "preview_workflow_upgrade"
    );
    assert_eq!(
        v1_check_env["error"]["remediation"]["command"],
        "secondchair init --upgrade-workflow --dry-run --json"
    );
    assert_eq!(fs::read_to_string(&wf_path).unwrap(), v1_wf);
    assert_eq!(fs::read_dir(&wf_dir).unwrap().count(), 1);

    // `--upgrade-workflow --dry-run` (human mode) prints unified diff with zero writes.
    let dry_human = bin()
        .current_dir(v1_dir.path())
        .args(["init", "--upgrade-workflow", "--dry-run"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&dry_human), 0);
    let dry_stdout = String::from_utf8_lossy(&dry_human.stdout);
    assert!(dry_stdout.contains("--- a/.github/workflows/secondchair.yml"));
    assert!(dry_stdout.contains("+++ b/.github/workflows/secondchair.yml"));
    assert!(dry_stdout.contains("+# secondchair-workflow-template: v2"));
    assert!(dry_stdout.contains("-    - cron: \"*/15 * * * *\""));
    assert!(dry_stdout.contains(&format!("+    - cron: \"{DEFAULT_WORKFLOW_CRON}\"")));
    assert_eq!(fs::read_to_string(&wf_path).unwrap(), v1_wf);
    assert_eq!(fs::read_dir(&wf_dir).unwrap().count(), 1);

    // Real `--upgrade-workflow` preserves both 40-char SHA pins and creates `.bak.<unix>`.
    let up_out = bin()
        .current_dir(v1_dir.path())
        .args(["--json", "init", "--upgrade-workflow"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&up_out), 0);
    let up_env = parse_envelope(&up_out);
    assert_eq!(up_env["ok"], true);
    assert_eq!(up_env["data"]["mode"], "upgrade_workflow");
    assert_eq!(
        up_env["data"]["files_written"],
        serde_json::json!([WORKFLOW_RELATIVE_PATH])
    );
    let backup_rel = up_env["data"]["workflow_backup"].as_str().unwrap();
    assert!(
        backup_rel.starts_with(".github/workflows/secondchair.yml.bak."),
        "unexpected backup path: {backup_rel}"
    );
    assert_eq!(
        fs::read_to_string(v1_dir.path().join(backup_rel)).unwrap(),
        v1_wf
    );
    let upgraded_wf = fs::read_to_string(&wf_path).unwrap();
    assert!(upgraded_wf.starts_with(&format!("{WORKFLOW_TEMPLATE_HEADER}\n")));
    assert!(upgraded_wf.contains(&format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\"")));
    assert!(upgraded_wf.contains(&format!("uses: actions/checkout@{checkout_sha} # v6.1.0")));
    assert!(upgraded_wf.contains(&format!(
        "uses: {DEFAULT_ACTION_REPO}@{action_sha} # v0.2.3"
    )));
    assert_eq!(
        fs::read_to_string(v1_dir.path().join(".secondchair.toml")).unwrap(),
        starter
    );

    let after_up_check = bin()
        .current_dir(v1_dir.path())
        .args(["--json", "init", "--check-workflow"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&after_up_check), 0);

    // 3. `pull_request_target` trigger mode preserved + fork-safety mismatch warnings
    //    (`forks = true` + `pull_request` and `pull_request_target` + `forks = false`).
    let forks_dir = tempdir().unwrap();
    let forks_true_toml = "schema_version = 1\n[sync]\nenabled = false\n[triggers.dispatch]\nforks = true\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n";
    fs::write(forks_dir.path().join(".secondchair.toml"), forks_true_toml).unwrap();
    let forks_init = bin()
        .current_dir(forks_dir.path())
        .args(["--json", "--config", ".secondchair.toml", "init"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&forks_init), 0);
    let forks_init_env = parse_envelope(&forks_init);
    assert_eq!(
        forks_init_env["data"]["workflow_lint"][0]["kind"],
        "forks_enabled_with_pull_request"
    );
    assert!(
        forks_init_env["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w
                .as_str()
                .unwrap()
                .contains("triggers.dispatch.forks = true"))
    );

    // Switch workflow to `pull_request_target` and flip `forks = false` -> mismatch warning
    // on `--upgrade-workflow` while preserving `pull_request_target`.
    let prt_wf = fs::read_to_string(forks_dir.path().join(WORKFLOW_RELATIVE_PATH))
        .unwrap()
        .replace("  pull_request:\n", "  pull_request_target:\n")
        .replace(
            &format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\""),
            "- cron: \"*/15 * * * *\"",
        );
    fs::write(forks_dir.path().join(WORKFLOW_RELATIVE_PATH), &prt_wf).unwrap();
    fs::write(
        forks_dir.path().join(".secondchair.toml"),
        forks_true_toml.replace("forks = true", "forks = false"),
    )
    .unwrap();
    let prt_upgrade = bin()
        .current_dir(forks_dir.path())
        .args(["--json", "init", "--upgrade-workflow"])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&prt_upgrade), 0);
    let prt_up_env = parse_envelope(&prt_upgrade);
    assert_eq!(
        prt_up_env["data"]["workflow_trigger_mode"],
        "pull_request_target"
    );
    assert_eq!(
        prt_up_env["data"]["workflow_lint"][0]["kind"],
        "pull_request_target_with_forks_disabled"
    );
    assert!(
        fs::read_to_string(forks_dir.path().join(WORKFLOW_RELATIVE_PATH))
            .unwrap()
            .contains("  pull_request_target:\n")
    );

    // 4. Unrecognized job and custom `run:` step fail closed with exit 3 (`unmanaged_workflow`)
    //    and leave the workflow untouched with zero backups.
    for (label, mutated) in [
        (
            "extra_job",
            format!(
                "{upgraded_wf}\n  custom_job:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n"
            ),
        ),
        (
            "custom_run",
            format!("{upgraded_wf}\n      - run: echo custom\n"),
        ),
    ] {
        let bad_dir = tempdir().unwrap();
        fs::write(bad_dir.path().join(".secondchair.toml"), starter).unwrap();
        let bad_wf_dir = bad_dir.path().join(".github/workflows");
        fs::create_dir_all(&bad_wf_dir).unwrap();
        let bad_wf_path = bad_wf_dir.join("secondchair.yml");
        fs::write(&bad_wf_path, &mutated).unwrap();

        for flag in ["--upgrade-workflow", "--check-workflow"] {
            let out = bin()
                .current_dir(bad_dir.path())
                .args(["--json", "init", flag])
                .output()
                .unwrap();
            assert_eq!(
                exit_status_code(&out),
                i32::from(exit_code::OVERWRITE_OR_SYMLINK),
                "label={label} flag={flag}"
            );
            let env = parse_envelope(&out);
            assert_eq!(env["ok"], false);
            assert_eq!(env["error"]["code"], "unmanaged_workflow");
            assert_eq!(env["error"]["retryable"], false);
            assert!(env["error"].get("remediation").is_none());
            assert_eq!(fs::read_to_string(&bad_wf_path).unwrap(), mutated);
            assert_eq!(fs::read_dir(&bad_wf_dir).unwrap().count(), 1);
        }
    }

    // 5. `pull_request_target` + `head.sha` / `head.ref` in `actions/checkout` loudly fails
    //    closed with exit 3 (`unsafe_workflow`, Non-Goal #8) and zero writes.
    for bad_ref in [
        "${{ github.event.pull_request.head.sha }}",
        "${{ github.event.pull_request.head.ref }}",
    ] {
        let unsafe_dir = tempdir().unwrap();
        fs::write(unsafe_dir.path().join(".secondchair.toml"), forks_true_toml).unwrap();
        let unsafe_wf_dir = unsafe_dir.path().join(".github/workflows");
        fs::create_dir_all(&unsafe_wf_dir).unwrap();
        let unsafe_wf_path = unsafe_wf_dir.join("secondchair.yml");
        let unsafe_yaml = upgraded_wf
            .replace("  pull_request:\n", "  pull_request_target:\n")
            .replace(
                "ref: ${{ github.event.repository.default_branch }}",
                &format!("ref: {bad_ref}"),
            );
        fs::write(&unsafe_wf_path, &unsafe_yaml).unwrap();

        // Direct shared lint API check.
        let scanned = scan_workflow(&unsafe_yaml).unwrap();
        let parsed = RepoConfig::from_toml_str(forks_true_toml).unwrap();
        let findings = lint_workflow_and_config(&scanned, &parsed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, WorkflowLintSeverity::Error);
        assert_eq!(
            findings[0].kind,
            WorkflowLintKind::PullRequestTargetChecksOutPrHead
        );

        for flag in ["--upgrade-workflow", "--check-workflow"] {
            let out = bin()
                .current_dir(unsafe_dir.path())
                .args(["--json", "init", flag])
                .output()
                .unwrap();
            assert_eq!(
                exit_status_code(&out),
                i32::from(exit_code::OVERWRITE_OR_SYMLINK)
            );
            let env = parse_envelope(&out);
            assert_eq!(env["error"]["code"], "unsafe_workflow");
            assert_eq!(env["error"]["retryable"], false);
            assert!(env["error"].get("remediation").is_none());
            assert!(
                env["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("Non-Goal #8")
            );
            assert_eq!(fs::read_to_string(&unsafe_wf_path).unwrap(), unsafe_yaml);
            assert_eq!(fs::read_dir(&unsafe_wf_dir).unwrap().count(), 1);
        }
    }

    // 6. `--check-workflow` exits 4 on missing workflow and 3 on symlink (zero writes).
    let missing_dir = tempdir().unwrap();
    fs::write(missing_dir.path().join(".secondchair.toml"), starter).unwrap();
    let missing_out = bin()
        .current_dir(missing_dir.path())
        .args(["--json", "init", "--check-workflow"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&missing_out),
        i32::from(exit_code::SYNC_DRIFT)
    );
    assert_eq!(
        parse_envelope(&missing_out)["error"]["code"],
        "workflow_drift"
    );
    assert!(!missing_dir.path().join(".github").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let victim = outside.path().join("victim.yml");
        fs::write(&victim, &upgraded_wf).unwrap();
        fs::write(sym_dir.path().join(".secondchair.toml"), starter).unwrap();
        fs::create_dir_all(sym_dir.path().join(".github/workflows")).unwrap();
        symlink(&victim, sym_dir.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();

        for flag in ["--check-workflow", "--upgrade-workflow"] {
            let out = bin()
                .current_dir(sym_dir.path())
                .args(["--json", "init", flag])
                .output()
                .unwrap();
            assert_eq!(
                exit_status_code(&out),
                i32::from(exit_code::OVERWRITE_OR_SYMLINK)
            );
            assert_eq!(parse_envelope(&out)["error"]["code"], "symlink_refused");
            assert_eq!(fs::read_to_string(&victim).unwrap(), upgraded_wf);
        }
    }

    // 7. Conflicting flag combinations fail with exit 2 and `command == "init"` in `--json`.
    for bad_flags in [
        vec!["--json", "init", "--dry-run"],
        vec!["--json", "init", "--upgrade-workflow", "--force"],
        vec!["--json", "init", "--upgrade-workflow", "--check-workflow"],
        vec!["--json", "init", "--check-workflow", "--dry-run"],
    ] {
        let out = bin()
            .current_dir(fresh_dir.path())
            .args(&bad_flags)
            .output()
            .unwrap();
        assert_eq!(
            exit_status_code(&out),
            i32::from(exit_code::USAGE_OR_VALIDATION),
            "flags={bad_flags:?}"
        );
        let env = parse_envelope(&out);
        assert_eq!(env["command"], "init");
        assert_eq!(env["ok"], false);
    }
}

#[cfg(unix)]
#[test]
fn run_filters_review_ignore_and_omits_minified_fixtures_for_agy_and_command_cli() {
    let dir = tempdir().unwrap();
    let home = dir.path().join("home");
    let repo = dir.path().join("repo");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&repo).unwrap();
    common::run_git(&repo, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(repo.join("tests/golden")).unwrap();
    fs::write(repo.join("src.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
    fs::write(repo.join("tests/golden/a.json"), "{}\n").unwrap();
    fs::write(repo.join("unignored_minified.json"), "{}\n").unwrap();
    fs::write(
        repo.join(".secondchair.toml"),
        "schema_version = 1\n[review]\nignore = [\"tests/golden/**\"]\n",
    )
    .unwrap();
    common::run_git(&repo, &["add", "."]);
    common::run_git(&repo, &["commit", "-q", "-m", "initial"]);

    // Modify real code, ignored golden fixture, and unignored minified fixture.
    fs::write(repo.join("src.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();
    fs::write(
        repo.join("tests/golden/a.json"),
        format!(r#"{{"g":"{}"}}"#, "g".repeat(250_000)),
    )
    .unwrap();
    fs::write(
        repo.join("unignored_minified.json"),
        format!(r#"{{"u":"{}"}}"#, "u".repeat(250_000)),
    )
    .unwrap();

    let cmd_stdin_cap = dir.path().join("cmd-stdin.diff");
    let fake_cmd = write_script(
        dir.path(),
        "fake-cmd",
        &format!(
            "cat > \"{}\"\necho \"CMD REVIEW OK\"",
            cmd_stdin_cap.display()
        ),
    );
    let agy_stdin_cap = dir.path().join("agy-stdin.ndjson");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            "cat > \"{}\"\nprintf '%s\\n' '{{\"event\":\"result\",\"result\":{{\"status\":\"SUCCESS\",\"response\":\"AGY REVIEW OK\"}}}}'",
            agy_stdin_cap.display()
        ),
    );

    let user_cfg_path = dir.path().join("user-config.toml");
    let state_path = dir.path().join("local-state.json");
    fs::write(
        &user_cfg_path,
        format!(
            r#"
schema_version = 1
default_order = ["agy-gemini"]

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{fake_agy}"
model = "gemini-3-pro-high"
usage_check = "off"

[profiles.diff-cmd]
kind = "command"
bucket = "diff-cmd"
stdin_mode = "git_diff"
argv = ["{fake_cmd}"]

[profiles.tiny-cmd]
kind = "command"
bucket = "tiny-cmd"
stdin_mode = "git_diff"
max_stdin_bytes = 20
argv = ["{fake_cmd}"]
"#,
            fake_agy = fake_agy.display(),
            fake_cmd = fake_cmd.display(),
        ),
    )
    .unwrap();

    // 1. `agy-cli` via `--json`: succeeds, surfaces warnings + additive `diff_filter`, includes prompt block.
    let agy_json = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            user_cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--json",
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&agy_json),
        0,
        "stderr={}",
        String::from_utf8_lossy(&agy_json.stderr)
    );
    let env = parse_envelope(&agy_json);
    assert_eq!(env["ok"], true);
    let warnings = env["warnings"].as_array().unwrap();
    assert!(warnings.iter().any(|w| {
        w.as_str()
            .unwrap()
            .contains("excluded 1 file(s) matching [review].ignore")
    }));
    assert!(warnings.iter().any(|w| {
        w.as_str()
            .unwrap()
            .contains("omitted 1 oversized/minified file(s)")
    }));
    let df = &env["data"]["attempts"][0]["diff_filter"];
    assert_eq!(df["ignored_files_count"], 1);
    assert_eq!(df["omitted_files_count"], 1);
    assert_eq!(df["all_files_excluded"], false);

    // 2. Human mode prints warning lines on stderr.
    let agy_human = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            user_cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&agy_human), 0);
    let human_stderr = String::from_utf8_lossy(&agy_human.stderr);
    assert!(human_stderr.contains("warning: excluded 1 file(s) matching [review].ignore"));
    assert!(human_stderr.contains("warning: omitted 1 oversized/minified file(s)"));

    // 3. `command` (`stdin_mode = "git_diff"`) receives pure unified diff (no prose banner) + CLI warnings.
    fs::write(
        repo.join(".secondchair.toml"),
        "schema_version = 1\n[local]\nprofiles = [\"diff-cmd\"]\n[review]\nignore = [\"tests/golden/**\"]\n",
    )
    .unwrap();
    let cmd_json = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            user_cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--json",
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&cmd_json),
        0,
        "stderr={}",
        String::from_utf8_lossy(&cmd_json.stderr)
    );
    let cmd_env = parse_envelope(&cmd_json);
    assert_eq!(cmd_env["ok"], true);
    let cmd_warnings = cmd_env["warnings"].as_array().unwrap();
    assert!(cmd_warnings.iter().any(|w| {
        w.as_str()
            .unwrap()
            .contains("excluded 1 file(s) matching [review].ignore")
    }));
    assert!(cmd_warnings.iter().any(|w| {
        w.as_str()
            .unwrap()
            .contains("omitted 1 oversized/minified file(s)")
    }));
    let piped_diff = fs::read_to_string(&cmd_stdin_cap).unwrap();
    assert!(piped_diff.contains("pub fn v() -> i32 { 2 }"));
    assert!(!piped_diff.contains("tests/golden/a.json"));
    assert!(!piped_diff.contains("unignored_minified.json"));
    assert!(!piped_diff.contains("BEGIN OMITTED FILES"));

    // 4. Remaining normal source diff exceeding `max_stdin_bytes` still fails closed (exit 7).
    fs::write(
        repo.join(".secondchair.toml"),
        "schema_version = 1\n[local]\nprofiles = [\"tiny-cmd\"]\n[review]\nignore = [\"tests/golden/**\"]\n",
    )
    .unwrap();
    let over_json = bin()
        .current_dir(&repo)
        .args([
            "--user-config",
            user_cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--json",
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&over_json),
        i32::from(exit_code::ALL_PROVIDERS_FAILED)
    );
    let over_env = parse_envelope(&over_json);
    assert_eq!(over_env["ok"], false);
    assert!(
        over_env["data"]["attempts"][0]["outcome"]["reason"]
            .as_str()
            .unwrap()
            .contains("max_stdin_bytes")
    );
}

#[tokio::test]
async fn local_status_reports_next_slot_precedence_ages_and_retained_run_boundaries() {
    use chrono::TimeZone as _;
    use secondchair::cli::{Cli, execute, render_outcome};
    use secondchair::clock::Clock;
    use secondchair::env::EnvLookup;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    struct FixedClock(chrono::DateTime<Utc>);
    impl Clock for FixedClock {
        fn now(&self) -> chrono::DateTime<Utc> {
            self.0
        }
    }
    struct EmptyEnv;
    impl EnvLookup for EmptyEnv {
        fn get(&self, _key: &str) -> Option<String> {
            None
        }
        fn vars_with_prefix(&self, _prefix: &str) -> BTreeMap<String, String> {
            BTreeMap::new()
        }
    }

    let dir = tempdir().unwrap();
    let state_path = dir.path().join("local-state.json");
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"
schema_version = 1
default_order = ["hourly-blocked", "monthly-blocked", "shared-low", "shared-high"]
state_file = {state_path}

[profiles.hourly-blocked]
kind = "command"
bucket = "b-hourly"
hourly_cap = 2
rolling_7d_cap = 10
monthly_cap = 50
argv = ["claude"]

[profiles.monthly-blocked]
kind = "command"
bucket = "b-monthly"
hourly_cap = 2
rolling_7d_cap = 3
monthly_cap = 5
reset_day = 1
argv = ["claude"]

[profiles.shared-low]
kind = "command"
bucket = "b-shared"
monthly_cap = 10
credits_per_dispatch = 1
reset_day = 1
argv = ["claude"]

[profiles.shared-high]
kind = "command"
bucket = "b-shared"
monthly_cap = 10
credits_per_dispatch = 3
reset_day = 1
argv = ["claude"]

[profiles.impossible]
kind = "command"
bucket = "b-impossible"
monthly_cap = 5
credits_per_dispatch = 10
reset_day = 1
argv = ["claude"]
"#,
            state_path = toml_path(&state_path),
        ),
    )
    .unwrap();

    let now = Utc.with_ymd_and_hms(2026, 12, 18, 12, 0, 0).unwrap();
    let dec_start = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let jan_start = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();

    let mut state = LocalState::empty(now);
    // `b-hourly`: exact timestamp boundaries for retained_runs_{1h,24h,7d}, plus
    // hourly_cap=2 blocking at +45m > cooldown (+15m).
    state.buckets.insert(
        BucketId::try_from("b-hourly").unwrap(),
        LocalBucketState {
            cooldown_until: Some(now + TimeDelta::minutes(15)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some(CooldownReason::RateLimited),
            dispatch_timestamps: vec![
                now - TimeDelta::minutes(15), // in 1h (expires +45m)
                now - TimeDelta::minutes(5),  // in 1h (expires +55m)
                now - TimeDelta::hours(1),    // exact 1h boundary: retained_1h only
                now - TimeDelta::hours(1) - TimeDelta::seconds(1), // past 1h, in 24h
                now - TimeDelta::hours(24),   // exact 24h boundary: retained_24h
                now - TimeDelta::hours(24) - TimeDelta::seconds(1), // past 24h, in 7d
                now - TimeDelta::days(7),     // exact 7d boundary: retained_7d only
                now - TimeDelta::days(7) - TimeDelta::seconds(1), // past 7d: excluded everywhere
            ],
            monthly_window_start: Some(dec_start),
            monthly_count: 8,
            last_dispatched_at: Some(now - TimeDelta::minutes(5)),
            last_succeeded_at: Some(now - TimeDelta::minutes(15)),
        },
    );
    // `b-monthly`: cooldown (+20m), hourly (+50m), 7d (+4d), AND monthly (Jan 1) all active -> monthly wins.
    state.buckets.insert(
        BucketId::try_from("b-monthly").unwrap(),
        LocalBucketState {
            cooldown_until: Some(now + TimeDelta::minutes(20)),
            cooldown_kind: Some(CooldownKind::RateLimit),
            cooldown_reason: Some(CooldownReason::RateLimited),
            dispatch_timestamps: vec![
                now - TimeDelta::days(3),
                now - TimeDelta::minutes(10),
                now - TimeDelta::minutes(2),
            ],
            monthly_window_start: Some(dec_start),
            monthly_count: 5,
            last_dispatched_at: Some(now - TimeDelta::minutes(2)),
            last_succeeded_at: None,
        },
    );
    // `b-shared`: monthly_count=9/10; `shared-low` (1 credit) still fits, so bucket next_slot_at is None.
    state.buckets.insert(
        BucketId::try_from("b-shared").unwrap(),
        LocalBucketState {
            monthly_window_start: Some(dec_start),
            monthly_count: 9,
            ..Default::default()
        },
    );
    fs::write(&state_path, state.to_json_bytes().unwrap()).unwrap();

    let clock = Arc::new(FixedClock(now));
    let env = Arc::new(EmptyEnv);

    let json_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--json",
        "--user-config",
        user_cfg.to_str().unwrap(),
        "status",
    ])
    .unwrap();
    let exec = execute(&json_cli, dir.path(), env.clone(), clock.clone())
        .await
        .unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    assert_eq!(
        render_outcome(&json_cli, now, Ok(exec), &mut out, &mut err).unwrap(),
        0
    );
    let parsed: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(parsed["schema_version"], 1);
    let buckets = parsed["data"]["buckets"].as_array().unwrap();

    let b_hourly = buckets.iter().find(|b| b["bucket"] == "b-hourly").unwrap();
    assert_eq!(b_hourly["hourly_count"], 2);
    assert_eq!(b_hourly["rolling_7d_count"], 6);
    assert_eq!(b_hourly["retained_runs_1h"], 3);
    assert_eq!(b_hourly["retained_runs_24h"], 5);
    assert_eq!(b_hourly["retained_runs_7d"], 7);
    assert_eq!(
        b_hourly["next_slot_at"],
        (now + TimeDelta::minutes(45)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    assert_eq!(b_hourly["next_slot_in_seconds"], 45 * 60);
    assert_eq!(b_hourly["last_dispatched_age_seconds"], 5 * 60);
    assert_eq!(b_hourly["last_succeeded_age_seconds"], 15 * 60);

    let b_monthly = buckets.iter().find(|b| b["bucket"] == "b-monthly").unwrap();
    assert_eq!(
        b_monthly["next_slot_at"],
        jan_start.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );
    assert_eq!(
        b_monthly["next_slot_in_seconds"],
        (jan_start - now).num_seconds()
    );
    assert_eq!(b_monthly["last_dispatched_age_seconds"], 120);
    assert!(b_monthly.get("last_succeeded_age_seconds").is_none());

    let b_shared = buckets.iter().find(|b| b["bucket"] == "b-shared").unwrap();
    assert!(b_shared.get("next_slot_at").is_none());
    assert!(b_shared.get("next_slot_in_seconds").is_none());
    assert!(b_shared.get("next_slot_blocked_indefinitely").is_none());

    let b_imp = buckets
        .iter()
        .find(|b| b["bucket"] == "b-impossible")
        .unwrap();
    assert_eq!(b_imp["next_slot_blocked_indefinitely"], true);
    assert!(b_imp.get("next_slot_at").is_none());

    // Human mode surfaces retained runs, next slot countdown, blocked status, and last dispatch/success ages.
    let human_cli = Cli::try_parse_from_checked([
        "secondchair",
        "--user-config",
        user_cfg.to_str().unwrap(),
        "status",
    ])
    .unwrap();
    let human_exec = execute(&human_cli, dir.path(), env, clock).await.unwrap();
    let mut hout = Vec::new();
    let mut herr = Vec::new();
    assert_eq!(
        render_outcome(&human_cli, now, Ok(human_exec), &mut hout, &mut herr).unwrap(),
        0
    );
    let human_text = String::from_utf8(hout).unwrap();
    assert!(human_text.contains("RUNS (1H/24H/7D)"));
    assert!(human_text.contains("3/5/7"));
    assert!(human_text.contains("in 45m (2026-12-18T12:45:00Z)"));
    assert!(human_text.contains("blocked"));
    assert!(human_text.contains("5m ago"));
    assert!(human_text.contains("15m ago"));

    // End-to-end compiled binary smoke test with current wall-clock margins.
    let wall_now = truncate_seconds(Utc::now());
    let wall_state_path = dir.path().join("wall-state.json");
    let mut wall_state = LocalState::empty(wall_now);
    wall_state.buckets.insert(
        BucketId::try_from("b-hourly").unwrap(),
        LocalBucketState {
            dispatch_timestamps: vec![
                wall_now - TimeDelta::minutes(10),
                wall_now - TimeDelta::hours(6),
                wall_now - TimeDelta::days(3),
            ],
            last_dispatched_at: Some(wall_now - TimeDelta::minutes(10)),
            last_succeeded_at: Some(wall_now - TimeDelta::minutes(10)),
            ..Default::default()
        },
    );
    fs::write(&wall_state_path, wall_state.to_json_bytes().unwrap()).unwrap();

    let bin_out = bin()
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            wall_state_path.to_str().unwrap(),
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&bin_out), 0);
    let bin_env = parse_envelope(&bin_out);
    let bin_b = bin_env["data"]["buckets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["bucket"] == "b-hourly")
        .unwrap();
    assert_eq!(bin_b["retained_runs_1h"], 1);
    assert_eq!(bin_b["retained_runs_24h"], 2);
    assert_eq!(bin_b["retained_runs_7d"], 3);
    assert!(bin_b["last_dispatched_age_seconds"].as_u64().unwrap() >= 600);
}

#[cfg(unix)]
#[test]
fn run_profile_and_exclude_subset_selection_order_dry_run_and_errors() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let marker_first = dir.path().join("ran-first");
    let marker_second = dir.path().join("ran-second");
    let marker_hidden = dir.path().join("ran-hidden");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo, "main");

    let stub_first = write_script(
        dir.path(),
        "stub-first",
        &format!(
            "printf 'first' > {}\nprintf 'first ok\\n'",
            sh_quote(&marker_first)
        ),
    );
    let stub_second = write_script(
        dir.path(),
        "stub-second",
        &format!(
            "printf 'second' > {}\nprintf 'second ok\\n'",
            sh_quote(&marker_second)
        ),
    );
    let stub_hidden = write_script(
        dir.path(),
        "stub-hidden",
        &format!(
            "printf 'hidden' > {}\nprintf 'hidden ok\\n'",
            sh_quote(&marker_hidden)
        ),
    );

    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\ndefault_order = [\"first\", \"second\", \"hidden\"]\n\n\
             [profiles.first]\nkind = \"command\"\nbucket = \"first\"\nargv = [{}]\n\n\
             [profiles.second]\nkind = \"command\"\nbucket = \"second\"\nargv = [{}]\n\n\
             [profiles.hidden]\nkind = \"command\"\nbucket = \"hidden\"\nargv = [{}]\n",
            toml_path(&stub_first),
            toml_path(&stub_second),
            toml_path(&stub_hidden),
        ),
    )
    .unwrap();
    fs::write(
        repo.join(".secondchair.toml"),
        "schema_version = 1\n[local]\nprofiles = [\"first\", \"second\"]\n",
    )
    .unwrap();

    let run_with = |extra: &[&str], state_name: &str| -> (i32, Value) {
        let state_file = dir.path().join("state").join(state_name);
        let mut cmd = bin();
        cmd.current_dir(&repo)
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
            ])
            .args(extra);
        let out = cmd.output().unwrap();
        (exit_status_code(&out), parse_envelope(&out))
    };

    // --profile second runs only second.
    let (code, env) = run_with(&["--profile", "second"], "s1.json");
    assert_eq!(code, 0, "env: {env}");
    assert_eq!(env["data"]["profile"], "second");
    assert!(!marker_first.exists());
    assert!(marker_second.exists());
    assert!(!marker_hidden.exists());
    fs::remove_file(&marker_second).unwrap();

    // --exclude first skips first and runs second.
    let (code, env) = run_with(&["--exclude", "first"], "s2.json");
    assert_eq!(code, 0, "env: {env}");
    assert_eq!(env["data"]["profile"], "second");
    assert!(!marker_first.exists());
    assert!(marker_second.exists());
    fs::remove_file(&marker_second).unwrap();

    // --profile second --profile first preserves resolved cascade order [first, second].
    let (code, env) = run_with(&["--profile", "second", "--profile", "first"], "s3.json");
    assert_eq!(code, 0, "env: {env}");
    assert_eq!(env["data"]["profile"], "first");
    assert!(marker_first.exists());
    assert!(!marker_second.exists());
    fs::remove_file(&marker_first).unwrap();

    // --dry-run selects from the filtered subset without executing stubs.
    let (code, env) = run_with(&["--dry-run", "--profile", "second"], "s4.json");
    assert_eq!(code, 0, "env: {env}");
    assert_eq!(env["data"]["action"], "dry_run_selected");
    assert_eq!(env["data"]["profile"], "second");
    assert!(!marker_first.exists());
    assert!(!marker_second.exists());

    // Strict ADR-006 subset: profile in user.profiles but absent from [local].profiles exits 2
    // without disclosing whether it exists in user.profiles.
    let (code_hidden, env_hidden) = run_with(&["--profile", "hidden"], "s5.json");
    let (code_ghost, env_ghost) = run_with(&["--profile", "never-existed"], "s6.json");
    assert_eq!(code_hidden, exit_code::USAGE_OR_VALIDATION as i32);
    assert_eq!(code_ghost, exit_code::USAGE_OR_VALIDATION as i32);
    let hidden_msg = env_hidden["error"]["message"].as_str().unwrap();
    let ghost_msg = env_ghost["error"]["message"].as_str().unwrap();
    assert!(!hidden_msg.contains("user.profiles"));
    assert!(!hidden_msg.contains("user config"));
    assert_eq!(
        hidden_msg.replace("hidden", "PROFILE"),
        ghost_msg.replace("never-existed", "PROFILE")
    );
    assert!(!marker_hidden.exists());

    // Unknown --exclude, overlap, exclude-all (exit 2, NOT exit 6), and --profile none.
    let (code, _) = run_with(&["--exclude", "never-existed"], "s7.json");
    assert_eq!(code, exit_code::USAGE_OR_VALIDATION as i32);
    let (code, _) = run_with(&["--profile", "first", "--exclude", "first"], "s8.json");
    assert_eq!(code, exit_code::USAGE_OR_VALIDATION as i32);
    let (code, env) = run_with(&["--exclude", "first", "--exclude", "second"], "s9.json");
    assert_eq!(code, exit_code::USAGE_OR_VALIDATION as i32, "env: {env}");
    let (code, _) = run_with(&["--profile", "none"], "s10.json");
    assert_eq!(code, exit_code::USAGE_OR_VALIDATION as i32);

    // Empty resolved chain: no filter flags -> exit 6; with --profile/--exclude -> exit 2.
    let empty_repo_cfg = dir.path().join("empty-repo.toml");
    fs::write(
        &empty_repo_cfg,
        "schema_version = 1\n[local]\nprofiles = []\n",
    )
    .unwrap();
    let run_empty = |extra: &[&str], state_name: &str| -> i32 {
        let state_file = dir.path().join("state").join(state_name);
        let out = bin()
            .current_dir(&repo)
            .env("HOME", &home)
            .args([
                "--json",
                "--config",
                empty_repo_cfg.to_str().unwrap(),
                "--user-config",
                user_cfg.to_str().unwrap(),
                "--state-file",
                state_file.to_str().unwrap(),
                "run",
                "--base",
                "main",
            ])
            .args(extra)
            .output()
            .unwrap();
        let code = exit_status_code(&out);
        let _ = parse_envelope(&out);
        code
    };
    assert_eq!(run_empty(&[], "e1.json"), exit_code::ALL_EXHAUSTED as i32);
    assert_eq!(
        run_empty(&["--profile", "first"], "e2.json"),
        exit_code::USAGE_OR_VALIDATION as i32
    );
    assert_eq!(
        run_empty(&["--exclude", "first"], "e3.json"),
        exit_code::USAGE_OR_VALIDATION as i32
    );

    // Malformed invocation after `--exclude run` still attributes error to command `"run"`.
    let bad_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args(["run", "--exclude", "run", "--bogus", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        exit_status_code(&bad_out),
        exit_code::USAGE_OR_VALIDATION as i32
    );
    let bad_env = parse_envelope(&bad_out);
    assert_eq!(bad_env["ok"], false);
    assert_eq!(bad_env["command"], "run");
}

#[cfg(unix)]
#[test]
fn run_profile_filters_apply_before_runtime_conflicts_fresh_and_coderabbit_yaml() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let instr_dir = repo.join(".coderabbit").join("instructions");
    fs::create_dir_all(&instr_dir).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo, "main");
    fs::write(instr_dir.join("guide.md"), "# Keep it tight\n").unwrap();

    // Symlinked `.coderabbit.yaml` must fail with exit 3 only when a `coderabbit-cli` profile
    // remains in the filtered chain.
    let outside_yaml = dir.path().join("outside.yaml");
    fs::write(&outside_yaml, "version: 3\n").unwrap();
    std::os::unix::fs::symlink(&outside_yaml, repo.join(".coderabbit.yaml")).unwrap();

    let cr_stub = write_script(
        dir.path(),
        "cr-stub",
        "printf '{\"type\":\"complete\",\"status\":\"review_completed\",\"reused\":false}\\n'",
    );
    let gp_stub = write_script(dir.path(), "gp-stub", "printf 'greptile ok\\n'");
    let cu_stub = write_script(
        dir.path(),
        "cu-stub",
        "printf '{\"type\":\"review.completed\",\"outcome\":\"clean\",\"elapsed_ms\":10,\"issues\":[]}\\n'",
    );
    let cmd_stub = write_script(dir.path(), "cmd-stub", "printf 'cmd ok\\n'");

    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            "schema_version = 1\n\
             default_order = [\"cr-conflict\", \"gp-conflict\", \"cu-conflict\", \"cr-clean\", \"cu-clean\", \"cmd\"]\n\n\
             [profiles.cr-conflict]\nkind = \"coderabbit-cli\"\nbucket = \"cr-c\"\nargv = [{cr}, \"review\", \"--agent\", \"-c\", \"extra.yaml\"]\n\n\
             [profiles.gp-conflict]\nkind = \"greptile-cli\"\nbucket = \"gp-c\"\nargv = [{gp}, \"review\", \"--instructions\", \"preset\"]\n\n\
             [profiles.cu-conflict]\nkind = \"cubic-cli\"\nbucket = \"cu-c\"\nargv = [{cu}, \"review\", \"--base\", \"{{base}}\", \"--output-format\", \"stream-json\", \"-p\", \"preset\"]\n\n\
             [profiles.cr-clean]\nkind = \"coderabbit-cli\"\nbucket = \"cr-ok\"\nargv = [{cr}, \"review\", \"--agent\"]\n\n\
             [profiles.cu-clean]\nkind = \"cubic-cli\"\nbucket = \"cu-ok\"\nargv = [{cu}, \"review\", \"--base\", \"{{base}}\", \"--output-format\", \"stream-json\"]\n\n\
             [profiles.cmd]\nkind = \"command\"\nbucket = \"cmd\"\nargv = [{cmd}]\n",
            cr = toml_path(&cr_stub),
            gp = toml_path(&gp_stub),
            cu = toml_path(&cu_stub),
            cmd = toml_path(&cmd_stub),
        ),
    )
    .unwrap();

    let run_with = |extra: &[&str], state_name: &str| -> (i32, Value) {
        let state_file = dir.path().join("state").join(state_name);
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
            ])
            .args(extra)
            .output()
            .unwrap();
        (exit_status_code(&out), parse_envelope(&out))
    };

    // Unfiltered hits CodeRabbit `-c` conflict (exit 2).
    let (code, env) = run_with(
        &["--instructions", ".coderabbit/instructions/guide.md"],
        "c1.json",
    );
    assert_eq!(code, exit_code::USAGE_OR_VALIDATION as i32);
    assert!(
        env["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cr-conflict")
    );

    // Excluding cr-conflict exposes gp-conflict `--instructions` conflict (exit 2).
    let (code, env) = run_with(
        &[
            "--exclude",
            "cr-conflict",
            "--instructions",
            ".coderabbit/instructions/guide.md",
        ],
        "c2.json",
    );
    assert_eq!(code, exit_code::USAGE_OR_VALIDATION as i32);
    assert!(
        env["error"]["message"]
            .as_str()
            .unwrap()
            .contains("gp-conflict")
    );

    // Excluding cr-conflict and gp-conflict exposes cu-conflict `-p` conflict (exit 2).
    let (code, env) = run_with(
        &[
            "--exclude",
            "cr-conflict",
            "--exclude",
            "gp-conflict",
            "--instructions",
            ".coderabbit/instructions/guide.md",
        ],
        "c3.json",
    );
    assert_eq!(code, exit_code::USAGE_OR_VALIDATION as i32);
    assert!(
        env["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cu-conflict")
    );

    // Including only cr-clean keeps `has_coderabbit_cli = true`, so symlinked `.coderabbit.yaml`
    // is refused with exit 3.
    let (code, _) = run_with(
        &[
            "--profile",
            "cr-clean",
            "--instructions",
            ".coderabbit/instructions/guide.md",
        ],
        "c4.json",
    );
    assert_eq!(code, exit_code::OVERWRITE_OR_SYMLINK as i32);

    // Excluding all conflicting profiles AND all coderabbit-cli profiles lets `--instructions`
    // succeed on cu-clean without touching symlinked `.coderabbit.yaml`.
    let (code, env) = run_with(
        &[
            "--exclude",
            "cr-conflict",
            "--exclude",
            "gp-conflict",
            "--exclude",
            "cu-conflict",
            "--exclude",
            "cr-clean",
            "--instructions",
            ".coderabbit/instructions/guide.md",
        ],
        "c5.json",
    );
    assert_eq!(code, 0, "env: {env}");
    assert_eq!(env["data"]["profile"], "cu-clean");

    // Excluding all `--fresh`-capable profiles (keeping only `cmd`) makes `--fresh` exit 2.
    let (code, env) = run_with(&["--profile", "cmd", "--fresh"], "c6.json");
    assert_eq!(code, exit_code::USAGE_OR_VALIDATION as i32);
    assert!(
        env["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--fresh")
    );

    // Keeping only `cmd` with `--instructions` exits 2 (no instructions-capable profile).
    let (code, env) = run_with(
        &[
            "--profile",
            "cmd",
            "--instructions",
            ".coderabbit/instructions/guide.md",
        ],
        "c7.json",
    );
    assert_eq!(code, exit_code::USAGE_OR_VALIDATION as i32);
    assert!(
        env["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--instructions")
    );
}

#[cfg(unix)]
#[test]
fn run_explain_zero_side_effects_zero_agy_execution_and_dry_run_unchanged() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    let fake_bin = dir.path().join("fake-bin");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();
    init_git_repo(&repo, "main");

    let agy_sentinel = dir.path().join("agy-was-executed");
    let fake_agy = write_script(
        &fake_bin,
        "agy",
        &format!("printf 'RAN' > {}\nexit 99\n", sh_quote(&agy_sentinel)),
    );
    let real_git = {
        use std::os::unix::fs::PermissionsExt as _;
        std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .map(|p| p.join("git"))
            .find(|p| {
                p.is_file()
                    && p.metadata()
                        .is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
            })
            .expect("real git executable on PATH")
    };
    let git_diff_sentinel = dir.path().join("git-diff-was-executed");
    let _fake_git = write_script(
        &fake_bin,
        "git",
        &format!(
            "for arg in \"$@\"; do\n  if [ \"$arg\" = \"diff\" ]; then\n    printf 'DIFF\\n' >> {}\n  fi\ndone\nexec {} \"$@\"\n",
            sh_quote(&git_diff_sentinel),
            sh_quote(&real_git),
        ),
    );
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"
schema_version = 1
default_order = ["agy-req", "agy-off"]

[profiles.agy-req]
kind = "agy-cli"
bucket = "agy-3p"
binary = {agy}
model = "claude-sonnet-5-5-high"
usage_check = "required"

[profiles.agy-off]
kind = "agy-cli"
bucket = "agy-gem"
binary = {agy}
model = "gemini-3-pro"
usage_check = "off"
"#,
            agy = toml_path(&fake_agy),
        ),
    )
    .unwrap();

    let missing_dir = dir.path().join("nonexistent-state-dir");
    let state_file = missing_dir.join("local-state.json");
    let lock_file = missing_dir.join("local-state.json.lock");
    let path_env = format!(
        "{}:{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // Run both `--explain` and `--explain --dry-run` with a bogus `--base` ref (proving
    // neither `git diff` nor `agy --no-server usage --json` is invoked and no dirs/files are created).
    for extra in [vec!["--explain"], vec!["--explain", "--dry-run"]] {
        let out = bin()
            .current_dir(&repo)
            .env("HOME", &home)
            .env("PATH", &path_env)
            .args([
                "--json",
                "--user-config",
                user_cfg.to_str().unwrap(),
                "--state-file",
                state_file.to_str().unwrap(),
                "run",
                "--base",
                "nonexistent-branch-for-explain",
            ])
            .args(&extra)
            .output()
            .unwrap();
        assert_eq!(
            exit_status_code(&out),
            0,
            "extra={extra:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!missing_dir.exists(), "must not create state dir");
        assert!(!state_file.exists(), "must not create local-state.json");
        assert!(!lock_file.exists(), "must not create lockfile");
        assert!(!agy_sentinel.exists(), "must not execute agy binary");
        assert!(!git_diff_sentinel.exists(), "must not invoke git diff");

        let env = parse_envelope(&out);
        assert_eq!(env["schema_version"], 1);
        assert_eq!(env["command"], "run");
        assert_eq!(env["ok"], true);
        assert!(env["error"].is_null());
        assert_eq!(env["data"]["action"], "explain");
        assert_eq!(env["data"]["state_exists"], false);
        assert_eq!(env["data"]["selected"], "agy-req");

        let profiles = env["data"]["profiles"].as_array().unwrap();
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0]["profile"], "agy-req");
        assert_eq!(profiles[0]["kind"], "agy-cli");
        assert_eq!(profiles[0]["ready"], true);
        assert_eq!(profiles[0]["usage_check_mode"], "required");
        assert_eq!(profiles[0]["usage_check_skipped"], true);

        assert_eq!(profiles[1]["profile"], "agy-off");
        assert_eq!(profiles[1]["kind"], "agy-cli");
        assert_eq!(profiles[1]["ready"], true);
        assert_eq!(profiles[1]["usage_check_mode"], "off");
        assert_eq!(profiles[1]["usage_check_skipped"], false);
    }

    // Plain `--dry-run` (without `--explain`) remains untouched (`schema_version = 1`).
    let dry_out = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .env("PATH", &path_env)
        .args([
            "--json",
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--dry-run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&dry_out), 0);
    let dry_env = parse_envelope(&dry_out);
    assert_eq!(dry_env["schema_version"], 1);
    assert_eq!(dry_env["data"]["action"], "dry_run_selected");
    assert_eq!(dry_env["data"]["profile"], "agy-req");
    assert!(!agy_sentinel.exists());
    assert!(!missing_dir.exists());
}

#[cfg(unix)]
#[test]
fn run_explain_full_chain_simulation_exit_codes_and_subtle_edge_cases() {
    use chrono::{Datelike, Duration, SecondsFormat, Utc};

    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo, "main");

    let now = Utc::now();
    // Pick a `reset_day` at least 13 days away from `now` so `month_end` is
    // strictly beyond `cd_until` (+15m) and cannot roll over mid-test on any
    // calendar date (including Feb 28/29 and UTC month-end midnight).
    let reset_day: u8 = if now.day() <= 14 { 28 } else { 14 };
    let (month_start, month_end) = secondchair::quota::monthly_window_bounds(
        now,
        secondchair::types::ResetDay::new(reset_day).unwrap(),
    )
    .unwrap();

    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"
schema_version = 1
default_order = ["ready", "cooldown", "hourly", "monthly", "shared-cheap", "shared-expensive", "shared-impossible", "masked"]

[profiles.ready]
kind = "command"
bucket = "b-ready"
hourly_cap = 3
rolling_7d_cap = 10
monthly_cap = 20
reset_day = {reset_day}
argv = ["echo", "ready"]

[profiles.cooldown]
kind = "command"
bucket = "b-cooldown"
hourly_cap = 3
argv = ["echo", "cooldown"]

[profiles.hourly]
kind = "command"
bucket = "b-hourly"
hourly_cap = 2
rolling_7d_cap = 10
argv = ["echo", "hourly"]

[profiles.monthly]
kind = "command"
bucket = "b-monthly"
monthly_cap = 5
reset_day = {reset_day}
argv = ["echo", "monthly"]

[profiles.shared-cheap]
kind = "command"
bucket = "b-shared"
monthly_cap = 5
reset_day = {reset_day}
credits_per_dispatch = 1
argv = ["echo", "cheap"]

[profiles.shared-expensive]
kind = "command"
bucket = "b-shared"
monthly_cap = 5
reset_day = {reset_day}
credits_per_dispatch = 3
argv = ["echo", "expensive"]

[profiles.shared-impossible]
kind = "command"
bucket = "b-shared"
monthly_cap = 5
reset_day = {reset_day}
credits_per_dispatch = 6
argv = ["echo", "impossible"]

[profiles.masked]
kind = "command"
bucket = "b-masked"
monthly_cap = 5
reset_day = {reset_day}
argv = ["echo", "masked"]
"#
        ),
    )
    .unwrap();

    let cd_until = now + Duration::minutes(15);
    let short_cd = now + Duration::minutes(5);
    let ts_recent_1 = now - Duration::minutes(10);
    let ts_recent_2 = now - Duration::minutes(5);
    let ts_old_3d = now - Duration::days(3);
    let fmt = |ts: chrono::DateTime<Utc>| ts.to_rfc3339_opts(SecondsFormat::Secs, true);

    let state_file = dir.path().join("local-state.json");
    let state_json = serde_json::json!({
        "schema_version": 1,
        "updated_at": fmt(now),
        "buckets": {
            "b-ready": {
                "dispatch_timestamps": [fmt(ts_recent_1), fmt(ts_old_3d)],
                "monthly_window_start": fmt(month_start),
                "monthly_count": 2
            },
            "b-cooldown": {
                "cooldown_until": fmt(cd_until),
                "cooldown_kind": "rate_limit",
                "cooldown_reason": "rate_limited",
                "dispatch_timestamps": [fmt(ts_recent_1)]
            },
            "b-hourly": {
                "dispatch_timestamps": [fmt(ts_recent_1), fmt(ts_recent_2), fmt(ts_old_3d)]
            },
            "b-monthly": {
                "monthly_window_start": fmt(month_start),
                "monthly_count": 5
            },
            "b-shared": {
                "monthly_window_start": fmt(month_start),
                "monthly_count": 3
            },
            "b-masked": {
                "cooldown_until": fmt(short_cd),
                "cooldown_kind": "rate_limit",
                "cooldown_reason": "rate_limited",
                "monthly_window_start": fmt(month_start),
                "monthly_count": 5
            }
        },
        "active_reservations": {}
    });
    fs::write(&state_file, serde_json::to_vec(&state_json).unwrap()).unwrap();

    let run_explain = |extra: &[&str]| -> std::process::Output {
        bin()
            .current_dir(&repo)
            .env("HOME", &home)
            .args([
                "--json",
                "--user-config",
                user_cfg.to_str().unwrap(),
                "--state-file",
                state_file.to_str().unwrap(),
                "run",
                "--explain",
                "--base",
                "main",
            ])
            .args(extra)
            .output()
            .unwrap()
    };

    // 1. Chain `[ready, cooldown, hourly]` -> all 3 emitted, `selected == "ready"`, exit 0.
    let out = run_explain(&[
        "--profile",
        "ready",
        "--profile",
        "cooldown",
        "--profile",
        "hourly",
    ]);
    assert_eq!(exit_status_code(&out), 0);
    let env = parse_envelope(&out);
    assert_eq!(env["ok"], true);
    assert!(env["error"].is_null());
    assert_eq!(env["data"]["selected"], "ready");
    let profs = env["data"]["profiles"].as_array().unwrap();
    assert_eq!(profs.len(), 3);

    assert_eq!(profs[0]["profile"], "ready");
    assert_eq!(profs[0]["ready"], true);
    assert!(profs[0].get("skip_reason").is_none());
    assert_eq!(profs[0]["hourly_used"], 1);
    assert_eq!(profs[0]["hourly_cap"], 3);
    assert_eq!(profs[0]["rolling_7d_used"], 2);
    assert_eq!(profs[0]["rolling_7d_cap"], 10);
    assert_eq!(profs[0]["monthly_used"], 2);
    assert_eq!(profs[0]["monthly_cap"], 20);
    assert!(profs[0].get("next_slot_at").is_none());

    assert_eq!(profs[1]["profile"], "cooldown");
    assert_eq!(profs[1]["ready"], false);
    assert_eq!(profs[1]["skip_reason"]["skip_reason"], "cooldown");
    assert_eq!(profs[1]["next_slot_at"], fmt(cd_until));
    assert!(profs[1]["next_slot_in_seconds"].as_u64().unwrap() > 0);

    assert_eq!(profs[2]["profile"], "hourly");
    assert_eq!(profs[2]["ready"], false);
    assert_eq!(
        profs[2]["skip_reason"]["skip_reason"],
        "hourly_cap_exceeded"
    );
    assert_eq!(profs[2]["hourly_used"], 2);
    assert_eq!(profs[2]["hourly_cap"], 2);
    assert_eq!(profs[2]["rolling_7d_used"], 3);
    assert_eq!(
        profs[2]["next_slot_at"],
        fmt(ts_recent_1 + Duration::hours(1))
    );

    // 2. Chain `[cooldown, monthly]` -> both emitted, `selected == null`, exit 6, `all_exhausted`.
    let out_exh = run_explain(&["--profile", "cooldown", "--profile", "monthly"]);
    assert_eq!(
        exit_status_code(&out_exh),
        i32::from(exit_code::ALL_EXHAUSTED)
    );
    let env_exh = parse_envelope(&out_exh);
    assert_eq!(env_exh["ok"], false);
    assert!(env_exh["data"]["selected"].is_null());
    assert_eq!(env_exh["data"]["profiles"].as_array().unwrap().len(), 2);
    assert_eq!(env_exh["error"]["code"], "all_exhausted");
    assert_eq!(env_exh["error"]["exit_code"], 6);
    assert_eq!(env_exh["error"]["retryable"], true);
    assert_eq!(env_exh["error"]["retry_at"], fmt(cd_until));

    // 3. Shared bucket with differing `credits_per_dispatch` + indefinite block without deduction.
    let out_shared = run_explain(&[
        "--profile",
        "shared-cheap",
        "--profile",
        "shared-expensive",
        "--profile",
        "shared-impossible",
    ]);
    assert_eq!(exit_status_code(&out_shared), 0);
    let env_shared = parse_envelope(&out_shared);
    assert_eq!(env_shared["data"]["selected"], "shared-cheap");
    let shared_profs = env_shared["data"]["profiles"].as_array().unwrap();
    assert_eq!(shared_profs[0]["ready"], true);
    assert_eq!(shared_profs[0]["credits_per_dispatch"], 1);
    assert_eq!(shared_profs[0]["monthly_used"], 3);

    assert_eq!(shared_profs[1]["ready"], false);
    assert_eq!(shared_profs[1]["credits_per_dispatch"], 3);
    assert_eq!(shared_profs[1]["monthly_used"], 3);
    assert_eq!(
        shared_profs[1]["skip_reason"]["skip_reason"],
        "monthly_cap_exceeded"
    );
    assert_eq!(shared_profs[1]["next_slot_at"], fmt(month_end));
    assert!(
        shared_profs[1]
            .get("next_slot_blocked_indefinitely")
            .is_none()
    );

    assert_eq!(shared_profs[2]["ready"], false);
    assert_eq!(shared_profs[2]["credits_per_dispatch"], 6);
    assert_eq!(shared_profs[2]["monthly_used"], 3);
    assert_eq!(shared_profs[2]["next_slot_blocked_indefinitely"], true);
    assert!(shared_profs[2].get("next_slot_at").is_none());

    // Indefinitely blocked profile alone -> exit 6, `retryable == false`, no `retry_at`.
    let out_imp = run_explain(&["--profile", "shared-impossible"]);
    assert_eq!(
        exit_status_code(&out_imp),
        i32::from(exit_code::ALL_EXHAUSTED)
    );
    let env_imp = parse_envelope(&out_imp);
    assert_eq!(env_imp["error"]["code"], "all_exhausted");
    assert_eq!(env_imp["error"]["retryable"], false);
    assert!(env_imp["error"].get("retry_at").is_none());

    // 4. Short cooldown masking a longer monthly cap: `skip_reason` is Cooldown,
    //    while `next_slot_at` reflects the longer monthly cap (month_end > short_cd).
    let out_masked = run_explain(&["--profile", "masked"]);
    assert_eq!(
        exit_status_code(&out_masked),
        i32::from(exit_code::ALL_EXHAUSTED)
    );
    let env_masked = parse_envelope(&out_masked);
    let masked = &env_masked["data"]["profiles"][0];
    assert_eq!(masked["skip_reason"]["skip_reason"], "cooldown");
    assert_eq!(masked["skip_reason"]["until"], fmt(short_cd));
    assert_eq!(masked["next_slot_at"], fmt(month_end));
    assert_eq!(env_masked["error"]["retry_at"], fmt(month_end));

    // 5. Human output works cleanly for both selected (exit 0) and exhausted (exit 6).
    let human_ok = bin()
        .current_dir(&repo)
        .env("HOME", &home)
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "run",
            "--explain",
            "--base",
            "main",
            "--profile",
            "ready",
            "--profile",
            "cooldown",
        ])
        .output()
        .unwrap();
    assert_eq!(exit_status_code(&human_ok), 0);
    let human_stdout = String::from_utf8(human_ok.stdout).unwrap();
    assert!(human_stdout.contains("explain: would select profile `ready` (bucket `b-ready`)"));
    assert!(human_stdout.contains("PROFILE"));
    assert!(human_stdout.contains("cooldown"));
}

#[cfg(unix)]
#[test]
fn run_explain_all_five_adapters_fresh_and_instructions_matrix() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo, "main");

    let cr_yaml_sentinel = "CR_YAML_BODY_SENTINEL_NEVER_LEAK";
    let small_sentinel = "SMALL_GUIDE_BODY_SENTINEL_NEVER_LEAK";
    fs::write(
        repo.join(".coderabbit.yaml"),
        format!("reviews:\n  profile: chill\n# {cr_yaml_sentinel}\n"),
    )
    .unwrap();
    fs::write(
        repo.join("small.md"),
        format!("Use BTreeMap.\n{small_sentinel}\n"),
    )
    .unwrap();
    fs::write(repo.join("medium.md"), "a".repeat(2_500)).unwrap();
    fs::write(repo.join("large.md"), "b".repeat(25 * 1024)).unwrap();
    fs::write(repo.join("huge.md"), "c".repeat(260 * 1024)).unwrap();

    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        r#"
schema_version = 1
default_order = ["cr-plain", "cr-fresh", "gr", "cub", "agy", "cmd"]

[profiles.cr-plain]
kind = "coderabbit-cli"
bucket = "cr"
argv = ["coderabbit", "review", "--agent", "--base", "{base}"]

[profiles.cr-fresh]
kind = "coderabbit-cli"
bucket = "cr"
argv = ["coderabbit", "review", "--agent", "--fresh", "--base", "{base}"]

[profiles.gr]
kind = "greptile-cli"
bucket = "gr"

[profiles.cub]
kind = "cubic-cli"
bucket = "cub"

[profiles.agy]
kind = "agy-cli"
bucket = "agy-3p"
model = "claude-sonnet-5-5-high"

[profiles.cmd]
kind = "command"
bucket = "cmd"
argv = ["echo", "cmd"]
"#,
    )
    .unwrap();
    let state_file = dir.path().join("state.json");

    let run_explain = |extra: &[&str]| -> (i32, Value, String) {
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
                "--explain",
                "--base",
                "main",
            ])
            .args(extra)
            .output()
            .unwrap();
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (exit_status_code(&out), parse_envelope(&out), combined)
    };

    let find_profile = |env: &Value, id: &str| -> Value {
        env["data"]["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["profile"] == id)
            .unwrap()
            .clone()
    };

    // 1. All 5 adapters with `--fresh --instructions small.md` + `.coderabbit.yaml` present.
    let (code, env, combined) = run_explain(&["--fresh", "--instructions", "small.md"]);
    assert_eq!(code, 0, "env={env}");
    assert!(!combined.contains(cr_yaml_sentinel));
    assert!(!combined.contains(small_sentinel));

    let cr_plain = find_profile(&env, "cr-plain");
    assert_eq!(cr_plain["fresh_effect"], "applied");
    assert_eq!(cr_plain["instructions_effect"]["status"], "applied");
    assert_eq!(
        cr_plain["instructions_effect"]["prepends_coderabbit_yaml"],
        true
    );

    let cr_fresh = find_profile(&env, "cr-fresh");
    assert_eq!(cr_fresh["fresh_effect"], "already_in_argv");
    assert_eq!(cr_fresh["instructions_effect"]["status"], "applied");
    assert_eq!(
        cr_fresh["instructions_effect"]["prepends_coderabbit_yaml"],
        true
    );

    let gr = find_profile(&env, "gr");
    assert_eq!(gr["fresh_effect"], "ignored");
    assert_eq!(gr["instructions_effect"]["status"], "applied");
    assert!(
        gr["instructions_effect"]
            .get("prepends_coderabbit_yaml")
            .is_none()
    );

    let cub = find_profile(&env, "cub");
    assert_eq!(cub["fresh_effect"], "natively_fresh");
    assert_eq!(cub["instructions_effect"]["status"], "applied");

    let agy = find_profile(&env, "agy");
    assert_eq!(agy["fresh_effect"], "natively_fresh");
    assert_eq!(agy["instructions_effect"]["status"], "applied");

    let cmd = find_profile(&env, "cmd");
    assert_eq!(cmd["fresh_effect"], "ignored");
    assert_eq!(cmd["instructions_effect"]["status"], "ignored");

    // 2. `medium.md` (> 2,000 UTF-16, <= 24 KiB UTF-8): Greptile omits (`too_long`), cubic & agy apply.
    let (code, env, _) = run_explain(&["--instructions", "medium.md"]);
    assert_eq!(code, 0);
    assert_eq!(
        find_profile(&env, "gr")["instructions_effect"],
        serde_json::json!({"status": "omitted", "reason": "too_long"})
    );
    assert_eq!(
        find_profile(&env, "cub")["instructions_effect"],
        serde_json::json!({"status": "applied"})
    );
    assert_eq!(
        find_profile(&env, "agy")["instructions_effect"],
        serde_json::json!({"status": "applied"})
    );

    // 3. `large.md` (> 24 KiB UTF-8, <= 256 KiB UTF-8): Greptile & cubic omit (`too_long`), agy applies.
    let (code, env, _) = run_explain(&["--instructions", "large.md"]);
    assert_eq!(code, 0);
    assert_eq!(
        find_profile(&env, "gr")["instructions_effect"],
        serde_json::json!({"status": "omitted", "reason": "too_long"})
    );
    assert_eq!(
        find_profile(&env, "cub")["instructions_effect"],
        serde_json::json!({"status": "omitted", "reason": "too_long"})
    );
    assert_eq!(
        find_profile(&env, "agy")["instructions_effect"],
        serde_json::json!({"status": "applied"})
    );

    // 4. `huge.md` (> 256 KiB): fails exit 2 with `agy` in chain, succeeds when `--exclude agy`.
    let (code, env, _) = run_explain(&["--instructions", "huge.md"]);
    assert_eq!(code, i32::from(exit_code::USAGE_OR_VALIDATION));
    assert_eq!(env["error"]["code"], "validation_error");

    let (code, env, _) = run_explain(&["--exclude", "agy", "--instructions", "huge.md"]);
    assert_eq!(code, 0);
    assert_eq!(
        find_profile(&env, "cr-plain")["instructions_effect"]["status"],
        "applied"
    );
    assert_eq!(
        find_profile(&env, "gr")["instructions_effect"],
        serde_json::json!({"status": "omitted", "reason": "too_long"})
    );
    assert_eq!(
        find_profile(&env, "cub")["instructions_effect"],
        serde_json::json!({"status": "omitted", "reason": "too_long"})
    );

    // 5. Edge case #3: `.coderabbit.yaml`-only `--instructions` combined with `--exclude`:
    //    removing the `coderabbit-cli` profiles leaves `gr`/`cub` with `only_coderabbit_config`
    //    warnings and `agy` silently skipped (no warning mentioning `agy`), leaking zero body.
    let (code, env_all, combined_all) = run_explain(&["--instructions", ".coderabbit.yaml"]);
    assert_eq!(code, 0);
    assert!(!combined_all.contains(cr_yaml_sentinel));
    assert_eq!(
        find_profile(&env_all, "cr-plain")["instructions_effect"],
        serde_json::json!({"status": "applied"})
    );

    let (code, env_no_cr, combined_no_cr) = run_explain(&[
        "--exclude",
        "cr-plain",
        "--exclude",
        "cr-fresh",
        "--exclude",
        "cmd",
        "--instructions",
        ".coderabbit.yaml",
    ]);
    assert_eq!(code, 0);
    assert!(!combined_no_cr.contains(cr_yaml_sentinel));
    assert_eq!(env_no_cr["data"]["selected"], "gr");
    for id in ["gr", "cub", "agy"] {
        assert_eq!(
            find_profile(&env_no_cr, id)["instructions_effect"],
            serde_json::json!({"status": "omitted", "reason": "only_coderabbit_config"})
        );
    }
    let warnings_text = env_no_cr["warnings"].to_string();
    assert!(warnings_text.contains("greptile-cli"));
    assert!(warnings_text.contains("cubic-cli"));
    assert!(!warnings_text.contains("agy"));

    // `agy` alone with `.coderabbit.yaml`-only: silent skip (empty warnings) + omitted effect.
    let (code, env_agy_only, combined_agy) =
        run_explain(&["--profile", "agy", "--instructions", ".coderabbit.yaml"]);
    assert_eq!(code, 0);
    assert!(!combined_agy.contains(cr_yaml_sentinel));
    assert_eq!(env_agy_only["warnings"], serde_json::json!([]));
    assert_eq!(
        find_profile(&env_agy_only, "agy")["instructions_effect"],
        serde_json::json!({"status": "omitted", "reason": "only_coderabbit_config"})
    );
}

#[cfg(unix)]
#[test]
fn run_explain_redacts_all_config_and_secret_sentinels() {
    use chrono::{Duration, SecondsFormat, Utc};

    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    let home = dir.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo, "main");

    let argv_sentinel = "SENTINEL_ARGV_SECRET_991";
    let binary_sentinel = "SENTINEL_BINARY_PATH_992";
    let api_key_env_name = "SENTINEL_API_KEY_ENV_NAME_993";
    let api_key_env_val = "SENTINEL_API_KEY_ENV_VAL_994";
    let passthrough_name = "SENTINEL_PASSTHROUGH_NAME_995";
    let passthrough_val = "SENTINEL_PASSTHROUGH_VAL_996";
    let rl_pattern_sentinel = "SENTINEL_RL_PATTERN_997";
    let prompt_sentinel = "SENTINEL_AGY_PROMPT_998";
    let instr_body_sentinel = "SENTINEL_INSTR_BODY_999";
    let cr_yaml_sentinel = "SENTINEL_CR_YAML_BODY_1000";
    let state_path_sentinel = "SENTINEL_STATE_PATH_1001";

    fs::write(
        repo.join(".coderabbit.yaml"),
        format!("reviews:\n  profile: chill\n# {cr_yaml_sentinel}\n"),
    )
    .unwrap();
    fs::write(
        repo.join("guide.md"),
        format!("Review carefully.\n{instr_body_sentinel}\n"),
    )
    .unwrap();

    let fake_binary = dir.path().join(binary_sentinel);
    let user_cfg = dir.path().join("user.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"
schema_version = 1
default_order = ["agy", "cmd"]

[profiles.agy]
kind = "agy-cli"
bucket = "b-agy"
binary = {binary}
model = "claude-sonnet-5-5-high"
prompt = "{prompt_sentinel}"
api_key_env = "{api_key_env_name}"
env_passthrough = ["{passthrough_name}"]

[profiles.cmd]
kind = "command"
bucket = "b-cmd"
argv = ["echo", "{argv_sentinel}"]
api_key_env = "{api_key_env_name}"
env_passthrough = ["{passthrough_name}"]
rate_limit_patterns = ["{rl_pattern_sentinel}"]
"#,
            binary = toml_path(&fake_binary),
        ),
    )
    .unwrap();

    let sentinels = [
        argv_sentinel,
        binary_sentinel,
        api_key_env_name,
        api_key_env_val,
        passthrough_name,
        passthrough_val,
        rl_pattern_sentinel,
        prompt_sentinel,
        instr_body_sentinel,
        cr_yaml_sentinel,
        state_path_sentinel,
    ];

    let state_ready = dir.path().join(format!("{state_path_sentinel}-ready.json"));
    let state_exhausted = dir
        .path()
        .join(format!("{state_path_sentinel}-exhausted.json"));
    let now = Utc::now();
    let cd = (now + Duration::minutes(10)).to_rfc3339_opts(SecondsFormat::Secs, true);
    fs::write(
        &state_exhausted,
        serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "updated_at": now.to_rfc3339_opts(SecondsFormat::Secs, true),
            "buckets": {
                "b-agy": { "cooldown_until": cd, "cooldown_kind": "rate_limit", "cooldown_reason": "rate_limited" },
                "b-cmd": { "cooldown_until": cd, "cooldown_kind": "rate_limit", "cooldown_reason": "rate_limited" }
            },
            "active_reservations": {}
        }))
        .unwrap(),
    )
    .unwrap();

    for (state, expected_exit) in [(&state_ready, 0), (&state_exhausted, 6)] {
        for json_args in [vec!["--json"], vec![]] {
            let out = bin()
                .current_dir(&repo)
                .env("HOME", &home)
                .env(api_key_env_name, api_key_env_val)
                .env(passthrough_name, passthrough_val)
                .args(&json_args)
                .args([
                    "--user-config",
                    user_cfg.to_str().unwrap(),
                    "--state-file",
                    state.to_str().unwrap(),
                    "run",
                    "--explain",
                    "--base",
                    "main",
                    "--fresh",
                    "--instructions",
                    "guide.md",
                ])
                .output()
                .unwrap();
            assert_eq!(exit_status_code(&out), expected_exit);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            for sentinel in sentinels {
                assert!(
                    !stdout.contains(sentinel),
                    "sentinel `{sentinel}` leaked to stdout (json={json_args:?}, exit={expected_exit}): {stdout}"
                );
                assert!(
                    !stderr.contains(sentinel),
                    "sentinel `{sentinel}` leaked to stderr (json={json_args:?}, exit={expected_exit}): {stderr}"
                );
            }
        }
    }
}
