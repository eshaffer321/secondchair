//! Integration tests for `secondchair doctor` (#45).
//!
//! Covers all Concrete Proof & Edge Case requirements:
//! 1. `0644` user config emits a permissions warning; symlinked dotfile user
//!    config is allowed; symlinked `local-state.json` and `.lock` are refused.
//! 2. Held `File::try_lock()` emits a lock-contention warning without blocking
//!    or modifying state (and missing state/lock creates zero files/dirs).
//! 3. Corrupt `local-state.json` and `.secondchair.toml` (plus symlinked
//!    `.secondchair.toml`) are reported clearly with zero writes and zero
//!    secret leakage.
//! 4. Stale workflow pin (`v0.2.0` vs binary version, both tag and SHA comment),
//!    unsafe `pull_request_target` + PR-head checkout, `cubic.yaml` / Sourcery
//!    native auto-review findings, and `sync --check` drift / obsolete lockfile
//!    entries appear in structured `--json` output.
//! 5. `--skip-versions` spawns zero subprocesses (neither profile binaries nor
//!    `git`), and trusted `--version` probes run under `env_clear()` + 5 s
//!    timeout with secret redaction.
//! 6. `wiremock` `--repo` tests cover `403` scope hints (`Pull requests: read`,
//!    `Checks: read`, `Actions variables`, `GET /user`), valid/corrupt/missing
//!    state budget tiers, strictly `GET`-only HTTP traffic, and sentinel
//!    token/key/argv non-leakage across human, `--json`, and tracing outputs.

#[cfg(unix)]
mod common;

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::{DateTime, TimeZone, Utc};
use secondchair::cli::init::{DEFAULT_ACTION_REF, render_starter_repo_config, render_workflow};
use secondchair::cli::workflow::WORKFLOW_TEMPLATE_VERSION;
use secondchair::cli::{
    Cli, TestEndpointOverrides, execute_with_test_urls, infer_json_and_command, render_outcome,
};
use secondchair::clock::Clock;
use secondchair::compiler::{SyncApplyOptions, apply_sync, plan_sync};
use secondchair::config::RepoConfig;
use secondchair::env::EnvLookup;
use secondchair::error::exit_code;
use secondchair::local::state::{LocalState, lock_path_for};
use secondchair::pr::state::{AttemptLedgerEntry, PR_STATE_SCHEMA_VERSION, PrState};
use secondchair::types::{CommitSha, PrNumber, ProviderName};
use serde_json::{Value, json};
use tempfile::tempdir;
use wiremock::matchers::{method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const READ_TOKEN_SENTINEL: &str = "ghs_doctor_read_sentinel_9F8E7D6C";
const WRITE_TOKEN_SENTINEL: &str = "github_pat_doctor_write_sentinel_1A2B3C";
const PROFILE_API_KEY_NAME: &str = "DOCTOR_SECRET_KEY_NAME_SENTINEL";
const PROFILE_API_KEY_VALUE: &str = "sk_doctor_profile_secret_val_778899";
const PROFILE_ARGV_SENTINEL: &str = "secret-argv-flag-sentinel-445566";
const UNRELATED_ENV_SENTINEL: &str = "unrelated_host_secret_must_not_leak_332211";
const CORRUPT_TOML_SENTINEL: &str = "corrupt_toml_secret_sentinel_112233";
const CORRUPT_STATE_SENTINEL: &str = "corrupt_state_secret_sentinel_998877";
const SHA_A: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA_PIN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

fn init_tracing() -> &'static LogBuffer {
    static BUFFER: OnceLock<LogBuffer> = OnceLock::new();
    BUFFER.get_or_init(|| {
        let buf = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("secondchair=trace"))
            .with_ansi(false)
            .with_target(true)
            .with_writer(buf.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber)
            .expect("no other test in doctor installs a global tracing subscriber");
        buf
    })
}

struct FixedClock(DateTime<Utc>);

impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

#[derive(Default)]
struct TestEnv(BTreeMap<String, String>);

impl TestEnv {
    fn with_pairs<I, K, V>(pairs: I) -> Self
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

fn fixed_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 28, 12, 0, 0).unwrap()
}

fn assert_no_sentinels(text: &str) {
    for sentinel in [
        READ_TOKEN_SENTINEL,
        WRITE_TOKEN_SENTINEL,
        PROFILE_API_KEY_NAME,
        PROFILE_API_KEY_VALUE,
        PROFILE_ARGV_SENTINEL,
        UNRELATED_ENV_SENTINEL,
        CORRUPT_TOML_SENTINEL,
        CORRUPT_STATE_SENTINEL,
    ] {
        assert!(
            !text.contains(sentinel),
            "leaked sentinel `{sentinel}` in output:\n{text}"
        );
    }
}

async fn run_doctor_cli(
    args: &[&str],
    cwd: &Path,
    env: TestEnv,
    overrides: TestEndpointOverrides,
) -> (u8, String, String) {
    let cli = Cli::try_parse_from_checked(args).expect("parse doctor cli");
    let now = fixed_now();
    let clock: Arc<dyn Clock> = Arc::new(FixedClock(now));
    let outcome = execute_with_test_urls(&cli, cwd, Arc::new(env), clock, overrides).await;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = render_outcome(&cli, now, outcome, &mut out, &mut err).expect("render outcome");
    let stdout = String::from_utf8(out).expect("utf-8 stdout");
    let stderr = String::from_utf8(err).expect("utf-8 stderr");
    (code, stdout, stderr)
}

fn parse_json_stdout(stdout: &str) -> Value {
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        1,
        "expected single JSON line on stdout, got:\n{stdout}"
    );
    let parsed: Value = serde_json::from_str(lines[0]).expect("valid JSON envelope");
    assert_eq!(parsed["schema_version"], 1);
    assert_eq!(parsed["command"], "doctor");
    parsed
}

fn find_check<'a>(envelope: &'a Value, id: &str) -> &'a Value {
    envelope["data"]["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("missing check `{id}` in:\n{envelope:#}"))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
fn write_tool(dir: &Path, name: &str, content: &str) -> PathBuf {
    let path = dir.join(name);
    common::write_executable(&path, content);
    path
}

fn pr_num(n: u64) -> PrNumber {
    PrNumber::new(NonZeroU64::new(n).expect("non-zero PR number"))
}

fn minimal_user_config(program: &str) -> String {
    format!(
        r#"schema_version = 1
default_order = ["tool"]

[profiles.tool]
kind = "command"
bucket = "tool"
argv = ["{program}", "--flag", "{PROFILE_ARGV_SENTINEL}"]
api_key_env = "{PROFILE_API_KEY_NAME}"
"#
    )
}

#[cfg(unix)]
#[tokio::test]
async fn user_config_permissions_dotfile_symlink_and_state_symlink_refusal() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir(&repo_dir).unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let tool = write_tool(&bin_dir, "my-tool", "#!/bin/sh\necho my-tool 1.0\n");
    let state_path = tmp.path().join("state").join("local-state.json");

    // 1. 0644 user config emits a permissions warning (exit 0).
    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, minimal_user_config(tool.to_str().unwrap())).unwrap();
    set_mode(&cfg_path, 0o644);

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, stderr) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::SUCCESS, "stderr:\n{stderr}");
    assert_no_sentinels(&stdout);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["local"]["user_config"]["valid"], true);
    assert_eq!(json["data"]["local"]["user_config"]["is_symlink"], false);
    assert_eq!(
        json["data"]["local"]["user_config"]["permissions_octal"],
        "0644"
    );
    assert_eq!(
        json["data"]["local"]["user_config"]["permissions_warning"],
        true
    );
    assert_eq!(find_check(&json, "local.user_config")["status"], "warn");
    // Missing local state must NOT create parent dirs, state file, or lock file.
    assert!(!state_path.parent().unwrap().exists());
    assert!(!state_path.exists());
    assert!(!lock_path_for(&state_path).exists());

    // 2. Symlinked dotfile user config (0600 target) is allowed and passes cleanly.
    let dotfiles_dir = tmp.path().join("dotfiles");
    fs::create_dir(&dotfiles_dir).unwrap();
    let dotfile_target = dotfiles_dir.join("secondchair.toml");
    fs::write(&dotfile_target, minimal_user_config(tool.to_str().unwrap())).unwrap();
    set_mode(&dotfile_target, 0o600);
    let symlinked_cfg = tmp.path().join("linked-config.toml");
    symlink(&dotfile_target, &symlinked_cfg).unwrap();

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            symlinked_cfg.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::SUCCESS);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["data"]["local"]["user_config"]["valid"], true);
    assert_eq!(json["data"]["local"]["user_config"]["is_symlink"], true);
    assert_eq!(
        json["data"]["local"]["user_config"]["permissions_octal"],
        "0600"
    );
    assert_eq!(
        json["data"]["local"]["user_config"]["permissions_warning"],
        false
    );
    assert_eq!(find_check(&json, "local.user_config")["status"], "pass");

    // 3. Symlinked local-state.json is refused (fail, exit 1).
    let state_dir = tmp.path().join("state");
    fs::create_dir(&state_dir).unwrap();
    let real_state = tmp.path().join("outside-state.json");
    let empty_bytes = LocalState::empty(fixed_now()).to_json_bytes().unwrap();
    fs::write(&real_state, &empty_bytes).unwrap();
    symlink(&real_state, &state_path).unwrap();

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            symlinked_cfg.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "doctor_failed");
    assert_eq!(json["error"]["retryable"], false);
    assert!(json["error"].get("retry_at").is_none());
    assert!(json["error"].get("remediation").is_none());
    assert_eq!(
        json["data"]["local"]["local_state"]["symlink_refused"],
        true
    );
    assert_eq!(json["data"]["local"]["local_state"]["valid"], false);
    assert_eq!(find_check(&json, "local.state_file")["status"], "fail");
    assert_eq!(fs::read(&real_state).unwrap(), empty_bytes);

    // 4. Symlinked local-state.json.lock is also refused.
    fs::remove_file(&state_path).unwrap();
    fs::write(&state_path, &empty_bytes).unwrap();
    set_mode(&state_path, 0o600);
    let lock_target = tmp.path().join("outside.lock");
    fs::write(&lock_target, b"").unwrap();
    let lock_path = lock_path_for(&state_path);
    symlink(&lock_target, &lock_path).unwrap();

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            symlinked_cfg.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    let json = parse_json_stdout(&stdout);
    assert_eq!(
        json["data"]["local"]["local_state"]["lock_status"],
        "symlink_refused"
    );
    assert_eq!(find_check(&json, "local.state_lock")["status"], "fail");
}

#[cfg(unix)]
#[tokio::test]
async fn held_state_lock_emits_contention_warning_without_blocking_or_modifying_state() {
    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir(&repo_dir).unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let tool = write_tool(&bin_dir, "my-tool", "#!/bin/sh\necho 1.0\n");

    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, minimal_user_config(tool.to_str().unwrap())).unwrap();
    set_mode(&cfg_path, 0o600);

    let state_path = tmp.path().join("local-state.json");
    let state_bytes = LocalState::empty(fixed_now()).to_json_bytes().unwrap();
    fs::write(&state_path, &state_bytes).unwrap();
    set_mode(&state_path, 0o600);

    let lock_path = lock_path_for(&state_path);
    let lock_holder = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .unwrap();
    set_mode(&lock_path, 0o600);
    lock_holder.lock().unwrap();

    let started = Instant::now();
    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "doctor blocked on held lock ({:?})",
        started.elapsed()
    );
    assert_eq!(code, exit_code::SUCCESS);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["ok"], true);
    assert_eq!(
        json["data"]["local"]["local_state"]["lock_status"],
        "contended"
    );
    assert_eq!(find_check(&json, "local.state_lock")["status"], "warn");
    assert_eq!(fs::read(&state_path).unwrap(), state_bytes);

    // Releasing the lock lets the next probe observe `available`.
    lock_holder.unlock().unwrap();
    drop(lock_holder);

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::SUCCESS);
    let json = parse_json_stdout(&stdout);
    assert_eq!(
        json["data"]["local"]["local_state"]["lock_status"],
        "available"
    );
    assert_eq!(find_check(&json, "local.state_lock")["status"], "pass");
}

#[cfg(unix)]
#[tokio::test]
async fn corrupt_local_state_and_repo_config_reported_clearly_with_zero_writes() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir(&repo_dir).unwrap();

    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, "schema_version = 1\ndefault_order = []\n").unwrap();
    set_mode(&cfg_path, 0o600);

    let state_path = tmp.path().join("local-state.json");
    let corrupt_state = format!("{{\"schema_version\": 1, \"broken\": \"{CORRUPT_STATE_SENTINEL}");
    fs::write(&state_path, &corrupt_state).unwrap();
    set_mode(&state_path, 0o600);

    let repo_cfg_path = repo_dir.join(".secondchair.toml");
    let corrupt_toml =
        format!("schema_version = 1\n[broken\nsecret = \"{CORRUPT_TOML_SENTINEL}\"\n");
    fs::write(&repo_cfg_path, &corrupt_toml).unwrap();

    let (code, stdout, stderr) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        TestEnv::default(),
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME, "stderr:\n{stderr}");
    assert_no_sentinels(&stdout);
    assert_no_sentinels(&stderr);

    let json = parse_json_stdout(&stdout);
    assert_eq!(json["ok"], false);
    assert_eq!(json["error"]["code"], "doctor_failed");
    assert_eq!(json["error"]["retryable"], false);
    assert!(json["error"].get("retry_at").is_none());
    assert!(json["error"].get("remediation").is_none());
    assert_eq!(json["data"]["local"]["local_state"]["valid"], false);
    assert_eq!(json["data"]["repo"]["config_exists"], true);
    assert_eq!(json["data"]["repo"]["config_valid"], false);
    assert_eq!(find_check(&json, "local.state_file")["status"], "fail");
    assert_eq!(find_check(&json, "repo.config")["status"], "fail");

    // Zero writes: corrupt files untouched, no lockfile or `.secondchair/` created.
    assert_eq!(fs::read_to_string(&state_path).unwrap(), corrupt_state);
    assert_eq!(fs::read_to_string(&repo_cfg_path).unwrap(), corrupt_toml);
    assert!(!lock_path_for(&state_path).exists());
    assert!(!repo_dir.join(".secondchair").exists());
    assert!(!repo_dir.join(".github").exists());

    // Symlinked `.secondchair.toml` is also refused cleanly.
    let outside_toml = tmp.path().join("outside.toml");
    fs::write(&outside_toml, render_starter_repo_config()).unwrap();
    fs::remove_file(&repo_cfg_path).unwrap();
    symlink(&outside_toml, &repo_cfg_path).unwrap();

    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        TestEnv::default(),
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["data"]["repo"]["config_symlink_refused"], true);
    assert_eq!(find_check(&json, "repo.config")["status"], "fail");
}

#[cfg(unix)]
#[tokio::test]
async fn stale_workflow_pin_cubic_sourcery_sync_obsolete_and_unsafe_fork_checkout() {
    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir(&repo_dir).unwrap();
    // Create a `.git` directory so pure-Rust worktree root detection resolves from subdirs too.
    fs::create_dir(repo_dir.join(".git")).unwrap();
    let sub_dir = repo_dir.join("nested").join("dir");
    fs::create_dir_all(&sub_dir).unwrap();

    let bin_dir = tmp.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let tool = write_tool(&bin_dir, "my-tool", "#!/bin/sh\necho 1.0\n");
    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, minimal_user_config(tool.to_str().unwrap())).unwrap();
    set_mode(&cfg_path, 0o600);
    let state_path = tmp.path().join("local-state.json");

    // First sync with coderabbit + cubic + sourcery, then remove coderabbit from
    // `.secondchair.toml` and re-sync without `--prune` so `.coderabbit.yaml`
    // remains as a genuine obsolete entry in `.secondchair/sync.lock`.
    let initial_repo_toml = r#"schema_version = 1

[sync]
enabled = true

[triggers.vendor_native]
auto_review = true

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true

[[providers]]
name = "cubic"
kind = "cubic"
enabled = true

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true
"#;
    let initial_parsed = RepoConfig::from_toml_str(initial_repo_toml).unwrap();
    let initial_plan = plan_sync(&repo_dir, &initial_parsed, &[]).unwrap();
    apply_sync(
        &repo_dir,
        &initial_plan,
        &initial_parsed.sync,
        SyncApplyOptions::default(),
        &FixedClock(fixed_now()),
    )
    .unwrap();

    // Now keep only cubic + sourcery enabled (leaving `.coderabbit.yaml` obsolete in sync.lock).
    let repo_toml = r#"schema_version = 1

[sync]
enabled = true

[triggers.vendor_native]
auto_review = true

[[providers]]
name = "cubic"
kind = "cubic"
enabled = true

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true
"#;
    fs::write(repo_dir.join(".secondchair.toml"), repo_toml).unwrap();
    let parsed_repo = RepoConfig::from_toml_str(repo_toml).unwrap();
    let plan = plan_sync(&repo_dir, &parsed_repo, &[]).unwrap();
    apply_sync(
        &repo_dir,
        &plan,
        &parsed_repo.sync,
        SyncApplyOptions::default(),
        &FixedClock(fixed_now()),
    )
    .unwrap();

    // Write workflow pinning stale tag `v0.2.0` (while current binary is v0.3.0+).
    let wf_dir = repo_dir.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let wf_yaml = render_workflow(&parsed_repo).replace(DEFAULT_ACTION_REF, "v0.2.0");
    fs::write(wf_dir.join("secondchair.yml"), &wf_yaml).unwrap();

    // Run from nested subdir to verify ancestor `.git` detection without spawning `git`.
    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, stderr) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(
        code,
        exit_code::SUCCESS,
        "stderr:\n{stderr}\nstdout:\n{stdout}"
    );
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["repo"]["config_valid"], true);
    assert_eq!(
        json["data"]["repo"]["sync"]["status"],
        "clean_with_obsolete"
    );
    assert_eq!(
        json["data"]["repo"]["sync"]["obsolete_kept"],
        json!([".coderabbit.yaml"])
    );
    assert_eq!(find_check(&json, "repo.sync")["status"], "warn");

    // Verify `cubic.yaml` active auto-review AND Sourcery dashboard findings are structured in `--json`.
    let findings = json["data"]["repo"]["native_auto_review_findings"]
        .as_array()
        .unwrap();
    assert!(
        findings.iter().any(|f| f["provider"] == "cubic"
            && f["path"] == "cubic.yaml"
            && f["kind"] == "auto_review_active"),
        "expected cubic.yaml active finding in: {findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f["provider"] == "sourcery" && f["kind"] == "dashboard_check_required"),
        "expected sourcery dashboard finding in: {findings:#?}"
    );
    assert_eq!(
        find_check(&json, "repo.native_auto_review")["status"],
        "warn"
    );

    // Verify stale workflow pin (`v0.2.0` vs binary version).
    let wf = &json["data"]["repo"]["workflow"];
    assert_eq!(wf["exists"], true);
    assert_eq!(wf["parsed"], true);
    assert_eq!(wf["managed"], true);
    assert_eq!(wf["template_version"], WORKFLOW_TEMPLATE_VERSION);
    assert_eq!(wf["action_ref"], "v0.2.0");
    assert_eq!(wf["action_pinned_to_sha"], false);
    assert_eq!(wf["action_pin_stale"], true);
    assert_eq!(wf["expected_version_tag"], DEFAULT_ACTION_REF);
    assert_eq!(find_check(&json, "repo.workflow_pins")["status"], "warn");
    assert!(
        find_check(&json, "repo.workflow_pins")["message"]
            .as_str()
            .unwrap()
            .contains("v0.2.0")
    );
    // Top-level JSON `warnings` should emit each pin issue individually without a
    // duplicate concatenated `"; "` summary string.
    assert!(
        !json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("; replace `")),
        "duplicate concatenated pin warning in JSON warnings: {:#}",
        json["warnings"]
    );

    // Also verify SHA-pinned workflow annotated with `# v0.2.0` detects staleness.
    let sha_stale_wf = render_workflow(&parsed_repo)
        .replace(
            "actions/checkout@v6 # Node 24; pin to full commit SHA in production",
            &format!("actions/checkout@{SHA_PIN} # v6.1.0"),
        )
        .replace(
            &format!("eshaffer321/secondchair@{DEFAULT_ACTION_REF} # pin to full commit SHA in production"),
            &format!("eshaffer321/secondchair@{SHA_PIN} # v0.2.0"),
        );
    fs::write(wf_dir.join("secondchair.yml"), &sha_stale_wf).unwrap();
    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::SUCCESS);
    let json = parse_json_stdout(&stdout);
    let wf = &json["data"]["repo"]["workflow"];
    assert_eq!(wf["action_pinned_to_sha"], true);
    assert_eq!(wf["checkout_pinned_to_sha"], true);
    assert_eq!(wf["action_annotated_version"], "v0.2.0");
    assert_eq!(wf["action_pin_stale"], true);
    assert_eq!(find_check(&json, "repo.workflow_pins")["status"], "warn");

    // Non-Goal #8: unsafe `pull_request_target` + PR-head checkout MUST fail (`exit 1`).
    let unsafe_wf = render_workflow(&parsed_repo)
        .replace("  pull_request:", "  pull_request_target:")
        .replace(
            "ref: ${{ github.event.repository.default_branch }}",
            "ref: ${{ github.event.pull_request.head.sha }}",
        );
    fs::write(wf_dir.join("secondchair.yml"), &unsafe_wf).unwrap();
    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["ok"], false);
    assert_eq!(find_check(&json, "repo.workflow_lint")["status"], "fail");
    assert_eq!(
        json["data"]["repo"]["workflow"]["lint"][0]["kind"],
        "pull_request_target_checks_out_pr_head"
    );
    // Error-severity fork-checkout lint must NOT appear in top-level JSON `warnings`.
    assert!(
        !json["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("UNSAFE FORK CHECKOUT")),
        "error lint leaked into top-level warnings: {:#}",
        json["warnings"]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn skip_versions_spawns_zero_subprocesses_and_version_probe_enforces_env_clear() {
    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir(&repo_dir).unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();

    let tool_marker = tmp.path().join("tool.touched");
    let git_marker = tmp.path().join("git.touched");
    let env_dump = tmp.path().join("env.dump");

    // Canary tool writes a marker using POSIX shell built-ins (no `/usr/bin` needed
    // on `PATH`), dumps its exported env, and echoes a version line containing a
    // secret value to verify redaction too.
    let tool_script = format!(
        "#!/bin/sh\nprintf '' > '{}'\nexport -p > '{}'\nprintf '\\033[32mcanary-cli 2.3.4 leaked=%s\\033[0m\\n' '{}'\n",
        tool_marker.display(),
        env_dump.display(),
        PROFILE_API_KEY_VALUE
    );
    write_tool(&bin_dir, "canary-cli", &tool_script);

    // Canary `git` on PATH proves `doctor --skip-versions` does not even spawn `git`.
    let git_script = format!(
        "#!/bin/sh\nprintf '' > '{}'\nexit 0\n",
        git_marker.display()
    );
    write_tool(&bin_dir, "git", &git_script);

    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, minimal_user_config("canary-cli")).unwrap();
    set_mode(&cfg_path, 0o600);
    let state_path = tmp.path().join("local-state.json");

    // 1. With `--skip-versions`: ZERO subprocesses spawned!
    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("UNRELATED_SECRET", UNRELATED_ENV_SENTINEL),
    ]);
    let (code, stdout, stderr) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::SUCCESS, "stderr:\n{stderr}");
    assert!(
        !tool_marker.exists(),
        "`--skip-versions` must not execute configured CLI binaries"
    );
    assert!(
        !git_marker.exists(),
        "`--skip-versions` must spawn zero subprocesses (including `git`)"
    );
    assert_no_sentinels(&stdout);
    let json = parse_json_stdout(&stdout);
    let profile = &json["data"]["local"]["profiles"][0];
    assert_eq!(profile["profile"], "tool");
    assert_eq!(profile["executable_found"], true);
    assert_eq!(profile["version_probe"], "skipped");
    assert!(profile.get("version").is_none());
    assert_eq!(profile["api_key_env_configured"], true);
    assert_eq!(profile["api_key_env_set"], true);

    // 2. Without `--skip-versions`: runs trusted `--version` under `env_clear()`,
    // strips ANSI, and redacts any secret echoed in version output.
    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("UNRELATED_SECRET", UNRELATED_ENV_SENTINEL),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::SUCCESS);
    assert!(tool_marker.exists(), "expected --version probe to run");
    assert!(!git_marker.exists(), "doctor should still not spawn git");
    assert_no_sentinels(&stdout);
    let json = parse_json_stdout(&stdout);
    let profile = &json["data"]["local"]["profiles"][0];
    assert_eq!(profile["version_probe"], "ok");
    assert_eq!(profile["version"], "canary-cli 2.3.4 leaked=[REDACTED]");

    // Verify `env_clear()` withheld both `UNRELATED_SECRET` and `PROFILE_API_KEY_NAME`.
    let dumped_env = fs::read_to_string(&env_dump).unwrap();
    assert!(!dumped_env.contains("UNRELATED_SECRET"));
    assert!(!dumped_env.contains(UNRELATED_ENV_SENTINEL));
    assert!(!dumped_env.contains(PROFILE_API_KEY_NAME));
    assert!(!dumped_env.contains(PROFILE_API_KEY_VALUE));

    // 3. Unset `api_key_env` reports `api_key_env_set: false` and fails without leaking env var name.
    let env = TestEnv::with_pairs([("PATH", bin_dir.to_str().unwrap())]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    assert_no_sentinels(&stdout);
    let json = parse_json_stdout(&stdout);
    assert_eq!(
        json["data"]["local"]["profiles"][0]["api_key_env_set"],
        false
    );
    assert_eq!(find_check(&json, "local.profile")["status"], "fail");
}

#[cfg(unix)]
#[tokio::test]
async fn remote_wiremock_403_scope_hints_budget_tiers_and_secret_non_leakage() {
    let logs = init_tracing();
    let log_start = logs.len();

    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir(&repo_dir).unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let tool = write_tool(&bin_dir, "my-tool", "#!/bin/sh\necho 1.0\n");

    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, minimal_user_config(tool.to_str().unwrap())).unwrap();
    set_mode(&cfg_path, 0o600);
    let state_path = tmp.path().join("local-state.json");

    // --- Scenario A: 403 on Checks: read, 403 on Actions variables, 403 on /user ---
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/widgets/pulls/42"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "number": 42,
            "state": "open",
            "draft": false,
            "merged": false,
            "user": {"id": 1, "login": "octocat", "type": "User"},
            "labels": [],
            "head": {"sha": SHA_A, "repo": {"id": 999}},
            "base": {"ref": "main", "repo": {"id": 999}}
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/widgets/commits/{SHA_A}/check-runs"
        )))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "Resource not accessible by integration"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/widgets/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "Resource not accessible by personal access token"
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "message": "Resource not accessible by integration"
        })))
        .mount(&server)
        .await;

    let overrides = TestEndpointOverrides {
        github_api_base_url: Some(server.uri()),
        greptile_api_base_url: None,
    };

    for is_json in [true, false] {
        let env = TestEnv::with_pairs([
            ("PATH", bin_dir.to_str().unwrap()),
            (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
            ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
            ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
        ]);
        let mut args = vec![
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/widgets",
            "--pr",
            "42",
        ];
        if is_json {
            args.push("--json");
        }
        let (code, stdout, stderr) = run_doctor_cli(&args, &repo_dir, env, overrides.clone()).await;
        assert_eq!(code, exit_code::RUNTIME);
        assert_no_sentinels(&stdout);
        assert_no_sentinels(&stderr);

        if is_json {
            let json = parse_json_stdout(&stdout);
            assert_eq!(json["ok"], false);
            assert_eq!(find_check(&json, "remote.pr_read")["status"], "pass");
            let checks_check = find_check(&json, "remote.checks_read");
            assert_eq!(checks_check["status"], "fail");
            assert!(
                checks_check["message"]
                    .as_str()
                    .unwrap()
                    .contains("Checks: read"),
                "expected actionable Checks: read 403 hint: {checks_check:#}"
            );
            let var_check = find_check(&json, "remote.state_variable");
            assert_eq!(var_check["status"], "fail");
            assert!(
                var_check["message"]
                    .as_str()
                    .unwrap()
                    .contains("Actions variables"),
                "expected actionable Actions variables 403 hint: {var_check:#}"
            );
            let id_check = find_check(&json, "remote.write_identity");
            assert_eq!(id_check["status"], "warn");
            assert!(
                id_check["hint"]
                    .as_str()
                    .unwrap()
                    .contains("trusted_marker_authors")
            );
        } else {
            assert!(stdout.contains("secondchair doctor"));
            assert!(stdout.contains("[FAIL] remote.checks_read"));
            assert!(stdout.contains("Checks: read"));
            assert!(stdout.contains("[FAIL] remote.state_variable"));
        }
    }

    // Verify strictly GET-only traffic (zero writes).
    let received = server.received_requests().await.unwrap();
    assert!(!received.is_empty());
    for req in &received {
        assert_eq!(
            req.method.as_str(),
            "GET",
            "doctor must never issue non-GET requests; saw {} {}",
            req.method,
            req.url
        );
    }

    // --- Scenario B: 403 on PR read; 404 on variable + 200 on collection verifies access ---
    let server_pr403 = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/widgets/pulls/7"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server_pr403)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/widgets/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server_pr403)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/widgets/actions/variables"))
        .and(query_param("per_page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 0,
            "variables": []
        })))
        .mount(&server_pr403)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 7,
            "login": "maintainer",
            "type": "User"
        })))
        .mount(&server_pr403)
        .await;

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/widgets",
            "--pr",
            "7",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides {
            github_api_base_url: Some(server_pr403.uri()),
            greptile_api_base_url: None,
        },
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    assert_no_sentinels(&stdout);
    let json = parse_json_stdout(&stdout);
    let pr_check = find_check(&json, "remote.pr_read");
    assert_eq!(pr_check["status"], "fail");
    assert!(
        pr_check["message"]
            .as_str()
            .unwrap()
            .contains("Pull requests: read"),
        "expected Pull requests: read 403 hint: {pr_check:#}"
    );
    assert_eq!(find_check(&json, "remote.checks_read")["status"], "skip");
    assert_eq!(json["data"]["remote"]["state"]["budget_tier"], "empty");
    assert_eq!(find_check(&json, "remote.write_identity")["status"], "pass");

    // --- Scenario C: Valid state with healthy budget tier and `--repo` without `--pr` ---
    let server_ok = MockServer::start().await;
    let mut pr_state = PrState::empty(fixed_now());
    pr_state.repository_id = 999;
    pr_state.revision = 12;
    pr_state.attempt_ledger.push(AttemptLedgerEntry {
        pr_number: pr_num(42),
        sha: CommitSha::try_from(SHA_A).unwrap(),
        last_attempt: 1,
        attempted_providers: vec![ProviderName::try_from("coderabbit").unwrap()],
        completed_provider: Some(ProviderName::try_from("coderabbit").unwrap()),
        terminal_state: None,
        exhausted_notified: false,
        updated_at: fixed_now(),
    });
    let state_json = pr_state.to_json_string().unwrap();

    Mock::given(method("GET"))
        .and(path("/repos/acme/widgets/pulls"))
        .and(query_param("state", "all"))
        .and(query_param("per_page", "1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([{
            "number": 42,
            "state": "open",
            "draft": false,
            "merged": false,
            "user": {"id": 1, "login": "octocat", "type": "User"},
            "labels": [],
            "head": {"sha": SHA_A, "repo": {"id": 999}},
            "base": {"ref": "main", "repo": {"id": 999}}
        }])))
        .mount(&server_ok)
        .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/repos/acme/widgets/commits/{SHA_A}/check-runs"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "total_count": 0,
            "check_runs": []
        })))
        .mount(&server_ok)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/widgets/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "SECONDCHAIR_STATE",
            "value": state_json
        })))
        .mount(&server_ok)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 7,
            "login": "maintainer",
            "type": "User"
        })))
        .mount(&server_ok)
        .await;

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]);
    let (code, stdout, stderr) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/widgets",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides {
            github_api_base_url: Some(server_ok.uri()),
            greptile_api_base_url: None,
        },
    )
    .await;
    assert_eq!(
        code,
        exit_code::SUCCESS,
        "stderr:\n{stderr}\nstdout:\n{stdout}"
    );
    assert_no_sentinels(&stdout);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["remote"]["state"]["reachable"], true);
    assert_eq!(json["data"]["remote"]["state"]["exists"], true);
    assert_eq!(json["data"]["remote"]["state"]["schema_valid"], true);
    assert_eq!(
        json["data"]["remote"]["state"]["schema_version"],
        PR_STATE_SCHEMA_VERSION
    );
    assert_eq!(json["data"]["remote"]["state"]["revision"], 12);
    assert_eq!(json["data"]["remote"]["state"]["budget_tier"], "healthy");
    assert_eq!(find_check(&json, "remote.pr_read")["status"], "pass");
    assert_eq!(find_check(&json, "remote.checks_read")["status"], "pass");
    assert_eq!(find_check(&json, "remote.state_variable")["status"], "pass");
    assert_eq!(find_check(&json, "remote.state_budget")["status"], "pass");
    assert_eq!(find_check(&json, "remote.write_identity")["status"], "pass");

    // Verify all requests to `server_ok` were strictly GET.
    for req in server_ok.received_requests().await.unwrap() {
        assert_eq!(req.method.as_str(), "GET");
    }

    // Verify tracing logs captured no secret sentinels.
    let captured_logs = logs.slice_from(log_start);
    assert_no_sentinels(&captured_logs);
}

#[cfg(unix)]
#[tokio::test]
async fn remote_state_near_limit_over_budget_corrupt_and_untrusted_origin() {
    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir(&repo_dir).unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let tool = write_tool(&bin_dir, "my-tool", "#!/bin/sh\necho 1.0\n");

    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, minimal_user_config(tool.to_str().unwrap())).unwrap();
    set_mode(&cfg_path, 0o600);
    let state_path = tmp.path().join("local-state.json");

    // Configure a tight state budget (`max_bytes = 8192`, `reserve_headroom_bytes = 2047` -> reserve_limit = 6145)
    // so we can deterministically exercise `near_limit` and `over_budget`.
    let repo_toml = r#"schema_version = 1

[sync]
enabled = false

[state]
max_bytes = 8192
reserve_headroom_bytes = 2047

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
"#;
    fs::write(repo_dir.join(".secondchair.toml"), repo_toml).unwrap();

    // Build a valid `PrState` whose compact JSON lands in `near_limit` (> 6145 and <= 8192).
    let mut pr_state = PrState::empty(fixed_now());
    pr_state.repository_id = 999;
    pr_state.revision = 5;
    let mut pr_idx = 1u64;
    while pr_state.to_json_string().unwrap().len() <= 6_500 {
        pr_state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr_num(pr_idx),
            sha: CommitSha::try_from(SHA_A).unwrap(),
            last_attempt: 1,
            attempted_providers: vec![ProviderName::try_from("coderabbit").unwrap()],
            completed_provider: Some(ProviderName::try_from("coderabbit").unwrap()),
            terminal_state: None,
            exhausted_notified: false,
            updated_at: fixed_now(),
        });
        pr_idx += 1;
    }
    let near_limit_json = pr_state.to_json_string().unwrap();
    assert!(
        near_limit_json.len() > 6_145 && near_limit_json.len() <= 8_192,
        "unexpected near_limit length: {}",
        near_limit_json.len()
    );

    let server_near = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/widgets/pulls"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server_near)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/widgets/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "SECONDCHAIR_STATE",
            "value": near_limit_json
        })))
        .mount(&server_near)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 7,
            "login": "maintainer",
            "type": "User"
        })))
        .mount(&server_near)
        .await;

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/widgets",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides {
            github_api_base_url: Some(server_near.uri()),
            greptile_api_base_url: None,
        },
    )
    .await;
    assert_eq!(code, exit_code::SUCCESS);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["data"]["remote"]["state"]["budget_tier"], "near_limit");
    assert_eq!(find_check(&json, "remote.state_budget")["status"], "warn");

    // Push state over `max_bytes = 8192` -> `over_budget` (`fail`, exit 1).
    while pr_state.to_json_string().unwrap().len() <= 8_300 {
        pr_state.attempt_ledger.push(AttemptLedgerEntry {
            pr_number: pr_num(pr_idx),
            sha: CommitSha::try_from(SHA_A).unwrap(),
            last_attempt: 1,
            attempted_providers: vec![ProviderName::try_from("coderabbit").unwrap()],
            completed_provider: Some(ProviderName::try_from("coderabbit").unwrap()),
            terminal_state: None,
            exhausted_notified: false,
            updated_at: fixed_now(),
        });
        pr_idx += 1;
    }
    let over_budget_json = pr_state.to_json_string().unwrap();
    assert!(over_budget_json.len() > 8_192);

    let server_over = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/widgets/pulls"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server_over)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/widgets/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "SECONDCHAIR_STATE",
            "value": over_budget_json
        })))
        .mount(&server_over)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 7,
            "login": "maintainer",
            "type": "User"
        })))
        .mount(&server_over)
        .await;

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/widgets",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides {
            github_api_base_url: Some(server_over.uri()),
            greptile_api_base_url: None,
        },
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    let json = parse_json_stdout(&stdout);
    assert_eq!(
        json["data"]["remote"]["state"]["budget_tier"],
        "over_budget"
    );
    assert_eq!(find_check(&json, "remote.state_budget")["status"], "fail");

    // Corrupt remote state JSON reports `schema_valid: false` without leaking secret payload.
    let server_corrupt = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/widgets/pulls"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server_corrupt)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/widgets/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "name": "SECONDCHAIR_STATE",
            "value": format!("{{\"schema_version\": 1, \"bad\": \"{CORRUPT_STATE_SENTINEL}")
        })))
        .mount(&server_corrupt)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 7,
            "login": "maintainer",
            "type": "User"
        })))
        .mount(&server_corrupt)
        .await;

    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/widgets",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides {
            github_api_base_url: Some(server_corrupt.uri()),
            greptile_api_base_url: None,
        },
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    assert_no_sentinels(&stdout);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["data"]["remote"]["state"]["reachable"], true);
    assert_eq!(json["data"]["remote"]["state"]["schema_valid"], false);
    assert_eq!(find_check(&json, "remote.state_variable")["status"], "fail");

    // Unapproved custom `github_api_base_url` blocks remote probes with zero HTTP calls.
    let untrusted_toml = r#"schema_version = 1

[routing]
github_api_base_url = "https://github.internal.example/api/v3"

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
"#;
    fs::write(repo_dir.join(".secondchair.toml"), untrusted_toml).unwrap();
    let server_unused = MockServer::start().await;
    let env = TestEnv::with_pairs([
        ("PATH", bin_dir.to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/widgets",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides {
            github_api_base_url: Some(server_unused.uri()),
            greptile_api_base_url: None,
        },
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    assert!(
        server_unused.received_requests().await.unwrap().is_empty(),
        "untrusted API origin must not issue any HTTP requests"
    );
    let json = parse_json_stdout(&stdout);
    assert_eq!(find_check(&json, "repo.remote_trust")["status"], "fail");
    assert_eq!(find_check(&json, "remote.probes")["status"], "skip");
}

#[cfg(unix)]
#[tokio::test]
async fn sync_drift_symlinked_workflow_and_missing_executable_checks() {
    use std::os::unix::fs::symlink;

    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir(&repo_dir).unwrap();

    // Missing executable on PATH -> fail.
    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, minimal_user_config("definitely-missing-cli")).unwrap();
    set_mode(&cfg_path, 0o600);
    let state_path = tmp.path().join("local-state.json");

    let repo_toml = r#"schema_version = 1

[sync]
enabled = true

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
"#;
    fs::write(repo_dir.join(".secondchair.toml"), repo_toml).unwrap();
    // Create a drifted `.coderabbit.yaml` matching a lockfile entry with wrong content.
    let parsed_repo = RepoConfig::from_toml_str(repo_toml).unwrap();
    let plan = plan_sync(&repo_dir, &parsed_repo, &[]).unwrap();
    apply_sync(
        &repo_dir,
        &plan,
        &parsed_repo.sync,
        SyncApplyOptions::default(),
        &FixedClock(fixed_now()),
    )
    .unwrap();
    // Change `.secondchair.toml` review verbosity to trigger real sync drift without hand-editing target.
    fs::write(
        repo_dir.join(".secondchair.toml"),
        format!("{repo_toml}\n[review]\nverbosity = \"thorough\"\n"),
    )
    .unwrap();

    // Symlinked `.github/workflows/secondchair.yml` -> refused.
    let wf_dir = repo_dir.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let outside_wf = tmp.path().join("outside.yml");
    fs::write(&outside_wf, render_workflow(&parsed_repo)).unwrap();
    symlink(&outside_wf, wf_dir.join("secondchair.yml")).unwrap();

    let env = TestEnv::with_pairs([
        ("PATH", tmp.path().to_str().unwrap()),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    assert_no_sentinels(&stdout);
    let json = parse_json_stdout(&stdout);
    assert_eq!(
        json["data"]["local"]["profiles"][0]["executable_found"],
        false
    );
    assert_eq!(find_check(&json, "local.profile")["status"], "fail");
    assert_eq!(json["data"]["repo"]["sync"]["status"], "drift");
    assert_eq!(
        json["data"]["repo"]["sync"]["drifted_paths"],
        json!([".coderabbit.yaml"])
    );
    assert_eq!(find_check(&json, "repo.sync")["status"], "fail");
    assert_eq!(json["data"]["repo"]["workflow"]["symlink_refused"], true);
    assert_eq!(find_check(&json, "repo.workflow")["status"], "fail");
}

#[cfg(unix)]
#[test]
fn compiled_binary_doctor_runs_cleanly_on_this_repository() {
    use std::process::Command;

    let tmp = tempdir().unwrap();
    let bin_dir = tmp.path().join("bin");
    fs::create_dir(&bin_dir).unwrap();
    let tool = write_tool(&bin_dir, "stub-cli", "#!/bin/sh\necho stub 1.0\n");
    let cfg_path = tmp.path().join("config.toml");
    fs::write(
        &cfg_path,
        format!(
            "schema_version = 1\ndefault_order = [\"stub\"]\n\n[profiles.stub]\nkind = \"command\"\nbucket = \"stub\"\nargv = [\"{}\"]\n",
            tool.display()
        ),
    )
    .unwrap();
    set_mode(&cfg_path, 0o600);
    let state_path = tmp.path().join("local-state.json");

    let output = Command::new(env!("CARGO_BIN_EXE_secondchair"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args([
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ])
        .output()
        .expect("run secondchair doctor binary");

    let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
    assert!(
        output.status.success(),
        "secondchair doctor failed on repo root (code {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["ok"], true);
    assert_eq!(json["data"]["summary"]["fail"], 0);
    assert_eq!(json["data"]["repo"]["config_valid"], true);
    assert_eq!(json["data"]["repo"]["sync"]["status"], "clean");
    assert_eq!(json["data"]["repo"]["workflow"]["managed"], true);
    assert_eq!(
        json["data"]["repo"]["workflow"]["action_pinned_to_sha"],
        true
    );
    // Do NOT assert `action_pin_stale == false` against live `CARGO_MANIFEST_DIR`:
    // during release version-bump PRs (AGENTS.md §Release Process step 1), `Cargo.toml`
    // bumps before `.github/workflows/secondchair.yml` is updated post-release (step 5).
    // `action_pin_stale == false` is verified hermetically in the workflow fixture tests.
    assert!(!state_path.exists());
    assert!(!lock_path_for(&state_path).exists());
}

#[cfg(unix)]
#[tokio::test]
async fn review_regressions_f1_to_f7_and_coderabbit_findings() {
    use std::process::Command;

    let tmp = tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let sub_dir = repo_dir.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir(repo_dir.join(".git")).unwrap();

    // F6: relative PATH directory `./local-bin` inside `repo/sub` resolves against `cwd`
    // for both `stat` lookup AND `--version` probing (even though `worktree_root == repo`).
    let rel_bin = sub_dir.join("local-bin");
    fs::create_dir(&rel_bin).unwrap();
    let env_dump = tmp.path().join("real-parent-env.dump");
    write_tool(
        &rel_bin,
        "rel-tool",
        &format!(
            "#!/bin/sh\nexport -p > '{}'\necho rel-tool 3.2.1\n",
            env_dump.display()
        ),
    );
    let cfg_path = tmp.path().join("config.toml");
    fs::write(&cfg_path, minimal_user_config("rel-tool")).unwrap();
    set_mode(&cfg_path, 0o600);
    let state_path = tmp.path().join("local-state.json");

    let env = TestEnv::with_pairs([
        ("PATH", "./local-bin"),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, stdout, stderr) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--json",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(
        code,
        exit_code::SUCCESS,
        "stderr:\n{stderr}\nstdout:\n{stdout}"
    );
    let json = parse_json_stdout(&stdout);
    assert_eq!(
        json["data"]["local"]["profiles"][0]["executable_found"],
        true
    );
    assert_eq!(json["data"]["local"]["profiles"][0]["version_probe"], "ok");
    assert_eq!(
        json["data"]["local"]["profiles"][0]["version"],
        "rel-tool 3.2.1"
    );

    // CodeRabbit #5: real OS parent environment isolation via compiled binary (`Command::env`).
    let real_bin_out = Command::new(env!("CARGO_BIN_EXE_secondchair"))
        .current_dir(&sub_dir)
        .env("PATH", "./local-bin")
        .env("UNRELATED_HOST_SECRET", UNRELATED_ENV_SENTINEL)
        .env(PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE)
        .args([
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run compiled binary for real env_clear verification");
    assert!(real_bin_out.status.success());
    let real_stdout = String::from_utf8(real_bin_out.stdout).unwrap();
    assert_no_sentinels(&real_stdout);
    let dumped_parent_env = fs::read_to_string(&env_dump).unwrap();
    assert!(!dumped_parent_env.contains("UNRELATED_HOST_SECRET"));
    assert!(!dumped_parent_env.contains(UNRELATED_ENV_SENTINEL));
    assert!(!dumped_parent_env.contains(PROFILE_API_KEY_NAME));
    assert!(!dumped_parent_env.contains(PROFILE_API_KEY_VALUE));

    // F1: corrupt `.secondchair.toml` + `--repo` must fail closed with ZERO HTTP calls.
    let server_corrupt_cfg = MockServer::start().await;
    fs::write(
        repo_dir.join(".secondchair.toml"),
        "schema_version = 1\n[broken\n",
    )
    .unwrap();
    let env = TestEnv::with_pairs([
        ("PATH", "./local-bin"),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/widgets",
            "--json",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides {
            github_api_base_url: Some(server_corrupt_cfg.uri()),
            greptile_api_base_url: None,
        },
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    assert!(
        server_corrupt_cfg
            .received_requests()
            .await
            .unwrap()
            .is_empty(),
        "corrupt .secondchair.toml must never send tokens to default API origin"
    );
    let json = parse_json_stdout(&stdout);
    assert_eq!(find_check(&json, "repo.config")["status"], "fail");
    assert_eq!(find_check(&json, "remote.probes")["status"], "skip");

    // F7 + CodeRabbit #2: invalid token bytes keep `read_token_present == true` /
    // `write_token_present == true`, and 404 on BOTH variable AND `/actions/variables`
    // collection fails instead of reporting `empty`.
    fs::remove_file(repo_dir.join(".secondchair.toml")).unwrap();
    let server_404_private = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/private/pulls"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([])))
        .mount(&server_404_private)
        .await;
    Mock::given(method("GET"))
        .and(path(
            "/repos/acme/private/actions/variables/SECONDCHAIR_STATE",
        ))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server_404_private)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/private/actions/variables"))
        .and(query_param("per_page", "1"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server_404_private)
        .await;
    Mock::given(method("GET"))
        .and(path("/user"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": 7,
            "login": "maintainer",
            "type": "User"
        })))
        .mount(&server_404_private)
        .await;

    let env = TestEnv::with_pairs([
        ("PATH", "./local-bin"),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("GITHUB_TOKEN", READ_TOKEN_SENTINEL),
        ("SECONDCHAIR_GITHUB_TOKEN", WRITE_TOKEN_SENTINEL),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/private",
            "--json",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides {
            github_api_base_url: Some(server_404_private.uri()),
            greptile_api_base_url: None,
        },
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["data"]["remote"]["state"]["reachable"], false);
    assert!(json["data"]["remote"]["state"].get("budget_tier").is_none());
    assert_eq!(find_check(&json, "remote.state_variable")["status"], "fail");

    // F7: invalid control byte in both tokens keeps `*_token_present == true`.
    let env = TestEnv::with_pairs([
        ("PATH", "./local-bin"),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
        ("GITHUB_TOKEN", "ghp_bad\ntoken"),
        ("SECONDCHAIR_GITHUB_TOKEN", "ghp_bad\rtoken"),
    ]);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--repo",
            "acme/private",
            "--json",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides {
            github_api_base_url: Some(server_404_private.uri()),
            greptile_api_base_url: None,
        },
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["data"]["remote"]["read_token_present"], true);
    assert_eq!(json["data"]["remote"]["pr_read_probe"]["present"], true);
    assert_eq!(json["data"]["remote"]["write_token_present"], true);
    assert_eq!(
        json["data"]["remote"]["write_identity_probe"]["present"],
        true
    );

    // F4 + F5/CodeRabbit #1:
    // (a) Compiler warnings from `sync` (e.g. `emit_sourcery` or `emit_greptile` rebase without
    //     incremental) appear in human `secondchair doctor` output (and are suppressed under `-q`).
    // (b) Corrupt UserConfig or unknown `[local].profiles` skips `repo.sync` instead of emitting
    //     false `obsolete_kept` / `sync --prune` warnings.
    let sync_warn_repo_toml = r#"schema_version = 1

[sync]
enabled = true

[triggers.vendor_native]
auto_review = false
incremental = false
rebase = true

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
"#;
    fs::write(repo_dir.join(".secondchair.toml"), sync_warn_repo_toml).unwrap();
    let parsed_warn_repo = RepoConfig::from_toml_str(sync_warn_repo_toml).unwrap();
    let warn_plan = plan_sync(&repo_dir, &parsed_warn_repo, &[]).unwrap();
    assert!(
        !warn_plan.warnings.is_empty(),
        "expected greptile rebase sync warning"
    );
    apply_sync(
        &repo_dir,
        &warn_plan,
        &parsed_warn_repo.sync,
        SyncApplyOptions::default(),
        &FixedClock(fixed_now()),
    )
    .unwrap();

    let env = TestEnv::with_pairs([
        ("PATH", "./local-bin"),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, human_out, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::SUCCESS);
    assert!(
        human_out.contains("warning:") && human_out.contains("rebase"),
        "expected compiler sync warning detail in human output:\n{human_out}"
    );

    // Under `-q`, detail warning lines are suppressed while check rows still render.
    let env = TestEnv::with_pairs([
        ("PATH", "./local-bin"),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (code, quiet_out, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "-q",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::SUCCESS);
    assert!(!quiet_out.contains("         warning:"));

    // F4: with corrupt UserConfig, `repo.sync` MUST be `skipped` (never `clean_with_obsolete`).
    let bad_user_cfg = tmp.path().join("bad-user.toml");
    fs::write(&bad_user_cfg, "schema_version = 1\n[broken\n").unwrap();
    set_mode(&bad_user_cfg, 0o600);
    let (code, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            bad_user_cfg.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &sub_dir,
        TestEnv::default(),
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, exit_code::RUNTIME);
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["data"]["repo"]["sync"]["status"], "skipped");
    assert_eq!(find_check(&json, "repo.sync")["status"], "skip");

    // F2 + F3 hermetic checks:
    // (1) Unpinned subpath action must WARN (never false PASS).
    // (2) Custom workflow without `actions/checkout` and SHA-pinned secondchair must PASS with no bogus `@v6` warning.
    // (3) Unsanitized `checkout_ref` text must not be echoed verbatim.
    // (4) Hermetic SHA-pinned workflow annotated with current `DEFAULT_ACTION_REF` reports `action_pin_stale == false`.
    let wf_dir = repo_dir.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let subpath_wf = format!(
        r#"# secondchair-workflow-template: v2
name: secondchair
on:
  pull_request:
    types: [opened]
permissions:
  contents: read
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{SHA_PIN} # v6.1.0
      - uses: myorg/secondchair/subpath@{DEFAULT_ACTION_REF}
        with:
          github-read-token: ${{{{ github.token }}}}
"#
    );
    fs::write(wf_dir.join("secondchair.yml"), &subpath_wf).unwrap();
    let env = TestEnv::with_pairs([
        ("PATH", "./local-bin"),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (_, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    let json = parse_json_stdout(&stdout);
    assert_eq!(
        json["data"]["repo"]["workflow"]["action_pinned_to_sha"],
        false
    );
    assert_eq!(
        find_check(&json, "repo.workflow_pins")["status"],
        "warn",
        "unpinned subpath action must never produce false PASS: {json:#}"
    );

    // (2) + (4): No `actions/checkout` + SHA-pinned secondchair matching `DEFAULT_ACTION_REF` -> PASS, `action_pin_stale == false`.
    let no_checkout_wf = format!(
        r#"# secondchair-workflow-template: v2
name: secondchair
on:
  pull_request:
    types: [opened]
permissions:
  contents: read
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
      - uses: eshaffer321/secondchair@{SHA_PIN} # {DEFAULT_ACTION_REF}
        with:
          github-read-token: ${{{{ github.token }}}}
"#
    );
    fs::write(wf_dir.join("secondchair.yml"), &no_checkout_wf).unwrap();
    let env = TestEnv::with_pairs([
        ("PATH", "./local-bin"),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (_, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    let json = parse_json_stdout(&stdout);
    assert_eq!(json["data"]["repo"]["workflow"]["action_pin_stale"], false);
    assert_eq!(find_check(&json, "repo.workflow_pins")["status"], "pass");
    assert!(!stdout.contains("actions/checkout@v6"));

    // (3): Weird/unvalidated `actions/checkout` ref must not be echoed verbatim.
    let weird_checkout_sentinel = "RAW_BRANCH_SENTINEL_DO_NOT_ECHO";
    let weird_checkout_wf = format!(
        r#"# secondchair-workflow-template: v2
name: secondchair
on:
  pull_request:
    types: [opened]
permissions:
  contents: read
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@{weird_checkout_sentinel}
      - uses: eshaffer321/secondchair@{SHA_PIN} # {DEFAULT_ACTION_REF}
        with:
          github-read-token: ${{{{ github.token }}}}
"#
    );
    fs::write(wf_dir.join("secondchair.yml"), &weird_checkout_wf).unwrap();
    let env = TestEnv::with_pairs([
        ("PATH", "./local-bin"),
        (PROFILE_API_KEY_NAME, PROFILE_API_KEY_VALUE),
    ]);
    let (_, stdout, _) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &sub_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert!(
        !stdout.contains(weird_checkout_sentinel),
        "raw checkout ref leaked into doctor output:\n{stdout}"
    );
    let json = parse_json_stdout(&stdout);
    assert_eq!(find_check(&json, "repo.workflow_pins")["status"], "warn");
}

#[test]
fn doctor_cli_parsing_infer_json_and_backend_matrix() {
    use secondchair::cli::{StateBackendArg, check_backend_and_ci};
    use std::ffi::OsString;

    let to_os = |items: &[&str]| items.iter().map(OsString::from).collect::<Vec<_>>();
    assert_eq!(
        infer_json_and_command(to_os(&[
            "secondchair",
            "doctor",
            "--repo",
            "acme/widgets",
            "--pr",
            "42",
            "--json",
            "--unknown"
        ])),
        (true, "doctor")
    );
    assert_eq!(
        infer_json_and_command(to_os(&[
            "secondchair",
            "--json",
            "doctor",
            "--repo",
            "--pr"
        ])),
        (true, "doctor")
    );

    // `--pr` requires `--repo`.
    assert!(Cli::try_parse_from_checked(["secondchair", "doctor", "--pr", "1"]).is_err());

    // Local doctor rejects `--state-backend github_actions_var`; remote doctor rejects `--state-backend file`.
    let local_cli = Cli::try_parse_from_checked(["secondchair", "doctor"]).unwrap();
    let ci_env = TestEnv::with_pairs([("GITHUB_ACTIONS", "true")]);
    // Read-only doctor is permitted inside CI too.
    assert!(check_backend_and_ci(&local_cli.command, StateBackendArg::Auto, &ci_env).is_ok());
    assert!(check_backend_and_ci(&local_cli.command, StateBackendArg::File, &ci_env).is_ok());
    assert!(
        check_backend_and_ci(
            &local_cli.command,
            StateBackendArg::GithubActionsVar,
            &ci_env
        )
        .is_err()
    );

    let remote_cli =
        Cli::try_parse_from_checked(["secondchair", "doctor", "--repo", "acme/widgets"]).unwrap();
    assert!(check_backend_and_ci(&remote_cli.command, StateBackendArg::Auto, &ci_env).is_ok());
    assert!(
        check_backend_and_ci(
            &remote_cli.command,
            StateBackendArg::GithubActionsVar,
            &ci_env
        )
        .is_ok()
    );
    assert!(check_backend_and_ci(&remote_cli.command, StateBackendArg::File, &ci_env).is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn codex_cli_profile_passes_doctor_and_redacts_sensitive_fields() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let state_path = dir.path().join("state.json");
    let repo_dir = dir.path().join("repo");
    fs::create_dir(&repo_dir).unwrap();

    let sentinel_prompt = "SENTINEL_CODEX_DOCTOR_PROMPT";
    let sentinel_key_env = "SENTINEL_CODEX_DOCTOR_API_KEY_ENV";
    let bin = write_tool(
        dir.path(),
        "codex-sentinel-bin",
        "#!/bin/sh\necho 'codex-cli 0.179.0'\n",
    );
    fs::write(
        &cfg_path,
        format!(
            "schema_version = 1\ndefault_order = [\"codex\"]\n\
             [profiles.codex]\nkind = \"codex-cli\"\nbucket = \"codex-b\"\n\
             binary = \"{}\"\nprompt = \"{sentinel_prompt}\"\napi_key_env = \"{sentinel_key_env}\"\n",
            bin.display()
        ),
    )
    .unwrap();
    set_mode(&cfg_path, 0o600);

    let env = TestEnv::with_pairs([(sentinel_key_env, "sk-codex-doctor-secret")]);
    let (code, stdout, _stderr) = run_doctor_cli(
        &[
            "secondchair",
            "doctor",
            "--user-config",
            cfg_path.to_str().unwrap(),
            "--state-file",
            state_path.to_str().unwrap(),
            "--skip-versions",
            "--json",
        ],
        &repo_dir,
        env,
        TestEndpointOverrides::default(),
    )
    .await;
    assert_eq!(code, 0, "{stdout}");
    for needle in [
        "codex-sentinel-bin",
        sentinel_prompt,
        sentinel_key_env,
        "sk-codex-doctor-secret",
    ] {
        assert!(
            !stdout.contains(needle),
            "doctor leaked `{needle}`:\n{stdout}"
        );
    }
    let json = parse_json_stdout(&stdout);
    let profiles = json["data"]["local"]["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["kind"], "codex-cli");
    assert_eq!(profiles[0]["api_key_env_set"], true);
}
