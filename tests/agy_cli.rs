//! End-to-end integration tests for the `agy-cli` local adapter and
//! multi-tier failover cascade (`agy-claude` -> `codex` -> `agy-gemini`).

#![cfg(unix)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, TimeZone, Utc};
use secondchair::clock::Clock;
use secondchair::config::{UserConfig, resolve_local_profiles};
use secondchair::env::EnvLookup;
use secondchair::error::exit_code;
use secondchair::local::state::{CooldownReason, FileLocalStore, SkipReason};
use secondchair::local::{
    LocalAttemptOutcome, LocalRunOptions, LocalRunReport, LocalRuntime, run_local,
};
use secondchair::types::{BucketId, CooldownKind, LimitScope};
use tempfile::tempdir;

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

fn write_script(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    let content = format!("#!/bin/sh\nset -eu\n{body}\n");
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path.to_str().unwrap().to_owned()
}

fn init_git_repo(dir: &Path, add_change: bool) {
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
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

    run_git(&["init", "-b", "main"]);
    fs::write(dir.join("lib.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();
    run_git(&["add", "lib.rs"]);
    run_git(&["commit", "-m", "initial"]);

    if add_change {
        fs::write(
            dir.join("lib.rs"),
            "pub fn alpha() -> i32 { 2 }\npub fn beta() -> i32 { 3 }\n",
        )
        .unwrap();
    }
}

fn runtime_for(repo: &Path) -> LocalRuntime {
    LocalRuntime {
        worktree_root: repo.to_path_buf(),
        base_ref: "main".to_owned(),
        head_sha: None,
        repo: None,
        env: Arc::new(MapEnv::base_unix()),
        fresh: false,
        instructions: Vec::new(),
        prepend_coderabbit_yaml: false,
        greptile_instructions: None,
        review_ignore: Vec::new(),
    }
}

#[tokio::test]
async fn agy_claude_succeeds_first_and_verifies_flags_and_stream_json_stdin() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let log_file = dir.path().join("invocations.log");
    let stdin_capture = dir.path().join("stdin.ndjson");
    let codex_marker = dir.path().join("codex.called");

    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "--no-server" ] && [ "$2" = "usage" ] && [ "$3" = "--json" ]; then
  cat <<'EOF'
{{"status":"SUCCESS","command":{{"name":"usage","data":{{"groups":[{{"name":"Claude","buckets":[{{"id":"3p-5h","window":"5h","remaining_fraction":0.85,"reset_time":"2026-12-26T08:00:00Z"}},{{"id":"3p-weekly","window":"weekly","remaining_fraction":0.90,"reset_time":"2027-01-01T00:00:00Z"}}]}},{{"name":"Gemini","buckets":[{{"id":"gemini-5h","window":"5h","remaining_fraction":0.95,"reset_time":"2026-12-26T08:00:00Z"}}]}}]}}}}}}
EOF
  exit 0
fi
cat > "{stdin_cap}"
printf '%s\n' '{{"event":"init","conversation_id":"c1","init":{{"model":"claude-sonnet-5-5-high"}}}}'
printf '%s\n' '{{"event":"result","result":{{"status":"SUCCESS","response":"Claude review: beta() looks solid"}}}}'
"#,
            log = log_file.display(),
            stdin_cap = stdin_capture.display(),
        ),
    );
    let fake_codex = write_script(
        dir.path(),
        "fake-codex",
        &format!(
            r#"touch "{}" && echo "codex should not run""#,
            codex_marker.display()
        ),
    );

    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude", "codex", "agy-gemini"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
min_remaining_fraction = 0.05

[profiles.codex]
kind = "command"
bucket = "codex-cli"
argv = ["{fake_codex}"]

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{fake_agy}"
model = "gemini-4-neon-high"
min_remaining_fraction = 0.25
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();

    let clock = Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0)));
    let store = FileLocalStore::with_clock(dir.path().join("local-state.json"), clock);
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    match report {
        LocalRunReport::Completed {
            profile,
            bucket,
            stdout,
            review_skipped,
            skipped,
            attempts,
            ..
        } => {
            assert_eq!(profile.as_str(), "agy-claude");
            assert_eq!(bucket.as_str(), "agy-3p");
            assert!(!review_skipped);
            assert!(skipped.is_empty());
            assert_eq!(attempts.len(), 1);
            // Trailing newline ensured on unwrapped JSON response.
            assert_eq!(stdout, "Claude review: beta() looks solid\n");
        }
        other => panic!("expected Completed, got {other:?}"),
    }

    assert!(!codex_marker.exists(), "codex must not be invoked");

    let log = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0], "--no-server usage --json");
    assert!(lines[1].contains("--no-server"));
    assert!(lines[1].contains("--disable-slash-commands"));
    assert!(!lines[1].contains("--mode plan"));
    assert!(lines[1].contains("--input-format stream-json"));
    assert!(lines[1].contains("--output-format stream-json"));
    let settings_raw = lines[1]
        .split_once("--settings ")
        .and_then(|(_, rest)| rest.split_once(" --model"))
        .map(|(s, _)| s)
        .expect("expected --settings <json> --model in agy argv");
    let settings: serde_json::Value = serde_json::from_str(settings_raw).unwrap();
    assert_eq!(settings["useG1Credits"], false);
    assert_eq!(settings["agentMode"], "");
    assert_eq!(settings["enableTerminalSandbox"], true);
    assert_eq!(settings["toolPermission"], "proceed-in-sandbox");
    assert_eq!(
        settings["permissions"]["deny"],
        serde_json::json!(["write_file(*)"])
    );
    assert!(settings["permissions"].get("allow").is_none());
    assert!(lines[1].contains("--model claude-sonnet-5-5-high"));

    let stdin_line = fs::read_to_string(&stdin_capture).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdin_line.trim()).unwrap();
    assert_eq!(parsed["event"], "user");
    let content = parsed["message"]["content"].as_str().unwrap();
    assert!(content.contains("BEGIN UNTRUSTED GIT DIFF"));
    assert!(content.contains("pub fn beta() -> i32 { 3 }"));
}

#[tokio::test]
async fn agy_claude_hits_floor_cascades_to_codex_and_persists_reset_for_dry_run() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let agy_calls = dir.path().join("agy.calls");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
echo "$*" >> "{calls}"
if [ "$1" = "--no-server" ] && [ "$2" = "usage" ]; then
  cat <<'EOF'
{{"status":"SUCCESS","command":{{"name":"usage","data":{{"groups":[{{"name":"Claude","buckets":[{{"id":"3p-5h","window":"5h","remaining_fraction":0.04,"reset_time":"2026-12-26T07:30:00Z"}},{{"id":"3p-weekly","window":"weekly","remaining_fraction":0.80,"reset_time":"2027-01-01T00:00:00Z"}}]}}]}}}}}}
EOF
  exit 0
fi
echo "review turn must not run when preflight violates floor" >&2
exit 99
"#,
            calls = agy_calls.display(),
        ),
    );
    let fake_codex = write_script(dir.path(), "fake-codex", r#"echo "Codex fallback review""#);

    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude", "codex", "agy-gemini"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
min_remaining_fraction = 0.05

[profiles.codex]
kind = "command"
bucket = "codex-cli"
argv = ["{fake_codex}"]

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{fake_agy}"
model = "gemini-4-neon-high"
min_remaining_fraction = 0.25
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();

    let now = utc(2026, 12, 26, 4, 0, 0);
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(now)),
    );
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    match report {
        LocalRunReport::Completed {
            profile,
            stdout,
            attempts,
            ..
        } => {
            assert_eq!(profile.as_str(), "codex");
            assert_eq!(stdout, "Codex fallback review\n");
            assert_eq!(attempts.len(), 2);
            assert!(matches!(
                attempts[0].outcome,
                LocalAttemptOutcome::RateLimited {
                    scope: LimitScope::RollingWindow,
                    cooldown_until: Some(ts),
                    ..
                } if ts == utc(2026, 12, 26, 7, 30, 0)
            ));
        }
        other => panic!("expected codex Completed, got {other:?}"),
    }

    // State persisted exact 5h reset_time + QuotaFloorReached reason.
    let state = store.load().await.unwrap();
    let b = &state.buckets[&BucketId::try_from("agy-3p").unwrap()];
    assert_eq!(b.cooldown_until, Some(utc(2026, 12, 26, 7, 30, 0)));
    assert_eq!(b.cooldown_kind, Some(CooldownKind::RateLimit));
    assert_eq!(b.cooldown_reason, Some(CooldownReason::QuotaFloorReached));
    assert!(b.dispatch_timestamps.is_empty(), "reservation was released");

    // Subsequent dry-run skips agy-claude immediately without spawning agy again.
    let before_calls = fs::read_to_string(&agy_calls).unwrap();
    assert_eq!(before_calls.lines().count(), 1);
    let dry = run_local(
        &profiles,
        &store,
        &runtime_for(&repo),
        LocalRunOptions { dry_run: true },
    )
    .await
    .unwrap();
    match dry {
        LocalRunReport::DryRunSelected {
            profile, skipped, ..
        } => {
            assert_eq!(profile.as_str(), "codex");
            assert_eq!(skipped.len(), 1);
            assert_eq!(skipped[0].profile.as_str(), "agy-claude");
            assert!(matches!(skipped[0].reason, SkipReason::Cooldown { .. }));
        }
        other => panic!("expected DryRunSelected codex, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&agy_calls).unwrap(), before_calls);
}

#[tokio::test]
async fn three_tier_cascade_falls_through_to_agy_gemini_independently() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        r#"
if [ "$1" = "--no-server" ] && [ "$2" = "usage" ]; then
  cat <<'EOF'
{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[
  {"name":"Claude","buckets":[
    {"id":"3p-5h","window":"5h","remaining_fraction":0.0,"reset_time":"2026-12-26T08:00:00Z"},
    {"id":"3p-weekly","window":"weekly","remaining_fraction":0.0,"reset_time":"2026-12-30T04:00:00Z"}
  ]},
  {"name":"Gemini","buckets":[
    {"id":"gemini-5h","window":"5h","remaining_fraction":0.80,"reset_time":"2026-12-26T08:00:00Z"},
    {"id":"gemini-weekly","window":"weekly","remaining_fraction":0.75,"reset_time":"2026-12-29T00:00:00Z"}
  ]}
]}}}
EOF
  exit 0
fi
cat >/dev/null
printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","response":"Gemini fallback review OK"}}'
"#,
    );
    let fake_codex = write_script(
        dir.path(),
        "fake-codex",
        r#"echo "429 rate limit exceeded" >&2; exit 1"#,
    );

    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude", "codex", "agy-gemini"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
min_remaining_fraction = 0.05

[profiles.codex]
kind = "command"
bucket = "codex-cli"
argv = ["{fake_codex}"]
rate_limit_patterns = ["rate limit"]

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{fake_agy}"
model = "gemini-4-neon-high"
min_remaining_fraction = 0.25
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();

    let now = utc(2026, 12, 26, 4, 0, 0);
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(now)),
    );
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    match report {
        LocalRunReport::Completed {
            profile,
            bucket,
            stdout,
            attempts,
            ..
        } => {
            assert_eq!(profile.as_str(), "agy-gemini");
            assert_eq!(bucket.as_str(), "agy-gemini");
            assert_eq!(stdout, "Gemini fallback review OK\n");
            assert_eq!(attempts.len(), 3);
        }
        other => panic!("expected agy-gemini Completed, got {other:?}"),
    }

    // agy-3p cooled down to the LATER weekly reset (4 days, past 24h RollingWindow clamp)
    // and recorded BillingCycleExhausted (since remaining_fraction == 0.0).
    let state = store.load().await.unwrap();
    let claude_bucket = &state.buckets[&BucketId::try_from("agy-3p").unwrap()];
    assert_eq!(
        claude_bucket.cooldown_until,
        Some(utc(2026, 12, 30, 4, 0, 0))
    );
    assert_eq!(
        claude_bucket.cooldown_reason,
        Some(CooldownReason::BillingCycleExhausted)
    );
    let gemini_bucket = &state.buckets[&BucketId::try_from("agy-gemini").unwrap()];
    assert_eq!(gemini_bucket.dispatch_timestamps.len(), 1);
    assert!(gemini_bucket.cooldown_until.is_none());
}

#[tokio::test]
async fn all_exhausted_when_gemini_also_below_headroom_floor() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        r#"
cat <<'EOF'
{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[
  {"name":"Claude","buckets":[{"id":"3p-5h","window":"5h","remaining_fraction":0.0,"reset_time":"2026-12-26T08:00:00Z"}]},
  {"name":"Gemini","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":0.20,"reset_time":"2026-12-26T07:00:00Z"}]}
]}}}
EOF
"#,
    );

    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude", "agy-gemini"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{fake_agy}"
model = "gemini-4-neon-high"
min_remaining_fraction = 0.25
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();

    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    assert_eq!(report.exit_code(), exit_code::ALL_EXHAUSTED);
    assert!(matches!(report, LocalRunReport::AllExhausted { .. }));

    let state = store.load().await.unwrap();
    assert_eq!(
        state.buckets[&BucketId::try_from("agy-3p").unwrap()].cooldown_reason,
        Some(CooldownReason::RateLimited)
    );
    assert_eq!(
        state.buckets[&BucketId::try_from("agy-gemini").unwrap()].cooldown_reason,
        Some(CooldownReason::QuotaFloorReached)
    );
}

#[tokio::test]
async fn empty_diff_skips_without_spawning_agy_or_debiting_quota() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, false);

    let marker = dir.path().join("agy.spawned");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(r#"touch "{}" && exit 99"#, marker.display()),
    );

    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();

    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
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
    assert!(!marker.exists(), "agy must not be spawned on empty diff");
    let state = store.load().await.unwrap();
    let bucket = state.buckets.get(&BucketId::try_from("agy-3p").unwrap());
    assert!(bucket.is_none_or(|b| b.dispatch_timestamps.is_empty()));
}

#[tokio::test]
async fn usage_check_off_skips_preflight_and_missing_group_cascades_under_required() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let log_file = dir.path().join("agy.log");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
echo "$*" >> "{log}"
if [ "$1" = "--no-server" ] && [ "$2" = "usage" ]; then
  # Workspace/Free response with no 3p-* buckets.
  echo '{{"status":"SUCCESS","command":{{"name":"usage","data":{{"groups":[]}}}}}}'
  exit 0
fi
cat >/dev/null
printf '%s\n' '{{"event":"result","result":{{"status":"SUCCESS","response":"PAYG review succeeded"}}}}'
"#,
            log = log_file.display(),
        ),
    );

    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-strict", "agy-payg"]

[profiles.agy-strict]
kind = "agy-cli"
bucket = "agy-strict"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "required"

[profiles.agy-payg]
kind = "agy-cli"
bucket = "agy-payg"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();

    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    match report {
        LocalRunReport::Completed {
            profile,
            stdout,
            attempts,
            ..
        } => {
            assert_eq!(profile.as_str(), "agy-payg");
            assert_eq!(stdout, "PAYG review succeeded\n");
            assert_eq!(attempts.len(), 2);
            assert!(matches!(
                attempts[0].outcome,
                LocalAttemptOutcome::FailedConfig { .. }
            ));
        }
        other => panic!("expected agy-payg Completed, got {other:?}"),
    }

    // Exactly 2 invocations: 1 usage preflight for agy-strict, 0 preflight + 1 review for agy-payg.
    let log = fs::read_to_string(&log_file).unwrap();
    assert_eq!(log.lines().count(), 2);
}

#[tokio::test]
async fn exit_zero_with_blank_response_cascades_to_next_profile() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        r#"
cat >/dev/null
printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","response":"   "}}'
"#,
    );
    let fake_codex = write_script(dir.path(), "fake-codex", r#"echo "Codex saved the day""#);

    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude", "codex"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"

[profiles.codex]
kind = "command"
bucket = "codex-cli"
argv = ["{fake_codex}"]
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();

    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    match report {
        LocalRunReport::Completed {
            profile,
            stdout,
            attempts,
            ..
        } => {
            assert_eq!(profile.as_str(), "codex");
            assert_eq!(stdout, "Codex saved the day\n");
            assert!(matches!(
                attempts[0].outcome,
                LocalAttemptOutcome::FailedTransient { .. }
            ));
        }
        other => panic!("expected codex Completed, got {other:?}"),
    }
}

#[test]
fn cli_status_and_run_render_agy_cli_and_quota_floor_reached() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        r#"
if [ "$1" = "--no-server" ] && [ "$2" = "usage" ]; then
  cat <<'EOF'
{"status":"SUCCESS","command":{"name":"usage","data":{"groups":[
  {"name":"Claude","buckets":[{"id":"3p-5h","window":"5h","remaining_fraction":0.02,"reset_time":"2099-01-01T00:00:00Z"}]},
  {"name":"Gemini","buckets":[{"id":"gemini-5h","window":"5h","remaining_fraction":0.80,"reset_time":"2099-01-01T00:00:00Z"}]}
]}}}
EOF
  exit 0
fi
cat >/dev/null
printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","response":"Gemini CLI review OK"}}'
"#,
    );

    let user_cfg = dir.path().join("config.toml");
    fs::write(
        &user_cfg,
        format!(
            r#"
schema_version = 1
default_order = ["agy-claude", "agy-gemini"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
min_remaining_fraction = 0.05

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{fake_agy}"
model = "gemini-4-neon-high"
min_remaining_fraction = 0.25
"#
        ),
    )
    .unwrap();
    let state_file = dir.path().join("local-state.json");

    let run_out = Command::new(env!("CARGO_BIN_EXE_secondchair"))
        .current_dir(&repo)
        .env_remove("GITHUB_ACTIONS")
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--json",
            "run",
            "--base",
            "main",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_json: serde_json::Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(run_json["ok"], true);
    assert_eq!(run_json["data"]["action"], "completed");
    assert_eq!(run_json["data"]["profile"], "agy-gemini");
    assert_eq!(run_json["data"]["stdout"], "Gemini CLI review OK\n");

    let status_out = Command::new(env!("CARGO_BIN_EXE_secondchair"))
        .current_dir(&repo)
        .env_remove("GITHUB_ACTIONS")
        .args([
            "--user-config",
            user_cfg.to_str().unwrap(),
            "--state-file",
            state_file.to_str().unwrap(),
            "--json",
            "status",
        ])
        .output()
        .unwrap();
    assert_eq!(status_out.status.code(), Some(0));
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["ok"], true);
    let buckets = status_json["data"]["buckets"].as_array().unwrap();
    let claude_entry = buckets.iter().find(|b| b["bucket"] == "agy-3p").unwrap();
    assert_eq!(claude_entry["cooldown_reason"], "quota_floor_reached");
}

#[tokio::test]
async fn denied_actions_with_preamble_releases_reservation_and_cascades() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let fixture = include_str!("fixtures/agy/stream_denied_preamble.ndjson");
    let fixture_file = dir.path().join("denied.ndjson");
    fs::write(&fixture_file, fixture).unwrap();

    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
cat >/dev/null
cat "{fixture}"
"#,
            fixture = fixture_file.display()
        ),
    );
    let fake_codex = write_script(dir.path(), "fake-codex", r#"echo "Codex completed review""#);

    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude", "codex"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"

[profiles.codex]
kind = "command"
bucket = "codex-cli"
argv = ["{fake_codex}"]
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();

    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();

    match report {
        LocalRunReport::Completed {
            profile,
            stdout,
            attempts,
            ..
        } => {
            assert_eq!(profile.as_str(), "codex");
            assert_eq!(stdout, "Codex completed review\n");
            assert_eq!(attempts.len(), 2);
            assert!(matches!(
                &attempts[0].outcome,
                LocalAttemptOutcome::FailedTransient { reason, .. }
                    if reason.contains("permission denial") && reason.contains("(command)")
            ));
        }
        other => panic!("expected codex Completed, got {other:?}"),
    }

    let state = store.load().await.unwrap();
    let agy_bucket = &state.buckets[&BucketId::try_from("agy-3p").unwrap()];
    assert!(
        agy_bucket.dispatch_timestamps.is_empty(),
        "agy-3p reservation must be released"
    );
    assert_eq!(agy_bucket.monthly_count, 0);
    assert!(agy_bucket.cooldown_until.is_none());
}

#[tokio::test]
async fn tool_permissions_modes_and_custom_allow_permissions_emit_expected_settings() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);

    let settings_file = dir.path().join("settings.json");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
prev=""
for arg in "$@"; do
  if [ "$prev" = "--settings" ]; then
    printf '%s' "$arg" > "{out}"
  fi
  prev="$arg"
done
cat >/dev/null
printf '%s\n' '{{"event":"result","result":{{"status":"SUCCESS","response":"OK"}}}}'
"#,
            out = settings_file.display()
        ),
    );

    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-perm", "agy-ro"]

[profiles.agy-perm]
kind = "agy-cli"
bucket = "agy-perm"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"
tool_permissions = "permissive"
allow_permissions = ["read_url(docs.rs)"]

[profiles.agy-ro]
kind = "agy-cli"
bucket = "agy-ro"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"
tool_permissions = "read_only"
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );

    // Permissive profile
    let p_perm = (&user_cfg.profiles["agy-perm"], "agy-perm");
    let id_perm = secondchair::types::ProviderName::try_from(p_perm.1).unwrap();
    run_local(
        &[(&id_perm, p_perm.0)],
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    let perm_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_file).unwrap()).unwrap();
    assert_eq!(perm_json["useG1Credits"], false);
    assert_eq!(perm_json["agentMode"], "");
    assert_eq!(perm_json["enableTerminalSandbox"], false);
    assert_eq!(perm_json["toolPermission"], "always-proceed");
    assert_eq!(
        perm_json["permissions"]["allow"],
        serde_json::json!(["read_url(docs.rs)"])
    );
    assert_eq!(
        perm_json["permissions"]["deny"],
        serde_json::json!(["write_file(*)"])
    );

    // ReadOnly profile
    let p_ro = (&user_cfg.profiles["agy-ro"], "agy-ro");
    let id_ro = secondchair::types::ProviderName::try_from(p_ro.1).unwrap();
    run_local(
        &[(&id_ro, p_ro.0)],
        &store,
        &runtime_for(&repo),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    let ro_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_file).unwrap()).unwrap();
    assert_eq!(ro_json["useG1Credits"], false);
    assert_eq!(ro_json["enableTerminalSandbox"], true);
    assert_eq!(ro_json["toolPermission"], "request-review");
    assert_eq!(
        ro_json["permissions"]["deny"],
        serde_json::json!(["write_file(*)", "command(*)"])
    );
    assert!(ro_json["permissions"].get("allow").is_none());
}

#[tokio::test]
async fn linked_git_worktree_mounts_git_common_dir_and_preserves_literal_base_placeholder() {
    let dir = tempdir().unwrap();
    let main_repo = dir.path().join("main-repo");
    let wt_dir = dir.path().join("wt-feature");
    fs::create_dir(&main_repo).unwrap();
    init_git_repo(&main_repo, false);

    let wt_out = Command::new("git")
        .args([
            "worktree",
            "add",
            "-b",
            "feature",
            wt_dir.to_str().unwrap(),
            "main",
        ])
        .current_dir(&main_repo)
        .output()
        .unwrap();
    assert!(
        wt_out.status.success(),
        "git worktree add failed: {}",
        String::from_utf8_lossy(&wt_out.stderr)
    );
    fs::write(
        wt_dir.join("lib.rs"),
        "pub fn alpha() -> i32 { 2 }\npub fn gamma() -> i32 { 4 }\n",
    )
    .unwrap();

    let settings_file = dir.path().join("wt-settings.json");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
prev=""
for arg in "$@"; do
  if [ "$prev" = "--settings" ]; then
    printf '%s' "$arg" > "{out}"
  fi
  prev="$arg"
done
cat >/dev/null
printf '%s\n' '{{"event":"result","result":{{"status":"SUCCESS","response":"WT OK"}}}}'
"#,
            out = settings_file.display()
        ),
    );
    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"
allow_permissions = ["read_file(/opt/docs-{{base}})"]
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&wt_dir),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(report, LocalRunReport::Completed { .. }));

    let settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_file).unwrap()).unwrap();
    let expected_common = fs::canonicalize(main_repo.join(".git")).unwrap();
    let expected_rule = format!("read_file({})", expected_common.display());
    assert_eq!(
        settings["permissions"]["allow"],
        serde_json::json!([expected_rule, "read_file(/opt/docs-{base})"])
    );
}

#[tokio::test]
async fn linked_git_worktree_with_glob_metacharacters_omits_common_dir_rule() {
    let dir = tempdir().unwrap();
    let main_repo = dir.path().join("repo-{glob}");
    let wt_dir = dir.path().join("wt-glob");
    fs::create_dir(&main_repo).unwrap();
    init_git_repo(&main_repo, false);

    let wt_out = Command::new("git")
        .args([
            "worktree",
            "add",
            "-b",
            "feature-glob",
            wt_dir.to_str().unwrap(),
            "main",
        ])
        .current_dir(&main_repo)
        .output()
        .unwrap();
    assert!(
        wt_out.status.success(),
        "git worktree add failed: {}",
        String::from_utf8_lossy(&wt_out.stderr)
    );
    fs::write(
        wt_dir.join("lib.rs"),
        "pub fn alpha() -> i32 { 2 }\npub fn delta() -> i32 { 5 }\n",
    )
    .unwrap();

    let settings_file = dir.path().join("wt-glob-settings.json");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
prev=""
for arg in "$@"; do
  if [ "$prev" = "--settings" ]; then
    printf '%s' "$arg" > "{out}"
  fi
  prev="$arg"
done
cat >/dev/null
printf '%s\n' '{{"event":"result","result":{{"status":"SUCCESS","response":"WT OK"}}}}'
"#,
            out = settings_file.display()
        ),
    );
    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );
    let report = run_local(
        &profiles,
        &store,
        &runtime_for(&wt_dir),
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    assert!(matches!(report, LocalRunReport::Completed { .. }));

    let settings: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&settings_file).unwrap()).unwrap();
    assert!(settings["permissions"].get("allow").is_none());
}

#[tokio::test]
async fn coderabbit_fallback_to_agy_injects_instructions_without_coderabbit_yaml() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);
    fs::write(repo.join(".coderabbit.yaml"), "CR_ONLY_SENTINEL: true\n").unwrap();
    fs::write(repo.join("REVIEW_GUIDE.md"), "USER_GUIDE_SENTINEL\n").unwrap();

    let cr_stub = write_script(
        dir.path(),
        "fake-cr",
        "echo 'Error: Review rate limited' >&2\nexit 1",
    );
    let stdin_capture = dir.path().join("agy-stdin.ndjson");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
cat > "{cap}"
printf '%s\n' '{{"event":"result","result":{{"status":"SUCCESS","response":"AGY OK"}}}}'
"#,
            cap = stdin_capture.display()
        ),
    );
    let toml = format!(
        r#"
schema_version = 1
default_order = ["cr", "agy-claude"]

[profiles.cr]
kind = "coderabbit-cli"
bucket = "cr"
argv = ["{cr_stub}", "review", "--agent", "--base", "{{base}}"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );
    let mut rt = runtime_for(&repo);
    rt.fresh = true;
    rt.instructions = vec!["REVIEW_GUIDE.md".to_owned()];
    rt.prepend_coderabbit_yaml = true;

    let report = run_local(&profiles, &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    assert!(matches!(
        report,
        LocalRunReport::Completed { ref profile, .. } if profile.as_str() == "agy-claude"
    ));

    let stdin_line = fs::read_to_string(&stdin_capture).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdin_line.trim()).unwrap();
    let content = parsed["message"]["content"].as_str().unwrap();
    assert!(content.contains("USER_GUIDE_SENTINEL"));
    assert!(!content.contains("CR_ONLY_SENTINEL"));
}

#[tokio::test]
async fn instructions_budget_uses_256k_independent_of_max_stdin_bytes() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);
    // 100 KiB instruction file exceeds profile's 64 KiB `max_stdin_bytes` diff cap
    // but fits inside `MAX_INSTRUCTIONS_BYTES` (256 KiB), matching CLI validation.
    let instr_body = "G".repeat(100 * 1024);
    fs::write(repo.join("LARGE_GUIDE.md"), &instr_body).unwrap();

    let stdin_capture = dir.path().join("agy-stdin.ndjson");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
cat > "{cap}"
printf '%s\n' '{{"event":"result","result":{{"status":"SUCCESS","response":"AGY OK"}}}}'
"#,
            cap = stdin_capture.display()
        ),
    );
    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fake_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"
max_stdin_bytes = 65536
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 26, 4, 0, 0))),
    );
    let mut rt = runtime_for(&repo);
    rt.instructions = vec!["LARGE_GUIDE.md".to_owned()];

    let report = run_local(&profiles, &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    assert!(matches!(report, LocalRunReport::Completed { .. }));
    let stdin_line = fs::read_to_string(&stdin_capture).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdin_line.trim()).unwrap();
    assert!(
        parsed["message"]["content"]
            .as_str()
            .unwrap()
            .contains(&instr_body)
    );
}

#[tokio::test]
async fn nine_single_line_golden_json_fixtures_auto_omitted_without_repo_config() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, false);

    // Stage and commit 9 golden JSON fixtures + a normal Rust file, then modify all 10
    // so the raw diff exceeds 2 MiB (9 * ~260 KiB single-line JSON diffs > 2.3 MiB).
    let fixtures_dir = repo.join("tests/golden");
    fs::create_dir_all(&fixtures_dir).unwrap();
    for i in 0..9 {
        let old_json = format!(r#"{{"fixture":{i},"payload":"{}"}}"#, "a".repeat(130_000));
        fs::write(fixtures_dir.join(format!("case_{i}.json")), old_json).unwrap();
    }
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    };
    run_git(&["add", "tests/golden"]);
    run_git(&["commit", "-m", "add golden fixtures"]);

    for i in 0..9 {
        let new_json = format!(r#"{{"fixture":{i},"payload":"{}"}}"#, "b".repeat(130_000));
        fs::write(fixtures_dir.join(format!("case_{i}.json")), new_json).unwrap();
    }
    fs::write(
        repo.join("lib.rs"),
        "pub fn alpha() -> i32 { 42 }\npub fn review_me() -> bool { true }\n",
    )
    .unwrap();

    let stdin_capture = dir.path().join("agy-stdin.ndjson");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
cat > "{cap}"
printf '%s\n' '{{"event":"result","result":{{"status":"SUCCESS","response":"REVIEW OK"}}}}'
"#,
            cap = stdin_capture.display()
        ),
    );
    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-gemini"]

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{fake_agy}"
model = "gemini-3-pro-high"
usage_check = "off"
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 7, 0, 0))),
    );
    let rt = runtime_for(&repo);

    let report = run_local(&profiles, &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    let diff_warnings = report.diff_warnings();
    let LocalRunReport::Completed {
        review_skipped,
        attempts,
        ..
    } = report
    else {
        panic!("expected Completed, got {report:?}");
    };
    assert!(!review_skipped);
    let summary = attempts[0]
        .diff_filter
        .as_ref()
        .expect("expected diff_filter summary");
    assert_eq!(summary.ignored_files_count, 0);
    assert_eq!(summary.omitted_files_count, 9);
    assert_eq!(summary.omitted_files.len(), 9);
    assert!(!summary.all_files_excluded);

    assert_eq!(diff_warnings.len(), 1);
    assert!(diff_warnings[0].contains("omitted 9 oversized/minified file(s) from git diff"));
    assert!(diff_warnings[0].contains("(+4 more)"));

    let stdin_line = fs::read_to_string(&stdin_capture).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(stdin_line.trim()).unwrap();
    let content = parsed["message"]["content"].as_str().unwrap();
    assert!(content.contains("BEGIN OMITTED FILES"));
    assert!(content.contains("\"tests/golden/case_0.json\" (line exceeds 16 KiB limit)"));
    assert!(content.contains("\"tests/golden/case_8.json\" (line exceeds 16 KiB limit)"));
    assert!(content.contains("pub fn review_me() -> bool { true }"));
    assert!(!content.contains(&"b".repeat(1000)));
}

#[tokio::test]
async fn review_ignore_and_all_excluded_skip_with_warning_and_release_quota() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, false);

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    };

    fs::create_dir_all(repo.join("ignored")).unwrap();
    fs::create_dir_all(repo.join("tests/fixtures")).unwrap();
    fs::create_dir_all(repo.join("generated")).unwrap();
    fs::write(repo.join("ignored/from_ignored.rs"), "pub fn a() {}\n").unwrap();
    fs::write(repo.join("old_source.rs"), "pub fn moved_out() {}\n").unwrap();
    fs::write(repo.join("Cargo.lock"), "lock = 1\n").unwrap();
    fs::write(repo.join("tests/fixtures/huge.json"), "{}\n").unwrap();
    fs::write(repo.join("generated/data.json"), "{}\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "seed"]);

    // Rename ignored -> non-ignored (MUST be reviewed), rename non-ignored -> ignored,
    // modify Cargo.lock, generated/data.json, and huge ignored fixture, and edit lib.rs.
    run_git(&["mv", "ignored/from_ignored.rs", "kept_renamed.rs"]);
    run_git(&["mv", "old_source.rs", "tests/fixtures/moved_out.rs"]);
    fs::write(repo.join("Cargo.lock"), "lock = 2\n").unwrap();
    fs::write(repo.join("generated/data.json"), "{\"gen\":true}\n").unwrap();
    fs::write(
        repo.join("tests/fixtures/huge.json"),
        format!(r#"{{"huge":"{}"}}"#, "x".repeat(300_000)),
    )
    .unwrap();
    fs::write(repo.join("lib.rs"), "pub fn alpha() -> i32 { 99 }\n").unwrap();

    let marker = dir.path().join("agy-invoked");
    let stdin_capture = dir.path().join("agy-stdin.ndjson");
    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        &format!(
            r#"
touch "{marker}"
cat > "{cap}"
printf '%s\n' '{{"event":"result","result":{{"status":"SUCCESS","response":"OK"}}}}'
"#,
            marker = marker.display(),
            cap = stdin_capture.display()
        ),
    );
    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-gemini"]

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{fake_agy}"
model = "gemini-3-pro-high"
usage_check = "off"
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 7, 10, 0))),
    );

    // 1. Ignore patterns (including `**/fixtures` and anchored `/gen*` wildcard dir patterns)
    // exclude Cargo.lock, generated/data.json, and tests/fixtures/** while keeping renamed source.
    let mut rt = runtime_for(&repo);
    rt.review_ignore = vec![
        "**/fixtures".to_owned(),
        "/gen*".to_owned(),
        "*.lock".to_owned(),
        "!ignored/**".to_owned(),
        "../outside".to_owned(),
    ];
    let report = run_local(&profiles, &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    let warnings = report.diff_warnings();
    let LocalRunReport::Completed {
        review_skipped: false,
        attempts: ignore_attempts,
        ..
    } = report
    else {
        panic!("expected Completed with review_skipped=false, got {report:?}");
    };
    let ignore_summary = ignore_attempts[0]
        .diff_filter
        .as_ref()
        .expect("expected diff_filter summary");
    assert_eq!(
        ignore_summary.omitted_files_count, 0,
        "huge.json must be excluded by [review].ignore, not auto-omitted"
    );
    assert_eq!(
        ignore_summary.ignored_files_count, 4,
        "expected Cargo.lock, generated/data.json, tests/fixtures/huge.json, and tests/fixtures/moved_out.rs ignored: {ignore_summary:?}"
    );
    assert!(warnings.iter().any(|w| w.contains("prefixed with `!`")));
    assert!(warnings.iter().any(|w| w.contains("path traversal")));
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("excluded 4 file(s) matching [review].ignore"))
    );
    let content = serde_json::from_str::<serde_json::Value>(
        fs::read_to_string(&stdin_capture).unwrap().trim(),
    )
    .unwrap()["message"]["content"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(content.contains("kept_renamed.rs"));
    assert!(content.contains("pub fn alpha() -> i32 { 99 }"));
    assert!(!content.contains("diff --git a/tests/fixtures/huge.json"));
    assert!(!content.contains("diff --git a/generated/data.json"));
    assert!(!content.contains("\"gen\":true"));
    assert!(!content.contains("diff --git a/Cargo.lock"));
    assert!(!content.contains("lock = 2"));

    // 2. Wildcard `**` excludes all files -> skips without spawning `agy`, releases quota, warns loudly.
    fs::remove_file(&marker).unwrap();
    let store_skip = FileLocalStore::with_clock(
        dir.path().join("local-state-skip.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 7, 15, 0))),
    );
    let mut rt_all = runtime_for(&repo);
    rt_all.review_ignore = vec!["**".to_owned()];
    let skip_report = run_local(&profiles, &store_skip, &rt_all, LocalRunOptions::default())
        .await
        .unwrap();
    let skip_warnings = skip_report.diff_warnings();
    let LocalRunReport::Completed {
        review_skipped,
        attempts,
        ..
    } = skip_report
    else {
        panic!("expected Completed skip, got {skip_report:?}");
    };
    assert!(review_skipped);
    assert!(
        !marker.exists(),
        "agy must not be spawned on empty filtered diff"
    );
    assert!(
        attempts[0]
            .diff_filter
            .as_ref()
            .is_some_and(|s| s.all_files_excluded && s.ignored_files_count > 0)
    );
    assert!(
        skip_warnings
            .iter()
            .any(|w| w.contains("no reviewable diff remained"))
    );
    let persisted = store_skip.load().await.unwrap();
    assert!(
        persisted
            .buckets
            .values()
            .all(|b| b.dispatch_timestamps.is_empty())
    );

    // 3. Fixtures-only commit (no review_ignore) -> all omitted -> review_skipped + loud warning + zero quota debit.
    let dir2 = tempdir().unwrap();
    let repo2 = dir2.path().join("repo2");
    fs::create_dir(&repo2).unwrap();
    init_git_repo(&repo2, false);
    fs::write(repo2.join("lib.rs"), format!("// {}\n", "z".repeat(30_000))).unwrap();
    let store_omitted = FileLocalStore::with_clock(
        dir2.path().join("local-state-omitted.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 7, 20, 0))),
    );
    let rt_omitted = runtime_for(&repo2);
    let omitted_report = run_local(
        &profiles,
        &store_omitted,
        &rt_omitted,
        LocalRunOptions::default(),
    )
    .await
    .unwrap();
    let omitted_warnings = omitted_report.diff_warnings();
    assert!(matches!(
        omitted_report,
        LocalRunReport::Completed {
            review_skipped: true,
            ..
        }
    ));
    assert!(
        !marker.exists(),
        "agy must not be spawned when all files omitted"
    );
    assert!(
        omitted_warnings
            .iter()
            .any(|w| w.contains("all 1 changed file(s) were omitted")
                && w.contains("no reviewable diff remained"))
    );
    let persisted2 = store_omitted.load().await.unwrap();
    assert!(
        persisted2
            .buckets
            .values()
            .all(|b| b.dispatch_timestamps.is_empty())
    );
}

#[tokio::test]
async fn cascade_deduplicates_identical_diff_filter_warnings_across_attempts() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git_repo(&repo, true);
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    fs::write(repo.join("fixture.json"), "{}\n").unwrap();
    run_git(&["add", "fixture.json"]);
    run_git(&["commit", "-m", "fixture"]);
    fs::write(
        repo.join("fixture.json"),
        format!(r#"{{"d":"{}"}}"#, "m".repeat(30_000)),
    )
    .unwrap();
    fs::write(repo.join("lib.rs"), "pub fn alpha() -> i32 { 7 }\n").unwrap();

    let fail_agy = write_script(
        dir.path(),
        "fail-agy",
        r#"printf '%s\n' '{"event":"result","result":{"status":"ERROR","error":"RESOURCE_EXHAUSTED"}}'"#,
    );
    let ok_agy = write_script(
        dir.path(),
        "ok-agy",
        r#"printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","response":"FALLBACK OK"}}'"#,
    );
    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-claude", "agy-gemini"]

[profiles.agy-claude]
kind = "agy-cli"
bucket = "agy-3p"
binary = "{fail_agy}"
model = "claude-sonnet-5-5-high"
usage_check = "off"

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{ok_agy}"
model = "gemini-3-pro-high"
usage_check = "off"
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 7, 30, 0))),
    );
    let rt = runtime_for(&repo);

    let report = run_local(&profiles, &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    let warnings = report.diff_warnings();
    assert!(matches!(
        report,
        LocalRunReport::Completed { ref profile, ref attempts, .. }
            if profile.as_str() == "agy-gemini" && attempts.len() == 2
    ));
    assert_eq!(
        warnings.len(),
        1,
        "warnings should be deduplicated: {warnings:?}"
    );
    assert!(warnings[0].contains("fixture.json"));
}

#[tokio::test]
async fn user_gitconfig_mnemonic_and_noprefix_do_not_corrupt_omitted_paths() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    let fake_home = dir.path().join("home");
    fs::create_dir(&repo).unwrap();
    fs::create_dir(&fake_home).unwrap();
    init_git_repo(&repo, false);

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(["-c", "commit.gpgsign=false"])
            .args(args)
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    fs::create_dir_all(repo.join("b")).unwrap();
    fs::write(repo.join("b/min.json"), "{}\n").unwrap();
    run_git(&["add", "b/min.json"]);
    run_git(&["commit", "-m", "add b/min.json"]);
    fs::write(
        repo.join("b/min.json"),
        format!(r#"{{"p":"{}"}}"#, "m".repeat(30_000)),
    )
    .unwrap();
    fs::write(repo.join("lib.rs"), "pub fn alpha() -> i32 { 11 }\n").unwrap();

    // Configure both `mnemonicPrefix = true` and `noprefix = true` in the user's ~/.gitconfig.
    fs::write(
        fake_home.join(".gitconfig"),
        "[diff]\n\tmnemonicPrefix = true\n\tnoprefix = true\n",
    )
    .unwrap();

    let fake_agy = write_script(
        dir.path(),
        "fake-agy",
        r#"printf '%s\n' '{"event":"result","result":{"status":"SUCCESS","response":"OK"}}'"#,
    );
    let toml = format!(
        r#"
schema_version = 1
default_order = ["agy-gemini"]

[profiles.agy-gemini]
kind = "agy-cli"
bucket = "agy-gemini"
binary = "{fake_agy}"
model = "gemini-3-pro-high"
usage_check = "off"
"#
    );
    let user_cfg = UserConfig::from_toml_str(&toml).unwrap();
    let profiles = resolve_local_profiles(&user_cfg, None).unwrap();
    let store = FileLocalStore::with_clock(
        dir.path().join("local-state.json"),
        Arc::new(FixedClock::new(utc(2026, 12, 29, 7, 35, 0))),
    );
    let mut env = MapEnv::base_unix();
    env.0
        .insert("HOME".to_owned(), fake_home.to_str().unwrap().to_owned());
    let mut rt = runtime_for(&repo);
    rt.env = Arc::new(env);

    let report = run_local(&profiles, &store, &rt, LocalRunOptions::default())
        .await
        .unwrap();
    let LocalRunReport::Completed { attempts, .. } = report else {
        panic!("expected Completed, got {report:?}");
    };
    let summary = attempts[0].diff_filter.as_ref().unwrap();
    assert_eq!(summary.omitted_files_count, 1);
    assert_eq!(summary.omitted_files[0].path, "b/min.json");
}
