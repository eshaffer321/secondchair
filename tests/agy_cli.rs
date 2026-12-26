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
    assert!(lines[1].contains("--mode plan"));
    assert!(lines[1].contains("--input-format stream-json"));
    assert!(lines[1].contains("--output-format stream-json"));
    assert!(lines[1].contains(r#"--settings {"useG1Credits":false}"#));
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
