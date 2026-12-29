//! Shared helpers for integration tests.

use std::ffi::OsString;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

#[cfg(windows)]
const GIT_CONFIG_NULL_PATH: &str = "NUL";
#[cfg(not(windows))]
const GIT_CONFIG_NULL_PATH: &str = "/dev/null";

/// Writes `content` to `path` as a `0755` executable that is safe to exec
/// while other test threads are spawning subprocesses.
///
/// WHY: Writing an executable with `fs::write` in this process and then
/// exec'ing it races with concurrent test threads spawning children: a child
/// forked while our write fd is still open inherits that fd until its own
/// `exec`, so exec'ing the script fails with `ETXTBSY` ("Text file busy") on
/// Linux (rust-lang/rust#114554). Copying a staged file into place via a
/// short-lived `cp` subprocess means this process never holds a write fd on
/// the executable's inode. The staging file itself is never exec'd, so an
/// inherited fd on it is harmless.
#[cfg(unix)]
#[allow(dead_code)]
pub fn write_executable(path: &Path, content: &str) {
    let mut staging = path.as_os_str().to_owned();
    staging.push(".staging");
    let staging = Path::new(&staging);

    fs::write(staging, content).unwrap();
    let status = Command::new("cp")
        .arg(staging)
        .arg(path)
        .status()
        .expect("failed to run `cp` while writing test executable");
    assert!(
        status.success(),
        "`cp` failed while writing test executable"
    );
    fs::remove_file(staging).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Runs `git` inside `dir` with an isolated environment and config, returning
/// trimmed UTF-8 stdout.
///
/// WHY: Clears inherited env vars (`HOME`, `XDG_CONFIG_HOME`, `GIT_CONFIG_*`,
/// `GIT_DIR`, `GIT_WORK_TREE`, etc.) and explicitly sets `GIT_CONFIG_GLOBAL`,
/// `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`, author/committer identity,
/// and `-c commit.gpgsign=false` so host `~/.gitconfig`, `~/.config/git/ignore`,
/// `/etc/gitconfig`, or parent git-hook env vars cannot break or alter test
/// repositories.
#[allow(dead_code)]
pub fn run_git(dir: &Path, args: &[&str]) -> String {
    let path = std::env::var_os("PATH").unwrap_or_else(|| {
        #[cfg(unix)]
        {
            OsString::from("/usr/local/bin:/usr/bin:/bin")
        }
        #[cfg(not(unix))]
        {
            OsString::new()
        }
    });

    let mut cmd = Command::new("git");
    cmd.args(["-c", "commit.gpgsign=false"])
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", path)
        .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_PATH)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com");

    #[cfg(unix)]
    if let Some(tmpdir) = std::env::var_os("TMPDIR") {
        cmd.env("TMPDIR", tmpdir);
    }

    #[cfg(windows)]
    for key in ["SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "PATHEXT"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }

    let out = cmd.output().expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed (status: {:?}): {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("git stdout must be UTF-8")
        .trim()
        .to_owned()
}

/// Initializes an isolated git repository in `dir` on `branch` with an initial
/// commit containing `seed_file` -> `seed_content`, returning the initial
/// `HEAD` commit SHA.
#[allow(dead_code)]
pub fn init_git_repo(dir: &Path, branch: &str, seed_file: &str, seed_content: &str) -> String {
    run_git(dir, &["init", "-q", "-b", branch]);
    fs::write(dir.join(seed_file), seed_content).unwrap();
    run_git(dir, &["add", "--", seed_file]);
    run_git(dir, &["commit", "-q", "-m", "initial"]);
    run_git(dir, &["rev-parse", "HEAD"])
}
