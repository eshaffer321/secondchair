//! Shared helpers for integration tests.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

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
