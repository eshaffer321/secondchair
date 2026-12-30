//! Shared pure-`std` filesystem guards for symlink refusal, bounded reads,
//! directory identity tracking, staged temp writes, and parent-dir syncing.
//!
//! # Security & Platform Limitations
//!
//! Because this crate sets `#![forbid(unsafe_code)]` and does not enable
//! `rustix/fs` dirfd primitives (`openat(O_NOFOLLOW)`, `renameat`), these
//! helpers rely on pure-`std` `symlink_metadata`, `canonicalize`, post-open
//! `File::metadata`, and Unix `(dev, ino)` equality checks:
//! - **Unix TOCTOU window:** checks narrow but cannot completely eliminate a
//!   concurrent kernel pathname race between the final `symlink_metadata` /
//!   `canonicalize` check and `File::open` or `rename`. If `File::open`
//!   returns `NotFound` after a successful pre-open `symlink_metadata`, the
//!   path is re-checked with `symlink_metadata` so a dangling-symlink swap
//!   reports [`FsGuardError::SymlinkRefused`] instead of
//!   [`FsGuardError::NotFound`]. Without `O_NONBLOCK` (unavailable in pure
//!   `std` under `#![forbid(unsafe_code)]`), a concurrent regular-file to FIFO
//!   swap inside that narrow window could still block in `File::open`.
//! - **Non-Unix (e.g., Windows):** `FileId` is omitted and `file_id` is not
//!   defined; identity checks fall back to canonical path containment,
//!   `symlink_metadata` file-type verification, and (when `allow_case_variants`
//!   is enabled) same-parent case-folded filename comparison.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read as _, Write as _};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

/// Unix device/inode file identity used to detect pathname swaps across checks.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileId {
    dev: u64,
    ino: u64,
}

/// Extracts the Unix `(dev, ino)` identity from `meta`.
#[cfg(unix)]
pub(crate) fn file_id(meta: &fs::Metadata) -> FileId {
    FileId {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

/// Error returned by shared filesystem guard helpers in this module.
///
/// Callers map these variants into domain-specific errors (`ConfigError`,
/// `SyncError`, `CliError`) to preserve their documented exit codes.
#[derive(Debug)]
pub(crate) enum FsGuardError {
    SymlinkRefused { path: PathBuf },
    NotRegularFile { path: PathBuf },
    NotDirectory { path: PathBuf },
    TooLarge { path: PathBuf, max_bytes: u64 },
    NotFound { path: PathBuf },
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for FsGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SymlinkRefused { path } => {
                write!(
                    f,
                    "refusing to traverse or follow symlink path: {}",
                    path.display()
                )
            }
            Self::NotRegularFile { path } => {
                write!(f, "path is not a regular file: {}", path.display())
            }
            Self::NotDirectory { path } => {
                write!(f, "path is not a directory: {}", path.display())
            }
            Self::TooLarge { path, max_bytes } => {
                write!(
                    f,
                    "file {} exceeds {max_bytes}-byte size limit",
                    path.display()
                )
            }
            Self::NotFound { path } => {
                write!(f, "path not found: {}", path.display())
            }
            Self::Io { path, source } => {
                write!(f, "I/O error at {}: {source}", path.display())
            }
        }
    }
}

/// Verified directory snapshot used to re-check parent directories before
/// subsequent reads, staging, backups, persistence, or rollback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TrackedDir {
    pub(crate) path: PathBuf,
    pub(crate) expected_canonical: PathBuf,
    #[cfg(unix)]
    pub(crate) id: FileId,
}

/// Contents (and Unix permission bits) returned by [`read_verified_bounded`].
pub(crate) struct VerifiedFile {
    pub(crate) bytes: Vec<u8>,
    #[cfg(unix)]
    pub(crate) mode: u32,
}

/// Verifies that `canonical` matches `expected_canonical` (or, when
/// `allow_case_variants` is `true`, names the exact same non-symlink entry in
/// the exact same parent directory on a case-insensitive filesystem).
pub(crate) fn verify_canonical_entry(
    path: &Path,
    meta: &fs::Metadata,
    canonical: &Path,
    expected_canonical: &Path,
    allow_case_variants: bool,
) -> Result<PathBuf, FsGuardError> {
    if canonical == expected_canonical {
        return Ok(canonical.to_path_buf());
    }
    if allow_case_variants && is_same_dir_case_variant(meta, canonical, expected_canonical) {
        return Ok(canonical.to_path_buf());
    }
    Err(FsGuardError::SymlinkRefused {
        path: path.to_path_buf(),
    })
}

fn is_same_dir_case_variant(
    meta: &fs::Metadata,
    canonical: &Path,
    expected_canonical: &Path,
) -> bool {
    if canonical.parent() != expected_canonical.parent() {
        return false;
    }
    let Ok(canon_meta) = fs::symlink_metadata(canonical) else {
        return false;
    };
    if canon_meta.file_type().is_symlink() {
        return false;
    }
    let same_kind = (meta.file_type().is_file() && canon_meta.file_type().is_file())
        || (meta.file_type().is_dir() && canon_meta.file_type().is_dir());
    if !same_kind {
        return false;
    }
    #[cfg(unix)]
    {
        file_id(&canon_meta) == file_id(meta)
    }
    #[cfg(not(unix))]
    {
        match (canonical.file_name(), expected_canonical.file_name()) {
            (Some(a), Some(b)) => {
                a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
            }
            _ => false,
        }
    }
}

/// Inspects `path` without following symlinks and verifies it is a real
/// directory whose canonical location matches `expected_canonical` (optionally
/// allowing same-parent case variants when `allow_case_variants` is `true`).
///
/// Returns `Ok(None)` when `path` does not exist.
pub(crate) fn preflight_dir(
    path: &Path,
    expected_canonical: &Path,
    allow_case_variants: bool,
) -> Result<Option<TrackedDir>, FsGuardError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(FsGuardError::SymlinkRefused {
                    path: path.to_path_buf(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(FsGuardError::NotDirectory {
                    path: path.to_path_buf(),
                });
            }
            let canonical = fs::canonicalize(path).map_err(|_| FsGuardError::SymlinkRefused {
                path: path.to_path_buf(),
            })?;
            let verified_canonical = verify_canonical_entry(
                path,
                &meta,
                &canonical,
                expected_canonical,
                allow_case_variants,
            )?;
            Ok(Some(TrackedDir {
                path: path.to_path_buf(),
                expected_canonical: verified_canonical,
                #[cfg(unix)]
                id: file_id(&meta),
            }))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(FsGuardError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Re-verifies that a previously tracked directory still exists as a
/// non-symlink directory with the same canonical path and (on Unix) the same
/// `(dev, ino)` identity.
pub(crate) fn verify_tracked_dir(dir: &TrackedDir) -> Result<(), FsGuardError> {
    let meta = fs::symlink_metadata(&dir.path).map_err(|_| FsGuardError::SymlinkRefused {
        path: dir.path.clone(),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(FsGuardError::SymlinkRefused {
            path: dir.path.clone(),
        });
    }
    #[cfg(unix)]
    if file_id(&meta) != dir.id {
        return Err(FsGuardError::SymlinkRefused {
            path: dir.path.clone(),
        });
    }
    let canonical = fs::canonicalize(&dir.path).map_err(|_| FsGuardError::SymlinkRefused {
        path: dir.path.clone(),
    })?;
    if canonical != dir.expected_canonical {
        return Err(FsGuardError::SymlinkRefused {
            path: dir.path.clone(),
        });
    }
    Ok(())
}

/// Reads `path` as a regular non-symlink file capped at `max_bytes`, checking
/// `symlink_metadata`, post-open `File::metadata`, and Unix `(dev, ino)`
/// equality before reading bytes.
pub(crate) fn read_verified_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<VerifiedFile, FsGuardError> {
    read_verified_bounded_inner(
        path,
        max_bytes,
        #[cfg(test)]
        None,
    )
}

/// Test-only variant of [`read_verified_bounded`] invoking `before_open_hook`
/// between pre-open `symlink_metadata` and `File::open` for deterministic
/// TOCTOU symlink-swap tests.
#[cfg(test)]
pub(crate) fn read_verified_bounded_with_hook(
    path: &Path,
    max_bytes: u64,
    before_open_hook: &dyn Fn(),
) -> Result<VerifiedFile, FsGuardError> {
    read_verified_bounded_inner(path, max_bytes, Some(before_open_hook))
}

fn read_verified_bounded_inner(
    path: &Path,
    max_bytes: u64,
    #[cfg(test)] before_open_hook: Option<&dyn Fn()>,
) -> Result<VerifiedFile, FsGuardError> {
    let pre_meta = fs::symlink_metadata(path).map_err(|source| {
        if source.kind() == ErrorKind::NotFound {
            FsGuardError::NotFound {
                path: path.to_path_buf(),
            }
        } else {
            FsGuardError::Io {
                path: path.to_path_buf(),
                source,
            }
        }
    })?;
    if pre_meta.file_type().is_symlink() {
        return Err(FsGuardError::SymlinkRefused {
            path: path.to_path_buf(),
        });
    }
    if !pre_meta.file_type().is_file() {
        return Err(FsGuardError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    if pre_meta.len() > max_bytes {
        return Err(FsGuardError::TooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }

    #[cfg(test)]
    if let Some(hook) = before_open_hook {
        hook();
    }

    let file = match File::open(path) {
        Ok(file) => file,
        Err(source) if source.kind() == ErrorKind::NotFound => {
            // Re-check `symlink_metadata` so a dangling-symlink swap between
            // pre-open verification and `File::open` yields `SymlinkRefused`.
            if let Ok(recheck) = fs::symlink_metadata(path)
                && recheck.file_type().is_symlink()
            {
                return Err(FsGuardError::SymlinkRefused {
                    path: path.to_path_buf(),
                });
            }
            return Err(FsGuardError::NotFound {
                path: path.to_path_buf(),
            });
        }
        Err(source) => {
            return Err(FsGuardError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    let opened_meta = file.metadata().map_err(|source| FsGuardError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(FsGuardError::SymlinkRefused {
            path: path.to_path_buf(),
        });
    }
    #[cfg(unix)]
    if file_id(&opened_meta) != file_id(&pre_meta) {
        return Err(FsGuardError::SymlinkRefused {
            path: path.to_path_buf(),
        });
    }
    if opened_meta.len() > max_bytes {
        return Err(FsGuardError::TooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }

    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| FsGuardError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(FsGuardError::TooLarge {
            path: path.to_path_buf(),
            max_bytes,
        });
    }
    Ok(VerifiedFile {
        bytes,
        #[cfg(unix)]
        mode: opened_meta.mode() & 0o777,
    })
}

/// Appends `contents` to `path` after verifying the leaf path is not a symlink
/// or non-regular file, without rejecting symlinked ancestor directories (such
/// as macOS `/var -> /private/var` tempdirs or Linux `/tmp` symlinks).
// WHY: Pure-`std` `symlink_metadata`, `create_new(true)` when absent, and
// `append(true)` without `create` plus post-open `File::metadata` and Unix
// `(dev, ino)` equality prevent writing to swapped symlinks across Linux,
// macOS, and Windows while checking only the leaf rather than ancestor dirs.
// Adding `libc` or enabling `rustix/fs` / hardcoded `O_NOFOLLOW` constants was
// rejected as unnecessary dependency growth or platform fragility.
pub(crate) fn append_verified_file(path: &Path, contents: &[u8]) -> Result<(), FsGuardError> {
    append_verified_file_inner(
        path,
        contents,
        #[cfg(test)]
        None,
    )
}

/// Test-only variant of [`append_verified_file`] invoking `before_open_hook`
/// between pre-open `symlink_metadata` and `OpenOptions::open` for
/// deterministic TOCTOU symlink-swap tests.
#[cfg(test)]
pub(crate) fn append_verified_file_with_hook(
    path: &Path,
    contents: &[u8],
    before_open_hook: &dyn Fn(),
) -> Result<(), FsGuardError> {
    append_verified_file_inner(path, contents, Some(before_open_hook))
}

fn append_verified_file_inner(
    path: &Path,
    contents: &[u8],
    #[cfg(test)] before_open_hook: Option<&dyn Fn()>,
) -> Result<(), FsGuardError> {
    if path.as_os_str().as_encoded_bytes().ends_with(b"/") {
        return Err(FsGuardError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }

    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => Some(meta),
        Err(source) if source.kind() == ErrorKind::NotFound => None,
        Err(source) if source.kind() == ErrorKind::NotADirectory => {
            return Err(FsGuardError::NotDirectory {
                path: path.parent().unwrap_or(path).to_path_buf(),
            });
        }
        Err(source) => {
            return Err(FsGuardError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };

    let mut file = match pre_meta {
        None => {
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => {
                    return Err(FsGuardError::NotDirectory {
                        path: path.to_path_buf(),
                    });
                }
            };
            let parent_meta = fs::metadata(parent).map_err(|source| {
                if source.kind() == ErrorKind::NotFound {
                    FsGuardError::NotFound {
                        path: parent.to_path_buf(),
                    }
                } else {
                    FsGuardError::Io {
                        path: parent.to_path_buf(),
                        source,
                    }
                }
            })?;
            if !parent_meta.is_dir() {
                return Err(FsGuardError::NotDirectory {
                    path: parent.to_path_buf(),
                });
            }

            #[cfg(test)]
            if let Some(hook) = before_open_hook {
                hook();
            }

            let created = OpenOptions::new()
                .append(true)
                .create_new(true)
                .open(path)
                .map_err(|source| {
                    if source.kind() == ErrorKind::AlreadyExists
                        && let Ok(recheck) = fs::symlink_metadata(path)
                        && recheck.file_type().is_symlink()
                    {
                        return FsGuardError::SymlinkRefused {
                            path: path.to_path_buf(),
                        };
                    }
                    FsGuardError::Io {
                        path: path.to_path_buf(),
                        source,
                    }
                })?;
            let opened_meta = created.metadata().map_err(|source| FsGuardError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            if !opened_meta.file_type().is_file() {
                return Err(FsGuardError::NotRegularFile {
                    path: path.to_path_buf(),
                });
            }
            created
        }
        Some(pre_meta) => {
            if pre_meta.file_type().is_symlink() {
                return Err(FsGuardError::SymlinkRefused {
                    path: path.to_path_buf(),
                });
            }
            if !pre_meta.file_type().is_file() {
                return Err(FsGuardError::NotRegularFile {
                    path: path.to_path_buf(),
                });
            }

            #[cfg(test)]
            if let Some(hook) = before_open_hook {
                hook();
            }

            let opened = match OpenOptions::new().append(true).open(path) {
                Ok(file) => file,
                Err(source) if source.kind() == ErrorKind::NotFound => {
                    // Re-check `symlink_metadata` so a dangling-symlink swap
                    // between pre-open verification and `open` yields
                    // `SymlinkRefused` without creating any target file.
                    if let Ok(recheck) = fs::symlink_metadata(path)
                        && recheck.file_type().is_symlink()
                    {
                        return Err(FsGuardError::SymlinkRefused {
                            path: path.to_path_buf(),
                        });
                    }
                    return Err(FsGuardError::NotFound {
                        path: path.to_path_buf(),
                    });
                }
                Err(source) => {
                    return Err(FsGuardError::Io {
                        path: path.to_path_buf(),
                        source,
                    });
                }
            };
            let opened_meta = opened.metadata().map_err(|source| FsGuardError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            if !opened_meta.file_type().is_file() {
                return Err(FsGuardError::SymlinkRefused {
                    path: path.to_path_buf(),
                });
            }
            #[cfg(unix)]
            if file_id(&opened_meta) != file_id(&pre_meta) {
                return Err(FsGuardError::SymlinkRefused {
                    path: path.to_path_buf(),
                });
            }
            opened
        }
    };

    file.write_all(contents)
        .and_then(|()| file.flush())
        .map_err(|source| FsGuardError::Io {
            path: path.to_path_buf(),
            source,
        })
}

/// Writes `contents` into a synced [`NamedTempFile`] in `path`'s parent
/// directory and applies `unix_mode` on Unix before returning.
pub(crate) fn stage_temp_file(
    path: &Path,
    contents: &[u8],
    unix_mode: u32,
) -> Result<NamedTempFile, io::Error> {
    let parent = path
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let mut tmp = NamedTempFile::new_in(&parent)?;
    tmp.write_all(contents)?;
    #[cfg(unix)]
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(unix_mode))?;
    #[cfg(not(unix))]
    let _ = unix_mode;
    tmp.as_file().sync_all()?;
    Ok(tmp)
}

/// Drop guard that removes newly created empty directories in reverse order
/// unless [`CreatedDirsGuard::commit`] is called before drop.
pub(crate) struct CreatedDirsGuard {
    dirs: Vec<PathBuf>,
    committed: bool,
}

impl CreatedDirsGuard {
    pub(crate) const fn new() -> Self {
        Self {
            dirs: Vec::new(),
            committed: false,
        }
    }

    pub(crate) fn push(&mut self, dir: PathBuf) {
        self.dirs.push(dir);
    }

    pub(crate) const fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for CreatedDirsGuard {
    fn drop(&mut self) {
        if !self.committed {
            for dir in self.dirs.iter().rev() {
                let _ = fs::remove_dir(dir);
            }
        }
    }
}

/// Best-effort directory `fsync` on Unix (no-op on non-Unix platforms).
pub(crate) fn sync_parent_dir(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(handle) = File::open(dir) {
            let _ = handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// Writes an exclusive backup of `src` next to `target_abs` using
/// `OpenOptions::new().write(true).create_new(true)` (`<target_rel>.bak.<unix_ts>`,
/// retrying `.1`, `.2`, … on `AlreadyExists`), syncing both file and parent
/// directory and cleaning up any partially written backup on I/O failure.
///
/// Never overwrites an existing backup file or follows a symlink at the backup
/// destination (`O_CREAT | O_EXCL` returns `AlreadyExists` for symlinks too).
pub(crate) fn create_exclusive_backup(
    repo_root: &Path,
    target_abs: &Path,
    target_rel: &str,
    src: &VerifiedFile,
    unix_ts: i64,
) -> Result<String, FsGuardError> {
    let base_rel = format!("{target_rel}.bak.{unix_ts}");
    let parent = target_abs
        .parent()
        .map_or_else(|| repo_root.to_path_buf(), Path::to_path_buf);
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    open_opts.mode(src.mode);
    let mut attempt: u64 = 0;
    loop {
        let rel = if attempt == 0 {
            base_rel.clone()
        } else {
            format!("{base_rel}.{attempt}")
        };
        let file_name = rel.rsplit('/').next().expect("non-empty backup filename");
        let candidate = parent.join(file_name);
        match open_opts.open(&candidate) {
            Ok(mut file) => {
                let write_res = (|| -> io::Result<()> {
                    file.write_all(&src.bytes)?;
                    file.sync_all()?;
                    Ok(())
                })();
                if let Err(source) = write_res {
                    drop(file);
                    let _ = fs::remove_file(&candidate);
                    return Err(FsGuardError::Io {
                        path: candidate,
                        source,
                    });
                }
                sync_parent_dir(&parent);
                return Ok(rel);
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                attempt = attempt
                    .checked_add(1)
                    .expect("backup collision counter cannot overflow u64");
            }
            Err(source) => {
                return Err(FsGuardError::Io {
                    path: candidate,
                    source,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn read_verified_bounded_enforces_size_missing_and_regular_file_checks() {
        let dir = tempdir().unwrap();
        let ok = dir.path().join("ok.txt");
        fs::write(&ok, b"hello").unwrap();

        let verified = read_verified_bounded(&ok, 5).unwrap();
        assert_eq!(verified.bytes, b"hello");

        assert!(matches!(
            read_verified_bounded(&ok, 4),
            Err(FsGuardError::TooLarge { max_bytes: 4, .. })
        ));
        assert!(matches!(
            read_verified_bounded(&dir.path().join("missing.txt"), 16),
            Err(FsGuardError::NotFound { .. })
        ));
        let sub = dir.path().join("subdir");
        fs::create_dir(&sub).unwrap();
        assert!(matches!(
            read_verified_bounded(&sub, 16),
            Err(FsGuardError::NotRegularFile { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn read_verified_bounded_rejects_fifo_symlinks_and_toctou_swaps() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let dir = tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(status.success(), "mkfifo failed");
        assert!(matches!(
            read_verified_bounded(&fifo, 64),
            Err(FsGuardError::NotRegularFile { .. })
        ));

        let real = dir.path().join("real.txt");
        fs::write(&real, b"real").unwrap();
        let link = dir.path().join("link.txt");
        symlink(&real, &link).unwrap();
        assert!(matches!(
            read_verified_bounded(&link, 64),
            Err(FsGuardError::SymlinkRefused { .. })
        ));

        // Regular-file -> symlink-to-other-file swap between lstat and open.
        let other = dir.path().join("other.txt");
        fs::write(&other, b"other").unwrap();
        let swapped = dir.path().join("swapped.txt");
        fs::write(&swapped, b"orig").unwrap();
        let swap_to_other = || {
            fs::remove_file(&swapped).unwrap();
            symlink(&other, &swapped).unwrap();
        };
        assert!(matches!(
            read_verified_bounded_with_hook(&swapped, 64, &swap_to_other),
            Err(FsGuardError::SymlinkRefused { .. })
        ));

        // Regular-file -> dangling-symlink swap between lstat and open must
        // report `SymlinkRefused`, not `NotFound`.
        let dangling_target = dir.path().join("does-not-exist.txt");
        let dangling_swap = dir.path().join("dangling-swap.txt");
        fs::write(&dangling_swap, b"orig").unwrap();
        let swap_to_dangling = || {
            fs::remove_file(&dangling_swap).unwrap();
            symlink(&dangling_target, &dangling_swap).unwrap();
        };
        assert!(matches!(
            read_verified_bounded_with_hook(&dangling_swap, 64, &swap_to_dangling),
            Err(FsGuardError::SymlinkRefused { .. })
        ));
    }

    #[test]
    fn append_verified_file_creates_appends_and_validates_parent() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("summary.md");
        append_verified_file(&target, b"first\n").unwrap();
        append_verified_file(&target, b"second\n").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first\nsecond\n");

        let missing_parent = dir.path().join("nope").join("summary.md");
        assert!(matches!(
            append_verified_file(&missing_parent, b"x"),
            Err(FsGuardError::NotFound { .. })
        ));

        let file_as_parent = dir.path().join("not_a_dir");
        fs::write(&file_as_parent, b"file").unwrap();
        assert!(matches!(
            append_verified_file(&file_as_parent.join("summary.md"), b"x"),
            Err(FsGuardError::NotDirectory { .. })
        ));

        let trailing_slash = PathBuf::from(format!("{}/", dir.path().join("foo").display()));
        assert!(matches!(
            append_verified_file(&trailing_slash, b"x"),
            Err(FsGuardError::NotRegularFile { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn append_verified_file_rejects_symlink_dir_fifo_and_toctou_swaps() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let dir = tempdir().unwrap();

        // Symlink leaf refused; victim untouched.
        let victim = dir.path().join("victim.md");
        fs::write(&victim, b"untouched").unwrap();
        let link = dir.path().join("link.md");
        symlink(&victim, &link).unwrap();
        assert!(matches!(
            append_verified_file(&link, b"pwned"),
            Err(FsGuardError::SymlinkRefused { .. })
        ));
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");

        // Directory refused.
        let sub = dir.path().join("subdir");
        fs::create_dir(&sub).unwrap();
        assert!(matches!(
            append_verified_file(&sub, b"x"),
            Err(FsGuardError::NotRegularFile { .. })
        ));

        // FIFO refused without blocking.
        let fifo = dir.path().join("pipe");
        let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(status.success(), "mkfifo failed");
        assert!(matches!(
            append_verified_file(&fifo, b"x"),
            Err(FsGuardError::NotRegularFile { .. })
        ));

        // Regular -> symlink-to-victim TOCTOU swap refused; zero bytes written to victim.
        let swapped = dir.path().join("swapped.md");
        fs::write(&swapped, b"orig\n").unwrap();
        let swap_to_victim = || {
            fs::remove_file(&swapped).unwrap();
            symlink(&victim, &swapped).unwrap();
        };
        assert!(matches!(
            append_verified_file_with_hook(&swapped, b"pwned", &swap_to_victim),
            Err(FsGuardError::SymlinkRefused { .. })
        ));
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");

        // Regular -> dangling-symlink TOCTOU swap refused; target not created.
        let dangling_target = dir.path().join("should-not-exist.md");
        let dangling_swap = dir.path().join("dangling.md");
        fs::write(&dangling_swap, b"orig\n").unwrap();
        let swap_to_dangling = || {
            fs::remove_file(&dangling_swap).unwrap();
            symlink(&dangling_target, &dangling_swap).unwrap();
        };
        assert!(matches!(
            append_verified_file_with_hook(&dangling_swap, b"pwned", &swap_to_dangling),
            Err(FsGuardError::SymlinkRefused { .. })
        ));
        assert!(!dangling_target.exists());

        // Missing -> symlink-to-victim race between lstat and create_new refused; victim untouched.
        let raced = dir.path().join("raced.md");
        let create_symlink_race = || {
            symlink(&victim, &raced).unwrap();
        };
        assert!(matches!(
            append_verified_file_with_hook(&raced, b"pwned", &create_symlink_race),
            Err(FsGuardError::SymlinkRefused { .. })
        ));
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
    }

    #[cfg(unix)]
    #[test]
    fn preflight_and_verify_tracked_dir_detect_swap() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let canonical_root = fs::canonicalize(dir.path()).unwrap();
        let target = dir.path().join("sub");
        let ext = dir.path().join("ext");
        fs::create_dir(&target).unwrap();
        fs::create_dir(&ext).unwrap();

        let tracked = preflight_dir(&target, &canonical_root.join("sub"), false)
            .unwrap()
            .unwrap();
        verify_tracked_dir(&tracked).unwrap();

        fs::remove_dir(&target).unwrap();
        symlink(&ext, &target).unwrap();
        assert!(matches!(
            verify_tracked_dir(&tracked),
            Err(FsGuardError::SymlinkRefused { .. })
        ));
    }

    #[test]
    fn created_dirs_guard_cleans_up_unless_committed() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("a");
        let b = a.join("b");
        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        {
            let mut guard = CreatedDirsGuard::new();
            guard.push(a.clone());
            guard.push(b.clone());
        }
        assert!(!b.exists());
        assert!(!a.exists());

        fs::create_dir(&a).unwrap();
        fs::create_dir(&b).unwrap();
        {
            let mut guard = CreatedDirsGuard::new();
            guard.push(a.clone());
            guard.push(b.clone());
            guard.commit();
        }
        assert!(b.exists());
        assert!(a.exists());
    }

    #[test]
    fn create_exclusive_backup_handles_collisions_and_preserves_existing_backups() {
        let dir = tempdir().unwrap();
        let wf_dir = dir.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        let target = wf_dir.join("secondchair.yml");
        fs::write(&target, b"v1-body\n").unwrap();

        let src = read_verified_bounded(&target, 1024).unwrap();
        let first = create_exclusive_backup(
            dir.path(),
            &target,
            ".github/workflows/secondchair.yml",
            &src,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(first, ".github/workflows/secondchair.yml.bak.1700000000");
        assert_eq!(fs::read(dir.path().join(&first)).unwrap(), b"v1-body\n");

        // Second backup at the same timestamp must not overwrite the first.
        let src2 = VerifiedFile {
            bytes: b"v2-body\n".to_vec(),
            #[cfg(unix)]
            mode: 0o644,
        };
        let second = create_exclusive_backup(
            dir.path(),
            &target,
            ".github/workflows/secondchair.yml",
            &src2,
            1_700_000_000,
        )
        .unwrap();
        assert_eq!(second, ".github/workflows/secondchair.yml.bak.1700000000.1");
        assert_eq!(fs::read(dir.path().join(&first)).unwrap(), b"v1-body\n");
        assert_eq!(fs::read(dir.path().join(&second)).unwrap(), b"v2-body\n");

        // Pre-existing symlink at next collision slot is skipped without clobbering target.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = tempdir().unwrap();
            let victim = outside.path().join("victim.txt");
            fs::write(&victim, b"untouched").unwrap();
            symlink(&victim, wf_dir.join("secondchair.yml.bak.1700000000.2")).unwrap();
            let third = create_exclusive_backup(
                dir.path(),
                &target,
                ".github/workflows/secondchair.yml",
                &src2,
                1_700_000_000,
            )
            .unwrap();
            assert_eq!(third, ".github/workflows/secondchair.yml.bak.1700000000.3");
            assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        }
    }
}
