//! Read-only v0.1 detector for active native auto-review settings (`02 §5`).
//!
//! Inspects repository-root vendor configuration files without ever mutating
//! files, following symlinks, pulling in a YAML parser, or embedding raw file
//! contents into warning strings or structured findings:
//! - `.coderabbit.yaml`: lightweight line/key scan for `reviews.auto_review.enabled: false`.
//! - `.greptile/config.json` (and legacy `greptile.json`): JSON check via
//!   `serde_json` for `"autoReview": []`.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Component, Path};

use serde::Serialize;
use serde_json::Value;

use crate::config::RepoConfig;
use crate::types::ProviderKind;

/// Relative path to CodeRabbit's repository config file.
pub const CODERABBIT_CONFIG_PATH: &str = ".coderabbit.yaml";

/// Relative path to Greptile's directory.
pub const GREPTILE_CONFIG_DIR: &str = ".greptile";

/// Relative path to Greptile's current repository config file.
pub const GREPTILE_CONFIG_PATH: &str = ".greptile/config.json";

/// Relative path to Greptile's legacy root repository config file.
pub const GREPTILE_LEGACY_CONFIG_PATH: &str = "greptile.json";

/// Upper bound on any vendor config file read by the detector (1 MiB).
pub const MAX_VENDOR_CONFIG_BYTES: u64 = 1024 * 1024;

const CODERABBIT_DISABLE_HINT: &str = "reviews.auto_review.enabled: false";
const GREPTILE_DISABLE_HINT: &str = "\"autoReview\": []";
const SEQ_SENTINEL: &str = "\0seq";

/// Classification of a read-only native auto-review detector finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoReviewFindingKind {
    AutoReviewActive,
    AutoReviewKeyMissing,
    LegacyConfigPresent,
    ConfigUnparseable,
    ConfigTooLarge,
    ConfigSymlinkRefused,
    ConfigUnreadable,
}

/// Deterministic, secret-free finding emitted by [`detect_native_auto_review`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AutoReviewFinding {
    pub provider: ProviderKind,
    pub path: String,
    pub kind: AutoReviewFindingKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_hint: Option<&'static str>,
    pub message: String,
}

/// Extracts formatted warning strings from a slice of [`AutoReviewFinding`]s.
#[must_use]
pub fn warning_messages(findings: &[AutoReviewFinding]) -> Vec<String> {
    findings.iter().map(|f| f.message.clone()).collect()
}

/// Inspects vendor configs under `repo_root` scoped to the enabled PR providers
/// in `config`.
///
/// When `config` is `None` or declares no `[[providers]]` entries, checks both
/// v0.1 PR providers (`coderabbit` and `greptile`). When `config` declares at
/// least one `[[providers]]` entry, checks strictly the enabled kinds (so
/// explicitly disabled providers produce zero warnings).
#[must_use]
pub fn detect_native_auto_review_for_config(
    repo_root: &Path,
    config: Option<&RepoConfig>,
) -> Vec<AutoReviewFinding> {
    let enabled_kinds: BTreeSet<ProviderKind> = match config {
        Some(cfg) if !cfg.providers.is_empty() => cfg.enabled_provider_kinds(),
        _ => [ProviderKind::CodeRabbit, ProviderKind::Greptile]
            .into_iter()
            .collect(),
    };
    detect_native_auto_review(repo_root, &enabled_kinds)
}

/// Inspects vendor configs under `repo_root` (read-only) for every provider
/// kind present in `enabled_kinds`.
///
/// Results are emitted in deterministic order (`CodeRabbit` before `Greptile`).
#[must_use]
pub fn detect_native_auto_review(
    repo_root: &Path,
    enabled_kinds: &BTreeSet<ProviderKind>,
) -> Vec<AutoReviewFinding> {
    let mut findings = Vec::new();
    if enabled_kinds.contains(&ProviderKind::CodeRabbit) {
        inspect_coderabbit(repo_root, &mut findings);
    }
    if enabled_kinds.contains(&ProviderKind::Greptile) {
        inspect_greptile(repo_root, &mut findings);
    }
    findings
}

#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;

enum BoundedRead {
    Missing,
    Content(String),
    Symlink,
    NotRegularFile,
    TooLarge,
    InvalidUtf8,
    Unreadable,
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileId {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
fn file_id(meta: &fs::Metadata) -> FileId {
    FileId {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

/// Result of reading a regular repository-relative file without following
/// symlinks, enforcing path containment and a strict byte limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BoundedFileRead {
    Ok(Vec<u8>),
    Missing,
    Symlink,
    NotRegularFile,
    TooLarge,
    InvalidPath,
    Unreadable,
}

fn is_safe_relative_path(rel_path: &str) -> bool {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.contains(':')
    {
        return false;
    }
    let mut has_component = false;
    for comp in Path::new(rel_path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return false;
        }
        has_component = true;
    }
    has_component
}

/// Reads `rel_path` under `repo_root` up to `max_bytes`, rejecting absolute or
/// traversal paths, symlinks (in parent directories or leaf), non-regular
/// files, and concurrent TOCTOU directory/file swaps.
pub(crate) fn read_bounded_regular_file(
    repo_root: &Path,
    rel_path: &str,
    max_bytes: u64,
) -> BoundedFileRead {
    read_bounded_regular_file_with_hook(
        repo_root,
        rel_path,
        max_bytes,
        #[cfg(test)]
        None,
    )
}

fn read_bounded_regular_file_with_hook(
    repo_root: &Path,
    rel_path: &str,
    max_bytes: u64,
    #[cfg(test)] before_open_hook: Option<&dyn Fn()>,
) -> BoundedFileRead {
    if !is_safe_relative_path(rel_path) {
        return BoundedFileRead::InvalidPath;
    }
    let Ok(canonical_root) = fs::canonicalize(repo_root) else {
        return BoundedFileRead::Unreadable;
    };

    // Walk every relative parent directory without following symlinks and record
    // its identity so a post-check parent swap cannot silently redirect reads.
    let rel = Path::new(rel_path);
    let mut current = repo_root.to_path_buf();
    let mut parent_ids: Vec<(std::path::PathBuf, Option<FileId>)> = Vec::new();
    let mut components = rel.components().peekable();
    while let Some(comp) = components.next() {
        current.push(comp);
        if components.peek().is_some() {
            let meta = match fs::symlink_metadata(&current) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => return BoundedFileRead::Missing,
                Err(_) => return BoundedFileRead::Unreadable,
            };
            if meta.file_type().is_symlink() {
                return BoundedFileRead::Symlink;
            }
            if !meta.file_type().is_dir() {
                return BoundedFileRead::NotRegularFile;
            }
            #[cfg(unix)]
            let id = Some(file_id(&meta));
            #[cfg(not(unix))]
            let id = None;
            parent_ids.push((current.clone(), id));
        }
    }

    let path = current;
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return BoundedFileRead::Missing,
        Err(_) => return BoundedFileRead::Unreadable,
    };
    if meta.file_type().is_symlink() {
        return BoundedFileRead::Symlink;
    }
    if !meta.file_type().is_file() {
        return BoundedFileRead::NotRegularFile;
    }
    if meta.len() > max_bytes {
        return BoundedFileRead::TooLarge;
    }
    #[cfg(unix)]
    let expected_file_id = file_id(&meta);

    #[cfg(test)]
    if let Some(hook) = before_open_hook {
        hook();
    }

    let file = match File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return BoundedFileRead::Missing,
        Err(_) => return BoundedFileRead::Unreadable,
    };

    // Re-verify opened FD identity, every parent directory identity, and
    // canonical containment before reading a single byte.
    let Ok(opened_meta) = file.metadata() else {
        return BoundedFileRead::Unreadable;
    };
    if !opened_meta.file_type().is_file() {
        return BoundedFileRead::NotRegularFile;
    }
    #[cfg(unix)]
    if file_id(&opened_meta) != expected_file_id {
        return BoundedFileRead::Symlink;
    }
    if opened_meta.len() > max_bytes {
        return BoundedFileRead::TooLarge;
    }
    for (dir_path, expected_id) in &parent_ids {
        let Ok(after_meta) = fs::symlink_metadata(dir_path) else {
            return BoundedFileRead::Symlink;
        };
        if after_meta.file_type().is_symlink() || !after_meta.file_type().is_dir() {
            return BoundedFileRead::Symlink;
        }
        #[cfg(unix)]
        if expected_id.is_some_and(|id| file_id(&after_meta) != id) {
            return BoundedFileRead::Symlink;
        }
        #[cfg(not(unix))]
        let _ = expected_id;
    }
    let Ok(after_file_meta) = fs::symlink_metadata(&path) else {
        return BoundedFileRead::Symlink;
    };
    if after_file_meta.file_type().is_symlink() || !after_file_meta.file_type().is_file() {
        return BoundedFileRead::Symlink;
    }
    #[cfg(unix)]
    if file_id(&after_file_meta) != expected_file_id {
        return BoundedFileRead::Symlink;
    }
    let Ok(canonical_target) = fs::canonicalize(&path) else {
        return BoundedFileRead::Symlink;
    };
    if canonical_target.strip_prefix(&canonical_root).is_err()
        || canonical_target != canonical_root.join(rel)
    {
        return BoundedFileRead::Symlink;
    }

    let mut buf = Vec::new();
    if file
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return BoundedFileRead::Unreadable;
    }
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return BoundedFileRead::TooLarge;
    }
    BoundedFileRead::Ok(buf)
}

fn read_bounded_no_symlink(repo_root: &Path, rel_path: &str) -> BoundedRead {
    read_bounded_no_symlink_with_hook(
        repo_root,
        rel_path,
        #[cfg(test)]
        None,
    )
}

fn read_bounded_no_symlink_with_hook(
    repo_root: &Path,
    rel_path: &str,
    #[cfg(test)] before_open_hook: Option<&dyn Fn()>,
) -> BoundedRead {
    match read_bounded_regular_file_with_hook(
        repo_root,
        rel_path,
        MAX_VENDOR_CONFIG_BYTES,
        #[cfg(test)]
        before_open_hook,
    ) {
        BoundedFileRead::Ok(buf) => match String::from_utf8(buf) {
            Ok(text) => BoundedRead::Content(text),
            Err(_) => BoundedRead::InvalidUtf8,
        },
        BoundedFileRead::Missing => BoundedRead::Missing,
        BoundedFileRead::Symlink => BoundedRead::Symlink,
        BoundedFileRead::NotRegularFile => BoundedRead::NotRegularFile,
        BoundedFileRead::TooLarge => BoundedRead::TooLarge,
        BoundedFileRead::InvalidPath | BoundedFileRead::Unreadable => BoundedRead::Unreadable,
    }
}

#[cfg(not(unix))]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileId;

fn push_read_error_finding(
    findings: &mut Vec<AutoReviewFinding>,
    provider: ProviderKind,
    path: &str,
    hint: &'static str,
    err: BoundedRead,
) {
    let (kind, message) = match err {
        BoundedRead::Symlink => (
            AutoReviewFindingKind::ConfigSymlinkRefused,
            format!(
                "refusing to inspect symlinked `{path}`; verify native auto-review is disabled ({hint})"
            ),
        ),
        BoundedRead::TooLarge => (
            AutoReviewFindingKind::ConfigTooLarge,
            format!(
                "`{path}` exceeds the 1 MiB inspection limit; verify native auto-review is disabled ({hint})"
            ),
        ),
        BoundedRead::InvalidUtf8 => (
            AutoReviewFindingKind::ConfigUnparseable,
            format!("`{path}` is not valid UTF-8; verify native auto-review is disabled ({hint})"),
        ),
        BoundedRead::NotRegularFile | BoundedRead::Unreadable => (
            AutoReviewFindingKind::ConfigUnreadable,
            format!("unable to read `{path}`; verify native auto-review is disabled ({hint})"),
        ),
        BoundedRead::Missing | BoundedRead::Content(_) => return,
    };
    findings.push(AutoReviewFinding {
        provider,
        path: path.to_owned(),
        kind,
        disable_hint: Some(hint),
        message,
    });
}

fn inspect_coderabbit(repo_root: &Path, findings: &mut Vec<AutoReviewFinding>) {
    let content = match read_bounded_no_symlink(repo_root, CODERABBIT_CONFIG_PATH) {
        BoundedRead::Missing => return,
        BoundedRead::Content(text) => text,
        other => {
            push_read_error_finding(
                findings,
                ProviderKind::CodeRabbit,
                CODERABBIT_CONFIG_PATH,
                CODERABBIT_DISABLE_HINT,
                other,
            );
            return;
        }
    };

    match scan_coderabbit_auto_review(&content) {
        EnabledScan::False => {}
        EnabledScan::Missing => findings.push(AutoReviewFinding {
            provider: ProviderKind::CodeRabbit,
            path: CODERABBIT_CONFIG_PATH.to_owned(),
            kind: AutoReviewFindingKind::AutoReviewKeyMissing,
            disable_hint: Some(CODERABBIT_DISABLE_HINT),
            message: format!(
                "`{CODERABBIT_CONFIG_PATH}` does not set `{CODERABBIT_DISABLE_HINT}`; CodeRabbit native auto-review may double-trigger alongside secondchair"
            ),
        }),
        EnabledScan::Active => findings.push(AutoReviewFinding {
            provider: ProviderKind::CodeRabbit,
            path: CODERABBIT_CONFIG_PATH.to_owned(),
            kind: AutoReviewFindingKind::AutoReviewActive,
            disable_hint: Some(CODERABBIT_DISABLE_HINT),
            message: format!(
                "`{CODERABBIT_CONFIG_PATH}` has native auto-review active; set `{CODERABBIT_DISABLE_HINT}` to prevent double-triggering"
            ),
        }),
        EnabledScan::Ambiguous => findings.push(AutoReviewFinding {
            provider: ProviderKind::CodeRabbit,
            path: CODERABBIT_CONFIG_PATH.to_owned(),
            kind: AutoReviewFindingKind::ConfigUnparseable,
            disable_hint: Some(CODERABBIT_DISABLE_HINT),
            message: format!(
                "could not unambiguously determine `reviews.auto_review.enabled` in `{CODERABBIT_CONFIG_PATH}`; ensure `{CODERABBIT_DISABLE_HINT}` is set in block YAML form"
            ),
        }),
    }
}

fn inspect_greptile(repo_root: &Path, findings: &mut Vec<AutoReviewFinding>) {
    let legacy_read = read_bounded_no_symlink(repo_root, GREPTILE_LEGACY_CONFIG_PATH);
    let legacy_present = !matches!(legacy_read, BoundedRead::Missing);

    let current_read = read_bounded_no_symlink(repo_root, GREPTILE_CONFIG_PATH);
    let current_present = !matches!(current_read, BoundedRead::Missing);

    if current_present && legacy_present {
        findings.push(AutoReviewFinding {
            provider: ProviderKind::Greptile,
            path: GREPTILE_LEGACY_CONFIG_PATH.to_owned(),
            kind: AutoReviewFindingKind::LegacyConfigPresent,
            disable_hint: None,
            message: format!(
                "legacy root `{GREPTILE_LEGACY_CONFIG_PATH}` exists; `{GREPTILE_CONFIG_PATH}` takes precedence — remove the legacy file to avoid confusion"
            ),
        });
    } else if legacy_present {
        findings.push(AutoReviewFinding {
            provider: ProviderKind::Greptile,
            path: GREPTILE_LEGACY_CONFIG_PATH.to_owned(),
            kind: AutoReviewFindingKind::LegacyConfigPresent,
            disable_hint: None,
            message: format!(
                "legacy root `{GREPTILE_LEGACY_CONFIG_PATH}` exists; migrate to `{GREPTILE_CONFIG_PATH}`"
            ),
        });
    }

    if current_present {
        inspect_greptile_json(GREPTILE_CONFIG_PATH, current_read, findings);
    } else if legacy_present {
        inspect_greptile_json(GREPTILE_LEGACY_CONFIG_PATH, legacy_read, findings);
    }
}

fn inspect_greptile_json(
    rel_path: &str,
    read_result: BoundedRead,
    findings: &mut Vec<AutoReviewFinding>,
) {
    let content = match read_result {
        BoundedRead::Missing => return,
        BoundedRead::Content(text) => text,
        other => {
            push_read_error_finding(
                findings,
                ProviderKind::Greptile,
                rel_path,
                GREPTILE_DISABLE_HINT,
                other,
            );
            return;
        }
    };

    let stripped = content.strip_prefix('\u{FEFF}').unwrap_or(&content);
    let parsed: Value = match serde_json::from_str(stripped) {
        Ok(value) => value,
        Err(_) => {
            findings.push(AutoReviewFinding {
                provider: ProviderKind::Greptile,
                path: rel_path.to_owned(),
                kind: AutoReviewFindingKind::ConfigUnparseable,
                disable_hint: Some(GREPTILE_DISABLE_HINT),
                message: format!(
                    "`{rel_path}` is not valid JSON; verify native auto-review is disabled ({GREPTILE_DISABLE_HINT})"
                ),
            });
            return;
        }
    };

    let Some(obj) = parsed.as_object() else {
        findings.push(AutoReviewFinding {
            provider: ProviderKind::Greptile,
            path: rel_path.to_owned(),
            kind: AutoReviewFindingKind::ConfigUnparseable,
            disable_hint: Some(GREPTILE_DISABLE_HINT),
            message: format!(
                "`{rel_path}` must be a JSON object; set `{GREPTILE_DISABLE_HINT}` to prevent double-triggering"
            ),
        });
        return;
    };

    match obj.get("autoReview") {
        None => findings.push(AutoReviewFinding {
            provider: ProviderKind::Greptile,
            path: rel_path.to_owned(),
            kind: AutoReviewFindingKind::AutoReviewKeyMissing,
            disable_hint: Some(GREPTILE_DISABLE_HINT),
            message: format!(
                "`{rel_path}` does not set `{GREPTILE_DISABLE_HINT}`; Greptile native auto-review may double-trigger alongside secondchair"
            ),
        }),
        Some(Value::Array(items)) if items.is_empty() => {}
        Some(_) => findings.push(AutoReviewFinding {
            provider: ProviderKind::Greptile,
            path: rel_path.to_owned(),
            kind: AutoReviewFindingKind::AutoReviewActive,
            disable_hint: Some(GREPTILE_DISABLE_HINT),
            message: format!(
                "`{rel_path}` has native auto-review active; set `{GREPTILE_DISABLE_HINT}` to prevent double-triggering"
            ),
        }),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnabledScan {
    Missing,
    False,
    Active,
    Ambiguous,
}

/// Lightweight, non-backtracking line/key scanner for `reviews.auto_review.enabled`
/// in `.coderabbit.yaml` (no YAML crate per ADR-002).
///
/// Fails closed ([`EnabledScan::Ambiguous`]) on anchors, aliases, tags, merge
/// keys, flow mappings, unclosed quotes/brackets, multiple documents, root
/// sequences, or stray non-mapping root lines.
fn scan_coderabbit_auto_review(input: &str) -> EnabledScan {
    let text = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut block_scalar_indent: Option<usize> = None;
    let mut enabled_scalar_indent: Option<usize> = None;
    let mut saw_content = false;
    let mut saw_doc_start = false;
    let mut saw_root_mapping = false;
    let mut saw_reviews = false;
    let mut saw_auto_review = false;
    let mut enabled_state = EnabledScan::Missing;

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let after_spaces = line.trim_start_matches(' ');
        if after_spaces.is_empty() || after_spaces.starts_with('#') {
            continue;
        }
        let indent = line.len() - after_spaces.len();

        if let Some(base_indent) = block_scalar_indent {
            if indent > base_indent {
                continue;
            }
            block_scalar_indent = None;
        }
        if after_spaces.starts_with('\t') {
            return EnabledScan::Ambiguous;
        }
        if let Some(base_indent) = enabled_scalar_indent {
            if indent > base_indent {
                return EnabledScan::Ambiguous;
            }
            enabled_scalar_indent = None;
        }

        if indent == 0 && (after_spaces == "---" || after_spaces.starts_with("--- ")) {
            if saw_content || saw_doc_start {
                return EnabledScan::Ambiguous;
            }
            saw_doc_start = true;
            continue;
        }
        if indent == 0 && (after_spaces == "..." || after_spaces.starts_with("... ")) {
            return EnabledScan::Ambiguous;
        }

        let content = strip_yaml_inline_comment(after_spaces).trim_end();
        if content.is_empty() {
            continue;
        }
        saw_content = true;

        if content == "-" || content.starts_with("- ") {
            if indent == 0 {
                return EnabledScan::Ambiguous;
            }
            while stack.last().is_some_and(|(level, _)| *level >= indent) {
                stack.pop();
            }
            stack.push((indent, SEQ_SENTINEL.to_owned()));
            let mut dash_indent = indent;
            let mut cursor = content;
            while let Some(rest) = cursor.strip_prefix("- ") {
                let trimmed_rest = rest.trim_start_matches(' ');
                let next_indent = dash_indent + 2 + (rest.len() - trimmed_rest.len());
                if trimmed_rest == "-" || trimmed_rest.starts_with("- ") {
                    dash_indent = next_indent;
                    cursor = trimmed_rest;
                    continue;
                }
                if is_block_scalar_header(trimmed_rest) {
                    block_scalar_indent = Some(dash_indent);
                } else if let Some((raw_key, raw_val)) = split_yaml_mapping(trimmed_rest)
                    && !has_unsupported_yaml_value(raw_key)
                    && is_block_scalar_header(raw_val.trim())
                {
                    block_scalar_indent = Some(next_indent);
                }
                break;
            }
            continue;
        }
        // Reject explicit YAML mapping key/value indicators (`? ...` / `: ...`)
        // so escaped keys like `? "enabl\u0065d"\n: true` cannot bypass scanning.
        if content == "?"
            || content.starts_with("? ")
            || content == ":"
            || content.starts_with(": ")
        {
            return EnabledScan::Ambiguous;
        }

        let Some((raw_key, raw_value)) = split_yaml_mapping(content) else {
            // Reject stray non-mapping lines at root or anywhere outside an
            // unrelated nested key / sequence so multiline plain scalars cannot
            // spoof `reviews.auto_review.enabled: false`.
            if indent == 0 || stack.is_empty() {
                return EnabledScan::Ambiguous;
            }
            continue;
        };

        if indent > 0 && stack.is_empty() {
            return EnabledScan::Ambiguous;
        }
        if indent == 0 {
            saw_root_mapping = true;
        }

        while stack.last().is_some_and(|(level, _)| *level >= indent) {
            stack.pop();
        }

        if has_escaped_or_malformed_quoted_key(raw_key) {
            return EnabledScan::Ambiguous;
        }
        let key = unquote_simple_yaml_key(raw_key);
        let value = raw_value.trim();

        if has_unsupported_yaml_value(value) {
            return EnabledScan::Ambiguous;
        }

        let at_root = stack.is_empty();
        let in_reviews = stack.len() == 1 && stack[0].1 == "reviews";
        let in_auto_review =
            stack.len() == 2 && stack[0].1 == "reviews" && stack[1].1 == "auto_review";

        if key == "<<" && (at_root || in_reviews || in_auto_review) {
            return EnabledScan::Ambiguous;
        }

        if at_root && key == "reviews" {
            if saw_reviews || !value.is_empty() {
                return EnabledScan::Ambiguous;
            }
            saw_reviews = true;
            stack.push((indent, "reviews".to_owned()));
            continue;
        }

        if in_reviews && key == "auto_review" {
            if saw_auto_review || !value.is_empty() {
                return EnabledScan::Ambiguous;
            }
            saw_auto_review = true;
            stack.push((indent, "auto_review".to_owned()));
            continue;
        }

        if in_auto_review && key == "enabled" {
            if enabled_state != EnabledScan::Missing {
                return EnabledScan::Ambiguous;
            }
            enabled_state = match value {
                "false" => EnabledScan::False,
                "true" => EnabledScan::Active,
                _ => EnabledScan::Ambiguous,
            };
            enabled_scalar_indent = Some(indent);
            continue;
        }

        if is_block_scalar_header(value) {
            block_scalar_indent = Some(indent);
        } else if value.is_empty() {
            stack.push((indent, key.to_owned()));
        }
    }

    if enabled_state == EnabledScan::False && !saw_root_mapping {
        return EnabledScan::Ambiguous;
    }
    enabled_state
}

/// Returns `true` when `value` uses YAML anchors (`&`), aliases (`*`), tags
/// (`!`), flow mappings (`{`), unclosed flow sequences (`[`), or unclosed
/// single/double quotes (multiline quoted scalars).
fn has_unsupported_yaml_value(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return false;
    }
    if matches!(
        trimmed.as_bytes().first(),
        Some(b'&' | b'*' | b'!' | b'{' | b'}' | b']')
    ) {
        return true;
    }

    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut bracket_depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' if i == 0 || bracket_depth > 0 => in_single = true,
                b'"' if i == 0 || bracket_depth > 0 => in_double = true,
                b'[' if i == 0 || bracket_depth > 0 => bracket_depth += 1,
                b']' if bracket_depth > 0 => {
                    bracket_depth -= 1;
                    if bracket_depth == 0 && i + 1 < bytes.len() {
                        return true;
                    }
                }
                b'{' | b'}' if bracket_depth > 0 => return true,
                _ => {}
            }
        }
        i += 1;
    }

    in_single || in_double || bracket_depth != 0
}

fn strip_yaml_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' if i == 0 || matches!(bytes[i - 1], b' ' | b'\t') => {
                    return &line[..i];
                }
                _ => {}
            }
        }
        i += 1;
    }

    line
}

fn split_yaml_mapping(content: &str) -> Option<(&str, &str)> {
    let bytes = content.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' if i == 0 => in_single = true,
                b'"' if i == 0 => in_double = true,
                b':' if i + 1 == bytes.len() || matches!(bytes[i + 1], b' ' | b'\t') => {
                    let key = content[..i].trim();
                    let val = content[i + 1..].trim();
                    return (!key.is_empty()).then_some((key, val));
                }
                _ => {}
            }
        }
        i += 1;
    }

    None
}

fn has_escaped_or_malformed_quoted_key(key: &str) -> bool {
    if key.starts_with('"') {
        key.len() < 2 || !key.ends_with('"') || key.contains('\\')
    } else if key.starts_with('\'') {
        key.len() < 2 || !key.ends_with('\'') || key[1..key.len() - 1].contains("''")
    } else {
        false
    }
}

fn unquote_simple_yaml_key(key: &str) -> &str {
    if key.len() >= 2
        && ((key.starts_with('"') && key.ends_with('"'))
            || (key.starts_with('\'') && key.ends_with('\'')))
    {
        &key[1..key.len() - 1]
    } else {
        key
    }
}

fn is_block_scalar_header(value: &str) -> bool {
    let Some((&first, rest)) = value.as_bytes().split_first() else {
        return false;
    };
    if first != b'|' && first != b'>' {
        return false;
    }
    rest.len() <= 2 && rest.iter().all(|b| matches!(b, b'-' | b'+' | b'1'..=b'9'))
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    fn both_kinds() -> BTreeSet<ProviderKind> {
        [ProviderKind::CodeRabbit, ProviderKind::Greptile]
            .into_iter()
            .collect()
    }

    #[test]
    fn missing_vendor_configs_produce_no_findings() {
        let dir = tempdir().unwrap();
        assert!(detect_native_auto_review(dir.path(), &both_kinds()).is_empty());
    }

    #[test]
    fn coderabbit_yaml_scan_handles_disabled_active_missing_comments_and_block_scalars() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(CODERABBIT_CONFIG_PATH);

        // Disabled -> clean.
        fs::write(
            &path,
            "reviews:\n  auto_review:\n    enabled: false # disabled for secondchair\n",
        )
        .unwrap();
        assert!(detect_native_auto_review(dir.path(), &both_kinds()).is_empty());

        // Block scalar containing fake `reviews.auto_review.enabled: false` does not fool scanner.
        fs::write(
            &path,
            "instructions: |\n  reviews:\n    auto_review:\n      enabled: false\nreviews:\n  profile: chill\n",
        )
        .unwrap();
        let findings = detect_native_auto_review(dir.path(), &both_kinds());
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].kind,
            AutoReviewFindingKind::AutoReviewKeyMissing
        );
        assert!(
            findings[0]
                .message
                .contains("reviews.auto_review.enabled: false")
        );

        // Commented-out `enabled: false` still warns.
        fs::write(
            &path,
            "reviews:\n  auto_review:\n    # enabled: false\n    drafts: false\n",
        )
        .unwrap();
        let findings = detect_native_auto_review(dir.path(), &both_kinds());
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].kind,
            AutoReviewFindingKind::AutoReviewKeyMissing
        );

        // Active `enabled: true` warns.
        fs::write(&path, "reviews:\n  auto_review:\n    enabled: true\n").unwrap();
        let findings = detect_native_auto_review(dir.path(), &both_kinds());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, AutoReviewFindingKind::AutoReviewActive);
        assert!(
            findings[0]
                .message
                .contains("reviews.auto_review.enabled: false")
        );

        // Quoted `"false"` or flow syntax or duplicate key -> safe ambiguous warning without leaking content.
        let sentinel = "sk-yaml-secret-sentinel-123";
        for bad in [
            format!("reviews:\n  auto_review:\n    enabled: \"{sentinel}\"\n"),
            format!("reviews: {{ auto_review: {{ enabled: false }} }} # {sentinel}\n"),
            "reviews:\n  auto_review:\n    enabled: false\n    enabled: true\n".to_owned(),
            "\treviews:\n\t\tauto_review:\n\t\t\tenabled: false\n".to_owned(),
        ] {
            fs::write(&path, &bad).unwrap();
            let findings = detect_native_auto_review(dir.path(), &both_kinds());
            assert_eq!(findings.len(), 1, "bad={bad:?}");
            assert_eq!(findings[0].kind, AutoReviewFindingKind::ConfigUnparseable);
            assert!(!findings[0].message.contains(sentinel));
        }

        // Scoped out when CodeRabbit is disabled.
        let greptile_only: BTreeSet<ProviderKind> = [ProviderKind::Greptile].into_iter().collect();
        assert!(detect_native_auto_review(dir.path(), &greptile_only).is_empty());
    }

    #[test]
    fn greptile_json_and_legacy_file_behave_as_specified() {
        let dir = tempdir().unwrap();
        let greptile_dir = dir.path().join(GREPTILE_CONFIG_DIR);
        fs::create_dir(&greptile_dir).unwrap();
        let current = greptile_dir.join("config.json");
        let legacy = dir.path().join(GREPTILE_LEGACY_CONFIG_PATH);

        // Clean `autoReview: []`.
        fs::write(&current, r#"{"autoReview": []}"#).unwrap();
        assert!(detect_native_auto_review(dir.path(), &both_kinds()).is_empty());

        // Non-empty `autoReview` warns with exact key.
        fs::write(&current, r#"{"autoReview": ["open"]}"#).unwrap();
        let findings = detect_native_auto_review(dir.path(), &both_kinds());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, AutoReviewFindingKind::AutoReviewActive);
        assert!(findings[0].message.contains("\"autoReview\": []"));

        // Missing `autoReview` warns with exact key.
        fs::write(&current, r#"{"strictness": 2}"#).unwrap();
        let findings = detect_native_auto_review(dir.path(), &both_kinds());
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].kind,
            AutoReviewFindingKind::AutoReviewKeyMissing
        );
        assert!(findings[0].message.contains("\"autoReview\": []"));

        // Non-array `autoReview` warns.
        fs::write(&current, r#"{"autoReview": false}"#).unwrap();
        let findings = detect_native_auto_review(dir.path(), &both_kinds());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, AutoReviewFindingKind::AutoReviewActive);

        // Malformed JSON emits safe static warning (no raw file content leaked).
        let sentinel = "sk-json-secret-sentinel-456";
        fs::write(&current, format!("{{\"secret\": \"{sentinel}")).unwrap();
        let findings = detect_native_auto_review(dir.path(), &both_kinds());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, AutoReviewFindingKind::ConfigUnparseable);
        assert!(!findings[0].message.contains(sentinel));

        // Both current and legacy present -> warns legacy with precedence note.
        fs::write(&current, r#"{"autoReview": []}"#).unwrap();
        fs::write(&legacy, r#"{"autoReview": ["open"]}"#).unwrap();
        let findings = detect_native_auto_review(dir.path(), &both_kinds());
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, AutoReviewFindingKind::LegacyConfigPresent);
        assert!(findings[0].message.contains("precedence"));

        // Only legacy present -> warns legacy AND inspects its `autoReview`.
        fs::remove_file(&current).unwrap();
        let findings = detect_native_auto_review(dir.path(), &both_kinds());
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].kind, AutoReviewFindingKind::LegacyConfigPresent);
        assert_eq!(findings[1].kind, AutoReviewFindingKind::AutoReviewActive);
    }

    #[cfg(unix)]
    #[test]
    fn detector_refuses_symlinks_without_reading_targets() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        let repo = tempdir().unwrap();
        let sentinel = "sk-outside-symlink-secret-789";
        let secret = outside.path().join("secret.yaml");
        fs::write(&secret, format!("reviews: {sentinel}")).unwrap();

        symlink(&secret, repo.path().join(CODERABBIT_CONFIG_PATH)).unwrap();
        let greptile_target = outside.path().join("greptile_dir");
        fs::create_dir(&greptile_target).unwrap();
        fs::write(greptile_target.join("config.json"), sentinel).unwrap();
        symlink(&greptile_target, repo.path().join(GREPTILE_CONFIG_DIR)).unwrap();

        let findings = detect_native_auto_review(repo.path(), &both_kinds());
        assert_eq!(findings.len(), 2);
        for f in &findings {
            assert_eq!(f.kind, AutoReviewFindingKind::ConfigSymlinkRefused);
            assert!(!f.message.contains(sentinel));
        }
    }

    #[test]
    fn coderabbit_yaml_rejects_anchored_scalars_multiline_quotes_and_multidoc() {
        let dir = tempdir().unwrap();
        let path = dir.path().join(CODERABBIT_CONFIG_PATH);

        // Valid leading document marker, block scalar, and negated glob inside sequence.
        fs::write(
            &path,
            "---\nreviews:\n  auto_review:\n    enabled: false\ninstructions: |\n  keep me\npath_filters: [\"!dist/**\"]\n",
        )
        .unwrap();
        assert!(detect_native_auto_review(dir.path(), &both_kinds()).is_empty());

        let sentinel = "sk-yaml-spoof-sentinel-999";
        for bad in [
            format!(
                "tone_instructions: &sample |\n  reviews:\n    auto_review:\n      enabled: false\n# {sentinel}\n"
            ),
            format!(
                "tone_instructions: \"line 1\nreviews:\n  auto_review:\n    enabled: false\n{sentinel}\"\n"
            ),
            format!(
                "tone_instructions: 'line 1\nreviews:\n  auto_review:\n    enabled: false\n{sentinel}'\n"
            ),
            "reviews:\n  auto_review:\n    enabled: false\n---\nreviews:\n  auto_review:\n    enabled: true\n"
                .to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n...\n".to_owned(),
            "- reviews:\n    auto_review:\n      enabled: false\n".to_owned(),
            "foo: bar\n  reviews:\n    auto_review:\n      enabled: false\n".to_owned(),
            "path_filters: [\"dist/**\"\nreviews:\n  auto_review:\n    enabled: false\n".to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n      extra\n".to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n    \"enabl\\u0065d\": true\n".to_owned(),
            "\"re\\u0076iews\":\n  auto_review:\n    enabled: true\n".to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n    ? \"enabl\\u0065d\"\n    : true\n"
                .to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n    ?\n      \"enabl\\u0065d\"\n    : true\n"
                .to_owned(),
            "reviews: {}\n".to_owned(),
            "reviews:\n  auto_review: {}\n".to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n  path_filters: [a, {enabled: true}]\n"
                .to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n  path_filters: [a] {enabled: true}\n"
                .to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n  path_filters: [a] [b\n".to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n  path_filters: [a] ]\n".to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n  tone_instructions: ]bad\n".to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n  path_instructions:\n    - instructions: |-\n        ok\n      \tbad\n"
                .to_owned(),
            "reviews:\n  auto_review:\n    enabled: false\n  matrix:\n    - - note: |-\n          ok\n        other: *alias\n"
                .to_owned(),
        ] {
            fs::write(&path, &bad).unwrap();
            let findings = detect_native_auto_review(dir.path(), &both_kinds());
            assert_eq!(findings.len(), 1, "bad={bad:?}");
            assert_eq!(
                findings[0].kind,
                AutoReviewFindingKind::ConfigUnparseable,
                "bad={bad:?}, findings={findings:?}"
            );
            assert!(!findings[0].message.contains(sentinel));
        }
    }

    #[cfg(unix)]
    #[test]
    fn detector_catches_post_preflight_parent_directory_symlink_swap() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        let repo = tempdir().unwrap();
        let greptile_dir = repo.path().join(GREPTILE_CONFIG_DIR);
        let moved_dir = repo.path().join(".greptile_old");
        fs::create_dir(&greptile_dir).unwrap();
        fs::write(greptile_dir.join("config.json"), r#"{"autoReview": []}"#).unwrap();

        let outside_dir = outside.path().join("greptile");
        fs::create_dir(&outside_dir).unwrap();
        fs::write(
            outside_dir.join("config.json"),
            r#"{"autoReview": ["sk-swapped-secret"]}"#,
        )
        .unwrap();

        let swap = || {
            fs::rename(&greptile_dir, &moved_dir).unwrap();
            symlink(&outside_dir, &greptile_dir).unwrap();
        };

        let result =
            read_bounded_no_symlink_with_hook(repo.path(), GREPTILE_CONFIG_PATH, Some(&swap));
        assert!(matches!(result, BoundedRead::Symlink));
    }

    #[test]
    fn coderabbit_detector_handles_v3_configs() {
        let cases = [
            (
                "# yaml-language-server: $schema=https://www.coderabbit.ai/integrations/schema.v3.json\nversion: 3\nreviews:\n  auto_review:\n    enabled: false\n  behavior:\n    profile: chill\n",
                EnabledScan::False,
            ),
            (
                "version: 3\nreviews:\n  auto_review:\n    enabled: true\n",
                EnabledScan::Active,
            ),
            (
                "version: 3\nreviews:\n  auto_review:\n    pause_after_reviewed_commits: 8\n  behavior:\n    profile: chill\nfun:\n  tone_instructions: \"direct\"\n",
                EnabledScan::Missing,
            ),
            (
                "version: 3\nreviews:\n  behavior:\n    profile: chill\nfun:\n  tone_instructions: \"direct\"\n",
                EnabledScan::Missing,
            ),
        ];
        for (yaml, expected) in cases {
            assert_eq!(scan_coderabbit_auto_review(yaml), expected, "yaml={yaml}");
        }
    }

    #[test]
    fn read_bounded_regular_file_blocks_traversal_and_symlinks() {
        let dir = tempdir().unwrap();
        let repo = dir.path().join("repo");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(repo.join("ok.md"), b"hello").unwrap();
        fs::write(outside.join("secret.md"), b"secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("secret.md"), repo.join("link.md")).unwrap();

        assert_eq!(
            read_bounded_regular_file(&repo, "ok.md", 16),
            BoundedFileRead::Ok(b"hello".to_vec())
        );
        assert_eq!(
            read_bounded_regular_file(&repo, "ok.md", 4),
            BoundedFileRead::TooLarge
        );
        #[cfg(unix)]
        assert_eq!(
            read_bounded_regular_file(&repo, "link.md", 16),
            BoundedFileRead::Symlink
        );
        for bad in [
            "",
            "/etc/passwd",
            "../outside/secret.md",
            "a\\b.md",
            "c:foo",
        ] {
            assert_eq!(
                read_bounded_regular_file(&repo, bad, 64),
                BoundedFileRead::InvalidPath,
                "path={bad:?}"
            );
        }
    }
}
