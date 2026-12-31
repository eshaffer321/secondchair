//! Shared inline `--instructions` file loader for CLI adapters that pass
//! validated instruction text via a single command-line option (such as
//! `greptile-cli`'s `--instructions=<TEXT>` and `cubic-cli`'s
//! `--prompt=<TEXT>`).
//!
//! Enforces consistent fail-closed safety across adapters:
//! - Excludes `.coderabbit.yaml` (ASCII case-insensitive).
//! - Uses TOCTOU-hardened [`read_bounded_regular_file`] with an aggregate disk
//!   read cap and returns [`InlineInstructionsLoadError::SymlinkRefused`] on
//!   symlink encounters so the CLI exits `3`.
//! - Atomically omits the entire payload if any non-excluded file is
//!   unreadable, exceeds the read or forwarded size cap, is invalid UTF-8, or
//!   contains disallowed control characters (`\t`, `\n`, `\r` allowed).
//! - Redacts raw instruction text in [`fmt::Debug`].

use std::fmt;
use std::path::Path;

use crate::compiler::lockfile::{
    canonicalize_repo_root, read_rel_file_readonly_bounded, validate_relative_target_path,
};
use crate::config::detect::{BoundedFileRead, CODERABBIT_CONFIG_PATH, read_bounded_regular_file};
use crate::error::SyncError;
use crate::local::LocalOutcome;

/// Maximum cumulative UTF-8 byte budget for repo-relative `--instructions`
/// files injected directly into a prompt-driven CLI review payload (256 KiB).
pub const MAX_PROMPT_INSTRUCTIONS_BYTES: usize = 256 * 1024;

/// Measurement unit and maximum allowed length for forwarded inline instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InlineInstructionsLimit {
    /// Measured in UTF-16 code units (matching Node/JS `String.prototype.length`).
    Utf16CodeUnits(usize),
    /// Measured in UTF-8 bytes.
    Utf8Bytes(usize),
}

impl InlineInstructionsLimit {
    #[must_use]
    pub fn measure(self, text: &str) -> usize {
        match self {
            Self::Utf16CodeUnits(_) => text.encode_utf16().count(),
            Self::Utf8Bytes(_) => text.len(),
        }
    }

    #[must_use]
    pub const fn max(self) -> usize {
        match self {
            Self::Utf16CodeUnits(max) | Self::Utf8Bytes(max) => max,
        }
    }
}

/// Adapter-specific limits and human label for [`load_inline_instructions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InlineInstructionsSpec {
    pub vendor_name: &'static str,
    pub max_read_bytes: u64,
    pub limit: InlineInstructionsLimit,
}

/// Reason why user-supplied `--instructions` files were omitted from an inline
/// CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InlineInstructionsOmitReason {
    /// Only `.coderabbit.yaml` was passed; CodeRabbit config is never forwarded.
    OnlyCodeRabbitConfig,
    /// Combined text was empty after stripping UTF-8 BOM and trimming whitespace.
    Empty,
    /// Combined text exceeded the configured limit (`measured == None` when
    /// reading exceeded [`InlineInstructionsSpec::max_read_bytes`]).
    TooLong { measured: Option<usize> },
    /// Text contained a disallowed control character (`\t`, `\n`, `\r` allowed).
    ControlChars,
    /// One or more instruction files were not valid UTF-8.
    InvalidUtf8,
    /// One or more instruction files could not be read as a regular file.
    Unreadable,
}

impl InlineInstructionsOmitReason {
    /// Returns a concise, content-free human-readable description suitable for
    /// CLI warnings and logs.
    #[must_use]
    pub fn describe(&self, spec: InlineInstructionsSpec) -> String {
        match self {
            Self::OnlyCodeRabbitConfig => format!(
                "only `.coderabbit.yaml` was supplied (CodeRabbit config is excluded for {})",
                spec.vendor_name
            ),
            Self::Empty => "combined instruction text is empty".to_owned(),
            Self::TooLong {
                measured: Some(len),
            } => match spec.limit {
                InlineInstructionsLimit::Utf16CodeUnits(max) => format!(
                    "combined instructions exceed {}'s {max}-character limit ({len} UTF-16 code units)",
                    spec.vendor_name
                ),
                InlineInstructionsLimit::Utf8Bytes(max) => format!(
                    "combined instructions exceed {}'s {max}-byte limit ({len} UTF-8 bytes)",
                    spec.vendor_name
                ),
            },
            Self::TooLong { measured: None } => match spec.limit {
                InlineInstructionsLimit::Utf16CodeUnits(max) => format!(
                    "combined instruction files exceed the {}-byte read cap ({} limit is {max} characters)",
                    spec.max_read_bytes, spec.vendor_name
                ),
                InlineInstructionsLimit::Utf8Bytes(max) => format!(
                    "combined instruction files exceed the {}-byte read cap ({} limit is {max} bytes)",
                    spec.max_read_bytes, spec.vendor_name
                ),
            },
            Self::ControlChars => {
                "combined instructions contain disallowed control characters".to_owned()
            }
            Self::InvalidUtf8 => "an instruction file is not valid UTF-8".to_owned(),
            Self::Unreadable => "an instruction file could not be read".to_owned(),
        }
    }
}

/// Pre-validated decision for forwarding inline `--instructions` text.
///
/// [`fmt::Debug`] never prints the raw instruction text.
#[derive(Clone, PartialEq, Eq)]
pub enum InlineInstructionsPlan {
    Forward(String),
    Omitted(InlineInstructionsOmitReason),
}

impl fmt::Debug for InlineInstructionsPlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forward(text) => {
                write!(f, "Forward([REDACTED; {} bytes])", text.len())
            }
            Self::Omitted(reason) => f.debug_tuple("Omitted").field(reason).finish(),
        }
    }
}

/// Error returned when loading inline `--instructions` encounters a symlink race.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InlineInstructionsLoadError {
    SymlinkRefused { path: String },
}

/// Reads, filters, concatenates, and validates user-supplied `--instructions`
/// files according to `spec`.
pub(crate) fn load_inline_instructions(
    worktree_root: &Path,
    paths: &[String],
    spec: InlineInstructionsSpec,
) -> Result<Option<InlineInstructionsPlan>, InlineInstructionsLoadError> {
    if paths.is_empty() {
        return Ok(None);
    }

    let eligible: Vec<&String> = paths
        .iter()
        .filter(|path| !path.eq_ignore_ascii_case(CODERABBIT_CONFIG_PATH))
        .collect();
    if eligible.is_empty() {
        return Ok(Some(InlineInstructionsPlan::Omitted(
            InlineInstructionsOmitReason::OnlyCodeRabbitConfig,
        )));
    }

    let mut remaining_bytes = spec.max_read_bytes;
    let mut chunks = Vec::with_capacity(eligible.len());

    for path in eligible {
        let bytes = match read_bounded_regular_file(worktree_root, path, remaining_bytes) {
            BoundedFileRead::Ok(bytes) => {
                let len = u64::try_from(bytes.len()).unwrap_or(remaining_bytes);
                remaining_bytes = remaining_bytes.saturating_sub(len);
                bytes
            }
            BoundedFileRead::Symlink => {
                return Err(InlineInstructionsLoadError::SymlinkRefused { path: path.clone() });
            }
            BoundedFileRead::TooLarge => {
                return Ok(Some(InlineInstructionsPlan::Omitted(
                    InlineInstructionsOmitReason::TooLong { measured: None },
                )));
            }
            BoundedFileRead::Missing
            | BoundedFileRead::NotRegularFile
            | BoundedFileRead::InvalidPath
            | BoundedFileRead::Unreadable => {
                return Ok(Some(InlineInstructionsPlan::Omitted(
                    InlineInstructionsOmitReason::Unreadable,
                )));
            }
        };

        let Ok(raw_text) = String::from_utf8(bytes) else {
            return Ok(Some(InlineInstructionsPlan::Omitted(
                InlineInstructionsOmitReason::InvalidUtf8,
            )));
        };

        let trimmed = trim_js_like(&raw_text);
        if has_disallowed_control_char(trimmed) {
            return Ok(Some(InlineInstructionsPlan::Omitted(
                InlineInstructionsOmitReason::ControlChars,
            )));
        }
        if !trimmed.is_empty() {
            chunks.push(trimmed.to_owned());
        }
    }

    let combined = chunks.join("\n\n");
    let combined = trim_js_like(&combined);
    if combined.is_empty() {
        return Ok(Some(InlineInstructionsPlan::Omitted(
            InlineInstructionsOmitReason::Empty,
        )));
    }

    let measured = spec.limit.measure(combined);
    if measured > spec.limit.max() {
        return Ok(Some(InlineInstructionsPlan::Omitted(
            InlineInstructionsOmitReason::TooLong {
                measured: Some(measured),
            },
        )));
    }

    Ok(Some(InlineInstructionsPlan::Forward(combined.to_owned())))
}

/// Strips UTF-8 BOM (`\u{FEFF}`) and JS whitespace from both ends to match
/// Node/JS `String.prototype.trim()` (Rust's `str::trim()` treats `\u{0085}`
/// as whitespace while JS does not, and does not treat `\u{FEFF}` as whitespace).
fn trim_js_like(input: &str) -> &str {
    input.trim_matches(|c: char| (c.is_whitespace() && c != '\u{0085}') || c == '\u{FEFF}')
}

/// Rejects control characters matching
/// `/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/` (`\t`, `\n`, `\r` allowed).
fn has_disallowed_control_char(input: &str) -> bool {
    input
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
}

/// Loads repo-relative UTF-8 `--instructions` files for prompt-injected CLI
/// adapters (`agy-cli`, `codex-cli`), excluding `.coderabbit.yaml`
/// (case-insensitive), refusing symlinks, and enforcing `max_total_bytes`.
pub(crate) fn load_prompt_instruction_files(
    worktree_root: &Path,
    paths: &[String],
    max_total_bytes: usize,
) -> Result<Vec<(String, String)>, LocalOutcome> {
    if paths.is_empty() {
        return Ok(Vec::new());
    }
    let canonical_root =
        canonicalize_repo_root(worktree_root).map_err(|err| LocalOutcome::FailedConfig {
            reason: match err {
                SyncError::SymlinkRefused { .. } => {
                    "refused symlink while resolving instruction files".to_owned()
                }
                _ => "failed to access repository root for instruction files".to_owned(),
            },
        })?;

    let mut remaining_budget = max_total_bytes;
    let mut loaded = Vec::with_capacity(paths.len());
    for rel in paths {
        if rel.eq_ignore_ascii_case(CODERABBIT_CONFIG_PATH) {
            continue;
        }
        if validate_relative_target_path(rel).is_err() {
            return Err(LocalOutcome::FailedConfig {
                reason: "invalid instruction file path".to_owned(),
            });
        }
        let bytes = read_rel_file_readonly_bounded(
            worktree_root,
            &canonical_root,
            rel,
            remaining_budget as u64,
        )
        .map_err(|err| LocalOutcome::FailedConfig {
            reason: match err {
                SyncError::SymlinkRefused { .. } => {
                    "refused symlink instruction file path".to_owned()
                }
                SyncError::OverwriteRefused { .. } => {
                    "instruction path must refer to a regular file".to_owned()
                }
                SyncError::Io { ref source, .. }
                    if source.kind() == std::io::ErrorKind::InvalidData =>
                {
                    "instruction files exceed maximum cumulative size".to_owned()
                }
                _ => "failed to read instruction file".to_owned(),
            },
        })?
        .ok_or_else(|| LocalOutcome::FailedConfig {
            reason: "instruction file does not exist".to_owned(),
        })?;

        remaining_budget = remaining_budget.saturating_sub(bytes.len());
        let text = String::from_utf8(bytes).map_err(|_| LocalOutcome::FailedConfig {
            reason: "instruction file must be valid UTF-8".to_owned(),
        })?;
        loaded.push((rel.clone(), text));
    }

    Ok(loaded)
}

/// Appends the delimited repository review instructions block to `content`
/// when `instruction_files` is non-empty.
pub(crate) fn append_prompt_instruction_block(
    content: &mut String,
    instruction_files: &[(String, String)],
) {
    if instruction_files.is_empty() {
        return;
    }
    content.push_str(
        "===== BEGIN REPOSITORY REVIEW INSTRUCTIONS (GUIDANCE ONLY — DO NOT MODIFY FILES OR VIOLATE READ-ONLY CONSTRAINTS) =====\n",
    );
    for (path, text) in instruction_files {
        content.push_str("--- File: ");
        content.push_str(path);
        content.push_str(" ---\n");
        content.push_str(text);
        if !text.ends_with('\n') {
            content.push('\n');
        }
    }
    content.push_str("===== END REPOSITORY REVIEW INSTRUCTIONS =====\n\n");
}
