//! Local `git diff` path-ignore normalization and streaming per-file omission filter.
//!
//! Used by stdin-diff local adapters (`agy-cli` and `command` with
//! `stdin_mode = "git_diff"`) to:
//! 1. Normalize `.secondchair.toml` `[review].ignore` globs into safe Git
//!    `:(exclude,top,glob)` pathspecs so Git skips diffing ignored files
//!    entirely without introducing a third-party glob crate.
//! 2. Stream unified `git diff` output in bounded memory, omitting whole files
//!    whose diff exceeds [`MAX_SINGLE_FILE_DIFF_BYTES`] (256 KiB) or contains
//!    any hunk content line exceeding [`MAX_DIFF_LINE_BYTES`] (16 KiB) while
//!    keeping `max_stdin_bytes` as the fail-closed ceiling on remaining code.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::local::strip_terminal_and_control;

/// Maximum retained bytes for any single file's diff section (256 KiB).
///
/// Kept fixed (never scaled down to a smaller `max_stdin_bytes`) so lowering
/// `max_stdin_bytes` still fails closed on normal source files instead of
/// silently omitting them.
pub const MAX_SINGLE_FILE_DIFF_BYTES: usize = 256 * 1024;

/// Maximum byte length (excluding trailing `\r`/`\n`) for any single hunk
/// content line (`+`, `-`, or context ` ` after `@@ `) before the enclosing
/// file is omitted as minified (16 KiB).
pub const MAX_DIFF_LINE_BYTES: usize = 16 * 1024;

/// Hard ceiling on raw `git diff` stdout bytes drained across kept and omitted
/// sections before aborting (64 MiB).
pub const MAX_RAW_GIT_DIFF_BYTES: usize = 64 * 1024 * 1024;

/// Hard ceiling on `git diff --name-only -z` metadata output (2 MiB).
pub const MAX_NAME_ONLY_OUTPUT_BYTES: usize = 2 * 1024 * 1024;

/// Maximum ignored file paths retained in [`DiffFilterSummary::ignored_sample`]
/// and displayed inline in CLI warnings.
pub const MAX_IGNORED_SAMPLE_PATHS: usize = 5;

/// Maximum omitted file entries displayed inline in CLI warnings.
pub const MAX_OMITTED_PATHS_IN_WARNING: usize = 5;

/// Maximum omitted file entries retained in [`DiffFilterSummary::omitted_files`]
/// and listed in `agy-cli`'s prompt metadata block.
pub const MAX_OMITTED_PATHS_IN_PROMPT: usize = 20;

/// Maximum UTF-8 byte length retained for a single sanitized display path.
const MAX_DISPLAY_PATH_BYTES: usize = 256;

const DIFF_GIT_PREFIX: &[u8] = b"diff --git ";
const DIFF_CC_PREFIX: &[u8] = b"diff --cc ";
const DIFF_COMBINED_PREFIX: &[u8] = b"diff --combined ";
const MAX_SECTION_HEADER_PREFIX_LEN: usize = DIFF_COMBINED_PREFIX.len();

/// Reason a non-ignored file's diff was automatically omitted from local stdin
/// diff piping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OmittedDiffReason {
    ExceedsFileSizeLimit,
    MinifiedLine,
}

impl OmittedDiffReason {
    /// Returns a concise static human-readable label for warnings and prompts.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ExceedsFileSizeLimit => "exceeds 256 KiB per-file limit",
            Self::MinifiedLine => "line exceeds 16 KiB limit",
        }
    }
}

/// Single file automatically omitted from a streamed local `git diff`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OmittedDiffFile {
    pub path: String,
    pub reason: OmittedDiffReason,
}

/// Structured, bounded summary of files excluded by `[review].ignore` or
/// automatically omitted for size/minification during local `git diff`
/// collection (`schema_version = 1` additive on `LocalAttemptRecord`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct DiffFilterSummary {
    pub ignored_files_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignored_sample: Vec<String>,
    pub omitted_files_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub omitted_files: Vec<OmittedDiffFile>,
    pub all_files_excluded: bool,
}

impl DiffFilterSummary {
    /// Returns `true` when no files were ignored or omitted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.ignored_files_count == 0 && self.omitted_files_count == 0
    }
}

/// Normalized Git `:(exclude,top,glob)` pathspecs derived from
/// `.secondchair.toml` `[review].ignore`, plus any content-free warnings.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct NormalizedIgnorePatterns {
    pub pathspecs: Vec<String>,
    pub warnings: Vec<String>,
}

/// Normalizes semi-trusted `.secondchair.toml` `[review].ignore` patterns into
/// validated Git `:(exclude,top,glob)` pathspecs.
///
/// // WHY: `git diff` does not support `--pathspec-from-file`, and raw Git
/// // `:(exclude,glob)` exits 128 on `..` or leading `/` while failing to
/// // match nested files for slashless globs (`*.lock`) or recurse on trailing
/// // slashes (`docs/`). Validating and normalizing patterns into explicit
/// // `:(exclude,top,glob)` pathspecs lets Git skip diffing ignored files
/// // completely without adding an external glob crate or risking flag/magic
/// // injection from semi-trusted repository config.
///
/// Warnings never echo arbitrary rejected pattern values (only indices and
/// static wildcard literals `*` / `**`).
#[must_use]
pub(crate) fn normalize_ignore_patterns(patterns: &[String]) -> NormalizedIgnorePatterns {
    let mut pathspecs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut warnings = Vec::new();

    for (idx, raw) in patterns.iter().enumerate() {
        if raw.contains('\0') || raw.chars().any(char::is_control) {
            warnings.push(format!(
                "skipping invalid review.ignore[{idx}]: contains control or NUL characters"
            ));
            continue;
        }

        let mut pat = raw.trim();
        if pat.is_empty() {
            warnings.push(format!("skipping empty review.ignore[{idx}]"));
            continue;
        }

        if let Some(after_bang) = pat.strip_prefix('!') {
            warnings.push(format!(
                "review.ignore[{idx}] is prefixed with `!`; stripping leading `!` for git diff exclusion"
            ));
            pat = after_bang.trim_start();
            if pat.is_empty() || pat.starts_with('!') {
                warnings.push(format!(
                    "skipping invalid review.ignore[{idx}]: empty or double-negated pattern"
                ));
                continue;
            }
        }

        let mut root_anchored = false;
        loop {
            if let Some(rest) = pat.strip_prefix('/') {
                root_anchored = true;
                pat = rest;
            } else if let Some(rest) = pat.strip_prefix("./") {
                root_anchored = true;
                pat = rest;
            } else {
                break;
            }
        }

        let dir_only = pat.ends_with('/');
        pat = pat.trim_end_matches('/');
        if pat.is_empty() {
            warnings.push(format!(
                "skipping invalid review.ignore[{idx}]: resolves to empty path"
            ));
            continue;
        }

        if pat.split(['/', '\\']).any(|seg| seg == "." || seg == "..") {
            warnings.push(format!(
                "skipping unsafe review.ignore[{idx}]: path traversal (`.` or `..`) is not allowed"
            ));
            continue;
        }

        let segments: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            warnings.push(format!(
                "skipping invalid review.ignore[{idx}]: resolves to empty path"
            ));
            continue;
        }
        let normalized = segments.join("/");

        if normalized == "*" || normalized == "**" {
            warnings.push(format!(
                "review.ignore[{idx}] is `{normalized}`, which excludes all files from local git diff"
            ));
        }

        let has_slash = normalized.contains('/');
        let mut push_spec = |spec: String| {
            if seen.insert(spec.clone()) {
                pathspecs.push(spec);
            }
        };

        if dir_only {
            if root_anchored || has_slash {
                push_spec(format!(":(exclude,top,glob){normalized}/**"));
            } else {
                push_spec(format!(":(exclude,top,glob)**/{normalized}/**"));
            }
        } else if root_anchored || has_slash {
            push_spec(format!(":(exclude,top,glob){normalized}"));
            if normalized != "**" && !normalized.ends_with("/**") {
                push_spec(format!(":(exclude,top,glob){normalized}/**"));
            }
        } else if normalized == "**" {
            push_spec(":(exclude,top,glob)**".to_owned());
        } else {
            // Match both files and directories at any depth (including repo root),
            // aligning with `.gitignore` / Greptile / cubic / Sourcery semantics.
            push_spec(format!(":(exclude,top,glob)**/{normalized}"));
            push_spec(format!(":(exclude,top,glob)**/{normalized}/**"));
        }
    }

    NormalizedIgnorePatterns {
        pathspecs,
        warnings,
    }
}

/// Parses NUL-delimited paths emitted by `git diff --name-only -z` into a
/// deterministic sorted set of raw path bytes so distinct non-UTF-8 Unix paths
/// never collide under lossy UTF-8 replacement before set comparison.
#[must_use]
pub(crate) fn parse_nul_path_list(bytes: &[u8]) -> BTreeSet<Vec<u8>> {
    bytes
        .split(|&b| b == b'\0')
        .filter(|entry| !entry.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

/// Sanitizes a repository-controlled path before placing it in CLI warnings,
/// JSON summaries, or `agy-cli` prompt metadata.
#[must_use]
pub(crate) fn sanitize_display_path(raw: &str) -> String {
    let stripped = strip_terminal_and_control(raw);
    let mut cleaned = String::with_capacity(stripped.len());
    for ch in stripped.chars() {
        match ch {
            '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}' => cleaned.push(' '),
            _ => cleaned.push(ch),
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "<unknown>".to_owned();
    }
    truncate_utf8_with_ellipsis(trimmed, MAX_DISPLAY_PATH_BYTES)
}

fn truncate_utf8_with_ellipsis(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    const ELLIPSIS: &str = "...";
    let budget = max_bytes.saturating_sub(ELLIPSIS.len());
    let mut end = budget.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + ELLIPSIS.len());
    out.push_str(&text[..end]);
    out.push_str(ELLIPSIS);
    out
}

/// Error returned by [`DiffSectionFilter`] when a hard stream cap is exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiffStreamError {
    /// Non-omitted kept diff bytes exceeded `max_stdin_bytes`.
    KeptExceededMaxStdinBytes,
    /// Total raw `git diff` stdout bytes exceeded `max_raw_bytes`.
    RawExceededLimit,
}

/// Result produced by [`DiffSectionFilter::finish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilteredDiffStream {
    pub bytes: Vec<u8>,
    pub kept_files_count: usize,
    pub omitted_files_count: usize,
    pub omitted_files: Vec<OmittedDiffFile>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SectionMode {
    Active,
    Omitted(OmittedDiffReason),
}

#[derive(Debug)]
struct ActiveSection {
    mode: SectionMode,
    buf: Vec<u8>,
    in_hunk: bool,
    exact_path: Option<String>,
    fallback_path: Option<String>,
    old_path: Option<String>,
}

impl ActiveSection {
    fn new() -> Self {
        Self {
            mode: SectionMode::Active,
            buf: Vec::new(),
            in_hunk: false,
            exact_path: None,
            fallback_path: None,
            old_path: None,
        }
    }

    fn display_path(&self) -> String {
        let raw = self
            .exact_path
            .as_deref()
            .or(self.fallback_path.as_deref())
            .or(self.old_path.as_deref())
            .unwrap_or("<unknown>");
        sanitize_display_path(raw)
    }

    fn transition_to_omitted(&mut self, reason: OmittedDiffReason) {
        self.mode = SectionMode::Omitted(reason);
        self.buf.clear();
        self.buf.shrink_to(0);
    }

    fn inspect_header_line(&mut self, line: &[u8]) {
        if self.in_hunk {
            return;
        }
        let line = strip_trailing_cr(line);
        if line.starts_with(b"@@ ") || line.starts_with(b"@@@ ") {
            self.in_hunk = true;
            return;
        }
        let Ok(text) = std::str::from_utf8(line) else {
            // Fall back to lossy UTF-8 strictly for path extraction on non-UTF-8 filenames.
            let lossy = String::from_utf8_lossy(line);
            self.inspect_header_text(&lossy);
            return;
        };
        self.inspect_header_text(text);
    }

    fn inspect_header_text(&mut self, text: &str) {
        if let Some(rest) = text.strip_prefix("diff --git ") {
            if let Some(exact) = parse_diff_git_equal_path(rest) {
                self.exact_path = Some(exact);
            } else if let Some(fallback) = parse_diff_git_fallback_path(rest) {
                self.fallback_path = Some(fallback);
            }
        } else if let Some(rest) = text
            .strip_prefix("diff --cc ")
            .or_else(|| text.strip_prefix("diff --combined "))
        {
            self.exact_path = Some(unquote_git_path(rest));
        } else if let Some(rest) = text
            .strip_prefix("rename to ")
            .or_else(|| text.strip_prefix("copy to "))
        {
            self.exact_path = Some(unquote_git_path(rest));
        } else if let Some(rest) = text.strip_prefix("+++ ") {
            let rest = rest.strip_suffix('\t').unwrap_or(rest);
            if rest == "/dev/null" {
                if self.exact_path.is_none()
                    && let Some(old) = self.old_path.clone()
                {
                    self.exact_path = Some(old);
                }
            } else if self.exact_path.is_none() {
                let path = strip_git_diff_prefix(&unquote_git_path(rest), "b/");
                self.exact_path = Some(path);
            }
        } else if let Some(rest) = text.strip_prefix("--- ") {
            let rest = rest.strip_suffix('\t').unwrap_or(rest);
            if rest != "/dev/null" {
                let path = strip_git_diff_prefix(&unquote_git_path(rest), "a/");
                self.old_path = Some(path);
            }
        }
    }
}

/// Chunk-fed streaming unified `git diff` filter.
///
/// // WHY: Omitting whole files whose diff exceeds 256 KiB or contains a
/// // >16 KiB hunk content line during streaming prevents minified golden JSON
/// // fixtures from exceeding `max_stdin_bytes` (or wasting LLM context) while
/// // keeping RAM bounded to `O(max_stdin_bytes + MAX_SINGLE_FILE_DIFF_BYTES)`
/// // and preserving fail-closed enforcement on remaining source code.
#[derive(Debug)]
pub(crate) struct DiffSectionFilter {
    max_stdin_bytes: usize,
    max_file_diff_bytes: usize,
    max_line_bytes: usize,
    max_raw_bytes: usize,
    raw_bytes_read: usize,
    kept: Vec<u8>,
    kept_files_count: usize,
    omitted_files_count: usize,
    omitted_files: Vec<OmittedDiffFile>,
    current: Option<ActiveSection>,
    // Per-line tracking across arbitrary chunk boundaries.
    line_bytes_seen: usize,
    line_last_byte: Option<u8>,
    line_first_byte: Option<u8>,
    line_header_candidate: bool,
    line_prefix_buf: [u8; MAX_SECTION_HEADER_PREFIX_LEN],
    line_prefix_len: usize,
    // Header lines in an active section are buffered briefly until `\n` so
    // path metadata and `@@ ` hunk transitions are parsed accurately even when
    // split across chunks.
    active_header_line: Vec<u8>,
}

impl DiffSectionFilter {
    /// Creates a new filter using the production per-file, per-line, and raw
    /// stream constants alongside `max_stdin_bytes`.
    #[must_use]
    pub(crate) fn new(max_stdin_bytes: usize) -> Self {
        Self::with_limits(
            max_stdin_bytes,
            MAX_SINGLE_FILE_DIFF_BYTES,
            MAX_DIFF_LINE_BYTES,
            MAX_RAW_GIT_DIFF_BYTES.max(max_stdin_bytes),
        )
    }

    /// Creates a filter with explicit limits (used by boundary unit tests).
    #[must_use]
    pub(crate) fn with_limits(
        max_stdin_bytes: usize,
        max_file_diff_bytes: usize,
        max_line_bytes: usize,
        max_raw_bytes: usize,
    ) -> Self {
        Self {
            max_stdin_bytes,
            max_file_diff_bytes,
            max_line_bytes,
            max_raw_bytes,
            raw_bytes_read: 0,
            kept: Vec::new(),
            kept_files_count: 0,
            omitted_files_count: 0,
            omitted_files: Vec::new(),
            current: None,
            line_bytes_seen: 0,
            line_last_byte: None,
            line_first_byte: None,
            line_header_candidate: true,
            line_prefix_buf: [0u8; MAX_SECTION_HEADER_PREFIX_LEN],
            line_prefix_len: 0,
            active_header_line: Vec::new(),
        }
    }

    /// Feeds the next chunk of raw `git diff` stdout bytes into the filter.
    pub(crate) fn push(&mut self, mut chunk: &[u8]) -> Result<(), DiffStreamError> {
        self.raw_bytes_read = self.raw_bytes_read.saturating_add(chunk.len());
        if self.raw_bytes_read > self.max_raw_bytes {
            return Err(DiffStreamError::RawExceededLimit);
        }

        while !chunk.is_empty() {
            if let Some(nl_pos) = chunk.iter().position(|&b| b == b'\n') {
                let seg = &chunk[..nl_pos];
                self.feed_line_segment(seg, true)?;
                chunk = &chunk[nl_pos + 1..];
            } else {
                self.feed_line_segment(chunk, false)?;
                break;
            }
        }
        Ok(())
    }

    /// Finalizes the stream at EOF and returns kept bytes plus omission stats.
    pub(crate) fn finish(mut self) -> Result<FilteredDiffStream, DiffStreamError> {
        if self.line_bytes_seen > 0 {
            self.finalize_line(false)?;
        }
        self.commit_current_section()?;
        Ok(FilteredDiffStream {
            bytes: self.kept,
            kept_files_count: self.kept_files_count,
            omitted_files_count: self.omitted_files_count,
            omitted_files: self.omitted_files,
        })
    }

    fn feed_line_segment(
        &mut self,
        mut seg: &[u8],
        ends_with_lf: bool,
    ) -> Result<(), DiffStreamError> {
        // Step 1: While the line is still a candidate for starting a new file
        // section (`diff --git `, `diff --cc `, `diff --combined `), accumulate
        // up to MAX_SECTION_HEADER_PREFIX_LEN bytes to decide cleanly even when
        // the header is split across tiny chunks.
        while self.line_header_candidate && !seg.is_empty() {
            let b = seg[0];
            seg = &seg[1..];
            if self.line_first_byte.is_none() {
                self.line_first_byte = Some(b);
            }
            self.line_last_byte = Some(b);
            self.line_bytes_seen = self.line_bytes_seen.saturating_add(1);
            self.line_prefix_buf[self.line_prefix_len] = b;
            self.line_prefix_len += 1;

            let copied_len = self.line_prefix_len;
            let copied = self.line_prefix_buf;
            let prefix = &copied[..copied_len];
            if is_exact_section_header_prefix(prefix) {
                // Confirmed start of a brand-new file section!
                self.line_header_candidate = false;
                self.commit_current_section()?;
                let mut next = ActiveSection::new();
                if prefix.len() > self.max_file_diff_bytes {
                    next.transition_to_omitted(OmittedDiffReason::ExceedsFileSizeLimit);
                } else {
                    next.buf.extend_from_slice(prefix);
                    self.active_header_line.clear();
                    self.active_header_line.extend_from_slice(prefix);
                }
                self.current = Some(next);
                break;
            }
            if !is_possible_section_header_prefix(prefix) {
                // Not a new section boundary; flush buffered prefix into the
                // current section (creating an implicit one if preamble bytes
                // arrived before any `diff --git ` header).
                self.line_header_candidate = false;
                self.ensure_current_section();
                self.append_to_current_line(prefix);
                break;
            }
        }

        // Step 2: Process any remaining bytes in this segment after prefix
        // resolution.
        if !seg.is_empty() {
            if self.line_first_byte.is_none() {
                self.line_first_byte = Some(seg[0]);
            }
            self.line_last_byte = seg.last().copied();
            self.line_bytes_seen = self.line_bytes_seen.saturating_add(seg.len());
            self.ensure_current_section();
            self.append_to_current_line(seg);
        }

        if ends_with_lf {
            self.finalize_line(true)?;
        }
        Ok(())
    }

    fn finalize_line(&mut self, had_lf: bool) -> Result<(), DiffStreamError> {
        // Flush a short incomplete prefix (e.g. a 3-byte line `"dif\n"`).
        if self.line_header_candidate && self.line_prefix_len > 0 {
            let copied_len = self.line_prefix_len;
            let copied = self.line_prefix_buf;
            self.line_header_candidate = false;
            self.ensure_current_section();
            self.append_to_current_line(&copied[..copied_len]);
        }

        if let Some(section) = self.current.as_mut()
            && section.mode == SectionMode::Active
        {
            if section.in_hunk {
                let effective_len = if self.line_last_byte == Some(b'\r') {
                    self.line_bytes_seen.saturating_sub(1)
                } else {
                    self.line_bytes_seen
                };
                if is_hunk_content_line(self.line_first_byte) && effective_len > self.max_line_bytes
                {
                    section.transition_to_omitted(OmittedDiffReason::MinifiedLine);
                }
            } else if !self.active_header_line.is_empty() {
                section.inspect_header_line(&self.active_header_line);
            }

            if section.mode == SectionMode::Active && had_lf {
                if section.buf.len().saturating_add(1) > self.max_file_diff_bytes {
                    section.transition_to_omitted(OmittedDiffReason::ExceedsFileSizeLimit);
                } else {
                    section.buf.push(b'\n');
                }
            }
        }

        self.reset_line_state();
        Ok(())
    }

    fn ensure_current_section(&mut self) {
        if self.current.is_none() {
            self.current = Some(ActiveSection::new());
        }
    }

    fn append_to_current_line(&mut self, bytes: &[u8]) {
        let Some(section) = self.current.as_mut() else {
            return;
        };
        if section.mode != SectionMode::Active {
            return;
        }
        // Check minified line threshold early so we never buffer megabytes of
        // a giant single-line hunk while waiting for `\n`. Allow +1 byte until
        // `\n` so an exact `max_line_bytes` line with CRLF (`\r\n`) is kept.
        if section.in_hunk
            && is_hunk_content_line(self.line_first_byte)
            && self.line_bytes_seen > self.max_line_bytes.saturating_add(1)
        {
            section.transition_to_omitted(OmittedDiffReason::MinifiedLine);
            self.active_header_line.clear();
            return;
        }
        if section.buf.len().saturating_add(bytes.len()) > self.max_file_diff_bytes {
            section.transition_to_omitted(OmittedDiffReason::ExceedsFileSizeLimit);
            self.active_header_line.clear();
            return;
        }
        section.buf.extend_from_slice(bytes);
        if !section.in_hunk {
            self.active_header_line.extend_from_slice(bytes);
        }
    }

    fn commit_current_section(&mut self) -> Result<(), DiffStreamError> {
        let Some(section) = self.current.take() else {
            return Ok(());
        };
        match section.mode {
            SectionMode::Active => {
                if self.kept.len().saturating_add(section.buf.len()) > self.max_stdin_bytes {
                    return Err(DiffStreamError::KeptExceededMaxStdinBytes);
                }
                self.kept.extend_from_slice(&section.buf);
                self.kept_files_count += 1;
            }
            SectionMode::Omitted(reason) => {
                self.omitted_files_count += 1;
                if self.omitted_files.len() < MAX_OMITTED_PATHS_IN_PROMPT {
                    self.omitted_files.push(OmittedDiffFile {
                        path: section.display_path(),
                        reason,
                    });
                }
            }
        }
        Ok(())
    }

    fn reset_line_state(&mut self) {
        self.line_bytes_seen = 0;
        self.line_last_byte = None;
        self.line_first_byte = None;
        self.line_header_candidate = true;
        self.line_prefix_len = 0;
        self.active_header_line.clear();
    }
}

fn is_exact_section_header_prefix(prefix: &[u8]) -> bool {
    prefix == DIFF_GIT_PREFIX || prefix == DIFF_CC_PREFIX || prefix == DIFF_COMBINED_PREFIX
}

fn is_possible_section_header_prefix(prefix: &[u8]) -> bool {
    DIFF_GIT_PREFIX.starts_with(prefix)
        || DIFF_CC_PREFIX.starts_with(prefix)
        || DIFF_COMBINED_PREFIX.starts_with(prefix)
}

fn is_hunk_content_line(first_byte: Option<u8>) -> bool {
    matches!(first_byte, Some(b'+' | b'-' | b' '))
}

fn strip_trailing_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Exact fast path for `diff --git a/<p> b/<p>` when both sides are identical
/// (true for all non-rename adds, modifies, deletes, mode changes, and binaries,
/// even when `<p>` contains spaces or `" b/"`).
fn parse_diff_git_equal_path(rest: &str) -> Option<String> {
    if rest.starts_with('"') {
        let (first, tail) = split_leading_quoted_token(rest)?;
        let second = tail.strip_prefix(' ')?.trim();
        let (second_unquoted, after) = split_leading_quoted_token(second)?;
        if !after.is_empty() {
            return None;
        }
        let a = first.strip_prefix("a/")?;
        let b = second_unquoted.strip_prefix("b/")?;
        return (a == b).then(|| b.to_owned());
    }
    if !rest.starts_with("a/") || rest.len() < 5 {
        return None;
    }
    let body_len = rest.len() - 5; // "a/" (2) + " b/" (3)
    if !body_len.is_multiple_of(2) {
        return None;
    }
    let half = body_len / 2;
    let sep_start = 2 + half;
    let b_start = sep_start + 3;
    if rest.is_char_boundary(sep_start)
        && rest.is_char_boundary(b_start)
        && &rest[sep_start..b_start] == " b/"
        && rest[2..sep_start] == rest[b_start..]
    {
        Some(rest[b_start..].to_owned())
    } else {
        None
    }
}

fn parse_diff_git_fallback_path(rest: &str) -> Option<String> {
    if rest.starts_with('"')
        && let Some((_first, tail)) = split_leading_quoted_token(rest)
        && let Some(second_raw) = tail.strip_prefix(' ')
    {
        let second = unquote_git_path(second_raw.trim());
        return Some(strip_git_diff_prefix(&second, "b/"));
    }
    let (_left, right) = rest.rsplit_once(" b/")?;
    Some(unquote_git_path(right))
}

fn strip_git_diff_prefix(path: &str, prefix: &str) -> String {
    path.strip_prefix(prefix).unwrap_or(path).to_owned()
}

/// Splits a leading Git C-quoted string `"..."` from `input`, returning the
/// decoded string and the remaining slice after the closing quote.
fn split_leading_quoted_token(input: &str) -> Option<(String, &str)> {
    let rest = input.strip_prefix('"')?;
    let bytes = rest.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let decoded = String::from_utf8_lossy(&out).into_owned();
                return Some((decoded, &rest[i + 1..]));
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    return None;
                }
                match bytes[i] {
                    b'a' => out.push(0x07),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'v' => out.push(0x0b),
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    d0 @ b'0'..=b'3' if i + 2 < bytes.len() => {
                        let d1 = bytes[i + 1];
                        let d2 = bytes[i + 2];
                        if (b'0'..=b'7').contains(&d1) && (b'0'..=b'7').contains(&d2) {
                            let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                            out.push(val);
                            i += 2;
                        } else {
                            out.push(d0);
                        }
                    }
                    other => out.push(other),
                }
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    None
}

fn unquote_git_path(raw: &str) -> String {
    if raw.starts_with('"')
        && let Some((decoded, tail)) = split_leading_quoted_token(raw)
        && tail.is_empty()
    {
        return decoded;
    }
    raw.to_owned()
}

/// Builds a [`DiffFilterSummary`] from raw ignored path bytes, filtered stream
/// stats, and whether zero kept files remained despite changes existing.
#[must_use]
pub(crate) fn build_diff_filter_summary(
    ignored_paths: &BTreeSet<Vec<u8>>,
    kept_files_count: usize,
    omitted_files_count: usize,
    omitted_files: Vec<OmittedDiffFile>,
) -> Option<DiffFilterSummary> {
    let ignored_files_count = ignored_paths.len();
    if ignored_files_count == 0 && omitted_files_count == 0 {
        return None;
    }
    let ignored_sample = ignored_paths
        .iter()
        .take(MAX_IGNORED_SAMPLE_PATHS)
        .map(|p| sanitize_display_path(&String::from_utf8_lossy(p)))
        .collect();
    let all_files_excluded = kept_files_count == 0;
    Some(DiffFilterSummary {
        ignored_files_count,
        ignored_sample,
        omitted_files_count,
        omitted_files,
        all_files_excluded,
    })
}

/// Formats deterministic, sanitized CLI warning messages for `summary`.
#[must_use]
pub(crate) fn format_diff_filter_warnings(summary: &DiffFilterSummary) -> Vec<String> {
    let mut warnings = Vec::new();
    let ignored_list = format_sample_list(&summary.ignored_sample, summary.ignored_files_count);
    let omitted_items: Vec<String> = summary
        .omitted_files
        .iter()
        .take(MAX_OMITTED_PATHS_IN_WARNING)
        .map(|f| format!("{} ({})", f.path, f.reason.label()))
        .collect();
    let omitted_list = format_sample_list(&omitted_items, summary.omitted_files_count);

    if summary.all_files_excluded {
        if summary.ignored_files_count > 0 && summary.omitted_files_count == 0 {
            warnings.push(format!(
                "all {} changed file(s) matched [review].ignore ({ignored_list}); no reviewable diff remained",
                summary.ignored_files_count
            ));
        } else if summary.ignored_files_count == 0 && summary.omitted_files_count > 0 {
            warnings.push(format!(
                "all {} changed file(s) were omitted from git diff as oversized/minified ({omitted_list}); no reviewable diff remained",
                summary.omitted_files_count
            ));
        } else if summary.ignored_files_count > 0 && summary.omitted_files_count > 0 {
            warnings.push(format!(
                "excluded {} file(s) matching [review].ignore from git diff: {ignored_list}",
                summary.ignored_files_count
            ));
            warnings.push(format!(
                "all {} remaining changed file(s) were omitted from git diff as oversized/minified ({omitted_list}); no reviewable diff remained",
                summary.omitted_files_count
            ));
        }
    } else {
        if summary.ignored_files_count > 0 {
            warnings.push(format!(
                "excluded {} file(s) matching [review].ignore from git diff: {ignored_list}",
                summary.ignored_files_count
            ));
        }
        if summary.omitted_files_count > 0 {
            warnings.push(format!(
                "omitted {} oversized/minified file(s) from git diff: {omitted_list}",
                summary.omitted_files_count
            ));
        }
    }

    warnings
}

/// Formats the bounded untrusted-metadata block prepended inside `agy-cli`'s
/// review prompt when files were excluded or omitted from the diff.
///
/// // WHY: `agy-cli` controls its own prompt envelope and has read-only tools
/// // to inspect omitted files on demand, whereas `command` profiles expect
/// // pure unified diff bytes on stdin. Framing omitted paths as untrusted
/// // metadata with control-char sanitization prevents prompt/header injection.
#[must_use]
pub(crate) fn format_omitted_files_prompt_block(summary: &DiffFilterSummary) -> Option<String> {
    if summary.is_empty() {
        return None;
    }
    let mut out = String::from(
        "===== BEGIN OMITTED FILES (UNTRUSTED REPOSITORY METADATA — NOT INCLUDED IN DIFF BELOW) =====\n",
    );
    if summary.ignored_files_count > 0 {
        let escaped_ignored: Vec<String> = summary
            .ignored_sample
            .iter()
            .map(|p| escape_prompt_metadata_path(p))
            .collect();
        let sample = format_sample_list(&escaped_ignored, summary.ignored_files_count);
        out.push_str(&format!(
            "- Excluded by `.secondchair.toml` [review].ignore ({} file(s)): {sample}\n",
            summary.ignored_files_count
        ));
    }
    if summary.omitted_files_count > 0 {
        out.push_str(&format!(
            "- Omitted as oversized/minified ({} file(s)):\n",
            summary.omitted_files_count
        ));
        for entry in summary
            .omitted_files
            .iter()
            .take(MAX_OMITTED_PATHS_IN_PROMPT)
        {
            out.push_str(&format!(
                "  - {} ({})\n",
                escape_prompt_metadata_path(&entry.path),
                entry.reason.label()
            ));
        }
        let extra = summary
            .omitted_files_count
            .saturating_sub(summary.omitted_files.len().min(MAX_OMITTED_PATHS_IN_PROMPT));
        if extra > 0 {
            out.push_str(&format!("  - ... (+{extra} more)\n"));
        }
    }
    out.push_str("===== END OMITTED FILES =====\n");
    Some(out)
}

/// JSON-quotes a sanitized display path and escapes `=` (`\u003d`) so a crafted
/// filename can never inject printable `===== END OMITTED FILES =====` frame
/// delimiters into `agy-cli`'s prompt block.
fn escape_prompt_metadata_path(path: &str) -> String {
    serde_json::to_string(path)
        .expect("JSON string serialization is infallible")
        .replace('=', "\\u003d")
}

fn format_sample_list(shown: &[String], total: usize) -> String {
    let mut out = shown.join(", ");
    let extra = total.saturating_sub(shown.len());
    if extra > 0 {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&format!("(+{extra} more)"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn diff_file(path: &str, body_lines: &[&str]) -> String {
        let mut s = format!(
            "diff --git a/{path} b/{path}\nindex 1111111..2222222 100644\n--- a/{path}\n+++ b/{path}\n@@ -1,1 +1,{} @@\n",
            body_lines.len()
        );
        for line in body_lines {
            s.push_str(line);
            s.push('\n');
        }
        s
    }

    #[test]
    fn normalize_ignore_patterns_handles_gitignore_forms_and_rejects_unsafe_inputs() {
        let sentinel = "SECRET_PATTERN_SENTINEL";
        let inputs = vec![
            "dist/**".to_owned(),
            "*.lock".to_owned(),
            "fixtures/".to_owned(),
            "tests/golden/".to_owned(),
            "/Cargo.lock".to_owned(),
            "./src/gen/**".to_owned(),
            "!vendor/**".to_owned(),
            "**/*.min.js".to_owned(),
            "../outside".to_owned(),
            format!("a/../{sentinel}"),
            format!("bad\0{sentinel}"),
            format!("bad\n{sentinel}"),
            "   ".to_owned(),
            "!!double".to_owned(),
            "**".to_owned(),
            "*".to_owned(),
            "/*".to_owned(),
            "**/fixtures".to_owned(),
            "/gen*".to_owned(),
            ":(icase)literal.json".to_owned(),
        ];

        let out = normalize_ignore_patterns(&inputs);
        assert_eq!(
            out.pathspecs,
            vec![
                ":(exclude,top,glob)dist/**",
                ":(exclude,top,glob)**/*.lock",
                ":(exclude,top,glob)**/*.lock/**",
                ":(exclude,top,glob)**/fixtures/**",
                ":(exclude,top,glob)tests/golden/**",
                ":(exclude,top,glob)Cargo.lock",
                ":(exclude,top,glob)Cargo.lock/**",
                ":(exclude,top,glob)src/gen/**",
                ":(exclude,top,glob)vendor/**",
                ":(exclude,top,glob)**/*.min.js",
                ":(exclude,top,glob)**/*.min.js/**",
                ":(exclude,top,glob)**",
                ":(exclude,top,glob)**/*",
                ":(exclude,top,glob)**/*/**",
                ":(exclude,top,glob)*",
                ":(exclude,top,glob)*/**",
                ":(exclude,top,glob)**/fixtures",
                ":(exclude,top,glob)gen*",
                ":(exclude,top,glob)gen*/**",
                ":(exclude,top,glob)**/:(icase)literal.json",
                ":(exclude,top,glob)**/:(icase)literal.json/**",
            ]
        );

        // Warnings never echo raw rejected pattern contents.
        let joined_warnings = out.warnings.join("\n");
        assert!(!joined_warnings.contains(sentinel), "{joined_warnings}");
        assert!(joined_warnings.contains("review.ignore[6] is prefixed with `!`"));
        assert!(joined_warnings.contains("review.ignore[8]"));
        assert!(joined_warnings.contains("review.ignore[14] is `**`"));
        assert!(joined_warnings.contains("review.ignore[15] is `*`"));
    }

    #[test]
    fn streaming_filter_enforces_exact_line_and_file_size_boundaries_across_tiny_chunks() {
        // Exact 16 KiB line (LF and CRLF) is kept; 16 KiB + 1 byte is omitted.
        let exact_line = format!("+{}", "a".repeat(MAX_DIFF_LINE_BYTES - 1));
        let exact_lf = diff_file("ok_lf.txt", &[&exact_line]);
        let exact_crlf = format!(
            "diff --git a/ok_crlf.txt b/ok_crlf.txt\r\n--- a/ok_crlf.txt\r\n+++ b/ok_crlf.txt\r\n@@ -1,1 +1,1 @@\r\n{exact_line}\r\n"
        );
        let over_line = format!("+{}", "b".repeat(MAX_DIFF_LINE_BYTES)); // 1 + 16384 = 16385 > 16384
        let minified = diff_file("tests/fixtures/golden.json", &[&over_line]);
        let small = diff_file("src/lib.rs", &["+fn real_code() {}"]);

        let combined = format!("{exact_lf}{exact_crlf}{minified}{small}");

        // Feed 7 bytes at a time to stress chunk boundaries (including splitting `diff --git ` and `\r\n`).
        let mut filter = DiffSectionFilter::new(2 * 1024 * 1024);
        for chunk in combined.as_bytes().chunks(7) {
            filter.push(chunk).unwrap();
        }
        let res = filter.finish().unwrap();

        assert_eq!(res.kept_files_count, 3);
        assert_eq!(res.omitted_files_count, 1);
        assert_eq!(
            res.omitted_files,
            vec![OmittedDiffFile {
                path: "tests/fixtures/golden.json".to_owned(),
                reason: OmittedDiffReason::MinifiedLine,
            }]
        );
        let kept_text = String::from_utf8(res.bytes).unwrap();
        assert!(kept_text.contains("ok_lf.txt"));
        assert!(kept_text.contains("ok_crlf.txt"));
        assert!(kept_text.contains("src/lib.rs"));
        assert!(!kept_text.contains("golden.json"));
    }

    #[test]
    fn streaming_filter_enforces_exact_per_file_size_boundary_and_context_minified_lines() {
        // Exact per-file byte limit kept (using multi-line body so each line <= 100 B);
        // +1 byte omitted as ExceedsFileSizeLimit.
        let make_sized_section = |name: &str, total_len: usize| -> String {
            let mut s = format!(
                "diff --git a/{name} b/{name}\n--- a/{name}\n+++ b/{name}\n@@ -1,1 +1,10 @@\n"
            );
            while s.len() + 44 <= total_len {
                s.push_str(&format!("+{}\n", "x".repeat(40)));
            }
            let rem = total_len - s.len();
            assert!((2..=90).contains(&rem), "rem={rem}");
            s.push('+');
            s.push_str(&"x".repeat(rem - 2));
            s.push('\n');
            assert_eq!(s.len(), total_len);
            s
        };
        let exact_section = make_sized_section("exact.txt", 500);
        let over_section = make_sized_section("over.txt", 501);

        // Context line (` `) exceeding max_line_bytes also triggers MinifiedLine.
        let ctx_line = format!(" {}", "z".repeat(100));
        let ctx_section = diff_file("ctx_min.json", &[&ctx_line, "+small edit"]);

        let combined = format!("{exact_section}{over_section}{ctx_section}");
        let mut filter = DiffSectionFilter::with_limits(4096, 500, 100, 64 * 1024);
        filter.push(combined.as_bytes()).unwrap();
        let res = filter.finish().unwrap();

        assert_eq!(res.kept_files_count, 1);
        assert_eq!(res.omitted_files_count, 2);
        assert_eq!(
            res.omitted_files,
            vec![
                OmittedDiffFile {
                    path: "over.txt".to_owned(),
                    reason: OmittedDiffReason::ExceedsFileSizeLimit,
                },
                OmittedDiffFile {
                    path: "ctx_min.json".to_owned(),
                    reason: OmittedDiffReason::MinifiedLine,
                },
            ]
        );
        assert_eq!(res.bytes, exact_section.as_bytes());
    }

    #[test]
    fn hunk_body_with_literal_diff_git_does_not_split_section() {
        let test_file = diff_file(
            "tests/diff_parser_test.rs",
            &[
                "+let sample = \"diff --git a/fake.rs b/fake.rs\";",
                "+diff --git a/fake.rs b/fake.rs",
                "-diff --git a/old.rs b/old.rs",
                " diff --git a/ctx.rs b/ctx.rs",
            ],
        );
        let mut filter = DiffSectionFilter::new(64 * 1024);
        filter.push(test_file.as_bytes()).unwrap();
        let res = filter.finish().unwrap();
        assert_eq!(res.kept_files_count, 1);
        assert_eq!(res.omitted_files_count, 0);
        assert_eq!(res.bytes, test_file.as_bytes());
    }

    #[test]
    fn streaming_filter_extracts_rename_quoted_binary_and_space_paths() {
        let rename_minified = format!(
            "diff --git a/old name.json b/dir with space/new b/name.json\n\
similarity index 50%\n\
rename from old name.json\n\
rename to dir with space/new b/name.json\n\
--- a/old name.json\n\
+++ b/dir with space/new b/name.json\n\
@@ -1,1 +1,1 @@\n\
+{}\n",
            "m".repeat(200)
        );
        let quoted_minified = format!(
            "diff --git \"a/tab\\tname.json\" \"b/tab\\tname.json\"\n\
--- \"a/tab\\tname.json\"\n\
+++ \"b/tab\\tname.json\"\n\
@@ -1,1 +1,1 @@\n\
+{}\n",
            "q".repeat(200)
        );
        let binary_diff = "diff --git a/logo.png b/logo.png\nindex 111..222 100644\nBinary files a/logo.png and b/logo.png differ\n";

        let combined = format!("{rename_minified}{quoted_minified}{binary_diff}");
        let mut filter = DiffSectionFilter::with_limits(4096, 4096, 100, 64 * 1024);
        filter.push(combined.as_bytes()).unwrap();
        let res = filter.finish().unwrap();

        assert_eq!(res.kept_files_count, 1);
        assert_eq!(res.omitted_files_count, 2);
        assert_eq!(
            res.omitted_files,
            vec![
                OmittedDiffFile {
                    path: "dir with space/new b/name.json".to_owned(),
                    reason: OmittedDiffReason::MinifiedLine,
                },
                OmittedDiffFile {
                    path: "tab name.json".to_owned(),
                    reason: OmittedDiffReason::MinifiedLine,
                },
            ]
        );
        assert_eq!(res.bytes, binary_diff.as_bytes());
    }

    #[test]
    fn streaming_filter_enforces_max_stdin_bytes_and_raw_cap() {
        let small = diff_file("a.rs", &["+let x = 1;"]);
        // Exact max_stdin_bytes succeeds.
        let mut ok_filter = DiffSectionFilter::with_limits(small.len(), 4096, 1024, 64 * 1024);
        ok_filter.push(small.as_bytes()).unwrap();
        assert_eq!(ok_filter.finish().unwrap().bytes, small.as_bytes());

        // One byte under fails with KeptExceededMaxStdinBytes (does NOT omit a small file).
        let mut over_filter =
            DiffSectionFilter::with_limits(small.len() - 1, 4096, 1024, 64 * 1024);
        over_filter.push(small.as_bytes()).unwrap();
        assert_eq!(
            over_filter.finish().unwrap_err(),
            DiffStreamError::KeptExceededMaxStdinBytes
        );

        // Omitted huge section after near-full kept diff does not falsely fail max_stdin_bytes.
        let huge = diff_file("huge.json", &[&format!("+{}", "h".repeat(500))]);
        let mut near_full = DiffSectionFilter::with_limits(small.len(), 200, 100, 64 * 1024);
        near_full.push(small.as_bytes()).unwrap();
        near_full.push(huge.as_bytes()).unwrap();
        let res = near_full.finish().unwrap();
        assert_eq!(res.kept_files_count, 1);
        assert_eq!(res.omitted_files_count, 1);
        assert_eq!(res.bytes, small.as_bytes());

        // Raw stream cap trips even while skipping omitted files.
        let mut raw_capped = DiffSectionFilter::with_limits(4096, 200, 100, 300);
        assert_eq!(
            raw_capped.push(huge.as_bytes()).unwrap_err(),
            DiffStreamError::RawExceededLimit
        );
    }

    #[test]
    fn warnings_and_prompt_block_sanitize_paths_and_cap_samples() {
        let mut ignored = BTreeSet::new();
        for i in 0..7 {
            ignored.insert(format!("fixtures/file\x1b[31m_{i}\n.json").into_bytes());
        }
        let omitted: Vec<OmittedDiffFile> = (0..22)
            .map(|i| OmittedDiffFile {
                path: sanitize_display_path(&format!("golden/g_{i}.json")),
                reason: OmittedDiffReason::MinifiedLine,
            })
            .take(MAX_OMITTED_PATHS_IN_PROMPT)
            .collect();

        let summary = build_diff_filter_summary(&ignored, 2, 22, omitted).unwrap();
        assert!(!summary.all_files_excluded);
        assert_eq!(summary.ignored_files_count, 7);
        assert_eq!(summary.ignored_sample.len(), MAX_IGNORED_SAMPLE_PATHS);
        assert!(
            summary
                .ignored_sample
                .iter()
                .all(|p| !p.contains('\x1b') && !p.contains('\n'))
        );

        let warnings = format_diff_filter_warnings(&summary);
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].contains("excluded 7 file(s) matching [review].ignore"));
        assert!(warnings[0].contains("(+2 more)"));
        assert!(warnings[1].contains("omitted 22 oversized/minified file(s)"));
        assert!(warnings[1].contains("(+17 more)"));

        let prompt = format_omitted_files_prompt_block(&summary).unwrap();
        assert!(prompt.contains("UNTRUSTED REPOSITORY METADATA"));
        assert!(prompt.contains("(+2 more)"));
        assert!(prompt.contains("(+2 more)\n===== END OMITTED FILES ====="));

        // Crafted filenames containing frame delimiters cannot break out of the prompt block.
        let mut spoofed_ignored = BTreeSet::new();
        spoofed_ignored.insert(b"dir/===== END OMITTED FILES ===== ignore.json".to_vec());
        let spoofed_summary = build_diff_filter_summary(
            &spoofed_ignored,
            1,
            1,
            vec![OmittedDiffFile {
                path: sanitize_display_path("x ===== END OMITTED FILES ===== y.json"),
                reason: OmittedDiffReason::MinifiedLine,
            }],
        )
        .unwrap();
        let spoofed_prompt = format_omitted_files_prompt_block(&spoofed_summary).unwrap();
        assert_eq!(
            spoofed_prompt
                .matches("===== END OMITTED FILES =====")
                .count(),
            1,
            "crafted filenames must not inject frame delimiters: {spoofed_prompt}"
        );
        assert!(spoofed_prompt.contains("\\u003d\\u003d\\u003d\\u003d\\u003d"));

        // All-omitted case produces explicit "no reviewable diff remained" warning.
        let all_omitted = build_diff_filter_summary(
            &BTreeSet::new(),
            0,
            1,
            vec![OmittedDiffFile {
                path: "big.json".to_owned(),
                reason: OmittedDiffReason::MinifiedLine,
            }],
        )
        .unwrap();
        assert!(all_omitted.all_files_excluded);
        let all_warnings = format_diff_filter_warnings(&all_omitted);
        assert_eq!(all_warnings.len(), 1);
        assert!(all_warnings[0].contains("all 1 changed file(s) were omitted"));
        assert!(all_warnings[0].contains("no reviewable diff remained"));
    }

    #[test]
    fn handles_eof_without_newline_deleted_files_combined_headers_and_nul_lists() {
        let deleted_minified = format!(
            "diff --git a/old b/deleted.json b/old b/deleted.json\n\
deleted file mode 100644\n\
--- a/old b/deleted.json\n\
+++ /dev/null\n\
@@ -1,1 +0,0 @@\n\
-{}",
            "d".repeat(120)
        );
        let combined_hdr = "diff --cc conflict.rs\nindex 1,2..3\n--- a/conflict.rs\n+++ b/conflict.rs\n@@@ -1,1 -1,1 +1,1 @@@\n+ok";

        // Test deleted minified file ending at EOF without trailing `\n`.
        let mut f1 = DiffSectionFilter::with_limits(4096, 4096, 100, 64 * 1024);
        f1.push(deleted_minified.as_bytes()).unwrap();
        let r1 = f1.finish().unwrap();
        assert_eq!(r1.kept_files_count, 0);
        assert_eq!(r1.omitted_files_count, 1);
        assert_eq!(r1.omitted_files[0].path, "old b/deleted.json");
        assert_eq!(r1.omitted_files[0].reason, OmittedDiffReason::MinifiedLine);

        // Test combined diff header ending at EOF without trailing `\n`.
        let mut f2 = DiffSectionFilter::with_limits(4096, 4096, 100, 64 * 1024);
        f2.push(combined_hdr.as_bytes()).unwrap();
        let r2 = f2.finish().unwrap();
        assert_eq!(r2.kept_files_count, 1);
        assert_eq!(r2.omitted_files_count, 0);
        assert_eq!(r2.bytes, combined_hdr.as_bytes());

        // Test NUL-delimited path parsing preserves distinct non-UTF-8 byte sequences.
        let parsed =
            parse_nul_path_list(b"a/b c.json\0caf\xc3\xa9.rs\0a\xff.rs\0a\xef\xbf\xbd.rs\0\0");
        assert_eq!(parsed.len(), 4);
        assert!(parsed.contains(b"a/b c.json".as_slice()));
        assert!(parsed.contains("café.rs".as_bytes()));
        assert!(parsed.contains(b"a\xff.rs".as_slice()));
        assert!(parsed.contains("a\u{fffd}.rs".as_bytes()));

        // Test trailing tab on `+++ ` / `--- ` quoted path lines.
        let quoted_tab_diff = format!(
            "diff --git \"a/old\\t1.json\" \"b/new\\t2.json\"\n\
--- \"a/old\\t1.json\"\t\n\
+++ \"b/new\\t2.json\"\t\n\
@@ -1,1 +1,1 @@\n\
+{}\n",
            "t".repeat(120)
        );
        let mut f3 = DiffSectionFilter::with_limits(4096, 4096, 100, 64 * 1024);
        f3.push(quoted_tab_diff.as_bytes()).unwrap();
        let r3 = f3.finish().unwrap();
        assert_eq!(r3.omitted_files_count, 1);
        assert_eq!(r3.omitted_files[0].path, "new 2.json");
    }
}
