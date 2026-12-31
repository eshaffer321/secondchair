//! Unified configuration compiler (Milestone 3 / `v0.2.0`, Slices 3.1–3.2).
//!
//! Unconditional (no Cargo feature flag). Provides [`VendorConfigKind`] mapping
//! and deduplication, recursive `[overrides.<vendor>]` deep-merge and
//! deterministic rule-ID derivation ([`merge`]), per-vendor deterministic
//! renderers and unified diffs ([`emitters`]), planning/report contracts
//! ([`PlannedTarget`], [`SyncPlan`], [`SyncApplyOptions`], [`SyncReport`],
//! [`SyncDryRunReport`], [`SyncCheckReport`], [`plan_sync`], [`diff_sync`]),
//! and `.secondchair/sync.lock` overwrite/symlink-safe atomic writes
//! ([`lockfile`]).

pub mod emitters;
pub mod lockfile;
pub mod merge;

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::clock::Clock;
use crate::config::validate::extract_program_basename;
use crate::config::{ClaudeReviewMdMode, LocalProfileConfig, RepoConfig, RepoSyncConfig};
use crate::error::SyncError;
use crate::types::{ProviderKind, ProviderName};

/// Directory containing generated CodeRabbit v3 guideline Markdown files.
pub const CODERABBIT_INSTRUCTIONS_DIR: &str = ".coderabbit/instructions";

/// Canonical prefix matching generated CodeRabbit v3 guideline Markdown files.
pub const CODERABBIT_INSTRUCTIONS_PREFIX: &str = ".coderabbit/instructions/";

/// Filename stem for global `review.instructions` under
/// [`CODERABBIT_INSTRUCTIONS_DIR`]. Leading `_` is forbidden by
/// [`merge::is_valid_rule_id`], preventing collision with a rule whose ID is
/// `"global"`.
pub const CODERABBIT_GLOBAL_INSTRUCTIONS_STEM: &str = "_global";

/// Canonical native vendor configuration target emitted by `secondchair sync`
/// (`02 §6.1–§6.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VendorConfigKind {
    CodeRabbit,
    Greptile,
    Cubic,
    Sourcery,
    Claude,
}

impl VendorConfigKind {
    /// All canonical vendor configuration targets in deterministic order.
    pub const ALL: [Self; 5] = [
        Self::CodeRabbit,
        Self::Greptile,
        Self::Cubic,
        Self::Sourcery,
        Self::Claude,
    ];

    /// Returns the canonical lowercase key matching `[overrides.<vendor>]`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CodeRabbit => "coderabbit",
            Self::Greptile => "greptile",
            Self::Cubic => "cubic",
            Self::Sourcery => "sourcery",
            Self::Claude => "claude",
        }
    }

    /// Returns the repo-relative POSIX path emitted for this vendor (`02 §6.2`).
    #[must_use]
    pub const fn relative_path(self) -> &'static str {
        match self {
            Self::CodeRabbit => ".coderabbit.yaml",
            Self::Greptile => ".greptile/config.json",
            Self::Cubic => "cubic.yaml",
            Self::Sourcery => ".sourcery.yaml",
            Self::Claude => "REVIEW.md",
        }
    }

    /// Returns the [`VendorConfigKind`] owning `relative_path`, or `None` if
    /// `relative_path` is not one of the canonical emitted vendor config paths.
    #[must_use]
    pub fn from_relative_path(relative_path: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.relative_path() == relative_path)
    }

    /// Returns the [`VendorConfigKind`] allowed to manage `relative_path` in
    /// `.secondchair/sync.lock` and sync plans (`ADR-015`).
    ///
    /// In addition to each vendor's primary [`Self::relative_path`],
    /// [`Self::CodeRabbit`] exclusively owns direct `.md` children under
    /// `.coderabbit/instructions/` whose stem is `"_global"` or passes
    /// [`merge::is_valid_rule_id`].
    #[must_use]
    pub fn owner_of_relative_path(relative_path: &str) -> Option<Self> {
        if let Some(kind) = Self::from_relative_path(relative_path) {
            return Some(kind);
        }
        let rest = relative_path.strip_prefix(CODERABBIT_INSTRUCTIONS_PREFIX)?;
        let stem = rest.strip_suffix(".md")?;
        if stem.contains('/') {
            return None;
        }
        if stem == CODERABBIT_GLOBAL_INSTRUCTIONS_STEM || merge::is_valid_rule_id(stem) {
            Some(Self::CodeRabbit)
        } else {
            None
        }
    }

    /// Returns `true` if `self` is allowed to manage `relative_path` (`ADR-015`).
    #[must_use]
    pub fn owns_relative_path(self, relative_path: &str) -> bool {
        Self::owner_of_relative_path(relative_path) == Some(self)
    }
}

impl fmt::Display for VendorConfigKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Maps a [`ProviderKind`] to its emitted [`VendorConfigKind`] (`02 §6.1`).
///
/// Both [`ProviderKind::CodeRabbit`] (PR) and [`ProviderKind::CodeRabbitCli`]
/// (local) map to [`VendorConfigKind::CodeRabbit`] so a single `.coderabbit.yaml`
/// is emitted. Generic [`ProviderKind::Command`] returns `None` here because
/// kind alone cannot identify Claude; use [`local_profile_vendor_config_kind`]
/// or [`collect_vendor_config_kinds`] when the local profile ID and `argv` are
/// available.
#[must_use]
pub fn vendor_config_kind(
    provider_kind: ProviderKind,
    repo_cfg: &RepoConfig,
) -> Option<VendorConfigKind> {
    let _ = repo_cfg;
    match provider_kind {
        ProviderKind::CodeRabbit | ProviderKind::CodeRabbitCli => {
            Some(VendorConfigKind::CodeRabbit)
        }
        ProviderKind::Greptile | ProviderKind::GreptileCli => Some(VendorConfigKind::Greptile),
        ProviderKind::Cubic | ProviderKind::CubicCli => Some(VendorConfigKind::Cubic),
        ProviderKind::Sourcery => Some(VendorConfigKind::Sourcery),
        ProviderKind::AgyCli | ProviderKind::CodexCli | ProviderKind::Command => None,
    }
}

/// Returns `true` when a local `command` profile represents Claude Code CLI.
///
/// Recognition avoids brittle hardcoded installation paths and matches when
/// either:
/// 1. The profile ID is `"claude"` or begins with `"claude-"` / `"claude_"`
///    (avoiding false positives on unrelated prefixes such as `"claudette"`).
/// 2. `argv[0]`'s basename (split on `/` and `\`, ASCII-lowercased, with an
///    optional `.exe` suffix stripped) is `"claude"` or `"claude-code"`.
#[must_use]
pub fn is_claude_command_profile(id: &ProviderName, argv: &[String]) -> bool {
    let name = id.as_str();
    if name == "claude" || name.starts_with("claude-") || name.starts_with("claude_") {
        return true;
    }
    let Some(program) = argv.first() else {
        return false;
    };
    let basename = extract_program_basename(program);
    if basename.is_empty() {
        return false;
    }
    let lower = basename.to_ascii_lowercase();
    let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(stem, "claude" | "claude-code")
}

/// Maps a resolved local profile `(id, profile)` to its [`VendorConfigKind`].
///
/// `coderabbit-cli` maps to [`VendorConfigKind::CodeRabbit`]. `command` maps to
/// [`VendorConfigKind::Claude`] when [`is_claude_command_profile`] matches,
/// without inspecting `sync.claude_review_md` (which
/// [`collect_vendor_config_kinds`] applies).
#[must_use]
pub fn local_profile_vendor_config_kind(
    id: &ProviderName,
    profile: &LocalProfileConfig,
) -> Option<VendorConfigKind> {
    match profile {
        LocalProfileConfig::CodeRabbitCli(_) => Some(VendorConfigKind::CodeRabbit),
        LocalProfileConfig::GreptileCli(_) => Some(VendorConfigKind::Greptile),
        LocalProfileConfig::CubicCli(_) => Some(VendorConfigKind::Cubic),
        LocalProfileConfig::AgyCli(_) | LocalProfileConfig::CodexCli(_) => None,
        LocalProfileConfig::Command(cmd) => {
            is_claude_command_profile(id, &cmd.argv).then_some(VendorConfigKind::Claude)
        }
    }
}

/// Deduplicates **enabled** PR providers from `repo_cfg` and resolved local
/// profiles (such as the slice returned by
/// [`crate::config::resolve_local_profiles`]) into a deterministic
/// `BTreeSet<VendorConfigKind>` (`02 §6.1`).
///
/// - Disabled PR providers (`enabled = false`) are excluded.
/// - `coderabbit` + `coderabbit-cli` collapse to a single
///   [`VendorConfigKind::CodeRabbit`].
/// - [`VendorConfigKind::Claude`] is gated by `repo_cfg.sync.claude_review_md`:
///   - `auto`: included only if at least one resolved local `command` profile
///     matches [`is_claude_command_profile`].
///   - `always`: always included (even without a local profile or user config).
///   - `never`: never included (even if a Claude local profile is present).
#[must_use]
pub fn collect_vendor_config_kinds(
    repo_cfg: &RepoConfig,
    local_profiles: &[(&ProviderName, &LocalProfileConfig)],
) -> BTreeSet<VendorConfigKind> {
    let mut kinds = BTreeSet::new();

    for provider in &repo_cfg.providers {
        if !provider.enabled() {
            continue;
        }
        if let Some(kind) = vendor_config_kind(provider.kind(), repo_cfg) {
            kinds.insert(kind);
        }
    }

    for &(id, profile) in local_profiles {
        if let Some(kind) = local_profile_vendor_config_kind(id, profile) {
            kinds.insert(kind);
        }
    }

    match repo_cfg.sync.claude_review_md {
        ClaudeReviewMdMode::Auto => {}
        ClaudeReviewMdMode::Always => {
            kinds.insert(VendorConfigKind::Claude);
        }
        ClaudeReviewMdMode::Never => {
            kinds.remove(&VendorConfigKind::Claude);
        }
    }

    kinds
}

/// Single rendered vendor configuration target inside a [`SyncPlan`].
///
/// [`fmt::Debug`] redacts `contents` so user review instructions or override
/// values are never dumped into logs.
#[derive(Clone, PartialEq, Eq)]
pub struct PlannedTarget {
    pub vendor: VendorConfigKind,
    /// Repo-relative POSIX path (e.g. `".coderabbit.yaml"`, `".greptile/config.json"`).
    pub relative_path: String,
    /// Deterministic rendered file content (LF line endings, single trailing `\n`).
    pub contents: String,
}

impl fmt::Debug for PlannedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlannedTarget")
            .field("vendor", &self.vendor)
            .field("relative_path", &self.relative_path)
            .field("contents_len", &self.contents.len())
            .finish()
    }
}

/// Planned set of vendor configuration files to verify or apply (`02 §6.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncPlan {
    pub enabled: bool,
    pub targets: Vec<PlannedTarget>,
    pub warnings: Vec<String>,
}

impl Default for SyncPlan {
    fn default() -> Self {
        Self {
            enabled: true,
            targets: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

/// Options controlling how a [`SyncPlan`] is written to disk (`02 §6.3`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SyncApplyOptions {
    pub force: bool,
    pub backup: bool,
    pub prune: bool,
}

impl SyncApplyOptions {
    /// Applies repository-level `[sync]` defaults (`backup_on_force`).
    #[must_use]
    pub const fn with_repo_defaults(self, sync_cfg: &RepoSyncConfig) -> Self {
        Self {
            force: self.force,
            backup: self.backup || (self.force && sync_cfg.backup_on_force),
            prune: self.prune,
        }
    }
}

/// Summary produced by applying a [`SyncPlan`] (`02 §6.3`, `04 §4`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct SyncReport {
    pub enabled: bool,
    pub written: Vec<String>,
    pub unchanged: Vec<String>,
    pub backups: Vec<String>,
    pub pruned: Vec<String>,
    pub obsolete_kept: Vec<String>,
    pub warnings: Vec<String>,
}

/// Change classification for a single target in [`SyncDryRunReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncDiffStatus {
    Create,
    Update,
    Unchanged,
    Prune,
}

/// Unified diff entry for one target during `secondchair sync --dry-run`.
///
/// [`fmt::Debug`] redacts `diff` so repository config contents are not dumped
/// into structured debug logs (while [`Serialize`] intentionally emits the
/// unified diff for `--dry-run --json`, matching `git diff`).
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct SyncTargetDiff {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<VendorConfigKind>,
    pub status: SyncDiffStatus,
    pub diff: String,
}

impl fmt::Debug for SyncTargetDiff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncTargetDiff")
            .field("path", &self.path)
            .field("vendor", &self.vendor)
            .field("status", &self.status)
            .field("diff_len", &self.diff.len())
            .finish()
    }
}

/// Summary produced by `secondchair sync --dry-run` (zero filesystem writes).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct SyncDryRunReport {
    pub enabled: bool,
    pub dry_run: bool,
    pub diffs: Vec<SyncTargetDiff>,
    pub obsolete_kept: Vec<String>,
    pub warnings: Vec<String>,
}

/// Summary produced when `secondchair sync --check` succeeds (clean or disabled).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
pub struct SyncCheckReport {
    pub enabled: bool,
    pub clean: bool,
    pub obsolete_kept: Vec<String>,
    pub warnings: Vec<String>,
}

/// Compiles `repo_cfg` (plus any resolved `local_profiles`) into a deterministic
/// [`SyncPlan`] sorted by `relative_path` without modifying the filesystem
/// (`02 §6.1–§6.2`).
///
/// When `repo_cfg.sync.enabled` is `false`, returns
/// `SyncPlan { enabled: false, targets: vec![], warnings: vec![] }` immediately
/// without inspecting vendor files or failing on post-merge limits.
pub fn plan_sync(
    repo_root: &Path,
    repo_cfg: &RepoConfig,
    local_profiles: &[(&ProviderName, &LocalProfileConfig)],
) -> Result<SyncPlan, SyncError> {
    if !repo_cfg.sync.enabled {
        return Ok(SyncPlan {
            enabled: false,
            targets: Vec::new(),
            warnings: Vec::new(),
        });
    }
    repo_cfg.validate()?;
    let rule_ids = merge::resolve_rule_ids(&repo_cfg.review.rules)?;
    let kinds = collect_vendor_config_kinds(repo_cfg, local_profiles);

    let mut targets = Vec::with_capacity(kinds.len());
    let mut warnings = Vec::new();
    for kind in kinds {
        let emitted = emitters::emit_vendor(kind, repo_root, repo_cfg, &rule_ids)?;
        warnings.extend(emitted.warnings);
        targets.push(PlannedTarget {
            vendor: kind,
            relative_path: kind.relative_path().to_owned(),
            contents: emitted.contents,
        });
    }
    targets.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(SyncPlan {
        enabled: true,
        targets,
        warnings,
    })
}

/// Computes read-only unified diffs for `plan` against `repo_root` and
/// `.secondchair/sync.lock` without writing any file or creating any directory
/// (`02 §6.3`).
pub fn diff_sync(
    repo_root: &Path,
    plan: &SyncPlan,
    sync_cfg: &RepoSyncConfig,
    options: SyncApplyOptions,
) -> Result<SyncDryRunReport, SyncError> {
    if !sync_cfg.enabled || !plan.enabled {
        return Ok(SyncDryRunReport {
            enabled: false,
            dry_run: true,
            warnings: plan.warnings.clone(),
            ..SyncDryRunReport::default()
        });
    }
    let mut report =
        lockfile::diff_targets(repo_root, &plan.targets, options.force, options.prune)?;
    if !plan.warnings.is_empty() {
        let mut combined = plan.warnings.clone();
        combined.extend(report.warnings);
        report.warnings = combined;
    }
    Ok(report)
}

/// Applies `plan` under `repo_root` honoring `sync_cfg.enabled` and
/// `sync_cfg.backup_on_force` (`02 §6.1`, `02 §6.3`).
///
/// When either `sync_cfg.enabled` or `plan.enabled` is `false`, performs zero
/// filesystem I/O and returns a [`SyncReport`] with `enabled = false`.
pub fn apply_sync(
    repo_root: &Path,
    plan: &SyncPlan,
    sync_cfg: &RepoSyncConfig,
    options: SyncApplyOptions,
    clock: &dyn Clock,
) -> Result<SyncReport, SyncError> {
    apply_sync_tracking(repo_root, plan, sync_cfg, options, clock, None)
}

/// Same as [`apply_sync`], optionally appending relative paths of backups and
/// target files persisted to disk into `touched` so callers such as
/// `secondchair init` can report leftovers if a mid-flight persist fails.
pub(crate) fn apply_sync_tracking(
    repo_root: &Path,
    plan: &SyncPlan,
    sync_cfg: &RepoSyncConfig,
    options: SyncApplyOptions,
    clock: &dyn Clock,
    touched: Option<&mut Vec<String>>,
) -> Result<SyncReport, SyncError> {
    if !sync_cfg.enabled || !plan.enabled {
        return Ok(SyncReport {
            enabled: false,
            warnings: plan.warnings.clone(),
            ..SyncReport::default()
        });
    }
    let effective = options.with_repo_defaults(sync_cfg);
    let mut report =
        lockfile::apply_targets_tracking(repo_root, &plan.targets, effective, clock, touched)?;
    if !plan.warnings.is_empty() {
        let mut combined = plan.warnings.clone();
        combined.extend(report.warnings);
        report.warnings = combined;
    }
    Ok(report)
}

/// Checks `plan` read-only against `repo_root` and `.secondchair/sync.lock`.
///
/// When either `sync_cfg.enabled` or `plan.enabled` is `false`, returns a clean
/// disabled [`SyncCheckReport`] without touching disk.
pub fn check_sync(
    repo_root: &Path,
    plan: &SyncPlan,
    sync_cfg: &RepoSyncConfig,
    fail_on_obsolete: bool,
) -> Result<SyncCheckReport, SyncError> {
    if !sync_cfg.enabled || !plan.enabled {
        return Ok(SyncCheckReport {
            enabled: false,
            clean: true,
            obsolete_kept: Vec::new(),
            warnings: Vec::new(),
        });
    }
    let mut report = lockfile::check_targets(repo_root, &plan.targets, fail_on_obsolete)?;
    if !plan.warnings.is_empty() {
        let mut combined = plan.warnings.clone();
        combined.extend(report.warnings);
        report.warnings = combined;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{UserConfig, resolve_local_profiles};

    #[test]
    fn vendor_config_kind_wire_names_paths_and_ordering() {
        let cases = [
            (
                VendorConfigKind::CodeRabbit,
                "coderabbit",
                ".coderabbit.yaml",
            ),
            (
                VendorConfigKind::Greptile,
                "greptile",
                ".greptile/config.json",
            ),
            (VendorConfigKind::Cubic, "cubic", "cubic.yaml"),
            (VendorConfigKind::Sourcery, "sourcery", ".sourcery.yaml"),
            (VendorConfigKind::Claude, "claude", "REVIEW.md"),
        ];
        for (kind, wire, rel_path) in cases {
            assert_eq!(kind.as_str(), wire);
            assert_eq!(kind.to_string(), wire);
            assert_eq!(kind.relative_path(), rel_path);
            assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<VendorConfigKind>(&format!("\"{wire}\"")).unwrap(),
                kind
            );
        }
        assert!(VendorConfigKind::CodeRabbit < VendorConfigKind::Greptile);
        assert!(VendorConfigKind::Greptile < VendorConfigKind::Cubic);
        assert!(VendorConfigKind::Cubic < VendorConfigKind::Sourcery);
        assert!(VendorConfigKind::Sourcery < VendorConfigKind::Claude);
    }

    #[test]
    fn vendor_config_kind_deduplicates_and_respects_claude_mode() {
        let user = UserConfig::from_toml_str(
            r#"
schema_version = 1
default_order = ["cr-local", "claude", "custom-claude", "other-cmd"]

[profiles.cr-local]
kind = "coderabbit-cli"
bucket = "cr"

[profiles.claude]
kind = "command"
bucket = "claude"
argv = ["wrapper-bin"]

[profiles.custom-claude]
kind = "command"
bucket = "claude2"
argv = ["/opt/homebrew/bin/claude", "-p"]

[profiles.other-cmd]
kind = "command"
bucket = "other"
argv = ["my-linter"]
"#,
        )
        .unwrap();

        let repo = RepoConfig::from_toml_str(
            r#"
schema_version = 1

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true

[[providers]]
name = "greptile"
kind = "greptile"
enabled = false

[[providers]]
name = "cubic"
kind = "cubic"
enabled = true
"#,
        )
        .unwrap();

        let resolved = resolve_local_profiles(&user, Some(&repo)).unwrap();
        let kinds = collect_vendor_config_kinds(&repo, &resolved);
        assert_eq!(
            kinds,
            BTreeSet::from([
                VendorConfigKind::CodeRabbit,
                VendorConfigKind::Cubic,
                VendorConfigKind::Claude,
            ])
        );

        // `claude_review_md = "never"` suppresses Claude even with matching local profiles.
        let mut repo_never = repo.clone();
        repo_never.sync.claude_review_md = ClaudeReviewMdMode::Never;
        assert_eq!(
            collect_vendor_config_kinds(&repo_never, &resolved),
            BTreeSet::from([VendorConfigKind::CodeRabbit, VendorConfigKind::Cubic])
        );

        // `claude_review_md = "always"` emits Claude even with zero local profiles.
        let mut repo_always = repo.clone();
        repo_always.sync.claude_review_md = ClaudeReviewMdMode::Always;
        assert_eq!(
            collect_vendor_config_kinds(&repo_always, &[]),
            BTreeSet::from([
                VendorConfigKind::CodeRabbit,
                VendorConfigKind::Cubic,
                VendorConfigKind::Claude,
            ])
        );

        // `claude_review_md = "auto"` with zero local profiles omits Claude.
        assert_eq!(
            collect_vendor_config_kinds(&repo, &[]),
            BTreeSet::from([VendorConfigKind::CodeRabbit, VendorConfigKind::Cubic])
        );
    }

    #[test]
    fn claude_profile_detection_handles_ids_and_cross_platform_basenames() {
        for (id, argv0, expected) in [
            ("claude", "anything", true),
            ("claude-personal", "anything", true),
            ("claude_work", "anything", true),
            ("claudette", "my-tool", false),
            ("my-claude", "my-tool", false),
            ("reviewer", "claude", true),
            ("reviewer", "/usr/local/bin/claude", true),
            ("reviewer", r"C:\Users\dev\claude.exe", true),
            ("reviewer", r"C:\Tools\CLAUDE.EXE", true),
            ("reviewer", "/opt/bin/claude-code", true),
            ("reviewer", "claude-wrapper", false),
            ("reviewer", "codex", false),
        ] {
            let name = ProviderName::try_from(id).unwrap();
            let argv = vec![argv0.to_owned()];
            assert_eq!(
                is_claude_command_profile(&name, &argv),
                expected,
                "id={id:?}, argv0={argv0:?}"
            );
        }
    }
}
