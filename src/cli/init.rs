//! `secondchair init` starter config and GitHub Actions workflow generator (`04 §4–§5`).
//!
//! Writes `.secondchair.toml` and (unless `--no-workflow`)
//! `.github/workflows/secondchair.yml` under the repository root, or—when
//! `--config <path>` is supplied—preserves the selected validated repository
//! config and renders `.github/workflows/secondchair.yml` from it:
//! - Refuses to overwrite existing targets unless `--force` is passed (exit `3`)
//!   **before** writing any file or creating `.github/workflows`.
//! - Refuses symlinked targets and symlinked `.github` / `.github/workflows`
//!   parent directories (exit `3`), recording Unix `(dev, ino)` identities and
//!   verifying canonical containment under `repo_root` before staging and
//!   immediately before persisting. *(Because `Cargo.toml` forbids adding
//!   `rustix/fs` dirfd primitives in Slice 1B.5, pure-`std` checks narrow but
//!   cannot eliminate a concurrent kernel pathname race between the final check
//!   and `rename`.)*
//! - Stages, sets Unix mode `0o644` (propagating errors), and calls `sync_all()`
//!   on all output temp files **before** replacing either destination. When
//!   replacing both files with `--force`, keeps a synced temp backup of the
//!   previous `.secondchair.toml` so a second-persist failure restores it on
//!   best effort (or removes a newly created `.secondchair.toml` when `!force`).
//! - Renders `state.variable_name`, bot `login`/`app.slug` allowlists, and
//!   provider API-key secret `env:` mappings directly from the validated
//!   [`RepoConfig`].
//! - Runs `plan_sync` + `apply_sync` when `config.sync.enabled` is `true`
//!   (pre-flighting every target before touching `.secondchair.toml` or
//!   `.github/workflows/secondchair.yml`, staging vendor targets and
//!   `.secondchair/sync.lock` before replacing any file, forwarding `--force`,
//!   honoring `sync.backup_on_force`, and rolling back `.secondchair.toml` and
//!   `.github/workflows/secondchair.yml` on sync failure — surfacing
//!   `InitPartialFailure` with leftover paths if a mid-flight persist fails
//!   after a vendor file or backup was already written).
//! - Runs the read-only native auto-review detector (`src/config/detect.rs`)
//!   after `sync` and surfaces any remaining findings as deduplicated warnings.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use clap::Args;
use tempfile::NamedTempFile;

use crate::cli::output::{InitMode, InitReport};
use crate::cli::workflow::{
    DEFAULT_ACTION_TAG_COMMENT, DEFAULT_CHECKOUT_ACTION, DEFAULT_CHECKOUT_REF,
    DEFAULT_CHECKOUT_TAG_COMMENT, DEFAULT_WORKFLOW_CRON, ManagedWorkflowState,
    WORKFLOW_TEMPLATE_HEADER, WORKFLOW_TEMPLATE_VERSION, WorkflowLintSeverity, WorkflowTriggerMode,
    is_commit_sha, lint_messages, lint_workflow_and_config, resolve_preserved_action_uses,
    resolve_preserved_checkout_uses, scan_workflow, validate_managed_workflow,
};
use crate::cli::{CliError, load_optional_user_config};
use crate::clock::{Clock, SystemClock};
use crate::compiler::emitters::unified_diff;
use crate::compiler::lockfile::{SYNC_LOCK_RELATIVE_PATH, preflight_apply_targets};
use crate::compiler::{SyncApplyOptions, SyncPlan, apply_sync_tracking, plan_sync};
use crate::config::detect::{detect_native_auto_review_for_config, warning_messages};
use crate::config::{REPO_CONFIG_FILENAME, RepoConfig, RepoProviderConfig, resolve_local_profiles};
use crate::env::EnvLookup;
use crate::error::{ConfigError, ValidationError};
use crate::fs_guard::{self, CreatedDirsGuard, FsGuardError, TrackedDir};
#[cfg(unix)]
use crate::fs_guard::{FileId, file_id};
use crate::types::RepoSlug;

/// Relative path to the generated GitHub Actions workflow.
pub const WORKFLOW_RELATIVE_PATH: &str = ".github/workflows/secondchair.yml";

/// Upper bound on an existing file snapshotted for `--force` rollback (1 MiB).
const MAX_INIT_SNAPSHOT_BYTES: u64 = 1024 * 1024;

/// Default GitHub repository referenced in generated `.github/workflows/secondchair.yml`.
pub const DEFAULT_ACTION_REPO: &str = "eshaffer321/secondchair";

/// Default Git tag referenced in generated `.github/workflows/secondchair.yml`,
/// coupled to the CLI crate version so generated workflows stay reproducible offline.
pub const DEFAULT_ACTION_REF: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// Warning reminding operators to pin action references to full commit SHAs.
#[must_use]
pub fn workflow_pin_warning(action_repo: &str, action_ref: &str) -> String {
    workflow_pin_warning_for_pins(DEFAULT_CHECKOUT_REF, action_repo, action_ref)
        .expect("default checkout tag always produces a pin warning")
}

/// Optional warning reminding operators to pin any unpinned `uses:` tag
/// references (`actions/checkout` and/or `secondchair`) to full commit SHAs.
/// Returns `None` when both references are already pinned to full commit SHAs.
#[must_use]
pub fn workflow_pin_warning_for_pins(
    checkout_ref: &str,
    action_repo: &str,
    action_ref: &str,
) -> Option<String> {
    let checkout_pinned = is_commit_sha(checkout_ref);
    let action_pinned = is_commit_sha(action_ref);
    match (checkout_pinned, action_pinned) {
        (true, true) => None,
        (false, true) => Some(format!(
            "replace `{DEFAULT_CHECKOUT_ACTION}@{checkout_ref}` in `{WORKFLOW_RELATIVE_PATH}` with a full commit SHA before enabling in production"
        )),
        (true, false) => Some(format!(
            "replace `{action_repo}@{action_ref}` in `{WORKFLOW_RELATIVE_PATH}` with a full commit SHA before enabling in production"
        )),
        (false, false) => Some(format!(
            "replace `{action_repo}@{action_ref}` and `{DEFAULT_CHECKOUT_ACTION}@{checkout_ref}` in `{WORKFLOW_RELATIVE_PATH}` with full commit SHAs before enabling in production"
        )),
    }
}

/// Arguments for `secondchair init`.
#[derive(Debug, Default, Args)]
pub struct InitArgs {
    /// Overwrite existing `.secondchair.toml` and workflow files.
    #[arg(long, conflicts_with_all = ["upgrade_workflow", "check_workflow"])]
    pub force: bool,

    /// Write `.secondchair.toml` only; skip `.github/workflows/secondchair.yml`.
    #[arg(long, conflicts_with_all = ["upgrade_workflow", "check_workflow"])]
    pub no_workflow: bool,

    /// Non-destructively upgrade `.github/workflows/secondchair.yml` from `.secondchair.toml`,
    /// preserving full-SHA `uses:` pins and trigger mode (`pull_request` vs `pull_request_target`)
    /// and backing up the previous workflow to `.bak.<unix>`.
    #[arg(long, conflicts_with_all = ["check_workflow", "no_workflow", "force"])]
    pub upgrade_workflow: bool,

    /// Read-only check verifying `.github/workflows/secondchair.yml` matches the current template
    /// and `.secondchair.toml` (exits `4` on drift, `3` on symlink, unsafe fork checkout, or
    /// unmanaged edits).
    #[arg(long, conflicts_with_all = ["upgrade_workflow", "no_workflow", "force", "dry_run"])]
    pub check_workflow: bool,

    /// With `--upgrade-workflow`, emit a unified diff of planned workflow changes without writing
    /// files or creating directories.
    #[arg(long, requires = "upgrade_workflow", conflicts_with = "check_workflow")]
    pub dry_run: bool,

    /// GitHub repository (`owner/repo`) referenced by `uses:` in the generated workflow.
    #[arg(long, value_name = "OWNER/REPO")]
    pub action_repo: Option<String>,

    /// Git tag (`vX.Y.Z` with optional prerelease) or full commit SHA (40/64 hex chars)
    /// referenced by `uses:` in the generated workflow (defaults to `v<cli-version>`).
    #[arg(long, value_name = "REF")]
    pub action_ref: Option<String>,
}

/// Matches `action.yml`'s `sha_re` and `tag_re` contracts so `init` never emits
/// a ref that `action.yml` refuses at runtime.
fn is_valid_action_ref(raw: &str) -> bool {
    if is_commit_sha(raw) {
        return true;
    }
    let Some(rest) = raw.strip_prefix('v') else {
        return false;
    };
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    let mut parts = core.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some()
        || [major, minor, patch]
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    match pre {
        None => true,
        Some(prerelease) => prerelease.split('.').all(|ident| {
            !ident.is_empty()
                && ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }),
    }
}

fn validate_optional_action_overrides(
    args: &InitArgs,
) -> Result<(Option<String>, Option<String>), ValidationError> {
    let repo = match args.action_repo.as_deref() {
        Some(raw) => Some(
            RepoSlug::try_from(raw)
                .map_err(|_| ValidationError::InvalidActionRepo)?
                .to_string(),
        ),
        None => None,
    };
    let ref_name = match args.action_ref.as_deref() {
        Some(raw) if is_valid_action_ref(raw) => Some(raw.to_owned()),
        Some(_) => return Err(ValidationError::InvalidActionRef),
        None => None,
    };
    Ok((repo, ref_name))
}

fn resolve_action_target(args: &InitArgs) -> Result<(String, String), ValidationError> {
    let (repo, ref_name) = validate_optional_action_overrides(args)?;
    Ok((
        repo.unwrap_or_else(|| DEFAULT_ACTION_REPO.to_owned()),
        ref_name.unwrap_or_else(|| DEFAULT_ACTION_REF.to_owned()),
    ))
}

/// Starter v0.1 `.secondchair.toml` template matching `docs/design/02-config-and-compiler.md` §3.
///
/// `[local]` is commented out by default so `secondchair run` continues to fall
/// back to the developer's `default_order` until explicitly customized.
#[must_use]
pub fn render_starter_repo_config() -> &'static str {
    r#"schema_version = 1

# Optional: select a repo-specific subset/order of profile IDs defined in your
# trusted user config (~/.config/secondchair/config.toml).
# [local]
# profiles = ["coderabbit-cli", "claude"]

[state]
variable_name = "SECONDCHAIR_STATE"
max_bytes = 44000
reserve_headroom_bytes = 2048
ledger_ttl_days = 30
max_ledger_entries = 200

[routing]
sticky_pr_provider = true
timeout_seconds = 300
hard_timeout_seconds = 900
timeout_breaker_threshold = 3
timeout_cooldown_minutes = 30
comment_marker_idempotency = true
trusted_marker_authors = []
post_exhausted_comment = false
github_api_base_url = "https://api.github.com"
github_api_version = "2026-03-10"
max_github_pages = 5

[triggers.dispatch]
on_open = true
on_synchronize = true
on_reopened = false
on_ready_for_review = true
drafts = false
forks = false
ignore_authors = ["dependabot[bot]", "renovate[bot]"]
ignore_labels = ["secondchair-ignore", "no-ai-review"]
include_base_branches = []
ignore_base_branches = []

# Ordered PR providers (index 0 = highest priority).
# v0.1 ships one trigger mode per vendor: CodeRabbit = comment, Greptile = REST API.

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true
breaker_scope = "provider+author"
cooldown_minutes_fallback = 60
# check_name = "CodeRabbit"

[[providers]]
name = "greptile"
kind = "greptile"
enabled = true
api_base_url = "https://api.greptile.com"
api_key_env = "GREPTILE_API_KEY"
post_comments = true
tier = "base"
monthly_cap = 50
credits_per_dispatch = 1
reset_day = 1
cooldown_minutes_fallback = 60
"#
}

/// Renders `.github/workflows/secondchair.yml` (`04 §5`) dynamically from
/// `config` (enabled providers' bot logins, app slugs, secret env mappings,
/// and `state.variable_name`).
///
/// Contains zero `${{ ... }}` expressions inside `run:` blocks (in fact, zero
/// `run:` blocks).
#[must_use]
pub fn render_workflow(config: &RepoConfig) -> String {
    render_workflow_with_action(config, DEFAULT_ACTION_REPO, DEFAULT_ACTION_REF)
}

/// Rendering options for [`render_workflow_with_options`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowRenderOptions<'a> {
    pub action_repo: &'a str,
    pub action_ref: &'a str,
    pub action_comment: Option<&'a str>,
    pub checkout_ref: &'a str,
    pub checkout_comment: Option<&'a str>,
    pub trigger_mode: WorkflowTriggerMode,
}

/// Renders `.github/workflows/secondchair.yml` targeting an explicit
/// `action_repo@action_ref` (validated by callers before writing).
#[must_use]
pub fn render_workflow_with_action(
    config: &RepoConfig,
    action_repo: &str,
    action_ref: &str,
) -> String {
    render_workflow_with_options(
        config,
        &WorkflowRenderOptions {
            action_repo,
            action_ref,
            action_comment: None,
            checkout_ref: DEFAULT_CHECKOUT_REF,
            checkout_comment: None,
            trigger_mode: WorkflowTriggerMode::PullRequest,
        },
    )
}

/// Renders `.github/workflows/secondchair.yml` (template v2) with explicit
/// trigger mode and action/checkout pin preservation options.
#[must_use]
pub fn render_workflow_with_options(
    config: &RepoConfig,
    opts: &WorkflowRenderOptions<'_>,
) -> String {
    let var_name = &config.state.variable_name;

    let mut bot_logins = BTreeSet::new();
    let mut app_slugs = BTreeSet::new();
    let mut secret_envs = BTreeSet::new();
    for provider in &config.providers {
        if !provider.enabled() {
            continue;
        }
        bot_logins.insert(provider.bot_login().to_owned());
        if let Some(app_slug) = provider.app_slug() {
            app_slugs.insert(app_slug.to_owned());
        }
        if let RepoProviderConfig::Greptile(g) = provider {
            secret_envs.insert(g.api_key_env.clone());
        }
    }

    let bot_logins_json = actions_single_quoted_json(&bot_logins);
    let app_slugs_json = actions_single_quoted_json(&app_slugs);

    let env_section = if secret_envs.is_empty() {
        String::new()
    } else {
        let mut section = String::from("        env:\n");
        for key in &secret_envs {
            section.push_str(&format!("          {key}: ${{{{ secrets.{key} }}}}\n"));
        }
        section
    };

    let (pr_trigger_block, pr_if_prefix, pr_review_guard) = match opts.trigger_mode {
        WorkflowTriggerMode::PullRequest => (
            r#"  # Default: `pull_request` works on private and public repos (GitHub blocked
  # `pull_request_target` by default on public repos effective Dec 2, 2026).
  # Assumes trusted repository writers (a same-repo writer can edit this file on a branch).
  # To route EXTERNAL FORK PRs on a public repo: switch to `pull_request_target:`,
  # add a GitHub Actions event policy allowing it, set `triggers.dispatch.forks = true`,
  # and remove both same-repo guards below (NEVER check out PR head!).
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]"#,
            r#"      (github.event_name == 'pull_request' &&
        github.event.pull_request.head.repo.full_name == github.repository &&
        github.actor != 'dependabot[bot]') ||
      github.event_name == 'pull_request_target' ||"#,
            "        github.event.pull_request.head.repo.full_name == github.repository &&\n",
        ),
        WorkflowTriggerMode::PullRequestTarget => (
            r#"  # Configured for `pull_request_target` to route external fork PRs (requires a GitHub
  # Actions event policy on public repos and `triggers.dispatch.forks = true`).
  # NEVER check out PR head (`head.sha` / `head.ref`) in `actions/checkout`!
  pull_request_target:
    types: [opened, synchronize, reopened, ready_for_review]"#,
            r#"      (github.event_name == 'pull_request_target' &&
        github.actor != 'dependabot[bot]') ||"#,
            "",
        ),
    };

    let checkout_uses_line = format_uses_line(
        DEFAULT_CHECKOUT_ACTION,
        opts.checkout_ref,
        opts.checkout_comment,
        DEFAULT_CHECKOUT_TAG_COMMENT,
    );
    let action_uses_line = format_uses_line(
        opts.action_repo,
        opts.action_ref,
        opts.action_comment,
        DEFAULT_ACTION_TAG_COMMENT,
    );

    format!(
        r#"{WORKFLOW_TEMPLATE_HEADER}
name: secondchair

on:
{pr_trigger_block}
  issue_comment:
    types: [created, edited]
  pull_request_review:
    types: [submitted]
  check_run:
    types: [completed]
  schedule:
    # Auto-disabled after 60 days of inactivity on public repos; off-minute schedule
    # avoids top-of-quarter-hour contention, though GitHub `schedule` offers no hard SLA.
    - cron: "{DEFAULT_WORKFLOW_CRON}"
  workflow_dispatch:
    inputs:
      mode:
        type: choice
        options: [reconcile-all, dispatch, status, reset]
        default: reconcile-all
      pr:
        type: string
        required: false
      provider:
        type: string
        required: false
      clear_pending:
        type: boolean
        default: false

# Built-in GITHUB_TOKEN performs ALL reads (including Checks API, which fine-grained PATs cannot call).
permissions:
  contents: read
  checks: read
  statuses: read
  pull-requests: read
  issues: read

jobs:
  route:
    runs-on: ubuntu-latest
    # `vars.{var_name}` (rendered from `state.variable_name`) is used strictly as a
    # billing skip-gate on idle `schedule` ticks and `issue_comment` edits. Note: GitHub
    # omits variables from `vars` if combined org+repo variables exceed 256 KB; run
    # `workflow_dispatch` if needed.
    if: >-
{pr_if_prefix}
      (github.event_name == 'issue_comment' &&
        github.event.issue.pull_request != null &&
        github.event.comment.user.type == 'Bot' &&
        contains(fromJSON({bot_logins_json}), github.event.comment.user.login) &&
        (github.event.action == 'created' ||
          (github.event.action == 'edited' &&
            github.event.sender.type == 'Bot' &&
            github.event.sender.login == github.event.comment.user.login &&
            vars.{var_name} != '' &&
            !contains(vars.{var_name}, '"pending_dispatches":{{}}')))) ||
      (github.event_name == 'pull_request_review' &&
{pr_review_guard}        github.event.review.user.type == 'Bot' &&
        contains(fromJSON({bot_logins_json}), github.event.review.user.login)) ||
      (github.event_name == 'check_run' &&
        contains(fromJSON({app_slugs_json}), github.event.check_run.app.slug)) ||
      (github.event_name == 'schedule' &&
        vars.{var_name} != '' &&
        !contains(vars.{var_name}, '"pending_dispatches":{{}}')) ||
      github.event_name == 'workflow_dispatch'

    concurrency:
      group: secondchair-state-${{{{ github.repository }}}}
      cancel-in-progress: false
      queue: max

    steps:
      - uses: {checkout_uses_line}
        with:
          ref: ${{{{ github.event.repository.default_branch }}}}
          sparse-checkout: .secondchair.toml
          sparse-checkout-cone-mode: false
          persist-credentials: false

      - uses: {action_uses_line}
        with:
          github-read-token: ${{{{ github.token }}}}
          github-write-token: ${{{{ secrets.SECONDCHAIR_GITHUB_TOKEN }}}}
          event-name: ${{{{ github.event_name }}}}
          event-action: ${{{{ github.event.action }}}}
          pr-number: ${{{{ github.event.pull_request.number || github.event.issue.number || github.event.check_run.pull_requests[0].number || inputs.pr }}}}
          commit-sha: ${{{{ github.event.check_run.head_sha || github.event.sha }}}}
          dispatch-mode: ${{{{ inputs.mode }}}}
          reset-provider: ${{{{ inputs.provider }}}}
          reset-clear-pending: ${{{{ inputs.clear_pending }}}}
{env_section}"#
    )
}

fn is_safe_inline_comment(comment: &str) -> bool {
    let trimmed = comment.trim();
    !trimmed.is_empty()
        && !trimmed
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

fn format_uses_line(
    target: &str,
    git_ref: &str,
    preserved_comment: Option<&str>,
    default_tag_comment: &str,
) -> String {
    if is_commit_sha(git_ref) {
        match preserved_comment.map(str::trim) {
            Some(comment) if is_safe_inline_comment(comment) => {
                format!("{target}@{git_ref} # {comment}")
            }
            _ => format!("{target}@{git_ref}"),
        }
    } else {
        format!("{target}@{git_ref} # {default_tag_comment}")
    }
}

/// Encodes a deterministic set of strings as a single-quoted GitHub Actions
/// expression literal wrapping JSON (`'["..."]'`), escaping embedded single
/// quotes per Actions expression syntax (`''`).
fn actions_single_quoted_json(items: &BTreeSet<String>) -> String {
    let json = serde_json::to_string(items).expect("BTreeSet<String> JSON serialization succeeds");
    format!("'{}'", json.replace('\'', "''"))
}

enum CreatedTarget {
    None,
    #[cfg(unix)]
    Tracked(FileId),
    Untracked,
}

/// Runs `secondchair init` inside `repo_root` using the starter `.secondchair.toml`.
pub fn run_init(repo_root: &Path, args: &InitArgs) -> Result<(InitReport, Vec<String>), CliError> {
    run_init_with_config(repo_root, None, args)
}

/// Runs `secondchair init` inside `repo_root`, optionally rendering the
/// workflow strictly from an existing validated `explicit_config` (without
/// overwriting that config file).
///
/// When `config.sync.enabled` is `true`, plans and applies compiled vendor
/// configs (forwarding `args.force` only, with `backup` governed by
/// `sync.backup_on_force` and `prune = false`) after pre-flighting every target
/// before touching disk.
pub fn run_init_with_config(
    repo_root: &Path,
    explicit_config: Option<&Path>,
    args: &InitArgs,
) -> Result<(InitReport, Vec<String>), CliError> {
    run_init_with_context(repo_root, explicit_config, None, args, &SystemClock)
}

/// Runs `secondchair init` with optional lazy trusted user-config loading (only
/// read after repo-config pre-flight when `config.sync.enabled` is `true` or an
/// explicit `--user-config` path was passed) and an injected [`Clock`] (used
/// for `backup_on_force` timestamps).
pub(crate) fn run_init_with_context(
    repo_root: &Path,
    explicit_config: Option<&Path>,
    user_cfg_source: Option<(Option<&Path>, &dyn EnvLookup)>,
    args: &InitArgs,
    clock: &dyn Clock,
) -> Result<(InitReport, Vec<String>), CliError> {
    run_init_inner(
        repo_root,
        explicit_config,
        user_cfg_source,
        args,
        clock,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    )
}

#[cfg_attr(test, allow(clippy::too_many_arguments))]
fn run_init_inner(
    repo_root: &Path,
    explicit_config: Option<&Path>,
    user_cfg_source: Option<(Option<&Path>, &dyn EnvLookup)>,
    args: &InitArgs,
    clock: &dyn Clock,
    #[cfg(test)] after_preflight_hook: Option<&dyn Fn()>,
    #[cfg(test)] before_workflow_persist_hook: Option<&dyn Fn()>,
    #[cfg(test)] before_sync_hook: Option<&dyn Fn()>,
) -> Result<(InitReport, Vec<String>), CliError> {
    if args.upgrade_workflow || args.check_workflow {
        return run_workflow_lifecycle(
            repo_root,
            explicit_config,
            args,
            clock,
            #[cfg(test)]
            after_preflight_hook,
            #[cfg(test)]
            before_workflow_persist_hook,
        );
    }
    if explicit_config.is_some() && args.no_workflow {
        return Err(ValidationError::InitConfigWithNoWorkflow.into());
    }
    let (action_repo, action_ref) = resolve_action_target(args)?;

    let canonical_root = fs::canonicalize(repo_root).map_err(|source| CliError::InitIo {
        path: repo_root.to_path_buf(),
        source,
    })?;
    let default_config_path = repo_root.join(REPO_CONFIG_FILENAME);
    let github_dir = repo_root.join(".github");
    let workflows_dir = github_dir.join("workflows");
    let workflow_path = workflows_dir.join("secondchair.yml");
    let expected_canonical_workflow = canonical_root
        .join(".github")
        .join("workflows")
        .join("secondchair.yml");

    // Pre-flight check every target path and parent directory before creating
    // any directory or writing any file.
    let (config, config_path, starter_toml, config_existed) = match explicit_config {
        Some(path) => {
            let loaded = RepoConfig::load(path).map_err(|err| match err {
                ConfigError::SymlinkRefused { path } => CliError::SymlinkRefused { path },
                other => CliError::Config(other),
            })?;
            if !args.no_workflow
                && explicit_config_matches_workflow(
                    path,
                    &workflow_path,
                    &expected_canonical_workflow,
                )
            {
                return Err(ValidationError::InitConfigConflictsWithWorkflow.into());
            }
            (loaded, path.to_path_buf(), None, false)
        }
        None => {
            let existed = preflight_target_file(&default_config_path, args.force)?;
            let starter = render_starter_repo_config();
            let parsed = RepoConfig::from_toml_str(starter)?;
            (parsed, default_config_path.clone(), Some(starter), existed)
        }
    };

    // Load optional trusted `UserConfig` only after flag/repo-config pre-flight
    // and only when `sync.enabled` is `true` or `--user-config` was explicitly
    // provided (matching `execute_sync`).
    let user_cfg = match user_cfg_source {
        Some((explicit_user, env)) if config.sync.enabled || explicit_user.is_some() => {
            load_optional_user_config(explicit_user, env)?
        }
        _ => None,
    };

    // Plan and pre-flight compiled vendor configs before creating any
    // directory or writing `.secondchair.toml` / workflow files.
    let sync_stage = if config.sync.enabled {
        let local_profiles = match user_cfg.as_ref() {
            Some(user) => resolve_local_profiles(user, Some(&config))?,
            None => Vec::new(),
        };
        let plan = plan_sync(repo_root, &config, &local_profiles)?;
        if let Some(explicit) = explicit_config {
            check_config_not_sync_target(explicit, repo_root, &canonical_root, &plan)?;
        }
        let sync_opts = SyncApplyOptions {
            force: args.force,
            backup: false,
            prune: false,
        };
        let preflight = preflight_apply_targets(
            repo_root,
            &plan.targets,
            sync_opts.with_repo_defaults(&config.sync),
        )?;
        Some((plan, sync_opts, preflight))
    } else {
        None
    };

    let mut tracked_dirs: Vec<TrackedDir> = Vec::new();
    let mut workflow_existed = false;
    if !args.no_workflow {
        let gh_tracked =
            fs_guard::preflight_dir(&github_dir, &canonical_root.join(".github"), false)
                .map_err(map_preflight_dir_error)?;
        let wf_tracked = fs_guard::preflight_dir(
            &workflows_dir,
            &canonical_root.join(".github").join("workflows"),
            false,
        )
        .map_err(map_preflight_dir_error)?;
        workflow_existed = preflight_target_file(&workflow_path, args.force)?;
        if let Some(tracked) = gh_tracked {
            tracked_dirs.push(tracked);
        }
        if let Some(tracked) = wf_tracked {
            tracked_dirs.push(tracked);
        }
    }

    #[cfg(test)]
    if let Some(hook) = after_preflight_hook {
        hook();
    }

    let workflow_yaml = (!args.no_workflow)
        .then(|| render_workflow_with_action(&config, &action_repo, &action_ref));
    let mut files_written = Vec::with_capacity(2);
    // Declared BEFORE staged temp files so Rust drops all staged files inside
    // `.github/workflows` before `CreatedDirsGuard::drop` removes empty dirs.
    let mut dir_guard = CreatedDirsGuard::new();

    // Ensure workflow directories exist and record their identities before staging.
    if workflow_yaml.is_some() {
        for (dir_path, rel) in [
            (&github_dir, Path::new(".github")),
            (&workflows_dir, Path::new(".github/workflows")),
        ] {
            let expected_canonical = canonical_root.join(rel);
            if let Some(existing) = tracked_dirs.iter().find(|d| d.path == *dir_path) {
                fs_guard::verify_tracked_dir(existing).map_err(map_verify_dir_error)?;
            } else {
                let (tracked, created) = ensure_dir_no_symlink(dir_path, &expected_canonical)?;
                if created {
                    dir_guard.push(dir_path.clone());
                }
                tracked_dirs.push(tracked);
            }
        }
    }

    // Stage, chmod 0o644, and sync all outputs BEFORE replacing any destination.
    let staged_config = match starter_toml {
        Some(text) => Some(
            fs_guard::stage_temp_file(&default_config_path, text.as_bytes(), 0o644).map_err(
                |source| CliError::InitIo {
                    path: default_config_path.clone(),
                    source,
                },
            )?,
        ),
        None => None,
    };

    let staged_workflow = match workflow_yaml {
        Some(ref yaml) => {
            for dir in &tracked_dirs {
                fs_guard::verify_tracked_dir(dir).map_err(map_verify_dir_error)?;
            }
            Some(
                fs_guard::stage_temp_file(&workflow_path, yaml.as_bytes(), 0o644).map_err(
                    |source| CliError::InitIo {
                        path: workflow_path.clone(),
                        source,
                    },
                )?,
            )
        }
        None => None,
    };

    // Snapshot previous `.secondchair.toml` (and workflow when `sync` will also
    // run) when overwriting under `--force` so a later persist failure can roll
    // them back.
    let backup_config = if staged_config.is_some()
        && config_existed
        && (staged_workflow.is_some() || sync_stage.is_some())
    {
        Some(snapshot_existing_file(&default_config_path)?)
    } else {
        None
    };
    let backup_workflow = if staged_workflow.is_some() && workflow_existed && sync_stage.is_some() {
        for dir in &tracked_dirs {
            fs_guard::verify_tracked_dir(dir).map_err(map_verify_dir_error)?;
        }
        Some(snapshot_existing_file(&workflow_path)?)
    } else {
        None
    };

    // Persist `.secondchair.toml` (when generated).
    let mut created_config = CreatedTarget::None;
    if let Some(tmp) = staged_config {
        let persisted = persist_staged(&default_config_path, tmp, args.force, &[])?;
        if !config_existed {
            created_config = persisted;
        }
        files_written.push(REPO_CONFIG_FILENAME.to_owned());
    }

    // Persist `.github/workflows/secondchair.yml` (rolling back config on failure).
    let mut created_workflow = CreatedTarget::None;
    if let Some(tmp) = staged_workflow {
        #[cfg(test)]
        if let Some(hook) = before_workflow_persist_hook {
            hook();
        }
        let persisted = match persist_staged(&workflow_path, tmp, args.force, &tracked_dirs) {
            Ok(target) => target,
            Err(err) => {
                if let Err(rb) =
                    rollback_init_file(&default_config_path, backup_config, created_config, &[])
                {
                    return Err(rb.into_cli_error("persist workflow", err.to_string()));
                }
                return Err(err);
            }
        };
        if !workflow_existed {
            created_workflow = persisted;
        }
        files_written.push(WORKFLOW_RELATIVE_PATH.to_owned());
    }

    let mut sync_overwrote = false;
    let mut sync_warnings = Vec::new();
    let sync_report = if let Some((plan, sync_opts, preflight)) = sync_stage {
        #[cfg(test)]
        if let Some(hook) = before_sync_hook {
            hook();
        }
        let mut touched = Vec::new();
        match apply_sync_tracking(
            repo_root,
            &plan,
            &config.sync,
            sync_opts,
            clock,
            Some(&mut touched),
        ) {
            Ok(report) => {
                for path in &report.written {
                    if preflight.existing_targets.contains(path) {
                        sync_overwrote = true;
                    }
                    files_written.push(path.clone());
                }
                if preflight.lockfile_would_change {
                    files_written.push(SYNC_LOCK_RELATIVE_PATH.to_owned());
                }
                sync_warnings.clone_from(&report.warnings);
                Some(report)
            }
            Err(sync_err) => {
                let wf_rb = rollback_init_file(
                    &workflow_path,
                    backup_workflow,
                    created_workflow,
                    &tracked_dirs,
                );
                let cfg_rb =
                    rollback_init_file(&default_config_path, backup_config, created_config, &[]);
                let sync_partial = touched.first().map(|first| RollbackFailure::Partial {
                    path: repo_root.join(first),
                    detail: Some(format!(
                        "sync already wrote {} before failing; `{SYNC_LOCK_RELATIVE_PATH}` was not updated — review and re-run `secondchair init --force`",
                        touched.join(", ")
                    )),
                });
                return Err(combine_rollback_errors(
                    "sync vendor configs",
                    CliError::Sync(sync_err),
                    [wf_rb.err(), cfg_rb.err(), sync_partial]
                        .into_iter()
                        .flatten(),
                ));
            }
        }
    } else {
        None
    };

    dir_guard.commit();

    // Run native auto-review detection after `sync` so warnings reflect only
    // settings that remain active (e.g. `sync.enabled = false`, explicit
    // `triggers.vendor_native.auto_review = true`, or legacy `greptile.json`).
    let findings = detect_native_auto_review_for_config(repo_root, Some(&config));
    let workflow_lint = match workflow_yaml.as_deref() {
        Some(yaml) => scan_workflow(yaml)
            .map(|scanned| lint_workflow_and_config(&scanned, &config))
            .unwrap_or_default(),
        None => Vec::new(),
    };
    let mut seen_warnings = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut push_unique = |msg: String| {
        if seen_warnings.insert(msg.clone()) {
            warnings.push(msg);
        }
    };
    for msg in sync_warnings {
        push_unique(msg);
    }
    for msg in warning_messages(&findings) {
        push_unique(msg);
    }
    for msg in lint_messages(&workflow_lint) {
        push_unique(msg);
    }
    if !args.no_workflow {
        if let Some(pin_warning) =
            workflow_pin_warning_for_pins(DEFAULT_CHECKOUT_REF, &action_repo, &action_ref)
        {
            push_unique(pin_warning);
        }
        if let Some(explicit) = explicit_config
            && fs::canonicalize(explicit).ok().as_ref()
                != Some(&canonical_root.join(REPO_CONFIG_FILENAME))
        {
            push_unique(
                "custom `--config` path differs from `.secondchair.toml`; update `sparse-checkout` in `.github/workflows/secondchair.yml` if needed"
                    .to_owned(),
            );
        }
    }

    let enabled_providers = config
        .providers
        .iter()
        .filter(|p| p.enabled())
        .map(|p| p.name().clone())
        .collect();

    let report = InitReport {
        repo_root: repo_root.display().to_string(),
        config_path: config_path.display().to_string(),
        workflow_path: (!args.no_workflow).then(|| workflow_path.display().to_string()),
        files_written,
        overwrote: config_existed || workflow_existed || sync_overwrote,
        state_variable_name: config.state.variable_name,
        enabled_providers,
        findings,
        sync: sync_report,
        mode: Some(InitMode::Init),
        dry_run: None,
        workflow_template_version: (!args.no_workflow).then_some(WORKFLOW_TEMPLATE_VERSION),
        workflow_trigger_mode: (!args.no_workflow).then_some(WorkflowTriggerMode::PullRequest),
        workflow_backup: None,
        workflow_diff: None,
        workflow_lint,
    };
    Ok((report, warnings))
}

#[cfg_attr(test, allow(clippy::too_many_arguments))]
fn run_workflow_lifecycle(
    repo_root: &Path,
    explicit_config: Option<&Path>,
    args: &InitArgs,
    clock: &dyn Clock,
    #[cfg(test)] after_preflight_hook: Option<&dyn Fn()>,
    #[cfg(test)] before_workflow_persist_hook: Option<&dyn Fn()>,
) -> Result<(InitReport, Vec<String>), CliError> {
    let (cli_action_repo, cli_action_ref) = validate_optional_action_overrides(args)?;

    let canonical_root = fs::canonicalize(repo_root).map_err(|source| CliError::InitIo {
        path: repo_root.to_path_buf(),
        source,
    })?;
    let default_config_path = repo_root.join(REPO_CONFIG_FILENAME);
    let config_path = explicit_config.unwrap_or(&default_config_path);
    let github_dir = repo_root.join(".github");
    let workflows_dir = github_dir.join("workflows");
    let workflow_path = workflows_dir.join("secondchair.yml");
    let expected_canonical_workflow = canonical_root
        .join(".github")
        .join("workflows")
        .join("secondchair.yml");

    // Pre-flight `.github`, `.github/workflows`, and `.github/workflows/secondchair.yml`
    // symlink status BEFORE checking config/workflow path equivalence so a symlinked
    // workflow pointing to `.secondchair.toml` always exits 3 (`SymlinkRefused`), not 2.
    let mut tracked_dirs: Vec<TrackedDir> = Vec::new();
    if let Some(tracked) =
        fs_guard::preflight_dir(&github_dir, &canonical_root.join(".github"), false)
            .map_err(map_preflight_dir_error)?
    {
        tracked_dirs.push(tracked);
    }
    if let Some(tracked) = fs_guard::preflight_dir(
        &workflows_dir,
        &canonical_root.join(".github").join("workflows"),
        false,
    )
    .map_err(map_preflight_dir_error)?
    {
        tracked_dirs.push(tracked);
    }

    let workflow_meta = match fs::symlink_metadata(&workflow_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::SymlinkRefused {
                    path: workflow_path,
                });
            }
            if !meta.file_type().is_file() {
                return Err(CliError::OverwriteRefused {
                    path: workflow_path,
                });
            }
            Some(meta)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(source) => {
            return Err(CliError::InitIo {
                path: workflow_path,
                source,
            });
        }
    };

    let config = RepoConfig::load(config_path).map_err(|err| match err {
        ConfigError::SymlinkRefused { path } => CliError::SymlinkRefused { path },
        other => CliError::Config(other),
    })?;
    if explicit_config_matches_workflow(config_path, &workflow_path, &expected_canonical_workflow) {
        return Err(ValidationError::InitConfigConflictsWithWorkflow.into());
    }

    // Read verified workflow contents (when present) without following symlinks.
    #[cfg(unix)]
    let mut existing_file_id: Option<FileId> = None;
    let existing = match workflow_meta {
        Some(meta) => {
            let canon = fs::canonicalize(&workflow_path).map_err(|_| CliError::SymlinkRefused {
                path: workflow_path.clone(),
            })?;
            fs_guard::verify_canonical_entry(
                &workflow_path,
                &meta,
                &canon,
                &expected_canonical_workflow,
                false,
            )
            .map_err(|_| CliError::SymlinkRefused {
                path: workflow_path.clone(),
            })?;
            #[cfg(unix)]
            {
                existing_file_id = Some(file_id(&meta));
            }
            for dir in &tracked_dirs {
                fs_guard::verify_tracked_dir(dir).map_err(map_verify_dir_error)?;
            }
            let verified = fs_guard::read_verified_bounded(&workflow_path, MAX_INIT_SNAPSHOT_BYTES)
                .map_err(map_workflow_read_error)?;
            for dir in &tracked_dirs {
                fs_guard::verify_tracked_dir(dir).map_err(map_verify_dir_error)?;
            }
            let text = String::from_utf8(verified.bytes.clone()).map_err(|_| {
                CliError::UnmanagedWorkflow {
                    path: workflow_path.clone(),
                    reason: "workflow file is not valid UTF-8",
                }
            })?;
            Some((verified, text))
        }
        None => None,
    };

    let (
        desired_yaml,
        trigger_mode,
        checkout_ref,
        action_repo,
        action_ref,
        workflow_lint,
        managed_state,
    ) = match existing.as_ref() {
        None => {
            if args.check_workflow {
                return Err(CliError::WorkflowDrift {
                    path: workflow_path,
                    reason: "workflow file does not exist",
                });
            }
            let repo = cli_action_repo.unwrap_or_else(|| DEFAULT_ACTION_REPO.to_owned());
            let r = cli_action_ref.unwrap_or_else(|| DEFAULT_ACTION_REF.to_owned());
            let rendered = render_workflow_with_action(&config, &repo, &r);
            let lint = scan_workflow(&rendered)
                .map(|scanned| lint_workflow_and_config(&scanned, &config))
                .unwrap_or_default();
            (
                rendered,
                WorkflowTriggerMode::PullRequest,
                DEFAULT_CHECKOUT_REF.to_owned(),
                repo,
                r,
                lint,
                None,
            )
        }
        Some((_, existing_text)) => {
            let scanned =
                scan_workflow(existing_text).map_err(|err| CliError::UnmanagedWorkflow {
                    path: workflow_path.clone(),
                    reason: err.reason(),
                })?;
            // Enforce Non-Goal #8 fork-safety lint BEFORE managed-anchor checks so
            // dangerous `pull_request_target` + PR-head checkout always fails loudly.
            let lint = lint_workflow_and_config(&scanned, &config);
            if let Some(err_finding) = lint
                .iter()
                .find(|f| f.severity == WorkflowLintSeverity::Error)
            {
                return Err(CliError::UnsafeWorkflow {
                    path: workflow_path,
                    message: err_finding.message.clone(),
                });
            }
            let managed = validate_managed_workflow(&scanned, &config).map_err(|reason| {
                CliError::UnmanagedWorkflow {
                    path: workflow_path.clone(),
                    reason,
                }
            })?;
            let (checkout_ref, checkout_comment) =
                resolve_preserved_checkout_uses(&managed.checkout_uses);
            let (action_repo, action_ref, action_comment) = resolve_preserved_action_uses(
                &managed.action_uses,
                cli_action_repo.as_deref(),
                cli_action_ref.as_deref(),
                DEFAULT_ACTION_REF,
            );
            let rendered = render_workflow_with_options(
                &config,
                &WorkflowRenderOptions {
                    action_repo: &action_repo,
                    action_ref: &action_ref,
                    action_comment: action_comment.as_deref(),
                    checkout_ref: &checkout_ref,
                    checkout_comment: checkout_comment.as_deref(),
                    trigger_mode: managed.trigger_mode,
                },
            );
            (
                rendered,
                managed.trigger_mode,
                checkout_ref,
                action_repo,
                action_ref,
                lint,
                Some(managed),
            )
        }
    };

    let mut seen_warnings = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut push_unique = |msg: String| {
        if seen_warnings.insert(msg.clone()) {
            warnings.push(msg);
        }
    };
    for msg in lint_messages(&workflow_lint) {
        push_unique(msg);
    }
    if let Some(pin_warning) =
        workflow_pin_warning_for_pins(&checkout_ref, &action_repo, &action_ref)
    {
        push_unique(pin_warning);
    }
    if let Some(explicit) = explicit_config
        && fs::canonicalize(explicit).ok().as_ref()
            != Some(&canonical_root.join(REPO_CONFIG_FILENAME))
    {
        push_unique(
            "custom `--config` path differs from `.secondchair.toml`; update `sparse-checkout` in `.github/workflows/secondchair.yml` if needed"
                .to_owned(),
        );
    }

    let enabled_providers: Vec<_> = config
        .providers
        .iter()
        .filter(|p| p.enabled())
        .map(|p| p.name().clone())
        .collect();

    // Read-only `--check-workflow`.
    if args.check_workflow {
        let (_, existing_text) = existing
            .as_ref()
            .expect("missing workflow already returned WorkflowDrift");
        if existing_text != &desired_yaml {
            return Err(CliError::WorkflowDrift {
                path: workflow_path,
                reason: workflow_drift_reason(managed_state.as_ref()),
            });
        }
        return Ok((
            InitReport {
                repo_root: repo_root.display().to_string(),
                config_path: config_path.display().to_string(),
                workflow_path: Some(workflow_path.display().to_string()),
                files_written: Vec::new(),
                overwrote: false,
                state_variable_name: config.state.variable_name,
                enabled_providers,
                findings: Vec::new(),
                sync: None,
                mode: Some(InitMode::CheckWorkflow),
                dry_run: None,
                workflow_template_version: Some(WORKFLOW_TEMPLATE_VERSION),
                workflow_trigger_mode: Some(trigger_mode),
                workflow_backup: None,
                workflow_diff: None,
                workflow_lint,
            },
            warnings,
        ));
    }

    // Read-only `--upgrade-workflow --dry-run`.
    if args.dry_run {
        let existing_text = existing.as_ref().map(|(_, text)| text.as_str());
        let diff = unified_diff(WORKFLOW_RELATIVE_PATH, existing_text, Some(&desired_yaml));
        return Ok((
            InitReport {
                repo_root: repo_root.display().to_string(),
                config_path: config_path.display().to_string(),
                workflow_path: Some(workflow_path.display().to_string()),
                files_written: Vec::new(),
                overwrote: false,
                state_variable_name: config.state.variable_name,
                enabled_providers,
                findings: Vec::new(),
                sync: None,
                mode: Some(InitMode::UpgradeWorkflow),
                dry_run: Some(true),
                workflow_template_version: Some(WORKFLOW_TEMPLATE_VERSION),
                workflow_trigger_mode: Some(trigger_mode),
                workflow_backup: None,
                workflow_diff: Some(diff),
                workflow_lint,
            },
            warnings,
        ));
    }

    // No-op when existing workflow already matches desired v2 output.
    if let Some((_, existing_text)) = existing.as_ref()
        && existing_text == &desired_yaml
    {
        return Ok((
            InitReport {
                repo_root: repo_root.display().to_string(),
                config_path: config_path.display().to_string(),
                workflow_path: Some(workflow_path.display().to_string()),
                files_written: Vec::new(),
                overwrote: false,
                state_variable_name: config.state.variable_name,
                enabled_providers,
                findings: Vec::new(),
                sync: None,
                mode: Some(InitMode::UpgradeWorkflow),
                dry_run: None,
                workflow_template_version: Some(WORKFLOW_TEMPLATE_VERSION),
                workflow_trigger_mode: Some(trigger_mode),
                workflow_backup: None,
                workflow_diff: None,
                workflow_lint,
            },
            warnings,
        ));
    }

    #[cfg(test)]
    if let Some(hook) = after_preflight_hook {
        hook();
    }

    // Declared BEFORE staged temp file so temp file drops before `dir_guard`
    // cleans up any newly created empty directories on failure.
    let mut dir_guard = CreatedDirsGuard::new();
    for (dir_path, rel) in [
        (&github_dir, Path::new(".github")),
        (&workflows_dir, Path::new(".github/workflows")),
    ] {
        let expected_canonical = canonical_root.join(rel);
        if let Some(existing_dir) = tracked_dirs.iter().find(|d| d.path == *dir_path) {
            fs_guard::verify_tracked_dir(existing_dir).map_err(map_verify_dir_error)?;
        } else {
            let (tracked, created) = ensure_dir_no_symlink(dir_path, &expected_canonical)?;
            if created {
                dir_guard.push(dir_path.clone());
            }
            tracked_dirs.push(tracked);
        }
    }

    for dir in &tracked_dirs {
        fs_guard::verify_tracked_dir(dir).map_err(map_verify_dir_error)?;
    }
    let staged = fs_guard::stage_temp_file(&workflow_path, desired_yaml.as_bytes(), 0o644)
        .map_err(|source| CliError::InitIo {
            path: workflow_path.clone(),
            source,
        })?;

    // Write exclusive `create_new` backup `<workflow>.bak.<unix>` BEFORE
    // atomically replacing the existing workflow — re-verifying tracked dirs,
    // non-symlink identity, and captured snapshot bytes first so a concurrent
    // swap or edit never writes a stale/orphaned `.bak.<unix>` file.
    let existed = existing.is_some();
    let backup_rel = if let Some((existing_verified, _)) = existing.as_ref() {
        verify_workflow_snapshot_unchanged(
            &workflow_path,
            &existing_verified.bytes,
            &tracked_dirs,
            #[cfg(unix)]
            existing_file_id,
        )?;
        let unix_ts = clock.now().timestamp().max(0);
        let rel = fs_guard::create_exclusive_backup(
            repo_root,
            &workflow_path,
            WORKFLOW_RELATIVE_PATH,
            existing_verified,
            unix_ts,
        )
        .map_err(map_workflow_read_error)?;
        Some(rel)
    } else {
        None
    };

    #[cfg(test)]
    if let Some(hook) = before_workflow_persist_hook {
        hook();
    }
    if let Some((existing_verified, _)) = existing.as_ref() {
        verify_workflow_snapshot_unchanged(
            &workflow_path,
            &existing_verified.bytes,
            &tracked_dirs,
            #[cfg(unix)]
            existing_file_id,
        )?;
    }
    let _ = persist_staged(&workflow_path, staged, existed, &tracked_dirs)?;
    dir_guard.commit();

    Ok((
        InitReport {
            repo_root: repo_root.display().to_string(),
            config_path: config_path.display().to_string(),
            workflow_path: Some(workflow_path.display().to_string()),
            files_written: vec![WORKFLOW_RELATIVE_PATH.to_owned()],
            overwrote: existed,
            state_variable_name: config.state.variable_name,
            enabled_providers,
            findings: Vec::new(),
            sync: None,
            mode: Some(InitMode::UpgradeWorkflow),
            dry_run: None,
            workflow_template_version: Some(WORKFLOW_TEMPLATE_VERSION),
            workflow_trigger_mode: Some(trigger_mode),
            workflow_backup: backup_rel,
            workflow_diff: None,
            workflow_lint,
        },
        warnings,
    ))
}

fn verify_workflow_snapshot_unchanged(
    workflow_path: &Path,
    expected_bytes: &[u8],
    tracked_dirs: &[TrackedDir],
    #[cfg(unix)] expected_file_id: Option<FileId>,
) -> Result<(), CliError> {
    for dir in tracked_dirs {
        fs_guard::verify_tracked_dir(dir).map_err(map_verify_dir_error)?;
    }
    let current = fs_guard::read_verified_bounded(workflow_path, MAX_INIT_SNAPSHOT_BYTES)
        .map_err(map_workflow_read_error)?;
    #[cfg(unix)]
    if let Some(expected_id) = expected_file_id {
        let post_meta =
            fs::symlink_metadata(workflow_path).map_err(|_| CliError::SymlinkRefused {
                path: workflow_path.to_path_buf(),
            })?;
        if post_meta.file_type().is_symlink() || !post_meta.file_type().is_file() {
            return Err(CliError::SymlinkRefused {
                path: workflow_path.to_path_buf(),
            });
        }
        if file_id(&post_meta) != expected_id && current.bytes == expected_bytes {
            return Err(CliError::UnmanagedWorkflow {
                path: workflow_path.to_path_buf(),
                reason: "workflow file was replaced concurrently during upgrade",
            });
        }
    }
    if current.bytes != expected_bytes {
        return Err(CliError::UnmanagedWorkflow {
            path: workflow_path.to_path_buf(),
            reason: "workflow changed concurrently during upgrade",
        });
    }
    Ok(())
}

fn workflow_drift_reason(managed: Option<&ManagedWorkflowState>) -> &'static str {
    match managed.and_then(|m| m.template_version) {
        None | Some(1) => {
            "workflow uses legacy template v1 (missing v2 header and/or off-minute schedule)"
        }
        Some(_) => "workflow contents differ from rendered v2 template for `.secondchair.toml`",
    }
}

fn map_workflow_read_error(err: FsGuardError) -> CliError {
    match err {
        FsGuardError::SymlinkRefused { path } => CliError::SymlinkRefused { path },
        FsGuardError::NotRegularFile { path } | FsGuardError::NotDirectory { path } => {
            CliError::OverwriteRefused { path }
        }
        FsGuardError::TooLarge { path, max_bytes } => CliError::InitIo {
            path,
            source: std::io::Error::new(
                ErrorKind::InvalidData,
                format!("existing workflow exceeds {max_bytes}-byte limit"),
            ),
        },
        FsGuardError::NotFound { path } => CliError::InitIo {
            path,
            source: std::io::Error::from(ErrorKind::NotFound),
        },
        FsGuardError::Io { path, source } => CliError::InitIo { path, source },
    }
}

/// Rejects an explicit `--config` path that resolves to any planned `sync`
/// output target or `.secondchair/sync.lock` so a write cannot clobber its own
/// source configuration.
pub(crate) fn check_config_not_sync_target(
    explicit: &Path,
    repo_root: &Path,
    canonical_root: &Path,
    plan: &SyncPlan,
) -> Result<(), ValidationError> {
    for rel in plan
        .targets
        .iter()
        .map(|t| t.relative_path.as_str())
        .chain(std::iter::once(SYNC_LOCK_RELATIVE_PATH))
    {
        if explicit_config_matches_workflow(
            explicit,
            &repo_root.join(rel),
            &canonical_root.join(rel),
        ) {
            return Err(ValidationError::ConfigConflictsWithSyncTarget);
        }
    }
    Ok(())
}

fn explicit_config_matches_workflow(
    explicit: &Path,
    workflow_path: &Path,
    expected_canonical_workflow: &Path,
) -> bool {
    let workflow_is_symlink = fs::symlink_metadata(workflow_path)
        .ok()
        .is_some_and(|m| m.file_type().is_symlink());
    if let Ok(explicit_canon) = fs::canonicalize(explicit) {
        if explicit_canon == expected_canonical_workflow {
            return true;
        }
        if !workflow_is_symlink
            && let Ok(workflow_canon) = fs::canonicalize(workflow_path)
            && explicit_canon == workflow_canon
        {
            return true;
        }
    }
    #[cfg(unix)]
    if !workflow_is_symlink
        && let (Ok(em), Ok(wm)) = (
            fs::symlink_metadata(explicit),
            fs::symlink_metadata(workflow_path),
        )
        && file_id(&em) == file_id(&wm)
    {
        return true;
    }
    false
}

fn map_preflight_dir_error(err: FsGuardError) -> CliError {
    match err {
        FsGuardError::SymlinkRefused { path } | FsGuardError::NotFound { path } => {
            CliError::SymlinkRefused { path }
        }
        FsGuardError::NotDirectory { path } | FsGuardError::NotRegularFile { path } => {
            CliError::OverwriteRefused { path }
        }
        FsGuardError::TooLarge { path, max_bytes } => CliError::InitIo {
            path,
            source: std::io::Error::new(
                ErrorKind::InvalidData,
                format!("entry exceeds {max_bytes}-byte limit"),
            ),
        },
        FsGuardError::Io { path, source } => CliError::InitIo { path, source },
    }
}

fn map_verify_dir_error(err: FsGuardError) -> CliError {
    let path = match err {
        FsGuardError::SymlinkRefused { path }
        | FsGuardError::NotRegularFile { path }
        | FsGuardError::NotDirectory { path }
        | FsGuardError::TooLarge { path, .. }
        | FsGuardError::NotFound { path }
        | FsGuardError::Io { path, .. } => path,
    };
    CliError::SymlinkRefused { path }
}

fn ensure_dir_no_symlink(
    path: &Path,
    expected_canonical: &Path,
) -> Result<(TrackedDir, bool), CliError> {
    if let Some(tracked) =
        fs_guard::preflight_dir(path, expected_canonical, false).map_err(map_preflight_dir_error)?
    {
        return Ok((tracked, false));
    }
    let created = match fs::create_dir(path) {
        Ok(()) => true,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => false,
        Err(source) => {
            return Err(CliError::InitIo {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let tracked = fs_guard::preflight_dir(path, expected_canonical, false)
        .map_err(map_preflight_dir_error)?
        .ok_or_else(|| CliError::SymlinkRefused {
            path: path.to_path_buf(),
        })?;
    Ok((tracked, created))
}

/// Checks `path` with `symlink_metadata`, returning `Ok(true)` if an existing
/// regular file would be overwritten (only allowed when `force == true`).
fn preflight_target_file(path: &Path, force: bool) -> Result<bool, CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(CliError::SymlinkRefused {
                    path: path.to_path_buf(),
                })
            } else if !meta.file_type().is_file() || !force {
                Err(CliError::OverwriteRefused {
                    path: path.to_path_buf(),
                })
            } else {
                Ok(true)
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(CliError::InitIo {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn snapshot_existing_file(path: &Path) -> Result<NamedTempFile, CliError> {
    let verified = fs_guard::read_verified_bounded(path, MAX_INIT_SNAPSHOT_BYTES).map_err(
        |err| match err {
            FsGuardError::SymlinkRefused { path }
            | FsGuardError::NotRegularFile { path }
            | FsGuardError::NotDirectory { path } => CliError::SymlinkRefused { path },
            FsGuardError::TooLarge { path, max_bytes } => CliError::InitIo {
                path,
                source: std::io::Error::new(
                    ErrorKind::InvalidData,
                    format!("existing file exceeds {max_bytes}-byte snapshot limit"),
                ),
            },
            FsGuardError::NotFound { path } => CliError::InitIo {
                path,
                source: std::io::Error::from(ErrorKind::NotFound),
            },
            FsGuardError::Io { path, source } => CliError::InitIo { path, source },
        },
    )?;
    #[cfg(unix)]
    let mode = verified.mode;
    #[cfg(not(unix))]
    let mode = 0o644;
    fs_guard::stage_temp_file(path, &verified.bytes, mode).map_err(|source| CliError::InitIo {
        path: path.to_path_buf(),
        source,
    })
}

fn persist_staged(
    path: &Path,
    tmp: NamedTempFile,
    force: bool,
    tracked_dirs: &[TrackedDir],
) -> Result<CreatedTarget, CliError> {
    for dir in tracked_dirs {
        fs_guard::verify_tracked_dir(dir).map_err(map_verify_dir_error)?;
    }
    let _ = preflight_target_file(path, force)?;

    #[cfg(unix)]
    let created = tmp
        .as_file()
        .metadata()
        .ok()
        .map_or(CreatedTarget::Untracked, |m| {
            CreatedTarget::Tracked(file_id(&m))
        });
    #[cfg(not(unix))]
    let created = CreatedTarget::Untracked;

    if force {
        tmp.persist(path).map_err(|err| CliError::InitIo {
            path: path.to_path_buf(),
            source: err.error,
        })?;
    } else {
        tmp.persist_noclobber(path).map_err(|err| {
            let source = err.error;
            if source.kind() == ErrorKind::AlreadyExists {
                CliError::OverwriteRefused {
                    path: path.to_path_buf(),
                }
            } else {
                CliError::InitIo {
                    path: path.to_path_buf(),
                    source,
                }
            }
        })?;
    }

    if let Some(parent) = path.parent() {
        fs_guard::sync_parent_dir(parent);
    }
    Ok(created)
}

enum RollbackFailure {
    RestoreFailed {
        path: PathBuf,
        error: std::io::Error,
        backup_path: Option<PathBuf>,
    },
    Partial {
        path: PathBuf,
        detail: Option<String>,
    },
}

impl RollbackFailure {
    fn summary(&self) -> String {
        match self {
            Self::RestoreFailed {
                path,
                error,
                backup_path,
            } => {
                let bak = backup_path.as_ref().map_or_else(
                    || "backup could not be retained".to_owned(),
                    |p| format!("backup retained at {}", p.display()),
                );
                format!("failed to restore {} ({error}; {bak})", path.display())
            }
            Self::Partial { path, detail } => match detail {
                Some(d) => format!("left newly created {} ({d})", path.display()),
                None => format!("left newly created {}", path.display()),
            },
        }
    }

    fn into_cli_error(self, stage: &'static str, cause: String) -> CliError {
        match self {
            Self::RestoreFailed {
                path,
                error,
                backup_path,
            } => CliError::InitRollbackFailed {
                stage,
                path,
                cause,
                rollback_error: error,
                backup_path,
            },
            Self::Partial { path, detail } => CliError::InitPartialFailure {
                stage,
                created_path: path,
                cause: match detail {
                    Some(d) => format!("{cause}; {d}"),
                    None => cause,
                },
            },
        }
    }
}

fn retain_backup(mut bak: NamedTempFile) -> PathBuf {
    bak.disable_cleanup(true);
    match bak.keep() {
        Ok((_, p)) => p,
        Err(keep_err) => keep_err.file.path().to_path_buf(),
    }
}

fn rollback_init_file(
    path: &Path,
    backup: Option<NamedTempFile>,
    created: CreatedTarget,
    tracked_dirs: &[TrackedDir],
) -> Result<(), RollbackFailure> {
    let dir_err = tracked_dirs
        .iter()
        .find_map(|dir| fs_guard::verify_tracked_dir(dir).err());
    if let Some(bak) = backup {
        if let Some(err) = dir_err {
            return Err(RollbackFailure::RestoreFailed {
                path: path.to_path_buf(),
                error: std::io::Error::other(err.to_string()),
                backup_path: Some(retain_backup(bak)),
            });
        }
        if let Err(err) = preflight_target_file(path, true) {
            return Err(RollbackFailure::RestoreFailed {
                path: path.to_path_buf(),
                error: std::io::Error::other(err.to_string()),
                backup_path: Some(retain_backup(bak)),
            });
        }
        return match bak.persist(path) {
            Ok(_) => {
                if let Some(parent) = path.parent() {
                    fs_guard::sync_parent_dir(parent);
                }
                Ok(())
            }
            Err(persist_err) => Err(RollbackFailure::RestoreFailed {
                path: path.to_path_buf(),
                error: persist_err.error,
                backup_path: Some(retain_backup(persist_err.file)),
            }),
        };
    }
    if matches!(created, CreatedTarget::None) {
        return Ok(());
    }
    if let Some(err) = dir_err {
        return Err(RollbackFailure::Partial {
            path: path.to_path_buf(),
            detail: Some(format!("parent directory changed: {err}")),
        });
    }
    #[cfg(unix)]
    if let CreatedTarget::Tracked(id) = created {
        return match remove_file_if_id_matches(path, id) {
            Ok(RemovedOrMissing::Removed | RemovedOrMissing::Missing) => Ok(()),
            Ok(RemovedOrMissing::Replaced) => Err(RollbackFailure::Partial {
                path: path.to_path_buf(),
                detail: Some(
                    "created file appeared to be replaced and was left in place".to_owned(),
                ),
            }),
            Err(unlink_err) => Err(RollbackFailure::Partial {
                path: path.to_path_buf(),
                detail: Some(format!("failed to remove created file: {unlink_err}")),
            }),
        };
    }
    Err(RollbackFailure::Partial {
        path: path.to_path_buf(),
        detail: None,
    })
}

fn combine_rollback_errors(
    stage: &'static str,
    primary: CliError,
    failures: impl IntoIterator<Item = RollbackFailure>,
) -> CliError {
    let mut iter = failures.into_iter();
    let Some(first) = iter.next() else {
        return primary;
    };
    let mut cause = primary.to_string();
    for extra in iter {
        cause.push_str("; also ");
        cause.push_str(&extra.summary());
    }
    first.into_cli_error(stage, cause)
}

#[cfg(unix)]
enum RemovedOrMissing {
    Removed,
    Missing,
    Replaced,
}

#[cfg(unix)]
fn remove_file_if_id_matches(
    path: &Path,
    expected_id: FileId,
) -> std::io::Result<RemovedOrMissing> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(RemovedOrMissing::Missing),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || file_id(&meta) != expected_id
    {
        return Ok(RemovedOrMissing::Replaced);
    }
    fs::remove_file(path)?;
    Ok(RemovedOrMissing::Removed)
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use tempfile::tempdir;

    use super::*;

    fn assert_no_run_step(yaml: &str) {
        for line in yaml.lines() {
            let trimmed = line.trim_start();
            let after_dash = trimmed.strip_prefix("- ").map_or(trimmed, str::trim_start);
            assert!(
                !after_dash.starts_with("run:") && !after_dash.starts_with("run "),
                "workflow must not contain a `run:` step: {line:?}"
            );
        }
    }

    #[test]
    fn starter_config_round_trips_and_workflow_matches_spec() {
        let starter = render_starter_repo_config();
        let cfg = RepoConfig::from_toml_str(starter).expect("starter config must validate");
        assert_eq!(cfg.state.variable_name, "SECONDCHAIR_STATE");
        assert_eq!(cfg.providers.len(), 2);

        let yaml = render_workflow(&cfg);
        assert!(yaml.starts_with("# secondchair-workflow-template: v2\nname: secondchair\n"));
        assert!(yaml.contains("- cron: \"7,22,37,52 * * * *\"\n"));
        assert!(!yaml.contains("*/15 * * * *"));
        assert!(yaml.contains("  issue_comment:\n    types: [created, edited]\n"));
        assert_eq!(yaml.matches("vars.SECONDCHAIR_STATE != ''").count(), 2);
        assert_eq!(
            yaml.matches("!contains(vars.SECONDCHAIR_STATE, '\"pending_dispatches\":{}')")
                .count(),
            2
        );
        assert!(yaml.contains("github.event.action == 'created'"));
        assert!(yaml.contains("github.event.action == 'edited'"));
        assert!(yaml.contains("github.event.sender.type == 'Bot'"));
        assert!(yaml.contains("github.event.sender.login == github.event.comment.user.login"));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"greptile-apps[bot]\"]'), github.event.comment.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"greptile-apps[bot]\"]'), github.event.review.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai\",\"greptile-apps\"]'), github.event.check_run.app.slug)"
        ));
        assert!(yaml.contains("github-read-token: ${{ github.token }}"));
        assert!(yaml.contains("github-write-token: ${{ secrets.SECONDCHAIR_GITHUB_TOKEN }}"));
        assert!(yaml.contains("queue: max"));
        assert!(yaml.contains("cancel-in-progress: false"));
        assert!(yaml.contains("actions/checkout@v6"));
        assert!(yaml.contains(&format!("uses: {DEFAULT_ACTION_REPO}@{DEFAULT_ACTION_REF}")));
        assert!(!yaml.contains("<owner>"));
        assert!(yaml.contains("sparse-checkout-cone-mode: false"));
        assert!(yaml.contains("persist-credentials: false"));
        assert!(yaml.contains("options: [reconcile-all, dispatch, status, reset]"));
        assert!(yaml.contains("GREPTILE_API_KEY: ${{ secrets.GREPTILE_API_KEY }}"));
        assert_no_run_step(&yaml);
    }

    #[test]
    fn workflow_renders_custom_variable_allowlist_and_omits_disabled_providers() {
        let toml = r#"
schema_version = 1

[state]
variable_name = "CUSTOM_SC_STATE"

[[providers]]
name = "cr"
kind = "coderabbit"
enabled = true
bot_login = "custom-bot's[bot]"
app_slug = "custom-app"

[[providers]]
name = "gr"
kind = "greptile"
enabled = false
api_key_env = "UNUSED_GREPTILE_KEY"
"#;
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let yaml = render_workflow(&cfg);
        assert_eq!(yaml.matches("vars.CUSTOM_SC_STATE != ''").count(), 2);
        assert_eq!(
            yaml.matches("!contains(vars.CUSTOM_SC_STATE, '\"pending_dispatches\":{}')")
                .count(),
            2
        );
        assert!(yaml.contains("fromJSON('[\"custom-bot''s[bot]\"]')"));
        assert!(yaml.contains("fromJSON('[\"custom-app\"]')"));
        assert!(!yaml.contains("UNUSED_GREPTILE_KEY"));
        assert!(!yaml.contains("        env:\n"));
        assert_no_run_step(&yaml);
    }

    #[test]
    fn workflow_includes_enabled_cubic_allowlists_and_omits_disabled_cubic() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("custom.secondchair.toml");
        let toml = r#"
schema_version = 1

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true

[[providers]]
name = "cubic"
kind = "cubic"
enabled = true

[[providers]]
name = "cubic-disabled"
kind = "cubic"
enabled = false
bot_login = "disabled-cubic[bot]"
app_slug = "disabled-cubic"
"#;
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let yaml = render_workflow(&cfg);
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"cubic-dev-ai[bot]\"]'), github.event.comment.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"cubic-dev-ai[bot]\"]'), github.event.review.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai\",\"cubic-dev-ai\"]'), github.event.check_run.app.slug)"
        ));
        assert!(!yaml.contains("disabled-cubic"));
        assert!(!yaml.contains("        env:\n"));
        assert_no_run_step(&yaml);

        // `run_init_with_config` preserves the custom config and renders cubic allowlists.
        fs::write(&cfg_path, toml).unwrap();
        let (report, _) = run_init_with_config(
            dir.path(),
            Some(&cfg_path),
            &InitArgs {
                force: false,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            report.files_written,
            vec![
                WORKFLOW_RELATIVE_PATH,
                ".coderabbit.yaml",
                "cubic.yaml",
                SYNC_LOCK_RELATIVE_PATH,
            ]
        );
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), toml);
        let written_wf = fs::read_to_string(dir.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();
        assert!(written_wf.contains("cubic-dev-ai[bot]"));
        assert!(written_wf.contains("cubic-dev-ai"));
        assert!(!written_wf.contains("disabled-cubic"));

        // Starter `.secondchair.toml` stays focused on v0.1 (`coderabbit` + `greptile`).
        let starter_cfg = RepoConfig::from_toml_str(render_starter_repo_config()).unwrap();
        assert_eq!(starter_cfg.providers.len(), 2);
        assert!(
            starter_cfg
                .providers
                .iter()
                .all(|p| p.kind() != crate::types::ProviderKind::Cubic)
        );
    }

    #[test]
    fn workflow_includes_enabled_sourcery_bot_login_and_app_slug() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("custom.secondchair.toml");
        let toml = r#"
schema_version = 1

[[providers]]
name = "coderabbit"
kind = "coderabbit"
enabled = true

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true

[[providers]]
name = "sourcery-disabled"
kind = "sourcery"
enabled = false
bot_login = "disabled-sourcery[bot]"
app_slug = "disabled-sourcery-app"
"#;
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let yaml = render_workflow(&cfg);
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"sourcery-ai[bot]\"]'), github.event.comment.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai[bot]\",\"sourcery-ai[bot]\"]'), github.event.review.user.login)"
        ));
        assert!(yaml.contains(
            "contains(fromJSON('[\"coderabbitai\",\"sourcery-ai\"]'), github.event.check_run.app.slug)"
        ));
        assert!(!yaml.contains("disabled-sourcery"));
        assert!(!yaml.contains("disabled-sourcery-app"));
        assert!(!yaml.contains("        env:\n"));
        assert_no_run_step(&yaml);

        // Sourcery-only config renders `"sourcery-ai"` in the check_run app_slug allowlist.
        let sourcery_only = RepoConfig::from_toml_str(
            r#"
schema_version = 1

[[providers]]
name = "sourcery"
kind = "sourcery"
enabled = true
"#,
        )
        .unwrap();
        let only_yaml = render_workflow(&sourcery_only);
        assert!(only_yaml.contains(
            "contains(fromJSON('[\"sourcery-ai[bot]\"]'), github.event.comment.user.login)"
        ));
        assert!(only_yaml.contains(
            "contains(fromJSON('[\"sourcery-ai[bot]\"]'), github.event.review.user.login)"
        ));
        assert!(
            only_yaml.contains(
                "contains(fromJSON('[\"sourcery-ai\"]'), github.event.check_run.app.slug)"
            )
        );
        assert_no_run_step(&only_yaml);

        // `run_init_with_config` preserves the custom config and renders sourcery allowlists.
        fs::write(&cfg_path, toml).unwrap();
        let (report, _) = run_init_with_config(
            dir.path(),
            Some(&cfg_path),
            &InitArgs {
                force: false,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            report.files_written,
            vec![
                WORKFLOW_RELATIVE_PATH,
                ".coderabbit.yaml",
                ".sourcery.yaml",
                SYNC_LOCK_RELATIVE_PATH,
            ]
        );
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), toml);
        let written_wf = fs::read_to_string(dir.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();
        assert!(written_wf.contains("sourcery-ai[bot]"));
        assert!(written_wf.contains(
            "contains(fromJSON('[\"coderabbitai\",\"sourcery-ai\"]'), github.event.check_run.app.slug)"
        ));
        assert!(!written_wf.contains("disabled-sourcery"));
        assert!(!written_wf.contains("disabled-sourcery-app"));

        // Starter `.secondchair.toml` stays focused on v0.1 (`coderabbit` + `greptile`).
        let starter_cfg = RepoConfig::from_toml_str(render_starter_repo_config()).unwrap();
        assert_eq!(starter_cfg.providers.len(), 2);
        assert!(
            starter_cfg
                .providers
                .iter()
                .all(|p| p.kind() != crate::types::ProviderKind::Sourcery)
        );
    }

    #[test]
    fn init_respects_no_workflow_force_modes_and_custom_config() {
        let dir = tempdir().unwrap();

        // Pre-existing workflow only -> refuses before writing `.secondchair.toml`.
        let wf_dir = dir.path().join(".github").join("workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        let wf_path = wf_dir.join("secondchair.yml");
        fs::write(&wf_path, "existing-workflow").unwrap();

        let err = run_init(
            dir.path(),
            &InitArgs {
                force: false,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!dir.path().join(REPO_CONFIG_FILENAME).exists());
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), "existing-workflow");

        // `--no-workflow` writes config only with mode 0644 on Unix.
        let (report, warnings) = run_init(
            dir.path(),
            &InitArgs {
                force: false,
                no_workflow: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            report.files_written,
            vec![
                REPO_CONFIG_FILENAME,
                ".coderabbit.yaml",
                ".greptile/config.json",
                SYNC_LOCK_RELATIVE_PATH,
            ]
        );
        assert!(report.workflow_path.is_none());
        assert!(!warnings.iter().any(|w| w.contains("actions/checkout@v6")));
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), "existing-workflow");

        // `--force` overwrites both atomically with mode 0644 on Unix.
        let (report, warnings) = run_init(
            dir.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(report.overwrote);
        assert_eq!(
            report.files_written,
            vec![REPO_CONFIG_FILENAME, WORKFLOW_RELATIVE_PATH]
        );
        assert!(warnings.iter().any(|w| w.contains("actions/checkout@v6")));
        assert!(
            fs::read_to_string(&wf_path)
                .unwrap()
                .contains("name: secondchair")
        );
        #[cfg(unix)]
        for rel in [REPO_CONFIG_FILENAME, WORKFLOW_RELATIVE_PATH] {
            let mode = fs::metadata(dir.path().join(rel)).unwrap().mode() & 0o777;
            assert_eq!(mode, 0o644, "expected 0644 on {rel}, got {mode:o}");
        }

        // Explicit `--config` preserves customized config and regenerates matching workflow.
        let cfg_path = dir.path().join(REPO_CONFIG_FILENAME);
        let custom_toml = r#"
schema_version = 1
[state]
variable_name = "MY_CUSTOM_STATE"
[[providers]]
name = "cr"
kind = "coderabbit"
bot_login = "my-cr[bot]"
app_slug = "my-cr"
"#;
        fs::write(&cfg_path, custom_toml).unwrap();
        let err = run_init_with_config(
            dir.path(),
            Some(&cfg_path),
            &InitArgs {
                force: true,
                no_workflow: true,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);

        let (custom_report, _) = run_init_with_config(
            dir.path(),
            Some(&cfg_path),
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(custom_report.files_written, vec![WORKFLOW_RELATIVE_PATH]);
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), custom_toml);
        let custom_wf = fs::read_to_string(&wf_path).unwrap();
        assert!(custom_wf.contains("vars.MY_CUSTOM_STATE"));
        assert!(custom_wf.contains("my-cr[bot]"));
        assert!(!custom_wf.contains("GREPTILE_API_KEY"));
    }

    #[cfg(unix)]
    #[test]
    fn init_refuses_symlinks_and_detects_post_preflight_parent_swap() {
        use std::os::unix::fs::symlink;

        let outside = tempdir().unwrap();
        let target = outside.path().join("victim.txt");
        fs::write(&target, "untouched").unwrap();

        // Symlinked `.secondchair.toml`.
        let repo1 = tempdir().unwrap();
        symlink(&target, repo1.path().join(REPO_CONFIG_FILENAME)).unwrap();
        let err = run_init(
            repo1.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
        assert!(!repo1.path().join(".github").exists());

        // Symlinked `.github` directory.
        let repo2 = tempdir().unwrap();
        let ext_gh = outside.path().join("gh");
        fs::create_dir(&ext_gh).unwrap();
        symlink(&ext_gh, repo2.path().join(".github")).unwrap();
        let err = run_init(
            repo2.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!repo2.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!ext_gh.join("workflows").exists());

        // Symlinked `.github/workflows` directory.
        let repo3 = tempdir().unwrap();
        fs::create_dir(repo3.path().join(".github")).unwrap();
        let ext_wf = outside.path().join("wf");
        fs::create_dir(&ext_wf).unwrap();
        symlink(&ext_wf, repo3.path().join(".github/workflows")).unwrap();
        let err = run_init(
            repo3.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!repo3.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!ext_wf.join("secondchair.yml").exists());

        // Symlinked `.github/workflows/secondchair.yml`.
        let repo4 = tempdir().unwrap();
        fs::create_dir_all(repo4.path().join(".github/workflows")).unwrap();
        symlink(&target, repo4.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();
        let err = run_init(
            repo4.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!repo4.path().join(REPO_CONFIG_FILENAME).exists());
        assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");

        // Post-preflight substitution of `.github/workflows` with a symlink.
        let repo5 = tempdir().unwrap();
        let wf_dir = repo5.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        let ext_swap = outside.path().join("swap_target");
        fs::create_dir(&ext_swap).unwrap();
        let swap_hook = || {
            let _ = fs::remove_dir(&wf_dir);
            symlink(&ext_swap, &wf_dir).unwrap();
        };
        let err = run_init_inner(
            repo5.path(),
            None,
            None,
            &InitArgs {
                force: false,
                no_workflow: false,
                ..Default::default()
            },
            &SystemClock,
            Some(&swap_hook),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!repo5.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!ext_swap.join("secondchair.yml").exists());

        // Explicit symlinked `--config` also returns exit 3 (`SymlinkRefused`).
        let repo6 = tempdir().unwrap();
        let real_cfg = outside.path().join("real.toml");
        fs::write(&real_cfg, render_starter_repo_config()).unwrap();
        let sym_cfg = repo6.path().join("custom.toml");
        symlink(&real_cfg, &sym_cfg).unwrap();
        let sym_err = run_init_with_config(
            repo6.path(),
            Some(&sym_cfg),
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(sym_err.exit_code(), 3);
        assert!(matches!(sym_err, CliError::SymlinkRefused { .. }));

        // Explicit `--config` pointing to `.github/workflows/secondchair.yml` fails before writing.
        let repo7 = tempdir().unwrap();
        let wf_target = repo7.path().join(WORKFLOW_RELATIVE_PATH);
        fs::create_dir_all(wf_target.parent().unwrap()).unwrap();
        let starter = render_starter_repo_config();
        fs::write(&wf_target, starter).unwrap();
        let conflict_err = run_init_with_config(
            repo7.path(),
            Some(&wf_target),
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(conflict_err.exit_code(), 2);
        assert!(matches!(
            conflict_err,
            CliError::Validation(ValidationError::InitConfigConflictsWithWorkflow)
        ));
        assert_eq!(fs::read_to_string(&wf_target).unwrap(), starter);
    }

    #[cfg(unix)]
    #[test]
    fn init_force_rolls_back_or_retains_backup_on_workflow_persist_failure() {
        if rustix::process::getuid().is_root() {
            return;
        }
        // 1. Workflow dir becomes unwritable right before workflow persist -> rollback restores original config.
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join(REPO_CONFIG_FILENAME);
        let wf_dir = dir.path().join(".github/workflows");
        let wf_path = wf_dir.join("secondchair.yml");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(&cfg_path, "original-config").unwrap();
        fs::write(&wf_path, "original-workflow").unwrap();
        let lock_wf = || {
            fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o555)).unwrap();
        };
        let err = run_init_inner(
            dir.path(),
            None,
            None,
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
            &SystemClock,
            None,
            Some(&lock_wf),
            None,
        )
        .unwrap_err();
        fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(err.exit_code(), 1);
        assert!(matches!(err, CliError::InitIo { .. }));
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), "original-config");
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), "original-workflow");

        // 2. Both workflow dir AND repo root become unwritable right before workflow persist ->
        //    rollback fails and retains backup file path on disk with original contents.
        let dir2 = tempdir().unwrap();
        let cfg_path2 = dir2.path().join(REPO_CONFIG_FILENAME);
        let wf_dir2 = dir2.path().join(".github/workflows");
        let wf_path2 = wf_dir2.join("secondchair.yml");
        fs::create_dir_all(&wf_dir2).unwrap();
        fs::write(&cfg_path2, "original-config-2").unwrap();
        fs::write(&wf_path2, "original-workflow-2").unwrap();
        let lock_both = || {
            fs::set_permissions(&wf_dir2, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(dir2.path(), fs::Permissions::from_mode(0o555)).unwrap();
        };
        let rb_err = run_init_inner(
            dir2.path(),
            None,
            None,
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
            &SystemClock,
            None,
            Some(&lock_both),
            None,
        )
        .unwrap_err();
        fs::set_permissions(dir2.path(), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&wf_dir2, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(rb_err.exit_code(), 1);
        let rb_err_msg = rb_err.to_string();
        let CliError::InitRollbackFailed {
            backup_path: Some(bak_path),
            ..
        } = rb_err
        else {
            panic!("expected InitRollbackFailed with backup_path, got {rb_err:?}");
        };
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), "original-config-2");
        assert!(
            rb_err_msg.contains(&bak_path.display().to_string()),
            "expected error message to include backup path: {rb_err_msg}"
        );
        let _ = fs::remove_file(&bak_path);

        // 3. Newly created `.secondchair.toml` (not overwriting) where workflow dir AND
        //    repo root become unwritable before workflow persist -> InitPartialFailure
        //    surfaces both the workflow error and the unlink error instead of hiding it.
        let dir3 = tempdir().unwrap();
        let cfg_path3 = dir3.path().join(REPO_CONFIG_FILENAME);
        let wf_dir3 = dir3.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir3).unwrap();
        let lock_dir3 = || {
            fs::set_permissions(&wf_dir3, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(dir3.path(), fs::Permissions::from_mode(0o555)).unwrap();
        };
        let partial_err = run_init_inner(
            dir3.path(),
            None,
            None,
            &InitArgs {
                force: false,
                no_workflow: false,
                ..Default::default()
            },
            &SystemClock,
            None,
            Some(&lock_dir3),
            None,
        )
        .unwrap_err();
        fs::set_permissions(dir3.path(), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&wf_dir3, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(partial_err.exit_code(), 1);
        let partial_msg = partial_err.to_string();
        assert!(
            matches!(partial_err, CliError::InitPartialFailure { .. }),
            "expected InitPartialFailure, got {partial_err:?}"
        );
        assert!(
            partial_msg.contains("failed to remove created file"),
            "expected unlink error in message: {partial_msg}"
        );
        assert!(cfg_path3.exists());
    }

    #[cfg(unix)]
    #[test]
    fn init_force_leaves_original_config_untouched_when_workflow_dir_unwritable() {
        // Root bypasses directory write permission checks.
        if rustix::process::getuid().is_root() {
            return;
        }
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join(REPO_CONFIG_FILENAME);
        let wf_dir = dir.path().join(".github/workflows");
        let wf_path = wf_dir.join("secondchair.yml");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(&cfg_path, "original-config").unwrap();
        fs::write(&wf_path, "original-workflow").unwrap();
        fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let err = run_init(
            dir.path(),
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 1);
        fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), "original-config");
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), "original-workflow");
    }

    #[cfg(unix)]
    #[test]
    fn init_rolls_back_or_retains_backups_when_sync_fails_after_preflight() {
        if rustix::process::getuid().is_root() {
            return;
        }
        // 1. Fresh repo: concurrent unmanaged `.coderabbit.yaml` written right before `apply_sync`
        //    causes `init` to fail with exit 3 and remove newly created config & workflow.
        let fresh = tempdir().unwrap();
        let plant_vendor = || {
            fs::write(fresh.path().join(".coderabbit.yaml"), "raced\n").unwrap();
        };
        let err = run_init_inner(
            fresh.path(),
            None,
            None,
            &InitArgs {
                force: false,
                no_workflow: false,
                ..Default::default()
            },
            &SystemClock,
            None,
            None,
            Some(&plant_vendor),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
        assert!(!fresh.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!fresh.path().join(WORKFLOW_RELATIVE_PATH).exists());
        assert!(!fresh.path().join(".github").exists());

        // 2. `--force` overwrite: `apply_sync` fails while parent dirs become unwritable ->
        //    returns `InitRollbackFailed` (exit 1) and retains the original backups on disk.
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join(REPO_CONFIG_FILENAME);
        let wf_dir = dir.path().join(".github/workflows");
        let wf_path = wf_dir.join("secondchair.yml");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(&cfg_path, "orig-cfg-sync").unwrap();
        fs::write(&wf_path, "orig-wf-sync").unwrap();
        let lock_before_sync = || {
            fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o555)).unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        };
        let rb_err = run_init_inner(
            dir.path(),
            None,
            None,
            &InitArgs {
                force: true,
                no_workflow: false,
                ..Default::default()
            },
            &SystemClock,
            None,
            None,
            Some(&lock_before_sync),
        )
        .unwrap_err();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&wf_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(rb_err.exit_code(), 1);
        let msg = rb_err.to_string();
        assert!(msg.contains("sync vendor configs"), "msg={msg}");
        let CliError::InitRollbackFailed {
            backup_path: Some(bak_path),
            ..
        } = rb_err
        else {
            panic!("expected InitRollbackFailed with backup_path, got {rb_err:?}");
        };
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), "orig-wf-sync");
        assert!(msg.contains("backup retained at"), "msg={msg}");

        // 3. Deterministic read-only `.secondchair/` fails while staging `sync.lock` in Phase 2
        //    before writing any vendor configs, and `init` rolls back config + workflow cleanly.
        let ro_lock = tempdir().unwrap();
        let sc_dir = ro_lock.path().join(".secondchair");
        fs::create_dir_all(&sc_dir).unwrap();
        fs::set_permissions(&sc_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_err = run_init(
            ro_lock.path(),
            &InitArgs {
                force: false,
                no_workflow: false,
                ..Default::default()
            },
        )
        .unwrap_err();
        fs::set_permissions(&sc_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            matches!(ro_err, CliError::Sync(_)),
            "expected bare CliError::Sync when nothing was written, got {ro_err:?}"
        );
        assert_eq!(ro_err.exit_code(), 1);
        assert!(!ro_lock.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!ro_lock.path().join(".github").exists());
        assert!(!ro_lock.path().join(".coderabbit.yaml").exists());
        assert!(!ro_lock.path().join(".greptile").exists());
        assert!(!sc_dir.join("sync.lock").exists());

        // 4. Mid-flight sync leftovers surface `InitPartialFailure` (or append to rollback error).
        let partial = combine_rollback_errors(
            "sync vendor configs",
            CliError::InitIo {
                path: PathBuf::from(".greptile/config.json"),
                source: std::io::Error::other("boom"),
            },
            [RollbackFailure::Partial {
                path: PathBuf::from(".coderabbit.yaml"),
                detail: Some("sync already wrote .coderabbit.yaml before failing".to_owned()),
            }],
        );
        assert!(matches!(partial, CliError::InitPartialFailure { .. }));
        assert!(partial.to_string().contains(".coderabbit.yaml"));
    }

    #[test]
    fn init_action_repo_and_ref_overrides_and_validation() {
        let dir = tempdir().unwrap();
        let sha = "72b1f23136e9f946ca754eea7234e1887af67161";

        let (report, warnings) = run_init(
            dir.path(),
            &InitArgs {
                action_repo: Some("fork-owner/secondchair".to_owned()),
                action_ref: Some(sha.to_owned()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(report.workflow_path.is_some());
        let written = fs::read_to_string(dir.path().join(WORKFLOW_RELATIVE_PATH)).unwrap();
        assert!(written.contains(&format!("uses: fork-owner/secondchair@{sha}")));
        assert!(!written.contains(DEFAULT_ACTION_REPO));
        assert!(warnings.iter().any(|w| w.contains("actions/checkout@v6")));
        assert!(!warnings.iter().any(|w| w.contains(sha)));

        let bad_dir = tempdir().unwrap();
        for bad_repo in ["onlyowner", "../evil/repo", "bad repo/name", "a/b/c"] {
            let err = run_init(
                bad_dir.path(),
                &InitArgs {
                    action_repo: Some(bad_repo.to_owned()),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(matches!(
                err,
                CliError::Validation(ValidationError::InvalidActionRepo)
            ));
            assert!(!err.to_string().contains(bad_repo));
        }
        for bad_ref in [
            "main",
            "v0.1",
            "v0.1.0\nrun: id",
            "v0.1.0..v0.2.0",
            "72B1F23136E9F946CA754EEA7234E1887AF67161",
            "v0.1.0-",
        ] {
            let err = run_init(
                bad_dir.path(),
                &InitArgs {
                    action_ref: Some(bad_ref.to_owned()),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(matches!(
                err,
                CliError::Validation(ValidationError::InvalidActionRef)
            ));
            assert!(!err.to_string().contains(bad_ref));
        }
        assert!(!bad_dir.path().join(REPO_CONFIG_FILENAME).exists());
        assert!(!bad_dir.path().join(".github").exists());
        assert!(is_valid_action_ref("v0.1.0-alpha.3"));
        assert!(is_valid_action_ref(sha));
    }

    #[test]
    fn snapshot_existing_file_rejects_oversized_and_preserves_mode() {
        let dir = tempdir().unwrap();
        let oversized = dir.path().join("oversized.toml");
        let max_len = usize::try_from(MAX_INIT_SNAPSHOT_BYTES).unwrap();
        fs::write(&oversized, vec![b'x'; max_len + 1]).unwrap();
        let err = snapshot_existing_file(&oversized).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(matches!(
            err,
            CliError::InitIo { ref source, .. } if source.kind() == ErrorKind::InvalidData
        ));

        let regular = dir.path().join("existing.toml");
        fs::write(&regular, b"orig-content").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&regular, fs::Permissions::from_mode(0o600)).unwrap();
        let snap = snapshot_existing_file(&regular).unwrap();
        assert_eq!(fs::read(snap.path()).unwrap(), b"orig-content");
        #[cfg(unix)]
        assert_eq!(
            snap.as_file().metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_existing_file_rejects_non_regular_and_rollback_refuses_symlink() {
        use std::os::unix::fs::symlink;
        use std::process::Command;

        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();

        // FIFO must fail immediately with exit 3 (`SymlinkRefused`) without blocking.
        let fifo = dir.path().join("pipe.toml");
        let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(status.success(), "mkfifo failed");
        let fifo_err = snapshot_existing_file(&fifo).unwrap_err();
        assert_eq!(fifo_err.exit_code(), 3);
        assert!(matches!(fifo_err, CliError::SymlinkRefused { .. }));

        // Directory also fails with exit 3 (`SymlinkRefused`).
        let sub = dir.path().join("dir.toml");
        fs::create_dir(&sub).unwrap();
        let dir_err = snapshot_existing_file(&sub).unwrap_err();
        assert_eq!(dir_err.exit_code(), 3);
        assert!(matches!(dir_err, CliError::SymlinkRefused { .. }));

        // Symlink placed at target path before rollback must NOT be silently replaced,
        // and the backup file must be retained on disk with original contents.
        let victim = outside.path().join("victim.toml");
        fs::write(&victim, "victim-untouched").unwrap();
        let target = dir.path().join(REPO_CONFIG_FILENAME);
        let backup = fs_guard::stage_temp_file(&target, b"orig-backup", 0o644).unwrap();
        symlink(&victim, &target).unwrap();

        let Err(err) = rollback_init_file(&target, Some(backup), CreatedTarget::None, &[]) else {
            panic!("rollback must refuse to overwrite a symlink");
        };
        let RollbackFailure::RestoreFailed {
            backup_path: Some(retained_path),
            ..
        } = err
        else {
            panic!("expected RestoreFailed with retained backup_path");
        };
        assert!(
            fs::symlink_metadata(&target)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "victim-untouched");
        assert_eq!(fs::read_to_string(&retained_path).unwrap(), "orig-backup");
        let _ = fs::remove_file(&retained_path);
    }

    #[test]
    fn upgrade_and_check_workflow_preserve_sha_pins_and_trigger_mode_and_backup_exclusively() {
        use crate::clock::test_support::FixedClock;
        use chrono::TimeZone;

        let checkout_sha = "d23441a48e516b6c34aea4fa41551a30e30af803";
        let action_sha = "e04269220b5d1945ee5afe0d9aa89ac2e300feea";
        let clock = FixedClock::new(
            chrono::Utc
                .with_ymd_and_hms(2026, 12, 28, 12, 0, 0)
                .unwrap(),
        );
        let expected_ts = clock.now().timestamp();

        // 1. v1 `pull_request` workflow with full 40-char SHA pins & inline version comments.
        let dir = tempdir().unwrap();
        let cfg_text = render_starter_repo_config();
        fs::write(dir.path().join(REPO_CONFIG_FILENAME), cfg_text).unwrap();
        let wf_dir = dir.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        let wf_path = wf_dir.join("secondchair.yml");
        let cfg = RepoConfig::from_toml_str(cfg_text).unwrap();
        let v1_pinned = render_workflow(&cfg)
            .strip_prefix("# secondchair-workflow-template: v2\n")
            .unwrap()
            .replace(
                &format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\""),
                "- cron: \"*/15 * * * *\"",
            )
            .replace(
                "uses: actions/checkout@v6 # Node 24; pin to full commit SHA in production",
                &format!("uses: actions/checkout@{checkout_sha} # v6.1.0"),
            )
            .replace(
                &format!("uses: {DEFAULT_ACTION_REPO}@{DEFAULT_ACTION_REF} # pin to full commit SHA in production"),
                &format!("uses: {DEFAULT_ACTION_REPO}@{action_sha} # v0.2.3"),
            );
        fs::write(&wf_path, &v1_pinned).unwrap();

        // `--check-workflow` reports exit 4 drift with zero writes.
        let drift_err = run_init_with_context(
            dir.path(),
            None,
            None,
            &InitArgs {
                check_workflow: true,
                ..Default::default()
            },
            &clock,
        )
        .unwrap_err();
        assert_eq!(drift_err.exit_code(), 4);
        assert!(matches!(drift_err, CliError::WorkflowDrift { .. }));
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), v1_pinned);
        assert_eq!(fs::read_dir(&wf_dir).unwrap().count(), 1);

        // `--upgrade-workflow --dry-run` emits unified diff with zero writes.
        let (dry_report, dry_warnings) = run_init_with_context(
            dir.path(),
            None,
            None,
            &InitArgs {
                upgrade_workflow: true,
                dry_run: true,
                ..Default::default()
            },
            &clock,
        )
        .unwrap();
        assert_eq!(dry_report.mode, Some(InitMode::UpgradeWorkflow));
        assert_eq!(dry_report.dry_run, Some(true));
        assert!(dry_report.files_written.is_empty());
        assert!(dry_report.workflow_backup.is_none());
        let diff = dry_report.workflow_diff.as_deref().unwrap();
        assert!(diff.contains("--- a/.github/workflows/secondchair.yml"));
        assert!(diff.contains("+++ b/.github/workflows/secondchair.yml"));
        assert!(diff.contains("+# secondchair-workflow-template: v2"));
        assert!(diff.contains("-    - cron: \"*/15 * * * *\""));
        assert!(diff.contains(&format!("+    - cron: \"{DEFAULT_WORKFLOW_CRON}\"")));
        // Both actions are pinned to full SHAs -> no pin warning!
        assert!(
            !dry_warnings.iter().any(|w| w.contains("commit SHA")),
            "unexpected pin warning when both SHAs are pinned: {dry_warnings:?}"
        );
        assert_eq!(fs::read_to_string(&wf_path).unwrap(), v1_pinned);
        assert_eq!(fs::read_dir(&wf_dir).unwrap().count(), 1);

        // Real `--upgrade-workflow` writes exclusive `.bak.<unix>` and upgrades atomically.
        let (up_report, up_warnings) = run_init_with_context(
            dir.path(),
            None,
            None,
            &InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
            &clock,
        )
        .unwrap();
        assert_eq!(up_report.files_written, vec![WORKFLOW_RELATIVE_PATH]);
        assert!(up_report.overwrote);
        let expected_bak = format!("{WORKFLOW_RELATIVE_PATH}.bak.{expected_ts}");
        assert_eq!(
            up_report.workflow_backup.as_deref(),
            Some(expected_bak.as_str())
        );
        assert_eq!(
            fs::read_to_string(dir.path().join(&expected_bak)).unwrap(),
            v1_pinned
        );
        let upgraded = fs::read_to_string(&wf_path).unwrap();
        assert!(upgraded.starts_with("# secondchair-workflow-template: v2\n"));
        assert!(upgraded.contains(&format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\"")));
        assert!(upgraded.contains(&format!("uses: actions/checkout@{checkout_sha} # v6.1.0")));
        assert!(upgraded.contains(&format!(
            "uses: {DEFAULT_ACTION_REPO}@{action_sha} # v0.2.3"
        )));
        assert!(up_warnings.is_empty(), "warnings={up_warnings:?}");

        // `--check-workflow` with explicit `--action-ref <same-sha>` preserves inline comment
        // and exits 0 (no false drift).
        let (same_sha_chk, _) = run_init_with_context(
            dir.path(),
            None,
            None,
            &InitArgs {
                check_workflow: true,
                action_ref: Some(action_sha.to_owned()),
                ..Default::default()
            },
            &clock,
        )
        .unwrap();
        assert_eq!(same_sha_chk.mode, Some(InitMode::CheckWorkflow));

        // `--check-workflow` now exits 0, and re-running `--upgrade-workflow` is a clean no-op
        // creating no second backup.
        let (chk_report, _) = run_init_with_context(
            dir.path(),
            None,
            None,
            &InitArgs {
                check_workflow: true,
                ..Default::default()
            },
            &clock,
        )
        .unwrap();
        assert_eq!(chk_report.mode, Some(InitMode::CheckWorkflow));
        assert_eq!(
            chk_report.workflow_trigger_mode,
            Some(WorkflowTriggerMode::PullRequest)
        );
        let (noop_report, _) = run_init_with_context(
            dir.path(),
            None,
            None,
            &InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
            &clock,
        )
        .unwrap();
        assert!(noop_report.files_written.is_empty());
        assert!(noop_report.workflow_backup.is_none());
        assert_eq!(fs::read_dir(&wf_dir).unwrap().count(), 2);

        // 2. v1 `pull_request_target` workflow preserves `pull_request_target` and warns on
        //    `forks = false`, or stays clean when `forks = true`.
        let prt_dir = tempdir().unwrap();
        let forks_cfg = "schema_version = 1\n[triggers.dispatch]\nforks = true\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n";
        fs::write(prt_dir.path().join(REPO_CONFIG_FILENAME), forks_cfg).unwrap();
        let prt_wf_dir = prt_dir.path().join(".github/workflows");
        fs::create_dir_all(&prt_wf_dir).unwrap();
        let prt_wf_path = prt_wf_dir.join("secondchair.yml");
        let parsed_forks = RepoConfig::from_toml_str(forks_cfg).unwrap();
        let v1_prt = render_workflow(&parsed_forks)
            .strip_prefix("# secondchair-workflow-template: v2\n")
            .unwrap()
            .replace("  pull_request:\n", "  pull_request_target:\n")
            .replace(
                &format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\""),
                "- cron: \"*/15 * * * *\"",
            )
            .replace(
                "uses: actions/checkout@v6 # Node 24; pin to full commit SHA in production",
                &format!("uses: actions/checkout@{checkout_sha}"),
            );
        fs::write(&prt_wf_path, &v1_prt).unwrap();

        let (prt_up, prt_warnings) = run_init_with_context(
            prt_dir.path(),
            None,
            None,
            &InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
            &clock,
        )
        .unwrap();
        assert_eq!(
            prt_up.workflow_trigger_mode,
            Some(WorkflowTriggerMode::PullRequestTarget)
        );
        assert!(prt_up.workflow_lint.is_empty());
        // Checkout is pinned, secondchair is tag -> only secondchair pin warning!
        assert!(
            prt_warnings
                .iter()
                .any(|w| w.contains(DEFAULT_ACTION_REPO) && !w.contains("actions/checkout"))
        );
        let upgraded_prt = fs::read_to_string(&prt_wf_path).unwrap();
        assert!(upgraded_prt.contains("  pull_request_target:\n"));
        assert!(!upgraded_prt.contains("  pull_request:\n"));
        assert!(upgraded_prt.contains(&format!("uses: actions/checkout@{checkout_sha}\n")));

        // Subsequent `--check-workflow` on upgraded `pull_request_target` workflow is clean!
        run_init_with_context(
            prt_dir.path(),
            None,
            None,
            &InitArgs {
                check_workflow: true,
                ..Default::default()
            },
            &clock,
        )
        .unwrap();
    }

    #[test]
    fn upgrade_and_check_fail_closed_on_unmanaged_edits_and_unsafe_fork_checkout() {
        let dir = tempdir().unwrap();
        let cfg_text = render_starter_repo_config();
        fs::write(dir.path().join(REPO_CONFIG_FILENAME), cfg_text).unwrap();
        let cfg = RepoConfig::from_toml_str(cfg_text).unwrap();
        let wf_dir = dir.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        let wf_path = wf_dir.join("secondchair.yml");
        let base_wf = render_workflow(&cfg);

        // 1. Unrecognized job -> exit 3, file untouched, no backup.
        let with_extra_job = format!(
            "{base_wf}\n  custom:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n"
        );
        fs::write(&wf_path, &with_extra_job).unwrap();
        for args in [
            InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
            InitArgs {
                check_workflow: true,
                ..Default::default()
            },
        ] {
            let err = run_init(dir.path(), &args).unwrap_err();
            assert_eq!(err.exit_code(), 3);
            assert!(matches!(err, CliError::UnmanagedWorkflow { .. }));
            assert_eq!(fs::read_to_string(&wf_path).unwrap(), with_extra_job);
            assert_eq!(fs::read_dir(&wf_dir).unwrap().count(), 1);
        }

        // 2. Custom `run:` step -> exit 3, file untouched, no backup.
        let with_run_step = format!("{base_wf}\n      - run: echo custom-check\n");
        fs::write(&wf_path, &with_run_step).unwrap();
        for args in [
            InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
            InitArgs {
                check_workflow: true,
                ..Default::default()
            },
        ] {
            let err = run_init(dir.path(), &args).unwrap_err();
            assert_eq!(err.exit_code(), 3);
            assert!(matches!(err, CliError::UnmanagedWorkflow { .. }));
            assert_eq!(fs::read_to_string(&wf_path).unwrap(), with_run_step);
            assert_eq!(fs::read_dir(&wf_dir).unwrap().count(), 1);
        }

        // 3. `pull_request_target` + `head.sha` checkout -> loud UnsafeWorkflow (exit 3), zero writes.
        let unsafe_wf = base_wf
            .replace("  pull_request:\n", "  pull_request_target:\n")
            .replace(
                "ref: ${{ github.event.repository.default_branch }}",
                "ref: ${{ github.event.pull_request.head.sha }}",
            );
        fs::write(&wf_path, &unsafe_wf).unwrap();
        for args in [
            InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
            InitArgs {
                check_workflow: true,
                ..Default::default()
            },
        ] {
            let err = run_init(dir.path(), &args).unwrap_err();
            assert_eq!(err.exit_code(), 3);
            assert!(matches!(err, CliError::UnsafeWorkflow { .. }));
            assert!(err.to_string().contains("Non-Goal #8"));
            assert_eq!(fs::read_to_string(&wf_path).unwrap(), unsafe_wf);
            assert_eq!(fs::read_dir(&wf_dir).unwrap().count(), 1);
        }
    }

    #[cfg(unix)]
    #[test]
    fn workflow_lifecycle_refuses_symlink_to_config_with_exit_3_and_post_preflight_swap_before_backup()
     {
        use std::os::unix::fs::symlink;

        // 1. Symlinked workflow pointing directly to `.secondchair.toml` must exit 3 (`SymlinkRefused`),
        //    NOT exit 2 (`InitConfigConflictsWithWorkflow`).
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join(REPO_CONFIG_FILENAME);
        fs::write(&cfg_path, render_starter_repo_config()).unwrap();
        let wf_dir = dir.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        let wf_path = wf_dir.join("secondchair.yml");
        symlink(&cfg_path, &wf_path).unwrap();

        for args in [
            InitArgs {
                check_workflow: true,
                ..Default::default()
            },
            InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
        ] {
            let err = run_init(dir.path(), &args).unwrap_err();
            assert_eq!(err.exit_code(), 3);
            assert!(matches!(err, CliError::SymlinkRefused { .. }));
        }

        // 2. Post-preflight swap of `workflow_path` to a symlink must refuse with exit 3 BEFORE
        //    creating any orphaned `.bak.<unix>` file.
        let dir2 = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let victim = outside.path().join("victim.yml");
        fs::write(&victim, "untouched\n").unwrap();
        let starter = render_starter_repo_config();
        fs::write(dir2.path().join(REPO_CONFIG_FILENAME), starter).unwrap();
        let wf_dir2 = dir2.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir2).unwrap();
        let wf_path2 = wf_dir2.join("secondchair.yml");
        let cfg = RepoConfig::from_toml_str(starter).unwrap();
        let v1_wf = render_workflow(&cfg)
            .strip_prefix("# secondchair-workflow-template: v2\n")
            .unwrap()
            .replace(
                &format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\""),
                "- cron: \"*/15 * * * *\"",
            );
        fs::write(&wf_path2, &v1_wf).unwrap();

        let swap_wf = || {
            fs::remove_file(&wf_path2).unwrap();
            symlink(&victim, &wf_path2).unwrap();
        };
        let swap_err = run_init_inner(
            dir2.path(),
            None,
            None,
            &InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
            &SystemClock,
            Some(&swap_wf),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(swap_err.exit_code(), 3);
        assert!(matches!(swap_err, CliError::SymlinkRefused { .. }));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "untouched\n");
        let entries: Vec<_> = fs::read_dir(&wf_dir2)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries,
            vec!["secondchair.yml"],
            "expected zero orphaned backup files after symlink swap, found {entries:?}"
        );
    }

    #[test]
    fn render_workflow_rejects_control_and_line_separator_chars_in_uses_comments() {
        let cfg = RepoConfig::from_toml_str(render_starter_repo_config()).unwrap();
        let sha = "e04269220b5d1945ee5afe0d9aa89ac2e300feea";

        for bad_comment in [
            "v0.3.0\n      - run: echo pwned",
            "v0.3.0\r\n      - run: echo pwned",
            "v0.3.0\u{0085}injected",
            "v0.3.0\u{2028}injected",
            "v0.3.0\u{2029}injected",
            "v0.3.0\tcomment",
            "   ",
        ] {
            let rendered = render_workflow_with_options(
                &cfg,
                &WorkflowRenderOptions {
                    trigger_mode: WorkflowTriggerMode::PullRequest,
                    checkout_ref: sha,
                    checkout_comment: Some(bad_comment),
                    action_repo: DEFAULT_ACTION_REPO,
                    action_ref: sha,
                    action_comment: Some(bad_comment),
                },
            );
            assert!(
                rendered.contains(&format!("      - uses: {DEFAULT_CHECKOUT_ACTION}@{sha}\n")),
                "expected unsafe checkout comment {bad_comment:?} to be omitted"
            );
            assert!(
                rendered.contains(&format!("      - uses: {DEFAULT_ACTION_REPO}@{sha}\n")),
                "expected unsafe action comment {bad_comment:?} to be omitted"
            );
            assert!(
                !rendered.contains("echo pwned") && !rendered.contains("injected"),
                "unsafe comment content leaked into rendered workflow"
            );
        }

        let safe = render_workflow_with_options(
            &cfg,
            &WorkflowRenderOptions {
                trigger_mode: WorkflowTriggerMode::PullRequest,
                checkout_ref: sha,
                checkout_comment: Some(" v6.1.0 "),
                action_repo: DEFAULT_ACTION_REPO,
                action_ref: sha,
                action_comment: Some("v0.3.0"),
            },
        );
        assert!(safe.contains(&format!(
            "      - uses: {DEFAULT_CHECKOUT_ACTION}@{sha} # v6.1.0\n"
        )));
        assert!(safe.contains(&format!(
            "      - uses: {DEFAULT_ACTION_REPO}@{sha} # v0.3.0\n"
        )));
    }

    #[test]
    fn upgrade_workflow_aborts_without_clobbering_concurrent_edits() {
        let starter = render_starter_repo_config();
        let cfg = RepoConfig::from_toml_str(starter).unwrap();
        let v1_wf = render_workflow(&cfg)
            .strip_prefix("# secondchair-workflow-template: v2\n")
            .unwrap()
            .replace(
                &format!("- cron: \"{DEFAULT_WORKFLOW_CRON}\""),
                "- cron: \"*/15 * * * *\"",
            );
        let concurrent_edit = format!("{v1_wf}\n# concurrent user edit\n");

        // 1. Concurrent in-place edit after preflight aborts BEFORE writing any `.bak.<unix>`.
        let dir1 = tempdir().unwrap();
        fs::write(dir1.path().join(REPO_CONFIG_FILENAME), starter).unwrap();
        let wf_dir1 = dir1.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir1).unwrap();
        let wf_path1 = wf_dir1.join("secondchair.yml");
        fs::write(&wf_path1, &v1_wf).unwrap();

        let edit_before_backup = || {
            fs::write(&wf_path1, &concurrent_edit).unwrap();
        };
        let err1 = run_init_inner(
            dir1.path(),
            None,
            None,
            &InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
            &SystemClock,
            Some(&edit_before_backup),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(err1.exit_code(), 3);
        assert!(matches!(err1, CliError::UnmanagedWorkflow { .. }));
        assert_eq!(fs::read_to_string(&wf_path1).unwrap(), concurrent_edit);
        let entries1: Vec<_> = fs::read_dir(&wf_dir1)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            entries1,
            vec!["secondchair.yml"],
            "expected no backup when workflow changed before backup, found {entries1:?}"
        );

        // 2. Concurrent in-place edit between backup and persist aborts BEFORE replacing workflow.
        let dir2 = tempdir().unwrap();
        fs::write(dir2.path().join(REPO_CONFIG_FILENAME), starter).unwrap();
        let wf_dir2 = dir2.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir2).unwrap();
        let wf_path2 = wf_dir2.join("secondchair.yml");
        fs::write(&wf_path2, &v1_wf).unwrap();

        let edit_before_persist = || {
            fs::write(&wf_path2, &concurrent_edit).unwrap();
        };
        let err2 = run_init_inner(
            dir2.path(),
            None,
            None,
            &InitArgs {
                upgrade_workflow: true,
                ..Default::default()
            },
            &SystemClock,
            None,
            Some(&edit_before_persist),
            None,
        )
        .unwrap_err();
        assert_eq!(err2.exit_code(), 3);
        assert!(matches!(err2, CliError::UnmanagedWorkflow { .. }));
        assert_eq!(
            fs::read_to_string(&wf_path2).unwrap(),
            concurrent_edit,
            "concurrent edit must not be clobbered by upgrade"
        );
    }
}
