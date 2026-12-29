//! Fail-closed linear scanner, managed-anchor validator, and shared fork-safety
//! lint for `.github/workflows/secondchair.yml` (`ADR-002`, `Non-Goal #6`,
//! `Non-Goal #8`, Design Fork #6).
//!
//! Operates strictly via a single-pass linear line scanner with zero YAML
//! parser crates and zero regexes, shared by `secondchair init`
//! (`--upgrade-workflow` / `--check-workflow`) and `secondchair doctor`.
//! Never embeds raw workflow contents in errors or lint messages.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::cli::init::{DEFAULT_ACTION_REPO, WORKFLOW_RELATIVE_PATH};
use crate::config::{REPO_CONFIG_FILENAME, RepoConfig, RepoProviderConfig};
use crate::types::RepoSlug;

/// Current `.github/workflows/secondchair.yml` template version.
pub const WORKFLOW_TEMPLATE_VERSION: u32 = 2;

/// Template version header emitted on line 1 of rendered v2 workflows.
pub const WORKFLOW_TEMPLATE_HEADER: &str = "# secondchair-workflow-template: v2";

/// Prefix recognized for template version headers.
const WORKFLOW_TEMPLATE_HEADER_PREFIX: &str = "# secondchair-workflow-template:";

/// Deterministic off-minute cron cadence emitted by v2 workflows (avoids
/// top-of-quarter-hour contention; GitHub `schedule` still offers no hard SLA).
pub const DEFAULT_WORKFLOW_CRON: &str = "7,22,37,52 * * * *";

/// Legacy v1 cron cadence accepted by managed-workflow validation during upgrade.
pub const LEGACY_WORKFLOW_CRON: &str = "*/15 * * * *";

/// Canonical `actions/checkout` target name.
pub const DEFAULT_CHECKOUT_ACTION: &str = "actions/checkout";

/// Default `actions/checkout` tag when no full commit SHA is pinned.
pub const DEFAULT_CHECKOUT_REF: &str = "v6";

/// Default `actions/checkout` inline comment when using the default tag.
pub const DEFAULT_CHECKOUT_TAG_COMMENT: &str = "Node 24; pin to full commit SHA in production";

/// Default `secondchair` action inline comment when using a tag ref.
pub const DEFAULT_ACTION_TAG_COMMENT: &str = "pin to full commit SHA in production";

/// Legacy alpha.1/alpha.2 placeholder action repo upgraded to [`DEFAULT_ACTION_REPO`].
pub(crate) const LEGACY_PLACEHOLDER_ACTION_REPO: &str = "<owner>/secondchair";

/// Managed `actions/checkout` `with.ref` expression (never checks out PR head).
const MANAGED_CHECKOUT_REF: &str = "${{ github.event.repository.default_branch }}";

/// Managed `actions/checkout` `with:` keys.
const MANAGED_CHECKOUT_WITH_KEYS: &[&str] = &[
    "ref",
    "sparse-checkout",
    "sparse-checkout-cone-mode",
    "persist-credentials",
];

/// Managed `secondchair` action `with:` key-value pairs emitted by `render_workflow`.
const MANAGED_ACTION_WITH_ENTRIES: &[(&str, &str)] = &[
    ("github-read-token", "${{ github.token }}"),
    (
        "github-write-token",
        "${{ secrets.SECONDCHAIR_GITHUB_TOKEN }}",
    ),
    ("event-name", "${{ github.event_name }}"),
    ("event-action", "${{ github.event.action }}"),
    (
        "pr-number",
        "${{ github.event.pull_request.number || github.event.issue.number || github.event.check_run.pull_requests[0].number || inputs.pr }}",
    ),
    (
        "commit-sha",
        "${{ github.event.check_run.head_sha || github.event.sha }}",
    ),
    ("dispatch-mode", "${{ inputs.mode }}"),
    ("reset-provider", "${{ inputs.provider }}"),
    ("reset-clear-pending", "${{ inputs.clear_pending }}"),
];

/// Managed `on:` event keys.
const MANAGED_ON_EVENTS: &[&str] = &[
    "pull_request",
    "pull_request_target",
    "issue_comment",
    "pull_request_review",
    "check_run",
    "schedule",
    "workflow_dispatch",
];

/// Managed `workflow_dispatch.inputs` definitions emitted by `render_workflow`.
const MANAGED_DISPATCH_INPUT_SPECS: &[(&str, &[(&str, &str)])] = &[
    (
        "mode",
        &[
            ("type", "choice"),
            ("options", "reconcile-all,dispatch,status,reset"),
            ("default", "reconcile-all"),
        ],
    ),
    ("pr", &[("type", "string"), ("required", "false")]),
    ("provider", &[("type", "string"), ("required", "false")]),
    (
        "clear_pending",
        &[("type", "boolean"), ("default", "false")],
    ),
];

/// Managed read-only workflow permissions (`ADR-003`).
const MANAGED_PERMISSIONS: &[(&str, &str)] = &[
    ("contents", "read"),
    ("checks", "read"),
    ("statuses", "read"),
    ("pull-requests", "read"),
    ("issues", "read"),
];

/// PR webhook trigger mode preserved across non-destructive workflow upgrades.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowTriggerMode {
    PullRequest,
    PullRequestTarget,
}

/// Parsed `uses:` reference extracted from a workflow step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedUses {
    /// Action path before `@` (e.g. `"actions/checkout"`, `"eshaffer321/secondchair"`).
    pub target: String,
    /// Git ref after `@` (e.g. `"v6"`, or a 40/64-char lowercase hex commit SHA).
    pub git_ref: String,
    /// Sanitized single-line trailing `# <comment>` preserved on full-SHA pins.
    pub comment: Option<String>,
    /// `true` when `git_ref` is a full 40- or 64-character lowercase hex SHA.
    pub is_full_sha: bool,
}

/// Parsed step under `jobs.<name>.steps`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedStep {
    pub job: String,
    pub index: usize,
    pub has_run: bool,
    pub uses: Option<ScannedUses>,
    pub with: BTreeMap<String, String>,
    pub env: BTreeMap<String, String>,
    /// Step-level keys outside `{uses, with, env}` (including `run`).
    pub other_keys: BTreeSet<String>,
}

/// Parsed job under top-level `jobs:`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedJob {
    pub name: String,
    pub runs_on: Option<String>,
    pub has_if: bool,
    pub if_body: Option<String>,
    pub has_concurrency: bool,
    pub concurrency_is_inline: bool,
    pub concurrency: BTreeMap<String, String>,
    pub steps: Vec<ScannedStep>,
    /// Job-level keys outside `{runs-on, if, concurrency, steps}`.
    pub other_keys: BTreeSet<String>,
}

/// Result of linearly scanning `.github/workflows/secondchair.yml` without a
/// YAML parser crate (`ADR-002`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedWorkflow {
    pub template_version: Option<u32>,
    pub name: Option<String>,
    pub top_level_keys: BTreeSet<String>,
    pub on_is_inline: bool,
    pub on_events: BTreeSet<String>,
    pub on_event_subkeys: BTreeMap<String, BTreeSet<String>>,
    pub on_event_types: BTreeMap<String, String>,
    pub workflow_dispatch_inputs: BTreeSet<String>,
    pub workflow_dispatch_input_props: BTreeMap<String, BTreeMap<String, String>>,
    pub schedule_crons: Vec<String>,
    pub schedule_has_other_keys: bool,
    pub permissions_is_inline: bool,
    pub permissions: BTreeMap<String, String>,
    pub jobs: Vec<ScannedJob>,
    pub has_duplicate_keys: bool,
}

/// Sanitized error returned when [`scan_workflow`] cannot unambiguously scan a
/// workflow file. Never embeds raw YAML text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowScanError {
    InvalidTemplateHeader,
    UnsupportedYamlSyntax(&'static str),
}

impl WorkflowScanError {
    /// Returns a static, secret-free diagnostic reason.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::InvalidTemplateHeader => {
                "invalid or duplicate `# secondchair-workflow-template:` header"
            }
            Self::UnsupportedYamlSyntax(msg) => msg,
        }
    }
}

/// Severity level for [`WorkflowLintFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowLintSeverity {
    Warning,
    Error,
}

/// Classification for shared workflow/config fork-safety lint findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowLintKind {
    /// `triggers.dispatch.forks = true` paired with `pull_request` (secrets omitted on fork PRs).
    ForksEnabledWithPullRequest,
    /// `pull_request_target` paired with `triggers.dispatch.forks = false` (fork PRs skipped).
    PullRequestTargetWithForksDisabled,
    /// Non-Goal #8 violation: `pull_request_target` paired with PR-head checkout in `actions/checkout`.
    PullRequestTargetChecksOutPrHead,
}

/// Deterministic, secret-free finding emitted by [`lint_workflow_and_config`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkflowLintFinding {
    pub path: String,
    pub severity: WorkflowLintSeverity,
    pub kind: WorkflowLintKind,
    pub message: String,
}

/// Validated managed-workflow properties preserved across upgrades and checked
/// for drift.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedWorkflowState {
    pub template_version: Option<u32>,
    pub trigger_mode: WorkflowTriggerMode,
    pub checkout_uses: ScannedUses,
    pub action_uses: ScannedUses,
}

/// Returns `true` when `raw` is a full 40- or 64-character lowercase hex commit SHA.
#[must_use]
pub fn is_commit_sha(raw: &str) -> bool {
    matches!(raw.len(), 40 | 64)
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parsed `vX.Y.Z[-prerelease]` tag supporting SemVer 2.0.0 comparison without
/// external crates or fixed-width integer limits (matching `action.yml`'s `tag_re`).
#[derive(Debug, Clone)]
pub(crate) struct SemVerTag {
    pub(crate) major: String,
    pub(crate) minor: String,
    pub(crate) patch: String,
    pub(crate) prerelease: Option<String>,
    pub(crate) raw: String,
}

impl PartialEq for SemVerTag {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for SemVerTag {}

/// Compares two non-empty ASCII digit strings numerically without fixed-width limits.
fn compare_ascii_uint(a: &str, b: &str) -> std::cmp::Ordering {
    let a_norm = a.trim_start_matches('0');
    let b_norm = b.trim_start_matches('0');
    a_norm
        .len()
        .cmp(&b_norm.len())
        .then_with(|| a_norm.cmp(b_norm))
}

impl Ord for SemVerTag {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        compare_ascii_uint(&self.major, &other.major)
            .then_with(|| compare_ascii_uint(&self.minor, &other.minor))
            .then_with(|| compare_ascii_uint(&self.patch, &other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            })
    }
}

impl PartialOrd for SemVerTag {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let mut a_parts = a.split('.');
    let mut b_parts = b.split('.');
    loop {
        match (a_parts.next(), b_parts.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ai), Some(bi)) => {
                let a_num = !ai.is_empty() && ai.bytes().all(|b| b.is_ascii_digit());
                let b_num = !bi.is_empty() && bi.bytes().all(|b| b.is_ascii_digit());
                let ord = match (a_num, b_num) {
                    (true, true) => compare_ascii_uint(ai, bi),
                    (true, false) => Ordering::Less,
                    (false, true) => Ordering::Greater,
                    (false, false) => ai.cmp(bi),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// Parses a `vX.Y.Z` (with optional `-prerelease`) Git tag per `action.yml`'s
/// `tag_re` contract.
#[must_use]
pub(crate) fn parse_semver_tag(raw: &str) -> Option<SemVerTag> {
    let rest = raw.strip_prefix('v')?;
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (rest, None),
    };
    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some()
        || [major_s, minor_s, patch_s]
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    if let Some(prerelease) = pre
        && !prerelease.split('.').all(|ident| {
            !ident.is_empty()
                && ident
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(SemVerTag {
        major: major_s.to_owned(),
        minor: minor_s.to_owned(),
        patch: patch_s.to_owned(),
        prerelease: pre.map(str::to_owned),
        raw: raw.to_owned(),
    })
}

/// Extracts the first valid `vX.Y.Z[-prerelease]` tag token from a `uses:`
/// trailing inline comment (e.g. `# v0.3.0`), returning `None` if no valid
/// SemVer tag is present.
#[must_use]
pub(crate) fn extract_semver_tag_from_comment(comment: &str) -> Option<SemVerTag> {
    comment.split_ascii_whitespace().find_map(|tok| {
        let trimmed = tok.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';' | ':' | '.'));
        parse_semver_tag(trimmed)
    })
}

/// Matches `action.yml`'s `sha_re` and `tag_re` contracts so `init` never emits
/// a ref that `action.yml` refuses at runtime (also reused by `doctor`).
#[must_use]
pub(crate) fn is_valid_action_ref(raw: &str) -> bool {
    is_commit_sha(raw) || parse_semver_tag(raw).is_some()
}

/// Returns `true` when `raw` is a safe `actions/checkout` ref suitable for
/// echoing in diagnostics (a full commit SHA, a SemVer tag `vX.Y.Z[-pre]`, or
/// a major/minor tag like `v4` / `v6` / `v6.1`).
#[must_use]
pub(crate) fn is_safe_checkout_ref(raw: &str) -> bool {
    if is_valid_action_ref(raw) {
        return true;
    }
    let Some(rest) = raw.strip_prefix('v') else {
        return false;
    };
    let mut parts = rest.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match (parts.next(), parts.next()) {
        (None, None) => true,
        (Some(second), None) => !second.is_empty() && second.bytes().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}

/// Extracts all lint warning/error messages from `findings`.
#[must_use]
pub fn lint_messages(findings: &[WorkflowLintFinding]) -> Vec<String> {
    findings.iter().map(|f| f.message.clone()).collect()
}

/// Standalone Non-Goal #8 fork-checkout check (`pull_request_target` paired
/// with PR-head checkout in `actions/checkout`), usable even when
/// `.secondchair.toml` is absent or invalid.
#[must_use]
pub fn lint_workflow_fork_checkout(workflow: &ScannedWorkflow) -> Option<WorkflowLintFinding> {
    let has_prt = workflow.on_events.contains("pull_request_target");
    if has_prt && workflow_has_pr_head_checkout(workflow) {
        Some(WorkflowLintFinding {
            path: WORKFLOW_RELATIVE_PATH.to_owned(),
            severity: WorkflowLintSeverity::Error,
            kind: WorkflowLintKind::PullRequestTargetChecksOutPrHead,
            message: format!(
                "UNSAFE FORK CHECKOUT (Non-Goal #8): `{WORKFLOW_RELATIVE_PATH}` triggers on `pull_request_target` and checks out PR head (`head.sha` / `head.ref`) in `actions/checkout`; pin `ref: {MANAGED_CHECKOUT_REF}` instead"
            ),
        })
    } else {
        None
    }
}

/// Shared fork-safety and trigger-mode lint across `.github/workflows/secondchair.yml`
/// and `.secondchair.toml` (reused by `init` and `doctor`).
///
/// Checks:
/// 1. `triggers.dispatch.forks = true` paired with `pull_request` (warning).
/// 2. `pull_request_target` paired with `triggers.dispatch.forks = false` (warning).
/// 3. `pull_request_target` coexisting with `head.sha`, `head.ref`, `github.head_ref`,
///    or `refs/pull/.../(head|merge)` in any `actions/checkout` step's `with.ref`
///    (error, enforcing Non-Goal #8).
#[must_use]
pub fn lint_workflow_and_config(
    workflow: &ScannedWorkflow,
    config: &RepoConfig,
) -> Vec<WorkflowLintFinding> {
    let mut findings = Vec::new();
    let has_pr = workflow.on_events.contains("pull_request");
    let has_prt = workflow.on_events.contains("pull_request_target");

    if let Some(err_finding) = lint_workflow_fork_checkout(workflow) {
        findings.push(err_finding);
    }

    if config.triggers.dispatch.forks && has_pr && !has_prt {
        findings.push(WorkflowLintFinding {
            path: WORKFLOW_RELATIVE_PATH.to_owned(),
            severity: WorkflowLintSeverity::Warning,
            kind: WorkflowLintKind::ForksEnabledWithPullRequest,
            message: format!(
                "`{REPO_CONFIG_FILENAME}` sets `triggers.dispatch.forks = true`, but `{WORKFLOW_RELATIVE_PATH}` triggers on `pull_request` (GitHub omits secrets on fork `pull_request` events; switch to `pull_request_target` with an Actions event policy or set `triggers.dispatch.forks = false`)"
            ),
        });
    }

    if has_prt && !config.triggers.dispatch.forks {
        findings.push(WorkflowLintFinding {
            path: WORKFLOW_RELATIVE_PATH.to_owned(),
            severity: WorkflowLintSeverity::Warning,
            kind: WorkflowLintKind::PullRequestTargetWithForksDisabled,
            message: format!(
                "`{WORKFLOW_RELATIVE_PATH}` triggers on `pull_request_target`, but `{REPO_CONFIG_FILENAME}` sets `triggers.dispatch.forks = false` (external fork PRs will be skipped; set `triggers.dispatch.forks = true` or switch the workflow back to `pull_request`)"
            ),
        });
    }

    findings
}

fn workflow_has_pr_head_checkout(workflow: &ScannedWorkflow) -> bool {
    for job in &workflow.jobs {
        for step in &job.steps {
            let Some(ref uses) = step.uses else {
                continue;
            };
            if !is_checkout_action(&uses.target) {
                continue;
            }
            for (key, value) in &step.with {
                if (key.eq_ignore_ascii_case("ref") && is_pr_head_checkout_ref(value))
                    || (key.eq_ignore_ascii_case("repository")
                        && is_pr_head_checkout_repository(value))
                {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn is_checkout_action(target: &str) -> bool {
    target.eq_ignore_ascii_case(DEFAULT_CHECKOUT_ACTION)
        || target
            .get(..DEFAULT_CHECKOUT_ACTION.len() + 1)
            .is_some_and(|prefix| {
                prefix
                    .strip_suffix('/')
                    .is_some_and(|head| head.eq_ignore_ascii_case(DEFAULT_CHECKOUT_ACTION))
            })
}

fn normalize_actions_expr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        if ch == '"' {
            out.push('\'');
        } else {
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

/// Returns `true` when an `actions/checkout` `with.ref` expression references
/// untrusted PR head or synthetic merge code (`head.sha`, `head.ref`,
/// `github.head_ref`, `merge_commit_sha`, bracket/whitespace variants, or
/// `refs/pull/.../head|merge`).
fn is_pr_head_checkout_ref(raw_ref: &str) -> bool {
    let norm = normalize_actions_expr(raw_ref);
    for needle in [
        "head.sha",
        "head.ref",
        "head['sha']",
        "head['ref']",
        "['head'].sha",
        "['head'].ref",
        "['head']['sha']",
        "['head']['ref']",
        "github.head_ref",
        "github['head_ref']",
        "merge_commit_sha",
        "['merge_commit_sha']",
    ] {
        if norm.contains(needle) {
            return true;
        }
    }
    if let Some(after_refs) = norm.split("refs/pull/").nth(1)
        && (after_refs.contains("/head") || after_refs.contains("/merge"))
    {
        return true;
    }
    false
}

/// Returns `true` when an `actions/checkout` `with.repository` expression
/// references the untrusted PR head fork repository (`head.repo`).
fn is_pr_head_checkout_repository(raw_repo: &str) -> bool {
    let norm = normalize_actions_expr(raw_repo);
    for needle in [
        "head.repo",
        "head['repo']",
        "['head'].repo",
        "['head']['repo']",
    ] {
        if norm.contains(needle) {
            return true;
        }
    }
    false
}

/// Verifies that `workflow` stays strictly within `secondchair`'s managed
/// workflow anchors and returns the preserved trigger mode and `uses:` pins.
///
/// Fails closed (mapped to exit `3`) on any custom edits outside managed
/// anchors: unrecognized jobs, custom `run:` steps, extra steps, custom `on:`
/// events/filters, custom permissions, custom `runs-on`/`concurrency`, custom
/// `with:`/`env:` entries, custom `schedule` cron expressions, duplicate keys,
/// or a template version newer than [`WORKFLOW_TEMPLATE_VERSION`].
pub fn validate_managed_workflow(
    workflow: &ScannedWorkflow,
    config: &RepoConfig,
) -> Result<ManagedWorkflowState, &'static str> {
    if workflow.has_duplicate_keys {
        return Err("workflow contains duplicate YAML keys");
    }
    if let Some(version) = workflow.template_version
        && (version == 0 || version > WORKFLOW_TEMPLATE_VERSION)
    {
        return Err("workflow uses an unsupported or newer template version");
    }

    for key in &workflow.top_level_keys {
        if !matches!(key.as_str(), "name" | "on" | "permissions" | "jobs") {
            return Err("workflow contains custom top-level keys outside managed anchors");
        }
    }
    if !workflow.top_level_keys.contains("name")
        || !workflow.top_level_keys.contains("on")
        || !workflow.top_level_keys.contains("jobs")
    {
        return Err("workflow is missing required top-level `name`, `on`, or `jobs` sections");
    }
    if workflow.name.as_deref() != Some("secondchair") {
        return Err("workflow `name` was customized outside managed anchors");
    }

    if workflow.on_is_inline {
        return Err("workflow `on:` section uses non-managed inline or sequence syntax");
    }
    let has_pr = workflow.on_events.contains("pull_request");
    let has_prt = workflow.on_events.contains("pull_request_target");
    let trigger_mode = match (has_pr, has_prt) {
        (true, false) => WorkflowTriggerMode::PullRequest,
        (false, true) => WorkflowTriggerMode::PullRequestTarget,
        (true, true) => {
            return Err(
                "workflow enables both `pull_request` and `pull_request_target`; keep exactly one",
            );
        }
        (false, false) => {
            return Err(
                "workflow is missing both `pull_request` and `pull_request_target` triggers",
            );
        }
    };
    for event in &workflow.on_events {
        if !MANAGED_ON_EVENTS.contains(&event.as_str()) {
            return Err(
                "workflow contains unrecognized `on:` trigger events outside managed anchors",
            );
        }
    }
    for required in [
        "issue_comment",
        "pull_request_review",
        "check_run",
        "schedule",
        "workflow_dispatch",
    ] {
        if !workflow.on_events.contains(required) {
            return Err(
                "workflow is missing a required managed `on:` trigger event outside managed anchors",
            );
        }
    }
    for (event, subkeys) in &workflow.on_event_subkeys {
        let allowed: &[&str] = match event.as_str() {
            "pull_request"
            | "pull_request_target"
            | "issue_comment"
            | "pull_request_review"
            | "check_run" => &["types"],
            "workflow_dispatch" => &["inputs"],
            "schedule" => &[],
            _ => {
                return Err(
                    "workflow contains unrecognized `on:` event configuration outside managed anchors",
                );
            }
        };
        if subkeys.iter().any(|k| !allowed.contains(&k.as_str())) {
            return Err(
                "workflow contains custom event filters (e.g. `branches`/`paths`) outside managed anchors",
            );
        }
    }
    let pr_event_key = match trigger_mode {
        WorkflowTriggerMode::PullRequest => "pull_request",
        WorkflowTriggerMode::PullRequestTarget => "pull_request_target",
    };
    let Some(pr_types) = workflow.on_event_types.get(pr_event_key) else {
        return Err("workflow `pull_request`/`pull_request_target` is missing managed `types`");
    };
    if normalize_flow_list(pr_types) != ["opened", "synchronize", "reopened", "ready_for_review"] {
        return Err("workflow `pull_request`/`pull_request_target` `types` were customized");
    }
    let Some(ic_types) = workflow.on_event_types.get("issue_comment") else {
        return Err("workflow `issue_comment` is missing managed `types`");
    };
    let ic_norm = normalize_flow_list(ic_types);
    if ic_norm != ["created"] && ic_norm != ["created", "edited"] {
        return Err("workflow `issue_comment.types` were customized");
    }
    let Some(prr_types) = workflow.on_event_types.get("pull_request_review") else {
        return Err("workflow `pull_request_review` is missing managed `types`");
    };
    if normalize_flow_list(prr_types) != ["submitted"] {
        return Err("workflow `pull_request_review.types` were customized");
    }
    let Some(cr_types) = workflow.on_event_types.get("check_run") else {
        return Err("workflow `check_run` is missing managed `types`");
    };
    if normalize_flow_list(cr_types) != ["completed"] {
        return Err("workflow `check_run.types` were customized");
    }

    if workflow.workflow_dispatch_inputs.len() != MANAGED_DISPATCH_INPUT_SPECS.len() {
        return Err("workflow `workflow_dispatch.inputs` differ from managed anchors");
    }
    for &(input_name, expected_props) in MANAGED_DISPATCH_INPUT_SPECS {
        if !workflow.workflow_dispatch_inputs.contains(input_name) {
            return Err("workflow `workflow_dispatch.inputs` differ from managed anchors");
        }
        let Some(actual_props) = workflow.workflow_dispatch_input_props.get(input_name) else {
            return Err("workflow `workflow_dispatch.inputs` definition was customized");
        };
        if actual_props.len() != expected_props.len() {
            return Err("workflow `workflow_dispatch.inputs` definition was customized");
        }
        for &(prop_key, expected_val) in expected_props {
            let Some(actual_val) = actual_props.get(prop_key) else {
                return Err("workflow `workflow_dispatch.inputs` definition was customized");
            };
            let matches = if prop_key == "options" {
                normalize_flow_list(actual_val).join(",") == expected_val
            } else {
                actual_val == expected_val
            };
            if !matches {
                return Err("workflow `workflow_dispatch.inputs` definition was customized");
            }
        }
    }

    if workflow.schedule_has_other_keys {
        return Err("workflow `schedule` contains custom keys outside managed anchors");
    }
    if workflow.schedule_crons.len() != 1
        || workflow
            .schedule_crons
            .iter()
            .any(|c| c != LEGACY_WORKFLOW_CRON && c != DEFAULT_WORKFLOW_CRON)
    {
        return Err(
            "workflow contains custom or missing `schedule` cron entries outside managed anchors",
        );
    }

    if workflow.permissions_is_inline {
        return Err("workflow `permissions` was customized outside managed anchors");
    }
    let expected_perms: BTreeMap<&str, &str> = MANAGED_PERMISSIONS.iter().copied().collect();
    if workflow.permissions.len() != expected_perms.len()
        || workflow
            .permissions
            .iter()
            .any(|(k, v)| expected_perms.get(k.as_str()) != Some(&v.as_str()))
    {
        return Err("workflow `permissions` were customized outside managed anchors");
    }

    // Check for custom `run:` steps across ALL jobs before other job checks so
    // the refusal message accurately calls out `run:` steps.
    if workflow
        .jobs
        .iter()
        .any(|job| job.steps.iter().any(|s| s.has_run))
    {
        return Err("workflow contains custom `run:` step(s) outside managed anchors");
    }
    if workflow.jobs.len() != 1 || workflow.jobs[0].name != "route" {
        return Err("workflow contains unrecognized job(s) outside managed `route` job");
    }

    let route = &workflow.jobs[0];
    if !route.other_keys.is_empty() {
        return Err("managed `route` job contains custom keys outside managed anchors");
    }
    if route.runs_on.as_deref() != Some("ubuntu-latest") {
        return Err("managed `route` job `runs-on` was customized outside managed anchors");
    }
    if !route.has_if
        || route
            .if_body
            .as_deref()
            .is_none_or(|body| !is_managed_route_if(body, trigger_mode))
    {
        return Err("managed `route` job `if:` expression was customized outside managed anchors");
    }
    if route.concurrency_is_inline || !route.has_concurrency {
        return Err("managed `route` job `concurrency` was customized outside managed anchors");
    }
    let expected_concurrency = BTreeMap::from([
        ("group", "secondchair-state-${{ github.repository }}"),
        ("cancel-in-progress", "false"),
        ("queue", "max"),
    ]);
    if route.concurrency.len() != expected_concurrency.len()
        || route
            .concurrency
            .iter()
            .any(|(k, v)| expected_concurrency.get(k.as_str()) != Some(&v.as_str()))
    {
        return Err("managed `route` job `concurrency` was customized outside managed anchors");
    }

    if route.steps.len() != 2 {
        return Err(
            "managed `route` job must contain only the managed checkout and secondchair steps",
        );
    }

    // Step 0: managed `actions/checkout`
    let checkout = &route.steps[0];
    if !checkout.other_keys.is_empty() || !checkout.env.is_empty() {
        return Err("managed checkout step contains custom keys or `env:` outside managed anchors");
    }
    let Some(ref checkout_uses) = checkout.uses else {
        return Err("managed checkout step is missing `uses:`");
    };
    if !checkout_uses
        .target
        .eq_ignore_ascii_case(DEFAULT_CHECKOUT_ACTION)
        || checkout_uses.git_ref.is_empty()
    {
        return Err("first step in `route` is not `actions/checkout`");
    }
    for key in checkout.with.keys() {
        if !MANAGED_CHECKOUT_WITH_KEYS.contains(&key.as_str()) {
            return Err(
                "managed checkout step contains custom `with:` keys outside managed anchors",
            );
        }
    }
    if checkout.with.get("ref").map(String::as_str) != Some(MANAGED_CHECKOUT_REF)
        || checkout.with.get("sparse-checkout").map(String::as_str) != Some(REPO_CONFIG_FILENAME)
        || checkout
            .with
            .get("sparse-checkout-cone-mode")
            .map(String::as_str)
            != Some("false")
        || checkout.with.get("persist-credentials").map(String::as_str) != Some("false")
    {
        return Err(
            "managed checkout step `with:` settings were customized outside managed anchors",
        );
    }

    // Step 1: managed `secondchair` action
    let action = &route.steps[1];
    if !action.other_keys.is_empty() {
        return Err("managed secondchair action step contains custom keys outside managed anchors");
    }
    let Some(ref action_uses) = action.uses else {
        return Err("managed secondchair action step is missing `uses:`");
    };
    let valid_action_target = action_uses.target == LEGACY_PLACEHOLDER_ACTION_REPO
        || (RepoSlug::try_from(action_uses.target.as_str()).is_ok()
            && !action_uses.git_ref.is_empty());
    if !valid_action_target {
        return Err("second step `uses:` is not a valid `owner/repo@ref` action reference");
    }
    let expected_action_with: BTreeMap<&str, &str> =
        MANAGED_ACTION_WITH_ENTRIES.iter().copied().collect();
    if !action.with.contains_key("github-read-token")
        || !action.with.contains_key("github-write-token")
    {
        return Err("second step in `route` is not the managed secondchair action");
    }
    if action.with.len() != expected_action_with.len() {
        return Err("managed secondchair action step `with:` inputs differ from managed anchors");
    }
    for (key, val) in &action.with {
        let Some(&expected_val) = expected_action_with.get(key.as_str()) else {
            return Err(
                "managed secondchair action step contains custom `with:` inputs outside managed anchors",
            );
        };
        if val != expected_val {
            return Err(
                "managed secondchair action step `with:` value was customized outside managed anchors",
            );
        }
    }

    // Allow managed provider secret `env:` mappings (including `GREPTILE_API_KEY`
    // from starter workflows or any Greptile `api_key_env` present in `config`,
    // even if now disabled, so upgrading cleanly removes disabled secrets), while
    // failing closed on arbitrary custom `env:` entries.
    let mut allowed_secret_envs: BTreeSet<&str> = BTreeSet::from(["GREPTILE_API_KEY"]);
    for provider in &config.providers {
        if let RepoProviderConfig::Greptile(g) = provider {
            allowed_secret_envs.insert(g.api_key_env.as_str());
        }
    }
    for (env_key, env_val) in &action.env {
        let expected_val = format!("${{{{ secrets.{env_key} }}}}");
        if !allowed_secret_envs.contains(env_key.as_str()) || env_val != &expected_val {
            return Err(
                "managed secondchair action step contains custom `env:` entries outside managed anchors",
            );
        }
    }

    Ok(ManagedWorkflowState {
        template_version: workflow.template_version,
        trigger_mode,
        checkout_uses: checkout_uses.clone(),
        action_uses: action_uses.clone(),
    })
}

/// Resolves the action `(repo, ref, preserved_comment)` to emit when upgrading
/// or checking a managed workflow.
///
/// Explicit `--action-repo` / `--action-ref` overrides take precedence;
/// otherwise a full 40/64-char SHA pin on the existing workflow is preserved
/// along with its trailing inline comment (e.g. `# v0.2.3`).
#[must_use]
pub(crate) fn resolve_preserved_action_uses(
    existing: &ScannedUses,
    cli_action_repo: Option<&str>,
    cli_action_ref: Option<&str>,
    default_ref: &str,
) -> (String, String, Option<String>) {
    let existing_repo = if existing.target == LEGACY_PLACEHOLDER_ACTION_REPO {
        DEFAULT_ACTION_REPO
    } else {
        existing.target.as_str()
    };
    let repo = cli_action_repo.unwrap_or(existing_repo).to_owned();
    let repo_changed = cli_action_repo.is_some_and(|r| r != existing_repo);

    if let Some(explicit_ref) = cli_action_ref {
        let comment = (!repo_changed
            && existing.is_full_sha
            && existing.target != LEGACY_PLACEHOLDER_ACTION_REPO
            && explicit_ref == existing.git_ref)
            .then(|| existing.comment.clone())
            .flatten();
        return (repo, explicit_ref.to_owned(), comment);
    }
    if existing.is_full_sha && !repo_changed && existing.target != LEGACY_PLACEHOLDER_ACTION_REPO {
        return (repo, existing.git_ref.clone(), existing.comment.clone());
    }
    (repo, default_ref.to_owned(), None)
}

/// Resolves `(checkout_ref, preserved_comment)` when upgrading or checking a
/// managed workflow, preserving full 40/64-char SHA pins and their inline
/// comments (e.g. `# v6.1.0`).
#[must_use]
pub(crate) fn resolve_preserved_checkout_uses(existing: &ScannedUses) -> (String, Option<String>) {
    if existing.is_full_sha {
        (existing.git_ref.clone(), existing.comment.clone())
    } else {
        (DEFAULT_CHECKOUT_REF.to_owned(), None)
    }
}

/// Linear, fail-closed scanner for GitHub Actions workflow YAML (`ADR-002`).
pub fn scan_workflow(input: &str) -> Result<ScannedWorkflow, WorkflowScanError> {
    if input.contains('\0') {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow contains NUL bytes",
        ));
    }
    let text = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let lines: Vec<&str> = text
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    let mut out = ScannedWorkflow {
        template_version: None,
        name: None,
        top_level_keys: BTreeSet::new(),
        on_is_inline: false,
        on_events: BTreeSet::new(),
        on_event_subkeys: BTreeMap::new(),
        on_event_types: BTreeMap::new(),
        workflow_dispatch_inputs: BTreeSet::new(),
        workflow_dispatch_input_props: BTreeMap::new(),
        schedule_crons: Vec::new(),
        schedule_has_other_keys: false,
        permissions_is_inline: false,
        permissions: BTreeMap::new(),
        jobs: Vec::new(),
        has_duplicate_keys: false,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum TopSection {
        None,
        On,
        Permissions,
        Jobs,
        Other,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum JobSub {
        None,
        InlineIf,
        Other,
        Concurrency(usize),
        Steps(usize),
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum StepSub {
        None,
        With {
            indent: usize,
            active_key: Option<(usize, String)>,
        },
        Env(usize),
    }

    enum BlockScalarTarget {
        Discard,
        JobIf,
        StepWith(String),
    }

    struct ActiveBlockScalar {
        base_indent: usize,
        content_indent: Option<usize>,
        target: BlockScalarTarget,
        buf: String,
    }

    let mut saw_content = false;
    let mut saw_doc_start = false;
    let mut top = TopSection::None;

    let mut on_event_indent: Option<usize> = None;
    let mut current_on_event: Option<String> = None;
    let mut pending_on_seq_indent: Option<usize> = None;
    let mut on_sub_indent: Option<usize> = None;
    let mut current_on_subkey: Option<String> = None;
    let mut in_wd_inputs = false;
    let mut wd_input_indent: Option<usize> = None;
    let mut current_wd_input: Option<String> = None;

    let mut perm_indent: Option<usize> = None;

    let mut job_indent: Option<usize> = None;
    let mut seen_jobs: BTreeSet<String> = BTreeSet::new();
    let mut current_job: Option<ScannedJob> = None;
    let mut current_job_has_steps = false;
    let mut job_field_indent: Option<usize> = None;
    let mut job_sub = JobSub::None;

    let mut step_dash_indent: Option<usize> = None;
    let mut current_step: Option<ScannedStep> = None;
    let mut current_step_has_with = false;
    let mut current_step_has_env = false;
    let mut last_step_key_is_other = false;
    let mut step_field_indent: Option<usize> = None;
    let mut step_sub = StepSub::None;

    let mut block_scalar: Option<ActiveBlockScalar> = None;

    let finish_block_scalar =
        |active: ActiveBlockScalar,
         current_job: &mut Option<ScannedJob>,
         current_step: &mut Option<ScannedStep>| {
            match active.target {
                BlockScalarTarget::Discard => {}
                BlockScalarTarget::JobIf => {
                    if let Some(job) = current_job.as_mut() {
                        job.if_body = Some(active.buf);
                    }
                }
                BlockScalarTarget::StepWith(key) => {
                    if let Some(step) = current_step.as_mut() {
                        step.with.insert(key, active.buf);
                    }
                }
            }
        };

    for raw_line in lines {
        let trimmed_spaces = raw_line.trim_start_matches(' ');
        let indent = raw_line.len() - trimmed_spaces.len();

        // Active block scalar consumes every blank line or line indented strictly
        // deeper than its header key without interpreting YAML syntax inside it.
        if let Some(mut active) = block_scalar.take() {
            if trimmed_spaces.is_empty() {
                if active.content_indent.is_some() {
                    active.buf.push('\n');
                }
                block_scalar = Some(active);
                continue;
            }
            if indent > active.base_indent {
                let base = *active.content_indent.get_or_insert(indent);
                if indent < base {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "invalid indentation inside YAML block scalar",
                    ));
                }
                if !active.buf.is_empty() {
                    active.buf.push('\n');
                }
                active.buf.push_str(&raw_line[base..]);
                block_scalar = Some(active);
                continue;
            }
            finish_block_scalar(active, &mut current_job, &mut current_step);
        }

        if trimmed_spaces.is_empty() {
            continue;
        }
        if trimmed_spaces.starts_with('\t') {
            return Err(WorkflowScanError::UnsupportedYamlSyntax(
                "workflow uses unsupported tab indentation",
            ));
        }

        if trimmed_spaces.starts_with('#') {
            if indent == 0 && trimmed_spaces.starts_with(WORKFLOW_TEMPLATE_HEADER_PREFIX) {
                if saw_content || out.template_version.is_some() {
                    return Err(WorkflowScanError::InvalidTemplateHeader);
                }
                let ver = parse_template_header_version(trimmed_spaces)
                    .ok_or(WorkflowScanError::InvalidTemplateHeader)?;
                out.template_version = Some(ver);
            }
            continue;
        }

        if indent == 0 && (trimmed_spaces == "---" || trimmed_spaces.starts_with("--- ")) {
            if saw_content || saw_doc_start {
                return Err(WorkflowScanError::UnsupportedYamlSyntax(
                    "workflow contains multiple YAML documents",
                ));
            }
            saw_doc_start = true;
            continue;
        }
        if indent == 0 && (trimmed_spaces == "..." || trimmed_spaces.starts_with("... ")) {
            return Err(WorkflowScanError::UnsupportedYamlSyntax(
                "workflow contains YAML document end marker",
            ));
        }

        saw_content = true;

        // Top-level mapping line (`indent == 0`), plus compact YAML block sequence
        // directly under `on:` (`on:\n- pull_request_target`).
        if indent == 0 {
            let content_raw = strip_yaml_inline_comment(trimmed_spaces).trim_end();
            if top == TopSection::On && (content_raw == "-" || content_raw.starts_with("- ")) {
                let (_, rest, _) = strip_seq_prefix(raw_line)?;
                let item = strip_yaml_inline_comment(rest).trim_end();
                out.on_is_inline = true;
                if !item.is_empty() {
                    validate_yaml_value(item)?;
                    out.on_events.insert(unquote_yaml_scalar(item));
                    pending_on_seq_indent = None;
                } else {
                    pending_on_seq_indent = Some(0);
                }
                continue;
            }
            if let Some(step) = current_step.take()
                && let Some(job) = current_job.as_mut()
            {
                job.steps.push(step);
            }
            if let Some(job) = current_job.take() {
                out.jobs.push(job);
            }
            on_event_indent = None;
            current_on_event = None;
            pending_on_seq_indent = None;
            on_sub_indent = None;
            current_on_subkey = None;
            in_wd_inputs = false;
            wd_input_indent = None;
            current_wd_input = None;
            perm_indent = None;
            job_indent = None;
            current_job_has_steps = false;
            job_field_indent = None;
            job_sub = JobSub::None;
            step_dash_indent = None;
            current_step_has_with = false;
            current_step_has_env = false;
            last_step_key_is_other = false;
            step_field_indent = None;
            step_sub = StepSub::None;

            let content = content_raw;
            if content == "-" || content.starts_with("- ") {
                return Err(WorkflowScanError::UnsupportedYamlSyntax(
                    "workflow root cannot be a YAML sequence",
                ));
            }
            let (key, rhs) = parse_mapping_line(content)?;
            if !out.top_level_keys.insert(key.clone()) {
                out.has_duplicate_keys = true;
            }
            if let Some(offset) = parse_block_scalar_header(rhs) {
                block_scalar = Some(ActiveBlockScalar {
                    base_indent: 0,
                    content_indent: offset,
                    target: BlockScalarTarget::Discard,
                    buf: String::new(),
                });
                top = TopSection::Other;
                continue;
            }
            validate_yaml_value(rhs)?;
            match key.as_str() {
                "name" => {
                    top = TopSection::Other;
                    if !rhs.is_empty() {
                        out.name = Some(unquote_yaml_scalar(rhs));
                    }
                }
                "on" => {
                    top = TopSection::On;
                    if !rhs.is_empty() {
                        out.on_is_inline = true;
                        parse_inline_on_events(rhs, &mut out.on_events)?;
                    }
                }
                "permissions" => {
                    top = TopSection::Permissions;
                    if !rhs.is_empty() {
                        out.permissions_is_inline = true;
                    }
                }
                "jobs" => {
                    top = TopSection::Jobs;
                    if !rhs.is_empty() {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "workflow `jobs:` must be a block mapping",
                        ));
                    }
                }
                _ => {
                    top = TopSection::Other;
                }
            }
            continue;
        }

        // Indented line inside a top-level section.
        match top {
            TopSection::None => {
                return Err(WorkflowScanError::UnsupportedYamlSyntax(
                    "indented content before any top-level YAML key",
                ));
            }
            TopSection::Other => {
                let (key_indent, rest, _) = strip_seq_prefix(raw_line)?;
                let content = strip_yaml_inline_comment(rest).trim_end();
                if !content.is_empty()
                    && let Ok((_, rhs)) = parse_mapping_line(content)
                {
                    if let Some(offset) = parse_block_scalar_header(rhs) {
                        block_scalar = Some(ActiveBlockScalar {
                            base_indent: key_indent,
                            content_indent: offset.map(|o| key_indent + o),
                            target: BlockScalarTarget::Discard,
                            buf: String::new(),
                        });
                    } else {
                        validate_yaml_value(rhs)?;
                    }
                }
            }
            TopSection::Permissions => {
                let content = strip_yaml_inline_comment(trimmed_spaces).trim_end();
                let target_indent = *perm_indent.get_or_insert(indent);
                if indent != target_indent {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "unexpected nesting under `permissions:`",
                    ));
                }
                let (key, rhs) = parse_mapping_line(content)?;
                validate_yaml_value(rhs)?;
                if out
                    .permissions
                    .insert(key, unquote_yaml_scalar(rhs))
                    .is_some()
                {
                    out.has_duplicate_keys = true;
                }
            }
            TopSection::On => {
                let (key_indent, rest, is_seq) = strip_seq_prefix(raw_line)?;
                let content = strip_yaml_inline_comment(rest).trim_end();
                if let Some(pending_indent) = pending_on_seq_indent {
                    if !is_seq && indent > pending_indent && !content.is_empty() {
                        validate_yaml_value(content)?;
                        out.on_events.insert(unquote_yaml_scalar(content));
                        pending_on_seq_indent = None;
                        continue;
                    }
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "expected scalar event name after bare `-` under `on:`",
                    ));
                }
                if content.is_empty() {
                    if is_seq {
                        let evt_indent = *on_event_indent.get_or_insert(indent);
                        if indent == evt_indent && current_on_event.as_deref() != Some("schedule") {
                            out.on_is_inline = true;
                            current_on_event = None;
                            pending_on_seq_indent = Some(indent);
                        }
                    }
                    continue;
                }
                let evt_indent = *on_event_indent.get_or_insert(indent);
                if indent == evt_indent && is_seq && current_on_event.as_deref() == Some("schedule")
                {
                    // Compact sequence directly under `schedule:` (`schedule:\n  - cron: "..."`).
                    let (key, rhs) = parse_mapping_line(content)?;
                    if let Some(offset) = parse_block_scalar_header(rhs) {
                        block_scalar = Some(ActiveBlockScalar {
                            base_indent: key_indent,
                            content_indent: offset.map(|o| key_indent + o),
                            target: BlockScalarTarget::Discard,
                            buf: String::new(),
                        });
                        out.schedule_has_other_keys = true;
                        continue;
                    }
                    validate_yaml_value(rhs)?;
                    if key == "cron" {
                        out.schedule_crons.push(unquote_yaml_scalar(rhs));
                    } else {
                        out.schedule_has_other_keys = true;
                    }
                    continue;
                }
                if indent == evt_indent {
                    on_sub_indent = None;
                    current_on_subkey = None;
                    in_wd_inputs = false;
                    wd_input_indent = None;
                    current_wd_input = None;
                    if is_seq {
                        out.on_is_inline = true;
                        validate_yaml_value(content)?;
                        out.on_events.insert(unquote_yaml_scalar(content));
                        current_on_event = None;
                        continue;
                    }
                    let (key, rhs) = parse_mapping_line(content)?;
                    if !out.on_events.insert(key.clone()) {
                        out.has_duplicate_keys = true;
                    }
                    if let Some(offset) = parse_block_scalar_header(rhs) {
                        block_scalar = Some(ActiveBlockScalar {
                            base_indent: key_indent,
                            content_indent: offset.map(|o| key_indent + o),
                            target: BlockScalarTarget::Discard,
                            buf: String::new(),
                        });
                        out.on_is_inline = true;
                        current_on_event = None;
                        continue;
                    }
                    validate_yaml_value(rhs)?;
                    if !rhs.is_empty() {
                        out.on_is_inline = true;
                    }
                    current_on_event = Some(key);
                    continue;
                }
                if indent < evt_indent {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "inconsistent indentation under `on:`",
                    ));
                }
                let Some(ref evt) = current_on_event else {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "unexpected indented content under `on:`",
                    ));
                };
                if evt == "schedule" {
                    let (key, rhs) = parse_mapping_line(content)?;
                    if let Some(offset) = parse_block_scalar_header(rhs) {
                        block_scalar = Some(ActiveBlockScalar {
                            base_indent: key_indent,
                            content_indent: offset.map(|o| key_indent + o),
                            target: BlockScalarTarget::Discard,
                            buf: String::new(),
                        });
                        out.schedule_has_other_keys = true;
                        continue;
                    }
                    validate_yaml_value(rhs)?;
                    if key == "cron" {
                        out.schedule_crons.push(unquote_yaml_scalar(rhs));
                    } else {
                        out.schedule_has_other_keys = true;
                    }
                    continue;
                }

                let sub_lvl = *on_sub_indent.get_or_insert(indent);
                if indent < sub_lvl {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "inconsistent indentation under `on:` event",
                    ));
                }
                if indent == sub_lvl && !is_seq {
                    in_wd_inputs = false;
                    wd_input_indent = None;
                    current_wd_input = None;
                    let (key, rhs) = parse_mapping_line(content)?;
                    current_on_subkey = Some(key.clone());
                    let sub_set = out.on_event_subkeys.entry(evt.clone()).or_default();
                    if !sub_set.insert(key.clone()) {
                        out.has_duplicate_keys = true;
                    }
                    if let Some(offset) = parse_block_scalar_header(rhs) {
                        block_scalar = Some(ActiveBlockScalar {
                            base_indent: key_indent,
                            content_indent: offset.map(|o| key_indent + o),
                            target: BlockScalarTarget::Discard,
                            buf: String::new(),
                        });
                        continue;
                    }
                    validate_yaml_value(rhs)?;
                    if key == "types" && !rhs.is_empty() {
                        out.on_event_types.insert(evt.clone(), rhs.to_owned());
                    } else if evt == "workflow_dispatch" && key == "inputs" {
                        if !rhs.is_empty() {
                            out.on_is_inline = true;
                        }
                        in_wd_inputs = true;
                    }
                } else if in_wd_inputs && indent > sub_lvl {
                    let inp_lvl = *wd_input_indent.get_or_insert(indent);
                    if indent < inp_lvl {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "inconsistent indentation under `workflow_dispatch.inputs`",
                        ));
                    }
                    if indent == inp_lvl {
                        let (key, rhs) = parse_mapping_line(content)?;
                        if !out.workflow_dispatch_inputs.insert(key.clone()) {
                            out.has_duplicate_keys = true;
                        }
                        current_wd_input = Some(key);
                        if let Some(offset) = parse_block_scalar_header(rhs) {
                            block_scalar = Some(ActiveBlockScalar {
                                base_indent: key_indent,
                                content_indent: offset.map(|o| key_indent + o),
                                target: BlockScalarTarget::Discard,
                                buf: String::new(),
                            });
                            out.on_is_inline = true;
                        } else {
                            validate_yaml_value(rhs)?;
                            if !rhs.is_empty() {
                                out.on_is_inline = true;
                            }
                        }
                    } else if let Some(ref input_name) = current_wd_input {
                        if is_seq {
                            validate_yaml_value(content)?;
                            let entry = out
                                .workflow_dispatch_input_props
                                .entry(input_name.clone())
                                .or_default()
                                .entry("options".to_owned())
                                .or_default();
                            if !entry.is_empty() {
                                entry.push(',');
                            }
                            entry.push_str(&unquote_yaml_scalar(content));
                        } else {
                            let (prop_key, rhs) = parse_mapping_line(content)?;
                            if let Some(offset) = parse_block_scalar_header(rhs) {
                                block_scalar = Some(ActiveBlockScalar {
                                    base_indent: key_indent,
                                    content_indent: offset.map(|o| key_indent + o),
                                    target: BlockScalarTarget::Discard,
                                    buf: String::new(),
                                });
                                out.workflow_dispatch_input_props
                                    .entry(input_name.clone())
                                    .or_default()
                                    .insert(prop_key, String::new());
                            } else {
                                validate_yaml_value(rhs)?;
                                let val = if prop_key == "options" {
                                    rhs.to_owned()
                                } else {
                                    unquote_yaml_scalar(rhs)
                                };
                                if out
                                    .workflow_dispatch_input_props
                                    .entry(input_name.clone())
                                    .or_default()
                                    .insert(prop_key, val)
                                    .is_some()
                                {
                                    out.has_duplicate_keys = true;
                                }
                            }
                        }
                    }
                } else if is_seq && indent >= sub_lvl && evt != "workflow_dispatch" {
                    // Block-sequence items (compact or indented) under an `on.<event>` subkey.
                    // Only append to `on_event_types` when the active subkey is `types`.
                    validate_yaml_value(content)?;
                    if current_on_subkey.as_deref() == Some("types") {
                        let entry = out.on_event_types.entry(evt.clone()).or_default();
                        if !entry.is_empty() {
                            entry.push(',');
                        }
                        entry.push_str(&unquote_yaml_scalar(content));
                    }
                } else {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "unexpected nested content under `on:` event",
                    ));
                }
            }
            TopSection::Jobs => {
                let j_indent = *job_indent.get_or_insert(indent);
                if indent < j_indent {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "inconsistent indentation under `jobs:`",
                    ));
                }
                if indent == j_indent {
                    if let Some(step) = current_step.take()
                        && let Some(job) = current_job.as_mut()
                    {
                        job.steps.push(step);
                    }
                    if let Some(job) = current_job.take() {
                        out.jobs.push(job);
                    }
                    job_field_indent = None;
                    current_job_has_steps = false;
                    job_sub = JobSub::None;
                    step_dash_indent = None;
                    current_step_has_with = false;
                    current_step_has_env = false;
                    last_step_key_is_other = false;
                    step_field_indent = None;
                    step_sub = StepSub::None;

                    let content = strip_yaml_inline_comment(trimmed_spaces).trim_end();
                    let (job_name, rhs) = parse_mapping_line(content)?;
                    if !seen_jobs.insert(job_name.clone()) {
                        out.has_duplicate_keys = true;
                    }
                    validate_yaml_value(rhs)?;
                    if !rhs.is_empty() {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "job definition must be a block mapping",
                        ));
                    }
                    current_job = Some(ScannedJob {
                        name: job_name,
                        runs_on: None,
                        has_if: false,
                        if_body: None,
                        has_concurrency: false,
                        concurrency_is_inline: false,
                        concurrency: BTreeMap::new(),
                        steps: Vec::new(),
                        other_keys: BTreeSet::new(),
                    });
                    continue;
                }

                // Inside current job (`indent > j_indent`).
                let field_lvl = *job_field_indent.get_or_insert(indent);
                if indent < field_lvl {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "inconsistent indentation inside job",
                    ));
                }
                let is_compact_step_seq = indent == field_lvl
                    && matches!(job_sub, JobSub::Steps(_))
                    && (trimmed_spaces == "-"
                        || trimmed_spaces.starts_with("- ")
                        || trimmed_spaces.starts_with("-\t"));
                if indent == field_lvl && !is_compact_step_seq {
                    if let Some(step) = current_step.take()
                        && let Some(job) = current_job.as_mut()
                    {
                        job.steps.push(step);
                    }
                    job_sub = JobSub::None;
                    step_dash_indent = None;
                    step_field_indent = None;
                    step_sub = StepSub::None;

                    let content = strip_yaml_inline_comment(trimmed_spaces).trim_end();
                    let (key, rhs) = parse_mapping_line(content)?;
                    let Some(job) = current_job.as_mut() else {
                        continue;
                    };
                    match key.as_str() {
                        "runs-on" => {
                            if job.runs_on.is_some() {
                                out.has_duplicate_keys = true;
                            }
                            if let Some(offset) = parse_block_scalar_header(rhs) {
                                block_scalar = Some(ActiveBlockScalar {
                                    base_indent: indent,
                                    content_indent: offset.map(|o| indent + o),
                                    target: BlockScalarTarget::Discard,
                                    buf: String::new(),
                                });
                                job.other_keys.insert("runs-on".to_owned());
                            } else {
                                validate_yaml_value(rhs)?;
                                job.runs_on = Some(unquote_yaml_scalar(rhs));
                            }
                        }
                        "if" => {
                            if job.has_if {
                                out.has_duplicate_keys = true;
                            }
                            job.has_if = true;
                            if let Some(offset) = parse_block_scalar_header(rhs) {
                                block_scalar = Some(ActiveBlockScalar {
                                    base_indent: indent,
                                    content_indent: offset.map(|o| indent + o),
                                    target: BlockScalarTarget::JobIf,
                                    buf: String::new(),
                                });
                            } else if rhs.is_empty() {
                                job.if_body = None;
                                job_sub = JobSub::InlineIf;
                            } else {
                                validate_yaml_value(rhs)?;
                                let is_quoted_or_flow = matches!(
                                    rhs.as_bytes().first(),
                                    Some(b'\'' | b'"' | b'[' | b'{')
                                );
                                job.if_body = Some(unquote_yaml_scalar(rhs));
                                if !is_quoted_or_flow {
                                    job_sub = JobSub::InlineIf;
                                }
                            }
                        }
                        "concurrency" => {
                            if job.has_concurrency {
                                out.has_duplicate_keys = true;
                            }
                            job.has_concurrency = true;
                            if rhs.is_empty() {
                                job_sub = JobSub::Concurrency(indent);
                            } else {
                                validate_yaml_value(rhs)?;
                                job.concurrency_is_inline = true;
                            }
                        }
                        "steps" => {
                            if current_job_has_steps {
                                out.has_duplicate_keys = true;
                            }
                            current_job_has_steps = true;
                            if !rhs.is_empty() {
                                return Err(WorkflowScanError::UnsupportedYamlSyntax(
                                    "job `steps:` must be a block sequence",
                                ));
                            }
                            job_sub = JobSub::Steps(indent);
                        }
                        _ => {
                            job.other_keys.insert(key);
                            job_sub = JobSub::Other;
                            if let Some(offset) = parse_block_scalar_header(rhs) {
                                block_scalar = Some(ActiveBlockScalar {
                                    base_indent: indent,
                                    content_indent: offset.map(|o| indent + o),
                                    target: BlockScalarTarget::Discard,
                                    buf: String::new(),
                                });
                            } else {
                                validate_yaml_value(rhs)?;
                            }
                        }
                    }
                    continue;
                }

                // Deeper than `field_lvl` inside current job.
                match job_sub {
                    JobSub::None => {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "unexpected indented content under managed job field",
                        ));
                    }
                    JobSub::InlineIf => {
                        let content = strip_yaml_inline_comment(trimmed_spaces).trim_end();
                        if !content.is_empty()
                            && let Some(job) = current_job.as_mut()
                        {
                            if let Some(entry) = job.if_body.as_mut() {
                                // Continuation line of an already-started plain scalar:
                                // leading `!` (e.g. `!contains(...)`) is plain text, not a YAML tag.
                                entry.push(' ');
                                entry.push_str(content);
                            } else {
                                validate_yaml_value(content)?;
                                let is_quoted_or_flow = matches!(
                                    content.as_bytes().first(),
                                    Some(b'\'' | b'"' | b'[' | b'{')
                                );
                                job.if_body = Some(unquote_yaml_scalar(content));
                                if is_quoted_or_flow {
                                    job_sub = JobSub::None;
                                }
                            }
                        }
                    }
                    JobSub::Other => {
                        // Nested block under an unrecognized job field (already recorded in `job.other_keys`).
                        let (key_indent, rest, _) = strip_seq_prefix(raw_line)?;
                        let content = strip_yaml_inline_comment(rest).trim_end();
                        if !content.is_empty()
                            && let Ok((_, rhs)) = parse_mapping_line(content)
                        {
                            if let Some(offset) = parse_block_scalar_header(rhs) {
                                block_scalar = Some(ActiveBlockScalar {
                                    base_indent: key_indent,
                                    content_indent: offset.map(|o| key_indent + o),
                                    target: BlockScalarTarget::Discard,
                                    buf: String::new(),
                                });
                            } else {
                                validate_yaml_value(rhs)?;
                            }
                        }
                    }
                    JobSub::Concurrency(conc_indent) if indent > conc_indent => {
                        let content = strip_yaml_inline_comment(trimmed_spaces).trim_end();
                        let (key, rhs) = parse_mapping_line(content)?;
                        validate_yaml_value(rhs)?;
                        if let Some(job) = current_job.as_mut()
                            && job
                                .concurrency
                                .insert(key, unquote_yaml_scalar(rhs))
                                .is_some()
                        {
                            out.has_duplicate_keys = true;
                        }
                    }
                    JobSub::Steps(steps_indent)
                        if indent > steps_indent
                            || (indent == steps_indent && is_compact_step_seq) =>
                    {
                        let (key_indent, rest, is_seq) = strip_seq_prefix(raw_line)?;
                        if is_seq {
                            let dash_lvl = *step_dash_indent.get_or_insert(indent);
                            if indent == dash_lvl {
                                if let Some(prev) = current_step.take()
                                    && let Some(job) = current_job.as_mut()
                                {
                                    job.steps.push(prev);
                                }
                                let (job_name, idx) = current_job.as_ref().map_or_else(
                                    || (String::new(), 0),
                                    |j| (j.name.clone(), j.steps.len()),
                                );
                                current_step = Some(ScannedStep {
                                    job: job_name,
                                    index: idx,
                                    has_run: false,
                                    uses: None,
                                    with: BTreeMap::new(),
                                    env: BTreeMap::new(),
                                    other_keys: BTreeSet::new(),
                                });
                                current_step_has_with = false;
                                current_step_has_env = false;
                                last_step_key_is_other = false;
                                step_field_indent = None;
                                step_sub = StepSub::None;
                                if rest.trim().is_empty() || rest.trim_start().starts_with('#') {
                                    continue;
                                }
                            }
                        }

                        // Exit `with:` / `env:` when indentation returns to or above header.
                        match &step_sub {
                            StepSub::With { indent: lvl, .. } | StepSub::Env(lvl)
                                if key_indent <= *lvl =>
                            {
                                step_sub = StepSub::None;
                            }
                            _ => {}
                        }

                        let Some(step) = current_step.as_mut() else {
                            return Err(WorkflowScanError::UnsupportedYamlSyntax(
                                "step content outside a sequence item",
                            ));
                        };

                        match &mut step_sub {
                            StepSub::With { active_key, .. } => {
                                if is_seq {
                                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                                        "step `with:` values must be scalars, not sequences",
                                    ));
                                }
                                let content = strip_yaml_inline_comment(rest).trim_end();
                                if content.is_empty() {
                                    continue;
                                }
                                // GitHub Actions `with:` values are scalars: treat any line indented
                                // deeper than the active key as multiline plain-scalar continuation
                                // (never silently discard nested mappings).
                                if let Some((k_indent, k_name)) = active_key.as_ref()
                                    && key_indent > *k_indent
                                {
                                    validate_yaml_value(content)?;
                                    let entry = step.with.entry(k_name.clone()).or_default();
                                    if !entry.is_empty() {
                                        entry.push(' ');
                                    }
                                    entry.push_str(&unquote_yaml_scalar(content));
                                    continue;
                                }
                                let (key, rhs) = parse_mapping_line(content)?;
                                if step.with.contains_key(&key) {
                                    out.has_duplicate_keys = true;
                                }
                                if let Some(offset) = parse_block_scalar_header(rhs) {
                                    *active_key = None;
                                    block_scalar = Some(ActiveBlockScalar {
                                        base_indent: key_indent,
                                        content_indent: offset.map(|o| key_indent + o),
                                        target: BlockScalarTarget::StepWith(key),
                                        buf: String::new(),
                                    });
                                } else {
                                    validate_yaml_value(rhs)?;
                                    let val = unquote_yaml_scalar(rhs);
                                    step.with.insert(key.clone(), val);
                                    *active_key = Some((key_indent, key));
                                }
                            }
                            StepSub::Env(_) => {
                                let content = strip_yaml_inline_comment(rest).trim_end();
                                if content.is_empty() {
                                    continue;
                                }
                                let (key, rhs) = parse_mapping_line(content)?;
                                if let Some(offset) = parse_block_scalar_header(rhs) {
                                    block_scalar = Some(ActiveBlockScalar {
                                        base_indent: key_indent,
                                        content_indent: offset.map(|o| key_indent + o),
                                        target: BlockScalarTarget::Discard,
                                        buf: String::new(),
                                    });
                                    if step.env.insert(key, String::new()).is_some() {
                                        out.has_duplicate_keys = true;
                                    }
                                } else {
                                    validate_yaml_value(rhs)?;
                                    if step.env.insert(key, unquote_yaml_scalar(rhs)).is_some() {
                                        out.has_duplicate_keys = true;
                                    }
                                }
                            }
                            StepSub::None => {
                                let s_field = *step_field_indent.get_or_insert(key_indent);
                                if key_indent > s_field {
                                    if !last_step_key_is_other {
                                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                                            "unexpected indented content under managed step key",
                                        ));
                                    }
                                    // Nested content under an unrecognized step key (e.g. multiline `run:`).
                                    let content = strip_yaml_inline_comment(rest).trim_end();
                                    if !content.is_empty()
                                        && let Ok((_, rhs)) = parse_mapping_line(content)
                                        && let Some(offset) = parse_block_scalar_header(rhs)
                                    {
                                        block_scalar = Some(ActiveBlockScalar {
                                            base_indent: key_indent,
                                            content_indent: offset.map(|o| key_indent + o),
                                            target: BlockScalarTarget::Discard,
                                            buf: String::new(),
                                        });
                                    }
                                    continue;
                                }
                                // Parse key without stripping trailing comment first when `uses:` so
                                // `# v6.1.0` / `# v0.2.3` pin comments can be preserved accurately.
                                let trimmed_rest = rest.trim_end();
                                let content = strip_yaml_inline_comment(trimmed_rest).trim_end();
                                if content.is_empty() {
                                    continue;
                                }
                                let (key, rhs_no_comment) = parse_mapping_line(content)?;
                                match key.as_str() {
                                    "uses" => {
                                        last_step_key_is_other = false;
                                        if step.uses.is_some() {
                                            out.has_duplicate_keys = true;
                                        }
                                        let (_, raw_rhs) = parse_mapping_line(trimmed_rest)?;
                                        step.uses = Some(parse_uses_value(raw_rhs)?);
                                    }
                                    "with" => {
                                        last_step_key_is_other = false;
                                        if current_step_has_with {
                                            out.has_duplicate_keys = true;
                                        }
                                        current_step_has_with = true;
                                        validate_yaml_value(rhs_no_comment)?;
                                        if !rhs_no_comment.is_empty() {
                                            return Err(WorkflowScanError::UnsupportedYamlSyntax(
                                                "step `with:` must be a block mapping",
                                            ));
                                        }
                                        step_sub = StepSub::With {
                                            indent: key_indent,
                                            active_key: None,
                                        };
                                    }
                                    "env" => {
                                        last_step_key_is_other = false;
                                        if current_step_has_env {
                                            out.has_duplicate_keys = true;
                                        }
                                        current_step_has_env = true;
                                        validate_yaml_value(rhs_no_comment)?;
                                        if !rhs_no_comment.is_empty() {
                                            return Err(WorkflowScanError::UnsupportedYamlSyntax(
                                                "step `env:` must be a block mapping",
                                            ));
                                        }
                                        step_sub = StepSub::Env(key_indent);
                                    }
                                    "run" => {
                                        last_step_key_is_other = true;
                                        step.has_run = true;
                                        step.other_keys.insert("run".to_owned());
                                        if let Some(offset) =
                                            parse_block_scalar_header(rhs_no_comment)
                                        {
                                            block_scalar = Some(ActiveBlockScalar {
                                                base_indent: key_indent,
                                                content_indent: offset.map(|o| key_indent + o),
                                                target: BlockScalarTarget::Discard,
                                                buf: String::new(),
                                            });
                                        } else {
                                            validate_yaml_value(rhs_no_comment)?;
                                        }
                                    }
                                    _ => {
                                        last_step_key_is_other = true;
                                        step.other_keys.insert(key);
                                        if let Some(offset) =
                                            parse_block_scalar_header(rhs_no_comment)
                                        {
                                            block_scalar = Some(ActiveBlockScalar {
                                                base_indent: key_indent,
                                                content_indent: offset.map(|o| key_indent + o),
                                                target: BlockScalarTarget::Discard,
                                                buf: String::new(),
                                            });
                                        } else {
                                            validate_yaml_value(rhs_no_comment)?;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    JobSub::Concurrency(_) | JobSub::Steps(_) => {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "inconsistent indentation inside job subsection",
                        ));
                    }
                }
            }
        }
    }

    if let Some(active) = block_scalar.take() {
        finish_block_scalar(active, &mut current_job, &mut current_step);
    }
    if let Some(step) = current_step.take()
        && let Some(job) = current_job.as_mut()
    {
        job.steps.push(step);
    }
    if let Some(job) = current_job.take() {
        out.jobs.push(job);
    }

    Ok(out)
}

fn parse_template_header_version(line: &str) -> Option<u32> {
    let rest = line.strip_prefix(WORKFLOW_TEMPLATE_HEADER_PREFIX)?.trim();
    let digits = rest.strip_prefix('v')?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let version = digits.parse::<u32>().ok()?;
    (version > 0).then_some(version)
}

fn strip_seq_prefix(line: &str) -> Result<(usize, &str, bool), WorkflowScanError> {
    let indent = line.bytes().take_while(|&b| b == b' ').count();
    let trimmed = &line[indent..];
    if trimmed.starts_with('\t') {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow uses unsupported tab indentation",
        ));
    }
    if let Some(after_dash) = trimmed.strip_prefix("- ") {
        if after_dash.starts_with('\t') {
            return Err(WorkflowScanError::UnsupportedYamlSyntax(
                "workflow uses unsupported tab after sequence marker",
            ));
        }
        let extra = after_dash.bytes().take_while(|&b| b == b' ').count();
        if after_dash.as_bytes().get(extra) == Some(&b'\t') {
            return Err(WorkflowScanError::UnsupportedYamlSyntax(
                "workflow uses unsupported tab indentation",
            ));
        }
        Ok((indent + 2 + extra, &after_dash[extra..], true))
    } else if trimmed == "-" {
        Ok((indent + 1, "", true))
    } else if trimmed.starts_with("-\t") {
        Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow uses unsupported tab after sequence marker",
        ))
    } else {
        Ok((indent, trimmed, false))
    }
}

fn parse_mapping_line(content: &str) -> Result<(String, &str), WorkflowScanError> {
    let trimmed = content.trim_start_matches(' ');
    if trimmed.is_empty() {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "empty YAML mapping entry",
        ));
    }
    if trimmed.starts_with('{') {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow uses unsupported YAML flow mapping",
        ));
    }
    if trimmed == "?" || trimmed.starts_with("? ") || trimmed == ":" || trimmed.starts_with(": ") {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow uses unsupported explicit YAML key syntax",
        ));
    }
    let Some((raw_key, rhs)) = split_yaml_mapping(trimmed) else {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "expected YAML mapping `key: value`",
        ));
    };
    if has_escaped_or_malformed_quoted_key(raw_key) {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow uses unsupported escaped or malformed quoted YAML key",
        ));
    }
    if matches!(
        raw_key.as_bytes().first(),
        Some(b'&' | b'*' | b'!' | b'{' | b'}' | b'[' | b']')
    ) {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow uses unsupported YAML anchor, alias, tag, or flow key",
        ));
    }
    let key = unquote_simple_yaml_key(raw_key);
    if key == "<<" {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow uses unsupported YAML merge key `<<`",
        ));
    }
    Ok((key.to_owned(), rhs.trim()))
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
                b'\'' if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() => in_single = true,
                b'"' if i == 0 || !bytes[i - 1].is_ascii_alphanumeric() => in_double = true,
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

fn split_yaml_value_and_comment(raw: &str) -> (&str, Option<&str>) {
    let prefix = strip_yaml_inline_comment(raw);
    if prefix.len() == raw.len() {
        (prefix.trim(), None)
    } else {
        let comment = raw[prefix.len()..]
            .trim_start()
            .strip_prefix('#')
            .map(str::trim)
            .filter(|s| !s.is_empty());
        (prefix.trim(), comment)
    }
}

fn parse_block_scalar_header(rhs: &str) -> Option<Option<usize>> {
    let bytes = rhs.as_bytes();
    let (&first, rest) = bytes.split_first()?;
    if !matches!(first, b'|' | b'>') {
        return None;
    }
    let mut saw_chomp = false;
    let mut indent_num: Option<usize> = None;
    for &b in rest {
        match b {
            b'-' | b'+' if !saw_chomp => saw_chomp = true,
            b'1'..=b'9' if indent_num.is_none() => indent_num = Some(usize::from(b - b'0')),
            _ => return None,
        }
    }
    Some(indent_num)
}

/// Rejects anchors (`&`), aliases (`*`), tags (`!`), flow mappings (`{...}` at
/// value start or inside `[...]`), and unclosed quotes or flow sequences, while
/// allowing GitHub Actions `${{ ... }}` expressions inside plain/quoted scalars.
fn validate_yaml_value(value: &str) -> Result<(), WorkflowScanError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed == "{}" {
        return Ok(());
    }
    if matches!(
        trimmed.as_bytes().first(),
        Some(b'&' | b'*' | b'!' | b'{' | b'}' | b']')
    ) {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow uses unsupported YAML anchor, alias, tag, or flow mapping",
        ));
    }

    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut bracket_depth = 0usize;
    let mut at_elem_start = false;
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
                if bracket_depth == 0 {
                    if i + 1 < bytes.len() {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "unexpected trailing tokens after single-quoted YAML scalar",
                        ));
                    }
                } else {
                    let mut next = i + 1;
                    while bytes.get(next) == Some(&b' ') {
                        next += 1;
                    }
                    if !matches!(bytes.get(next), Some(b',' | b']')) {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "unexpected trailing tokens after quoted flow-sequence item",
                        ));
                    }
                }
            }
        } else if in_double {
            if b == b'\\' {
                return Err(WorkflowScanError::UnsupportedYamlSyntax(
                    "workflow uses unsupported escape sequence in double-quoted YAML scalar",
                ));
            } else if b == b'"' {
                in_double = false;
                if bracket_depth == 0 {
                    if i + 1 < bytes.len() {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "unexpected trailing tokens after double-quoted YAML scalar",
                        ));
                    }
                } else {
                    let mut next = i + 1;
                    while bytes.get(next) == Some(&b' ') {
                        next += 1;
                    }
                    if !matches!(bytes.get(next), Some(b',' | b']')) {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "unexpected trailing tokens after quoted flow-sequence item",
                        ));
                    }
                }
            }
        } else {
            match b {
                b'\'' if i == 0 || (bracket_depth > 0 && at_elem_start) => {
                    in_single = true;
                    at_elem_start = false;
                }
                b'"' if i == 0 || (bracket_depth > 0 && at_elem_start) => {
                    in_double = true;
                    at_elem_start = false;
                }
                b'&' | b'*' | b'!' if bracket_depth > 0 && at_elem_start => {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "workflow uses unsupported YAML anchor, alias, or tag inside flow sequence",
                    ));
                }
                b'[' if i == 0 || (bracket_depth > 0 && at_elem_start) => {
                    bracket_depth += 1;
                    at_elem_start = true;
                }
                b',' if bracket_depth > 0 => {
                    at_elem_start = true;
                }
                b']' if bracket_depth > 0 => {
                    bracket_depth -= 1;
                    at_elem_start = false;
                    if bracket_depth == 0 && i + 1 < bytes.len() {
                        return Err(WorkflowScanError::UnsupportedYamlSyntax(
                            "unexpected trailing tokens after YAML flow sequence",
                        ));
                    }
                }
                b'{' | b'}' if bracket_depth > 0 => {
                    return Err(WorkflowScanError::UnsupportedYamlSyntax(
                        "workflow uses unsupported YAML flow mapping inside sequence",
                    ));
                }
                b' ' => {}
                _ => {
                    if bracket_depth > 0 {
                        at_elem_start = false;
                    }
                }
            }
        }
        i += 1;
    }

    if in_single || in_double || bracket_depth != 0 {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "workflow contains unterminated YAML quote or flow sequence",
        ));
    }
    Ok(())
}

fn unquote_yaml_scalar(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        trimmed[1..trimmed.len() - 1].replace("''", "'")
    } else {
        trimmed.to_owned()
    }
}

fn parse_uses_value(raw_rhs: &str) -> Result<ScannedUses, WorkflowScanError> {
    let (val_part, raw_comment) = split_yaml_value_and_comment(raw_rhs);
    validate_yaml_value(val_part)?;
    let spec = unquote_yaml_scalar(val_part);
    if spec.is_empty()
        || spec.chars().any(|ch| {
            ch.is_whitespace() || ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')
        })
    {
        return Err(WorkflowScanError::UnsupportedYamlSyntax(
            "invalid `uses:` action specification",
        ));
    }
    let comment = match raw_comment {
        Some(c)
            if c.chars()
                .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')) =>
        {
            return Err(WorkflowScanError::UnsupportedYamlSyntax(
                "invalid control characters in `uses:` comment",
            ));
        }
        Some(c) => Some(c.to_owned()),
        None => None,
    };
    let (target, git_ref) = match spec.split_once('@') {
        Some((t, r)) if !t.is_empty() && !r.is_empty() && !r.contains('@') => {
            (t.to_owned(), r.to_owned())
        }
        _ => (spec, String::new()),
    };
    let is_full_sha = is_commit_sha(&git_ref);
    Ok(ScannedUses {
        target,
        git_ref,
        comment,
        is_full_sha,
    })
}

fn parse_inline_on_events(
    rhs: &str,
    out_events: &mut BTreeSet<String>,
) -> Result<(), WorkflowScanError> {
    let trimmed = rhs.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        for item in inner.split(',') {
            let item = item.trim();
            if !item.is_empty() {
                out_events.insert(unquote_yaml_scalar(item));
            }
        }
        Ok(())
    } else {
        out_events.insert(unquote_yaml_scalar(trimmed));
        Ok(())
    }
}

fn normalize_flow_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    inner
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(unquote_yaml_scalar)
        .collect()
}

/// Validates that `jobs.route.if` strictly matches one of the finite canonical
/// managed `secondchair` `if:` expressions (v1 alpha.1..5, v1 alpha.6..v0.3.0,
/// operator-followed `pull_request_target` with same-repo guards removed, or v2
/// `pull_request`/`pull_request_target`), failing closed on any custom actor,
/// branch, variable, or trigger guard so `--upgrade-workflow` never clobbers
/// operator customizations.
fn is_managed_route_if(raw_body: &str, trigger_mode: WorkflowTriggerMode) -> bool {
    let Some(norm) = normalize_managed_if(raw_body) else {
        return false;
    };

    const PR_GUARDED: &str = "(github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && github.actor != 'dependabot[bot]') || github.event_name == 'pull_request_target' || ";
    const PR_UNGUARDED_BOTH: &str = "(github.event_name == 'pull_request' && github.actor != 'dependabot[bot]') || github.event_name == 'pull_request_target' || ";
    const PRT_V2: &str =
        "(github.event_name == 'pull_request_target' && github.actor != 'dependabot[bot]') || ";
    const PRT_BARE: &str = "github.event_name == 'pull_request_target' || ";

    const IC_V1_ALPHA: &str = "(github.event_name == 'issue_comment' && github.event.issue.pull_request != null && github.event.comment.user.type == 'Bot' && contains(fromJSON(<LIST>), github.event.comment.user.login)) || ";
    const IC_V1_V2_EDITED: &str = "(github.event_name == 'issue_comment' && github.event.issue.pull_request != null && github.event.comment.user.type == 'Bot' && contains(fromJSON(<LIST>), github.event.comment.user.login) && (github.event.action == 'created' || (github.event.action == 'edited' && github.event.sender.type == 'Bot' && github.event.sender.login == github.event.comment.user.login && vars.<VAR> != '' && !contains(vars.<VAR>, '\"pending_dispatches\":{}')))) || ";

    const PRR_GUARDED: &str = "(github.event_name == 'pull_request_review' && github.event.pull_request.head.repo.full_name == github.repository && github.event.review.user.type == 'Bot' && contains(fromJSON(<LIST>), github.event.review.user.login)) || ";
    const PRR_UNGUARDED: &str = "(github.event_name == 'pull_request_review' && github.event.review.user.type == 'Bot' && contains(fromJSON(<LIST>), github.event.review.user.login)) || ";

    const TAIL: &str = "(github.event_name == 'check_run' && contains(fromJSON(<LIST>), github.event.check_run.app.slug)) || (github.event_name == 'schedule' && vars.<VAR> != '' && !contains(vars.<VAR>, '\"pending_dispatches\":{}')) || github.event_name == 'workflow_dispatch'";

    let pr_prefixes: &[&str] = match trigger_mode {
        WorkflowTriggerMode::PullRequest => &[PR_GUARDED],
        WorkflowTriggerMode::PullRequestTarget => {
            &[PR_GUARDED, PR_UNGUARDED_BOTH, PRT_V2, PRT_BARE]
        }
    };
    let prr_clauses: &[&str] = match trigger_mode {
        WorkflowTriggerMode::PullRequest => &[PRR_GUARDED],
        WorkflowTriggerMode::PullRequestTarget => &[PRR_GUARDED, PRR_UNGUARDED],
    };

    for prefix in pr_prefixes {
        let Some(after_pr) = norm.strip_prefix(prefix) else {
            continue;
        };
        for ic in [IC_V1_V2_EDITED, IC_V1_ALPHA] {
            let Some(after_ic) = after_pr.strip_prefix(ic) else {
                continue;
            };
            for prr in prr_clauses {
                let Some(after_prr) = after_ic.strip_prefix(prr) else {
                    continue;
                };
                if after_prr == TAIL {
                    return true;
                }
            }
        }
    }
    false
}

/// Collapses whitespace and normalizes only the managed dynamic slots
/// (`vars.<IDENT>` — requiring one consistent valid variable name — and
/// `fromJSON('["..."]')` string-array literals) in `jobs.route.if`.
fn normalize_managed_if(raw: &str) -> Option<String> {
    let mut collapsed = String::with_capacity(raw.len());
    let mut prev_ws = true;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                collapsed.push(' ');
                prev_ws = true;
            }
        } else {
            collapsed.push(ch);
            prev_ws = false;
        }
    }
    if collapsed.ends_with(' ') {
        collapsed.pop();
    }

    let bytes = collapsed.as_bytes();
    let mut out = String::with_capacity(collapsed.len());
    let mut seen_var: Option<&str> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if collapsed[i..].starts_with("vars.") {
            let ident_start = i + "vars.".len();
            let mut ident_end = ident_start;
            while ident_end < bytes.len()
                && (bytes[ident_end].is_ascii_uppercase()
                    || bytes[ident_end].is_ascii_digit()
                    || bytes[ident_end] == b'_')
            {
                ident_end += 1;
            }
            let ident = &collapsed[ident_start..ident_end];
            if ident.is_empty()
                || bytes[ident_start].is_ascii_digit()
                || ident.starts_with("GITHUB_")
            {
                return None;
            }
            match seen_var {
                Some(prev) if prev != ident => return None,
                None => seen_var = Some(ident),
                _ => {}
            }
            out.push_str("vars.<VAR>");
            i = ident_end;
            continue;
        }

        if collapsed[i..].starts_with("fromJSON('") {
            let mut j = i + "fromJSON('".len();
            let mut unescaped = String::new();
            let mut closed = false;
            while j < bytes.len() {
                if bytes[j] == b'\'' {
                    if bytes.get(j + 1) == Some(&b'\'') {
                        unescaped.push('\'');
                        j += 2;
                        continue;
                    }
                    if bytes.get(j + 1) == Some(&b')') {
                        closed = true;
                        j += 2;
                        break;
                    }
                    return None;
                }
                let ch = collapsed[j..].chars().next()?;
                unescaped.push(ch);
                j += ch.len_utf8();
            }
            if !closed {
                return None;
            }
            // Only normalize valid JSON arrays of strings (never arbitrary JSON expressions).
            serde_json::from_str::<Vec<String>>(&unescaped).ok()?;
            out.push_str("fromJSON(<LIST>)");
            i = j;
            continue;
        }

        let ch = collapsed[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::init::{render_starter_repo_config, render_workflow};

    fn starter_config() -> RepoConfig {
        RepoConfig::from_toml_str(render_starter_repo_config()).unwrap()
    }

    fn config_with_forks(forks: bool) -> RepoConfig {
        let toml = format!(
            "schema_version = 1\n[triggers.dispatch]\nforks = {forks}\n[[providers]]\nname = \"cr\"\nkind = \"coderabbit\"\n"
        );
        RepoConfig::from_toml_str(&toml).unwrap()
    }

    #[test]
    fn scanner_parses_rendered_v2_workflow_and_passes_managed_validation() {
        let cfg = starter_config();
        let yaml = render_workflow(&cfg);
        let scanned = scan_workflow(&yaml).expect("scan rendered workflow");
        assert_eq!(scanned.template_version, Some(WORKFLOW_TEMPLATE_VERSION));
        assert_eq!(scanned.name.as_deref(), Some("secondchair"));
        assert_eq!(scanned.schedule_crons, vec![DEFAULT_WORKFLOW_CRON]);
        assert!(scanned.on_events.contains("pull_request"));
        assert!(!scanned.on_events.contains("pull_request_target"));
        assert_eq!(scanned.jobs.len(), 1);
        assert_eq!(scanned.jobs[0].name, "route");
        assert_eq!(scanned.jobs[0].steps.len(), 2);

        let managed = validate_managed_workflow(&scanned, &cfg).expect("managed workflow");
        assert_eq!(managed.trigger_mode, WorkflowTriggerMode::PullRequest);
        assert_eq!(managed.checkout_uses.target, "actions/checkout");
        assert!(!managed.checkout_uses.is_full_sha);
        assert!(lint_workflow_and_config(&scanned, &cfg).is_empty());
    }

    #[test]
    fn lint_flags_fork_mismatches_and_unsafe_pull_request_target_head_checkout() {
        let cfg_forks_on = config_with_forks(true);
        let cfg_forks_off = config_with_forks(false);

        // 1. forks = true + pull_request -> warning
        let pr_wf = render_workflow(&cfg_forks_on);
        let scanned_pr = scan_workflow(&pr_wf).unwrap();
        let findings = lint_workflow_and_config(&scanned_pr, &cfg_forks_on);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, WorkflowLintSeverity::Warning);
        assert_eq!(
            findings[0].kind,
            WorkflowLintKind::ForksEnabledWithPullRequest
        );

        // 2. pull_request_target + forks = false -> warning
        let prt_wf = pr_wf.replace("  pull_request:\n", "  pull_request_target:\n");
        let scanned_prt = scan_workflow(&prt_wf).unwrap();
        let findings = lint_workflow_and_config(&scanned_prt, &cfg_forks_off);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, WorkflowLintSeverity::Warning);
        assert_eq!(
            findings[0].kind,
            WorkflowLintKind::PullRequestTargetWithForksDisabled
        );

        // 3. pull_request_target + forks = true (safe default_branch checkout) -> clean
        assert!(lint_workflow_and_config(&scanned_prt, &cfg_forks_on).is_empty());

        // 4. pull_request_target + head.sha / head.ref / github.head_ref / refs/pull/.../head -> Error
        for bad_ref in [
            "${{ github.event.pull_request.head.sha }}",
            "\"${{ github.event.pull_request.head.ref }}\"",
            "'${{ github.head_ref }}'",
            "refs/pull/${{ github.event.pull_request.number }}/head",
            "refs/pull/${{ github.event.pull_request.number }}/merge",
        ] {
            let unsafe_wf = prt_wf.replace(
                "ref: ${{ github.event.repository.default_branch }}",
                &format!("ref: {bad_ref}"),
            );
            let scanned_unsafe = scan_workflow(&unsafe_wf).unwrap();
            let findings = lint_workflow_and_config(&scanned_unsafe, &cfg_forks_on);
            assert_eq!(findings.len(), 1, "bad_ref={bad_ref}");
            assert_eq!(findings[0].severity, WorkflowLintSeverity::Error);
            assert_eq!(
                findings[0].kind,
                WorkflowLintKind::PullRequestTargetChecksOutPrHead
            );
            assert!(findings[0].message.contains("Non-Goal #8"));
        }

        // 5. Multiline block scalar, inline `on: pull_request_target`, compact YAML sequences,
        //    and bracket-indexed `head['sha']` also caught!
        let inline_prt = r#"name: secondchair
on: pull_request_target
jobs:
  custom:
    runs-on: ubuntu-latest
    steps:
    - name: Checkout
      uses: actions/checkout@v6
      with:
        ref: >-
          ${{ github.event.pull_request.head.sha }}
"#;
        let scanned_inline = scan_workflow(inline_prt).unwrap();
        let findings = lint_workflow_and_config(&scanned_inline, &cfg_forks_on);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].kind,
            WorkflowLintKind::PullRequestTargetChecksOutPrHead
        );

        let compact_on_and_bracket = r#"name: secondchair
on:
- pull_request_target
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v6
      with:
        ref: ${{ github.event.pull_request.head['sha'] }}
"#;
        let scanned_compact = scan_workflow(compact_on_and_bracket).unwrap();
        let findings = lint_workflow_and_config(&scanned_compact, &cfg_forks_on);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].kind,
            WorkflowLintKind::PullRequestTargetChecksOutPrHead
        );
    }

    #[test]
    fn scanner_and_validator_fail_closed_on_unrecognized_jobs_run_steps_and_bad_yaml() {
        let cfg = starter_config();
        let base = render_workflow(&cfg);

        // Extra job rejected.
        let extra_job = format!(
            "{base}\n  notify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v6\n"
        );
        let scanned = scan_workflow(&extra_job).unwrap();
        let err = validate_managed_workflow(&scanned, &cfg).unwrap_err();
        assert!(err.contains("unrecognized job"), "err={err}");

        // Custom `run:` step rejected.
        let custom_run = format!("{base}\n      - run: echo custom\n");
        let scanned = scan_workflow(&custom_run).unwrap();
        let err = validate_managed_workflow(&scanned, &cfg).unwrap_err();
        assert!(err.contains("run:"), "err={err}");

        // Future template version rejected.
        let future_ver = base.replace(
            "# secondchair-workflow-template: v2",
            "# secondchair-workflow-template: v99",
        );
        let scanned = scan_workflow(&future_ver).unwrap();
        assert!(validate_managed_workflow(&scanned, &cfg).is_err());

        // Unsupported YAML syntax fails closed during scan.
        for bad in [
            "name: secondchair\n\ton:\n",
            "name: secondchair\non: { pull_request: {} }\n",
            "name: secondchair\njobs:\n  route:\n    <<: *base\n",
            "# secondchair-workflow-template: v0\nname: secondchair\n",
            "# secondchair-workflow-template: bogus\nname: secondchair\n",
            "# secondchair-workflow-template: v2\n# secondchair-workflow-template: v2\nname: secondchair\n",
            "name: secondchair\n---\nname: second\n",
            "name: secondchair\non:\n  !!str pull_request_target:\n",
            "name: secondchair\non:\n  pull_request_target:\njobs:\n  route:\n    steps:\n      - uses: actions/checkout@v6\n        with:\n          ref: \"${{ github.event.pull_request.he\\x61d.sha }}\"\n",
            "name: secondchair\non:\n  pull_request_target:\n    types:\n      - opened\n   dedent: bad\n",
        ] {
            assert!(
                scan_workflow(bad).is_err(),
                "expected scan failure for {bad:?}"
            );
        }
    }

    #[test]
    fn review_regressions_fork_lint_compact_types_managed_anchors_and_same_sha_comment() {
        let cfg = starter_config();
        let cfg_forks_on = config_with_forks(true);
        let base = render_workflow(&cfg);

        // 1. Fork-safety lint covers `repository:` head.repo, `merge_commit_sha`, case-insensitive
        //    `REF:`/`REPOSITORY:`, bracket/whitespace variants, and compact `on.<event>.types:`!
        let prt_cases = [
            // `repository:` without `ref:`
            r#"name: secondchair
on:
  pull_request_target:
    types:
    - opened
    - synchronize
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          repository: ${{ github.event.pull_request.head.repo.full_name }}
"#,
            // Case-insensitive `REF:` + `merge_commit_sha`
            r#"name: secondchair
on:
  pull_request_target:
    types: [opened]
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          REF: ${{ github.event.pull_request.merge_commit_sha }}
"#,
            // Bracket/whitespace variants
            r#"name: secondchair
on:
  pull_request_target:
    types: [opened]
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          ref: ${{ github.event.pull_request['head'][ 'sha' ] }}
"#,
            r#"name: secondchair
on:
  pull_request_target:
    types: [opened]
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          ref: ${{ github[ 'head_ref' ] }}
"#,
        ];
        for (idx, sample) in prt_cases.iter().enumerate() {
            let scanned = scan_workflow(sample)
                .unwrap_or_else(|e| panic!("case {idx} failed scan: {}", e.reason()));
            let findings = lint_workflow_and_config(&scanned, &cfg_forks_on);
            assert_eq!(
                findings.len(),
                1,
                "case {idx} expected PullRequestTargetChecksOutPrHead, got {findings:?}"
            );
            assert_eq!(
                findings[0].kind,
                WorkflowLintKind::PullRequestTargetChecksOutPrHead
            );
            assert_eq!(findings[0].severity, WorkflowLintSeverity::Error);
        }

        // `branches:` sequence must not pollute `on_event_types`.
        let with_branches = r#"name: secondchair
on:
  pull_request:
    branches:
      - main
    types: [opened]
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
"#;
        let scanned_branches = scan_workflow(with_branches).unwrap();
        assert_eq!(
            scanned_branches
                .on_event_types
                .get("pull_request")
                .map(String::as_str),
            Some("[opened]")
        );

        // 2. Managed-anchor validator refuses customized `if:`, missing `name:`, block-scalar `name:`,
        //    empty `schedule:`, omitted `types:`, and modified `workflow_dispatch.inputs`.
        let custom_if = base.replace(
            "github.actor != 'dependabot[bot]') ||",
            "github.actor != 'dependabot[bot]' && github.actor != 'renovate[bot]') ||",
        );
        assert!(validate_managed_workflow(&scan_workflow(&custom_if).unwrap(), &cfg).is_err());

        let manual_only_if = base.replace(
            "    if: >-\n",
            "    if: github.event_name == 'workflow_dispatch'\n    # ignored:\n    x: >-\n",
        );
        assert!(validate_managed_workflow(&scan_workflow(&manual_only_if).unwrap(), &cfg).is_err());

        let missing_name = base.replace("name: secondchair\n", "");
        assert!(validate_managed_workflow(&scan_workflow(&missing_name).unwrap(), &cfg).is_err());

        let block_name = base.replace("name: secondchair\n", "name: |\n  custom\n");
        assert!(validate_managed_workflow(&scan_workflow(&block_name).unwrap(), &cfg).is_err());

        let empty_schedule = base.replace(
            "    - cron: \"7,22,37,52 * * * *\"\n",
            "    # - cron: \"7,22,37,52 * * * *\"\n",
        );
        assert!(validate_managed_workflow(&scan_workflow(&empty_schedule).unwrap(), &cfg).is_err());

        let inline_empty_pr = base.replace(
            "  pull_request:\n    types: [opened, synchronize, reopened, ready_for_review]\n",
            "  pull_request: {}\n",
        );
        assert!(
            validate_managed_workflow(&scan_workflow(&inline_empty_pr).unwrap(), &cfg).is_err()
        );

        let omitted_pr_types = base.replace(
            "    types: [opened, synchronize, reopened, ready_for_review]\n",
            "",
        );
        assert!(
            validate_managed_workflow(&scan_workflow(&omitted_pr_types).unwrap(), &cfg).is_err()
        );

        let altered_wd_default = base.replace("default: reconcile-all", "default: status");
        assert!(
            validate_managed_workflow(&scan_workflow(&altered_wd_default).unwrap(), &cfg).is_err()
        );

        // Authentic v1 alpha.1..5 `if:` (no `edited` clause) still validates cleanly!
        let v1_alpha_if = base
            .strip_prefix("# secondchair-workflow-template: v2\n")
            .unwrap()
            .replace("types: [created, edited]", "types: [created]")
            .replace(
                "        contains(fromJSON('[\"coderabbitai[bot]\",\"greptile-apps[bot]\"]'), github.event.comment.user.login) &&\n        (github.event.action == 'created' ||\n          (github.event.action == 'edited' &&\n            github.event.sender.type == 'Bot' &&\n            github.event.sender.login == github.event.comment.user.login &&\n            vars.SECONDCHAIR_STATE != '' &&\n            !contains(vars.SECONDCHAIR_STATE, '\"pending_dispatches\":{}')))) ||",
                "        contains(fromJSON('[\"coderabbitai[bot]\",\"greptile-apps[bot]\"]'), github.event.comment.user.login)) ||",
            );
        assert!(validate_managed_workflow(&scan_workflow(&v1_alpha_if).unwrap(), &cfg).is_ok());

        // 3. `resolve_preserved_action_uses` preserves inline comment when `--action-ref` matches existing full SHA.
        let sha = "e04269220b5d1945ee5afe0d9aa89ac2e300feea";
        let existing = ScannedUses {
            target: DEFAULT_ACTION_REPO.to_owned(),
            git_ref: sha.to_owned(),
            comment: Some("v0.2.3".to_owned()),
            is_full_sha: true,
        };
        assert_eq!(
            resolve_preserved_action_uses(&existing, None, Some(sha), "v0.3.0"),
            (
                DEFAULT_ACTION_REPO.to_owned(),
                sha.to_owned(),
                Some("v0.2.3".to_owned())
            )
        );
        // Different SHA drops old comment.
        let other_sha = "0123456789abcdef0123456789abcdef01234567";
        assert_eq!(
            resolve_preserved_action_uses(&existing, None, Some(other_sha), "v0.3.0"),
            (DEFAULT_ACTION_REPO.to_owned(), other_sha.to_owned(), None)
        );

        // 4. Pass 2 scanner hardening regressions:
        // (a) Split `-\n  pull_request_target` under `on:` still triggers PullRequestTargetChecksOutPrHead.
        let split_on_seq = r#"name: secondchair
on:
  - push
  -
    pull_request_target
jobs:
  route:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6
        with:
          ref: ${{ github.event.pull_request.head.sha }}
"#;
        let scanned_split = scan_workflow(split_on_seq).unwrap();
        let split_findings = lint_workflow_and_config(&scanned_split, &cfg_forks_on);
        assert_eq!(split_findings.len(), 1);
        assert_eq!(
            split_findings[0].kind,
            WorkflowLintKind::PullRequestTargetChecksOutPrHead
        );

        // (b) Block scalar dedent (`base_indent < indent < content_indent`) fails closed.
        let dedented_block = base.replace(
            "      (github.event_name == 'pull_request' &&",
            "        (github.event_name == 'pull_request' &&",
        );
        assert!(scan_workflow(&dedented_block).is_err());

        // (c) Multiline plain scalar `if:` continuation is captured (not dropped) and rejects custom guard.
        let plain_if = base.replace(
            "    if: >-\n      (github.event_name == 'pull_request' &&",
            "    if: (github.event_name == 'pull_request' &&\n      github.actor != 'custom-bot' &&",
        );
        let scanned_plain_if = scan_workflow(&plain_if).unwrap();
        assert!(validate_managed_workflow(&scanned_plain_if, &cfg).is_err());

        // (d) Trailing tokens after quoted scalar, flow-sequence aliases/tags, and empty duplicate keys fail closed.
        for bad in [
            "name: \"foo\" \"bar\\x61\"\n",
            "name: 'a' trailing\n",
            "name: secondchair\non: [*alias]\n",
            "name: secondchair\non: [&a pull_request_target]\n",
            "name: secondchair\non:\n  pull_request:\n    types: [opened]\n      nested: bad\n",
            "name: secondchair\njobs:\n  route:\n    runs-on: ubuntu-latest\n      stray: line\n",
        ] {
            assert!(
                scan_workflow(bad).is_err(),
                "expected fail-closed scan error for {bad:?}"
            );
        }
        let dup_empty_with = base.replace(
            "        with:\n          ref:",
            "        with:\n        with:\n          ref:",
        );
        let scanned_dup_with = scan_workflow(&dup_empty_with).unwrap();
        assert!(scanned_dup_with.has_duplicate_keys);
        assert!(validate_managed_workflow(&scanned_dup_with, &cfg).is_err());
    }
}
