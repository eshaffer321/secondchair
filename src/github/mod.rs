//! Dual-token GitHub REST client, normalized DTOs, and comment markers.
//!
//! Read operations use [`GitHubReadClient`] (backed by the built-in
//! `GITHUB_TOKEN`, because fine-grained PATs cannot call the Checks API) while
//! writes and repository-variable access use [`GitHubWriteClient`] (backed by
//! `SECONDCHAIR_GITHUB_TOKEN`). See `docs/design/01-architecture-and-contracts.md`
//! (§3.3, §5) and `docs/design/04-adapters-cli-and-actions.md` (§1.1, §5.1).

pub mod client;
pub mod retry;

use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::GitHubError;
use crate::pr::PagedResult;
use crate::types::{CommitSha, PrNumber, ProviderName, RepoSlug};

/// Canonical opening delimiter for `secondchair:v1` PR comment markers (`04 §1.1`).
pub const MARKER_PREFIX: &str = "<!-- secondchair:v1 ";

/// Canonical closing delimiter for `secondchair:v1` PR comment markers (`04 §1.1`).
pub const MARKER_SUFFIX: &str = " -->";

/// Minimum valid `attempt` number in a `secondchair:v1` comment marker.
pub const MIN_MARKER_ATTEMPT: u32 = 1;

/// Maximum valid `attempt` number in a `secondchair:v1` comment marker.
pub const MAX_MARKER_ATTEMPT: u32 = 999_999;

/// Normalized GitHub user or bot actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhActor {
    pub id: u64,
    pub login: String,
    #[serde(rename = "type")]
    pub user_type: String,
}

/// Normalized authenticated GitHub identity returned by `GET /user`.
///
/// GitHub App installation tokens cannot call `GET /user` (GitHub returns HTTP
/// `403`); configure `routing.trusted_marker_authors` in that case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhAuthenticatedUser {
    pub id: u64,
    pub login: String,
    #[serde(rename = "type")]
    pub user_type: String,
}

/// Normalized GitHub App attribution attached to comments or check runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhApp {
    pub id: u64,
    pub slug: String,
}

/// Normalized live pull request snapshot fetched from `GET /repos/{o}/{r}/pulls/{n}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhPullRequest {
    pub number: PrNumber,
    /// Numeric repository ID of the base repository (compared against `PrState::repository_id`).
    pub repo_id: u64,
    pub head_sha: CommitSha,
    pub state: String,
    pub merged: bool,
    pub draft: bool,
    pub is_fork: bool,
    pub author: Option<GhActor>,
    pub labels: Vec<String>,
    pub base_ref: String,
    #[serde(default)]
    pub additions: Option<u64>,
    #[serde(default)]
    pub deletions: Option<u64>,
    #[serde(default)]
    pub changed_files: Option<u64>,
}

impl GhPullRequest {
    /// Returns `true` when the pull request is open and not merged.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.state.eq_ignore_ascii_case("open") && !self.merged
    }
}

/// Normalized GitHub Actions repository variable (`GET /actions/variables/{name}`).
///
/// [`fmt::Debug`] redacts `value` so arbitrary or unexpectedly sensitive
/// repository-variable contents are never formatted into logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhActionsVariable {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for GhActionsVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GhActionsVariable")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("value_bytes", &self.value.len())
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Normalized GitHub issue / PR timeline comment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhIssueComment {
    pub id: u64,
    pub body: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub user: Option<GhActor>,
    #[serde(default)]
    pub performed_via_github_app: Option<GhApp>,
}

/// Normalized GitHub pull request review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhPullReview {
    pub id: u64,
    pub user: Option<GhActor>,
    pub state: String,
    pub body: String,
    pub commit_id: Option<CommitSha>,
    pub submitted_at: Option<DateTime<Utc>>,
}

/// Normalized GitHub check run for a commit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhCheckRun {
    pub id: u64,
    pub name: String,
    pub head_sha: CommitSha,
    pub status: String,
    pub conclusion: Option<String>,
    pub started_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub output_title: Option<String>,
    pub output_summary: Option<String>,
    pub app: Option<GhApp>,
}

/// Normalized GitHub commit status entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GhCommitStatus {
    pub id: u64,
    pub sha: CommitSha,
    pub state: String,
    pub context: String,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub creator: Option<GhActor>,
}

/// Read-only GitHub REST contract backed by the built-in `GITHUB_TOKEN`.
///
/// Kept separate from [`GitHubWriteClient`] because fine-grained PATs cannot
/// call the Checks API (`04 §5.1`).
#[async_trait]
pub trait GitHubReadClient: Send + Sync {
    /// Fetches live pull request metadata (`GET /repos/{owner}/{repo}/pulls/{pr}`).
    async fn get_pull_request(
        &self,
        repo: &RepoSlug,
        pr_number: PrNumber,
    ) -> Result<GhPullRequest, GitHubError>;

    /// Lists PR/issue comments (`GET /repos/{owner}/{repo}/issues/{pr}/comments`).
    ///
    /// When `since` is `Some(t)`, implementations send `since = floor(t) - 1s`
    /// and walk backward from `Link: rel="last"` when `last > max_github_pages`.
    async fn list_issue_comments(
        &self,
        repo: &RepoSlug,
        pr_number: PrNumber,
        since: Option<DateTime<Utc>>,
    ) -> Result<PagedResult<GhIssueComment>, GitHubError>;

    /// Lists PR reviews (`GET /repos/{owner}/{repo}/pulls/{pr}/reviews`),
    /// walking backward from `Link: rel="last"` when `last > max_github_pages`.
    async fn list_pull_reviews(
        &self,
        repo: &RepoSlug,
        pr_number: PrNumber,
    ) -> Result<PagedResult<GhPullReview>, GitHubError>;

    /// Lists check runs for `sha` (`GET /repos/{owner}/{repo}/commits/{sha}/check-runs`)
    /// with `filter=all` and optional `check_name`.
    async fn list_check_runs(
        &self,
        repo: &RepoSlug,
        sha: &CommitSha,
        check_name: Option<&str>,
    ) -> Result<PagedResult<GhCheckRun>, GitHubError>;

    /// Lists commit statuses for `sha` (`GET /repos/{owner}/{repo}/commits/{sha}/statuses`),
    /// following `rel="next"` up to `max_github_pages` (newest-first).
    async fn list_commit_statuses(
        &self,
        repo: &RepoSlug,
        sha: &CommitSha,
    ) -> Result<PagedResult<GhCommitStatus>, GitHubError>;
}

/// Write-capable GitHub REST contract backed by `SECONDCHAIR_GITHUB_TOKEN`.
///
/// Scoped to repository Actions variables, PR/issue comment creation, and PAT
/// identity lookup (`GET /user`).
#[async_trait]
pub trait GitHubWriteClient: Send + Sync {
    /// Fetches the authenticated user (`GET /user`) for PAT marker trust checks.
    async fn get_authenticated_user(&self) -> Result<GhAuthenticatedUser, GitHubError>;

    /// Posts an issue/PR comment (`POST /repos/{owner}/{repo}/issues/{pr}/comments`).
    ///
    /// Implementations must **never** auto-retry on `5xx` or timeout.
    async fn create_issue_comment(
        &self,
        repo: &RepoSlug,
        pr_number: PrNumber,
        body: &str,
    ) -> Result<GhIssueComment, GitHubError>;

    /// Reads a repository Actions variable (`GET /repos/{owner}/{repo}/actions/variables/{name}`).
    async fn get_actions_variable(
        &self,
        repo: &RepoSlug,
        name: &str,
    ) -> Result<GhActionsVariable, GitHubError>;

    /// Creates a repository Actions variable (`POST /repos/{owner}/{repo}/actions/variables`,
    /// expecting HTTP `201`).
    ///
    /// Implementations must **never** auto-retry on `5xx` or timeout.
    async fn create_actions_variable(
        &self,
        repo: &RepoSlug,
        name: &str,
        value: &str,
    ) -> Result<(), GitHubError>;

    /// Updates an existing repository Actions variable
    /// (`PATCH /repos/{owner}/{repo}/actions/variables/{name}`, expecting HTTP `204`).
    async fn update_actions_variable(
        &self,
        repo: &RepoSlug,
        name: &str,
        value: &str,
    ) -> Result<(), GitHubError>;
}

/// Parsed `secondchair:v1` PR comment marker (`04 §1.1`).
///
/// Canonical wire form:
/// `<!-- secondchair:v1 provider=<name|none> sha=<sha> attempt=<1..=999_999> -->`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchMarker {
    /// `None` represents `provider=none` (the exhaustion notification marker).
    pub provider: Option<ProviderName>,
    pub sha: CommitSha,
    /// Attempt number in `1..=999_999`.
    pub attempt: u32,
}

impl DispatchMarker {
    /// Formats this marker into its canonical HTML comment line, returning `None`
    /// if `self.attempt` falls outside `1..=999_999`.
    #[must_use]
    pub fn format(&self) -> Option<String> {
        format_marker(self.provider.as_ref(), &self.sha, self.attempt)
    }

    /// Returns `true` when this marker is an exhaustion notification (`provider=none`).
    #[must_use]
    pub const fn is_exhaustion(&self) -> bool {
        self.provider.is_none()
    }
}

/// Formats a canonical `secondchair:v1` comment marker (`04 §1.1`).
///
/// Returns `None` if `attempt` is outside [`MIN_MARKER_ATTEMPT`]..=[`MAX_MARKER_ATTEMPT`].
#[must_use]
pub fn format_marker(
    provider: Option<&ProviderName>,
    sha: &CommitSha,
    attempt: u32,
) -> Option<String> {
    if !(MIN_MARKER_ATTEMPT..=MAX_MARKER_ATTEMPT).contains(&attempt) {
        return None;
    }
    let provider_str = provider.map_or("none", ProviderName::as_str);
    Some(format!(
        "{MARKER_PREFIX}provider={provider_str} sha={sha} attempt={attempt}{MARKER_SUFFIX}"
    ))
}

/// Appends a formatted `secondchair:v1` marker on line 2 of `body`.
///
/// Returns `None` if `attempt` is outside `1..=999_999`.
#[must_use]
pub fn append_marker(
    body: &str,
    provider: Option<&ProviderName>,
    sha: &CommitSha,
    attempt: u32,
) -> Option<String> {
    let marker = format_marker(provider, sha, attempt)?;
    let trimmed = body.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        Some(marker)
    } else {
        Some(format!("{trimmed}\n{marker}"))
    }
}

/// Strictly parses a single line containing a `secondchair:v1` comment marker.
///
/// Requires exact field order (`provider`, `sha`, `attempt`), single-space
/// separators, canonical non-zero decimal `attempt` in `1..=999_999` (no `+`
/// sign or leading zeros), valid [`ProviderName`] or `"none"`, and valid
/// [`CommitSha`]. Leading/trailing whitespace is trimmed; quoted lines (e.g.
/// `> <!-- ... -->`) or surrounding prose on the same line are rejected.
#[must_use]
pub fn parse_marker(line: &str) -> Option<DispatchMarker> {
    let trimmed = line.trim();
    let inner = trimmed
        .strip_prefix(MARKER_PREFIX)?
        .strip_suffix(MARKER_SUFFIX)?;

    let mut parts = inner.split(' ');
    let provider_field = parts.next()?;
    let sha_field = parts.next()?;
    let attempt_field = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let provider_raw = provider_field.strip_prefix("provider=")?;
    let provider = if provider_raw == "none" {
        None
    } else {
        Some(ProviderName::try_from(provider_raw).ok()?)
    };

    let sha_raw = sha_field.strip_prefix("sha=")?;
    let sha = CommitSha::try_from(sha_raw).ok()?;

    let attempt_raw = attempt_field.strip_prefix("attempt=")?;
    if attempt_raw.is_empty()
        || attempt_raw.starts_with('0')
        || !attempt_raw.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let attempt = attempt_raw.parse::<u32>().ok()?;
    if !(MIN_MARKER_ATTEMPT..=MAX_MARKER_ATTEMPT).contains(&attempt) {
        return None;
    }

    Some(DispatchMarker {
        provider,
        sha,
        attempt,
    })
}

/// Extracts all valid `secondchair:v1` markers appearing on standalone lines
/// outside Markdown fenced code blocks (` ``` ` / `~~~`) in `body`.
#[must_use]
pub fn parse_markers_in_body(body: &str) -> Vec<DispatchMarker> {
    let mut markers = Vec::new();
    let mut active_fence: Option<(u8, usize)> = None;

    for line in body.lines() {
        let trimmed = line.trim_start_matches([' ', '\t']);
        if let Some((fence_byte, fence_len)) = detect_fence_prefix(trimmed) {
            match active_fence {
                None => {
                    // Backtick info strings may not contain backticks (CommonMark).
                    let rest = &trimmed[fence_len..];
                    if fence_byte != b'`' || !rest.as_bytes().contains(&b'`') {
                        active_fence = Some((fence_byte, fence_len));
                    }
                    continue;
                }
                Some((open_byte, open_len))
                    if open_byte == fence_byte
                        && fence_len >= open_len
                        && trimmed[fence_len..].trim().is_empty() =>
                {
                    active_fence = None;
                    continue;
                }
                Some(_) => continue,
            }
        }
        if active_fence.is_some() {
            continue;
        }
        if let Some(marker) = parse_marker(line) {
            markers.push(marker);
        }
    }

    markers
}

fn detect_fence_prefix(trimmed: &str) -> Option<(u8, usize)> {
    let bytes = trimmed.as_bytes();
    let first = *bytes.first()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let count = bytes.iter().take_while(|&&b| b == first).count();
    (count >= 3).then_some((first, count))
}

/// Trust anchor policy determining whose PR comment markers may be adopted (`03 §6`).
///
/// Fails closed when empty: untrusted commenters can never spoof dispatch or
/// exhaustion markers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MarkerTrustPolicy {
    /// Authenticated PAT login from `GET /user` (only trusted when `user.type == "User"`).
    pub authenticated_user_login: Option<String>,
    /// Explicit `routing.trusted_marker_authors` allowlist (required for GitHub
    /// App tokens since `GET /user` returns HTTP `403`, e.g. `["my-app[bot]"]`).
    pub trusted_authors: Vec<String>,
}

impl MarkerTrustPolicy {
    /// Builds a trust policy from an optional `GET /user` result and configured
    /// `routing.trusted_marker_authors`.
    ///
    /// Ignores `authenticated_user` if `user_type != "User"` or `login` is empty.
    #[must_use]
    pub fn from_authenticated_user<I, S>(
        authenticated_user: Option<&GhAuthenticatedUser>,
        trusted_authors: I,
    ) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let authenticated_user_login = authenticated_user.and_then(|u| {
            let login = u.login.trim();
            (u.user_type == "User" && !login.is_empty()).then(|| login.to_owned())
        });
        let trusted_authors = trusted_authors
            .into_iter()
            .map(Into::into)
            .filter(|s| !s.trim().is_empty())
            .collect();
        Self {
            authenticated_user_login,
            trusted_authors,
        }
    }

    /// Returns `true` when `comment` was authored by a trusted actor under this policy.
    #[must_use]
    pub fn is_trusted_comment(&self, comment: &GhIssueComment) -> bool {
        let Some(author) = &comment.user else {
            return false;
        };
        if author.login.is_empty() {
            return false;
        }
        if let Some(ref pat_login) = self.authenticated_user_login
            && !pat_login.is_empty()
            && author.user_type == "User"
            && author.login.eq_ignore_ascii_case(pat_login)
        {
            return true;
        }
        self.trusted_authors.iter().any(|allowed| {
            let trimmed = allowed.trim();
            !trimmed.is_empty() && author.login.eq_ignore_ascii_case(trimmed)
        })
    }
}

/// A trusted, eligible `secondchair:v1` marker paired with its source comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedMarker {
    pub marker: DispatchMarker,
    pub comment_id: u64,
    pub created_at: DateTime<Utc>,
}

/// Returns all trusted-author markers matching `target_sha` whose `attempt` is
/// strictly greater than `cleared_before_attempt(provider)` (`0` for
/// `provider=none`), sorted by highest `attempt` first, then highest comment `id`.
#[must_use]
pub fn select_eligible_markers<F>(
    comments: &[GhIssueComment],
    target_sha: &CommitSha,
    trust: &MarkerTrustPolicy,
    cleared_before_attempt: F,
) -> Vec<SelectedMarker>
where
    F: Fn(&ProviderName) -> u32,
{
    let mut eligible = Vec::new();
    for comment in comments {
        if !trust.is_trusted_comment(comment) {
            continue;
        }
        for marker in parse_markers_in_body(&comment.body) {
            if &marker.sha != target_sha {
                continue;
            }
            let watermark = marker.provider.as_ref().map_or(0, &cleared_before_attempt);
            if marker.attempt <= watermark {
                continue;
            }
            eligible.push(SelectedMarker {
                marker,
                comment_id: comment.id,
                created_at: comment.created_at,
            });
        }
    }

    eligible.sort_by(|a, b| {
        b.marker
            .attempt
            .cmp(&a.marker.attempt)
            .then_with(|| b.comment_id.cmp(&a.comment_id))
    });
    eligible
}

/// Selects the highest-`attempt` (then highest comment `id`) eligible trusted
/// marker for `target_sha`, respecting per-provider `cleared_before_attempt`
/// watermarks (`04 §1.1`).
///
/// `provider=none` exhaustion markers are always eligible (since `attempt >= 1`
/// and `"none"` has no provider watermark); callers handle `marker.provider == None`
/// by recording `exhausted_notified = true` rather than creating a `PendingReceipt`.
#[must_use]
pub fn select_latest_marker<F>(
    comments: &[GhIssueComment],
    target_sha: &CommitSha,
    trust: &MarkerTrustPolicy,
    cleared_before_attempt: F,
) -> Option<SelectedMarker>
where
    F: Fn(&ProviderName) -> u32,
{
    select_eligible_markers(comments, target_sha, trust, cleared_before_attempt)
        .into_iter()
        .next()
}
