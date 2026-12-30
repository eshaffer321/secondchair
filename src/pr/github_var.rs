//! REST-only GitHub Actions variable store for [`PrState`] and exclusive-CI-writer guard.
//!
//! See `docs/design/03-state-concurrency-and-security.md` (§1, §3).

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::clock::{Clock, SystemClock};
use crate::config::validate::is_valid_env_var_name;
use crate::env::EnvLookup;
use crate::error::{GitHubError, RemoteWriteTarget, StateError, ValidationError};
use crate::github::GitHubWriteClient;
use crate::pr::compact::MAX_MAX_BYTES;
use crate::pr::state::PrState;
use crate::types::RepoSlug;

/// Default GitHub Actions repository variable holding compact [`PrState`] JSON.
pub const DEFAULT_STATE_VARIABLE_NAME: &str = "SECONDCHAIR_STATE";

/// Environment variable set to `"true"` inside GitHub Actions runners.
pub const GITHUB_ACTIONS_ENV: &str = "GITHUB_ACTIONS";

/// Returns `true` when `env` indicates execution inside GitHub Actions
/// (`GITHUB_ACTIONS=true`).
#[must_use]
pub fn is_github_actions(env: &dyn EnvLookup) -> bool {
    env.get(GITHUB_ACTIONS_ENV).as_deref() == Some("true")
}

/// Enforces the exclusive-CI-writer guard (`03 §1`).
///
/// Remote state mutations are permitted only when `GITHUB_ACTIONS=true` or when
/// `dry_run` is `true` (read-only preview). Otherwise returns
/// [`ValidationError::RemoteWriteRequiresCi`] (exit code `2`).
pub fn require_ci_for_remote_write(
    target: &RemoteWriteTarget,
    dry_run: bool,
    env: &dyn EnvLookup,
) -> Result<(), ValidationError> {
    if dry_run || is_github_actions(env) {
        Ok(())
    } else {
        Err(ValidationError::RemoteWriteRequiresCi {
            target: target.clone(),
        })
    }
}

/// Returns `true` when `name` matches `^[A-Z_][A-Z0-9_]*$` and does not start
/// with the reserved `GITHUB_` prefix (`02 §4`).
#[must_use]
pub fn is_valid_actions_variable_name(name: &str) -> bool {
    is_valid_env_var_name(name) && !name.starts_with("GITHUB_")
}

/// REST-only repository Actions variable store for [`PrState`] (`03 §3`).
///
/// Uses [`GitHubWriteClient`] (`SECONDCHAIR_GITHUB_TOKEN`) strictly via REST
/// and never reads `vars.<NAME>`. Tracks existence via an internal
/// [`AtomicBool`]:
/// - Missing (`false`) → `POST /actions/variables` (`201`); `409`/`422` returns
///   [`StateError::Conflict`] without ever falling through to `PATCH`.
/// - Existing (`true`) → `PATCH /actions/variables/{name}` (`204`); `404`
///   retries **once** with `POST` (returning [`StateError::Conflict`] on
///   `409`/`422`).
pub struct GithubActionsVarStore {
    github_write: Arc<dyn GitHubWriteClient>,
    repo: RepoSlug,
    variable_name: String,
    clock: Arc<dyn Clock>,
    exists: AtomicBool,
    last_state_bytes: AtomicUsize,
}

impl fmt::Debug for GithubActionsVarStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubActionsVarStore")
            .field("repo", &self.repo)
            .field("variable_name", &self.variable_name)
            .field("exists", &self.exists.load(Ordering::Acquire))
            .field(
                "last_state_bytes",
                &self.last_state_bytes.load(Ordering::Acquire),
            )
            .field("github_write", &"[REDACTED]")
            .finish()
    }
}

impl GithubActionsVarStore {
    /// Creates a store targeting `variable_name` in `repo` using [`SystemClock`].
    ///
    /// Rejects invalid variable names (or names starting with `GITHUB_`) with
    /// [`ValidationError::InvalidVariableName`].
    pub fn new(
        github_write: Arc<dyn GitHubWriteClient>,
        repo: RepoSlug,
        variable_name: impl Into<String>,
    ) -> Result<Self, ValidationError> {
        Self::with_clock(github_write, repo, variable_name, Arc::new(SystemClock))
    }

    /// Creates a store with an injected UTC [`Clock`] (used to stamp empty state
    /// returned when `GET` yields `404`).
    pub fn with_clock(
        github_write: Arc<dyn GitHubWriteClient>,
        repo: RepoSlug,
        variable_name: impl Into<String>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ValidationError> {
        let variable_name = variable_name.into();
        if !is_valid_actions_variable_name(&variable_name) {
            return Err(ValidationError::InvalidVariableName);
        }
        Ok(Self {
            github_write,
            repo,
            variable_name,
            clock,
            exists: AtomicBool::new(false),
            last_state_bytes: AtomicUsize::new(0),
        })
    }

    /// Returns the target repository slug.
    #[must_use]
    pub fn repo(&self) -> &RepoSlug {
        &self.repo
    }

    /// Returns the configured repository Actions variable name.
    #[must_use]
    pub fn variable_name(&self) -> &str {
        &self.variable_name
    }

    /// Returns whether the store currently believes the variable exists.
    #[must_use]
    pub fn exists(&self) -> bool {
        self.exists.load(Ordering::Acquire)
    }

    /// Returns the byte length of the most recently loaded or persisted state
    /// payload (`0` when the variable has not been loaded or does not exist).
    #[must_use]
    pub fn last_state_bytes(&self) -> usize {
        self.last_state_bytes.load(Ordering::Acquire)
    }

    /// Loads and validates [`PrState`] via
    /// `GET /repos/{owner}/{repo}/actions/variables/{name}`.
    ///
    /// Returns an empty [`PrState`] (`revision = 0`) when GitHub responds with
    /// `404 Not Found`. Malformed or invalid JSON returns a sanitized
    /// [`StateError::Serialize`] without modifying remote state.
    pub async fn load(&self) -> Result<PrState, StateError> {
        match self
            .github_write
            .get_actions_variable(&self.repo, &self.variable_name)
            .await
        {
            Ok(var) => {
                self.exists.store(true, Ordering::Release);
                let state = PrState::from_json_str(&var.value)?;
                self.last_state_bytes
                    .store(var.value.len(), Ordering::Release);
                Ok(state)
            }
            Err(GitHubError::NotFound) => {
                self.exists.store(false, Ordering::Release);
                self.last_state_bytes.store(0, Ordering::Release);
                Ok(PrState::empty(self.clock.now()))
            }
            Err(err) => Err(StateError::GitHub(err)),
        }
    }

    /// Validates and persists `state` as compact single-line JSON to the Actions
    /// variable.
    ///
    /// Runs [`PrState::validate`] and enforces [`MAX_MAX_BYTES`] (`48_000` bytes)
    /// before issuing any network request so invalid or oversized state can never
    /// be written to a plaintext repository variable.
    pub async fn save(&self, state: &PrState) -> Result<(), StateError> {
        state.validate()?;
        let payload = state.to_json_string()?;
        if payload.len() > MAX_MAX_BYTES {
            return Err(StateError::BudgetExceeded {
                bytes: payload.len(),
                max_bytes: MAX_MAX_BYTES,
            });
        }

        if self.exists.load(Ordering::Acquire) {
            match self
                .github_write
                .update_actions_variable(&self.repo, &self.variable_name, &payload)
                .await
            {
                Ok(()) => {
                    self.last_state_bytes
                        .store(payload.len(), Ordering::Release);
                    Ok(())
                }
                Err(GitHubError::NotFound) => {
                    self.exists.store(false, Ordering::Release);
                    self.last_state_bytes.store(0, Ordering::Release);
                    self.create(&payload).await
                }
                Err(err) => Err(StateError::GitHub(err)),
            }
        } else {
            self.create(&payload).await
        }
    }

    async fn create(&self, payload: &str) -> Result<(), StateError> {
        match self
            .github_write
            .create_actions_variable(&self.repo, &self.variable_name, payload)
            .await
        {
            Ok(()) => {
                self.exists.store(true, Ordering::Release);
                self.last_state_bytes
                    .store(payload.len(), Ordering::Release);
                Ok(())
            }
            Err(GitHubError::HttpStatus { status: 409 | 422 }) => Err(StateError::Conflict),
            Err(err) => Err(StateError::GitHub(err)),
        }
    }
}
