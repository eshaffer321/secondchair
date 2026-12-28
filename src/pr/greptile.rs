//! REST API v1 Greptile remote PR adapter (`04 §3.2`, `02 §3–§4`).
//!
//! Triggers reviews via `POST /v1/code-reviews` (optionally resolving
//! `repositoryId` first via `GET /v1/repositories?remoteUrl=github.com/<repo>`),
//! polls solely via `GET /v1/code-reviews/{id}` (zero GitHub list endpoints),
//! and probes strictly against `evidence.remote_poll` without duplicating
//! state-machine transition logic.
//!
//! # Provisional shapes & templates (M0.3)
//!
//! Live Milestone 0 empirical items (`M0.1`–`M0.3` in
//! `docs/design/05-adrs-and-open-questions.md` §3) remain `UNVERIFIED`. The
//! `GET /v1/repositories` wrapper shapes, structured HTTP `403` error
//! codes/RFC 9457 `application/problem+json` `type` URIs, and anchored `FAILED`
//! `failureReason` prefixes below are provisional/docs-calibrated and should be
//! verified against captured M0.3 sandbox fixtures once collected.

use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderMap, HeaderValue, RETRY_AFTER, USER_AGENT};
use reqwest::{Response, StatusCode, Url};
use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use tracing::{debug, warn};

use crate::clock::{Clock, SystemClock};
use crate::config::validate::is_valid_env_var_name;
use crate::duration::parse_human_duration;
use crate::env::EnvLookup;
use crate::error::ValidationError;
#[cfg(any(test, feature = "test-support"))]
use crate::github::client::parse_base_url_with_loopback;
use crate::github::client::{
    GITHUB_USER_AGENT, RedactedAuthHeader, append_url_segments, decode_json_bounded,
    decode_json_with_limit, parse_base_url, redact_url_for_debug, same_origin,
};
use crate::github::retry::parse_retry_after;
use crate::pr::probe_helpers::{first_non_empty_line, matches_anchored_prefix};
use crate::pr::state::{PendingReceipt, classify_quota_reason, is_valid_remote_review_id};
use crate::pr::{
    AttemptDisposition, EvidenceRequirements, PrAdapter, PrDispatchContext, PrEvidence, PrRuntime,
    ProbeVerdict, RemotePollPayload, RemotePollState, TriggerResult, validate_single_line_field,
};
use crate::types::{LimitScope, ProviderKind, ProviderName, TriggerMode};

/// Default Greptile REST API v1 base URL (`02 §3`, `04 §3.2`).
pub const DEFAULT_GREPTILE_API_BASE_URL: &str = "https://api.greptile.com";

/// Returns `true` for reserved GitHub/Actions/runner credential environment
/// variables that may never be bound to a remote vendor adapter's `api_key_env`.
#[must_use]
pub fn is_forbidden_remote_api_key_env(name: &str) -> bool {
    name == "GITHUB_TOKEN"
        || name == "SECONDCHAIR_GITHUB_TOKEN"
        || name.starts_with("GITHUB_")
        || name.starts_with("ACTIONS_")
        || name.starts_with("RUNNER_")
}

/// Default environment variable name holding the Greptile API key (`02 §3`, `04 §3.2`).
pub const DEFAULT_GREPTILE_API_KEY_ENV: &str = "GREPTILE_API_KEY";

/// Default Greptile GitHub bot login (`02 §4`).
pub const DEFAULT_GREPTILE_BOT_LOGIN: &str = "greptile-apps[bot]";

/// Default Greptile GitHub App slug (`02 §4`).
pub const DEFAULT_GREPTILE_APP_SLUG: &str = "greptile-apps";

const ACCEPT_JSON: &str = "application/json";
const MAX_ERROR_CODE_LEN: usize = 128;
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const MAX_LOGGED_PROBLEM_SLUG_LEN: usize = 64;
const ERROR_LOG_PEEK_TIMEOUT: Duration = Duration::from_secs(2);
const GREPTILE_ERROR_TYPE_PREFIX: &str = "https://docs.greptile.com/errors/";

/// Provisional anchored first-non-empty-line prefixes for Greptile `FAILED`
/// `failureReason` values indicating billing-cycle quota exhaustion
/// (M0.3 calibration pending; `05 §3`).
///
/// Checked before [`PROVISIONAL_RATE_LIMIT_FAILURE_PREFIXES`] so specific
/// billing-cycle strings map to [`LimitScope::BillingCycle`].
const PROVISIONAL_BILLING_QUOTA_FAILURE_PREFIXES: &[&str] = &[
    "CREDITS_EXHAUSTED",
    "FREE_PLAN_LIMIT_REACHED",
    "OPEN_SOURCE_LIMIT_REACHED",
    "SPEND_LIMIT_REACHED",
    "BILLING_CYCLE_EXHAUSTED",
    "Monthly quota exceeded",
    "Monthly limit reached",
    "Credits exhausted",
    "Insufficient credits",
    "Free plan limit reached",
    "Open source limit reached",
    "Spend limit reached",
];

/// Provisional anchored first-non-empty-line prefixes for Greptile `FAILED`
/// `failureReason` values indicating rolling rate-limit throttling
/// (M0.3 calibration pending; `05 §3`).
const PROVISIONAL_RATE_LIMIT_FAILURE_PREFIXES: &[&str] = &[
    "RATE_LIMITED",
    "RATE_LIMIT_EXCEEDED",
    "TOO_MANY_REQUESTS",
    "Rate limit exceeded",
    "Rate limit reached",
    "Rate limited",
    "Too many requests",
    "Quota exceeded",
];

/// Optional Greptile review tier sent on `POST /v1/code-reviews` (`02 §3–§4`, `04 §3.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GreptileTier {
    Base,
    Plus,
    Apex,
}

impl GreptileTier {
    /// Returns the canonical lowercase config value (`"base"`, `"plus"`, or `"apex"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Plus => "plus",
            Self::Apex => "apex",
        }
    }

    /// Returns the uppercase Greptile REST API v1 wire value (`"BASE"`, `"PLUS"`, or `"APEX"`).
    #[must_use]
    pub const fn as_wire_str(self) -> &'static str {
        match self {
            Self::Base => "BASE",
            Self::Plus => "PLUS",
            Self::Apex => "APEX",
        }
    }
}

impl fmt::Display for GreptileTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Struct-driven configuration for [`GreptileAdapter`] (`02 §3–§4`, `04 §3.2`).
///
/// [`fmt::Debug`] strips query strings and fragments from `api_base_url`
/// (redacting completely on embedded credentials or unparseable URLs) and
/// redacts `api_key_env` so accidentally pasted secrets are never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct GreptileConfig {
    pub api_base_url: String,
    pub api_key_env: String,
    pub repository_id: Option<String>,
    pub post_comments: bool,
    pub tier: Option<GreptileTier>,
    pub bot_login: String,
    pub app_slug: String,
    #[cfg(any(test, feature = "test-support"))]
    allow_insecure_loopback: bool,
}

impl Default for GreptileConfig {
    fn default() -> Self {
        Self {
            api_base_url: DEFAULT_GREPTILE_API_BASE_URL.to_owned(),
            api_key_env: DEFAULT_GREPTILE_API_KEY_ENV.to_owned(),
            repository_id: None,
            post_comments: true,
            tier: None,
            bot_login: DEFAULT_GREPTILE_BOT_LOGIN.to_owned(),
            app_slug: DEFAULT_GREPTILE_APP_SLUG.to_owned(),
            #[cfg(any(test, feature = "test-support"))]
            allow_insecure_loopback: false,
        }
    }
}

impl fmt::Debug for GreptileConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GreptileConfig")
            .field("api_base_url", &redact_url_for_debug(&self.api_base_url))
            .field("api_key_env", &"[REDACTED]")
            .field("repository_id", &self.repository_id)
            .field("post_comments", &self.post_comments)
            .field("tier", &self.tier)
            .field("bot_login", &self.bot_login)
            .field("app_slug", &self.app_slug)
            .finish_non_exhaustive()
    }
}

impl GreptileConfig {
    /// Creates a configuration targeting `api_base_url` (must be `https://`)
    /// with canonical `04 §3.2` defaults.
    #[must_use]
    pub fn with_api_base_url(api_base_url: impl Into<String>) -> Self {
        Self {
            api_base_url: api_base_url.into(),
            ..Self::default()
        }
    }

    /// Test-only constructor allowing plaintext `http://` strictly on loopback
    /// hosts (`localhost`, `127.0.0.0/8`, `::1`) so local `wiremock` servers can
    /// be targeted without enabling plaintext HTTP in production builds.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_insecure_loopback_url_for_tests(api_base_url: impl Into<String>) -> Self {
        Self {
            api_base_url: api_base_url.into(),
            allow_insecure_loopback: true,
            ..Self::default()
        }
    }

    /// Validates `api_base_url`, `api_key_env`, optional `repository_id`,
    /// `bot_login`, and `app_slug` without echoing raw sensitive values.
    pub fn validate(&self, provider: &ProviderName) -> Result<(), ValidationError> {
        let _ = self.validate_and_parse_base_url(provider)?;
        Ok(())
    }

    fn validate_and_parse_base_url(&self, provider: &ProviderName) -> Result<Url, ValidationError> {
        #[cfg(any(test, feature = "test-support"))]
        let parsed = if self.allow_insecure_loopback {
            parse_base_url_with_loopback(&self.api_base_url)
        } else {
            parse_base_url(&self.api_base_url)
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let parsed = parse_base_url(&self.api_base_url);

        let base_url = parsed.map_err(|err| match err {
            ValidationError::InvalidGithubApiBaseUrl { reason } => {
                ValidationError::InvalidProviderField {
                    provider: provider.clone(),
                    field: "api_base_url",
                    reason,
                }
            }
            other => other,
        })?;

        if !is_valid_env_var_name(&self.api_key_env) {
            return Err(ValidationError::InvalidEnvVarName {
                field: format!("providers.{provider}.api_key_env"),
            });
        }
        if is_forbidden_remote_api_key_env(&self.api_key_env) {
            return Err(ValidationError::ForbiddenRemoteApiKeyEnv {
                provider: provider.clone(),
            });
        }
        if let Some(ref repository_id) = self.repository_id {
            validate_single_line_field(provider, "repository_id", repository_id)?;
        }
        validate_single_line_field(provider, "bot_login", &self.bot_login)?;
        validate_single_line_field(provider, "app_slug", &self.app_slug)?;

        Ok(base_url)
    }

    fn normalized(self) -> Self {
        Self {
            api_base_url: self.api_base_url.trim().to_owned(),
            api_key_env: self.api_key_env,
            repository_id: self.repository_id.map(|id| id.trim().to_owned()),
            post_comments: self.post_comments,
            tier: self.tier,
            bot_login: self.bot_login.trim().to_owned(),
            app_slug: self.app_slug.trim().to_owned(),
            #[cfg(any(test, feature = "test-support"))]
            allow_insecure_loopback: self.allow_insecure_loopback,
        }
    }
}

/// REST API v1 Greptile remote PR adapter (`ProviderKind::Greptile`,
/// `TriggerMode::Api`).
#[derive(Clone)]
pub struct GreptileAdapter {
    name: ProviderName,
    config: GreptileConfig,
    base_url: Url,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for GreptileAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GreptileAdapter")
            .field("name", &self.name)
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl GreptileAdapter {
    /// Creates a validated [`GreptileAdapter`] using [`SystemClock`].
    pub fn new(name: ProviderName, config: GreptileConfig) -> Result<Self, ValidationError> {
        Self::with_clock(name, config, Arc::new(SystemClock))
    }

    /// Creates a validated [`GreptileAdapter`] with an injected UTC [`Clock`]
    /// (used for deterministic `Retry-After` HTTP-date parsing).
    pub fn with_clock(
        name: ProviderName,
        config: GreptileConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ValidationError> {
        let base_url = config.validate_and_parse_base_url(&name)?;
        Ok(Self {
            name,
            config: config.normalized(),
            base_url,
            clock,
        })
    }

    /// Creates a [`GreptileAdapter`] using the canonical `04 §3.2` defaults.
    #[must_use]
    pub fn with_defaults(name: ProviderName) -> Self {
        let config = GreptileConfig::default();
        let base_url = parse_base_url(&config.api_base_url)
            .expect("DEFAULT_GREPTILE_API_BASE_URL is a valid https:// URL");
        Self {
            name,
            config,
            base_url,
            clock: Arc::new(SystemClock),
        }
    }

    /// Returns the adapter's normalized configuration.
    #[must_use]
    pub const fn config(&self) -> &GreptileConfig {
        &self.config
    }

    fn load_bearer_auth(&self, env: &dyn EnvLookup) -> Option<RedactedAuthHeader> {
        let raw = env.get(&self.config.api_key_env)?;
        RedactedAuthHeader::from_bearer_token(&raw).ok()
    }

    fn endpoint_url(&self, segments: &[&str]) -> Option<Url> {
        let url = append_url_segments(&self.base_url, segments)?;
        same_origin(&self.base_url, &url).then_some(url)
    }

    async fn lookup_repository_id(
        &self,
        ctx: &PrDispatchContext,
        rt: &PrRuntime,
        auth: &RedactedAuthHeader,
    ) -> Result<String, TriggerResult> {
        const ENDPOINT: &str = "list_repositories";
        let Some(url) = self.endpoint_url(&["v1", "repositories"]) else {
            warn_config_rejection(
                &self.name,
                ENDPOINT,
                None,
                "invalid_endpoint_url",
                "config_error",
                false,
                &ProblemTypeLog::None,
            );
            return Err(rejected_config("config_error", false));
        };
        let remote_url = format!("github.com/{}", ctx.repo);

        let req = match rt
            .http
            .get(url)
            .query(&[("remoteUrl", remote_url.as_str())])
            .header(ACCEPT, HeaderValue::from_static(ACCEPT_JSON))
            .header(USER_AGENT, HeaderValue::from_static(GITHUB_USER_AGENT))
            .header(AUTHORIZATION, auth.as_header_value())
            .build()
        {
            Ok(req) => req,
            Err(err) => return Err(rejected_transport(&self.name, ENDPOINT, &err)),
        };
        let req_url = req.url().clone();
        let resp = match rt.http.execute(req).await {
            Ok(resp) => resp,
            Err(err) => return Err(rejected_transport(&self.name, ENDPOINT, &err)),
        };

        let status = resp.status();
        debug!(
            provider = self.name.as_str(),
            endpoint = ENDPOINT,
            status = status.as_u16(),
            "Greptile API response"
        );

        if status.is_redirection()
            || resp.url() != &req_url
            || !same_origin(&self.base_url, resp.url())
        {
            warn_config_rejection(
                &self.name,
                ENDPOINT,
                Some(status.as_u16()),
                "redirect_or_origin_mismatch",
                "config_error",
                false,
                &ProblemTypeLog::None,
            );
            return Err(rejected_config("config_error", false));
        }

        match status {
            StatusCode::OK => {
                let Ok(list) = decode_json_bounded::<WireRepositoryList>(resp).await else {
                    warn!(
                        provider = self.name.as_str(),
                        endpoint = ENDPOINT,
                        status = status.as_u16(),
                        cause = "decode_error",
                        reason = "transient_failure",
                        "Greptile repository lookup response decode failed"
                    );
                    return Err(TriggerResult::Rejected(
                        AttemptDisposition::TransientFailure {
                            reason: "transient_failure".to_owned(),
                        },
                    ));
                };
                match resolve_single_repository_id(list.into_vec(), &remote_url) {
                    Ok(id) => Ok(id),
                    Err(miss) => {
                        warn_repo_lookup_miss(&self.name, ENDPOINT, miss);
                        Err(rejected_config("config_error", false))
                    }
                }
            }
            StatusCode::TOO_MANY_REQUESTS => {
                Err(rate_limited_429(resp.headers(), self.clock.now()))
            }
            StatusCode::UNAUTHORIZED => {
                warn_config_rejection(
                    &self.name,
                    ENDPOINT,
                    Some(status.as_u16()),
                    "unauthorized",
                    "auth_rejected",
                    false,
                    &ProblemTypeLog::None,
                );
                Err(rejected_config("auth_rejected", false))
            }
            StatusCode::FORBIDDEN => {
                let classified = classify_forbidden_response(resp, auth).await;
                warn_config_rejection(
                    &self.name,
                    ENDPOINT,
                    Some(status.as_u16()),
                    "forbidden",
                    classified.reason,
                    classified.billing_inactive,
                    &classified.problem_type,
                );
                Err(TriggerResult::Rejected(AttemptDisposition::ConfigError {
                    reason: classified.reason.to_owned(),
                    billing_inactive: classified.billing_inactive,
                }))
            }
            s if s.is_server_error() => {
                // POST /v1/code-reviews has not been sent yet, so GET 5xx is definitely rejected.
                Err(TriggerResult::Rejected(
                    AttemptDisposition::TransientFailure {
                        reason: "transient_failure".to_owned(),
                    },
                ))
            }
            _ => {
                let problem_type = peek_problem_type_for_log(resp, auth).await;
                warn_config_rejection(
                    &self.name,
                    ENDPOINT,
                    Some(status.as_u16()),
                    "unexpected_status",
                    "config_error",
                    false,
                    &problem_type,
                );
                Err(rejected_config("config_error", false))
            }
        }
    }
}

#[async_trait]
impl PrAdapter for GreptileAdapter {
    fn name(&self) -> &ProviderName {
        &self.name
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Greptile
    }

    fn trigger_mode(&self) -> TriggerMode {
        TriggerMode::Api
    }

    fn evidence_requirements(&self, _receipt: &PendingReceipt) -> EvidenceRequirements {
        EvidenceRequirements {
            issue_comments: false,
            pull_reviews: false,
            check_runs: false,
            check_name_filter: None,
            commit_statuses: false,
            remote_poll: true,
        }
    }

    async fn trigger(&self, ctx: &PrDispatchContext, rt: &PrRuntime) -> TriggerResult {
        const ENDPOINT: &str = "create_code_review";
        let Some(auth) = self.load_bearer_auth(rt.env.as_ref()) else {
            warn!(
                provider = self.name.as_str(),
                endpoint = ENDPOINT,
                cause = "missing_secret_env",
                reason = "missing_secret_env",
                "Greptile API key env var is missing or invalid"
            );
            return rejected_config("missing_secret_env", false);
        };

        let repository_id = match self.config.repository_id.as_deref() {
            Some(id) => id.to_owned(),
            None => match self.lookup_repository_id(ctx, rt, &auth).await {
                Ok(id) => id,
                Err(result) => return result,
            },
        };

        let Some(url) = self.endpoint_url(&["v1", "code-reviews"]) else {
            warn_config_rejection(
                &self.name,
                ENDPOINT,
                None,
                "invalid_endpoint_url",
                "config_error",
                false,
                &ProblemTypeLog::None,
            );
            return rejected_config("config_error", false);
        };
        let body = CreateCodeReviewBody {
            repository_id: &repository_id,
            change_type: "MERGE_REQUEST",
            merge_request_key: ctx.pr_number.to_string(),
            post: self.config.post_comments,
            tier: self.config.tier.map(GreptileTier::as_wire_str),
        };

        // Never auto-retry POST /v1/code-reviews on 5xx or timeout (`01 §5`, `04 §3.2`).
        let req = match rt
            .http
            .post(url)
            .header(ACCEPT, HeaderValue::from_static(ACCEPT_JSON))
            .header(USER_AGENT, HeaderValue::from_static(GITHUB_USER_AGENT))
            .header(AUTHORIZATION, auth.as_header_value())
            .json(&body)
            .build()
        {
            Ok(req) => req,
            Err(err) => return post_transport_result(&self.name, ENDPOINT, &err),
        };
        let req_url = req.url().clone();
        let resp = match rt.http.execute(req).await {
            Ok(resp) => resp,
            Err(err) => return post_transport_result(&self.name, ENDPOINT, &err),
        };

        let status = resp.status();
        debug!(
            provider = self.name.as_str(),
            endpoint = ENDPOINT,
            status = status.as_u16(),
            "Greptile API response"
        );

        if status.is_redirection() {
            warn_config_rejection(
                &self.name,
                ENDPOINT,
                Some(status.as_u16()),
                "redirect",
                "config_error",
                false,
                &ProblemTypeLog::None,
            );
            return rejected_config("config_error", false);
        }
        if resp.url() != &req_url || !same_origin(&self.base_url, resp.url()) {
            // Only reachable if the caller passed a redirect-following client
            // instead of `build_default_http_client()`. Because the redirected
            // POST may already have reached another endpoint, fail closed as
            // `Ambiguous` rather than cascading or accepting it.
            warn!(
                provider = self.name.as_str(),
                endpoint = ENDPOINT,
                status = status.as_u16(),
                cause = "origin_mismatch",
                reason = "transient_failure",
                outcome = "ambiguous",
                "Greptile API redirect crossed origin boundary"
            );
            return TriggerResult::Ambiguous {
                reason: "transient_failure".to_owned(),
            };
        }

        if status.is_success() {
            return match decode_json_bounded::<JsonObject<WireCreateCodeReviewResponse>>(resp).await
            {
                Ok(JsonObject(WireCreateCodeReviewResponse { id: Some(id) }))
                    if is_usable_remote_review_id(&id) && !auth.exposes_token(&id) =>
                {
                    TriggerResult::Accepted {
                        trigger_comment_id: None,
                        dispatched_at_override: None,
                        remote_review_id: Some(id),
                    }
                }
                _ => {
                    // Do not cascade after a 2xx review whose ID could not be captured
                    // or unexpectedly echoed the bearer token.
                    warn!(
                        provider = self.name.as_str(),
                        endpoint = ENDPOINT,
                        status = status.as_u16(),
                        cause = "invalid_review_response",
                        reason = "transient_failure",
                        outcome = "ambiguous",
                        "Greptile review creation response missing usable review ID"
                    );
                    TriggerResult::Ambiguous {
                        reason: "transient_failure".to_owned(),
                    }
                }
            };
        }

        match status {
            StatusCode::TOO_MANY_REQUESTS => rate_limited_429(resp.headers(), self.clock.now()),
            StatusCode::UNAUTHORIZED => {
                warn_config_rejection(
                    &self.name,
                    ENDPOINT,
                    Some(status.as_u16()),
                    "unauthorized",
                    "auth_rejected",
                    false,
                    &ProblemTypeLog::None,
                );
                rejected_config("auth_rejected", false)
            }
            StatusCode::FORBIDDEN => {
                let classified = classify_forbidden_response(resp, &auth).await;
                warn_config_rejection(
                    &self.name,
                    ENDPOINT,
                    Some(status.as_u16()),
                    "forbidden",
                    classified.reason,
                    classified.billing_inactive,
                    &classified.problem_type,
                );
                TriggerResult::Rejected(AttemptDisposition::ConfigError {
                    reason: classified.reason.to_owned(),
                    billing_inactive: classified.billing_inactive,
                })
            }
            s if s.is_server_error() => TriggerResult::Ambiguous {
                reason: "transient_failure".to_owned(),
            },
            // Other 4xx (including 402 — do not assume HTTP 402 is a billing signal
            // until proven in a fixture) and any other non-2xx/5xx status.
            _ => {
                let problem_type = peek_problem_type_for_log(resp, &auth).await;
                warn_config_rejection(
                    &self.name,
                    ENDPOINT,
                    Some(status.as_u16()),
                    "unexpected_status",
                    "config_error",
                    false,
                    &problem_type,
                );
                rejected_config("config_error", false)
            }
        }
    }

    async fn poll_remote(&self, remote_review_id: &str, rt: &PrRuntime) -> RemotePollState {
        const ENDPOINT: &str = "get_code_review";
        if !is_usable_remote_review_id(remote_review_id) {
            warn!(
                provider = self.name.as_str(),
                endpoint = ENDPOINT,
                cause = "invalid_review_id",
                outcome = "failed_transient",
                "Greptile remote review poll skipped due to invalid review ID"
            );
            return failed_poll();
        }
        let Some(auth) = self.load_bearer_auth(rt.env.as_ref()) else {
            warn!(
                provider = self.name.as_str(),
                endpoint = ENDPOINT,
                cause = "missing_secret_env",
                outcome = "failed_transient",
                "Greptile API key env var is missing or invalid"
            );
            return failed_poll();
        };
        if auth.exposes_token(remote_review_id) {
            warn!(
                provider = self.name.as_str(),
                endpoint = ENDPOINT,
                cause = "token_echoed_in_review_id",
                outcome = "failed_transient",
                "Greptile remote review poll refused review ID matching bearer token"
            );
            return failed_poll();
        }
        let Some(url) = self.endpoint_url(&["v1", "code-reviews", remote_review_id]) else {
            warn!(
                provider = self.name.as_str(),
                endpoint = ENDPOINT,
                cause = "invalid_endpoint_url",
                outcome = "failed_transient",
                "Greptile remote review poll failed to construct endpoint URL"
            );
            return failed_poll();
        };

        let req = match rt
            .http
            .get(url)
            .header(ACCEPT, HeaderValue::from_static(ACCEPT_JSON))
            .header(USER_AGENT, HeaderValue::from_static(GITHUB_USER_AGENT))
            .header(AUTHORIZATION, auth.as_header_value())
            .build()
        {
            Ok(req) => req,
            Err(err) => {
                log_transport_error(&self.name, ENDPOINT, &err);
                return failed_poll();
            }
        };
        let req_url = req.url().clone();
        let resp = match rt.http.execute(req).await {
            Ok(resp) => resp,
            Err(err) => {
                log_transport_error(&self.name, ENDPOINT, &err);
                return failed_poll();
            }
        };

        let status = resp.status();
        debug!(
            provider = self.name.as_str(),
            endpoint = ENDPOINT,
            status = status.as_u16(),
            "Greptile API response"
        );

        if status.is_redirection()
            || resp.url() != &req_url
            || !same_origin(&self.base_url, resp.url())
        {
            warn!(
                provider = self.name.as_str(),
                endpoint = ENDPOINT,
                status = status.as_u16(),
                cause = "redirect_or_origin_mismatch",
                outcome = "failed_transient",
                "Greptile remote review poll rejected redirect or origin mismatch"
            );
            return failed_poll();
        }

        match status {
            StatusCode::OK => {
                match decode_json_bounded::<JsonObject<WireGreptileReview>>(resp).await {
                    Ok(JsonObject(wire)) => RemotePollState::Ok(wire.into_payload()),
                    Err(_) => {
                        warn!(
                            provider = self.name.as_str(),
                            endpoint = ENDPOINT,
                            status = status.as_u16(),
                            cause = "decode_error",
                            outcome = "failed_transient",
                            "Greptile remote review poll response decode failed"
                        );
                        failed_poll()
                    }
                }
            }
            StatusCode::NOT_FOUND => RemotePollState::NotFound,
            StatusCode::UNAUTHORIZED => {
                warn!(
                    provider = self.name.as_str(),
                    endpoint = ENDPOINT,
                    status = status.as_u16(),
                    cause = "unauthorized",
                    problem_type = "none",
                    outcome = "failed_transient",
                    "Greptile remote review poll failed"
                );
                failed_poll()
            }
            StatusCode::FORBIDDEN => {
                let problem_type = peek_problem_type_for_log(resp, &auth).await;
                warn!(
                    provider = self.name.as_str(),
                    endpoint = ENDPOINT,
                    status = status.as_u16(),
                    cause = "forbidden",
                    problem_type = problem_type.as_str(),
                    outcome = "failed_transient",
                    "Greptile remote review poll failed"
                );
                failed_poll()
            }
            StatusCode::TOO_MANY_REQUESTS => failed_poll(),
            s if s.is_server_error() => failed_poll(),
            _ => {
                let problem_type = peek_problem_type_for_log(resp, &auth).await;
                warn!(
                    provider = self.name.as_str(),
                    endpoint = ENDPOINT,
                    status = status.as_u16(),
                    cause = "unexpected_status",
                    problem_type = problem_type.as_str(),
                    outcome = "failed_transient",
                    "Greptile remote review poll failed"
                );
                failed_poll()
            }
        }
    }

    fn probe(&self, receipt: &PendingReceipt, evidence: &PrEvidence) -> ProbeVerdict {
        match &evidence.remote_poll {
            RemotePollState::Ok(payload) => probe_payload(receipt, payload),
            RemotePollState::NotFound => {
                ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                    reason: "remote_review_not_found".to_owned(),
                })
            }
            RemotePollState::FailedTransient(_) | RemotePollState::NotRequested => {
                ProbeVerdict::Waiting
            }
        }
    }
}

// --- Pure helpers & probe classification ---

fn rejected_config(reason: &'static str, billing_inactive: bool) -> TriggerResult {
    TriggerResult::Rejected(AttemptDisposition::ConfigError {
        reason: reason.to_owned(),
        billing_inactive,
    })
}

fn log_transport_error(provider: &ProviderName, endpoint: &'static str, err: &reqwest::Error) {
    debug!(
        provider = provider.as_str(),
        endpoint,
        is_connect = err.is_connect() || err.is_builder(),
        is_timeout = err.is_timeout(),
        "Greptile API transport error"
    );
}

fn rejected_transport(
    provider: &ProviderName,
    endpoint: &'static str,
    err: &reqwest::Error,
) -> TriggerResult {
    log_transport_error(provider, endpoint, err);
    // POST /v1/code-reviews has not been sent yet, so GET failure is definitely rejected.
    let reason = if err.is_connect() || err.is_builder() {
        "connect_error"
    } else {
        "transient_failure"
    };
    TriggerResult::Rejected(AttemptDisposition::TransientFailure {
        reason: reason.to_owned(),
    })
}

fn post_transport_result(
    provider: &ProviderName,
    endpoint: &'static str,
    err: &reqwest::Error,
) -> TriggerResult {
    log_transport_error(provider, endpoint, err);
    if err.is_connect() || err.is_builder() {
        TriggerResult::Rejected(AttemptDisposition::TransientFailure {
            reason: "connect_error".to_owned(),
        })
    } else {
        TriggerResult::Ambiguous {
            reason: "transient_failure".to_owned(),
        }
    }
}

fn failed_poll() -> RemotePollState {
    RemotePollState::FailedTransient("transient_failure".to_owned())
}

fn is_usable_remote_review_id(id: &str) -> bool {
    is_valid_remote_review_id(id) && id != "." && id != ".."
}

fn extract_retry_after(headers: &HeaderMap, now: DateTime<Utc>) -> Option<Duration> {
    headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| parse_retry_after(raw, now))
        .map(|parsed| parsed.delay)
}

fn rate_limited_429(headers: &HeaderMap, now: DateTime<Utc>) -> TriggerResult {
    let retry_after = extract_retry_after(headers, now);
    match retry_after {
        Some(delay) if delay.is_zero() => TriggerResult::Rejected(AttemptDisposition::Ineligible {
            reason: "rate_limited".to_owned(),
        }),
        _ => TriggerResult::Rejected(AttemptDisposition::QuotaDenied {
            retry_after,
            scope: LimitScope::RollingWindow,
            reason: "rate_limited".to_owned(),
        }),
    }
}

fn probe_payload(receipt: &PendingReceipt, payload: &RemotePollPayload) -> ProbeVerdict {
    if let Some(ref key) = payload.head_commit_key
        && !key.trim().eq_ignore_ascii_case(receipt.sha.as_str())
    {
        return ProbeVerdict::Resolved(AttemptDisposition::Uncertain {
            reason: "head_commit_mismatch".to_owned(),
        });
    }

    match payload.status.trim() {
        "PENDING" => ProbeVerdict::InProgress {
            evidence: "PENDING".to_owned(),
        },
        "REVIEWING_FILES" => ProbeVerdict::InProgress {
            evidence: "REVIEWING_FILES".to_owned(),
        },
        "GENERATING_SUMMARY" => ProbeVerdict::InProgress {
            evidence: "GENERATING_SUMMARY".to_owned(),
        },
        "COMPLETED" => ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
            evidence: "remote_review_completed".to_owned(),
            billable_credits: payload.billable_credits,
        }),
        "SKIPPED" => ProbeVerdict::Resolved(classify_skip_reason(
            payload.skip_reason.as_deref().map(str::trim),
        )),
        "FAILED" => {
            ProbeVerdict::Resolved(classify_failure_reason(payload.failure_reason.as_deref()))
        }
        _ => ProbeVerdict::Resolved(AttemptDisposition::Uncertain {
            reason: "uncertain".to_owned(),
        }),
    }
}

fn classify_skip_reason(skip_reason: Option<&str>) -> AttemptDisposition {
    match skip_reason {
        Some("NO_REVIEWABLE_FILES") => AttemptDisposition::NoOp {
            reason: "NO_REVIEWABLE_FILES".to_owned(),
        },
        Some("NO_REVIEW_NEEDED") => AttemptDisposition::NoOp {
            reason: "NO_REVIEW_NEEDED".to_owned(),
        },
        Some("AUTHOR_NOT_COVERED") => AttemptDisposition::Ineligible {
            reason: "AUTHOR_NOT_COVERED".to_owned(),
        },
        Some("BILLING_CHECK_UNAVAILABLE") => AttemptDisposition::TransientFailure {
            reason: "BILLING_CHECK_UNAVAILABLE".to_owned(),
        },
        Some("CANCELLED") => AttemptDisposition::TransientFailure {
            reason: "CANCELLED".to_owned(),
        },
        Some("SUBSCRIPTION_INACTIVE") => AttemptDisposition::ConfigError {
            reason: "SUBSCRIPTION_INACTIVE".to_owned(),
            billing_inactive: true,
        },
        Some("SUBSCRIPTION_UNPAID") => AttemptDisposition::ConfigError {
            reason: "SUBSCRIPTION_UNPAID".to_owned(),
            billing_inactive: true,
        },
        Some("CREDITS_EXHAUSTED") => AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: "CREDITS_EXHAUSTED".to_owned(),
        },
        Some("FREE_PLAN_LIMIT_REACHED") => AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: "FREE_PLAN_LIMIT_REACHED".to_owned(),
        },
        Some("OPEN_SOURCE_LIMIT_REACHED") => AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: "OPEN_SOURCE_LIMIT_REACHED".to_owned(),
        },
        Some("SPEND_LIMIT_REACHED") => AttemptDisposition::QuotaDenied {
            retry_after: None,
            scope: LimitScope::BillingCycle,
            reason: "SPEND_LIMIT_REACHED".to_owned(),
        },
        _ => AttemptDisposition::Uncertain {
            reason: "unknown_skip_reason".to_owned(),
        },
    }
}

fn matches_failure_template(line: &str, prefixes: &[&str]) -> bool {
    let trimmed = line.trim();
    prefixes.iter().any(|&prefix| {
        matches_anchored_prefix(trimmed, prefix)
            && (!prefix
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
                || trimmed.as_bytes().get(prefix.trim().len()) != Some(&b'_'))
    })
}

fn classify_failure_reason(failure_reason: Option<&str>) -> AttemptDisposition {
    if let Some(line) = failure_reason.and_then(first_non_empty_line) {
        if matches_failure_template(line, PROVISIONAL_BILLING_QUOTA_FAILURE_PREFIXES) {
            // Provisional (M0.3 UNVERIFIED): defer to `monthly_window_bounds`
            // (`retry_after: None`) instead of passing a 24h-clamped human
            // duration parsed from prose.
            return AttemptDisposition::QuotaDenied {
                retry_after: None,
                scope: LimitScope::BillingCycle,
                reason: classify_quota_reason(LimitScope::BillingCycle, line).to_owned(),
            };
        }
        if matches_failure_template(line, PROVISIONAL_RATE_LIMIT_FAILURE_PREFIXES) {
            return AttemptDisposition::QuotaDenied {
                retry_after: parse_human_duration(line),
                scope: LimitScope::RollingWindow,
                reason: "rate_limited".to_owned(),
            };
        }
    }
    AttemptDisposition::TransientFailure {
        reason: "FAILED".to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProblemTypeLog {
    Matched(&'static str),
    DocsSlug(String),
    Unmapped,
    None,
}

impl ProblemTypeLog {
    fn as_str(&self) -> &str {
        match self {
            Self::Matched(code) => code,
            Self::DocsSlug(slug) => slug.as_str(),
            Self::Unmapped => "unmapped",
            Self::None => "none",
        }
    }
}

struct ForbiddenClassification {
    reason: &'static str,
    billing_inactive: bool,
    problem_type: ProblemTypeLog,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RepoLookupMiss {
    EmptyList,
    NoValidRepositoryId,
    NoMatchingRemote,
    AmbiguousMatches { count: usize },
}

fn warn_config_rejection(
    provider: &ProviderName,
    endpoint: &'static str,
    status: Option<u16>,
    cause: &'static str,
    reason: &'static str,
    billing_inactive: bool,
    problem_type: &ProblemTypeLog,
) {
    match status {
        Some(status) => warn!(
            provider = provider.as_str(),
            endpoint,
            status,
            cause,
            reason,
            billing_inactive,
            problem_type = problem_type.as_str(),
            "Greptile API rejected request"
        ),
        None => warn!(
            provider = provider.as_str(),
            endpoint,
            cause,
            reason,
            billing_inactive,
            problem_type = problem_type.as_str(),
            "Greptile API rejected request"
        ),
    }
}

fn warn_repo_lookup_miss(provider: &ProviderName, endpoint: &'static str, miss: RepoLookupMiss) {
    match miss {
        RepoLookupMiss::EmptyList => warn!(
            provider = provider.as_str(),
            endpoint,
            status = 200u16,
            cause = "empty_repository_list",
            reason = "config_error",
            "Greptile repository lookup returned no matching repository"
        ),
        RepoLookupMiss::NoValidRepositoryId => warn!(
            provider = provider.as_str(),
            endpoint,
            status = 200u16,
            cause = "no_valid_repository_id",
            reason = "config_error",
            "Greptile repository lookup returned no usable repository ID"
        ),
        RepoLookupMiss::NoMatchingRemote => warn!(
            provider = provider.as_str(),
            endpoint,
            status = 200u16,
            cause = "no_matching_remote_url",
            reason = "config_error",
            "Greptile repository lookup found no entry matching remote URL"
        ),
        RepoLookupMiss::AmbiguousMatches { count } => warn!(
            provider = provider.as_str(),
            endpoint,
            status = 200u16,
            cause = "ambiguous_repository_ids",
            count,
            reason = "config_error",
            "Greptile repository lookup returned multiple distinct matching IDs"
        ),
    }
}

fn resolve_single_repository_id(
    entries: Vec<WireRepository>,
    expected_remote_url: &str,
) -> Result<String, RepoLookupMiss> {
    if entries.is_empty() {
        return Err(RepoLookupMiss::EmptyList);
    }
    let mut matches: BTreeSet<String> = BTreeSet::new();
    let mut saw_valid_id = false;
    for entry in entries {
        let Some(raw_id) = entry.id.as_deref().or(entry.repository_id.as_deref()) else {
            continue;
        };
        let trimmed = raw_id.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
            continue;
        }
        saw_valid_id = true;
        if let Some(ref remote) = entry.remote_url
            && !normalize_remote_url(remote).eq_ignore_ascii_case(expected_remote_url)
        {
            continue;
        }
        matches.insert(trimmed.to_owned());
    }
    match matches.len() {
        0 if !saw_valid_id => Err(RepoLookupMiss::NoValidRepositoryId),
        0 => Err(RepoLookupMiss::NoMatchingRemote),
        1 => Ok(matches.into_iter().next().expect("matches has length 1")),
        count => Err(RepoLookupMiss::AmbiguousMatches { count }),
    }
}

fn normalize_remote_url(raw: &str) -> &str {
    let s = raw.trim();
    let s = strip_prefix_ignore_ascii_case(s, "https://")
        .or_else(|| strip_prefix_ignore_ascii_case(s, "http://"))
        .unwrap_or(s);
    let s = s.trim_end_matches('/');
    strip_suffix_ignore_ascii_case(s, ".git").unwrap_or(s)
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then_some(&s[prefix.len()..])
}

fn strip_suffix_ignore_ascii_case<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let start = s.len().checked_sub(suffix.len())?;
    let tail = s.get(start..)?;
    tail.eq_ignore_ascii_case(suffix).then_some(&s[..start])
}

fn extract_problem_type_slug(raw: &str) -> Option<&str> {
    let slug = raw.trim().strip_prefix(GREPTILE_ERROR_TYPE_PREFIX)?;
    (!slug.is_empty() && !slug.chars().any(char::is_whitespace)).then_some(slug)
}

/// Strict lowercase `[a-z0-9_-]{1,64}` check applied ONLY to slugs extracted
/// from the exact `https://docs.greptile.com/errors/` prefix (deliberately
/// narrower in charset and length than `normalize_error_code`, which caps at
/// 128 bytes and rejects repeated/edge separators). Rejects uppercase slugs and
/// any exact or substring match (case-sensitive or ASCII case-insensitive) of
/// the bearer token.
fn is_safe_docs_slug_for_log(raw_docs_slug: &str, auth: &RedactedAuthHeader) -> bool {
    !raw_docs_slug.is_empty()
        && raw_docs_slug.len() <= MAX_LOGGED_PROBLEM_SLUG_LEN
        && raw_docs_slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
        && !auth.exposes_token(raw_docs_slug)
        && !auth.exposes_token_ignore_ascii_case(raw_docs_slug)
}

fn classify_docs_problem_type_for_log(
    raw_type: Option<&str>,
    auth: &RedactedAuthHeader,
) -> ProblemTypeLog {
    let Some(raw) = raw_type else {
        return ProblemTypeLog::None;
    };
    if let Some(slug) = raw.trim().strip_prefix(GREPTILE_ERROR_TYPE_PREFIX)
        && is_safe_docs_slug_for_log(slug, auth)
    {
        return ProblemTypeLog::DocsSlug(slug.to_owned());
    }
    ProblemTypeLog::Unmapped
}

async fn peek_problem_type_for_log(resp: Response, auth: &RedactedAuthHeader) -> ProblemTypeLog {
    tokio::time::timeout(
        ERROR_LOG_PEEK_TIMEOUT,
        decode_json_with_limit::<JsonObject<WireProblemTypeOnly>>(resp, MAX_ERROR_BODY_BYTES),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .map_or(ProblemTypeLog::None, |JsonObject(body)| {
        classify_docs_problem_type_for_log(body.kind.as_deref(), auth)
    })
}

async fn classify_forbidden_response(
    resp: Response,
    auth: &RedactedAuthHeader,
) -> ForbiddenClassification {
    decode_json_with_limit::<JsonObject<WireGreptileErrorBody>>(resp, MAX_ERROR_BODY_BYTES)
        .await
        .ok()
        .map_or(
            ForbiddenClassification {
                reason: "config_error",
                billing_inactive: false,
                problem_type: ProblemTypeLog::None,
            },
            |JsonObject(body)| body.classify(auth),
        )
}

/// Normalizes a strictly machine-readable vendor error code (`snake_case`,
/// `kebab-case`, `SCREAMING_SNAKE_CASE`, or `camelCase`) into
/// `UPPER_SNAKE_CASE`. Rejects internal whitespace, punctuation, and leading,
/// trailing, or repeated separators so free-form prose never classifies as a
/// structured error code.
fn normalize_error_code(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ERROR_CODE_LEN {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        || !bytes.last().is_some_and(u8::is_ascii_alphanumeric)
    {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len() + 8);
    let mut prev_sep = false;
    let mut prev_lower_or_digit = false;
    for &b in bytes {
        if b.is_ascii_alphanumeric() {
            if b.is_ascii_uppercase() && prev_lower_or_digit && !prev_sep {
                out.push('_');
            }
            out.push(b.to_ascii_uppercase() as char);
            prev_sep = false;
            prev_lower_or_digit = b.is_ascii_lowercase() || b.is_ascii_digit();
        } else if matches!(b, b'_' | b'-') && !prev_sep {
            out.push('_');
            prev_sep = true;
            prev_lower_or_digit = false;
        } else {
            return None;
        }
    }
    Some(out)
}

/// Provisional/docs-calibrated mapping from normalized Greptile HTTP `403`
/// error codes and RFC 9457 `https://docs.greptile.com/errors/<slug>` problem
/// types to allowlisted `(reason, billing_inactive)` tuples (live M0.3 wire
/// fixture capture pending; `05 §3`). Speculative billing aliases (e.g.
/// `ACCOUNT_INACTIVE`, `PAYMENT_REQUIRED`) and generic `"FORBIDDEN"` are
/// intentionally excluded and fall through to non-billing `"config_error"`.
fn classify_normalized_forbidden_code(code: &str) -> Option<(&'static str, bool)> {
    match code {
        "BILLING_DENIED" => Some(("billing_denied", true)),
        "SUBSCRIPTION_INACTIVE" | "BILLING_INACTIVE" | "INACTIVE_SUBSCRIPTION" => {
            Some(("SUBSCRIPTION_INACTIVE", true))
        }
        "SUBSCRIPTION_UNPAID" | "BILLING_UNPAID" | "UNPAID_SUBSCRIPTION" => {
            Some(("SUBSCRIPTION_UNPAID", true))
        }
        "TIER_UNAVAILABLE" | "UNAVAILABLE_TIER" | "TIER_NOT_AVAILABLE" | "TIER_NOT_ALLOWED" => {
            Some(("tier_unavailable", false))
        }
        "REVIEWS_DISABLED"
        | "CODE_REVIEWS_DISABLED"
        | "REVIEW_DISABLED"
        | "REPOSITORY_REVIEWS_DISABLED" => Some(("reviews_disabled", false)),
        "POSTING_RESTRICTED"
        | "COMMENT_POSTING_RESTRICTED"
        | "POST_COMMENTS_RESTRICTED"
        | "POST_RESTRICTED" => Some(("posting_restricted", false)),
        "AUTH_REJECTED"
        | "UNAUTHORIZED"
        | "INVALID_API_KEY"
        | "INVALID_TOKEN"
        | "API_KEY_INVALID"
        | "API_KEY_REVOKED"
        | "INSUFFICIENT_PERMISSIONS"
        | "INSUFFICIENT_SCOPE"
        | "PERMISSION_DENIED"
        | "PERMISSION_REQUIRED"
        | "ACCESS_DENIED"
        | "AUTH_FAILED" => Some(("auth_rejected", false)),
        _ => None,
    }
}

// --- Private wire DTOs (provisional shapes where marked pending M0.3) ---

/// Map-only Serde wrapper so `serde_json` cannot deserialize positional JSON
/// arrays (e.g. `["rev-1"]`, `["COMPLETED"]`, `["SUBSCRIPTION_INACTIVE"]`) into
/// named response structs.
struct JsonObject<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = T;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map))
            }
        }

        deserializer
            .deserialize_map(ObjectVisitor(PhantomData))
            .map(JsonObject)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateCodeReviewBody<'a> {
    repository_id: &'a str,
    change_type: &'static str,
    merge_request_key: String,
    post: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    tier: Option<&'static str>,
}

#[derive(Deserialize)]
struct WireCreateCodeReviewResponse {
    #[serde(default)]
    id: Option<String>,
}

/// `GET /v1/repositories` response envelope. Live Greptile API v1 returns
/// `{ "items": [...], "nextCursor": ... }` (verified 2026-12-22); legacy/mock
/// array, `repositories`, and `data` wrappers remain accepted.
#[derive(Deserialize)]
#[serde(untagged)]
enum WireRepositoryList {
    WrappedItems(JsonObject<WireItemsWrapper>),
    Array(Vec<JsonObject<WireRepository>>),
    WrappedRepositories(JsonObject<WireRepositoriesWrapper>),
    WrappedData(JsonObject<WireDataWrapper>),
}

#[derive(Deserialize)]
struct WireItemsWrapper {
    items: Vec<JsonObject<WireRepository>>,
}

#[derive(Deserialize)]
struct WireRepositoriesWrapper {
    repositories: Vec<JsonObject<WireRepository>>,
}

#[derive(Deserialize)]
struct WireDataWrapper {
    data: Vec<JsonObject<WireRepository>>,
}

impl WireRepositoryList {
    fn into_vec(self) -> Vec<WireRepository> {
        let wrapped = match self {
            Self::WrappedItems(JsonObject(w)) => w.items,
            Self::Array(items) => items,
            Self::WrappedRepositories(JsonObject(w)) => w.repositories,
            Self::WrappedData(JsonObject(w)) => w.data,
        };
        wrapped.into_iter().map(|JsonObject(item)| item).collect()
    }
}

/// Provisional repository entry in `GET /v1/repositories` (M0.3 calibration
/// pending; `05 §3`).
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireRepository {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    repository_id: Option<String>,
    #[serde(default)]
    remote_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGreptileReview {
    status: String,
    #[serde(default)]
    skip_reason: Option<String>,
    #[serde(default)]
    failure_reason: Option<String>,
    #[serde(default)]
    billable_credits: Option<u32>,
    #[serde(default)]
    head_commit_key: Option<String>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    attributed_author_key: Option<String>,
}

impl WireGreptileReview {
    fn into_payload(self) -> RemotePollPayload {
        RemotePollPayload {
            status: self.status,
            skip_reason: self.skip_reason,
            failure_reason: self.failure_reason,
            billable_credits: self.billable_credits,
            head_commit_key: self.head_commit_key,
            tier: self.tier,
            attributed_author_key: self.attributed_author_key,
        }
    }
}

/// Minimal RFC 9457 top-level `type` extractor used solely for sanitized
/// `warn!` logging on non-`403` error statuses without invoking `403`
/// classification rules.
#[derive(Deserialize)]
struct WireProblemTypeOnly {
    #[serde(
        default,
        rename = "type",
        deserialize_with = "deserialize_optional_type"
    )]
    kind: Option<String>,
}

/// Zero-allocation lenient deserializer for top-level RFC 9457 `type` so a
/// malformed non-string value (e.g. `"type": 123`) does not drop sibling `code`
/// fields on `WireGreptileErrorBody`.
fn deserialize_optional_type<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OptionalType {
        Str(String),
        Other(serde::de::IgnoredAny),
    }

    Ok(match Option::<OptionalType>::deserialize(deserializer)? {
        Some(OptionalType::Str(value)) => Some(value),
        Some(OptionalType::Other(_)) | None => None,
    })
}

/// Provisional/docs-calibrated Greptile HTTP `403` structured error envelope
/// (RFC 9457 `application/problem+json` + legacy fields; live M0.3 wire capture
/// pending; `05 §3`). Only structured machine-readable code/type fields are
/// inspected; free-form `title`, `detail`, `instance`, `permission`, and
/// `message` fields are intentionally ignored and never retained or logged.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGreptileErrorBody {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    error: Option<WireGreptileErrorField>,
    #[serde(
        default,
        rename = "type",
        deserialize_with = "deserialize_optional_type"
    )]
    kind: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum WireGreptileErrorField {
    Code(String),
    Object(JsonObject<WireGreptileErrorObject>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireGreptileErrorObject {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    error_code: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default, rename = "type")]
    kind: Option<String>,
}

impl WireGreptileErrorBody {
    fn classify(&self, auth: &RedactedAuthHeader) -> ForbiddenClassification {
        let mut candidates: [Option<&str>; 7] = [
            self.code.as_deref(),
            self.error_code.as_deref(),
            self.reason.as_deref(),
            None,
            None,
            None,
            None,
        ];
        match &self.error {
            Some(WireGreptileErrorField::Code(code)) => {
                candidates[3] = Some(code.as_str());
            }
            Some(WireGreptileErrorField::Object(JsonObject(obj))) => {
                candidates[3] = obj.code.as_deref();
                candidates[4] = obj.error_code.as_deref();
                candidates[5] = obj.reason.as_deref();
                candidates[6] = obj.kind.as_deref();
            }
            None => {}
        }
        let saw_existing_candidate = candidates.iter().any(Option::is_some);
        if let Some((reason, billing_inactive)) = candidates
            .into_iter()
            .flatten()
            .filter_map(normalize_error_code)
            .find_map(|norm| classify_normalized_forbidden_code(&norm))
        {
            return ForbiddenClassification {
                reason,
                billing_inactive,
                problem_type: ProblemTypeLog::Matched(reason),
            };
        }
        if let Some(raw_type) = self.kind.as_deref() {
            if let Some((reason, billing_inactive)) = extract_problem_type_slug(raw_type)
                .and_then(normalize_error_code)
                .and_then(|norm| classify_normalized_forbidden_code(&norm))
            {
                return ForbiddenClassification {
                    reason,
                    billing_inactive,
                    problem_type: ProblemTypeLog::Matched(reason),
                };
            }
            return ForbiddenClassification {
                reason: "config_error",
                billing_inactive: false,
                problem_type: classify_docs_problem_type_for_log(Some(raw_type), auth),
            };
        }
        ForbiddenClassification {
            reason: "config_error",
            billing_inactive: false,
            problem_type: if saw_existing_candidate {
                ProblemTypeLog::Unmapped
            } else {
                ProblemTypeLog::None
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone as _;

    use super::*;
    use crate::duration::MAX_HUMAN_DURATION_SECONDS;
    use crate::env::test_support::MapEnv;
    use crate::pr::PagedResult;
    use crate::pr::state::format_attempt_id;
    use crate::types::{AttemptStatus, CommitSha, PrNumber};

    fn utc(h: u32, m: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 18, h, m, s).unwrap()
    }

    fn sha(ch: char) -> CommitSha {
        std::iter::repeat_n(ch, 40)
            .collect::<String>()
            .parse()
            .unwrap()
    }

    fn pname(s: &str) -> ProviderName {
        s.parse().unwrap()
    }

    fn sample_receipt() -> PendingReceipt {
        let pr_number = PrNumber::try_from(42).unwrap();
        let head = sha('a');
        PendingReceipt {
            attempt_id: format_attempt_id(pr_number, &head, 1),
            pr_number,
            sha: head,
            provider: pname("greptile"),
            provider_kind: ProviderKind::Greptile,
            trigger_mode: TriggerMode::Api,
            attempt: 1,
            status: AttemptStatus::Pending,
            pr_author: "octocat".to_owned(),
            dispatched_at: utc(12, 0, 0),
            first_in_progress_at: None,
            trigger_comment_id: None,
            baseline_check_run_id: None,
            baseline_status_id: None,
            baseline_review_id: None,
            remote_review_id: Some("rev-1".to_owned()),
            charged_window_start: None,
            charged_credits: 0,
            reservation_settled: false,
        }
    }

    fn evidence_with(poll: RemotePollState) -> PrEvidence {
        PrEvidence {
            repo: "acme/secondchair".parse().unwrap(),
            pr_number: PrNumber::try_from(42).unwrap(),
            head_sha: sha('a'),
            captured_at: utc(12, 1, 0),
            // Deliberately populate truncated GitHub pages to verify Greptile
            // ignores undeclared sources in both `incomplete_reason` and `probe`.
            issue_comments: Some(PagedResult {
                items: Vec::new(),
                truncated: true,
            }),
            reviews: Some(PagedResult {
                items: Vec::new(),
                truncated: true,
            }),
            check_runs: Some(PagedResult {
                items: Vec::new(),
                truncated: true,
            }),
            commit_statuses: Some(PagedResult {
                items: Vec::new(),
                truncated: true,
            }),
            remote_poll: poll,
        }
    }

    #[test]
    fn tier_wire_strings_and_serde_round_trip() {
        for (tier, wire) in [
            (GreptileTier::Base, "base"),
            (GreptileTier::Plus, "plus"),
            (GreptileTier::Apex, "apex"),
        ] {
            assert_eq!(tier.as_str(), wire);
            assert_eq!(tier.to_string(), wire);
            assert_eq!(serde_json::to_string(&tier).unwrap(), format!("\"{wire}\""));
            assert_eq!(
                serde_json::from_str::<GreptileTier>(&format!("\"{wire}\"")).unwrap(),
                tier
            );
        }
        assert!(serde_json::from_str::<GreptileTier>("\"Base\"").is_err());
        assert!(serde_json::from_str::<GreptileTier>("\"enterprise\"").is_err());
    }

    #[test]
    fn config_defaults_validation_and_debug_redaction() {
        let name = pname("greptile");
        let adapter = GreptileAdapter::with_defaults(name.clone());
        assert_eq!(adapter.name(), &name);
        assert_eq!(adapter.kind(), ProviderKind::Greptile);
        assert_eq!(adapter.trigger_mode(), TriggerMode::Api);
        assert_eq!(adapter.config().api_base_url, DEFAULT_GREPTILE_API_BASE_URL);
        assert_eq!(adapter.config().api_key_env, DEFAULT_GREPTILE_API_KEY_ENV);
        assert_eq!(adapter.config().repository_id, None);
        assert!(adapter.config().post_comments);
        assert_eq!(adapter.config().tier, None);
        assert_eq!(adapter.config().bot_login, DEFAULT_GREPTILE_BOT_LOGIN);
        assert_eq!(adapter.config().app_slug, DEFAULT_GREPTILE_APP_SLUG);

        // `new` with defaults matches `with_defaults`.
        let via_new = GreptileAdapter::new(name.clone(), GreptileConfig::default()).unwrap();
        assert_eq!(via_new.config(), adapter.config());

        // `evidence_requirements` sets only `remote_poll: true`.
        let receipt = sample_receipt();
        let req = adapter.evidence_requirements(&receipt);
        assert_eq!(
            req,
            EvidenceRequirements {
                issue_comments: false,
                pull_reviews: false,
                check_runs: false,
                check_name_filter: None,
                commit_statuses: false,
                remote_poll: true,
            }
        );

        // Truncated undeclared GitHub pages do not mark Greptile evidence incomplete.
        let ok_ev = evidence_with(RemotePollState::Ok(RemotePollPayload {
            status: "COMPLETED".to_owned(),
            ..RemotePollPayload::default()
        }));
        assert_eq!(ok_ev.incomplete_reason(&req), None);
        assert_eq!(
            evidence_with(RemotePollState::FailedTransient(
                "transient_failure".to_owned()
            ))
            .incomplete_reason(&req),
            Some("remote_poll_failed_transient")
        );
        assert_eq!(
            evidence_with(RemotePollState::NotRequested).incomplete_reason(&req),
            Some("remote_poll_missing")
        );

        // Normalization trims single-line fields and URL whitespace.
        let trimmed = GreptileAdapter::new(
            name.clone(),
            GreptileConfig {
                api_base_url: "  https://api.greptile.com/custom/  ".to_owned(),
                repository_id: Some("  repo-123  ".to_owned()),
                bot_login: " greptile-apps[bot] ".to_owned(),
                app_slug: " greptile-apps ".to_owned(),
                ..GreptileConfig::default()
            },
        )
        .unwrap();
        assert_eq!(
            trimmed.config().api_base_url,
            "https://api.greptile.com/custom/"
        );
        assert_eq!(trimmed.config().repository_id.as_deref(), Some("repo-123"));
        assert_eq!(
            trimmed
                .endpoint_url(&["v1", "code-reviews"])
                .unwrap()
                .as_str(),
            "https://api.greptile.com/custom/v1/code-reviews"
        );

        // Production URL validator rejects plaintext http:// (even loopback),
        // embedded userinfo, query strings, fragments, and empty URLs without echoing them.
        let sentinel = "gtp_sentinel_secret_value_1b4";
        for bad_url in [
            String::new(),
            "   ".to_owned(),
            "http://api.greptile.com".to_owned(),
            "http://127.0.0.1:8080".to_owned(),
            format!("https://user:{sentinel}@api.greptile.com"),
            format!("user:{sentinel}@api.greptile.com"),
            format!("https:{sentinel}"),
            format!("mailto:{sentinel}@example.com"),
            format!("https://api.greptile.com?token={sentinel}"),
            format!("https://api.greptile.com#{sentinel}"),
            format!("not-a-url-{sentinel}"),
        ] {
            let cfg = GreptileConfig::with_api_base_url(bad_url);
            let dbg = format!("{cfg:?}");
            assert!(
                !dbg.contains(sentinel),
                "GreptileConfig Debug leaked sentinel: {dbg}"
            );
            let err = GreptileAdapter::new(name.clone(), cfg).unwrap_err();
            assert!(
                matches!(
                    err,
                    ValidationError::InvalidProviderField {
                        field: "api_base_url",
                        ..
                    }
                ),
                "unexpected error: {err:?}"
            );
            let rendered = format!("{err} | {err:?}");
            assert!(!rendered.contains(sentinel), "error leaked sentinel");
        }

        // Loopback test helper still rejects non-loopback plaintext http://.
        let non_loopback =
            GreptileConfig::with_insecure_loopback_url_for_tests("http://api.greptile.com");
        assert!(GreptileAdapter::new(name.clone(), non_loopback).is_err());

        // Loopback test helper accepts localhost, 127.0.0.1, and [::1].
        for ok_loopback in [
            "http://localhost:9000",
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
        ] {
            let cfg = GreptileConfig::with_insecure_loopback_url_for_tests(ok_loopback);
            assert!(
                GreptileAdapter::new(name.clone(), cfg).is_ok(),
                "expected valid loopback: {ok_loopback}"
            );
        }

        // Invalid `api_key_env` never echoes the raw value (and Debug redacts `api_key_env`).
        let pasted_key_cfg = GreptileConfig {
            api_key_env: format!("gtp-live-{sentinel}"),
            ..GreptileConfig::default()
        };
        assert!(!format!("{pasted_key_cfg:?}").contains(sentinel));
        let err = GreptileAdapter::new(name.clone(), pasted_key_cfg).unwrap_err();
        assert!(matches!(
            err,
            ValidationError::InvalidEnvVarName { ref field }
                if field == "providers.greptile.api_key_env"
        ));
        assert!(!format!("{err} | {err:?}").contains(sentinel));

        // Even a valid `api_key_env` name is redacted in Debug on both config and adapter.
        let upper_sentinel = "GREPTILE_SENTINEL_ENV_1B4";
        let valid_env_cfg = GreptileConfig {
            api_key_env: upper_sentinel.to_owned(),
            ..GreptileConfig::default()
        };
        let valid_adapter = GreptileAdapter::new(name.clone(), valid_env_cfg.clone()).unwrap();
        assert!(!format!("{valid_env_cfg:?}").contains(upper_sentinel));
        assert!(!format!("{valid_adapter:?}").contains(upper_sentinel));

        // Invalid `repository_id`, `bot_login`, and `app_slug`.
        for (bad_cfg, expected_field) in [
            (
                GreptileConfig {
                    repository_id: Some("   ".to_owned()),
                    ..GreptileConfig::default()
                },
                "repository_id",
            ),
            (
                GreptileConfig {
                    repository_id: Some("repo\nid".to_owned()),
                    ..GreptileConfig::default()
                },
                "repository_id",
            ),
            (
                GreptileConfig {
                    repository_id: Some("repo\0id".to_owned()),
                    ..GreptileConfig::default()
                },
                "repository_id",
            ),
            (
                GreptileConfig {
                    bot_login: String::new(),
                    ..GreptileConfig::default()
                },
                "bot_login",
            ),
            (
                GreptileConfig {
                    app_slug: "bad\x7fslug".to_owned(),
                    ..GreptileConfig::default()
                },
                "app_slug",
            ),
        ] {
            let err = GreptileAdapter::new(name.clone(), bad_cfg).unwrap_err();
            assert!(matches!(
                err,
                ValidationError::InvalidProviderField { field, .. } if field == expected_field
            ));
        }
    }

    #[test]
    fn bearer_auth_loader_rejects_missing_blank_and_control_bytes() {
        let adapter = GreptileAdapter::with_defaults(pname("greptile"));
        assert!(adapter.load_bearer_auth(&MapEnv::default()).is_none());
        for bad in [
            "",
            "   ",
            "\t",
            "tok\n",
            "tok\r\n",
            "\ntok",
            "tok\rinj",
            "tok\0nul",
            "tok\x01ctrl",
            "tok\x7fdel",
            "tok\u{000B}",
            "\u{000C}tok",
            "tok\u{0085}",
            "tok\u{00A0}",
        ] {
            let env = MapEnv::from_pairs([("GREPTILE_API_KEY", bad)]);
            assert!(
                adapter.load_bearer_auth(&env).is_none(),
                "expected rejection for {bad:?}"
            );
        }
        let ok_env = MapEnv::from_pairs([("GREPTILE_API_KEY", "  gtp_valid_123  ")]);
        let header = adapter.load_bearer_auth(&ok_env).unwrap();
        assert_eq!(header.as_header_value(), "Bearer gtp_valid_123");
        assert!(header.as_header_value().is_sensitive());
        assert_eq!(format!("{header:?}"), "[REDACTED]");
    }

    #[test]
    fn poll_url_encodes_single_segment_and_rejects_dot_segments() {
        let adapter = GreptileAdapter::with_defaults(pname("greptile"));
        let encoded = adapter
            .endpoint_url(&["v1", "code-reviews", "rev/1?x=2#frag%2F"])
            .unwrap();
        assert_eq!(
            encoded.as_str(),
            "https://api.greptile.com/v1/code-reviews/rev%2F1%3Fx=2%23frag%252F"
        );
        assert_eq!(encoded.query(), None);
        assert_eq!(encoded.fragment(), None);

        assert!(!is_usable_remote_review_id("."));
        assert!(!is_usable_remote_review_id(".."));
        assert!(!is_usable_remote_review_id(""));
        assert!(!is_usable_remote_review_id("has space"));
        assert!(is_usable_remote_review_id(".hidden"));
        assert!(is_usable_remote_review_id("rev/1?x=2#frag"));
    }

    #[test]
    fn probe_handles_all_statuses_skip_reasons_failed_templates_and_head_mismatch() {
        let adapter = GreptileAdapter::with_defaults(pname("greptile"));
        let receipt = sample_receipt();

        // Head commit mismatch overrides even PENDING/COMPLETED (case-insensitive SHA match passes).
        let mismatch = RemotePollPayload {
            status: "COMPLETED".to_owned(),
            head_commit_key: Some(sha('b').as_str().to_owned()),
            ..RemotePollPayload::default()
        };
        assert_eq!(
            adapter.probe(&receipt, &evidence_with(RemotePollState::Ok(mismatch))),
            ProbeVerdict::Resolved(AttemptDisposition::Uncertain {
                reason: "head_commit_mismatch".to_owned(),
            })
        );
        let empty_head = RemotePollPayload {
            status: "COMPLETED".to_owned(),
            head_commit_key: Some("   ".to_owned()),
            ..RemotePollPayload::default()
        };
        assert_eq!(
            adapter.probe(&receipt, &evidence_with(RemotePollState::Ok(empty_head))),
            ProbeVerdict::Resolved(AttemptDisposition::Uncertain {
                reason: "head_commit_mismatch".to_owned(),
            })
        );
        let upper_match = RemotePollPayload {
            status: "COMPLETED".to_owned(),
            head_commit_key: Some(format!(" {} ", receipt.sha.as_str().to_ascii_uppercase())),
            billable_credits: Some(3),
            ..RemotePollPayload::default()
        };
        assert_eq!(
            adapter.probe(&receipt, &evidence_with(RemotePollState::Ok(upper_match))),
            ProbeVerdict::Resolved(AttemptDisposition::Succeeded {
                evidence: "remote_review_completed".to_owned(),
                billable_credits: Some(3),
            })
        );

        // In-progress statuses.
        for status in ["PENDING", "REVIEWING_FILES", "GENERATING_SUMMARY"] {
            let payload = RemotePollPayload {
                status: status.to_owned(),
                ..RemotePollPayload::default()
            };
            assert_eq!(
                adapter.probe(&receipt, &evidence_with(RemotePollState::Ok(payload))),
                ProbeVerdict::InProgress {
                    evidence: status.to_owned(),
                }
            );
        }

        // All 11 documented skipReason values.
        let skip_cases = [
            (
                Some("NO_REVIEWABLE_FILES"),
                AttemptDisposition::NoOp {
                    reason: "NO_REVIEWABLE_FILES".to_owned(),
                },
            ),
            (
                Some("NO_REVIEW_NEEDED"),
                AttemptDisposition::NoOp {
                    reason: "NO_REVIEW_NEEDED".to_owned(),
                },
            ),
            (
                Some("AUTHOR_NOT_COVERED"),
                AttemptDisposition::Ineligible {
                    reason: "AUTHOR_NOT_COVERED".to_owned(),
                },
            ),
            (
                Some("BILLING_CHECK_UNAVAILABLE"),
                AttemptDisposition::TransientFailure {
                    reason: "BILLING_CHECK_UNAVAILABLE".to_owned(),
                },
            ),
            (
                Some("CANCELLED"),
                AttemptDisposition::TransientFailure {
                    reason: "CANCELLED".to_owned(),
                },
            ),
            (
                Some("SUBSCRIPTION_INACTIVE"),
                AttemptDisposition::ConfigError {
                    reason: "SUBSCRIPTION_INACTIVE".to_owned(),
                    billing_inactive: true,
                },
            ),
            (
                Some("SUBSCRIPTION_UNPAID"),
                AttemptDisposition::ConfigError {
                    reason: "SUBSCRIPTION_UNPAID".to_owned(),
                    billing_inactive: true,
                },
            ),
            (
                Some("CREDITS_EXHAUSTED"),
                AttemptDisposition::QuotaDenied {
                    retry_after: None,
                    scope: LimitScope::BillingCycle,
                    reason: "CREDITS_EXHAUSTED".to_owned(),
                },
            ),
            (
                Some("FREE_PLAN_LIMIT_REACHED"),
                AttemptDisposition::QuotaDenied {
                    retry_after: None,
                    scope: LimitScope::BillingCycle,
                    reason: "FREE_PLAN_LIMIT_REACHED".to_owned(),
                },
            ),
            (
                Some("OPEN_SOURCE_LIMIT_REACHED"),
                AttemptDisposition::QuotaDenied {
                    retry_after: None,
                    scope: LimitScope::BillingCycle,
                    reason: "OPEN_SOURCE_LIMIT_REACHED".to_owned(),
                },
            ),
            (
                Some("SPEND_LIMIT_REACHED"),
                AttemptDisposition::QuotaDenied {
                    retry_after: None,
                    scope: LimitScope::BillingCycle,
                    reason: "SPEND_LIMIT_REACHED".to_owned(),
                },
            ),
            (
                Some("SOME_FUTURE_SKIP_REASON"),
                AttemptDisposition::Uncertain {
                    reason: "unknown_skip_reason".to_owned(),
                },
            ),
            (
                None,
                AttemptDisposition::Uncertain {
                    reason: "unknown_skip_reason".to_owned(),
                },
            ),
        ];
        for (skip_reason, expected) in skip_cases {
            let payload = RemotePollPayload {
                status: "SKIPPED".to_owned(),
                skip_reason: skip_reason.map(str::to_owned),
                ..RemotePollPayload::default()
            };
            assert_eq!(
                adapter.probe(&receipt, &evidence_with(RemotePollState::Ok(payload))),
                ProbeVerdict::Resolved(expected),
                "skip_reason={skip_reason:?}"
            );
        }

        // FAILED: anchored rolling rate-limit & billing-cycle templates vs unanchored/later-line prose.
        let failed_cases = [
            (
                Some("Rate limit exceeded: retry in 15 minutes"),
                AttemptDisposition::QuotaDenied {
                    retry_after: Some(Duration::from_secs(900)),
                    scope: LimitScope::RollingWindow,
                    reason: "rate_limited".to_owned(),
                },
            ),
            (
                Some("\n  TOO_MANY_REQUESTS: wait 72 hours\n"),
                AttemptDisposition::QuotaDenied {
                    retry_after: Some(Duration::from_secs(MAX_HUMAN_DURATION_SECONDS)),
                    scope: LimitScope::RollingWindow,
                    reason: "rate_limited".to_owned(),
                },
            ),
            (
                Some("Rate limit exceeded\nretry in 10 minutes"),
                AttemptDisposition::QuotaDenied {
                    retry_after: None,
                    scope: LimitScope::RollingWindow,
                    reason: "rate_limited".to_owned(),
                },
            ),
            (
                Some("CREDITS_EXHAUSTED"),
                AttemptDisposition::QuotaDenied {
                    retry_after: None,
                    scope: LimitScope::BillingCycle,
                    reason: "CREDITS_EXHAUSTED".to_owned(),
                },
            ),
            (
                Some("Monthly quota exceeded for workspace"),
                AttemptDisposition::QuotaDenied {
                    retry_after: None,
                    scope: LimitScope::BillingCycle,
                    reason: "billing_cycle_exhausted".to_owned(),
                },
            ),
            (
                Some("Internal parser failure while reviewing PR"),
                AttemptDisposition::TransientFailure {
                    reason: "FAILED".to_owned(),
                },
            ),
            (
                Some("PR diff mentions: Rate limit exceeded retry in 5 minutes"),
                AttemptDisposition::TransientFailure {
                    reason: "FAILED".to_owned(),
                },
            ),
            (
                Some("Internal error\nRate limit exceeded: retry in 5 minutes"),
                AttemptDisposition::TransientFailure {
                    reason: "FAILED".to_owned(),
                },
            ),
            (
                None,
                AttemptDisposition::TransientFailure {
                    reason: "FAILED".to_owned(),
                },
            ),
        ];
        for (failure_reason, expected) in failed_cases {
            let payload = RemotePollPayload {
                status: "FAILED".to_owned(),
                failure_reason: failure_reason.map(str::to_owned),
                ..RemotePollPayload::default()
            };
            assert_eq!(
                adapter.probe(&receipt, &evidence_with(RemotePollState::Ok(payload))),
                ProbeVerdict::Resolved(expected),
                "failure_reason={failure_reason:?}"
            );
        }

        // Unknown status (including wrong case) -> Uncertain.
        for unknown in ["", "completed", "QUEUED", "PARTIAL"] {
            let payload = RemotePollPayload {
                status: unknown.to_owned(),
                ..RemotePollPayload::default()
            };
            assert_eq!(
                adapter.probe(&receipt, &evidence_with(RemotePollState::Ok(payload))),
                ProbeVerdict::Resolved(AttemptDisposition::Uncertain {
                    reason: "uncertain".to_owned(),
                })
            );
        }

        // Non-Ok RemotePollState variants.
        assert_eq!(
            adapter.probe(&receipt, &evidence_with(RemotePollState::NotFound)),
            ProbeVerdict::Resolved(AttemptDisposition::TransientFailure {
                reason: "remote_review_not_found".to_owned(),
            })
        );
        assert_eq!(
            adapter.probe(
                &receipt,
                &evidence_with(RemotePollState::FailedTransient(
                    "transient_failure".to_owned()
                ))
            ),
            ProbeVerdict::Waiting
        );
        assert_eq!(
            adapter.probe(&receipt, &evidence_with(RemotePollState::NotRequested)),
            ProbeVerdict::Waiting
        );
    }

    #[test]
    fn forbidden_error_code_normalization_and_classification() {
        assert_eq!(
            normalize_error_code("subscriptionInactive").as_deref(),
            Some("SUBSCRIPTION_INACTIVE")
        );
        assert_eq!(
            normalize_error_code("  tier-unavailable ").as_deref(),
            Some("TIER_UNAVAILABLE")
        );
        // Reject prose, punctuation, whitespace inside codes, and repeated/edge separators.
        for rejected in [
            "   ",
            "Subscription inactive.",
            "Subscription inactive",
            "tier--unavailable",
            "_SUBSCRIPTION_INACTIVE",
            "SUBSCRIPTION_INACTIVE_",
            "SUBSCRIPTION_INACTIVE!",
            "error.subscription_inactive",
            &"A".repeat(MAX_ERROR_CODE_LEN + 1),
        ] {
            assert_eq!(
                normalize_error_code(rejected),
                None,
                "expected None for {rejected:?}"
            );
        }

        // Generic "FORBIDDEN" and speculative billing aliases must stay unmapped (config_error).
        for unmapped in ["FORBIDDEN", "ACCOUNT_INACTIVE", "PAYMENT_REQUIRED"] {
            assert_eq!(
                classify_normalized_forbidden_code(unmapped),
                None,
                "expected None for {unmapped}"
            );
        }

        // `code` takes precedence over generic `error`.
        let auth = RedactedAuthHeader::from_bearer_token("gtp_UnitSentinelToken123").unwrap();
        let JsonObject(body) = serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
            r#"{"error": "Forbidden", "code": "subscription_unpaid"}"#,
        )
        .unwrap();
        let classified = body.classify(&auth);
        assert_eq!(classified.reason, "SUBSCRIPTION_UNPAID");
        assert!(classified.billing_inactive);
        assert_eq!(
            classified.problem_type,
            ProblemTypeLog::Matched("SUBSCRIPTION_UNPAID")
        );

        // Nested `error.errorCode` works too.
        let JsonObject(nested) = serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
            r#"{"error": {"errorCode": "tierUnavailable"}}"#,
        )
        .unwrap();
        let classified_nested = nested.classify(&auth);
        assert_eq!(classified_nested.reason, "tier_unavailable");
        assert!(!classified_nested.billing_inactive);
        assert_eq!(
            classified_nested.problem_type,
            ProblemTypeLog::Matched("tier_unavailable")
        );

        // RFC 9457 `application/problem+json` top-level `type` URIs map cleanly.
        let JsonObject(billing_denied) = serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
            r#"{"type": "https://docs.greptile.com/errors/billing_denied", "title": "Billing required", "status": 403, "detail": "Organization credit balance is exhausted."}"#,
        )
        .unwrap();
        let classified_bd = billing_denied.classify(&auth);
        assert_eq!(classified_bd.reason, "billing_denied");
        assert!(classified_bd.billing_inactive);
        assert_eq!(
            classified_bd.problem_type,
            ProblemTypeLog::Matched("billing_denied")
        );

        let JsonObject(perm_req) = serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
            r#"{"type": "https://docs.greptile.com/errors/permission_required", "permission": "custom-rules:read", "title": "Permission required", "status": 403}"#,
        )
        .unwrap();
        let classified_pr = perm_req.classify(&auth);
        assert_eq!(classified_pr.reason, "auth_rejected");
        assert!(!classified_pr.billing_inactive);
        assert_eq!(
            classified_pr.problem_type,
            ProblemTypeLog::Matched("auth_rejected")
        );

        // Explicit `code` takes precedence over top-level `type` without logging unmapped `type`.
        let JsonObject(prec) = serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
            r#"{"code": "SUBSCRIPTION_UNPAID", "type": "https://docs.greptile.com/errors/other_slug"}"#,
        )
        .unwrap();
        let classified_prec = prec.classify(&auth);
        assert_eq!(classified_prec.reason, "SUBSCRIPTION_UNPAID");
        assert!(classified_prec.billing_inactive);
        assert_eq!(
            classified_prec.problem_type,
            ProblemTypeLog::Matched("SUBSCRIPTION_UNPAID")
        );

        // Malformed non-string top-level `type` does not drop sibling `code`.
        let JsonObject(bad_type_num) = serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
            r#"{"code": "SUBSCRIPTION_INACTIVE", "type": 123}"#,
        )
        .unwrap();
        let classified_num = bad_type_num.classify(&auth);
        assert_eq!(classified_num.reason, "SUBSCRIPTION_INACTIVE");
        assert!(classified_num.billing_inactive);

        // Foreign host, bare slug, internal whitespace, query/fragment/extra path, and `about:blank` are rejected as unmapped.
        for bad_type in [
            r#"{"type": "billing_denied"}"#,
            r#"{"type": "BillingDenied"}"#,
            r#"{"type": "https://docs.greptile.com/errors/ billing_denied"}"#,
            r#"{"type": "https://docs.greptile.com/errors/billing denied"}"#,
            r#"{"type": "https://evil.example/errors/billing_denied"}"#,
            r#"{"type": "https://docs.greptile.com/errors/billing_denied?x=1"}"#,
            r#"{"type": "https://docs.greptile.com/errors/billing_denied/extra"}"#,
            r#"{"type": "https://docs.greptile.com/errors/billing_denied#frag"}"#,
            r#"{"type": "about:blank"}"#,
        ] {
            let JsonObject(parsed) =
                serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(bad_type).unwrap();
            let res = parsed.classify(&auth);
            assert_eq!(res.reason, "config_error", "body={bad_type}");
            assert!(!res.billing_inactive, "body={bad_type}");
            assert_eq!(
                res.problem_type,
                ProblemTypeLog::Unmapped,
                "body={bad_type}"
            );
        }

        // Unmapped exact docs URI slug logs safely unless it violates charset/len or echoes the token.
        let JsonObject(future_slug) = serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
            r#"{"type": "https://docs.greptile.com/errors/future_billing_code"}"#,
        )
        .unwrap();
        assert_eq!(
            future_slug.classify(&auth).problem_type,
            ProblemTypeLog::DocsSlug("future_billing_code".to_owned())
        );
        assert!(!is_safe_docs_slug_for_log("UPPERCASE", &auth));
        assert!(!is_safe_docs_slug_for_log(
            &"a".repeat(MAX_LOGGED_PROBLEM_SLUG_LEN + 1),
            &auth
        ));
        assert!(!is_safe_docs_slug_for_log(
            "gtp_unitsentineltoken123",
            &auth
        ));
        assert!(!is_safe_docs_slug_for_log(
            "prefix-gtp_unitsentineltoken123-suffix",
            &auth
        ));
        // Short (< 8-byte) embedded tokens are also blocked in log-only slug checks.
        let short_auth = RedactedAuthHeader::from_bearer_token("AbC1234").unwrap();
        assert!(!is_safe_docs_slug_for_log(
            "prefix-abc1234-suffix",
            &short_auth
        ));
        assert_eq!(
            extract_problem_type_slug("  https://docs.greptile.com/errors/billing_denied  "),
            Some("billing_denied")
        );
        assert_eq!(
            extract_problem_type_slug("https://docs.greptile.com/errors/ billing_denied"),
            None
        );
        assert_eq!(
            extract_problem_type_slug("https://evil.example/errors/billing_denied"),
            None
        );
        assert_eq!(extract_problem_type_slug("billing_denied"), None);

        // Positional arrays are rejected for object DTOs (including nested `error`).
        assert!(
            serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
                r#"["SUBSCRIPTION_INACTIVE"]"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
                r#"{"error": ["SUBSCRIPTION_INACTIVE"]}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<JsonObject<WireCreateCodeReviewResponse>>(r#"["rev-1"]"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<JsonObject<WireGreptileReview>>(r#"["COMPLETED"]"#).is_err()
        );

        // Prose in `error`, `title`, `detail`, `permission`, or `message` alone is ignored.
        let JsonObject(prose_err) = serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
            r#"{"error": "Subscription inactive."}"#,
        )
        .unwrap();
        let res_prose = prose_err.classify(&auth);
        assert_eq!(res_prose.reason, "config_error");
        assert!(!res_prose.billing_inactive);
        assert_eq!(res_prose.problem_type, ProblemTypeLog::Unmapped);
        let JsonObject(msg_only) = serde_json::from_str::<JsonObject<WireGreptileErrorBody>>(
            r#"{"message": "SUBSCRIPTION_INACTIVE", "title": "billing_denied", "detail": "billing_denied", "permission": "permission_required"}"#,
        )
        .unwrap();
        let res_msg = msg_only.classify(&auth);
        assert_eq!(res_msg.reason, "config_error");
        assert!(!res_msg.billing_inactive);
        assert_eq!(res_msg.problem_type, ProblemTypeLog::None);

        // Underscore-suffixed quota codes do not match enum prefixes.
        for non_quota in ["CREDITS_EXHAUSTED_NOT_APPLICABLE", "RATE_LIMITED_DISABLED"] {
            assert_eq!(
                classify_failure_reason(Some(non_quota)),
                AttemptDisposition::TransientFailure {
                    reason: "FAILED".to_owned(),
                },
                "expected FAILED for {non_quota}"
            );
        }
    }

    #[test]
    fn repository_lookup_resolution_handles_wrappers_and_ambiguity() {
        let parse = |raw: &str| {
            let list: WireRepositoryList = serde_json::from_str(raw).unwrap();
            resolve_single_repository_id(list.into_vec(), "github.com/acme/secondchair")
        };
        assert_eq!(parse(r#"[{"id": "repo-1"}]"#).as_deref(), Ok("repo-1"));
        assert_eq!(
            parse(
                r#"{"items":[{"id":"3054678","name":"eshaffer321/secondchair","scm":"github","remoteUrl":"github.com/eshaffer321/secondchair","createdAt":"2026-12-17T20:38:36.995Z","updatedAt":"2026-12-22T20:58:42.102Z"}],"nextCursor":null}"#
            ),
            Err(RepoLookupMiss::NoMatchingRemote)
        );
        // Live Greptile API v1 `{ "items": [...], "nextCursor": null }` shape.
        let live_list: WireRepositoryList = serde_json::from_str(
            r#"{"items":[{"id":"3054678","name":"eshaffer321/secondchair","scm":"github","remoteUrl":"github.com/eshaffer321/secondchair","createdAt":"2026-12-17T20:38:36.995Z","updatedAt":"2026-12-22T20:58:42.102Z"}],"nextCursor":null}"#,
        )
        .unwrap();
        assert_eq!(
            resolve_single_repository_id(
                live_list.into_vec(),
                "github.com/eshaffer321/secondchair"
            )
            .as_deref(),
            Ok("3054678")
        );
        assert_eq!(
            parse(r#"{"repositories": [{"repositoryId": " repo-2 "}]}"#).as_deref(),
            Ok("repo-2")
        );
        assert_eq!(
            parse(r#"{"data": [{"id": "repo-3", "remoteUrl": "https://GitHub.com/acme/secondchair.git/"}]}"#)
                .as_deref(),
            Ok("repo-3")
        );
        // Filters out mismatched remoteUrl when another entry matches.
        assert_eq!(
            parse(r#"[{"id": "other", "remoteUrl": "github.com/acme/other"}, {"id": "exact", "remoteUrl": "github.com/acme/secondchair"}]"#)
                .as_deref(),
            Ok("exact")
        );
        // Empty, invalid-ID, and mismatched entries report distinct miss reasons.
        assert_eq!(parse(r#"[]"#), Err(RepoLookupMiss::EmptyList));
        assert_eq!(
            parse(r#"{"repositories": []}"#),
            Err(RepoLookupMiss::EmptyList)
        );
        assert_eq!(
            parse(r#"[{"id": "   "}]"#),
            Err(RepoLookupMiss::NoValidRepositoryId)
        );
        assert_eq!(
            parse(r#"[{"id": "bad\nid"}]"#),
            Err(RepoLookupMiss::NoValidRepositoryId)
        );
        assert_eq!(
            parse(r#"[{"id": "other", "remoteUrl": "github.com/acme/other"}]"#),
            Err(RepoLookupMiss::NoMatchingRemote)
        );
        // Ambiguous multiple distinct IDs report accurate count (not capped at 2).
        assert_eq!(
            parse(r#"[{"id": "r1"}, {"id": "r2"}, {"id": "r3"}]"#),
            Err(RepoLookupMiss::AmbiguousMatches { count: 3 })
        );
        assert_eq!(
            parse(r#"[{"id": "r1", "remoteUrl": "github.com/acme/secondchair"}, {"id": "r2"}]"#),
            Err(RepoLookupMiss::AmbiguousMatches { count: 2 })
        );
        // Duplicate identical IDs deduplicate cleanly.
        assert_eq!(
            parse(r#"[{"id": "r1"}, {"id": "r1"}]"#).as_deref(),
            Ok("r1")
        );
    }
}
