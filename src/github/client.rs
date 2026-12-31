//! Dual-token `reqwest` GitHub REST client (`01 §5`).
//!
//! - [`GitHubReadHttpClient`] wraps the built-in `GITHUB_TOKEN` and implements
//!   only [`GitHubReadClient`].
//! - [`GitHubWriteHttpClient`] wraps `SECONDCHAIR_GITHUB_TOKEN` and implements
//!   only [`GitHubWriteClient`].
//! - Both enforce `Accept: application/vnd.github+json`,
//!   `X-GitHub-Api-Version` (default `2026-03-10`),
//!   `User-Agent: secondchair/<pkg_version>`, `20s` per-request timeout, `10s`
//!   connect timeout, disabled cross-host redirects
//!   ([`GitHubError::CrossHostRedirect`]), and strict `Link` URL
//!   (`next`/`last`/`prev`) `(scheme, host, port)` matching against
//!   `github_api_base_url`.
//! - Tokens are stored in a redacted wrapper and sent via sensitive
//!   `Authorization` headers; neither credentials nor raw response bodies are
//!   ever logged or formatted in `Debug` / `Display` / `Error::source()`.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, TimeDelta, Utc};
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderName, HeaderValue, LINK, LOCATION, USER_AGENT};
use reqwest::{Client, Method, Response, StatusCode, Url, redirect};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tracing::debug;

use crate::clock::{Clock, SystemClock};
use crate::error::{GitHubError, ValidationError};
use crate::github::retry::{MAX_RETRIES, RETRY_BACKOFFS, extract_rate_limit_info};
use crate::github::{
    GhActionsVariable, GhActor, GhApp, GhAuthenticatedUser, GhCheckRun, GhCommitStatus,
    GhIssueComment, GhPullRequest, GhPullReview, GitHubReadClient, GitHubWriteClient,
};
use crate::pr::PagedResult;
use crate::quota::truncate_seconds;
use crate::types::{CommitSha, PrNumber, RepoSlug};

/// Default GitHub REST API base URL (`02 §3`).
pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";

/// Default `X-GitHub-Api-Version` header value (`01 §5`).
pub const DEFAULT_GITHUB_API_VERSION: &str = "2026-03-10";

/// Default per-endpoint pagination ceiling (`5 * 100 = 500` items, `02 §3`).
pub const DEFAULT_MAX_GITHUB_PAGES: usize = 5;

/// Minimum allowed `max_github_pages` (`02 §4`).
pub const MIN_MAX_GITHUB_PAGES: usize = 1;

/// Maximum allowed `max_github_pages` (`02 §4`).
pub const MAX_MAX_GITHUB_PAGES: usize = 50;

/// Page size requested on paginated GitHub REST endpoints.
pub const PER_PAGE: usize = 100;

/// Default total per-request timeout (`01 §5`).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// Default TCP/TLS connect timeout (`01 §5`).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Canonical `User-Agent` header value sent on GitHub requests (`01 §5`).
pub const GITHUB_USER_AGENT: &str = concat!("secondchair/", env!("CARGO_PKG_VERSION"));

const ACCEPT_GITHUB_JSON: &str = "application/vnd.github+json";
const GITHUB_API_VERSION_HEADER: &str = "x-github-api-version";
const MAX_SAME_HOST_REDIRECTS: usize = 5;

/// Upper bound on a single GitHub REST JSON response body (16 MiB).
const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;

const HINT_FORBIDDEN_DEFAULT: &str = "missing required repository or token permissions";
const HINT_FORBIDDEN_PULLS_READ: &str =
    "token lacks `Pull requests: read` repository permission (or repository access)";
const HINT_FORBIDDEN_USER: &str = "authenticated user endpoint is not available for GitHub App installation tokens; configure routing.trusted_marker_authors";
const HINT_FORBIDDEN_VARIABLES: &str =
    "token lacks `Actions variables` repository permission (read and write)";
const HINT_FORBIDDEN_COMMENTS: &str = "token lacks `Pull requests: write` repository permission for PR comments (even if `Issues: write` is granted)";
const HINT_FORBIDDEN_CHECKS: &str = "token lacks `Checks: read` permission (fine-grained PATs cannot call the Checks API; use built-in GITHUB_TOKEN)";

/// Builds a shared `reqwest::Client` configured with `secondchair`'s timeouts,
/// `User-Agent`, and disabled automatic redirects (preventing accidental
/// cross-host redirects and credential forwarding).
pub fn build_http_client(
    request_timeout: Duration,
    connect_timeout: Duration,
) -> Result<Client, GitHubError> {
    Client::builder()
        .timeout(request_timeout)
        .connect_timeout(connect_timeout)
        .user_agent(GITHUB_USER_AGENT)
        .redirect(redirect::Policy::none())
        .build()
        .map_err(|err| GitHubError::from_reqwest_error(&err))
}

/// Builds a shared `reqwest::Client` using the default `20s` request and `10s`
/// connect timeouts (`01 §5`).
pub fn build_default_http_client() -> Result<Client, GitHubError> {
    build_http_client(DEFAULT_REQUEST_TIMEOUT, DEFAULT_CONNECT_TIMEOUT)
}

/// Unvalidated configuration shared by [`GitHubReadHttpClient`] and
/// [`GitHubWriteHttpClient`].
///
/// Call [`Self::validate`] to produce a [`ValidatedGitHubClientConfig`] (which
/// surfaces invalid settings as [`ValidationError`], exit code `2`, rather than
/// a transport error) before constructing a client.
#[derive(Clone)]
pub struct GitHubClientConfig {
    pub base_url: String,
    pub api_version: String,
    pub max_pages: usize,
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    pub clock: Arc<dyn Clock>,
    #[cfg(any(test, feature = "test-support"))]
    allow_insecure_loopback: bool,
}

impl Default for GitHubClientConfig {
    fn default() -> Self {
        Self {
            base_url: DEFAULT_GITHUB_API_BASE_URL.to_owned(),
            api_version: DEFAULT_GITHUB_API_VERSION.to_owned(),
            max_pages: DEFAULT_MAX_GITHUB_PAGES,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            clock: Arc::new(SystemClock),
            #[cfg(any(test, feature = "test-support"))]
            allow_insecure_loopback: false,
        }
    }
}

impl fmt::Debug for GitHubClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Avoid printing raw userinfo or query strings if an unvalidated URL is
        // logged before `validate()`.
        let safe_url = redact_url_for_debug(&self.base_url);
        f.debug_struct("GitHubClientConfig")
            .field("base_url", &safe_url)
            .field("api_version", &self.api_version)
            .field("max_pages", &self.max_pages)
            .field("request_timeout", &self.request_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

impl GitHubClientConfig {
    /// Creates a configuration targeting `base_url` (must be `https://`) with
    /// default version (`2026-03-10`), page cap (`5`), and timeouts (`20s` / `10s`).
    #[must_use]
    pub fn with_base_url(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            ..Self::default()
        }
    }

    /// Test-only constructor allowing plaintext `http://` strictly on loopback
    /// hosts (`localhost`, `127.0.0.0/8`, `::1`) so local `wiremock` servers can
    /// be targeted without enabling plaintext HTTP in production builds.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    #[must_use]
    pub fn with_insecure_loopback_url_for_tests(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into(),
            allow_insecure_loopback: true,
            ..Self::default()
        }
    }

    /// Overrides the `X-GitHub-Api-Version` header value.
    #[must_use]
    pub fn api_version(mut self, version: impl Into<String>) -> Self {
        self.api_version = version.into();
        self
    }

    /// Overrides the per-endpoint pagination ceiling (`1..=50`).
    #[must_use]
    pub const fn max_pages(mut self, max_pages: usize) -> Self {
        self.max_pages = max_pages;
        self
    }

    /// Overrides per-request and connect timeouts.
    #[must_use]
    pub const fn timeouts(mut self, request_timeout: Duration, connect_timeout: Duration) -> Self {
        self.request_timeout = request_timeout;
        self.connect_timeout = connect_timeout;
        self
    }

    /// Injects a custom UTC clock (used for deterministic `Retry-After` HTTP-date parsing).
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Validates `base_url`, `api_version`, `max_pages`, and timeouts without
    /// echoing raw values, returning a [`ValidatedGitHubClientConfig`].
    pub fn validate(&self) -> Result<ValidatedGitHubClientConfig, ValidationError> {
        #[cfg(any(test, feature = "test-support"))]
        let base_url = if self.allow_insecure_loopback {
            parse_base_url_with_loopback(&self.base_url)?
        } else {
            parse_base_url(&self.base_url)?
        };
        #[cfg(not(any(test, feature = "test-support")))]
        let base_url = parse_base_url(&self.base_url)?;

        let api_version = parse_api_version(&self.api_version)?;
        validate_max_pages(self.max_pages)?;
        if self.request_timeout.is_zero() {
            return Err(ValidationError::InvalidClientTimeout {
                field: "github_client.request_timeout",
            });
        }
        if self.connect_timeout.is_zero() {
            return Err(ValidationError::InvalidClientTimeout {
                field: "github_client.connect_timeout",
            });
        }
        Ok(ValidatedGitHubClientConfig {
            base_url,
            api_version,
            max_pages: self.max_pages,
            request_timeout: self.request_timeout,
            connect_timeout: self.connect_timeout,
            clock: Arc::clone(&self.clock),
        })
    }
}

/// Validated, normalized GitHub client configuration required to construct
/// [`GitHubReadHttpClient`] and [`GitHubWriteHttpClient`].
#[derive(Clone)]
pub struct ValidatedGitHubClientConfig {
    base_url: Url,
    api_version: HeaderValue,
    max_pages: usize,
    request_timeout: Duration,
    connect_timeout: Duration,
    clock: Arc<dyn Clock>,
}

impl ValidatedGitHubClientConfig {
    /// Returns the normalized base URL string.
    #[must_use]
    pub fn base_url(&self) -> &str {
        self.base_url.as_str()
    }

    /// Returns the validated `X-GitHub-Api-Version` value.
    #[must_use]
    pub fn api_version(&self) -> &str {
        self.api_version.to_str().unwrap_or("")
    }

    /// Returns the validated per-endpoint pagination ceiling (`1..=50`).
    #[must_use]
    pub const fn max_pages(&self) -> usize {
        self.max_pages
    }

    /// Returns a clone capped at `max_pages` (clamped to `1..=50`), used by
    /// lightweight read-only probes such as `secondchair doctor`.
    #[must_use]
    pub(crate) fn with_max_pages(&self, max_pages: usize) -> Self {
        let mut cloned = self.clone();
        cloned.max_pages = max_pages.clamp(MIN_MAX_GITHUB_PAGES, MAX_MAX_GITHUB_PAGES);
        cloned
    }
}

impl fmt::Debug for ValidatedGitHubClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedGitHubClientConfig")
            .field("base_url", &redact_url_for_debug(self.base_url.as_str()))
            .field("api_version", &self.api_version())
            .field("max_pages", &self.max_pages)
            .field("request_timeout", &self.request_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

impl TryFrom<&GitHubClientConfig> for ValidatedGitHubClientConfig {
    type Error = ValidationError;

    fn try_from(config: &GitHubClientConfig) -> Result<Self, Self::Error> {
        config.validate()
    }
}

impl TryFrom<GitHubClientConfig> for ValidatedGitHubClientConfig {
    type Error = ValidationError;

    fn try_from(config: GitHubClientConfig) -> Result<Self, Self::Error> {
        config.validate()
    }
}

/// Validates and normalizes `github_api_base_url` per `02 §4`.
///
/// Strictly requires `https://`, a host, a hierarchical path, and no embedded
/// userinfo, query string, or fragment.
pub fn parse_base_url(raw: &str) -> Result<Url, ValidationError> {
    parse_base_url_inner(raw, false)
}

#[cfg(any(test, feature = "test-support"))]
pub(crate) fn parse_base_url_with_loopback(raw: &str) -> Result<Url, ValidationError> {
    parse_base_url_inner(raw, true)
}

fn has_http_authority_prefix(trimmed: &str) -> bool {
    trimmed
        .get(..8)
        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
        || trimmed
            .get(..7)
            .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
}

/// Redacts an unvalidated URL string unconditionally for `Debug` output so
/// embedded credentials, query strings, fragments, and sensitive path segments
/// can never leak into logs or error output.
pub(crate) fn redact_url_for_debug(_raw: &str) -> &'static str {
    "[REDACTED]"
}

/// Appends each segment to `base` using [`Url::path_segments_mut`], trimming a
/// single trailing empty segment first and percent-encoding each segment as a
/// single path segment.
pub(crate) fn append_url_segments(base: &Url, segments: &[&str]) -> Option<Url> {
    let mut url = base.clone();
    {
        let mut path = url.path_segments_mut().ok()?;
        path.pop_if_empty();
        for segment in segments {
            path.push(segment);
        }
    }
    Some(url)
}

fn parse_base_url_inner(raw: &str, allow_http_loopback: bool) -> Result<Url, ValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ValidationError::InvalidGithubApiBaseUrl {
            reason: "must not be empty",
        });
    }
    let mut url = Url::parse(trimmed).map_err(|_| ValidationError::InvalidGithubApiBaseUrl {
        reason: "must be a valid absolute URL",
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ValidationError::InvalidGithubApiBaseUrl {
            reason: "must not contain embedded credentials",
        });
    }
    if url.query().is_some() {
        return Err(ValidationError::InvalidGithubApiBaseUrl {
            reason: "must not contain a query string",
        });
    }
    if url.fragment().is_some() {
        return Err(ValidationError::InvalidGithubApiBaseUrl {
            reason: "must not contain a fragment",
        });
    }
    let Some(host_str) = url.host_str() else {
        return Err(ValidationError::InvalidGithubApiBaseUrl {
            reason: "must include a host",
        });
    };
    let scheme_ok = has_http_authority_prefix(trimmed)
        && match url.scheme() {
            "https" => true,
            #[cfg(any(test, feature = "test-support"))]
            "http" if allow_http_loopback => is_loopback_host_str(host_str),
            _ => {
                let _ = (host_str, allow_http_loopback);
                false
            }
        };
    if !scheme_ok {
        return Err(ValidationError::InvalidGithubApiBaseUrl {
            reason: "must use https://",
        });
    }
    if url.cannot_be_a_base() {
        return Err(ValidationError::InvalidGithubApiBaseUrl {
            reason: "must use a hierarchical path",
        });
    }
    // Strip trailing empty path segments so `endpoint_url` never produces `//`.
    if let Ok(mut segments) = url.path_segments_mut() {
        segments.pop_if_empty();
    }
    Ok(url)
}

#[cfg(any(test, feature = "test-support"))]
fn is_loopback_host_str(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return v4.is_loopback();
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(v6) = unbracketed.parse::<std::net::Ipv6Addr>() {
        return v6.is_loopback();
    }
    false
}

#[derive(Clone)]
pub(crate) struct RedactedAuthHeader(HeaderValue);

impl RedactedAuthHeader {
    pub(crate) fn from_bearer_token(token: &str) -> Result<Self, GitHubError> {
        // Reject ASCII control characters (except horizontal tab) and all
        // non-ASCII bytes before trimming so `str::trim()` cannot silently
        // strip invalid header whitespace like `\u{000B}`, `\u{000C}`, `\u{0085}`,
        // or `\u{00A0}` (or trailing CR/LF).
        if token.bytes().any(|b| (b < 0x20 && b != b'\t') || b >= 0x7F) {
            return Err(GitHubError::Unauthorized);
        }
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(GitHubError::Unauthorized);
        }
        let mut value = HeaderValue::from_str(&format!("Bearer {trimmed}"))
            .map_err(|_| GitHubError::Unauthorized)?;
        value.set_sensitive(true);
        Ok(Self(value))
    }

    pub(crate) fn as_header_value(&self) -> HeaderValue {
        self.0.clone()
    }

    /// Returns `true` if `candidate` equals the loaded bearer token or (for
    /// tokens of at least 8 bytes) embeds it as a substring.
    pub(crate) fn exposes_token(&self, candidate: &str) -> bool {
        let Ok(value) = self.0.to_str() else {
            return false;
        };
        let Some(token) = value.strip_prefix("Bearer ") else {
            return false;
        };
        !token.is_empty() && (candidate == token || (token.len() >= 8 && candidate.contains(token)))
    }

    /// ASCII case-insensitive counterpart to [`Self::exposes_token`] (zero
    /// allocation), used to block case-shifted token echoes in sanitized logs.
    ///
    /// Unlike [`Self::exposes_token`], this checks substring containment for
    /// any non-empty token length (even `< 8` bytes) so short configured tokens
    /// cannot leak inside a logged error slug.
    pub(crate) fn exposes_token_ignore_ascii_case(&self, candidate: &str) -> bool {
        let Ok(value) = self.0.to_str() else {
            return false;
        };
        let Some(token) = value.strip_prefix("Bearer ") else {
            return false;
        };
        let token_bytes = token.as_bytes();
        let cand_bytes = candidate.as_bytes();
        !token_bytes.is_empty()
            && (cand_bytes.eq_ignore_ascii_case(token_bytes)
                || cand_bytes
                    .windows(token_bytes.len())
                    .any(|window| window.eq_ignore_ascii_case(token_bytes)))
    }
}

impl fmt::Debug for RedactedAuthHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetryMode {
    /// `GET`: retry up to `MAX_RETRIES` on `500|502|503|504` (`250ms`, `750ms`)
    /// or `429|403` when `Retry-After <= 15s`.
    Get,
    /// `PATCH /actions/variables/{name}`: retry up to `MAX_RETRIES` on
    /// `500|502|503|504` only (safe because GitHub Actions is the exclusive writer).
    Patch5xxOnly,
    /// `POST`: never auto-retry on `5xx`, timeout, or rate limit.
    Never,
}

#[derive(Clone)]
struct GitHubHttpCore {
    http: Client,
    base_url: Url,
    auth: RedactedAuthHeader,
    api_version_name: HeaderName,
    api_version_value: HeaderValue,
    accept_value: HeaderValue,
    user_agent_value: HeaderValue,
    max_pages: usize,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for GitHubHttpCore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GitHubHttpCore")
            .field("base_url", &redact_url_for_debug(self.base_url.as_str()))
            .field(
                "api_version",
                &self.api_version_value.to_str().unwrap_or(""),
            )
            .field("max_pages", &self.max_pages)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl GitHubHttpCore {
    fn new(config: &ValidatedGitHubClientConfig, token: &str) -> Result<Self, GitHubError> {
        let auth = RedactedAuthHeader::from_bearer_token(token)?;
        let http = build_http_client(config.request_timeout, config.connect_timeout)?;
        Ok(Self {
            http,
            base_url: config.base_url.clone(),
            auth,
            api_version_name: HeaderName::from_static(GITHUB_API_VERSION_HEADER),
            api_version_value: config.api_version.clone(),
            accept_value: HeaderValue::from_static(ACCEPT_GITHUB_JSON),
            user_agent_value: HeaderValue::from_static(GITHUB_USER_AGENT),
            max_pages: config.max_pages,
            clock: Arc::clone(&config.clock),
        })
    }

    fn endpoint_url(&self, segments: &[&str]) -> Result<Url, GitHubError> {
        append_url_segments(&self.base_url, segments).ok_or(GitHubError::Transport {
            reason: "invalid GitHub API base URL path",
            is_connect: true,
            is_timeout: false,
            is_retryable: false,
        })
    }

    fn build_request<B: Serialize + ?Sized>(
        &self,
        method: Method,
        url: Url,
        query: &[(&str, &str)],
        body: Option<&B>,
    ) -> Result<reqwest::Request, GitHubError> {
        let mut builder = self
            .http
            .request(method, url)
            .header(ACCEPT, self.accept_value.clone())
            .header(
                self.api_version_name.clone(),
                self.api_version_value.clone(),
            )
            .header(USER_AGENT, self.user_agent_value.clone())
            .header(AUTHORIZATION, self.auth.as_header_value());
        if !query.is_empty() {
            builder = builder.query(query);
        }
        if let Some(payload) = body {
            builder = builder.json(payload);
        }
        builder
            .build()
            .map_err(|err| GitHubError::from_reqwest_error(&err))
    }

    async fn send_once_with_redirects<B: Serialize + ?Sized>(
        &self,
        method: Method,
        initial_url: Url,
        query: &[(&str, &str)],
        body: Option<&B>,
        endpoint: &'static str,
    ) -> Result<(Response, Url), GitHubError> {
        let mut current_url = initial_url;
        let mut current_query = query;
        let mut redirects = 0usize;

        loop {
            if !same_origin(&self.base_url, &current_url) {
                return Err(GitHubError::CrossHostRedirect);
            }
            let req =
                self.build_request(method.clone(), current_url.clone(), current_query, body)?;
            let req_url = req.url().clone();
            let resp = self
                .http
                .execute(req)
                .await
                .map_err(|err| GitHubError::from_reqwest_error(&err))?;

            let status = resp.status();
            if is_redirect_status(status) {
                let Some(location_raw) = resp.headers().get(LOCATION).and_then(|v| v.to_str().ok())
                else {
                    return Ok((resp, req_url));
                };
                let next_url = req_url
                    .join(location_raw.trim())
                    .map_err(|_| GitHubError::CrossHostRedirect)?;
                if !same_origin(&self.base_url, &next_url) {
                    return Err(GitHubError::CrossHostRedirect);
                }
                if method != Method::GET {
                    // Never silently follow redirects on mutating requests.
                    return Ok((resp, req_url));
                }
                redirects += 1;
                if redirects > MAX_SAME_HOST_REDIRECTS {
                    return Err(GitHubError::Transport {
                        reason: "exceeded maximum same-host redirect hops",
                        is_connect: false,
                        is_timeout: false,
                        is_retryable: false,
                    });
                }
                debug!(
                    endpoint,
                    hop = redirects,
                    status = status.as_u16(),
                    "following same-host GitHub redirect"
                );
                current_url = next_url;
                current_query = &[];
                continue;
            }

            return Ok((resp, req_url));
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_with_retry<B: Serialize + ?Sized>(
        &self,
        method: Method,
        url: Url,
        query: &[(&str, &str)],
        body: Option<&B>,
        retry_mode: RetryMode,
        forbidden_hint: &'static str,
        endpoint: &'static str,
    ) -> Result<(Response, Url), GitHubError> {
        let mut attempt = 0usize;
        loop {
            let (resp, final_url) = self
                .send_once_with_redirects(method.clone(), url.clone(), query, body, endpoint)
                .await?;
            let status = resp.status();
            let code = status.as_u16();
            debug!(
                method = method.as_str(),
                endpoint,
                status = code,
                attempt,
                "GitHub API response"
            );

            if status.is_success() {
                return Ok((resp, final_url));
            }

            let can_retry = attempt < MAX_RETRIES;

            if matches!(code, 500 | 502 | 503 | 504)
                && can_retry
                && matches!(retry_mode, RetryMode::Get | RetryMode::Patch5xxOnly)
            {
                let delay = RETRY_BACKOFFS[attempt];
                debug!(
                    method = method.as_str(),
                    endpoint,
                    status = code,
                    retry = attempt + 1,
                    delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                    "retrying GitHub API request after 5xx"
                );
                drop(resp);
                tokio::time::sleep(delay).await;
                attempt += 1;
                continue;
            }

            if matches!(code, 403 | 429) {
                let now = self.clock.now();
                if let Some(info) = extract_rate_limit_info(resp.headers(), code, now) {
                    if can_retry
                        && retry_mode == RetryMode::Get
                        && let Some(delay) = info.auto_retry_delay
                    {
                        debug!(
                            method = method.as_str(),
                            endpoint,
                            status = code,
                            retry = attempt + 1,
                            delay_ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                            "retrying GitHub API GET after short Retry-After"
                        );
                        drop(resp);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        attempt += 1;
                        continue;
                    }
                    return Err(GitHubError::RateLimited {
                        reset_at: info.reset_at,
                    });
                }
            }

            return Err(map_error_status(code, forbidden_hint));
        }
    }

    async fn get_json<T: DeserializeOwned>(
        &self,
        url: Url,
        query: &[(&str, &str)],
        forbidden_hint: &'static str,
        endpoint: &'static str,
    ) -> Result<(T, ParsedLinks, Url), GitHubError> {
        let (resp, final_url) = self
            .send_with_retry::<()>(
                Method::GET,
                url,
                query,
                None,
                RetryMode::Get,
                forbidden_hint,
                endpoint,
            )
            .await?;
        let status = resp.status();
        if status != StatusCode::OK {
            return Err(GitHubError::HttpStatus {
                status: status.as_u16(),
            });
        }
        let links = parse_link_headers(resp.headers(), &final_url, &self.base_url)?;
        let parsed = decode_json_bounded(resp).await?;
        Ok((parsed, links, final_url))
    }

    /// Paginates an ascending endpoint (`issue_comments`, `pull_reviews`).
    ///
    /// Jumps to `Link: rel="last"` and walks backward via `rel="prev"` when:
    /// - `last > max_pages` (collects up to `max_pages` newest tail pages and
    ///   marks `truncated = true`), or
    /// - `rel="last"` advertises additional pages without a `rel="next"` link
    ///   (walks backward up to `max_pages - 1` pages, prepending page 1 and
    ///   setting `truncated = false` only when every intermediate page connects
    ///   back to page 1; otherwise fails closed with `truncated = true`).
    ///
    /// Otherwise walks forward via `rel="next"` up to `max_pages`, also setting
    /// `truncated = true` if traversal finishes short of an advertised `last`.
    async fn paginate_ascending<T: DeserializeOwned>(
        &self,
        url: Url,
        query: &[(&str, &str)],
        forbidden_hint: &'static str,
        endpoint: &'static str,
    ) -> Result<PagedResult<T>, GitHubError> {
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let (first_items, first_links, first_url) = self
            .get_json::<Vec<T>>(url, query, forbidden_hint, endpoint)
            .await?;
        visited.insert(first_url.as_str().to_owned());

        let advertised_last = first_links.last.as_ref().and_then(page_query_number);

        if let Some(last_url) = first_links.last {
            let over_budget = advertised_last.is_some_and(|last| last > self.max_pages);
            let missing_next = first_links.next.is_none()
                && (advertised_last.is_some_and(|last| last > 1)
                    || (advertised_last.is_none() && last_url != first_url));
            if over_budget || missing_next {
                let max_tail = if over_budget {
                    self.max_pages
                } else {
                    self.max_pages.saturating_sub(1)
                };
                if max_tail == 0 {
                    return Ok(PagedResult {
                        items: first_items,
                        truncated: true,
                    });
                }

                let mut tail_pages: Vec<Vec<T>> = Vec::with_capacity(max_tail);
                let mut cursor = Some(last_url);
                let mut reached_page_one = false;

                while tail_pages.len() < max_tail {
                    let Some(page_url) = cursor.take() else {
                        break;
                    };
                    if page_query_number(&page_url) == Some(1) || page_url == first_url {
                        reached_page_one = true;
                        break;
                    }
                    if !visited.insert(page_url.as_str().to_owned()) {
                        break;
                    }
                    let (items, links, _) = self
                        .get_json::<Vec<T>>(page_url, &[], forbidden_hint, endpoint)
                        .await?;
                    tail_pages.push(items);
                    cursor = links.prev;
                }

                if let Some(ref next_prev) = cursor
                    && (page_query_number(next_prev) == Some(1) || next_prev == &first_url)
                {
                    reached_page_one = true;
                }

                let complete_with_first = !over_budget
                    && match advertised_last {
                        Some(n) => {
                            tail_pages.len() + 1 == n && (reached_page_one || cursor.is_none())
                        }
                        None => reached_page_one,
                    };

                tail_pages.reverse();
                // Retain already-fetched page 1 whenever the advertised result
                // fits within `max_pages` (even if `prev` breaks mid-chain) so
                // valid markers or reviews on page 1 are never discarded.
                let mut items = if !over_budget {
                    first_items
                } else {
                    Vec::new()
                };
                for page in tail_pages {
                    items.extend(page);
                }
                return Ok(PagedResult {
                    items,
                    truncated: !complete_with_first,
                });
            }
        }

        self.walk_forward_after_first(
            first_items,
            first_links.next,
            advertised_last,
            visited,
            forbidden_hint,
            endpoint,
        )
        .await
    }

    async fn paginate_forward_map<Raw, Item, F>(
        &self,
        url: Url,
        query: &[(&str, &str)],
        forbidden_hint: &'static str,
        endpoint: &'static str,
        mut extract: F,
    ) -> Result<PagedResult<Item>, GitHubError>
    where
        Raw: DeserializeOwned,
        F: FnMut(Raw) -> Result<Vec<Item>, GitHubError>,
    {
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let (first_raw, first_links, first_url) = self
            .get_json::<Raw>(url, query, forbidden_hint, endpoint)
            .await?;
        visited.insert(first_url.as_str().to_owned());

        let advertised_last = first_links.last.as_ref().and_then(page_query_number);
        let untraversable_unnumbered_last = first_links.next.is_none()
            && advertised_last.is_none()
            && first_links
                .last
                .as_ref()
                .is_some_and(|last| last != &first_url);

        let mut items = extract(first_raw)?;
        let mut pages_fetched = 1usize;
        let mut next = first_links.next;
        let mut truncated = untraversable_unnumbered_last;

        while let Some(next_url) = next.take() {
            if pages_fetched >= self.max_pages {
                truncated = true;
                break;
            }
            if !visited.insert(next_url.as_str().to_owned()) {
                truncated = true;
                break;
            }
            let (raw, links, _) = self
                .get_json::<Raw>(next_url, &[], forbidden_hint, endpoint)
                .await?;
            items.extend(extract(raw)?);
            pages_fetched += 1;
            next = links.next;
        }

        if advertised_last.is_some_and(|last| last > pages_fetched) {
            truncated = true;
        }

        Ok(PagedResult { items, truncated })
    }

    async fn walk_forward_after_first<T: DeserializeOwned>(
        &self,
        mut items: Vec<T>,
        mut next: Option<Url>,
        advertised_last: Option<usize>,
        mut visited: BTreeSet<String>,
        forbidden_hint: &'static str,
        endpoint: &'static str,
    ) -> Result<PagedResult<T>, GitHubError> {
        let mut pages_fetched = 1usize;
        let mut truncated = false;

        while let Some(next_url) = next.take() {
            if pages_fetched >= self.max_pages {
                truncated = true;
                break;
            }
            if !visited.insert(next_url.as_str().to_owned()) {
                truncated = true;
                break;
            }
            let (page_items, links, _) = self
                .get_json::<Vec<T>>(next_url, &[], forbidden_hint, endpoint)
                .await?;
            items.extend(page_items);
            pages_fetched += 1;
            next = links.next;
        }

        if advertised_last.is_some_and(|last| last > pages_fetched) {
            truncated = true;
        }

        Ok(PagedResult { items, truncated })
    }
}

/// Read-only `reqwest` GitHub REST client backed by the built-in `GITHUB_TOKEN`.
#[derive(Debug, Clone)]
pub struct GitHubReadHttpClient {
    core: GitHubHttpCore,
}

impl GitHubReadHttpClient {
    /// Creates a read-only GitHub client using a validated `config` and `token`.
    ///
    /// Returns [`GitHubError::Unauthorized`] if `token` is empty or contains
    /// invalid header bytes. Never embeds `token` in errors or `Debug` output.
    pub fn new(config: &ValidatedGitHubClientConfig, token: &str) -> Result<Self, GitHubError> {
        Ok(Self {
            core: GitHubHttpCore::new(config, token)?,
        })
    }

    /// Strictly read-only, single-page probe fetching at most 1 pull request
    /// (`GET /repos/{owner}/{repo}/pulls?state=all&per_page=1`) to check PR
    /// read endpoint reachability (surfacing `403` `Pull requests: read` hints
    /// on private repos, though public repos allow unauthenticated reads) and
    /// discover a commit SHA for optional Checks API read probing without
    /// requiring `--pr`.
    pub(crate) async fn probe_latest_pull_request(
        &self,
        repo: &RepoSlug,
    ) -> Result<Option<GhPullRequest>, GitHubError> {
        let url = self
            .core
            .endpoint_url(&["repos", repo.owner(), repo.name(), "pulls"])?;
        let query = [("state", "all"), ("per_page", "1")];
        let (items, _, _) = self
            .core
            .get_json::<Vec<WirePullRequest>>(
                url,
                &query,
                HINT_FORBIDDEN_PULLS_READ,
                "probe_latest_pull_request",
            )
            .await?;
        match items.into_iter().next() {
            Some(wire) => Ok(Some(wire.into_normalized()?)),
            None => Ok(None),
        }
    }
}

#[async_trait]
impl GitHubReadClient for GitHubReadHttpClient {
    async fn get_pull_request(
        &self,
        repo: &RepoSlug,
        pr_number: PrNumber,
    ) -> Result<GhPullRequest, GitHubError> {
        let pr_str = pr_number.to_string();
        let url =
            self.core
                .endpoint_url(&["repos", repo.owner(), repo.name(), "pulls", &pr_str])?;
        let (wire, _, _) = self
            .core
            .get_json::<WirePullRequest>(url, &[], HINT_FORBIDDEN_PULLS_READ, "get_pull_request")
            .await?;
        let pr = wire.into_normalized()?;
        if pr.number != pr_number {
            return Err(GitHubError::Transport {
                reason: "GitHub API pull request number did not match request",
                is_connect: false,
                is_timeout: false,
                is_retryable: false,
            });
        }
        Ok(pr)
    }

    async fn list_issue_comments(
        &self,
        repo: &RepoSlug,
        pr_number: PrNumber,
        since: Option<DateTime<Utc>>,
    ) -> Result<PagedResult<GhIssueComment>, GitHubError> {
        let pr_str = pr_number.to_string();
        let url = self.core.endpoint_url(&[
            "repos",
            repo.owner(),
            repo.name(),
            "issues",
            &pr_str,
            "comments",
        ])?;
        let per_page = PER_PAGE.to_string();
        let since_str = since.map(|t| {
            let floored = truncate_seconds(t);
            let adjusted = floored
                .checked_sub_signed(TimeDelta::seconds(1))
                .unwrap_or(floored);
            adjusted.to_rfc3339_opts(SecondsFormat::Secs, true)
        });
        let mut query = vec![("per_page", per_page.as_str())];
        if let Some(ref s) = since_str {
            query.push(("since", s.as_str()));
        }
        let page = self
            .core
            .paginate_ascending::<WireIssueComment>(
                url,
                &query,
                HINT_FORBIDDEN_DEFAULT,
                "list_issue_comments",
            )
            .await?;
        Ok(PagedResult {
            items: page
                .items
                .into_iter()
                .map(WireIssueComment::into_normalized)
                .collect(),
            truncated: page.truncated,
        })
    }

    async fn list_pull_reviews(
        &self,
        repo: &RepoSlug,
        pr_number: PrNumber,
    ) -> Result<PagedResult<GhPullReview>, GitHubError> {
        let pr_str = pr_number.to_string();
        let url = self.core.endpoint_url(&[
            "repos",
            repo.owner(),
            repo.name(),
            "pulls",
            &pr_str,
            "reviews",
        ])?;
        let per_page = PER_PAGE.to_string();
        let query = [("per_page", per_page.as_str())];
        let page = self
            .core
            .paginate_ascending::<WirePullReview>(
                url,
                &query,
                HINT_FORBIDDEN_DEFAULT,
                "list_pull_reviews",
            )
            .await?;
        Ok(PagedResult {
            items: page
                .items
                .into_iter()
                .map(WirePullReview::into_normalized)
                .collect(),
            truncated: page.truncated,
        })
    }

    async fn list_check_runs(
        &self,
        repo: &RepoSlug,
        sha: &CommitSha,
        check_name: Option<&str>,
    ) -> Result<PagedResult<GhCheckRun>, GitHubError> {
        let url = self.core.endpoint_url(&[
            "repos",
            repo.owner(),
            repo.name(),
            "commits",
            sha.as_str(),
            "check-runs",
        ])?;
        let per_page = PER_PAGE.to_string();
        let mut query = vec![("per_page", per_page.as_str()), ("filter", "all")];
        if let Some(name) = check_name {
            query.push(("check_name", name));
        }
        let mut expected_total: Option<u64> = None;
        let mut page = self
            .core
            .paginate_forward_map::<WireCheckRunList, GhCheckRun, _>(
                url,
                &query,
                HINT_FORBIDDEN_CHECKS,
                "list_check_runs",
                |raw| {
                    if let Some(total) = raw.total_count {
                        expected_total = Some(expected_total.map_or(total, |prev| prev.max(total)));
                    }
                    raw.check_runs
                        .into_iter()
                        .map(WireCheckRun::into_normalized)
                        .collect()
                },
            )
            .await?;
        let collected = u64::try_from(page.items.len()).unwrap_or(u64::MAX);
        if expected_total.is_some_and(|total| collected < total) {
            page.truncated = true;
        }
        Ok(page)
    }

    async fn list_commit_statuses(
        &self,
        repo: &RepoSlug,
        sha: &CommitSha,
    ) -> Result<PagedResult<GhCommitStatus>, GitHubError> {
        let url = self.core.endpoint_url(&[
            "repos",
            repo.owner(),
            repo.name(),
            "commits",
            sha.as_str(),
            "statuses",
        ])?;
        let per_page = PER_PAGE.to_string();
        let query = [("per_page", per_page.as_str())];
        self.core
            .paginate_forward_map::<Vec<WireCommitStatus>, GhCommitStatus, _>(
                url,
                &query,
                HINT_FORBIDDEN_DEFAULT,
                "list_commit_statuses",
                |raw| {
                    Ok(raw
                        .into_iter()
                        .map(|item| item.into_normalized(sha))
                        .collect())
                },
            )
            .await
    }
}

/// Write-capable `reqwest` GitHub REST client backed by `SECONDCHAIR_GITHUB_TOKEN`.
#[derive(Debug, Clone)]
pub struct GitHubWriteHttpClient {
    core: GitHubHttpCore,
}

impl GitHubWriteHttpClient {
    /// Creates a write-capable GitHub client using a validated `config` and `token`.
    ///
    /// Returns [`GitHubError::Unauthorized`] if `token` is empty or contains
    /// invalid header bytes. Never embeds `token` in errors or `Debug` output.
    pub fn new(config: &ValidatedGitHubClientConfig, token: &str) -> Result<Self, GitHubError> {
        Ok(Self {
            core: GitHubHttpCore::new(config, token)?,
        })
    }

    /// Strictly read-only, single-page collection probe
    /// (`GET /repos/{owner}/{repo}/actions/variables?per_page=1`) used to
    /// distinguish an absent variable from missing repository or
    /// `Actions variables` access when `GET .../variables/{name}` returns 404.
    pub(crate) async fn probe_actions_variables_access(
        &self,
        repo: &RepoSlug,
    ) -> Result<(), GitHubError> {
        let url = self.core.endpoint_url(&[
            "repos",
            repo.owner(),
            repo.name(),
            "actions",
            "variables",
        ])?;
        let query = [("per_page", "1")];
        let (_wire, _, _) = self
            .core
            .get_json::<WireActionsVariableList>(
                url,
                &query,
                HINT_FORBIDDEN_VARIABLES,
                "probe_actions_variables_access",
            )
            .await?;
        Ok(())
    }
}

#[derive(Serialize)]
struct CreateCommentBody<'a> {
    body: &'a str,
}

#[derive(Serialize)]
struct ActionsVariableBody<'a> {
    name: &'a str,
    value: &'a str,
}

#[async_trait]
impl GitHubWriteClient for GitHubWriteHttpClient {
    async fn get_authenticated_user(&self) -> Result<GhAuthenticatedUser, GitHubError> {
        let url = self.core.endpoint_url(&["user"])?;
        let (wire, _, _) = self
            .core
            .get_json::<WireAuthenticatedUser>(
                url,
                &[],
                HINT_FORBIDDEN_USER,
                "get_authenticated_user",
            )
            .await?;
        Ok(GhAuthenticatedUser {
            id: wire.id,
            login: wire.login,
            user_type: wire.user_type,
        })
    }

    async fn create_issue_comment(
        &self,
        repo: &RepoSlug,
        pr_number: PrNumber,
        body: &str,
    ) -> Result<GhIssueComment, GitHubError> {
        let pr_str = pr_number.to_string();
        let url = self.core.endpoint_url(&[
            "repos",
            repo.owner(),
            repo.name(),
            "issues",
            &pr_str,
            "comments",
        ])?;
        let payload = CreateCommentBody { body };
        let (resp, _) = self
            .core
            .send_with_retry(
                Method::POST,
                url,
                &[],
                Some(&payload),
                RetryMode::Never,
                HINT_FORBIDDEN_COMMENTS,
                "create_issue_comment",
            )
            .await?;
        if resp.status() != StatusCode::CREATED {
            return Err(GitHubError::HttpStatus {
                status: resp.status().as_u16(),
            });
        }
        let wire: WireIssueComment = decode_json_bounded(resp).await?;
        Ok(wire.into_normalized())
    }

    async fn get_actions_variable(
        &self,
        repo: &RepoSlug,
        name: &str,
    ) -> Result<GhActionsVariable, GitHubError> {
        let url = self.core.endpoint_url(&[
            "repos",
            repo.owner(),
            repo.name(),
            "actions",
            "variables",
            name,
        ])?;
        let (wire, _, _) = self
            .core
            .get_json::<GhActionsVariable>(
                url,
                &[],
                HINT_FORBIDDEN_VARIABLES,
                "get_actions_variable",
            )
            .await?;
        if wire.name != name {
            return Err(GitHubError::Transport {
                reason: "GitHub API Actions variable name did not match request",
                is_connect: false,
                is_timeout: false,
                is_retryable: false,
            });
        }
        Ok(wire)
    }

    async fn create_actions_variable(
        &self,
        repo: &RepoSlug,
        name: &str,
        value: &str,
    ) -> Result<(), GitHubError> {
        let url = self.core.endpoint_url(&[
            "repos",
            repo.owner(),
            repo.name(),
            "actions",
            "variables",
        ])?;
        let payload = ActionsVariableBody { name, value };
        let (resp, _) = self
            .core
            .send_with_retry(
                Method::POST,
                url,
                &[],
                Some(&payload),
                RetryMode::Never,
                HINT_FORBIDDEN_VARIABLES,
                "create_actions_variable",
            )
            .await?;
        if resp.status() != StatusCode::CREATED {
            return Err(GitHubError::HttpStatus {
                status: resp.status().as_u16(),
            });
        }
        Ok(())
    }

    async fn update_actions_variable(
        &self,
        repo: &RepoSlug,
        name: &str,
        value: &str,
    ) -> Result<(), GitHubError> {
        let url = self.core.endpoint_url(&[
            "repos",
            repo.owner(),
            repo.name(),
            "actions",
            "variables",
            name,
        ])?;
        let payload = ActionsVariableBody { name, value };
        let (resp, _) = self
            .core
            .send_with_retry(
                Method::PATCH,
                url,
                &[],
                Some(&payload),
                RetryMode::Patch5xxOnly,
                HINT_FORBIDDEN_VARIABLES,
                "update_actions_variable",
            )
            .await?;
        if resp.status() != StatusCode::NO_CONTENT {
            return Err(GitHubError::HttpStatus {
                status: resp.status().as_u16(),
            });
        }
        Ok(())
    }
}

// --- Helpers: validation, origin checks, Link parsing, bounded JSON decode ---

fn parse_api_version(version: &str) -> Result<HeaderValue, ValidationError> {
    let trimmed = version.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(ValidationError::InvalidGithubApiVersion);
    }
    HeaderValue::from_str(trimmed).map_err(|_| ValidationError::InvalidGithubApiVersion)
}

fn validate_max_pages(max_pages: usize) -> Result<(), ValidationError> {
    if (MIN_MAX_GITHUB_PAGES..=MAX_MAX_GITHUB_PAGES).contains(&max_pages) {
        Ok(())
    } else {
        Err(ValidationError::InvalidMaxGithubPages {
            value: max_pages,
            min: MIN_MAX_GITHUB_PAGES,
            max: MAX_MAX_GITHUB_PAGES,
        })
    }
}

fn is_redirect_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::MOVED_PERMANENTLY
            | StatusCode::FOUND
            | StatusCode::SEE_OTHER
            | StatusCode::TEMPORARY_REDIRECT
            | StatusCode::PERMANENT_REDIRECT
    )
}

fn map_error_status(status: u16, forbidden_hint: &'static str) -> GitHubError {
    match status {
        401 => GitHubError::Unauthorized,
        403 => GitHubError::Forbidden {
            hint: forbidden_hint,
        },
        404 => GitHubError::NotFound,
        429 => GitHubError::RateLimited { reset_at: None },
        other => GitHubError::HttpStatus { status: other },
    }
}

pub(crate) fn same_origin(expected: &Url, candidate: &Url) -> bool {
    if !candidate.username().is_empty() || candidate.password().is_some() {
        return false;
    }
    if expected.scheme() != candidate.scheme() {
        return false;
    }
    if expected.port_or_known_default() != candidate.port_or_known_default() {
        return false;
    }
    match (expected.host_str(), candidate.host_str()) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

#[derive(Debug, Default)]
struct ParsedLinks {
    next: Option<Url>,
    last: Option<Url>,
    prev: Option<Url>,
}

/// Parses RFC 8288 `Link` header(s) and rejects any `next`, `last`, or `prev`
/// URL whose `(scheme, host, port)` differs from `base_url` (or embeds userinfo).
fn parse_link_headers(
    headers: &reqwest::header::HeaderMap,
    request_url: &Url,
    base_url: &Url,
) -> Result<ParsedLinks, GitHubError> {
    let mut parsed = ParsedLinks::default();
    for raw_header in headers.get_all(LINK) {
        let Ok(text) = raw_header.to_str() else {
            return Err(GitHubError::Transport {
                reason: "non-ASCII GitHub pagination Link header",
                is_connect: false,
                is_timeout: false,
                is_retryable: false,
            });
        };
        let bytes = text.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b',') {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] != b'<' {
                return Err(GitHubError::Transport {
                    reason: "malformed GitHub pagination Link header",
                    is_connect: false,
                    is_timeout: false,
                    is_retryable: false,
                });
            }
            i += 1;
            let url_start = i;
            while i < bytes.len() && bytes[i] != b'>' {
                i += 1;
            }
            if i >= bytes.len() {
                return Err(GitHubError::Transport {
                    reason: "malformed GitHub pagination Link header",
                    is_connect: false,
                    is_timeout: false,
                    is_retryable: false,
                });
            }
            let target_raw = text[url_start..i].trim();
            i += 1; // skip '>'

            // Scan parameters until unquoted ','.
            let params_start = i;
            let mut in_quotes = false;
            let mut escaped = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_quotes {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_quotes = false;
                    }
                } else if b == b'"' {
                    in_quotes = true;
                } else if b == b',' {
                    break;
                }
                i += 1;
            }
            let params_str = &text[params_start..i];
            if i < bytes.len() && bytes[i] == b',' {
                i += 1;
            }

            let Some(rel_value) = extract_rel_param(params_str) else {
                continue;
            };

            let mut is_next = false;
            let mut is_last = false;
            let mut is_prev = false;
            for token in rel_value.split_ascii_whitespace() {
                if token.eq_ignore_ascii_case("next") {
                    is_next = true;
                } else if token.eq_ignore_ascii_case("last") {
                    is_last = true;
                } else if token.eq_ignore_ascii_case("prev") {
                    is_prev = true;
                }
            }
            if !(is_next || is_last || is_prev) {
                continue;
            }

            let resolved = request_url
                .join(target_raw)
                .map_err(|_| GitHubError::Transport {
                    reason: "malformed URL in GitHub pagination Link header",
                    is_connect: false,
                    is_timeout: false,
                    is_retryable: false,
                })?;
            if !same_origin(base_url, &resolved) {
                return Err(GitHubError::CrossHostRedirect);
            }
            if is_next && parsed.next.is_none() {
                parsed.next = Some(resolved.clone());
            }
            if is_last && parsed.last.is_none() {
                parsed.last = Some(resolved.clone());
            }
            if is_prev && parsed.prev.is_none() {
                parsed.prev = Some(resolved);
            }
        }
    }
    Ok(parsed)
}

fn extract_rel_param(params: &str) -> Option<String> {
    let bytes = params.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b';') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len() && !matches!(bytes[i], b'=' | b';') {
            i += 1;
        }
        let name = params[name_start..i].trim();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        let value = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut out = String::new();
            let mut escaped = false;
            while i < bytes.len() {
                let b = bytes[i];
                i += 1;
                if escaped {
                    out.push(b as char);
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    break;
                } else {
                    out.push(b as char);
                }
            }
            out
        } else {
            let val_start = i;
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            params[val_start..i].trim().to_owned()
        };
        if name.eq_ignore_ascii_case("rel") {
            return Some(value);
        }
    }
    None
}

fn page_query_number(url: &Url) -> Option<usize> {
    url.query_pairs()
        .find_map(|(k, v)| (k == "page").then(|| v.parse::<usize>().ok()).flatten())
}

pub(crate) async fn decode_json_bounded<T: DeserializeOwned>(
    resp: Response,
) -> Result<T, GitHubError> {
    decode_json_with_limit(resp, MAX_RESPONSE_BODY_BYTES).await
}

pub(crate) async fn decode_json_with_limit<T: DeserializeOwned>(
    mut resp: Response,
    max_bytes: usize,
) -> Result<T, GitHubError> {
    if let Some(len) = resp.content_length()
        && usize::try_from(len).is_ok_and(|n| n > max_bytes)
    {
        return Err(GitHubError::Transport {
            reason: "GitHub API response body exceeded size limit",
            is_connect: false,
            is_timeout: false,
            is_retryable: false,
        });
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| GitHubError::from_reqwest_error(&err))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(GitHubError::Transport {
                reason: "GitHub API response body exceeded size limit",
                is_connect: false,
                is_timeout: false,
                is_retryable: false,
            });
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|_| GitHubError::Transport {
        reason: "failed to decode GitHub API JSON response",
        is_connect: false,
        is_timeout: false,
        is_retryable: false,
    })
}

fn parse_wire_sha(raw: &str) -> Result<CommitSha, GitHubError> {
    CommitSha::try_from(raw.to_ascii_lowercase()).map_err(|_| GitHubError::Transport {
        reason: "invalid commit SHA in GitHub API response",
        is_connect: false,
        is_timeout: false,
        is_retryable: false,
    })
}

// --- Private wire DTOs for GitHub REST JSON ---

#[derive(Deserialize)]
struct WireActionsVariableList {
    #[serde(default)]
    #[allow(dead_code)]
    total_count: Option<u64>,
}

#[derive(Deserialize)]
struct WireAuthenticatedUser {
    id: u64,
    login: String,
    #[serde(rename = "type")]
    user_type: String,
}

#[derive(Deserialize)]
struct WirePullRequest {
    number: PrNumber,
    state: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    merged: Option<bool>,
    #[serde(default)]
    merged_at: Option<DateTime<Utc>>,
    user: Option<GhActor>,
    #[serde(default)]
    labels: Vec<WireLabel>,
    head: WirePullRef,
    base: WirePullBase,
    #[serde(default)]
    additions: Option<u64>,
    #[serde(default)]
    deletions: Option<u64>,
    #[serde(default)]
    changed_files: Option<u64>,
}

#[derive(Deserialize)]
struct WireLabel {
    name: String,
}

#[derive(Deserialize)]
struct WireRepoRef {
    id: u64,
}

#[derive(Deserialize)]
struct WirePullRef {
    sha: String,
    repo: Option<WireRepoRef>,
}

#[derive(Deserialize)]
struct WirePullBase {
    #[serde(rename = "ref")]
    ref_name: String,
    repo: WireRepoRef,
}

impl WirePullRequest {
    fn into_normalized(self) -> Result<GhPullRequest, GitHubError> {
        let head_sha = parse_wire_sha(&self.head.sha)?;
        let repo_id = self.base.repo.id;
        let is_fork = self.head.repo.as_ref().is_none_or(|r| r.id != repo_id);
        let merged = self.merged.unwrap_or(false) || self.merged_at.is_some();
        Ok(GhPullRequest {
            number: self.number,
            repo_id,
            head_sha,
            state: self.state,
            merged,
            draft: self.draft,
            is_fork,
            author: self.user,
            labels: self.labels.into_iter().map(|l| l.name).collect(),
            base_ref: self.base.ref_name,
            additions: self.additions,
            deletions: self.deletions,
            changed_files: self.changed_files,
        })
    }
}

#[derive(Deserialize)]
struct WireIssueComment {
    id: u64,
    #[serde(default)]
    body: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    user: Option<GhActor>,
    #[serde(default)]
    performed_via_github_app: Option<GhApp>,
}

impl WireIssueComment {
    fn into_normalized(self) -> GhIssueComment {
        GhIssueComment {
            id: self.id,
            body: self.body.unwrap_or_default(),
            created_at: self.created_at,
            updated_at: self.updated_at,
            user: self.user,
            performed_via_github_app: self.performed_via_github_app,
        }
    }
}

#[derive(Deserialize)]
struct WirePullReview {
    id: u64,
    user: Option<GhActor>,
    state: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    commit_id: Option<String>,
    #[serde(default)]
    submitted_at: Option<DateTime<Utc>>,
}

impl WirePullReview {
    fn into_normalized(self) -> GhPullReview {
        let commit_id = self.commit_id.and_then(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                CommitSha::try_from(trimmed.to_ascii_lowercase()).ok()
            }
        });
        GhPullReview {
            id: self.id,
            user: self.user,
            state: self.state,
            body: self.body.unwrap_or_default(),
            commit_id,
            submitted_at: self.submitted_at,
        }
    }
}

#[derive(Deserialize)]
struct WireCheckRunList {
    #[serde(default)]
    total_count: Option<u64>,
    check_runs: Vec<WireCheckRun>,
}

#[derive(Deserialize)]
struct WireCheckRunOutput {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    summary: Option<String>,
}

#[derive(Deserialize)]
struct WireCheckRun {
    id: u64,
    name: String,
    head_sha: String,
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    completed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    output: Option<WireCheckRunOutput>,
    #[serde(default)]
    app: Option<GhApp>,
}

impl WireCheckRun {
    fn into_normalized(self) -> Result<GhCheckRun, GitHubError> {
        let head_sha = parse_wire_sha(&self.head_sha)?;
        let (output_title, output_summary) = match self.output {
            Some(out) => (out.title, out.summary),
            None => (None, None),
        };
        Ok(GhCheckRun {
            id: self.id,
            name: self.name,
            head_sha,
            status: self.status,
            conclusion: self.conclusion,
            started_at: self.started_at,
            completed_at: self.completed_at,
            output_title,
            output_summary,
            app: self.app,
        })
    }
}

#[derive(Deserialize)]
struct WireCommitStatus {
    id: u64,
    state: String,
    context: String,
    #[serde(default)]
    description: Option<String>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
    #[serde(default)]
    creator: Option<GhActor>,
}

impl WireCommitStatus {
    fn into_normalized(self, sha: &CommitSha) -> GhCommitStatus {
        GhCommitStatus {
            id: self.id,
            sha: sha.clone(),
            state: self.state,
            context: self.context,
            description: self.description,
            created_at: self.created_at,
            updated_at: self.updated_at,
            creator: self.creator,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validated_config_and_http_clients_redact_url_paths_in_debug() {
        let path_sentinel = "sk-gh-url-path-sentinel-DoNotLeak-42";
        let cfg = GitHubClientConfig::with_base_url(format!(
            "https://github.internal.example/api/{path_sentinel}"
        ))
        .validate()
        .unwrap();
        let cfg_dbg = format!("{cfg:?}");
        assert!(
            !cfg_dbg.contains(path_sentinel) && !cfg_dbg.contains("github.internal.example"),
            "ValidatedGitHubClientConfig Debug leaked URL: {cfg_dbg}"
        );
        assert!(cfg_dbg.contains("[REDACTED]"));

        let core = GitHubHttpCore::new(&cfg, "ghp_dummy_token_sentinel").unwrap();
        let core_dbg = format!("{core:?}");
        assert!(
            !core_dbg.contains(path_sentinel)
                && !core_dbg.contains("github.internal.example")
                && !core_dbg.contains("ghp_dummy_token_sentinel"),
            "GitHubHttpCore Debug leaked secret: {core_dbg}"
        );
        assert!(core_dbg.contains("[REDACTED]"));
    }
}
