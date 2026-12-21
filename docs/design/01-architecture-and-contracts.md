# 01 — Architecture & Public Contracts

## 1. Crate & Module Layout

Single package (`secondchair`), **Rust Edition 2024**, `rust-version = "1.89"`. `src/lib.rs` exists for internal modularity and integration testing—it is **not** a stable third-party adapter API until `1.0`.

Local execution (`LocalAdapter`) and remote PR orchestration (`PrAdapter`) are **separate internal traits** so M1A compiles with zero `reqwest`, zero GitHub types, and zero PR state, and neither interface carries impossible outcomes.

```text
secondchair/
├── Cargo.toml                  # rust-version = "1.89", edition = "2024"
├── clippy.toml                 # disallowed-types: HashMap/HashSet in state & compiler
├── action.yml                  # Composite GitHub Action (Linux musl binary + attestation + source fallback)
├── docs/design/                # This design suite (00..06)
├── src/
│   ├── lib.rs                  # Internal module exports for bin & integration tests
│   ├── main.rs                 # Thin entrypoint: tracing stderr init, clap parse, exit-code mapping
│   ├── types.rs                # Validated newtypes (BucketId, ProviderName, ResetDay, RepoSlug, CommitSha, PrNumber) & enums
│   ├── quota.rs                # Shared rolling 1h/7d & UTC reset_day math (checked arithmetic)
│   ├── duration.rs             # Shared linear ASCII human-duration parser (24h clamp, no chrono)
│   ├── error.rs                # Domain error taxonomy (thiserror) + ExitCode mapping
│   ├── clock.rs                # Clock trait, SystemClock
│   ├── env.rs                  # EnvLookup trait, OsEnv
│   ├── config/
│   │   ├── mod.rs              # UserConfig (~/.config/secondchair/config.toml) + RepoConfig (.secondchair.toml)
│   │   ├── validate.rs         # Cross-field validation (NonZeroU32 caps, bounded durations, HTTPS URLs)
│   │   └── detect.rs           # (M1B) Read-only detector for active native auto-review in existing vendor configs
│   ├── local/                  # (M1A) Pure local CLI execution — zero GitHub/reqwest
│   │   ├── mod.rs              # LocalAdapter trait, LocalRuntime, LocalOutcome, run_local()
│   │   ├── state.rs            # LocalState, LocalReservation, FileLocalStore (spawn_blocking File::lock + atomic rename)
│   │   ├── subprocess.rs       # env_clear() allowlist, process-group killpg, 10 MiB cap, stdin_mode
│   │   ├── coderabbit_cli.rs   # Structured `coderabbit review --agent` NDJSON adapter (15m default timeout)
│   │   └── command.rs          # Generic user-profile command adapter
│   ├── github/                 # (M1B) Dual-token GitHub REST client
│   │   ├── mod.rs              # GitHubReadClient, GitHubWriteClient, typed DTOs, marker format/parse
│   │   ├── client.rs           # Reqwest client (per-endpoint pagination, rel="last", since - 1s, filter=all)
│   │   └── retry.rs            # Retry-After & X-RateLimit-Reset header parsing
│   ├── pr/                     # (M1B) Remote PR failover engine
│   │   ├── mod.rs              # PrAdapter trait, PrRuntime, EvidenceRequirements, PrEvidence, report enums
│   │   ├── state.rs            # PrState, PrProviderState, PendingReceipt, AttemptLedgerEntry
│   │   ├── compact.rs          # 4-step deterministic compaction (never deletes pending_dispatches)
│   │   ├── github_var.rs       # GithubActionsVarStore (REST-only, exclusive CI writer)
│   │   ├── transitions.rs      # Pure state-machine transition functions (unit & property-tested)
│   │   ├── dispatch.rs         # Durable Submitting -> trigger -> Pending/Unconfirmed/cascade
│   │   ├── reconcile.rs        # Live PR check, declared-evidence fetch, disposition settlement
│   │   ├── probe_helpers.rs    # Whole-second floor, anchored templates, same-endpoint ID tie-break
│   │   ├── coderabbit.rs       # (M1B) Comment-only trigger (@coderabbitai review)
│   │   ├── greptile.rs         # (M1B) REST API v1 trigger + polling + billableCredits settlement
│   │   ├── cubic.rs            # (M2 / v0.1.1) Comment-only trigger
│   │   └── sourcery.rs         # (M2 / v0.1.1) Comment-only trigger + check runs
│   ├── compiler/               # (M3 / v0.2.0) Unconditional — no Cargo feature flag
│   │   ├── mod.rs              # VendorConfigKind, vendor_config_kind(), plan_sync(), apply_sync()
│   │   ├── lockfile.rs         # .secondchair/sync.lock SHA-256 manifest (staged writes, manifest-last, --prune)
│   │   ├── merge.rs            # Canonical [overrides.<vendor>] recursive deep-merge & rule ID slugifier
│   │   └── emitters.rs         # Per-VendorConfigKind deterministic renderers
│   └── cli/
│       ├── mod.rs              # clap definitions & command/backend compatibility checks
│       ├── output.rs           # Uniform --json envelope & human table formatters
│       └── init.rs             # (M1B) Starter .secondchair.toml & rendered .github/workflows/secondchair.yml
└── tests/
    ├── fixtures/               # Sanitized vendor JSON payloads (captured in Milestone 0)
    ├── golden/                 # Expected compiled vendor configs (Milestone 3)
    └── *.rs                    # Integration, wiremock, stub-CLI, and property-based tests
```

## 2. Toolchain & Dependency Plan

* **MSRV:** `rust-version = "1.89"` (stable `std::fs::File::lock` in M1A; `serde-saphyr` `3.1` in M3).
* **Edition:** `edition = "2024"`, `#![forbid(unsafe_code)]` (using safe `std::os::unix::process::CommandExt::process_group` and `rustix::process::kill_process_group` on Unix).
* Exact patch versions live in `Cargo.lock`.

| Crate | Floor | MSRV | Features / Constraints | Introduced | Purpose |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `serde` | `1` | `1.31` | `["derive"]` | M1A | Serialization |
| `serde_json` | `1` | `1.56` | default (`BTreeMap` backing; **no** `preserve_order`) | M1A | State JSON, NDJSON, REST, `--json` |
| `toml` | `1.2` | `1.85` | `["parse", "display", "serde"]` | M1A | TOML-only config parsing |
| `tokio` | `1.54` | `1.85` | `["rt-multi-thread", "macros", "process", "time", "io-util", "fs", "sync"]` | M1A | Async runtime, subprocesses, `spawn_blocking` |
| `clap` | `4.6` | `1.85` | `["derive", "env", "wrap_help"]` | M1A | CLI parsing (exit `2` on usage error) |
| `chrono` | `0.4` | `1.62` | `default-features = false, features = ["clock", "serde", "std"]` | M1A | UTC timestamps, RFC 3339 |
| `thiserror` | `2` | `1.68` | default | M1A | Typed error enums |
| `async-trait` | `0.1` | `1.56` | default | M1A | Internal `LocalAdapter` / `PrAdapter` / GitHub traits |
| `tracing` | `0.1` | `1.65` | default | M1A | Structured diagnostics |
| `tracing-subscriber` | `0.3` | `1.65` | `["env-filter", "fmt"]` | M1A | Writes strictly to `stderr` |
| `tempfile` | `3` | `1.63` | default | M1A | Atomic temp-file writes |
| `rustix` *(unix)* | `1` | `1.74` | `default-features = false, features = ["process", "std"]` | M1A | Safe `kill_process_group` (`#![forbid(unsafe_code)]`) |
| `reqwest` | `0.13` | `1.85` | `default-features = false, features = ["rustls", "json", "query", "http2", "charset", "system-proxy"]` | M1B | HTTPS (`rustls` + non-FIPS `aws-lc-rs`, explicit `query`) |
| `serde-saphyr` | `3.1` | `1.89` | `default-features = false, features = ["serialize"]` | M3 | Pure-Rust YAML emission only |
| `similar` | `3.2` | `1.85` | `["inline", "text"]` | M3 | Unified diffs for `sync --dry-run` |
| `sha2` | `0.10` | `1.60` | default | M3 | SHA-256 digests for `.secondchair/sync.lock` |
| `wiremock` *(dev)* | `0.6` | — | default | M1B | Local HTTP mocking |
| `proptest` *(dev)* | `1` | — | default | M1B | Property-based state-machine invariant tests |

## 3. Core Types & Separated Internal Interfaces

### 3.1 Validated Newtypes & Enums (`src/types.rs`)

* `RepoSlug` (`owner/name`, `[A-Za-z0-9._-]+`, rejecting `.`/`..`), `CommitSha` (40 or 64 lowercase hex chars), `PrNumber(NonZeroU64)`, `ProviderName` (`^[a-z0-9][a-z0-9_-]{0,62}$`, excluding `"none"`), `BucketId` (same syntax as `ProviderName`, decoupled from repo provider names), `ResetDay(u8)` (`1..=28`).
* All numeric caps (`hourly_cap`, `rolling_7d_cap`, `monthly_cap`, `credits_per_dispatch`) use `NonZeroU32` bounded to `<= 1_000_000` (preventing `0`-cap index underflow). Cooldown durations are bounded to `1..=1440` minutes.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderKind {
    #[serde(rename = "coderabbit")]
    CodeRabbit,
    #[serde(rename = "coderabbit-cli")]
    CodeRabbitCli,
    Greptile,
    Cubic,
    Sourcery,
    Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerMode { Comment, Api }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitScope { RollingWindow, FairUse, BillingCycle }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum BreakerScope {
    #[default]
    #[serde(rename = "provider")]
    Provider,
    /// Applies ONLY to `CooldownKind::RateLimit`. `Timeout` health and `BillingCycle` stay provider-wide.
    #[serde(rename = "provider+author")]
    ProviderAuthor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CooldownKind { RateLimit, Timeout }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptStatus {
    /// Persisted BEFORE invoking the vendor API/comment POST.
    Submitting,
    /// Vendor accepted the dispatch (comment ID or remote review ID recorded).
    Pending,
    /// POST returned an ambiguous error/timeout; reconcile resolves without auto-cascading.
    Unconfirmed,
}
```

### 3.2 Local Execution Interface (`src/local/mod.rs` — M1A)

```rust
pub struct LocalRuntime {
    pub worktree_root: PathBuf,
    pub base_ref: String,
    pub head_sha: Option<CommitSha>,
    pub repo: Option<RepoSlug>,
    pub env: Arc<dyn EnvLookup>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalOutcome {
    Completed {
        exit_code: i32,
        stdout: String,
        stderr: String,
        duration_ms: u64,
        /// True if the CLI reused a previous checkpoint (do not debit quota).
        reused: bool,
        /// True if no review ran (e.g., no changes; release reservation).
        review_skipped: bool,
    },
    /// Severity gate triggered (e.g., `coderabbit review --agent --gate major`, exit 2).
    /// Counts as a completed review; does NOT cascade to fallback.
    GateFailed { exit_code: i32, stdout: String, stderr: String, duration_ms: u64 },
    RateLimited { retry_after: Option<Duration>, scope: LimitScope, reason: String },
    FailedTransient {
        reason: String,
        partial_stdout: Option<String>,
        partial_stdout_truncated: bool,
        stderr: Option<String>,
        stderr_truncated: bool,
    },
    FailedConfig { reason: String },
}

#[async_trait]
pub trait LocalAdapter: Send + Sync {
    fn profile_id(&self) -> &ProviderName;
    fn bucket(&self) -> &BucketId;
    async fn run(&self, rt: &LocalRuntime, timeout: Duration) -> LocalOutcome;
}
```

### 3.3 Remote PR Interface (`src/pr/mod.rs` — M1B)

```rust
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceRequirements {
    pub issue_comments: bool,
    pub pull_reviews: bool,
    pub check_runs: bool,
    pub check_name_filter: Option<String>,
    pub commit_statuses: bool,
    pub remote_poll: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PagedResult<T> {
    pub items: Vec<T>,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemotePollState {
    NotRequested,
    Ok(RemotePollPayload),
    NotFound,
    FailedTransient(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrEvidence {
    pub repo: RepoSlug,
    pub pr_number: PrNumber,
    pub head_sha: CommitSha,
    pub captured_at: DateTime<Utc>,
    pub issue_comments: Option<PagedResult<GhIssueComment>>,
    pub reviews: Option<PagedResult<GhPullReview>>,
    pub check_runs: Option<PagedResult<GhCheckRun>>,
    pub commit_statuses: Option<PagedResult<GhCommitStatus>>,
    pub remote_poll: RemotePollState,
}

/// Complete, non-conflated terminal outcome for one PR review attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "disposition", rename_all = "snake_case")]
pub enum AttemptDisposition {
    /// Review finished (settle against `billable_credits` when reported by vendor).
    Succeeded { evidence: String, billable_credits: Option<u32> },
    /// Terminal no-op for this SHA (e.g., `NO_REVIEWABLE_FILES`, `NO_REVIEW_NEEDED`). No cascade, refund.
    NoOp { reason: String },
    /// Provider cannot review this PR (e.g., `AUTHOR_NOT_COVERED`). Cascade, no breaker, refund.
    Ineligible { reason: String },
    /// Definite provider-side transient error (`BILLING_CHECK_UNAVAILABLE`, internal `FAILED`, vendor `CANCELLED`). Cascade, no breaker, refund.
    TransientFailure { reason: String },
    /// Config/subscription error (`MissingSecretEnv`, `AuthRejected`, `SUBSCRIPTION_INACTIVE`/`UNPAID`, disabled tier). Cascade, optional BillingCycle breaker if inactive/unpaid, refund.
    ConfigError { reason: String, billing_inactive: bool },
    /// Explicit quota or rate-limit denial. Trip breaker, cascade, refund.
    QuotaDenied { retry_after: Option<Duration>, scope: LimitScope, reason: String },
    /// Outcome could not be determined (`Unconfirmed`/`Submitting` timed out, unknown skipReason, hard timeout with incomplete poll). NO cascade, NO breaker, retain charge conservatively.
    Uncertain { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeVerdict {
    Waiting,
    InProgress { evidence: String },
    Resolved(AttemptDisposition),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TriggerResult {
    Accepted {
        trigger_comment_id: Option<u64>,
        dispatched_at_override: Option<DateTime<Utc>>,
        remote_review_id: Option<String>,
    },
    /// POST may have been accepted (`5xx` or post-connect timeout).
    Ambiguous { reason: String },
    /// Definitely NOT accepted (pre-send DNS/connect/TLS, or explicit `4xx` rejection/quota).
    Rejected(AttemptDisposition),
}

#[async_trait]
pub trait PrAdapter: Send + Sync {
    fn name(&self) -> &ProviderName;
    fn kind(&self) -> ProviderKind;
    fn trigger_mode(&self) -> TriggerMode;
    fn evidence_requirements(&self, receipt: &PendingReceipt) -> EvidenceRequirements;

    async fn trigger(&self, ctx: &PrDispatchContext, rt: &PrRuntime) -> TriggerResult;

    async fn poll_remote(&self, remote_review_id: &str, rt: &PrRuntime) -> RemotePollState {
        let _ = (remote_review_id, rt);
        RemotePollState::NotRequested
    }

    /// Pure, synchronous verdict against only the declared evidence (convention & test requirement).
    fn probe(&self, receipt: &PendingReceipt, evidence: &PrEvidence) -> ProbeVerdict;
}

/// Separate read/write GitHub clients because fine-grained PATs cannot call the Checks API.
pub struct PrRuntime {
    pub github_read: Arc<dyn GitHubReadClient>,   // Built-in GITHUB_TOKEN (read-only)
    pub github_write: Arc<dyn GitHubWriteClient>, // SECONDCHAIR_GITHUB_TOKEN (variables + issue comments)
    pub http: reqwest::Client,
    pub env: Arc<dyn EnvLookup>,
}
```

* **Normalized DTOs:** `GhPullReview.commit_id: Option<CommitSha>`, `GhCheckRun.head_sha: CommitSha`, `GhCommitStatus.sha: CommitSha` (all strongly typed `CommitSha`), plus `GhActor { id, login, user_type }`, `GhApp { id, slug }`, `GhIssueComment { id, body, created_at, updated_at, user, performed_via_github_app }`.

### 3.4 Report Enums (`src/pr/mod.rs`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum DispatchReport {
    Skipped { pr_number: PrNumber, reason: String },
    AlreadyPending { receipt: PendingReceipt },
    AlreadyCompleted { pr_number: PrNumber, sha: CommitSha, provider: ProviderName },
    Dispatched { receipt: PendingReceipt, superseded: Option<PendingReceipt>, skipped: Vec<SkippedProvider> },
    Unconfirmed { receipt: PendingReceipt, reason: String, skipped: Vec<SkippedProvider> },
    AllExhausted { pr_number: PrNumber, sha: CommitSha, notified: bool, skipped: Vec<SkippedProvider> },
    DryRunSelected { provider: ProviderName, attempt: u32, would_supersede: bool, skipped: Vec<SkippedProvider> },
    DryRunAllExhausted { skipped: Vec<SkippedProvider> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "settlement", rename_all = "snake_case")]
pub enum ReconcileSettlement {
    NoPending,
    Waiting { pr_number: PrNumber, sha: CommitSha, provider: ProviderName, elapsed_seconds: u64 },
    InProgress { pr_number: PrNumber, sha: CommitSha, provider: ProviderName, evidence: String },
    DeferredPollIncomplete { pr_number: PrNumber, sha: CommitSha, provider: ProviderName, reason: String },
    Adopted { receipt: PendingReceipt },
    Evicted { pr_number: PrNumber, sha: CommitSha, provider: ProviderName, reason: String },
    Resolved { pr_number: PrNumber, sha: CommitSha, provider: ProviderName, disposition: AttemptDisposition },
    TimedOut { pr_number: PrNumber, sha: CommitSha, provider: ProviderName, breaker_tripped: bool },
}

/// Composes settlement + optional cascade so ambiguous cascades (`TimedOut` -> `Unconfirmed`) are exact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReconcileOutcome {
    pub settlement: ReconcileSettlement,
    pub cascade: Option<DispatchReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReconcileBatchReport {
    pub results: Vec<ReconcileOutcome>,
    pub errors: Vec<ReconcileItemError>,
}
```

## 4. Complete Single-Attempt Transition Table

All transitions below are implemented as **pure functions** in `src/pr/transitions.rs` (property-tested without network I/O).

| From | Event | To | Quota / Accounting | Breaker | Cascade? |
| :--- | :--- | :--- | :--- | :--- | :---: |
| *(none)* | `dispatch` selects `P`; `save(Submitting)` **fails** (`BudgetExceeded`/network) | *(none)* | Not reserved (no vendor call made) | Unchanged | **No** (abort, exit `1`) |
| *(none)* | `dispatch` selects `P`; `save(Submitting)` **succeeds** | `Submitting` | **Reserve once:** push `t0` to `dispatch_timestamps`; `monthly_count += reserved_credits` (if capped) | Unchanged | *(call `trigger()`)* |
| `Submitting` | `trigger()` → `Accepted` & `save()` succeeds | `Pending` | Keep reservation | Unchanged | No |
| `Submitting` | `trigger()` → `Accepted`, then runner **crashes before `save()`** | `Submitting` *(on disk)* | Reservation intact | Unchanged | **No** (next `reconcile` recovers) |
| `Submitting` | `trigger()` → `Ambiguous` | `Unconfirmed` | Keep reservation (save `Unconfirmed`; if save fails, stays `Submitting`) | Unchanged | **No** |
| `Submitting` | `trigger()` → `Rejected(QuotaDenied)` | *(removed)* | Release reservation (remove `t0`, refund same-window credits) | Trip `RateLimit` (per `breaker_scope`) or `BillingCycle` | **Yes** |
| `Submitting` | `trigger()` → `Rejected(NoOp)` | *(removed)* | Release reservation | Unchanged | **No** (terminal for SHA) |
| `Submitting` | `trigger()` → `Rejected(Ineligible \| TransientFailure \| ConfigError)` | *(removed)* | Release reservation | Only if `ConfigError { billing_inactive: true }` → `BillingCycle` | **Yes** |
| `Submitting` \| `Unconfirmed` | `reconcile` finds trusted marker `(P, sha, attempt)` | `Pending` | Keep reservation (no second debit!) | Unchanged | No |
| `Submitting` \| `Unconfirmed` | `reconcile` `probe()` → `InProgress` | `Pending` (`first_in_progress_at = now`) | Keep reservation | Unchanged | No |
| `Submitting` \| `Unconfirmed` | `reconcile` `probe()` → `Resolved(d)` | *(apply `Pending` row for `d`)* | Same as `Pending` | Same as `Pending` | Same as `Pending` |
| `Submitting` \| `Unconfirmed` | `Waiting` past `provider_timeout` | *(removed, `Uncertain`)* | **Keep** reservation conservatively | Unchanged | **No** (manual retry only) |
| `Pending` | PR closed/merged, `head_sha != sha`, skip rule hit, or `P` removed/replaced/disabled | *(removed, `Evicted`)* | Keep reservation conservatively | Unchanged | **No** |
| `Pending` | `probe()` → `Waiting` (within timeout) | `Pending` | Keep reservation | Unchanged | No |
| `Pending` | `probe()` → `InProgress` | `Pending` (`first_in_progress_at` set once) | Keep reservation | Unchanged | No |
| `Pending` | `probe()` → `Resolved(Succeeded { billable_credits })` | *(removed; ledger `completed_provider = P`)* | Reconcile `monthly_count` from `reserved_credits` to `billable_credits` (if reported & same window) | `consecutive_timeouts = 0` | No |
| `Pending` | `probe()` → `Resolved(NoOp)` | *(removed)* | Release reservation (same window) | Unchanged | **No** |
| `Pending` | `probe()` → `Resolved(Ineligible \| TransientFailure \| ConfigError)` | *(removed)* | Release reservation (same window) | Only if `billing_inactive` → `BillingCycle` | **Yes** |
| `Pending` | `probe()` → `Resolved(QuotaDenied)` | *(removed)* | Release reservation (same window) | Trip breaker | **Yes** |
| `Pending` | `probe()` → `Resolved(Uncertain)` | *(removed)* | Keep reservation conservatively | Unchanged | **No** |
| `Pending` | `Waiting` past timeout, **with** relevant source `truncated` or `FailedTransient` | `Pending` (`DeferredPollIncomplete`) until `provider_timeout + hard_timeout_seconds`, then `Uncertain` | Keep reservation | Unchanged | **No** |
| `Pending` | `Waiting` past timeout (`provider_timeout`, or `hard_timeout_seconds` after `first_in_progress_at`), complete evidence | *(removed, `TimedOut`)* | Keep reservation | `consecutive_timeouts += 1`; trip provider-wide `Timeout` cooldown iff `>= timeout_breaker_threshold` (default `3`) | **Yes** |

*(**`dry_run` invariant:** Neither `dispatch --dry-run` nor `reconcile --dry-run` ever writes `Submitting`, posts comments, calls vendor triggers, or saves state. Every reservation tracks `reservation_settled: bool` and `attempt_id` so no charge can ever be refunded twice.)*

**Dispatch ordering summary:**
1. Fetch live `head_sha` via `github_read.get_pull_request(repo, pr)` (never event SHA). Load `PrState`. Verify `state.repository_id == pr.repo_id` (if `revision > 0`).
2. Apply skip rules (closed, draft, fork, author, label, base branch, `event_action`).
3. If `pending_dispatches[pr]` exists: same `sha` → `AlreadyPending` (including `Submitting`/`Unconfirmed` — never trigger a second provider while unresolved!); different `sha` → evict as superseded (no breaker trip).
4. Check `attempt_ledger[(pr, head_sha)]`: `completed_provider.is_some()` → `AlreadyCompleted`; `terminal_state == Some(NoOp)` → `Skipped` (terminal for SHA); `terminal_state == Some(Uncertain)` → `Skipped` on automatic dispatch (manual retry only, which clears `terminal_state`).
5. **Marker recovery (runs even when a ledger entry already exists — fixes cascade crashes!):** If `comment_marker_idempotency` is `true` and the previous `POST` may have crashed after state save (always safe to scan newest comments when `revision == 0` or `pending_dispatches[pr]` is absent), walk backward from `Link: rel="last"` up to `max_github_pages`. Pick the highest-ID trusted marker for `(pr, head_sha)` newer than that provider's `cleared_before_attempt` (`M3`). `provider=none` sets `exhausted_notified = true`; `provider=P` (not already in `attempted_providers` or resolved) adopts `PendingReceipt`. If the tail fetch succeeded with no marker (even on >500-comment PRs), proceed.
6. Order eligible `PrAdapter` candidates (promoting derived sticky provider from newest completed ledger entry for `pr` if `Ready`). On manual dispatch (no `--event-action`), providers in `attempted_providers` whose breaker has cleared are eligible to retry.
7. Loop candidates using the **durable `Submitting` protocol** above (allocating `last_attempt + 1`, checking capacity with `2,048 B` headroom, saving `Submitting` *before* calling `trigger()`). On same-SHA re-dispatch (`attempt > 1` or provider recently cleared), capture `baseline_*_id` before `trigger()` (passing `filter=all` on `check-runs`).

## 5. GitHub HTTP Pagination, Dual Tokens & Retries

* **Headers:** `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: <routing.github_api_version>` (default `2026-03-10`), `User-Agent: secondchair/<pkg_version>`.
* **Per-endpoint pagination (`H8`):**
  * `issue_comments` (chronological ascending): pass `since = floor(t) - 1s` (since GitHub's `since` returns comments updated *after* the timestamp), then filter locally. Walk backward from `Link: rel="last"` when `last > max_github_pages`.
  * `pull_reviews` (chronological ascending): walk backward from `Link: rel="last"` when `last > max_github_pages` so recent reviews on large PRs are never dropped.
  * `check_runs`: pass `filter=all` (default is `latest`) and `check_name=<name>` when declared by `EvidenceRequirements`.
  * `commit_statuses`: returned newest-first; follow `rel="next"` up to `max_github_pages`.
  * Record `truncated: bool` **independently per endpoint**. Reject any `Link` URL (`next`/`last`/`prev`) whose `(scheme, host, port)` differs from `routing.github_api_base_url`. Disable cross-host redirects.
* **Retries:**
  * `GET` (and `PATCH /actions/variables/{name}` on `5xx` only, safe because GitHub Actions is the exclusive writer): retry up to 2 times on `500|502|503|504` (`250ms, 750ms`) or `429`/`403` when `Retry-After <= 15s`.
  * **Never** auto-retry `POST /issues/{n}/comments` or vendor `POST`s on `5xx`/timeout (return `TriggerResult::Ambiguous`).
  * Per-request timeout: `20s`; connect timeout: `10s`.

## 6. Error Taxonomy (`src/error.rs`)

| Error Type | Representative Variants | Exit Code |
| :--- | :--- | :---: |
| `ValidationError` | `InvalidRepoSlug`, `InvalidSha`, `InvalidProviderName`, `InvalidBucketId`, `InvalidResetDay`, `ZeroCap`, `ShellCommandForbidden`, `InvalidTimeoutRange`, `DuplicateProviderName`, `ToneInstructionsTooLong`, `UnsupportedBackendForCommand`, `RemoteWriteRequiresCi`, `UnknownProfile` | `2` |
| `ConfigError` | `NotFound`, `Io`, `TomlParse`, `Validation(ValidationError)` | `2` |
| `StateError` | `Io`, `Lock`, `Serialize`, `Conflict`, `RepositoryMismatch { expected, actual }`, `BudgetExceeded { bytes, max_bytes }`, `UnsupportedSchemaVersion(u32)`, `GitHub(GitHubError)` | `1` (or `5` if auth) |
| `GitHubError` | `Unauthorized`, `Forbidden { hint }`, `NotFound`, `RateLimited { reset_at }`, `HttpStatus`, `Transport`, `CrossHostRedirect` | `5` (auth), `1` (other) |
| `SyncError` *(M3)* | `OverwriteRefused { path }`, `SymlinkRefused { path }`, `DriftDetected { paths }`, `Io`, `Render`, `Lockfile` | `3` (overwrite/symlink), `4` (drift), `1` (other) |
| `EngineError` | `Config`, `State`, `GitHub`, `AllExhausted`, `AllProvidersFailed`, `AuthFailed` | `6` (`AllExhausted` in `run` or `--fail-on-exhausted`), `7` (`AllProvidersFailed`), `5` (`AuthFailed`), else delegated |

## 7. Executable Intent & Conventions

* **Compiler-enforced:** `RepoSlug`/`CommitSha`/`PrNumber`/`ProviderName`/`BucketId`/`ResetDay`/`NonZeroU32` newtypes; `#[serde(tag = "kind")]` + `#[serde(deny_unknown_fields)]` (no `#[serde(flatten)]`); `#![forbid(unsafe_code)]` (via `rustix` for `killpg`); `serde-saphyr` `serialize`-only in M3; TOML-only input; `LocalAdapter` vs `PrAdapter` separation (M1A has no `reqwest` dep).
* **Lint-enforced:** `clippy::disallowed_types` forbids `HashMap`/`HashSet` in `state` and `compiler`; `serde_json` without `preserve_order`.
* **Convention & test-enforced:** `PrAdapter::probe()` performs no blocking I/O and holds no state store (synchronous signature + code review + unit tests); secrets never leak into `Debug`, `tracing`, `--json`, or `PrState`; property tests enforce the 3 state-machine invariants ([06 §5](06-roadmap-and-verification.md#5-release-blocking-scenarios--property-invariants)).
