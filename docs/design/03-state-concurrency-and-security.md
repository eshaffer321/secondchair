# 03 — State, Concurrency, Quota Math & Security

Local CLI state and remote PR routing state are **completely separate schemas and stores** so M1A stays minimal and local quota buckets stay decoupled from repository provider names.

## 1. Command & Backend Compatibility Matrix

**GitHub Actions is the exclusive writer of remote routing state** (`SECONDCHAIR_STATE`). Local `--repo` mutations are rejected with exit `2` and a hint to invoke `gh workflow run secondchair.yml -f mode=...` instead.

| Command | Outside CI (`!GITHUB_ACTIONS`) | Inside CI (`GITHUB_ACTIONS=true`) |
| :--- | :--- | :--- |
| `run` | `FileLocalStore` (read/write). `--state-backend github_actions_var` rejected (exit `2`). | Rejected (subprocesses are local-only in v1; exit `2`). |
| `status` (no `--repo`) | `FileLocalStore` (read-only). | `FileLocalStore` (read-only). |
| `status --repo <r>` | `GithubActionsVarStore` (**read-only** `GET`). `--state-backend file` rejected (exit `2`). | `GithubActionsVarStore` (read-only). |
| `reset` (no `--repo`) | `FileLocalStore` (read/write). | `FileLocalStore` (read/write). |
| `dispatch --repo <r>` | `--dry-run` only (read-only); otherwise `RemoteWriteRequiresCi` (exit `2`). | `GithubActionsVarStore` (read/write). |
| `reconcile --repo <r>` | `--dry-run` only (read-only); otherwise `RemoteWriteRequiresCi` (exit `2`). | `GithubActionsVarStore` (read/write). |
| `reset --repo <r>` | `RemoteWriteRequiresCi` (exit `2`, run via `workflow_dispatch`). | `GithubActionsVarStore` (read/write). |
| `init` / `sync` | Repository files only (no state store required). | Repository files only (no state store required). |
| `doctor` (no `--repo`) | `FileLocalStore` (**read-only**) + repo checks. `--state-backend github_actions_var` rejected (exit `2`). | `FileLocalStore` (**read-only**) + repo checks. |
| `doctor --repo <r>` | `FileLocalStore` + `GithubActionsVarStore` (**read-only** `GET`) + repo checks. `--state-backend file` rejected (exit `2`). | `FileLocalStore` + `GithubActionsVarStore` (**read-only** `GET`) + repo checks. |

## 2. Local State (`src/local/state.rs` — M1A)

* **Path:** `$XDG_STATE_HOME/secondchair/local-state.json` (fallback `~/.local/state/secondchair/local-state.json`; Windows best-effort `%LOCALAPPDATA%\secondchair\local-state.json`; overridable via user config `state_file` or `--state-file`). Parent dir `0700`, file `0600` on Unix.
* **Keyed by stable `BucketId`:** Decoupled from repository provider names so renaming a provider cannot bypass caps and two unrelated commands never collide.
* **Mandatory locking (off Tokio worker threads):** Sidecar `<path>.lock` (`0600`) locked via Rust 1.89 `std::fs::File::lock` inside **`tokio::task::spawn_blocking`**. Atomic temp-file + `sync_all()` + `persist()` on save.
* **Unique reservation IDs:** `active_reservations: BTreeMap<String, LocalReservation>` where `LocalReservation { id, bucket, created_at, credits, window_start, pid: Option<u32> }` (`id` = monotonic counter + PID + timestamp). Held across three steps so two terminals never block for 15 minutes during a review:
  1. `spawn_blocking` lock → load → prune expired/orphan reservations (orphan = `now - created_at > max_timeout * 2`, or on Unix same-host `pid` is confirmed dead via `kill(pid, 0) == ESRCH` → settle conservatively by keeping debit and removing reservation) → pick ready profile → insert `LocalReservation` & debit `dispatch_timestamps`/`monthly_count` → save → unlock.
  2. Execute subprocess unlocked.
  3. `spawn_blocking` lock → load → look up `reservation.id` (no-op if already settled by `reset` or orphan sweep) → settle (`Completed { reused: false, review_skipped: false }` or `GateFailed` keeps debit; `reused` / `review_skipped` / `RateLimited` / `FailedTransient` / `FailedConfig` releases debit via `reservation.id` and same-window refund; `RateLimited` sets cooldown) → save → unlock.

## 3. Remote PR State (`src/pr/state.rs` — M1B)

Stored as **compact single-line JSON** in a single repository GitHub Actions variable (default `SECONDCHAIR_STATE`), read/written **strictly via REST API** (`GithubActionsVarStore`).

> **Security invariant:** Actions variables are **plaintext**. `PrState` must **never** store tokens, PR bodies, diffs, comment bodies, or trust anchors (`trusted_marker_authors` stays in `.secondchair.toml`). Stored `reason` strings are static/vendor-enum phrases truncated to 160 ASCII-printable chars.

```json
{
  "schema_version": 1,
  "repository_id": 123456789,
  "revision": 42,
  "updated_at": "2026-12-17T16:24:47Z",
  "providers": {
    "coderabbit": {
      "cooldown_until": null,
      "cooldown_kind": null,
      "cooldown_reason": null,
      "exhausted_until": null,
      "exhausted_reason": null,
      "consecutive_timeouts": 0,
      "cleared_before_attempt": {},
      "dispatch_timestamps": ["2026-12-17T15:50:12Z", "2026-12-17T16:24:47Z"],
      "monthly_window_start": null,
      "monthly_count": 0,
      "last_dispatched_at": "2026-12-17T16:24:47Z",
      "last_succeeded_at": "2026-12-17T15:51:30Z"
    },
    "greptile": {
      "cooldown_until": null,
      "cooldown_kind": null,
      "cooldown_reason": null,
      "exhausted_until": null,
      "exhausted_reason": null,
      "consecutive_timeouts": 0,
      "cleared_before_attempt": {},
      "dispatch_timestamps": [],
      "monthly_window_start": "2026-12-01T00:00:00Z",
      "monthly_count": 12,
      "last_dispatched_at": null,
      "last_succeeded_at": null
    }
  },
  "pending_dispatches": {
    "128": {
      "attempt_id": "pr128-01234567-a1",
      "pr_number": 128,
      "sha": "0123456789abcdef0123456789abcdef01234567",
      "provider": "coderabbit",
      "provider_kind": "coderabbit",
      "trigger_mode": "comment",
      "attempt": 1,
      "status": "pending",
      "pr_author": "octocat",
      "dispatched_at": "2026-12-17T16:24:47Z",
      "first_in_progress_at": null,
      "trigger_comment_id": 2551009912,
      "charged_credits": 0,
      "reservation_settled": false
    }
  },
  "attempt_ledger": [
    {
      "pr_number": 128,
      "sha": "0123456789abcdef0123456789abcdef01234567",
      "last_attempt": 1,
      "attempted_providers": ["coderabbit"],
      "completed_provider": null,
      "exhausted_notified": false,
      "updated_at": "2026-12-17T16:24:47Z"
    }
  ]
}
```

### Rust Types (`src/pr/state.rs`)

```rust
pub struct PrState {
    pub schema_version: u32,
    pub repository_id: u64, // verified against pr.repo_id when revision > 0
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
    pub providers: BTreeMap<ProviderName, PrProviderState>,
    pub pending_dispatches: BTreeMap<PrNumber, PendingReceipt>,
    pub attempt_ledger: Vec<AttemptLedgerEntry>,
}

pub struct AuthorCooldown {
    pub cooldown_until: DateTime<Utc>, // strictly CooldownKind::RateLimit
    pub reason: String,
}

pub struct PrProviderState {
    pub cooldown_until: Option<DateTime<Utc>>,
    pub cooldown_kind: Option<CooldownKind>,
    pub cooldown_reason: Option<String>,
    pub exhausted_until: Option<DateTime<Utc>>,
    pub exhausted_reason: Option<String>,
    /// Per-author RATE-LIMIT cooldowns only (keyed by lowercased PR author login).
    /// Provider availability (`consecutive_timeouts` / `Timeout` cooldown) is always provider-wide.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub author_cooldowns: BTreeMap<String, AuthorCooldown>,
    pub consecutive_timeouts: u32,
    /// Per-provider scoped reset watermark: maps `"<pr>:<sha>"` -> highest cleared attempt number.
    /// Set ONLY by `reset --clear-pending` for the cleared provider(s); never affects other providers.
    #[serde(default)]
    pub cleared_before_attempt: BTreeMap<String, u32>,
    pub dispatch_timestamps: Vec<DateTime<Utc>>, // provider-wide in v0.1
    pub monthly_window_start: Option<DateTime<Utc>>, // None when monthly_cap is unset
    pub monthly_count: u32,
    pub last_dispatched_at: Option<DateTime<Utc>>,
    pub last_succeeded_at: Option<DateTime<Utc>>,
}

pub struct PendingReceipt {
    pub attempt_id: String,            // "pr<n>-<sha8>-a<attempt>"
    pub pr_number: PrNumber,
    pub sha: CommitSha,
    pub provider: ProviderName,
    pub provider_kind: ProviderKind,   // prevents probing a different vendor after name reuse
    pub trigger_mode: TriggerMode,
    pub attempt: u32,
    pub status: AttemptStatus,         // Submitting | Pending | Unconfirmed
    pub pr_author: String,             // lowercased
    pub dispatched_at: DateTime<Utc>,  // pre-POST t0; overridden by comment.created_at when accepted
    pub first_in_progress_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trigger_comment_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_check_run_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_status_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_review_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_review_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charged_window_start: Option<DateTime<Utc>>,
    #[serde(default)]
    pub charged_credits: u32,
    #[serde(default)]
    pub reservation_settled: bool,     // guarantees no charge is ever refunded twice
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LedgerTerminalState {
    /// Terminal no-op for this SHA (blocks all subsequent dispatches for `(pr_number, sha)`).
    NoOp,
    /// Outcome could not be determined (blocks automatic dispatch; manual retry clears it).
    Uncertain,
}

pub struct AttemptLedgerEntry {
    pub pr_number: PrNumber,
    pub sha: CommitSha,
    pub last_attempt: u32,             // independent monotonic counter (never derived from vec len)
    pub attempted_providers: Vec<ProviderName>,
    pub completed_provider: Option<ProviderName>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_state: Option<LedgerTerminalState>,
    pub exhausted_notified: bool,
    pub updated_at: DateTime<Utc>,
}
```

### `GithubActionsVarStore` Endpoints
* Uses `github_write` (`SECONDCHAIR_GITHUB_TOKEN`).
* `load()`: `GET /repos/{owner}/{repo}/actions/variables/{name}`. `404` → empty state (`revision = 0`).
* `save()`: tracks existence via internal `AtomicBool`. Missing → `POST /actions/variables` (`201`; `409`/`422` → `StateError::Conflict`, never falls through to `PATCH`). Existing → `PATCH /actions/variables/{name}` (`204`; `404` → retry once with `POST`).
* `vars.<VARIABLE_NAME>` is **never** read by `GithubActionsVarStore`; it is used strictly as a billing skip-gate in the starter workflow's `schedule` and `issue_comment` `edited` `if:` expressions.

## 4. `48 KB` Size Budget & 4-Step Compaction (`src/pr/compact.rs`)

GitHub Actions limits each variable to **48 KB** (and **256 KB** combined per workflow run). Default `max_bytes = 44_000` (ceiling `48_000`), plus `reserve_headroom_bytes = 2_048` checked before saving a `Submitting` receipt so subsequent settlement writes cannot overflow.

### Realistic Compact JSON Byte-Cost Estimate (verified against measured sample sizes)

| Component | Measured / Realistic Compact Size | Small Repo (10 PRs) | Busy Repo (100 PRs) |
| :--- | :--- | ---: | ---: |
| Envelope (`schema_version`, `repository_id`, etc.) | ~140 B | 140 B | 140 B |
| 1 `PrProviderState` (fixed fields, no timestamps/authors) | ~290 B | 1,160 B (4) | 1,740 B (6) |
| 1 timestamp in `dispatch_timestamps` (whole-second UTC) | 23 B | 460 B (20) | 11,500 B (500) |
| 1 `PendingReceipt` (measured sample: 377 B) | ~380 B | 760 B (2) | 7,600 B (20) |
| 1 `AttemptLedgerEntry` (209 B 1 prov; ~225 B 2 prov) | ~225 B | 2,250 B (10) | 22,500 B (100) |
| **Total (before compaction)** | — | **~4.8 KB** | **~43.5 KB** *(compacts near `44 KB`)* |

### Deterministic 4-Step Compaction Ladder
**Compaction never deletes `pending_dispatches`** (no time-based zombie eviction — only `reconcile` owns pending lifecycle transitions, so an unrelated PR dispatch can never delete another PR's recoverable receipt).

1. **Routine prune (always):** Prune `dispatch_timestamps <= now - 7d`; clear expired `cooldown_until`, `exhausted_until`, `author_cooldowns`; prune `cleared_before_attempt` entries whose `"<pr>:<sha>"` is no longer in `attempt_ledger`; advance `monthly_window_start` if `monthly_cap.is_some()` (keep `None`/`0` if uncapped); drop orphan `providers[name]` not in config **only** when it has no active breakers/`author_cooldowns`, no active `pending_dispatches`, empty `dispatch_timestamps`, empty `cleared_before_attempt`, and no unexpired non-zero `monthly_count` (`monthly_window_start` within 31 days).
2. **Trim unenforced `> 1h` timestamps FIRST (only if `compact_len > limit`):** Trim oldest `dispatch_timestamps > 1h` **only** for providers with `rolling_7d_cap == None`. For providers with `rolling_7d_cap == Some(cap)`, preserve each active unsettled pending receipt's matching timestamp plus at least the `cap` newest non-pending (consumed) timestamps within 7 days (and all `<= 1h`). *(Trimming disposable timestamps before ledger entries preserves completed-SHA deduplication longer, and keeping unsettled pending timestamps outside the `cap` count prevents a subsequent refund from undercounting consumed quota.)*
3. **Ledger TTL & size cap:** Drop `attempt_ledger` entries with `updated_at < now - ledger_ttl_days` (unless referenced by active `pending_dispatches`, and prune their stale `cleared_before_attempt` watermarks). While `attempt_ledger.len() > max_ledger_entries` or `compact_len > limit`, drop oldest unreferenced entries (also protecting non-expired entries that back any provider's `cleared_before_attempt` watermark, and dropping older SHAs for a PR before its newest completed entry to preserve derived stickiness). *(Deduplication horizon is explicitly bounded by `ledger_ttl_days` and compaction pressure.)*
4. **Hard fail:** If still `> limit`, return `StateError::BudgetExceeded` without writing corrupt state.

*(Here `limit = max_bytes - reserve_headroom_bytes` when saving a new `Submitting` receipt, and `max_bytes` otherwise.)*

## 5. Quota Window Math (`src/quota.rs`, UTC-Only, Checked Arithmetic)

* **Rolling windows (`hourly_cap`, `rolling_7d_cap: NonZeroU32`):**
  * `count = timestamps.iter().filter(|&&ts| ts > now - window).count()` (truncate stored timestamps to whole seconds for compact 23-byte size).
  * Because `cap: NonZeroU32`, `cap >= 1` is guaranteed (no `window[len - 0]` panic). When `count >= cap`, `ts_k = sorted[len - cap]`, ready at `ts_k.checked_add_signed(window)`.
* **Monthly billing window (`monthly_cap`, `reset_day: ResetDay(1..=28)`):**
  * `monthly_window_bounds(now, reset_day)` returns `[start, end)` at `00:00:00Z`.
  * Applied **only** when `monthly_cap.is_some()`. Per-repository in v0.1 (multi-repo orgs budget their share per repo).
  * Pre-dispatch check uses **`checked_add`**: `monthly_count.checked_add(credits).map_or(true, |sum| sum > cap)`.
  * **Settlement & refund:** Each reservation is debited once before submission (`reservation_settled = false`). On `Succeeded { billable_credits: Some(actual) }`, adjust `monthly_count = monthly_count.saturating_sub(charged).saturating_add(actual)` iff `monthly_window_start == charged_window_start` and `!reservation_settled`, then set `reservation_settled = true`. On refund, subtract `charged_credits` iff same window and `!reservation_settled`, then set `reservation_settled = true`.
* **Provider availability vs. quota ownership (`H3`):**
  * `consecutive_timeouts` and `CooldownKind::Timeout` are **always provider-wide** (Alice's timeout and Bob's timeout both reflect vendor availability, not Alice's personal quota).
  * `author_cooldowns` holds **only** `CooldownKind::RateLimit` when `breaker_scope == ProviderAuthor`.
  * `hourly_cap` / `rolling_7d_cap` remain provider-wide in v0.1.

## 6. Threat Model & Mitigations

| Threat | Mitigation |
| :--- | :--- |
| **Untrusted repo executing local code (`C4`)** | `.secondchair.toml` **cannot** define `argv`, executables, `env_passthrough`, `api_key_env`, or local `state_file`. All local profiles live exclusively in user-scoped `~/.config/secondchair/config.toml`. |
| **Claude `-p` modifying files or running hooks** | Default profile pipes `git diff` on stdin with `--tools ""` (disables entire toolset), `--settings '{"disableAllHooks": true}'`, and `--strict-mcp-config`. |
| **Local subprocess env leakage & shell injection** | `Command::new(&argv[0]).env_clear()` + explicit allowlist (`PATH`, `HOME`, `USER`, `LANG`, `LC_*`, `TERM`, `TMPDIR`, `XDG_*`, `env_passthrough`, own `api_key_env`). Shell denylist guards against accidental misuse. Discrete `{pr}`/`{repo}`/`{head_sha}`/`{base}` substitution only. |
| **Same-repo contributor modifying workflow (`M12`)** | Under `pull_request`, a user with write access to the repo can edit `.github/workflows/secondchair.yml` on their branch. The default same-repo workflow therefore assumes **trusted repository writers**; untrusted internal writers require protected branches/workflows or environment-scoped secrets with required reviewers. |
| **Fork PRs & `pull_request_target`** | Default workflow uses `pull_request` (same-repo + non-Dependabot guard). Opt-in `pull_request_target` never checks out PR head (sparse-checks out `.secondchair.toml` with `sparse-checkout-cone-mode: false` from default branch; Dec 2, 2026 blocked by default on public repos without an Actions event policy). |
| **Expression injection** | Zero `${{ ... }}` inside any `run:` block; pass only numeric IDs/SHAs/slugs via `env:` and validate in Rust. |
| **Bot-echo prompt injection** | Rate-limit matching uses anchored vendor templates on check-run `name`/`output_title` and comment first non-empty line only (never `output_summary` or full body). Duration parser clamped to **24 h**. |
| **Marker & bot spoofing** | Markers require authenticated PAT login (`GET /user`, `user.type == "User"`) or `routing.trusted_marker_authors` (required for GitHub App tokens since `GET /user` returns `403`). `probe()` checks exact `user.type == "Bot"`, `login`, `app.slug`, `check_name`, or status `creator`. |
| **`Variables: write` blast radius** | `SECONDCHAIR_GITHUB_TOKEN` can overwrite *any* repo Actions variable (including deploy variables). Scope to the single repo; never put secrets or security gates in Actions variables; prefer a GitHub App token once M0.1 confirms bot `@mention` acceptance. |
| **Cross-host token leak / path traversal / YAML** | Cross-host redirects disabled; all `Link` URLs checked for matching `(scheme, host, port)`; `RepoSlug` rejects `.`/`..`; TOML-only input (no YAML parser in v1). |
| **Cargo config hijacking in `action.yml` fallback** | Prebuilt step binds `ACTION_PATH` from `github.action_path` (`action.yml:63`). Source fallback sets `working-directory: ${{ github.action_path }}`, stages only `Cargo.toml`, `Cargo.lock`, and `src/` (rejecting symlinks) under `$RUNNER_TEMP` when `github.action_path` resolves inside `$GITHUB_WORKSPACE`, redirects relative or in-workspace `CARGO_HOME` to `$RUNNER_TEMP/secondchair-cargo-home`, and unsets caller `CARGO_BUILD_*`/`CARGO_ENCODED_RUSTFLAGS`/`RUSTC*`/`RUSTFLAGS` overrides (`action.yml:425-480`). |
| **Supply-chain tampering** | GitHub immutable releases + `gh attestation verify` (bound to repo, workflow, source digest) — fail closed if `gh` is missing unless explicitly opted into two-stage `SHA256SUMS` or source fallback. |
