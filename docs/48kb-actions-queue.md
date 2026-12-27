# Using a 48 KB GitHub Actions Variable as Single-Writer Routing State in Rust

`secondchair` (`v0.2.1`, Rust Edition 2024, MSRV `1.89`) routes pull-request reviews across AI vendors from inside GitHub Actions using one rulebook (`.secondchair.toml`, compiled via `secondchair sync` with `.secondchair/sync.lock`), deterministic failover, and per-SHA idempotency. It coordinates `coderabbit`, `greptile`, and provisional `cubic`/`sourcery` adapters without hosting Postgres, Redis, or a webhook server: every receipt, cooldown, monthly counter, rolling timestamp, and per-`(pr, sha)` ledger entry lives in a single GitHub Actions repository variable named `SECONDCHAIR_STATE`.

GitHub Actions variables are 48,000-byte plaintext strings with no `If-Match`/ETag compare-and-swap. Treating one as single-writer routing state works only if you enforce an exclusive CI writer, persist intent before every external trigger, compact deterministically without deleting in-flight receipts, and stay inside strict throughput and trust boundaries.

---

## 1. Five Constraints of GitHub Actions Variables

GitHub Actions variables were designed for build flags, not routing state. Building on them means designing around five hard constraints verified against the live API (`X-GitHub-Api-Version: 2026-03-10`):

1. **48,000 bytes per variable, 256 KB per run.** A single variable caps out at decimal 48,000 bytes (`MAX_MAX_BYTES = 48_000` in `src/pr/compact.rs`, not 48 KiB / 49,152 B). If combined organization and repository variables exceed 256 KB, GitHub silently omits them from the `vars` context in workflow runs. Because of that, `secondchair` reads and writes `SECONDCHAIR_STATE` strictly via REST and uses `vars.SECONDCHAIR_STATE` only as a billing skip-gate on idle `*/15` cron ticks and bot comment edits:

   ```text
   vars.SECONDCHAIR_STATE != '' && !contains(vars.SECONDCHAIR_STATE, '"pending_dispatches":{}')
   ```

   That gate relies on compact single-line JSON with zero whitespace and `pending_dispatches` never being omitted (`skip_serializing_if` is not set on it). Its real failure mode is silent disablement: if combined org+repo variables cross 256 KB, `vars.SECONDCHAIR_STATE` evaluates to `''`, stopping scheduled and edit-triggered reconciliation until someone runs `workflow_dispatch`.
2. **No `If-Match` / ETag on `PATCH`.** `PATCH /repos/{owner}/{repo}/actions/variables/{name}` is last-writer-wins. A `GET`-then-`PATCH` revision check in application code still loses updates if two processes overlap.
3. **One token cannot do both jobs (ADR-003).** The built-in `GITHUB_TOKEN` gets `403` when writing Actions variables. A fine-grained PAT can write Actions variables and post comments, **but fine-grained PATs cannot call the Checks API** (`GET /commits/{ref}/check-runs`). `secondchair` splits authentication into two tokens: `GITHUB_TOKEN` handles every read (`contents: read`, `checks: read`, `statuses: read`, `pull-requests: read`, `issues: read`), and `SECONDCHAIR_GITHUB_TOKEN` handles only state writes and `@mention` comments (`Variables: read and write`, `Issues: read and write`, and `Pull requests: read and write`; see live PR `#15` below for why `Issues: write` alone returned `403`).
4. **Job-level FIFO serialization in YAML, not in storage.** Because `PATCH` lacks CAS, the generated `.github/workflows/secondchair.yml` puts every routed event (`pull_request`, `issue_comment`, `pull_request_review`, `check_run`, `schedule`, and `workflow_dispatch`) behind one job-level `jobs.route.concurrency` FIFO queue (`queue: max`, invalid when combined with `cancel-in-progress: true`):

   ```yaml
   concurrency:
     group: secondchair-state-${{ github.repository }}
     cancel-in-progress: false
     queue: max
   ```

   The repository design docs record `queue: max` as a 100-job FIFO queue without specifying GitHub's behavior when job 101 arrives. Treat reaching that cap as an unsupported regime.
5. **Plaintext storage.** Actions variables are visible to repository admins and readable inside workflows. `PrState` must never contain secrets, tokens, diffs, PR bodies, comment text, or raw HTTP responses. Every persisted `reason` field is mapped through static/vendor-enum allowlists (for example, `CREDITS_EXHAUSTED`, `OPEN_SOURCE_LINE_LIMIT_EXCEEDED`, `review_rate_limited`, `timeout_breaker`) and bounded to `MAX_STORED_REASON_LEN = 160` ASCII-printable bytes. Author logins are lowercased ASCII graphic strings capped at `MAX_AUTHOR_LEN = 128`, and `remote_review_id` is capped at `MAX_REMOTE_REVIEW_ID_LEN = 160`.

One more platform shift shapes the workflow default (per [GitHub Changelog / `docs/design/05-adrs-and-open-questions.md` §3](design/05-adrs-and-open-questions.md#3-live-verification-ledger), verified 2026-12-17): `pull_request_target` always executes from the default branch (effective Dec 8, 2025) and is blocked by default on public repos (effective Dec 2, 2026), and Node 20 has been removed from hosted runners. `secondchair init` (`src/cli/init.rs`) defaults to `pull_request` with `actions/checkout@v6` (Node 24), pinned to the default branch with `sparse-checkout: .secondchair.toml` and `persist-credentials: false`. (This repo's own dogfood `.github/workflows/secondchair.yml` pins `actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6.1.0` and `eshaffer321/secondchair@4cf83037702ef966c6129adff1983fc7b3cab091 # v0.2.1`.)

---

## 2. Exclusive CI Writer and Durable `Submitting` Intent

With no compare-and-swap at the storage layer, correctness requires one writer. Under **ADR-005**, GitHub Actions (`GITHUB_ACTIONS=true`) is the sole writer of `SECONDCHAIR_STATE`. Every mutating remote CLI command (`dispatch`, `reconcile`, `reset --repo`) passes through `require_ci_for_remote_write` in `src/pr/github_var.rs`. Running any of them from a laptop without `--dry-run` fails immediately with `ValidationError::RemoteWriteRequiresCi` (exit code `2`) and prints the exact `gh workflow run secondchair.yml -R <repo> -f mode=...` command instead. Read-only inspection (`status --repo`, `dispatch --dry-run`, `reconcile --dry-run`) works anywhere.

Local CLI reviews (`secondchair run`) do not touch `SECONDCHAIR_STATE` at all. Under **ADR-007**, they use a separate user-scoped `LocalState` file guarded by `std::fs::File::lock` inside `tokio::task::spawn_blocking`.

### `GithubActionsVarStore`: Fail-Closed Creates and Asymmetric Retries

Inside `src/pr/github_var.rs`, `GithubActionsVarStore` talks strictly to the REST API. `new()` / `with_clock()` validates the variable name upfront, and an `AtomicBool` (`Ordering::Acquire` / `Ordering::Release`) provides interior mutability across repeated `save(&self)` calls inside one process (`load()` -> `save(Submitting)` -> `save(Pending)`). It is not a cross-process lock.

- On `load()`, `200 OK` sets `exists = true` and deserializes through `PrState::from_json_str`; `404 Not Found` sets `exists = false` and returns `PrState::empty(now)`.
- On `save()`, it runs `state.validate()?` and checks `MAX_MAX_BYTES` (`48_000`) *before* sending a single HTTP request:

```rust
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
            Ok(()) => Ok(()),
            Err(GitHubError::NotFound) => {
                self.exists.store(false, Ordering::Release);
                self.create(&payload).await
            }
            Err(err) => Err(StateError::GitHub(err)),
        }
    } else {
        self.create(&payload).await
    }
}
```

Because `exists` initializes to `false`, calling `save()` without a prior `load()` (or racing with an external variable creation) sends `POST /actions/variables` instead of blindly clobbering existing state with `PATCH`. A `409` or `422` maps straight to `StateError::Conflict` without falling through to `PATCH`. That mapping is slightly coarse: a genuine validation `422` would also report `Conflict`, though `new()` already validates the variable name and `save()` pre-checks `payload.len() > MAX_MAX_BYTES`. If a variable was deleted externally between `load()` and `save()`, `PATCH` receives `404` and retries `POST` exactly once. During `dispatch` and reconciliation of pending receipts (and inside pure state transitions where `revision > 0`), `verify_repository_id` rejects state copied from another repository (`src/pr/dispatch.rs`, `src/pr/reconcile.rs`, `src/pr/transitions.rs`). Raw `store.load()` calls used by `status --repo` and `reset --repo` do not perform that check.

HTTP retries in `src/github/client.rs` are asymmetric by design:

- `PATCH /actions/variables/{name}` uses `RetryMode::Patch5xxOnly`, retrying `500|502|503|504` up to `MAX_RETRIES = 2` (`250ms` and `750ms` backoffs). That is safe only under the exclusive CI writer.
- `POST /actions/variables` uses `RetryMode::Never` (no automatic retry on `5xx`, timeout, or rate limit).
- In `src/pr/reconcile.rs`, `is_fatal_batch_error` immediately aborts `reconcile_all_pending` and `reconcile_sha` on auth errors, `StateError::RepositoryMismatch`, `StateError::Conflict`, or `StateError::GitHub(_)`. Because writes overwrite the entire variable with no CAS header, continuing after an ambiguous `PATCH` (applied server-side before timeout) could resurrect the prior PR's stale receipt.

### Why Saving State After `POST` Loses Reviews

Neither GitHub nor any review vendor participates in a distributed transaction with your Actions variable. If you call `POST /v1/code-reviews` (or post `@coderabbitai review`) first and write your receipt afterward, a runner OOM, network drop, or `StateError::BudgetExceeded` right after the `POST` leaves zero durable record. On the next run, the router sees no pending receipt, cascades to the second vendor, and double-triggers reviews (or silently orphans the first review and never reconciles it).

Under **ADR-004**, `dispatch_loaded` in `src/pr/dispatch.rs` splits every trigger into two writes separated by the external call:

1. **Pre-flight and `begin_submit`:** All mutations live in pure functions in `src/pr/transitions.rs` (zero I/O, zero clock reads, zero env reads). `begin_submit` allocates an independent monotonic `last_attempt` counter (never derived from `attempted_providers.len()`), sets `repository_id` if `revision == 0`, debits monthly credits only when `policy.limits.monthly_cap` is `Some(cap)` (otherwise `charged_credits = 0`), appends a `dispatch_timestamps` entry, records the attempt in `attempt_ledger`, and inserts a `PendingReceipt` with `attempt_id` (`"pr<n>-<sha8>-a<attempt>"`), `status: AttemptStatus::Submitting`, and `reservation_settled: false`. It compacts under `CompactionMode::ReserveSubmitting` (`44_000 - 2_048 = 41_952` bytes). If it hits `BudgetExceeded`, it returns `Err` and `adapter.trigger()` is never called.
2. **Persist intent before trigger:**

   ```rust
   let submitting_state = begin
       .next_state
       .expect("non-dry-run Submitting always yields next_state");
   // Persist durable Submitting intent BEFORE calling `adapter.trigger()`.
   store.save(&submitting_state).await?;
   *state = submitting_state;
   // ... (pending_exhausted_notified_save, carryover, superseded, tried_this_call, and dispatch_ctx omitted)
   let trigger_result = adapter.trigger(&dispatch_ctx, rt).await;

   let after_tctx =
       config.transition_context(&configured_limits, clock.now(), false);
   let target = receipt.target();
   let applied = apply_trigger_result(
       state,
       pr_number,
       target,
       &trigger_result,
       policy,
       &after_tctx,
   )?;
   // If saving fails after trigger(), return Err without cascading so
   // the durable Submitting receipt remains on disk for `reconcile`.
   if let Some(next) = applied.next_state {
       store.save(&next).await?;
       *state = next;
   }
   ```

3. **Settle by `ReceiptTarget`:** `apply_trigger_result` refuses to touch a receipt unless `existing.status == AttemptStatus::Submitting` and `existing.target() == target` (`attempt_id`, `sha`, `provider`), turning stale replays into `TriggerTransition::NoOpStaleReceipt`. From there:
   - `TriggerResult::Accepted` transitions `Submitting` -> `Pending`, stores `trigger_comment_id` or `remote_review_id`, and, when `dispatched_at_override` is `Some(...)` and `!reservation_settled`, realigns `dispatched_at` and one matching entry in `dispatch_timestamps` (for comment adapters, GitHub's `comment.created_at`).
   - `TriggerResult::Ambiguous` transitions `Submitting` -> `Unconfirmed` and **stops**. No cascade.
   - `TriggerResult::Rejected(disposition)` removes the receipt and calls `settle_disposition`, which handles three distinct accounting paths:
     - `AttemptDisposition::Succeeded { billable_credits: Some(actual), .. }` calls `settle_monthly_credits`, adjusting `monthly_count` from `charged_credits` to `actual` (up or down, iff same billing window and `!reservation_settled`) and keeping the dispatch timestamp.
     - `AttemptDisposition::Succeeded { billable_credits: None, .. }` and `Uncertain` leave the reservation as-is.
     - `NoOp`, `Ineligible`, `TransientFailure`, `ConfigError`, and `QuotaDenied` call `release_reservation` once (gated by `reservation_settled` and same billing window).
     Definite provider-local failures (`QuotaDenied`, `Ineligible`, `TransientFailure`, `ConfigError`) cascade; `NoOp`, `Uncertain`, and `Succeeded` halt automatic cascading.
4. **Crash recovery in `reconcile`:** If the runner dies after step 2, or if step 3's `store.save()` fails, the `Submitting` receipt remains in `SECONDCHAIR_STATE`. For `Submitting`/`Unconfirmed` comment receipts (when `comment_marker_idempotency` is enabled), `src/pr/reconcile.rs` passes `since: None` (backward `rel="last"` walk) so runner-vs-GitHub clock skew cannot hide the trigger marker. When `ReconcileEvent::TrustedMarkerFound` matches, `reconcile_unconfirmed` immediately re-probes against the clock-aligned receipt in the same run so fast rate limits or completions settle in one cycle; `adapter.probe` also runs when no marker is found.
   Timeouts split by state: `provider_timeout` (`300` s default) applies to `Submitting`/`Unconfirmed` receipts and to `Pending` receipts while `Waiting` with no `first_in_progress_at`; once `InProgress`, `hard_timeout_seconds` (`900` s default) applies. Only `Submitting`/`Unconfirmed` timeouts (row 12, `unconfirmed_submission_timeout`, removed without flipping `reservation_settled` because removal itself prevents future refunds) and `Pending` `incomplete_evidence_hard_timeout` (row 21) record `LedgerTerminalState::Uncertain`: debit kept conservatively, no breaker tripped, and no auto-cascade. Complete-evidence `Pending` timeouts (row 22) increment `consecutive_timeouts` and cascade.

For manual recovery, `secondchair reset --repo` is CI-only (`gh workflow run secondchair.yml -R <repo> -f mode=reset -f provider=<name> -f clear_pending=true` under ADR-005), has no `--dry-run`, retains debits conservatively, updates `cleared_before_attempt["<pr>:<sha>"] = max(existing, attempt)` monotonically, and protects the backing ledger entry during that save via `compact_pr_state_preserving` until `ledger_ttl_days` elapses. Orphan-marker adoption ignores any marker at or below that watermark, so clearing a wedged provider never re-adopts a cleared marker and never touches another provider's in-flight PR.

---

## 3. The 4-Step Deterministic Compaction Ladder

Time-based zombie sweeping can drop active receipts when storage tightens. `secondchair` uses a 4-step compaction ladder that trims disposable timestamps first, then unreferenced ledger history, and never deletes entries from `pending_dispatches`.

`src/pr/compact.rs` defines the defaults:

| Constant | Value | Purpose |
| :--- | ---: | :--- |
| `DEFAULT_MAX_BYTES` | `44_000` | Soft cap (`Standard` mode) |
| `DEFAULT_RESERVE_HEADROOM_BYTES` | `2_048` | Reserve subtracted on `Submitting` writes (`41_952` B) |
| `MIN_MAX_BYTES` / `MAX_MAX_BYTES` | `8_192` / `48_000` | Validated config bounds |
| `DEFAULT_LEDGER_TTL_DAYS` | `30` | Retention horizon for unreferenced `attempt_ledger` entries |
| `DEFAULT_MAX_LEDGER_ENTRIES` | `200` | Upper bound on `attempt_ledger` entries |
| `ORPHAN_MONTHLY_RETENTION_DAYS` | `31` | Keeps non-zero monthly count for removed providers |

Every `Submitting` save uses `CompactionMode::ReserveSubmitting` (`44_000 - 2_048 = 41_952` B). Every other save (`Pending`, settlement, adoption, eviction, reset) uses `CompactionMode::Standard` (`44_000` B). That `2,048`-byte reserve (validated as `reserve_headroom_bytes < max_bytes / 4`) leaves room so a normal settlement write fits without overflowing `max_bytes`, though it is not an unconditional bound for bursts of simultaneous transitions adding 160-byte `remote_review_id`s or 128-byte `author_cooldowns`.

`compact_pr_state` clones `state` into `candidate` and swaps `*state = candidate` only after step 4 passes. If compaction fails, the caller's `PrState` is untouched (strong exception safety). The ladder runs in exact order:

1. **Routine prune (always):** Removes `dispatch_timestamps <= now - 7d`; clears expired `cooldown_until`, `exhausted_until`, and `author_cooldowns`; prunes `cleared_before_attempt` keys no longer present in `attempt_ledger`; rolls elapsed `monthly_window_start` forward (or clears stale monthly fields if `monthly_cap` was removed); and drops idle orphan providers (retaining any with active breakers, pending receipts, timestamps, watermarks, or unexpired non-zero monthly counts within 31 days).
2. **Trim `> 1h` timestamps (only if `compact_len > limit`):** Removes oldest `> 1h` timestamps first from providers with `rolling_7d_cap == None`. Only if still over budget does it trim redundant `> 1h` timestamps from capped providers, while protecting every timestamp inside the rolling 1-hour window, one matching timestamp per unsettled pending receipt (so a later refund cannot undercount quota), and the `cap` newest non-pending timestamps inside 7 days. Byte accounting inside the loop uses an incremental delta estimate (`json_len + usize::from(*rem > 1)`). If trimming empties an orphan provider's last timestamp, it re-runs `drop_idle_orphan_providers` immediately so compaction stays idempotent in a single pass.
3. **Ledger TTL, entry cap, and byte budget:**
   - **3a (TTL):** Drops unreferenced `attempt_ledger` entries older than `now - ledger_ttl_days` (never entries referenced by `pending_dispatches` or `protected_keys` from `reset --clear-pending`). Prunes any newly stale watermarks and re-checks orphan providers.
   - **3b (Cap and budget):** Protects non-expired ledger entries backing active `cleared_before_attempt` watermarks too, re-measures exact `to_json_bytes().len()` before entering the byte-budget loop (which tracks removals incrementally by entry and watermark JSON length), and evicts the oldest unreferenced entries globally (`updated_at` ascending). Tie-breaking uses `(truncate_seconds(updated_at), is_newest, pr_number, sha, idx)`, so `is_newest` only breaks same-second `updated_at` ties to preserve a PR's newest completed entry for sticky routing; globally, older PR A entries still evict before newer PR B entries.
4. **Hard fail:** Re-measures exact `encoded_len(&candidate)`. If still `> limit`, returns `StateError::BudgetExceeded { bytes: current_bytes, max_bytes: limit }` (exit `1`) without mutating `state`.

Deleting an entry from `pending_dispatches` under budget pressure would break crash recovery, lose the `attempt_id` and baseline IDs required to probe, trigger duplicate reviews on the next webhook, or violate `PrState::validate()`'s cross-record invariants. Failing closed preserves existing state instead of silently dropping active work.

### Measured Capacity (`M0.6`)

`m06_capacity_sanity_100_prs_20_pending_500_timestamps_20_author_cooldowns` in `tests/pr_state_transitions.rs` builds a synthetic worst case: **100** `attempt_ledger` entries, **20** `Pending` receipts, **500** `dispatch_timestamps` (50 within 1h, 450 older than 1h), **20** `author_cooldowns`, and **4** providers (`coderabbit`, `greptile`, `cubic`, `sourcery`).

The test asserts `raw_bytes` in `40_000..=48_000`, `limit == 41_952`, `report.serialized_bytes <= limit`, `pending_dispatches.len() == 20`, `trimmed_timestamps_over_1h > 0`, `attempt_ledger.len() == 100`, `dropped_ledger_budget == 0`, and byte-identical output on a second compaction pass. The exact run recorded on `2026-12-25` in `docs/design/05-adrs-and-open-questions.md` §3 produced:

- Raw serialized size: **43,562 B** (under `44,000 B` `Standard`, over `41,952 B` `ReserveSubmitting`).
- `ReserveSubmitting` compaction trimmed **70** `> 1h` timestamps and landed at **<= 41,952 B**.
- All **100** ledger entries and all **20** pending receipts survived (`0` budget-dropped).
- Headroom to GitHub's 48,000 B limit is **>= 4,000 B** against `Standard` (`48_000 - 44_000`), and **>= 6,048 B** after `ReserveSubmitting` (`48_000 - 41_952`).

Omitting `None` fields and empty maps (`skip_serializing_if = "Option::is_none"` on optional `PendingReceipt` fields and `AttemptLedgerEntry.terminal_state`, `skip_serializing_if = "BTreeMap::is_empty"` on `author_cooldowns`) keeps steady-state footprints smaller.

---

## 4. Determinism, Validation, and Property-Test Guardrails

Fixed-budget state machines break quickly when eviction order varies across runs or validation runs only on read. Four repo-wide guardrails constrain that surface:

1. **Zero `unsafe`.** `src/lib.rs` opens with `#![forbid(unsafe_code)]`, mirrored in `Cargo.toml` under `[lints.rust]`. In Rust Edition 2024 that also forces environment access through an injected `EnvLookup` trait instead of `std::env::set_var`.
2. **No hash maps anywhere in the crate.** `Cargo.toml` sets `[lints.clippy] disallowed_types = "deny"` and `clippy.toml` bans both standard hash collections:

   ```toml
   disallowed-types = [
     { path = "std::collections::HashMap", reason = "Use BTreeMap for deterministic ordering (required in state and compiler)." },
     { path = "std::collections::HashSet", reason = "Use BTreeSet for deterministic ordering (required in state and compiler)." },
   ]
   ```

   Every map and set uses `BTreeMap` / `BTreeSet` (and `serde_json` runs without `preserve_order`). That buys two concrete properties: identical states serialize byte-for-byte identically across runs (required for idempotency checks and `sync.lock` digests), and eviction over entries of different encoded lengths (for example, 209-byte vs. 225-byte ledger entries, orphan keys, or watermarks) never picks different victims across `RandomState` seeds and oscillate byte counts.

3. **Validated schema on both read and write.** `PrState` (`src/pr/state.rs`) carries `#[serde(try_from = "RawPrState")]`, while `#[serde(deny_unknown_fields)]` sits on the private `RawPrState` and the child structs (`AuthorCooldown`, `PrProviderState`, `PendingReceipt`, `AttemptLedgerEntry`):

   ```rust
   #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
   #[serde(try_from = "RawPrState")]
   pub struct PrState {
       pub schema_version: u32,
       pub repository_id: u64,
       pub revision: u64,
       pub updated_at: DateTime<Utc>,
       pub providers: BTreeMap<ProviderName, PrProviderState>,
       pub pending_dispatches: BTreeMap<PrNumber, PendingReceipt>,
       pub attempt_ledger: Vec<AttemptLedgerEntry>,
   }
   ```

   `from_json_bytes` peeks `schema_version` first so future schema versions report `StateError::UnsupportedSchemaVersion` instead of failing on unknown fields. `deserialize_unique_btree_map` rejects duplicate JSON keys in `providers`, `pending_dispatches`, `author_cooldowns`, and `cleared_before_attempt`, while `validate_pr_state_parts` rejects duplicate `(pr_number, sha)` entries in `attempt_ledger` and checks cross-record invariants (map key equals `receipt.pr_number`, `attempt_id` matches `pr<n>-<sha8>-a<attempt>`, every pending receipt has a matching non-completed, non-terminal `attempt_ledger` entry with `last_attempt >= attempt` and its provider in `attempted_providers`, and every reason string passes allowlist checks). `GithubActionsVarStore::save` runs the same `state.validate()?` before encoding.

4. **Property-based invariant tests.** `tests/pr_state_proptest.rs` runs `proptest` (`cases: 128`) over randomized command sequences including crashes (`commit_save: false`), stale replays, resets, orphan adoptions, and monthly rollovers:
   - **`prop_no_double_refund_across_arbitrary_sequences`**: Compares `state.providers[..].monthly_count` against an external debit ledger (`Active`, `Kept`, `Refunded`, `SettledActual(u32)`) after every operation, proving no debit is refunded twice across rejections, resets, stale trigger/reconcile replays, or month boundaries, and asserts JSON round-trip equality at every step.
   - **`prop_no_auto_cascade_during_uncertainty`**: Proves every active `Submitting` or `Unconfirmed` receipt yields `AlreadyPending` for all providers, and persisted `Uncertain` / `NoOp` ledger entries block subsequent automatic dispatches (`NoOp` blocks manual retries too), with zero auto-cascades on `Ambiguous`, incomplete evidence, `Waiting`, `InProgress`, `TrustedMarkerFound`, or `Evict`. (`ReplayStaleTrigger`, `ReplayStaleReconcile`, and `AdoptOrphan` are no-ops here and are exercised in `prop_no_double_refund_across_arbitrary_sequences`.)
   - **`prop_cross_pr_isolation_under_tight_compaction_and_scoped_resets`**: Runs operations on PR `1` and resets scoped to `coderabbit` under hostile compaction budgets (`500..=6_000` B, `reserve_headroom_bytes: 512`, `max_ledger_entries: 4`). Proves PR `999`'s pending `greptile` receipt, ledger entry, and non-zero `cleared_before_attempt` watermark (`2`) are never deleted or bumped. It also calls `adopt_orphaned_marker` on a cloned `probe_state` (with PR `999`'s pending receipt removed and `attempted_providers` cleared so `AlreadyPending` / `already_attempted` cannot mask the watermark check) to verify attempt `2` stays ignored while attempt `3` adopts.
   - **`prop_dry_run_never_mutates_and_compaction_is_idempotent`**: Exercises `Submit`, `ReconcileWaiting`, `Reset`, time advances, and an injected `retired_orphan` (`0..=10` `> 1h` timestamps, `2..=100` h old), asserting `dry_run` returns `next_state = None` and compaction stays byte-identical on a second pass.

---

## 5. Live GitHub Findings and Failures

Synthetic wiremock tests verify internal contracts; live repositories exposed four GitHub and vendor behaviors that contradicted docs or initial assumptions. Entries below come from `docs/design/05-adrs-and-open-questions.md` §3 across live probes on `eshaffer321/secondchair` (PRs `#15`, `#17`, and Sourcery PR `#10`) and the `eshaffer321/itemize` canary of `v0.1.0-alpha.5` (PRs `#357` through `#375`, `2026-12-22` to `2026-12-26`, 36 ledger entries, `SECONDCHAIR_STATE` revision `142`, ~10 KB):

- **`eshaffer321/secondchair` PR `#15` (`2026-12-22`): `403` despite `X-Accepted-GitHub-Permissions`.** GitHub's `X-Accepted-GitHub-Permissions` response header listed `issues=write; pull_requests=write`. A fine-grained PAT with `Issues: write` alone returned `403`. Adding `Pull requests: write` immediately turned a request lacking `body` into `422 (missing body)`. `SECONDCHAIR_GITHUB_TOKEN` requires all three write permissions (`Variables`, `Issues`, `Pull requests`). `action.yml:13` lists all three permissions as of PR `#62`.
- **`eshaffer321/secondchair` PR `#17` (`2026-12-22`, `a6cd368`): in-place comment edit leaving the check `skipped`.** CodeRabbit documentation mentions a passing `"Review rate limited"` check run, so `src/pr/coderabbit.rs` checks title before `conclusion == success`. In live PR `#17`, CodeRabbit instead **edited** its existing placeholder comment in place (`created_at: 2026-12-22T23:04:32Z`, `updated_at: 2026-12-22T23:04:51Z`) with `<!-- This is an auto-generated comment: rate limited by coderabbit.ai -->`, `> [!WARNING]` / `> ## Review limit reached`, and `> **Next included review available in 12 minutes.**`, while leaving the `CodeRabbit` check run at `skipped` (`"Review skipped: automatic reviews are disabled"`). That drove two fixes: anchored top-block parsing **plus `Run configuration` commit SHA matching** (`v0.1.0-alpha.5`), so stale edits on an older commit's comment cannot trip a false cooldown; and subscribing to `issue_comment: types: [created, edited]` gated on `sender.type == 'Bot'`, `sender.login == github.event.comment.user.login`, and non-empty `pending_dispatches` (`v0.1.0-alpha.6`, PR `#22`). (`since = floor - 1s` had already shipped earlier in Slice 1B.2 / `v0.1.0-alpha.2` under ADR-010.)
- **`eshaffer321/itemize` PR `#365` (`99e90bf`): silent repeat ignore and 3 skipped `*/15` ticks.** Sending a repeat `@coderabbitai review` 9 minutes after a prior review produced nothing: no comment, no check run. Recovery came strictly from the timeout cascade. GitHub skipped the `21:15`, `21:30`, and `21:45Z` `*/15` cron ticks under load, so the timeout cascade fired at `21:51Z`, ~42 minutes after dispatch. In addition to dropping ticks under load, GitHub auto-disables `schedule` workflows after 60 days of inactivity on public repos. Do not treat GitHub Actions `schedule` as a real-time SLA.
- **`eshaffer321/itemize` PR `#375` (`308308f`): 41-second failover.** Dispatch fired at `05:11:30Z`. CodeRabbit edited its placeholder comment in place with `rate limited by coderabbit.ai` at `05:11:37Z`. `secondchair` recorded `quota_denied`, set a `provider+author` cooldown (`review_rate_limited`), cascaded to Greptile, and Greptile reported `succeeded` at `05:12:11Z` (41 seconds end to end).

**Verified in the canary (and follow-up OSS skip captures):** `queue: max` serialized all 142 state writes cleanly; force-push superseding (`#362`, `#365`, `#372`) and mid-flight PR closure (`#366`) worked; Greptile settled `monthly_count` (`12` in December); and Sourcery's `check_runs`-only OSS skip formats were captured live on `eshaffer321/itemize` PR `#342` (`a23dc9a`, `2e8b7bc`) and `eshaffer321/secondchair` PR `#10` (`20587f4`).

**Not yet verified live:** fork PR events, the `pull_request_target` policy path, GitHub App token `@mention` triggers, author-vs-commenter CodeRabbit billing (same user in the canary), CodeRabbit's passing `"Review rate limited"` check-run variant (synthetic test only), Greptile `SKIPPED` / structured `403` / list-by-PR recovery, live `cubic` payloads, and normal `sourcery` success/rate-limit captures.

---

## 6. When You Should NOT Do This

Storing routing state in a 48,000-byte repository variable works because `secondchair`'s problem shape stays inside tight rails. Break any of them and you should use a real database:

- **Multi-repo org-wide quota pools.** A repository variable is scoped to one repo. If 30 repositories need to share one live vendor bucket, a per-repo variable cannot coordinate across them (and moving to an org variable hits the same no-CAS write problem plus the 256 KB per-run limit).
- **Laptop + CI concurrent writes.** With no `If-Match`/ETag support on `PATCH /actions/variables/{name}`, two unserialized writers will lose updates. That is why `secondchair` rejects local remote mutations outright (exit `2`). If engineers need direct writes from local machines against shared remote state, use Postgres, DynamoDB, or another store with conditional writes.
- **High-volume monorepos.** At `41,952` B on `ReserveSubmitting`, the ceiling holds roughly 100 ledger entries, 20 concurrent pending receipts, and a few hundred timestamps cleanly. Opening hundreds of PRs an hour can exceed the 100-item `queue: max` FIFO depth recorded in the design docs (behavior past job 100 is unspecified there), hit `StateError::BudgetExceeded` (exit `1`), or evict completed-SHA ledger entries well before `ledger_ttl_days` (30 days), weakening SHA idempotency.
- **Hard merge-blocking SLAs.** Cron ticks get silently dropped (PR `#365` lost three straight) and `schedule` auto-disables after 60 days of inactivity on public repos. `dispatch` defaults to exit `0` when all providers are exhausted; even with opt-in `--fail-on-exhausted` (exit `6`) and auth failure exiting `5`, it is not a reliable required-review gate.
- **Sensitive payloads.** Repository variables are plaintext. If your workflow needs to persist diffs, comment bodies, secrets, or tokens, stop here.
- **Unisolated deploy variables (`Variables: write` blast radius).** `SECONDCHAIR_GITHUB_TOKEN` can overwrite *any* repository Actions variable, including deploy toggles. Do not store security gates or deploy switches in Actions variables on the same repository without understanding that scope.
- **Untrusted internal writers (`pull_request`).** Because the default workflow runs on `pull_request`, any contributor with write access can edit `.github/workflows/secondchair.yml` on a branch. Protecting branches/workflows or using environment-scoped secrets is required if internal writers are untrusted.

Within those boundaries (a single repository, trusted writers, and modest PR throughput), the entire router is one static Rust binary, two tokens, a job-level concurrency lock, pre-trigger `Submitting` writes, and a 4-step compaction ladder with zero external infrastructure to operate.

*All types, constants, byte counts, and canary logs above come from `secondchair` (`v0.2.1`): `clippy.toml`, `src/pr/{state,compact,transitions,github_var,dispatch,reconcile,coderabbit}.rs`, `src/github/client.rs`, `src/cli/init.rs`, `tests/pr_state_proptest.rs`, `tests/pr_state_transitions.rs`, and `docs/design/05-adrs-and-open-questions.md`.*
