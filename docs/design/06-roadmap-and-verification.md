# 06 — Roadmap, Behavior-Sized Slices & Verification Plan

## 1. Milestone 0 — Prioritized Empirical Pre-Flight Spike

Run outside the crate against throwaway sandbox repos (1 public + 1 private), prioritized by what can invalidate the architecture. Save sanitized fixtures into `tests/fixtures/` and update [05 §3](05-adrs-and-open-questions.md#3-live-verification-ledger). *(Prioritize CodeRabbit + Greptile first; cubic/Sourcery before M2.)*

| Priority | ID | Experiment | Required Evidence |
| :---: | :--- | :--- | :--- |
| **P0** | **M0.1** | GitHub dual-token credential matrix | Verify live `GET` on `/pulls/{n}`, `/pulls/{n}/reviews`, `/issues/{n}/comments`, `/commits/{sha}/check-runs?filter=all`, `/commits/{sha}/statuses` with `GITHUB_TOKEN`, and `GET/POST/PATCH /actions/variables` + `POST /issues/{n}/comments` with `SECONDCHAIR_GITHUB_TOKEN`. |
| **P0** | **M0.2** | Native-off manual triggers, line-2 marker & attribution | With native auto-review disabled, post `@coderabbitai review` (with `<!-- secondchair:v1 ... -->` on line 2) using PAT and GitHub App token. Confirm: (a) bot triggers on PAT vs App (`user.type == "Bot"`), (b) line-2 marker doesn't break parsing, (c) whether manual mention bills PR author or commenter, (d) check runs still emit. |
| **P0** | **M0.3** | Live provider outcomes & anchored templates | Capture CodeRabbit: exact `check_name`, passing `"Review rate limited"` check (`name`/`output.title`), rate-limit comment first line (and whether edited in place), private Free summary check. Capture Greptile: `POST /v1/code-reviews` (`post: true`, `tier`), `COMPLETED` (`billableCredits`, `headCommitKey`), `SKIPPED`, `403` error body, and `GET /v1/code-reviews?repositoryId=...` list-by-PR recovery. |
| **P0** | **M0.4** | Local CLI automation | Run installed `coderabbit 0.9.9` (`coderabbit review --agent --base main`) and `claude -p --tools "" --settings '{"disableAllHooks": true}' --strict-mcp-config` with a piped `git diff`. Capture NDJSON `complete` (`review_completed`/`review_skipped`/`reused`), `--gate` exit `2`, and a real rate-limit/error event. |
| **P1** | **M0.5** | Workflow queue, `2026-03-10` DTOs & event delivery | Test `queue: max`, `actions/checkout@v6`, `X-GitHub-Api-Version: 2026-03-10`, same-repo vs fork events, `pull_request_target` event-policy UI path on a public repo, and verify 5–10 review latencies *(provisional sanity check only, not p95)*. |
| **P1** | **M0.6** | Measured state capacity | Serialize synthetic `PrState` with 100 PRs, 20 pending receipts, 500 timestamps, and 20 `author_cooldowns` to verify exact byte counts against `44,000 B` + `2,048 B` headroom. *(**Done 2026-12-25:** 43,562 B raw → ≤ 41,952 B after `Submitting` compaction; see [05](05-adrs-and-open-questions.md).)* |
| **P2** | **M0.7** | Cross-compile & crates.io check | Compile throwaway crate with `reqwest 0.13` (`rustls`, `json`, `query`) + `serde-saphyr 3.1` (`serialize`) for `x86_64`/`aarch64-unknown-linux-musl`; run `curl -sS --user-agent 'secondchair-verification (https://github.com/eshaffer321/secondchair)' -o /dev/null -w "%{http_code}\n" https://crates.io/api/v1/crates/secondchair` (expect `404`). *(**Done 2026-12-25:** musl builds proven by `release.yml`; crates.io API `404`.)* |
| **P2** | **M0.8** | *(Before M2)* cubic & Sourcery fixtures | Fetch `cubic-repository-config.schema.json`, confirm `reviews.custom_rules`, capture cubic check run/review/rate-limit/benign-noop & Sourcery `Sourcery review` **check-run** normal `success`/`failure`/rolling-window rate-limit payloads + `version: "1"` quoting. *(PR #342 verified Sourcery check-run transport & 2,500-line OSS skip; PR #10 verified Sourcery monthly 10,000-line OSS allowance skip with empty `statuses`; PR #67/#68 verified cubic identity, `"cubic · AI code reviewer"` check run, `COMMENTED` review, and manual trigger; PR #84/#85 verified cubic's quoted trial-review-limit reply comment with zero check runs.)* |

## 2. Slice Dependency Graph

```mermaid
flowchart LR
    subgraph M1A["M1A: Local CLI (v0.1.0-alpha.1)"]
        A1["1A.1 Config & Trust"] --> A2["1A.2 Local State & Quota"]
        A2 --> A3["1A.3 Subprocess & Adapters"]
        A3 --> A4["1A.4 Local CLI & Alpha"]
    end
    subgraph M1B["M1B: PR Engine + Canary (v0.1.0)"]
        A2 --> B1["1B.1 Pure PR Transitions"]
        B1 --> B2["1B.2 Dual-Token GitHub & Store"]
        B2 --> B3["1B.3 CodeRabbit Adapter"]
        B2 --> B4["1B.4 Greptile Adapter"]
        B3 --> B5["1B.5 Watchdog, Init & Recovery"]
        B4 --> B5
        A4 --> B5
        B5 --> B6["1B.6 Action & Live Canary"]
    end
    subgraph M2["M2: v0.1.1"]
        B5 --> C1["2.1 cubic"]
        B5 --> C2["2.2 sourcery"]
    end
    subgraph M3["M3: v0.2.0"]
        B5 --> D1["3.1 Merge & sync.lock"]
        D1 --> D2["3.2 Emitters & sync CLI"]
    end
```

## 3. Behavior-Sized Implementation Slices

Slices are sized by **one independently verifiable behavior** rather than an artificial LOC cap.

| Slice | Target | Deliverables & Core Files | Primary Falsifiable Proof | Living Docs |
| :--- | :---: | :--- | :--- | :--- |
| **1A.1** | `alpha.1` | Crate skeleton (`Cargo.toml`, `clippy.toml`, `#![forbid(unsafe_code)]`), validated newtypes (`NonZeroU32` caps), `UserConfig` + `RepoConfig` `[local]` split, shell denylist (`src/{lib,types,error,clock,env,config/{mod,validate}}.rs`) | Untrusted `.secondchair.toml` cannot specify `argv`, `env_passthrough`, `api_key_env`, or `state_file`; unknown profile ID exits `2`; `0` cap rejected; zero `reqwest` dependency in M1A. | `AGENTS.md`, `README.md` (positioning + Non-Goals) |
| **1A.2** | `alpha.1` | Shared UTC quota math (`checked_add`), `LocalState` keyed by `BucketId`, `FileLocalStore` with `spawn_blocking` `File::lock`, atomic rename, unique `LocalReservation` IDs + orphan sweep (`src/{quota,local/state}.rs`) | Two concurrent processes with remaining quota `1` never exceed cap; lock is not held during a sleeping run; orphan reservation settles conservatively; `0700`/`0600` perms; corrupt JSON never overwritten. | — |
| **1A.3** | `alpha.1` | Subprocess runner (`env_clear()` allowlist, `stdin_mode = "git_diff"`, `process_group(0)` + `rustix` `kill_process_group`, `10 MiB` cap, `from_utf8_lossy`), `coderabbit-cli` (`--agent` NDJSON, 15m timeout), `command` (`src/local/{mod,subprocess,coderabbit_cli,command}.rs`) | Stub-script tests: env strips `ACTIONS_ID_TOKEN_REQUEST_TOKEN`/`AWS_*`; `command` exit `0` mentioning `"rate limit"` stays `Completed`; `coderabbit-cli` `reused`/`review_skipped` releases debit, `--gate` exit `2` returns `GateFailed` without cascading, `action_required` cascades as `RateLimited`; timeout kills surviving descendant holding pipe. | — |
| **1A.4** | `alpha.1` | CLI (`run`, local `status`, local `reset`), command/backend matrix guard, uniform `--json` envelope, stderr-only `tracing` (`src/{main,cli/{mod,output}}.rs`) | Binary tests covering exit codes `0..=2, 5..=7`, `--json` parsing, `run --state-backend github_actions_var` rejected (exit `2`). **Tag `v0.1.0-alpha.1`.** | `README.md` (local quickstart) |
| **1B.1** | `v0.1.0` | `PrAdapter` trait, `PrEvidence` (per-source `truncated`), `AttemptDisposition`, `PrState` (with `repository_id`, `last_attempt`, `attempt_id`, `provider_kind`, `cleared_before_attempt`), **pure `transitions.rs`**, 4-step `compact.rs` (no zombie deletion, uncapped timestamps before ledger, `2,048 B` headroom) | Pure unit tests covering every row of the [01 §4 transition table](01-architecture-and-contracts.md#4-complete-single-attempt-transition-table) + all 3 `proptest` invariants below + crash-before/after-every-write replay tests (zero network). | — |
| **1B.2** | `v0.1.0` | Dual-token `GitHubReadClient` (`GITHUB_TOKEN`) & `GitHubWriteClient` (`SECONDCHAIR_GITHUB_TOKEN`), per-endpoint pagination (`since - 1s`, `rel="last"`, `filter=all`), `GithubActionsVarStore`, exclusive-CI-writer guard, markers & `probe_helpers` & `duration` parser (`src/github/*`, `src/pr/{github_var,probe_helpers,duration}.rs`) | `wiremock` tests: `POST` `409`/`422` → `Conflict` (no `PATCH`); cross-host `Link`/302 rejected; `since` queries `floor - 1s`; `check-runs` sends `filter=all`; `Debug` redacts tokens; local `dispatch`/`reset`/`reconcile --repo` without `--dry-run` exits `2`; echoed `"wait 24 hours"` in comment line 5 or `output_summary` ignored; cross-endpoint timestamp ties use disposition precedence. | — |
| **1B.3** | `v0.1.0` | `dispatch` (durable `Submitting` protocol, live `head_sha`, cascade-safe marker recovery), `reconcile` (live `GET /pulls/{n}`, declared-evidence fetch, `Timeout` escalation at 3), and `coderabbit` comment-only adapter (`src/pr/{mod,dispatch,reconcile,coderabbit}.rs`) | `wiremock` + M0 fixtures: `save(Submitting)` failure makes 0 vendor calls; crash after `POST` recovers `Submitting`; `"Review rate limited"` passing check → `QuotaDenied` (not `Succeeded`); closed/moved-head PR evicted; `AlreadyCompleted` short-circuit; 1st/2nd timeout don't trip cooldown, 3rd trips provider-wide `Timeout` cooldown. | — |
| **1B.4** | `v0.1.0` | `greptile` REST API v1 adapter (`tier`, `post: true`, `poll_remote`, `billableCredits` settlement, `headCommitKey` check, structured `403` decoding, 11 `skipReason`s) (`src/pr/greptile.rs`) | `wiremock` + M0 fixtures: normal poll makes 0 GitHub list calls; `billableCredits` adjusts reservation; mismatched `headCommitKey` → `Uncertain`; all 6 statuses + 11 `skipReason`s map to exact `AttemptDisposition`; `403` decoded without conflating auth and billing. | — |
| **1B.5** | `v0.1.0` | PR CLI commands (`status --repo`, CI `dispatch`/`reconcile`/`reset --repo`), `init` (renders `state.variable_name`, bot allowlists, dual tokens, `vars` skip-gate, `workflow_dispatch` reset), v0.1 read-only native auto-review detector (`src/config/detect.rs`, `src/cli/init.rs`) | `init` refuses overwrite without `--force`; `detect.rs` warns on active auto-review in `.coderabbit.yaml` and `.greptile/config.json`; `reset --provider A --clear-pending` leaves provider B's markers intact; `reset` without `--clear-pending` touches no markers. | `README.md` (CI setup, dual tokens, workflow) |
| **1B.6** | `v0.1.0` | `action.yml` (Linux `musl` download + `gh attestation verify` fail-closed + source fallback with `working-directory: ${{ github.action_path }}`), CI & immutable release workflows, **~1-week live sandbox canary** | Tampered tarball fails before extract; source fallback ignores a poisoned `.cargo/config.toml` in workspace; live canary passes normal review, forced CodeRabbit→Greptile cascade, closed-mid-flight PR, force-push supersede, and fork PR. **Tag `v0.1.0`.** | `CHANGELOG.md`, update `05` ledger |
| **2.1–2.2** | `v0.1.1` | `cubic` and `sourcery` comment-only adapters (`src/pr/{cubic,sourcery}.rs`) | `wiremock` + M0.8 fixture tests; `sourcery` fetches `check_runs` (`check_name_filter`) without `commit_statuses`, classifying the PR #342 2,500-line OSS skip as `Ineligible` and the PR #10 monthly 10,000-line OSS allowance skip as `BillingCycle` `QuotaDenied`. **Tag `v0.1.1`.** | `README.md`, `CHANGELOG.md` |
| **3.1–3.2** | `v0.2.0` | `compiler/` (`serde-saphyr` `serialize`-only, `similar`, `sha2`): deep-merge, rule IDs, 5 vendor emitters (Greptile `concise`→`3`/`thorough`→`1`, cubic `reviews.custom_rules`, CodeRabbit `path_instructions` `"**"` + `tone_instructions <= 250`), `.secondchair/sync.lock` (symlink check, staged atomic writes, manifest-last, `--prune`), `sync` CLI & `init` hook | Golden-file determinism tests; lockfile catches hand-edits inside JSON and below headers; symlink refused (exit `3`); exclusive `create_new(true)` backup appends `.1`/`.2`; interrupted-write recovery via `--force`; `sync.enabled = false` exits `0`. **Tag `v0.2.0`.** | `AGENTS.md`, `README.md`, `CHANGELOG.md` |

## 4. Cross-Cutting CI Gates (Every PR)

* `cargo fmt --check`
* `cargo clippy --all-targets -- -D warnings`
* `cargo test` (unit, fixtures, `wiremock`, stub-CLI, `proptest`)
* MSRV check on Rust `1.89` (`cargo check --locked`)
* `cargo deny check` (covers advisories and licenses)
* Secret-redaction test asserting a sentinel token never leaks into errors, `Debug`, `tracing` stderr, `--json` stdout, or serialized state.
* Release-only: static `musl` builds (`x86_64` + `aarch64`), `ldd` confirms `"not a dynamic executable"`, immutable release + `actions/attest-build-provenance`.

## 5. Release-Blocking Scenarios & Property Invariants

### 3 Property-Based Invariants (`proptest` on `src/pr/transitions.rs` & `compact.rs`)
1. **No double refund:** Across any arbitrary sequence of dispatch, reconcile, retry, reset, and rollover events, no confirmed or uncertain reservation is ever refunded more than once (`reservation_settled`).
2. **No auto-cascade during uncertainty:** No automatic transition ever dispatches another provider while an active `Submitting` or `Unconfirmed` receipt exists for the same `(pr, sha)`, or after an `Uncertain` disposition.
3. **Cross-PR isolation:** No operation on PR `A` (including compaction under tight `max_bytes` or resetting provider `X`) ever deletes another PR `B`'s pending receipt or invalidates another provider `Y`'s markers.

### 13 Release-Blocking Interaction Scenarios
1. Crash immediately before and after every external side effect and every `Store::save()` (including during a cascade when a ledger entry already exists).
2. Two writers starting from the same state (local `FileLocalStore` concurrency test with quota `1`; CI `queue: max` concurrency + local `--repo` write refusal).
3. Ambiguous `POST` submission followed by a successful vendor review before the first `reconcile` runs.
4. Remaining quota of `1` with two simultaneous local reservations.
5. Same-SHA retry after provider-scoped `reset --provider A --clear-pending` (and verifying provider `B`'s markers remain valid).
6. Provider removed, disabled, or replaced with a different `provider_kind` under the same name during a pending review.
7. Vendor reviewing a newer SHA than the one originally requested (`headCommitKey != receipt.sha`).
8. Completed authoritative Greptile API poll alongside a truncated (600-comment) GitHub thread.
9. Watchdog delayed for several hours (or skipped via `vars` gate on an idle repo, including a brand-new repo with empty `vars`).
10. Exhausted PR with no subsequent pushes (no runaway 15-min watchdog billing; manual `dispatch` retries once a provider clears).
11. Successful `coderabbit-cli` process that performed no review (`review_skipped`) or reused a checkpoint (`reused`), plus `--gate` exit `2`.
12. Cancelled/timed-out subprocess with a surviving descendant holding stdout/stderr open.
13. Interrupted `sync` after writing 2 of 5 targets before `.secondchair/sync.lock` is updated (plus symlinked target refusal and same-second backup collision).
