# 00 — Overview, Positioning & Scope

> **Status:** Architecture v3 — locked after CodeRabbit CLI, Claude Opus, and Astra reviews (no implementation code written). Ready for Milestone 0 live checks and Milestone 1A implementation.  
> **Companion docs:** [01-architecture-and-contracts.md](01-architecture-and-contracts.md) · [02-config-and-compiler.md](02-config-and-compiler.md) · [03-state-concurrency-and-security.md](03-state-concurrency-and-security.md) · [04-adapters-cli-and-actions.md](04-adapters-cli-and-actions.md) · [05-adrs-and-open-questions.md](05-adrs-and-open-questions.md) · [06-roadmap-and-verification.md](06-roadmap-and-verification.md)

## 1. Problem

Teams and solo maintainers running AI pull-request reviewers (CodeRabbit, Greptile, cubic, Sourcery) alongside local review CLIs (`coderabbit`, `claude -p`) hit two recurring operational failures:

1. **Silent or noisy quota stalls:** Enabling one bot leaves PRs unreviewed when its rolling hourly, fair-use, or monthly credit limit trips. Enabling several bots simultaneously burns every vendor's quota on every push and floods PR threads with overlapping comments.
2. **Configuration drift:** Every vendor uses a separate config format (`.coderabbit.yaml`, `.greptile/config.json`, `cubic.yaml`, `.sourcery.yaml`, `REVIEW.md`). Keeping ignore globs, native auto-review suppression, verbosity, and custom rules aligned by hand breaks down immediately.

## 2. Positioning

`secondchair` is a **Rust CLI and reusable GitHub Action** (single package with an internal library target for testing) that acts as:

- A **stateful, quota-aware failover router and circuit breaker** across configured AI GitHub PR review bots (`dispatch` / `reconcile`, written exclusively by GitHub Actions) and local synchronous review CLIs (`run`, configured via trusted user-scoped profiles).
- A **unified config compiler** (`sync`, Milestone 3) that compiles one TOML spec (`.secondchair.toml`) into each enabled vendor's native config file with deterministic formatting and `.secondchair/sync.lock` hash verification.

Because neither GitHub nor the review vendors provide distributed transactions, `secondchair` treats remote reviews as **at-most-once best-effort with durable pre-submission intent**: it persists a `Submitting` receipt and reserves quota *before* calling a remote vendor, and never auto-cascades while an unresolved submission may still have succeeded.

## 3. Target Free-Tier & Plan Reality

All figures below are **illustrative snapshots** verified on 2026-12-17 (see [05 §3](05-adrs-and-open-questions.md#3-live-verification-ledger)); always configure caps to match your active plan.

| Provider (`kind`) | Public OSS Repos | Private Repos (Free / Starter) | Local CLI | Metering Shape & Scope |
| :--- | :--- | :--- | :--- | :--- |
| `coderabbit` (GitHub App / Web) | Full PR reviews free, subject to rolling hourly & fair-use limits | Free plan posts **PR summaries only**; full reviews require a paid seat (or 14-day trial) | Separate `coderabbit-cli` bucket | Rolling hourly **per PR author** (paid: Essentials 5, Team 8, Advanced 10, Enterprise 12/hr; + optional usage add-on) |
| `coderabbit-cli` | Local checkout | Local checkout (separate CLI/IDE bucket) | Browser OAuth locally; `--api-key` for headless. Free tier docs cite **3 reviews/hour** (one snippet cites 1/hr) | Rolling hourly **per account** (independent from Web PR bucket) |
| `greptile` | Free for qualifying OSI non-commercial OSS | Starter: 1 active developer, 50 free credits/month (base = 1, plus = 3, apex = 10) | N/A | Monthly credit pool (**org/account-wide**; per-repo budget in v0.1) |
| `cubic` *(M2)* | Free for public repos (fair-use) | Starter: ~20 PR reviews/month | N/A | Monthly cap (**org-wide** on Starter; per-seat paid) |
| `sourcery` *(M2)* | Open Source: free, 10,000 lines/month and 2,500 lines/PR max | **No ongoing free tier** (14-day trial; Team 40k lines/dev/mo) | Separate CLI (usable via `command`) | Monthly reviewed lines (per org/dev) + per-PR OSS cap |
| `command` | N/A | N/A | Any user-approved executable (e.g., `claude -p`) | User-defined optional caps |

## 4. Milestone Scope

| Milestone | Target | Scope Summary |
| :--- | :--- | :--- |
| **Milestone 0** | Pre-code gate | Prioritized live spike (`P0` architecture-invalidating checks first): GitHub dual-token credential matrix, native-off manual triggers + line-2 marker + attribution, ambiguous remote submission recovery, live vendor outcomes, local `coderabbit --agent` behavior. |
| **Milestone 1A** | `v0.1.0-alpha.1` | Pure local CLI (zero GitHub, zero `reqwest`, zero PR ledger): user-scoped trusted profiles, stable quota buckets, local reservations + `File::lock`, structured `coderabbit-cli --agent` + generic `command` fallback, `run` / `status` / `reset`. |
| **Milestone 1B** | `v0.1.0` | PR routing engine (GitHub Actions as exclusive writer): dual-token GitHub client (`GITHUB_TOKEN` reads + `SECONDCHAIR_GITHUB_TOKEN` writes), durable `Submitting` protocol, **`coderabbit`** (comment trigger) + **`greptile`** (REST API trigger), read-only `status --repo`, `init` (native auto-review detector + rendered workflow), minimal `action.yml` + live sandbox canary. |
| **Milestone 2** | `v0.1.1` | Secondary PR adapters: **`cubic`** and **`sourcery`** with fixtures. |
| **Milestone 3** | `v0.2.0` | Unified config compiler (`sync`, unconditional): adds `serde-saphyr` (`serialize` only), `similar`, `sha2`; `[review]`, `[triggers.vendor_native]`, `[overrides.<vendor>]`, `.secondchair/sync.lock` manifest with staged atomic writes. |

## 5. Explicit Non-Goals

`secondchair` will **not**:

1. Run as a hosted SaaS service, webhook HTTP daemon, or persistent database server.
2. Support GitLab, Bitbucket, Gitea, Forgejo, or non-GitHub forges in v1.
3. Ship a web dashboard, billing UI, SaaS analytics, or outbound telemetry.
4. Merge, deduplicate, suppress, rank, or rewrite inline review comments across vendors, or aggregate SARIF reports.
5. Rotate across multiple accounts, pool credentials, forge identities, or circumvent vendor Terms of Service.
6. Silently overwrite user-authored files—especially `CLAUDE.md` or vendor configs differing from `.secondchair/sync.lock`.
7. Allow a repository's `.secondchair.toml` to execute arbitrary binaries or read arbitrary environment variables on a developer's machine (executable profiles live strictly in user-scoped config).
8. Check out or execute PR head code in CI, or allow concurrent direct remote-state writes from developer laptops in v0.1 (GitHub Actions is the exclusive writer of `SECONDCHAIR_STATE`).
9. Block/sleep inside a GitHub Actions job waiting for an asynchronous review to finish.
10. Automatically switch to paid over-limit credit modes (e.g., never passes `--use-credits` unless the user puts it in their own config).
11. Ship YAML config *input*, prebuilt Windows binaries, org-wide variable state, automatic watchdog retries of exhausted PRs, or a stable third-party Rust library API in v0.1.
12. Act as a merge-blocking required-review check via `--fail-on-exhausted` (an accepted dispatch can still fail asynchronously later).

## 6. Glossary

| Term | Meaning |
| :--- | :--- |
| **Attempt** | Monotonically increasing 1-based dispatch counter for a `(pr_number, sha)` stored explicitly in `AttemptLedgerEntry.last_attempt` (never derived from `attempted_providers.len()`). |
| **Attempt ID** | Durable unique identifier `pr<n>-<sha8>-a<attempt>` allocated before submission. |
| **Attempt ledger** | Bounded list of `AttemptLedgerEntry` records tracking `last_attempt`, `attempted_providers`, `completed_provider`, `exhausted_notified`, and `updated_at`. Also derives the sticky provider. |
| **Breaker scope** | Whether **rate-limit** cooldowns (`RollingWindow`, `FairUse`) apply per `provider` (repo-wide) or per `provider+author` (lowercased PR author login). `BillingCycle` exhaustion and `Timeout` health are always provider-wide. |
| **Cascade** | Advancing to the next healthy, eligible provider after a **definite** provider-local outcome (`QuotaDenied`, `Ineligible`, `TransientFailure`, `ConfigError`, or timeout). Never cascades while a submission is `Submitting`, `Unconfirmed`, or `Uncertain`, nor on `NoOp` or `Succeeded`. |
| **Exclusive remote writer** | In v0.1, only GitHub Actions (`GITHUB_ACTIONS=true`) writes `SECONDCHAIR_STATE`. Local `--repo` commands are read-only (`status --repo`, `--dry-run`) or trigger `workflow_dispatch`. |
| **Marker** | `<!-- secondchair:v1 provider=<name> sha=<head_sha> attempt=<n> -->` embedded on line 2 of `secondchair` PR comments. Trusted only after verifying author identity and per-provider reset generation. |
| **Pending receipt** | Active in-flight `PendingReceipt` (`status: Submitting | Pending | Unconfirmed`) stored for at most one attempt per open PR. |
| **Quota bucket** | Stable user-scoped identifier (`BucketId`) for local CLI rate-limit accounting, decoupled from repo-defined provider names. |
| **User profile** | Trusted local executable entry in `~/.config/secondchair/config.toml` defining `argv`, `env_passthrough`, and `bucket`. |
