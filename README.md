# secondchair

[![CI](https://github.com/eshaffer321/secondchair/actions/workflows/ci.yml/badge.svg)](https://github.com/eshaffer321/secondchair/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange.svg)](https://www.rust-lang.org)

**Quota-aware AI code-review failover router and unified config compiler for GitHub pull requests and local CLIs — built in Rust.**

Stop stalling when a review bot hits its rate limit, stop burning every vendor's free tier on the same push, and stop maintaining five separate review config files.

[Quickstart](#quickstart-local-cli) · [Supported Reviewers](#supported-reviewers) · [GitHub Actions Failover](#github-actions-pr-failover) · [Unified Config Sync](#unified-ai-review-config-secondchair-sync) · [Agent Skills](#agent-ready-out-of-the-box) · [Docs](#documentation)

---

```console
$ secondchair run --base main --json
{"schema_version":1,"command":"run","ok":true,"data":{"action":"completed","profile":"coderabbit-cli","review_skipped":true,...}}

$ secondchair status
Default order: coderabbit-cli, sourcery

BUCKET           PROFILES        1H   7D   MONTHLY  ACTIVE  COOLDOWN
claude-personal  claude          0/-  0/-  0/-      0       ready
coderabbit-cli   coderabbit-cli  0/3  0/-  0/-      0       ready
codex-cli        codex           0/-  0/-  0/-      0       ready
sourcery-cli     sourcery        0/-  0/-  0/-      0       ready
```

## Why secondchair?

Running AI reviewers today usually forces an ugly trade-off:

| | Single Bot | All Bots Enabled | `secondchair` |
| :--- | :--- | :--- | :--- |
| **Rate-limit stalls** | PRs sit unreviewed | Avoided, at high cost | Automatically cascades to the next healthy reviewer |
| **PR thread noise** | Low | Overlapping bot spam | At most one active reviewer per commit |
| **Quota safety** | Manual | Burns every tier per push | Reserves quota before dispatch; never auto-cascades while uncertain |
| **Config drift** | N/A | 5 separate YAML/JSON files | One `.secondchair.toml` compiled via `secondchair sync` |
| **Infrastructure** | None | None | **Zero** — no SaaS, no database, no PR-code checkout in CI |

## Supported Reviewers

| Mode | Provider | How it runs |
| :--- | :--- | :--- |
| **Local CLI** | `coderabbit-cli` | First-class adapter parsing `coderabbit review --agent` NDJSON (skipped/reused runs don't debit quota) |
| **Local CLI** | `agy-cli` | First-class Google Antigravity CLI adapter with live `agy usage --json` preflight, per-pool headroom floors (`third_party` vs `gemini`), and `stream-json` review |
| **Local CLI** | `command` | Any user-approved CLI (`sourcery`, `codex`, `claude -p`, etc.) via `argv` or `git diff` on `stdin` |
| **GitHub PR** | CodeRabbit | Posts `@coderabbitai review` comment; detects passing `"Review rate limited"` checks |
| **GitHub PR** | Greptile | REST API v1 (`POST`/`GET`); settles on `billableCredits` and structured `403` responses |
| **GitHub PR** | cubic | Comment trigger + check run/review polling *(live fixture verification pending)* |
| **GitHub PR** | Sourcery | Comment trigger + check run/review polling *(per-PR & monthly OSS skips verified; normal/rolling rate-limit fixtures pending)* |

## Quickstart (Local CLI)

Works across every repo on your machine with no GitHub setup.

```bash
# Install via Homebrew (macOS & Linux)
brew install eshaffer321/tap/secondchair

# Or install from source (requires Rust 1.89+)
cargo install --git https://github.com/eshaffer321/secondchair.git --locked
```

Create your trusted user config at `~/.config/secondchair/config.toml` (`chmod 600`):

```toml
schema_version = 1
default_order = ["coderabbit-cli", "sourcery"]

[profiles.coderabbit-cli]
kind = "coderabbit-cli"
bucket = "coderabbit-cli"
hourly_cap = 3
cooldown_minutes_fallback = 60
timeout_seconds = 900
argv = ["coderabbit", "review", "--agent", "--base", "{base}"]

[profiles.sourcery]
kind = "command"
bucket = "sourcery-cli"
cooldown_minutes_fallback = 60
timeout_seconds = 300
argv = ["sourcery", "review", "--diff", "git diff {base}", "."]
```

Run it in any git repository:

```bash
# Preview which reviewer would run (no subprocess, no state write)
secondchair run --dry-run

# Review your branch diff against main (falls back automatically if rate-limited)
secondchair run --base main

# Inspect local quota buckets and cooldowns
secondchair status
```

## GitHub Actions PR Failover

In CI, `secondchair` runs as a lightweight event-driven router (it never sleeps waiting for a review). State lives in a single repo-scoped `SECONDCHAIR_STATE` GitHub Actions variable created automatically on first run — no external database needed.

```bash
# Generate .secondchair.toml and .github/workflows/secondchair.yml
secondchair init
```

Add one secret to your repository (or org):

| Secret | Minimum Permissions | Purpose |
| :--- | :--- | :--- |
| `SECONDCHAIR_GITHUB_TOKEN` | `Variables: read/write`, `Issues: read/write`, `Pull requests: read/write` *(live-verified: `Issues` alone returned `403` on PR comments)* | Persist `SECONDCHAIR_STATE` and post PR trigger comments |
| `GREPTILE_API_KEY` | Greptile API key | Only needed if `greptile` is enabled |

*(GitHub's built-in `GITHUB_TOKEN` handles all read requests, including the Checks API, so fine-grained PATs work cleanly. Turn off each bot's native auto-review — or let `secondchair sync` do it — so only `secondchair` triggers reviews.)*

For local read-only inspection:

```bash
secondchair status --repo owner/repo
secondchair dispatch --repo owner/repo --pr 42 --dry-run
```

## Unified AI Review Config (`secondchair sync`)

Keep ignore globs, verbosity, native auto-review shutoff, and custom rules in one `.secondchair.toml` and compile deterministic native configs with `.secondchair/sync.lock` hash verification:

```bash
secondchair sync --dry-run   # Preview unified diffs (no writes)
secondchair sync             # Write vendor configs + .secondchair/sync.lock
secondchair sync --check     # CI drift check (exits 4 on drift, 3 on hand-edit)
```

| Vendor | Generated File |
| :--- | :--- |
| CodeRabbit (`coderabbit`, `coderabbit-cli`) | `.coderabbit.yaml` |
| Greptile | `.greptile/config.json` |
| cubic | `cubic.yaml` |
| Sourcery | `.sourcery.yaml` |
| Claude (`claude` profile) | `REVIEW.md` *(never touches `CLAUDE.md`)* |

`secondchair sync` refuses to overwrite symlinks or hand-edited files unless you explicitly pass `--force` (add `--backup` to save `<path>.bak.<unix>` copies).

## Agent-Ready Out of the Box

`secondchair` is designed to be called directly by coding agents as a first-pass review step before opening a PR:

- **`--json` everywhere:** Single `schema_version = 1` JSON envelope on `stdout` for both success and failure; all logs stay on `stderr`.
- **Non-interactive & safe:** `env_clear()` secret stripping, `10 MiB` output caps, process-group kill on timeout, and `.secondchair.toml` can **never** define executables or env passthroughs.
- **Bundled skills:** Ready-to-install agent skills live in [`skills/secondchair/SKILL.md`](skills/secondchair/SKILL.md) (everyday usage) and [`skills/secondchair-setup/SKILL.md`](skills/secondchair-setup/SKILL.md) (one-time onboarding).

## Status

`v0.2.1`. Local CLI routing (`run`, `status`, `reset`), the unified config compiler (`sync`, `init`), local `coderabbit-cli`, `greptile-cli`, `agy-cli`, and `command` adapters, and remote GitHub Actions PR failover for `coderabbit` and `greptile` are available. The `cubic` and `sourcery` PR adapters still await live response-template verification; see `CHANGELOG.md` for known gaps.

<details>
<summary><strong>Exit Codes & Security Boundaries</strong></summary>

- **Exit codes:** `0` success · `1` runtime/I/O/state conflict · `2` usage/config error or `--gate` failure · `3` overwrite or symlink refusal · `4` `sync --check` drift · `5` auth/missing token · `6` all profiles/providers exhausted · `7` all attempted providers failed · `130`/`143` interrupted (`SIGINT`/`SIGTERM`).
- **Two-file trust boundary:** Executable local profiles (`argv`, `env_passthrough`, `api_key_env`, `state_file`) live exclusively in `~/.config/secondchair/config.toml`. Repository `.secondchair.toml` files can only reference approved profile IDs by name.
- **Exclusive CI writer:** Remote state writes (`dispatch`, `reconcile`, `reset --repo`) require `GITHUB_ACTIONS=true`. Local invocations are read-only or `--dry-run`.
- **Non-goals:** No hosted SaaS, no web dashboard, no cross-vendor comment deduplication, no PR-head code execution in CI, no credential pooling or ToS circumvention, and no automatic switching to paid over-limit credits.

</details>

## Development

```bash
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

## Documentation

Deep-dive architecture and design specs live in [`docs/design/`](docs/design/):

- [Overview & Scope](docs/design/00-overview.md)
- [Architecture & Contracts](docs/design/01-architecture-and-contracts.md)
- [Config & Unified Compiler](docs/design/02-config-and-compiler.md)
- [State, Concurrency & Security](docs/design/03-state-concurrency-and-security.md)
- [Adapters, CLI & GitHub Actions](docs/design/04-adapters-cli-and-actions.md)
- [ADRs & Live Verification Ledger](docs/design/05-adrs-and-open-questions.md)
- [Roadmap & Verification](docs/design/06-roadmap-and-verification.md)

## License

[MIT](LICENSE)
