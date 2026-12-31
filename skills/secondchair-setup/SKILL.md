---
name: secondchair-setup
description: Install `secondchair`, create the user's trusted `~/.config/secondchair/config.toml`, initialize a repository with `secondchair init`, or configure GitHub Actions PR routing secrets and vendor config sync. Use only during first-time machine or repository setup.
---

# secondchair Setup

Walk the user through setup step by step. Run `secondchair <cmd> --help` if unsure of a flag.

## 1. Machine Setup (once per laptop)

1. **Install binary** (via Homebrew on macOS/Linux, or from source with Rust `1.89+`):
   ```bash
   brew install eshaffer321/tap/secondchair
   # or from source:
   cargo install --path <repo-path> --locked
   ```
2. **Check available local CLIs:** `coderabbit`, `greptile`, `cubic`, `agy`, `claude`, `codex`, etc.
3. **Create trusted user config (`0600`):**
   - Path: `${XDG_CONFIG_HOME:-$HOME/.config}/secondchair/config.toml`.
   - Confirm with the user which CLIs, order, caps, and auth env vars they want before writing.
   - `coderabbit-cli` uses `kind = "coderabbit-cli"` (parses `--agent` NDJSON).
   - `greptile-cli` uses `kind = "greptile-cli"` (supports `--instructions=<TEXT>` up to `2,000` UTF-16 code units; ignores `--fresh` with a warning).
   - `cubic-cli` uses `kind = "cubic-cli"` (defaults to `cubic review --base {base} --output-format stream-json`; maps exit-`1` findings to completed without cascading; natively fresh; supports `--instructions` via `--prompt=<TEXT>` up to `24 KiB` UTF-8; sign in with `cubic auth login` or set `api_key_env = "CUBIC_API_KEY"` since `env_clear()` strips undeclared env vars).
   - `agy-cli` uses `kind = "agy-cli"` (structured fields: `binary`, `model`, `quota_group`, `min_remaining_fraction`, `usage_check`, `tool_permissions`, `allow_permissions`, `prompt`, `max_stdin_bytes`; natively fresh and accepts `--instructions` up to `256 KiB` UTF-8).
   - `codex-cli` uses `kind = "codex-cli"` (structured fields: `binary`, optional `model`, optional `prompt`, `max_stdin_bytes`; runs `codex exec --sandbox read-only --ephemeral --ignore-user-config --ignore-rules --no-subagents --json -` to block personal MCP servers and avoid full-suite sandbox timeouts; natively fresh and accepts `--instructions` up to `256 KiB` UTF-8 via `stdin`; sign in with `codex login` under default `$HOME/.codex`, add `env_passthrough = ["CODEX_HOME"]` for custom `$CODEX_HOME` paths, or set `api_key_env = "CODEX_API_KEY"`).
   - Other CLIs (`claude -p`, etc.) use `kind = "command"` with `stdin_mode = "git_diff"`.
   - Set permissions on the same resolved directory and file:
     ```bash
     cfg_dir="${XDG_CONFIG_HOME:-$HOME/.config}/secondchair"
     chmod 700 "$cfg_dir" && chmod 600 "$cfg_dir/config.toml"
     ```
4. **Verify:**
   ```bash
   secondchair doctor --json
   secondchair run --dry-run --json
   secondchair status --json
   ```
   `doctor` itself performs zero writes (use `--skip-versions` to avoid spawning CLI `--version` probes). Once both `GITHUB_TOKEN` (for PR and Checks read probes) and `SECONDCHAIR_GITHUB_TOKEN` (for `Actions variables` / `SECONDCHAIR_STATE` and `GET /user`) are exported, add `--repo <owner/repo> [--pr <N>]` to verify `Actions variables` access, `SECONDCHAIR_STATE` budget tier, and PR/Checks reachability (note: `Checks: read` probing requires at least one existing PR or `--pr <N>`, and public repos allow read access without proving private token scopes).

## 2. Repo Setup (once per repository, optional for local-only use)

1. **Generate starter files** (`.secondchair.toml` and `.github/workflows/secondchair.yml`):
   ```bash
   secondchair init
   ```
   Defaults the workflow `uses:` line to `eshaffer321/secondchair@v<cli-version>` (template `v2`, off-minute cron `"7,22,37,52 * * * *"`); override with `--action-repo <owner/repo>` and/or `--action-ref <tag-or-sha>`. When `sync.enabled = true` in `.secondchair.toml`, `init` automatically pre-flights and runs `sync` (rolling back `.secondchair.toml` and the workflow on failure). Use `--no-workflow` for local-only repos. Never pass `--force` without asking.
   - To upgrade or check an existing `.github/workflows/secondchair.yml` without touching `.secondchair.toml`, pinned full-SHA `uses:` refs, or `pull_request`/`pull_request_target` trigger mode:
     ```bash
     secondchair init --check-workflow                  # read-only: 0 current, 4 drift, 3 symlink/unmanaged/unsafe
     secondchair init --upgrade-workflow --dry-run      # preview unified diff with zero writes
     secondchair init --upgrade-workflow                # writes .bak.<unix> backup and updates atomically
     ```
     Fails closed (exit `3`) if the workflow has unrecognized jobs, custom `run:` steps, edits outside managed anchors, or an unsafe `pull_request_target` + PR-head checkout (`head.sha`/`head.ref`).
2. **Check/compile vendor configs** (if using unified config sync):
   ```bash
   secondchair sync --dry-run --json
   secondchair sync --json
   secondchair sync --check --json
   ```
   Set `sync.coderabbit_schema_version = 2` (default) or `3` in `.secondchair.toml` to choose CodeRabbit's `.coderabbit.yaml` schema version. Confirm native auto-review is disabled in vendor configs when using remote PR routing (otherwise both native bot and `secondchair` trigger reviews).
3. **Configure GitHub secrets** (remind the user; never inspect or print secret values):
   - `SECONDCHAIR_GITHUB_TOKEN` (fine-grained PAT or GitHub App with `Variables: read and write`, `Issues: read and write`, and `Pull requests: read and write` — verified live that `Issues: read and write` alone returns `403` on PR comments even though GitHub's header lists `issues=write; pull_requests=write`).
   - `GREPTILE_API_KEY` (only if `greptile` is enabled).
   - `SECONDCHAIR_STATE` is created automatically by the Action on first run — no manual variable setup needed.
4. **Production hardening before enabling widely:**
   - Replace action version tags (`actions/checkout@v6`, and `eshaffer321/secondchair@v...` unless already pinned via `--action-ref <sha>`) in `.github/workflows/secondchair.yml` with full commit SHAs.
   - If using a GitHub App token for `SECONDCHAIR_GITHUB_TOKEN`, set `routing.trusted_marker_authors = ["<app>[bot]"]` in `.secondchair.toml`.
