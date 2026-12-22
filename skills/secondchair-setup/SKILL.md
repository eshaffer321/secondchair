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
2. **Check available local CLIs:** `coderabbit`, `claude`, `codex`, etc.
3. **Create trusted user config (`0600`):**
   - Path: `${XDG_CONFIG_HOME:-$HOME/.config}/secondchair/config.toml`.
   - Confirm with the user which CLIs, order, caps, and auth env vars they want before writing.
   - `coderabbit-cli` uses `kind = "coderabbit-cli"` (parses `--agent` NDJSON).
   - Other CLIs (`claude -p`, `codex`, etc.) use `kind = "command"` with `stdin_mode = "git_diff"`.
   - Set permissions on the same resolved directory and file:
     ```bash
     cfg_dir="${XDG_CONFIG_HOME:-$HOME/.config}/secondchair"
     chmod 700 "$cfg_dir" && chmod 600 "$cfg_dir/config.toml"
     ```
4. **Verify:**
   ```bash
   secondchair run --dry-run --json
   secondchair status --json
   ```

## 2. Repo Setup (once per repository, optional for local-only use)

1. **Generate starter files** (`.secondchair.toml` and `.github/workflows/secondchair.yml`):
   ```bash
   secondchair init
   ```
   Use `--no-workflow` for local-only repos. Never pass `--force` without asking.
2. **Check/compile vendor configs** (if using unified config sync):
   ```bash
   secondchair sync --dry-run --json
   secondchair sync --json
   ```
   Confirm native auto-review is disabled in vendor configs when using remote PR routing (otherwise both native bot and `secondchair` trigger reviews).
3. **Configure GitHub secrets** (remind the user; never inspect or print secret values):
   - `SECONDCHAIR_GITHUB_TOKEN` (fine-grained PAT or GitHub App with `Variables: read and write`, `Issues: read and write`, and `Pull requests: read and write` — verified live that `Issues: read and write` alone returns `403` on PR comments even though GitHub's header lists `issues=write; pull_requests=write`).
   - `GREPTILE_API_KEY` (only if `greptile` is enabled).
   - `SECONDCHAIR_STATE` is created automatically by the Action on first run — no manual variable setup needed.
4. **Production hardening before enabling widely:**
   - Replace action version tags in `.github/workflows/secondchair.yml` with full commit SHAs.
   - If using a GitHub App token for `SECONDCHAIR_GITHUB_TOKEN`, set `routing.trusted_marker_authors = ["<app>[bot]"]` in `.secondchair.toml`.
