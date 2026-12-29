# Security Policy

This repository contains GitHub Action metadata, shell/Python scripts, workflow templates, and tests. It includes **no hosted backend, no credential storage, and no built-in tokens**.

## Reporting a Vulnerability

- If you find a guardrail bypass, path traversal issue, credential leak, or unsafe default, report it privately via GitHub **Security Advisories**.
- Never paste real PATs, OAuth client secrets, Google Service Account JSON keys, passwords, or private files into issues, pull requests, or logs.

## If a Credential Is Exposed

Removing a file or pushing a new commit does **not** revoke an exposed secret. Rotate immediately:

1. **Google Cloud Service Account JSON**: `Google Cloud Console → IAM & Admin → Service Accounts → Keys` → delete the compromised key, create a new one, and update `GDRIVE_SA_JSON`.
2. **GitHub Token / PAT**: `Settings → Developer settings → Personal access tokens` → revoke or delete the token and rotate your secret.
3. **GitHub OAuth App Secret**: `Settings → Developer settings → OAuth Apps` → remove and regenerate the client secret.

## Security Model & Limitations

- **Read-only Drive access**: `rclone` is configured with `scope = drive.readonly`. Always share only the dedicated source folder with your Service Account.
- **Minimal token scope & keyless WIF**: Drive credentials (`gdrive_sa_json` or mutually exclusive `gdrive_access_token` masked with `::add-mask::`) are scoped strictly to `validate` and `pull` steps using `0600` temporary files under `RUNNER_TEMP` (deleted on step exit and via `if: always()`); keyless WIF runs write zero credential files into the repository workspace. `github_token` is scoped strictly to `deliver` (via an ephemeral `GIT_ASKPASS` script reading from env, never written to `.git/config` or argv) and the Pull Request create/update step. Direct Composite Action users running `push_mode: direct` need only `contents: write`. In `sync-reusable.yml`, `sync_direct` runtime tokens hold only `contents: write`, `pull-requests: write` is isolated to `sync_pr`, and `id-token` is intentionally omitted so existing `workflow_call` callers are unaffected (WIF callers invoke the root Composite Action directly).
- **Worktree isolation, filters, dry-run & full-state deletion snapshot**: Pre-write checks abort with `DIRTY_WORKTREE` if the index is non-empty or the target directory (or entire repo in root mode) is dirty; non-mirror delivery stages only synced files via literal NUL-separated pathspecs. `include_patterns`/`exclude_patterns` compile into a `0600` temporary `--filter-from` file (deleted on exit) and are mutually exclusive with `mirror_delete=true` so excluded files can never be wiped. `dry_run=true` executes `validate` → `pull` → `guardrails` and read-only `rsync -an` preview without creating target directories (`mkdir -p`), modifying `.git/config`, committing, pushing, or opening PRs. `mirror_delete=true` uses a full 64-hex SHA-256 snapshot token (`DELETE:<count>:<sha256_64>`) binding `target_subdir`, every staged file's streaming SHA-256 hash, and each planned deletion entry's path, type/symlink target (via `lstat`/`readlink` without following symlinks), and content SHA-256. Unresolvable deletion paths (e.g. newlines/control chars) fail closed with `INVALID_INPUT`.
- **Public repository privacy, allowlist warnings & injection defense**: `mirror_delete=true` snapshot previews, Drive duplicate-path errors, `.gitignore` drop warnings, and `guardrails.py` violation logs redact filenames on public repositories unless `debug_listing=true` is explicitly enabled. Any `exempt_github_token_sha256` exemption emits an explicit `::warning::` annotation. Logged filenames escape control characters/newlines and neutralize leading `::` workflow commands; Step Summary deletion previews use dynamic tilde fences (`~~~~text`).
- **Backdoor & IDE RCE protection**: `.git`, `.github`, `.vscode`, `.devcontainer`, `.idea`, `.husky`, `.githooks`, `.gitmodules`, `.gitattributes`, `.gitignore`, `.envrc`, and `.direnv` are permanently blocked at any depth (cannot be overridden). AI agent rules and MCP config files (`.mcp.json`, `mcp.json`, `opencode.json`, `opencode.jsonc`, `.cursor/`, `.claude/`, `.gemini/`, `.windsurf/`, `.cline/`, `.roo/`, `.codex/`, `.continue/`, `.junie/`, `.kiro/`, `.amazonq/`, `.opencode/`, `.agent/`, `.agents/`, `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `AGENTS.override.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.roorules`, `.aider.conf.yml`) are blocked by default in both staged content and `target_subdir` (including symlink realpath checks before `mkdir -p`) and require explicit opt-in (`allow_agent_config_files=true`), which emits a warning.
- **Regex scanner scope & binary boundaries**: automated checks catch high-confidence credential filenames (including `rclone.conf`, `.git-credentials`, `_netrc`, `terraform.tfstate*`, `*.tfvars`, `*.p8`, `*.ppk`, `*.ovpn`) and 20 secret patterns with UTF-32/UTF-16/UTF-8 decoding and structural binary-evidence checks (PE, ID3v2, gzip, JPEG, GIF8, RIFF, OggS, `%PDF-`, `ftyp`). They **cannot detect personal data such as ID numbers, invoices, or sensitive photos**, and do **not** inspect inside binary office/media formats (`.docx`, `.xlsx`, `.pptx`, `.pdf`) or unextracted `.zip` archives when `unzip_archives=false` (a warning is emitted). Default Google Workspace exports (`md,csv,pptx,pdf`) keep Docs and Sheets plaintext-scannable. Review Pull Requests (`push_mode: pr`) when ingesting untrusted content.
- **Runner requirements**: pinned `rclone v1.76.1` targets `Linux/x86_64` and `Linux/arm64` GitHub-hosted runners (`ubuntu-latest`, `ubuntu-24.04-arm`) with SHA-256 verification.

## Response Process

This project is maintained independently with no commercial SLA. Valid reports are handled as: reproduce → patch scripts and add regression tests in `tests/` → publish an updated release tag and advisory notes.
