# Google Drive to GitHub Sync

[![CI](https://github.com/r3v01nter/gdrive-to-github-action/actions/workflows/ci.yml/badge.svg)](https://github.com/r3v01nter/gdrive-to-github-action/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/r3v01nter/gdrive-to-github-action)](https://github.com/r3v01nter/gdrive-to-github-action/releases/latest)
[![Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-GDrive%20to%20GitHub%20Sync-blue?logo=github)](https://github.com/marketplace/actions/gdrive-to-github-sync)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Pull files, `.zip` bundles, and native Google Docs from a Google Drive folder into any GitHub repository with SHA256-pinned `rclone`, hardened archive extraction, AI rules-file backdoor protection, secret scanning, two-phase snapshot deletion, and idempotent Pull Request delivery.

```mermaid
flowchart LR
    U["Upstream\n(AI Agents / Mobile / Automation)"] --> D["Google Drive Folder\n(drive.readonly)"]
    D --> P["Pinned rclone v1.76.1\n(SHA-256 + --fast-list + Dup Check)"]
    P --> G["Guardrails Firewall\n(Safe Unzip / Rules & Win / 20 Secrets)"]
    G --> R["Deliver Gate\n(Snapshot Delete / .gitignore Check)"]
    R --> GH["GitHub Repo\n(Direct Retry or Idempotent PR)"]
```

## Quick Start (Composite Action)

Add this step to any workflow after checking out your repository:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 10
    persist-credentials: false

- uses: r3v01nter/gdrive-to-github-action@v1.2.0 # pin a full 40-char commit SHA in high-security production
  with:
    gdrive_sa_json: ${{ secrets.GDRIVE_SA_JSON }}
    gdrive_folder_id: ${{ secrets.GDRIVE_FOLDER_ID }}
    target_subdir: "inbox/gdrive"
    export_google_docs: true
    push_mode: pr
```

For keyless **GCP Workload Identity Federation (WIF / OIDC)** without JSON keys (requires `id-token: write` on the caller job):

```yaml
- id: auth
  uses: google-github-actions/auth@9f7340860df7cdfaba9f643d21e26ff0024a5e77 # v3.1.0
  with:
    workload_identity_provider: ${{ vars.GCP_WIF_PROVIDER }}
    service_account: ${{ vars.GCP_SERVICE_ACCOUNT }}
    token_format: "access_token"
    access_token_scopes: "https://www.googleapis.com/auth/drive.readonly"
    create_credentials_file: false
- uses: r3v01nter/gdrive-to-github-action@v1.2.0
  with:
    gdrive_access_token: ${{ steps.auth.outputs.access_token }}
    gdrive_folder_id: ${{ secrets.GDRIVE_FOLDER_ID }}
    push_mode: pr
```

Examples: [caller-action.yml](./examples/caller-action.yml) | [caller-action-wif.yml](./examples/caller-action-wif.yml) | [caller-multi-folder.yml](./examples/caller-multi-folder.yml) | [caller-reusable.yml](./examples/caller-reusable.yml) (backed by [.github/workflows/sync-reusable.yml](./.github/workflows/sync-reusable.yml)).

## Setup Requirements

1. Create a Google Cloud Service Account JSON key and store it as secret `GDRIVE_SA_JSON`.
2. Share only your dedicated source folder with the Service Account `client_email` as **Viewer** (`drive.readonly`).
3. Store the folder ID from its URL as secret `GDRIVE_FOLDER_ID`.
4. Grant workflow permissions: `contents: write` (and `pull-requests: write` when `push_mode: pr`). For `push_mode: pr`, also enable `Allow GitHub Actions to create and approve pull requests` under `Settings → Actions → General → Workflow permissions`.
5. Optional custom token for reusable workflows: pass a PAT/App token via secret `GH_TOKEN` (avoids the reserved `GITHUB_*` secret prefix; defaults to `github.token`).

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `gdrive_sa_json` | `""` | Google Cloud Service Account JSON key (`type: service_account`, `client_email`, `private_key`). Mutually exclusive with `gdrive_access_token`. |
| `gdrive_access_token` | `""` | Short-lived OAuth2 access token for keyless GCP WIF (`google-github-actions/auth`, `create_credentials_file: false`). Mutually exclusive with `gdrive_sa_json`. |
| `gdrive_folder_id` | *required* | Google Drive folder ID (10–128 URL-safe chars). |
| `gdrive_team_drive_id` | `""` | Optional Google Shared Drive (Team Drive) ID (8–128 URL-safe chars). |
| `include_patterns` | `""` | Comma- or newline-separated `rclone` glob includes (brace-aware; incompatible with `mirror_delete`). |
| `exclude_patterns` | `""` | Comma- or newline-separated `rclone` glob excludes (brace-aware; incompatible with `mirror_delete`). |
| `dry_run` | `"false"` | Full validate/pull/guardrails + read-only diff & summary; never creates directories, commits, pushes, or opens PRs. |
| `target_subdir` | `""` | Destination subdir (defaults to `inbox/gdrive`; `.` or `ROOT` targets repo root; nested protected dirs blocked). |
| `target_branch` | `""` | Optional expected branch (auto-checked out by `sync-reusable.yml`; aborts on mismatch or detached HEAD). |
| `pr_branch` | `""` | Optional deterministic PR branch for `push_mode: pr` (defaults to `sync/gdrive` or a slug per `target_subdir`). |
| `pr_title` | `""` | Optional custom single-line PR title (max 200 chars). |
| `pr_labels` | `""` | Optional comma-separated PR labels (max 10 labels, 50 chars each; missing labels warn without failing). |
| `unzip_archives` | `"true"` | Safely extract `.zip` files and skip raw `.zip` archives. |
| `export_google_docs` | `"false"` | Export native Google Docs/Sheets/Slides instead of skipping them. |
| `google_docs_export_formats` | `"md,csv,pptx,pdf"` | Ordered export formats (Docs → `.md`, Sheets → `.csv`, Slides → `.pptx`). |
| `push_mode` | `"direct"` | `direct` (smart rebase & push retry) or `pr` (reuse deterministic branch & create/update PR). |
| `commit_message` | `""` | Custom commit message (whitespace-only falls back to timestamped `chore(sync)`). |
| `debug_listing` | `"false"` | Print sanitized filenames in logs and public preview/duplicate/ignored diagnostics. |
| `skip_nested_zips` | `"false"` | Warn and skip nested `.zip` archives instead of failing. |
| `allow_agent_config_files` | `"false"` | Opt-in to allow AI rules / MCP config files (`CLAUDE.md`, `AGENTS.md`, `.mcp.json`, `.cursor/`, etc.) with a warning. |
| `mirror_delete` | `"false"` | High-risk two-phase snapshot deletion (`rsync --delete`). |
| `confirm_mirror_delete` | `""` | Run with empty/`PREVIEW` first, then `DELETE:<count>:<sha256_64>`. |
| `max_age` | `""` | Optional `rclone --max-age` filter (e.g. `24h`, `7d`); incompatible with `mirror_delete`. |
| `exempt_github_token_sha256` | `""` | Comma-separated 64-hex SHA-256 allowlist for synthetic `GITHUB_TOKEN` test fixtures. |
| `github_token` | `${{ github.token }}` | Used for HTTPS Git auth (`GIT_ASKPASS`, works with `persist-credentials: false`) and PR create/update. |

> **Usage boundaries:** Callers using the Composite Action directly should pass `target_subdir: ${{ vars.TARGET_SUBDIR }}` explicitly for repo-variable fallback (`sync-reusable.yml` reads it automatically). Pre-write checks require an empty Git index and a clean target directory (or clean full worktree when `target_subdir` is `.`/`ROOT`), failing closed with `DIRTY_WORKTREE` otherwise; non-mirror runs stage only synced paths via literal NUL-separated pathspecs.

## Outputs

| Output | Description |
| :--- | :--- |
| `has_changes` | `'true'` when a new commit was pushed (false on no-op or identical PR tree). |
| `delivered_branch` | Target branch that received the commit (or matching PR branch). |
| `commit_sha` | Short SHA of the delivered (or matching PR) commit. |
| `pr_url` | Created, updated, or reused Pull Request URL when `push_mode: pr` (`pr_ready='true'`). |
| `staged_count` | Number of staged files that passed guardrails. |
| `staged_bytes` | Total byte count of staged files. |
| `ignored_count` | Number of staged files skipped by `.gitignore` during `git add`. |
| `planned_deletions` | Planned deletion count when `mirror_delete: true`. |
| `delete_snapshot_token` | `DELETE:<count>:<sha256_64>` full-state token when `mirror_delete: true`. |
| `error_code` | Machine-readable failure enum (e.g. `SECRET_DETECTED`, `CORRUPT_ZIP`, `AGENT_CONFIG_BLOCKED`, `DUPLICATE_DRIVE_PATH`); empty string on success. Use `if: always()` / `if: failure()` in downstream jobs to read on failure. |

## Two-Phase Mirror Delete

`mirror_delete` is disabled by default, forbidden on repo root (`.` / `ROOT`), refused on empty pulls, and incompatible with `max_age`:

1. **Preview**: set `mirror_delete: true` with `confirm_mirror_delete: PREVIEW` (or empty). No files are deleted; inspect the Step Summary or `delete_snapshot_token` output. On public repositories, filenames are redacted unless `debug_listing: true`.
2. **Execute**: re-run with `confirm_mirror_delete: DELETE:<count>:<sha256_64>`. The 64-hex SHA-256 binds `target_subdir`, every staged file hash, and each planned deletion entry's path, type/symlink target, and content SHA-256; any mismatch aborts with zero deletions (`SNAPSHOT_MISMATCH`). Unresolvable paths (e.g. newlines/control chars) fail closed (`INVALID_INPUT`).

## Security Guardrails

- **Pinned multi-arch toolchain**: `rclone v1.76.1` (`linux-amd64` and `linux-arm64`) verified by SHA-256 inside `RUNNER_TEMP` with `--fast-list`; external Actions pinned by full commit SHA; `drive.readonly` scope.
- **Duplicate & size gates**: rejects duplicate Drive relative paths before download; enforces 5,000 files / 1 GiB ceilings before and after download (warnings at 3,000 / 600 MiB) plus a 5,000-file `MAX_STAGED_FILES` ceiling during extraction to stop file-count zip bombs.
- **Hardened ZIP extraction & Windows safety**: CP437→GBK Chinese filenames, traversal / drive-letter / symlink / NUL-byte blocks, corrupt/encrypted ZIP fail-closed errors, optional `skip_nested_zips`, collision rejection (loose-vs-ZIP, ZIP-vs-ZIP, duplicates, file-vs-dir), 64 KiB streaming limits (95 MiB per file / 500 MiB total), Windows invalid chars / trailing space or dot / reserved device name checks, and directory-level case-collision detection.
- **Backdoor & IDE RCE defense**: permanently blocks `.git`, `.github`, `.vscode`, `.devcontainer`, `.idea`, `.husky`, `.githooks`, `.gitmodules`, `.gitattributes`, `.gitignore`, `.envrc`, and `.direnv` at any depth. Blocks AI rules and MCP configs (`.mcp.json`, `mcp.json`, `opencode.json`, `opencode.jsonc`, `.cursor/`, `.claude/`, `.gemini/`, `.windsurf/`, `.cline/`, `.roo/`, `.codex/`, `.continue/`, `.junie/`, `.kiro/`, `.amazonq/`, `.opencode/`, `.agent/`, `.agents/`, `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `AGENTS.override.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.roorules`, `.aider.conf.yml`) in both staged files and `target_subdir` (including resolved symlinks) unless `allow_agent_config_files: true`.
- **Secret scanning & log hygiene**: credential filename regexes (including `rclone.conf`, `.git-credentials`, `_netrc`, `*.tfstate`, `*.tfvars`, `*.p8`, `*.ppk`, `*.ovpn`), UTF-32/UTF-16/UTF-8 detection, structural + binary-evidence checks for PE/ID3v2/gzip/JPEG/ASCII magics, single-NUL polyglot defense, 1 MiB overlapping scan across 20 secret classes, `.git`-pruned case-collision checks, workflow-command/tilde-fence sanitization, public-repo filename redaction, and zero secret echo.
- **Secret isolation & cleanup**: Drive credentials (`gdrive_sa_json` or masked `gdrive_access_token`) are scoped only to `validate`/`pull` (`0600` temp files in `RUNNER_TEMP`, deleted on exit and in `always()`, zero workspace key residue); `github_token` is scoped only to `deliver` (via ephemeral `GIT_ASKPASS`, never written to `.git/config`) and `open_pr`. Direct Composite Action `direct` runs need only `contents: write`. In `sync-reusable.yml`, `sync_direct` runtime tokens hold only `contents: write` while `pull-requests: write` is isolated to `sync_pr` and no `id-token` permission is added (due to GitHub Actions `workflow_call` static validation, callers must still declare the union of permissions requested by the reusable workflow).

> **Security Boundaries & Limitations:**
> - A passing scan does **not** guarantee files are secret-free: regexes cannot catch unknown/custom credential formats or PII (IDs, invoices, private photos).
> - Binary office/media files (`.docx`, `.xlsx`, `.pptx`, `.pdf`) and unextracted `.zip` archives (`unzip_archives: false`) are **not** inspected internally.
> - Encrypted or password-protected archives fail closed (`ENCRYPTED_ZIP`) and are never cracked or scanned.
> - For critical repositories or untrusted upstream sources, use `push_mode: pr` and review diffs before merging.

## Upstream Compatibility

| Input Track | Compatible Ecosystem |
| :--- | :--- |
| Loose files & `.zip` bundles | Claude, Grok, Manus, Meta Muse, Mistral Vibe, Google Drive MCP, n8n/Zapier, or manual mobile uploads writing to the Drive folder. |
| Native Google Docs & Sheets | Gemini, ChatGPT, or Google Workspace Docs/Sheets/Slides (default `md,csv,pptx,pdf` keeps Docs and Sheets Git-diffable and secret-scannable). |
| Zero-token firewall | Cloud agents never need GitHub write credentials; this Action gates everything before commit. |

## Architecture & Development

- `action.yml` — Composite Action entry point and Marketplace metadata.
- `src/validate.sh` — SA JSON schema, path/branch/nested-protected-dir validation, and mutual-exclusion rules.
- `src/pull.sh` — pinned `rclone` (`amd64`/`arm64`), `--fast-list`, duplicate-path check, ceiling check, and read-only pull.
- `src/guardrails.py` — safe ZIP extraction, backdoor/Windows/file-count/secret/case guardrails, and public redaction.
- `src/deliver.sh` — two-phase snapshot delete, `.gitignore` loss check, `rsync`, `GIT_ASKPASS` auth, smart push retry, idempotent PR branch/update, and safe Step Summary.

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_validate.sh
bash tests/test_pull.sh
bash tests/test_deliver.sh
```

See [CHANGELOG.md](./CHANGELOG.md) for release notes and [SECURITY.md](./SECURITY.md) for vulnerability reporting and credential rotation. Maintainers can trigger [.github/workflows/live-e2e.yml](./.github/workflows/live-e2e.yml) manually for isolated Drive + GitHub sandbox E2E verification. Licensed under [MIT](./LICENSE).
