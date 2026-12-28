# Google Drive to GitHub Sync

[![CI](https://github.com/r3v01nter/gdrive-to-github-action/actions/workflows/ci.yml/badge.svg)](https://github.com/r3v01nter/gdrive-to-github-action/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Pull files, `.zip` bundles, and native Google Docs from a Google Drive folder into any GitHub repository with SHA256-pinned `rclone`, hardened archive extraction, secret scanning, two-phase snapshot deletion, and optional Pull Request delivery.

```mermaid
flowchart LR
    U["Upstream\n(AI Agents / Mobile / Automation)"] --> D["Google Drive Folder\n(drive.readonly)"]
    D --> P["Pinned rclone v1.76.1\n(SHA-256 + --fast-list + Dup Check)"]
    P --> G["Guardrails Firewall\n(Safe Unzip / 15 Secret Rules / Case)"]
    G --> R["Deliver Gate\n(Snapshot Delete / .gitignore Check)"]
    R --> GH["GitHub Repo\n(Direct Retry or PR)"]
```

## Quick Start (Composite Action)

Add this step to any workflow after checking out your repository:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 10

- uses: r3v01nter/gdrive-to-github-action@v1.0.0 # pin a full 40-char commit SHA in high-security production
  with:
    gdrive_sa_json: ${{ secrets.GDRIVE_SA_JSON }}
    gdrive_folder_id: ${{ secrets.GDRIVE_FOLDER_ID }}
    target_subdir: "inbox/gdrive"
    export_google_docs: true
    push_mode: pr
```

Need a full workflow or a one-call wrapper for manual mobile runs? See [examples/caller-action.yml](./examples/caller-action.yml) and [examples/caller-reusable.yml](./examples/caller-reusable.yml) (backed by [.github/workflows/sync-reusable.yml](./.github/workflows/sync-reusable.yml)).

## Setup Requirements

1. Create a Google Cloud Service Account JSON key and store it as secret `GDRIVE_SA_JSON`.
2. Share only your dedicated source folder with the Service Account `client_email` as **Viewer** (`drive.readonly`).
3. Store the folder ID from its URL as secret `GDRIVE_FOLDER_ID`.
4. Grant workflow permissions: `contents: write` (and `pull-requests: write` when `push_mode: pr`). For `push_mode: pr`, also enable `Allow GitHub Actions to create and approve pull requests` under `Settings → Actions → General → Workflow permissions`.

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `gdrive_sa_json` | *required* | Google Cloud Service Account JSON key (`drive.readonly`). |
| `gdrive_folder_id` | *required* | Google Drive folder ID (10–128 URL-safe chars). |
| `target_subdir` | `""` | Destination subdir (defaults to `inbox/gdrive`; `.` or `ROOT` targets repo root). |
| `target_branch` | `""` | Optional expected branch name (defaults to actual checked-out branch; aborts on mismatch or detached HEAD). |
| `unzip_archives` | `"true"` | Safely extract `.zip` files and skip raw `.zip` archives. |
| `export_google_docs` | `"false"` | Export native Google Docs/Sheets/Slides instead of skipping them. |
| `google_docs_export_formats` | `"md,csv,pptx,pdf"` | Ordered export formats (Docs → `.md`, Sheets → `.csv`, Slides → `.pptx`). |
| `push_mode` | `"direct"` | `direct` (smart rebase & push retry) or `pr` (create branch & open PR). |
| `commit_message` | `""` | Custom commit message (defaults to timestamped `chore(sync)`). |
| `debug_listing` | `"false"` | Print filenames in logs and public preview/duplicate/ignored diagnostics. |
| `skip_nested_zips` | `"false"` | Warn and skip nested `.zip` archives instead of failing. |
| `mirror_delete` | `"false"` | High-risk two-phase snapshot deletion (`rsync --delete`). |
| `confirm_mirror_delete` | `""` | Run with empty/`PREVIEW` first, then `DELETE:<count>:<sha256_16>`. |
| `max_age` | `""` | Optional `rclone --max-age` filter (e.g. `24h`, `7d`); incompatible with `mirror_delete`. |
| `exempt_github_token_sha256` | `""` | Comma-separated 64-hex SHA-256 allowlist for synthetic `GITHUB_TOKEN` test fixtures. |
| `github_token` | `${{ github.token }}` | Used for HTTPS Git auth (`GIT_ASKPASS`, works with `persist-credentials: false`) and PR creation. |

> **Usage boundaries:** When calling this Composite Action directly, pass `target_subdir: ${{ vars.TARGET_SUBDIR }}` explicitly for repo-variable fallback (`sync-reusable.yml` reads `vars.TARGET_SUBDIR` automatically). When `target_subdir` is `.` or `ROOT`, `git add -A -- "."` stages the entire working tree—ensure earlier steps leave no unignored temporary artifacts behind.

## Outputs

| Output | Description |
| :--- | :--- |
| `has_changes` | `'true'` when a commit was pushed, otherwise `'false'`. |
| `delivered_branch` | Target branch that received the commit. |
| `commit_sha` | Short SHA of the delivered commit. |
| `pr_url` | Created Pull Request URL when `push_mode: pr`. |
| `staged_count` | Number of staged files that passed guardrails. |
| `staged_bytes` | Total byte count of staged files. |
| `ignored_count` | Number of staged files skipped by `.gitignore` during `git add`. |
| `planned_deletions` | Planned deletion count when `mirror_delete: true`. |
| `delete_snapshot_token` | `DELETE:<count>:<sha256_16>` token when `mirror_delete: true`. |

## Two-Phase Mirror Delete

`mirror_delete` is disabled by default, forbidden on repo root (`.` / `ROOT`), refused on empty pulls, and incompatible with `max_age`:

1. **Preview**: set `mirror_delete: true` with `confirm_mirror_delete: PREVIEW` (or empty). No files are deleted; inspect the Step Summary or `delete_snapshot_token` output. On public repositories, filenames are redacted unless `debug_listing: true`.
2. **Execute**: re-run with `confirm_mirror_delete: DELETE:<count>:<sha256_16>`. Any mismatch aborts with zero deletions.

## Security Guardrails

- **Pinned toolchain**: `rclone v1.76.1` (`linux-amd64` and `linux-arm64`) verified by SHA-256 inside `RUNNER_TEMP` with `--fast-list`; external Actions pinned by full commit SHA; `drive.readonly` scope.
- **Duplicate & size gates**: rejects duplicate Drive relative paths before download; enforces 5,000 files / 1 GiB ceilings before and after download (warnings at 3,000 / 600 MiB).
- **Hardened ZIP extraction**: CP437→GBK Chinese filenames, traversal / drive-letter / symlink / `.git` / `.github` blocks, collision rejection (loose-vs-ZIP, ZIP-vs-ZIP, duplicates, file-vs-dir), and 64 KiB streaming limits (95 MiB per file / 500 MiB total).
- **Secret & collision scanning**: targeted credential filename regexes, UTF-16/UTF-8 detection, structural PE/ID3v2/ASCII-magic checks (plaintext `MZ`, `ID3`, `GIF8`, `RIFF`, `OggS`, `%PDF-`, `ftyp` are still scanned), single-NUL polyglot defense, 1 MiB overlapping chunk scan across 15 secret classes, `.git`-pruned Windows case-collision detection, streaming SHA-256 allowlisting, and zero secret echo. Binary office files (`.docx`, `.xlsx`, `.pptx`, `.pdf`) and unextracted `.zip` archives (`unzip_archives: false`, emits warning) are not inspected internally.
- **Secret isolation & cleanup**: Drive credentials are scoped only to `validate`/`pull` (`0600`, deleted on exit and in `always()`); `github_token` is scoped only to `deliver` (via ephemeral `GIT_ASKPASS`, never written to `.git/config`) and `open_pr`.

## Upstream Compatibility

| Input Track | Compatible Ecosystem |
| :--- | :--- |
| Loose files & `.zip` bundles | Claude, Grok, Manus, Meta Muse, Mistral Vibe, Google Drive MCP, n8n/Zapier, or manual mobile uploads writing to the Drive folder. |
| Native Google Docs & Sheets | Gemini, ChatGPT, or Google Workspace Docs/Sheets/Slides (default `md,csv,pptx,pdf` keeps Docs and Sheets Git-diffable and secret-scannable). |
| Zero-token firewall | Cloud agents never need GitHub write credentials; this Action gates everything before commit. |

## Architecture & Development

- `action.yml` — Composite Action entry point and Marketplace metadata.
- `src/validate.sh` — input validation, path/branch normalization, and mutual-exclusion rules.
- `src/pull.sh` — pinned `rclone` (`amd64`/`arm64`), `--fast-list`, duplicate-path check, ceiling check, and read-only pull.
- `src/guardrails.py` — safe ZIP extraction and all security/size/case/secret guardrails.
- `src/deliver.sh` — two-phase snapshot delete, `.gitignore` loss check, `rsync`, `GIT_ASKPASS` auth, smart push retry, Step Summary, and PR creation.

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_validate.sh
bash tests/test_pull.sh
bash tests/test_deliver.sh
```

See [CHANGELOG.md](./CHANGELOG.md) for release notes and [SECURITY.md](./SECURITY.md) for vulnerability reporting and credential rotation. Licensed under [MIT](./LICENSE).
