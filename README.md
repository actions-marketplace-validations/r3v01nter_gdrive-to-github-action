# Google Drive to GitHub Sync

Pull files, `.zip` bundles, and native Google Docs from a Google Drive folder into any GitHub repository with SHA256-pinned `rclone`, hardened archive extraction, secret scanning, two-phase snapshot deletion, and optional Pull Request delivery.

Zero lock-in to any single editor, automation tool, or AI agent: if it can place files, `.zip` archives, or Google Docs into a Drive folder, this Action syncs them safely.

## Quick Start (Composite Action)

Add this step to any workflow after checking out your repository:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    fetch-depth: 10

- uses: r3v01nter/Gdrive-to-Github-Action@main # pin a release tag or commit SHA in production
  with:
    gdrive_sa_json: ${{ secrets.GDRIVE_SA_JSON }}
    gdrive_folder_id: ${{ secrets.GDRIVE_FOLDER_ID }}
    target_subdir: "inbox/gdrive"
    export_google_docs: true
    push_mode: pr
```

Need a copy-paste workflow or a one-call wrapper for manual mobile runs? See [examples/caller-action.yml](./examples/caller-action.yml) and [examples/caller-reusable.yml](./examples/caller-reusable.yml) (backed by [.github/workflows/sync-reusable.yml](./.github/workflows/sync-reusable.yml)).

## Setup Requirements

1. Create a Google Cloud Service Account key (JSON) and store it as repository secret `GDRIVE_SA_JSON`.
2. Share only your dedicated Google Drive source folder with that Service Account's `client_email` as **Viewer** (`drive.readonly`).
3. Store the folder's ID from its URL as repository secret `GDRIVE_FOLDER_ID`.
4. Grant workflow permissions: `contents: write` (and `pull-requests: write` when `push_mode: pr`).

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `gdrive_sa_json` | *required* | Google Cloud Service Account JSON key (`drive.readonly`). |
| `gdrive_folder_id` | *required* | Google Drive folder ID (10–128 URL-safe chars). |
| `target_subdir` | `""` | Destination subdir (defaults to `inbox/gdrive`; `.` or `ROOT` targets repo root). |
| `unzip_archives` | `"true"` | Safely extract `.zip` files and skip raw `.zip` archives. |
| `export_google_docs` | `"false"` | Export native Google Docs/Sheets/Slides instead of skipping them. |
| `google_docs_export_formats` | `"md,docx,xlsx,pptx,pdf"` | Ordered export formats for `rclone --drive-export-formats` (Docs default to `.md`). |
| `push_mode` | `"direct"` | `direct` (rebase & push current ref) or `pr` (create branch & open PR). |
| `commit_message` | `""` | Custom commit message (defaults to timestamped `chore(sync)`). |
| `debug_listing` | `"false"` | Print filenames in logs and public mirror-delete preview summaries. |
| `skip_nested_zips` | `"false"` | Warn and skip nested `.zip` archives instead of failing. |
| `mirror_delete` | `"false"` | High-risk two-phase snapshot deletion (`rsync --delete`). |
| `confirm_mirror_delete` | `""` | Run with empty/`PREVIEW` first, then `DELETE:<count>:<sha256_16>`. |
| `max_age` | `""` | Optional `rclone --max-age` filter (e.g. `24h`, `7d`); incompatible with `mirror_delete`. |
| `exempt_github_token_sha256` | `""` | Comma-separated 64-hex SHA-256 allowlist for synthetic `GITHUB_TOKEN` test fixtures. |
| `github_token` | `${{ github.token }}` | Token scoped strictly to opening the PR in `push_mode: pr`. |

## Outputs

| Output | Description |
| :--- | :--- |
| `has_changes` | `'true'` when a commit was pushed, otherwise `'false'`. |
| `delivered_branch` | Target branch that received the commit. |
| `commit_sha` | Short SHA of the delivered commit. |
| `pr_url` | Created Pull Request URL when `push_mode: pr`. |
| `staged_count` | Number of staged files that passed guardrails. |
| `staged_bytes` | Total byte count of staged files. |
| `planned_deletions` | Planned deletion count when `mirror_delete: true`. |
| `delete_snapshot_token` | `DELETE:<count>:<sha256_16>` token when `mirror_delete: true`. |

## Two-Phase Mirror Delete

`mirror_delete` is disabled by default, forbidden on repo root (`.` / `ROOT`), refused on empty pulls, and incompatible with `max_age`:

1. **Preview**: set `mirror_delete: true` with `confirm_mirror_delete: PREVIEW` (or empty). No files are deleted; inspect the Step Summary or `delete_snapshot_token` output. On public repositories, filenames are redacted unless `debug_listing: true`.
2. **Execute**: re-run with `confirm_mirror_delete: DELETE:<count>:<sha256_16>`. Any mismatch aborts with zero deletions.

## Security Guardrails

- **Pinned toolchain**: installs `rclone v1.76.1` (`linux-amd64`) verified by SHA-256 into `RUNNER_TEMP`; external Actions pinned by full commit SHA; `drive.readonly` scope.
- **Double size ceilings**: pre-download and post-download checks enforce 5,000 files / 1 GiB (warnings at 3,000 files / 600 MiB).
- **Hardened ZIP extraction**: CP437→GBK Chinese filename support, path traversal / drive-letter / symlink / `.git` / `.github` blocks, collision rejection (loose-vs-ZIP, ZIP-vs-ZIP, duplicate entries, file-vs-dir), and 64 KiB streaming limits (95 MiB per file / 500 MiB total).
- **Secret & collision scanning**: targeted credential filename regexes (allowing `.env.example`, `token_budget.md`), UTF-16/UTF-8 detection, PE-header binary check (plain text starting with `MZ` is still scanned), single-NUL polyglot defense, 1 MiB overlapping chunk scan across 9 secret classes, Windows case-collision detection (internal and against existing repo files), streaming SHA-256 allowlisting, and zero secret echo.
- **Secret isolation & cleanup**: Drive credentials are scoped only to `validate` and `pull` steps (`0600`, removed on `pull` exit and in `always()`); `github_token` is scoped only to the PR creation step.

## Upstream Compatibility

| Source Pattern | How It Flows In |
| :--- | :--- |
| Loose files & `.zip` bundles | Any manual upload, automation (n8n/Zapier/Apps Script), or Drive-connected AI agent writes directly to the folder. |
| Native Google Docs / Sheets / Slides | Set `export_google_docs: true`; default `md,docx,xlsx,pptx,pdf` exports Docs to Git-diffable Markdown. |
| Unattended / sandboxed agents | Agents never need GitHub write tokens; this Action acts as the security gate before anything enters your repo. |

## Architecture & Development

- `action.yml` — Composite Action entry point and Marketplace metadata.
- `src/validate.sh` — input validation, path normalization, and mutual-exclusion rules.
- `src/pull.sh` — pinned `rclone` install, pre-download ceiling check, and read-only pull.
- `src/guardrails.py` — safe ZIP extraction and all security/size/case/secret guardrails.
- `src/deliver.sh` — two-phase snapshot delete, `rsync`, Git commit/push, Step Summary, and PR creation.

Run tests locally (requires Linux/macOS or bash with `rsync` for `test_deliver.sh`):

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_validate.sh
bash tests/test_deliver.sh
```

See [SECURITY.md](./SECURITY.md) for reporting vulnerabilities and credential rotation guidance. Licensed under [MIT](./LICENSE).
