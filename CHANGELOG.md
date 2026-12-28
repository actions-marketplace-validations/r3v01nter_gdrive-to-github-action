# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-28

### Added
- **Composite Action & Reusable Workflow** (`action.yml`, `.github/workflows/sync-reusable.yml`):
  - Single-source-of-truth modular architecture (`src/validate.sh`, `src/pull.sh`, `src/guardrails.py`, `src/deliver.sh`) with Marketplace branding and grouped logs (`::group::`).
  - Full passthrough of all 9 outputs (`has_changes`, `delivered_branch`, `commit_sha`, `pr_url`, `staged_count`, `staged_bytes`, `ignored_count`, `planned_deletions`, `delete_snapshot_token`), verified identical across `action.yml` and `sync-reusable.yml` in CI.
  - Caller examples for both inline Composite Action (`examples/caller-action.yml`) and mobile-friendly `workflow_call` (`examples/caller-reusable.yml`).
- **Pinned Read-Only Google Drive Pull (`src/pull.sh`)**:
  - `rclone v1.76.1` downloaded into `RUNNER_TEMP` and verified by pinned SHA-256 for both `linux-amd64` and `linux-arm64` runners.
  - `--fast-list` enabled for `size`, `lsf`, and `copy` calls.
  - Pre-download duplicate relative-path detection (fail-closed, filenames redacted unless `debug_listing=true`).
  - Pre-download and post-download actual-size ceilings (5,000 files / 1 GiB hard limit; warnings at 3,000 files / 600 MiB).
  - Native Google Workspace export defaults to `md,csv,pptx,pdf` (Docs → `.md`, Sheets → `.csv`) so exported text files remain Git-diffable and secret-scannable.
- **Hardened Archive Extraction & Guardrails (`src/guardrails.py`)**:
  - Safe `.zip` extraction with CP437→GBK Chinese filename decoding, path traversal / drive-letter / symlink / NUL-byte / `.git` / `.github` blocks, optional `skip_nested_zips`, collision checks (loose-vs-ZIP, ZIP-vs-ZIP, duplicate entries, file-vs-dir), and 64 KiB streaming byte ceilings (95 MiB per file / 500 MiB total).
  - Fail-closed `GuardrailError` handling for corrupt/invalid ZIPs (`zipfile.BadZipFile`) and encrypted/password-protected ZIPs (`flag_bits & 0x1` or extraction-time `RuntimeError`) with zero raw tracebacks.
  - Warning emitted when `unzip_archives=false` stages `.zip` files without internal scanning.
  - High-precision credential filename rules (preserving safe docs like `.env.example` and `token_budget.md`).
  - UTF-16/UTF-8 encoding detection, single-NUL polyglot defense, and structural validation + binary-payload evidence checks for PE (`MZ`), ID3v2 (`ID3`), and ASCII-prefix formats (`GIF8`, `RIFF`, `OggS`, `%PDF-`, `ftyp`).
  - Overlapping 1 MiB chunk scanning across 15 secret classes (`GITHUB_TOKEN`, `GOOGLE_API_KEY`, `API_KEY_SK`, `AWS_ACCESS_KEY`, `PRIVATE_KEY` including PGP, `GCP_SA_JSON`, `JWT`, `BEARER_TOKEN`, `DB_URL_PASSWORD`, `STRIPE_KEY`, `SLACK_TOKEN`, `GITLAB_TOKEN`, `HUGGINGFACE_TOKEN`, `NPM_TOKEN`, `SENDGRID_API_KEY`) with zero secret echo.
  - `.git`-pruned Windows case-collision detection against both staged files and existing repo files.
  - Streaming SHA-256 allowlist (`exempt_github_token_sha256`) for exact synthetic `GITHUB_TOKEN` test fixtures.
- **Safe Delivery & Branch Protection Support (`src/deliver.sh`)**:
  - Two-phase snapshot mirror delete (`mirror_delete=false` default; blocks root target, empty pulls, and `max_age` combinations; `PREVIEW` generates `DELETE:<count>:<sha256_16>`, public listings redacted unless `debug_listing=true`; exact token required for `LC_ALL=C.UTF-8 rsync --delete` with fixed-prefix `*deleting   ` parsing).
  - Post-`rsync` `.gitignore` silent-loss check using `git check-ignore -z --stdin`, reporting `ignored_count` and emitting `::warning::` when non-zero.
  - Branch safety via `target_branch` and `git symbolic-ref --quiet --short HEAD` (blocks detached HEAD and `*/merge` refs).
  - Ephemeral `GIT_ASKPASS` HTTPS authentication using `github_token` (compatible with `actions/checkout` `persist-credentials: false`; never writes credentials to `.git/config`).
  - `push_mode: direct` retries transient non-fast-forward races up to 3 attempts (aborting immediately on merge conflicts or permanent errors such as 403 / branch protection / rule violations).
  - `push_mode: pr` creates a `sync/gdrive-*` branch and opens a Pull Request with actionable guidance if repository Actions PR permissions are disabled.
- **Security & Supply Chain**:
  - External Actions pinned to full 40-char commit SHAs.
  - `.github/workflows/sync-reusable.yml` pinned to the frozen `v1.0.0` runtime commit `20e3d5e05971b3e90a243961ea38ee98d98c40e6` (byte-for-byte identical `action.yml` and `src/`).
  - Minimal secret scoping and `always()` cleanup of temporary Drive credentials and staging directories.
