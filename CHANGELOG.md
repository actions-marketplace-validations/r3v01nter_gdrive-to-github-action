# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.1] - 2026-12-29

### Security
- **[F-01] Binary & NUL-padded secret scan coverage** (`src/guardrails.py`): files classified as binary or NUL-padded are no longer skipped outright; `scan_file_for_secrets()` now streams 1 MiB overlapping chunks extracting printable ASCII and UTF-16LE/BE runs (including files with >8 KiB ASCII headers followed by UTF-16LE/BE tokens) and checks all 20 secret rules.
- **[F-05] Unified snapshot helper binding `HEAD` & POSIX mode** (`src/deliver.sh`): merged `PYDRYSNAP` and `PYSNAP` into a single `compute_snapshot_meta()` helper and added `git rev-parse HEAD` plus POSIX permission bits (`stat.S_IMODE`) for staged and planned-deletion entries so base branch advances or executable-bit flips abort with `SNAPSHOT_MISMATCH`.
- **[F-06] Independent staged file count verification** (`src/deliver.sh`): counts actual regular files in `STAGE_DIR` via `os.lstat`, rejecting any mismatch with `STAGED_COUNT` (`INVALID_INPUT`) and blocking `mirror_delete=true` when the actual count is `0`.
- **[F-07] Content-based `rsync --checksum`** (`src/deliver.sh`): enabled `--checksum` on every `rsync -a` / `rsync -an` comparison and copy so same-size, same-mtime edits are never silently skipped.
- **[F-08] Root-anchored `rsync` excludes** (`src/deliver.sh`): changed `--exclude='.git' --exclude='.github'` to `--exclude='/.git' --exclude='/.github'` across all `rsync` calls to match `guardrails.py` semantics.
- **[F-09 / F-17] Symlink-safe temp dir & escaped secret masking** (`src/pull.sh`, `src/validate.sh`): `pull.sh` now writes `gdrive-sa.json`, `rclone.conf`, `rclone-filter.txt`, and `gdrive_lsf.txt` inside an exclusive `0700` `mktemp -d` directory using `O_EXCL | O_NOFOLLOW` and mode `0600` (immune to pre-planted `RUNNER_TEMP` symlinks). Added `mask_secret()` escaping `%` → `%25`, `\r` → `%0D`, `\n` → `%0A` before `::add-mask::`, and masked every non-empty line of Service Account `private_key`.
- **[F-10] Exact lowercase `push_mode` guard** (`.github/workflows/sync-reusable.yml`): added pre-checkout checks in `sync_direct` and `sync_pr` enforcing exact lowercase `""`/`direct` and `pr` so mixed-case or whitespace-padded inputs fail closed instead of running under the wrong permission scope.
- **[F-11 / F-12] Hardened `live-e2e.yml` scope** (`.github/workflows/live-e2e.yml`): restricted E2E jobs to `github.ref == 'refs/heads/main'` and moved `GH_TOKEN` out of job-level `env:` into cleanup steps only.
- **[F-19] Strict `rclone` filter pattern validation** (`src/validate.sh`, `src/pull.sh`): enforced balanced brace matching (max nesting depth 3) and rejected rules starting with `#`, `;`, `+ `, `- `, or `! `.

### Fixed
- **[F-20] Idempotent PR label sync** (`src/deliver.sh`): `open_pr()` now applies `pr_labels` whenever an open or newly created PR URL exists, including when `PR_TREE_UNCHANGED=true` (missing target-repo labels still warn without failing delivery). Removed unused `pr_mutated` variable (`SC2034`).

### Changed
- **Immutable Supply-Chain Pinning**: pinned both `sync_direct` and `sync_pr` in `.github/workflows/sync-reusable.yml` to the frozen `v1.2.1` runtime commit `80e51fdc5de79df99e58049564b4c5e433b56395` (`action.yml` and `src/` are byte-for-byte identical to `v1.2.1`). Updated `README.md` and all 4 `examples/*.yml` files to `@v1.2.1`.

## [1.2.0] - 2026-12-29

### Added
- **Keyless GCP WIF / OIDC Authentication (`gdrive_access_token`)** (`action.yml`, `src/validate.sh`, `src/pull.sh`, `.github/workflows/sync-reusable.yml`): supports short-lived OAuth2 access tokens (e.g. `google-github-actions/auth` with `token_format: access_token` and `create_credentials_file: false`), strictly mutually exclusive with `gdrive_sa_json` (which is now `required: false`). Tokens are immediately masked with `::add-mask::`, scoped solely to `validate`/`pull` (never passed to `guardrails`/`deliver`/`open_pr` or `GITHUB_OUTPUT`), encoded as JSON into a `0600` temp `rclone.conf` with a 55-minute UTC expiry, and destroyed on exit with zero workspace residue. `sync-reusable.yml` exposes optional `secrets.GDRIVE_ACCESS_TOKEN` without adding `id-token` permissions.
- **Google Shared Drive Support (`gdrive_team_drive_id`)**: validates optional Shared Drive IDs against `^[A-Za-z0-9_-]{8,128}$` and writes `team_drive = ...` into the `0600` temp `rclone.conf` for both auth modes.
- **Fine-Grained Path Filters (`include_patterns` & `exclude_patterns`)**: brace-aware parsing (comma- or newline-separated, max 100 rules, max 256 chars each, control chars blocked) compiled into a `0600` temp `--filter-from` file (excludes first, then includes, trailing `- **`) passed uniformly to `rclone size`, `lsf`, and `copy`.
- **Zero-Write Dry-Run Mode (`dry_run`)**: runs `validate` → `pull` → `guardrails` plus `DIRTY_WORKTREE` checks and read-only `rsync -an` preview (using an empty temp baseline when `target_subdir` does not exist yet — never runs `mkdir -p` or modifies `.git/config`), emits planned addition/update/deletion counts and `delete_snapshot_token` (when `mirror_delete=true`) with public-repo redaction, and exits `0` with `has_changes=false` and `pr_ready=false`.
- **PR Title & Label Customization (`pr_title` & `pr_labels`)**: supports single-line custom PR titles (max 200 chars) and up to 10 comma-separated PR labels (max 50 chars each) passed safely via env/argv; missing target-repo labels emit `::warning::` without failing PR delivery.
- **New Caller Examples**: added `examples/caller-action-wif.yml` (pinned `google-github-actions/auth@9f7340860df7cdfaba9f643d21e26ff0024a5e77 # v3.1.0`, Shared Drive, `exclude_patterns`, custom PR title/labels) and `examples/caller-multi-folder.yml` (isolated multi-folder sync jobs).
- **CI Inputs Parity & Permission Guard** (`.github/workflows/ci.yml`): verifies `GDRIVE_ACCESS_TOKEN` stays scoped to `validate`/`pull`, enforces 100% parity across all non-secret inputs between `action.yml` and `sync-reusable.yml`, and forbids `id-token` permissions on `sync-reusable.yml`.

### Changed
- **Immutable Supply-Chain Pinning**: pinned both `sync_direct` and `sync_pr` in `.github/workflows/sync-reusable.yml` to the frozen `v1.2.0` runtime commit `45fd153d4a79af8ec016dbb78268ba3533d15a03` (`action.yml` and `src/` are byte-for-byte identical to `v1.2.0`). Updated `README.md` and all 4 `examples/*.yml` files to `@v1.2.0`.

### Security
- **Filter + Mirror-Delete Mutual Exclusion** (`src/validate.sh`): rejects `mirror_delete=true` combined with non-empty `include_patterns` or `exclude_patterns` (`INVALID_INPUT`) to prevent deleting excluded repository files.
- **Strict Pattern Error Delivery** (`src/validate.sh`): `parse_patterns()` emits `::error::` annotations on `stderr` so validation diagnostics are never swallowed by command substitution.

## [1.1.0] - 2026-12-29

### Added
- **Manual Public Sandbox E2E Workflow** (`.github/workflows/live-e2e.yml`): `workflow_dispatch`-only workflow (`run_mode: pr | direct`, default `pr`) that runs against dedicated read-only sandbox secrets (`E2E_GDRIVE_SA_JSON` / `E2E_GDRIVE_FOLDER_ID`) on isolated branches, enforces strict 5-point PR creation and idempotency assertions (`Run 1 success`, `https://` `pr_url`, `Run 2 success`, `has_changes=false`, `R2_PR == R1_PR`), and reports cleanup status for PRs and branches in `if: always()`. Exits cleanly with a summary notice when sandbox secrets are not configured.
- **Honest Security Boundaries Documentation** (`README.md`): added a concise `Security Boundaries & Limitations` block clarifying that passing regex scans do not guarantee zero secrets or PII, binary office/media files and unextracted `.zip` archives (`unzip_archives: false`) are not scanned internally, encrypted archives fail closed without cracking, and `push_mode: pr` is recommended for critical repositories or untrusted upstream sources.
- **CI Least-Privilege & 4-Way Outputs Gate** (`.github/workflows/ci.yml`): enforces identical output definitions across `action.yml`, `workflow_call`, `sync_direct`, and `sync_pr`, rejects top-level `pull-requests`/`write-all` permissions in `sync-reusable.yml`, and asserts exact job-level permissions.

### Changed
- **Least-Privilege Split in Reusable Workflow** (`.github/workflows/sync-reusable.yml`): removed top-level `permissions:` and split execution into `sync_direct` (`contents: write` only) and `sync_pr` (`contents: write` + `pull-requests: write`), relaying all 10 `workflow_call.outputs` via `jobs.sync_direct.outputs.<k> || jobs.sync_pr.outputs.<k>`.
- **Immutable Supply-Chain Pinning**: pinned both `sync_direct` and `sync_pr` in `.github/workflows/sync-reusable.yml` to the frozen `v1.1.0` runtime commit `af2f040e83999c553b697e5409d6c545e682be10` (`action.yml` and `src/` are byte-for-byte identical to `v1.1.0`). Updated `README.md` and `examples/*.yml` to `@v1.1.0`, and renamed the Action listing to `GDrive to GitHub Sync` (`gdrive-to-github-sync`).

### Security
- **Worktree Isolation & Precise Staging** (`src/deliver.sh`): added pre-write `DIRTY_WORKTREE` fail-closed checks (empty Git index always required; clean full worktree for root targets; clean `target_subdir` for subdir targets). Non-mirror runs now exclude untracked `.gitignore` hits via `git check-ignore -z --stdin` and stage only synced files via literal NUL-separated pathspecs (`git --literal-pathspecs add --pathspec-from-file=... --pathspec-file-nul`), keeping already-tracked ignored files updatable while never pulling in unrelated dirty files.
- **Full 64-Hex Full-State Mirror Delete Snapshot** (`src/validate.sh`, `src/deliver.sh`): upgraded the two-phase snapshot token from `DELETE:<count>:<sha256_16>` to `DELETE:<count>:<sha256_64>`, binding `target_subdir`, every staged file's streaming SHA-256 content hash, and each planned deletion entry's path, on-disk type/symlink target (via `os.lstat`/`os.readlink` without following symlinks), and content SHA-256. Unresolvable deletion paths (e.g. filenames with newlines or control characters) fail closed with `INVALID_INPUT` (redacted on public repos unless `debug_listing=true`). Recomputed in real time before `rsync --delete` (`SNAPSHOT_MISMATCH` aborts with zero deletions). Legacy 16-hex tokens are now rejected as single-use preview tokens.
- **Allowlist Warning Visibility** (`src/guardrails.py`): upgraded `exempt_github_token_sha256` exact-match log lines from `[INFO]` to `::warning::Allowlist exemption applied (exempt_github_token_sha256 exact SHA256 match): ...`.

## [1.0.0] - 2026-12-29

### Added
- **Composite Action & Reusable Workflow** (`action.yml`, `.github/workflows/sync-reusable.yml`):
  - Single-source-of-truth modular architecture (`src/validate.sh`, `src/pull.sh`, `src/guardrails.py`, `src/deliver.sh`) with Marketplace branding and grouped logs (`::group::`).
  - Full passthrough of all 10 outputs (`has_changes`, `delivered_branch`, `commit_sha`, `pr_url`, `staged_count`, `staged_bytes`, `ignored_count`, `planned_deletions`, `delete_snapshot_token`, `error_code`), verified identical across `action.yml` and `sync-reusable.yml` in CI.
  - Machine-readable `error_code` output enum for AI agents and workflow orchestrators.
  - Optional `GH_TOKEN` secret on `sync-reusable.yml` (non-reserved name, falling back to `github.token`) and `ref: ${{ inputs.target_branch }}` checkout alignment with `persist-credentials: false`.
  - Caller examples for both inline Composite Action (`examples/caller-action.yml`, using `env:` relay without expression injection) and mobile-friendly `workflow_call` (`examples/caller-reusable.yml`).
- **Pinned Read-Only Google Drive Pull (`src/pull.sh`)**:
  - `rclone v1.76.1` downloaded into `RUNNER_TEMP` and verified by pinned SHA-256 for both `linux-amd64` and `linux-arm64` runners.
  - `--fast-list` enabled for `size`, `lsf`, and `copy` calls.
  - Pre-download duplicate relative-path detection (fail-closed `DUPLICATE_DRIVE_PATH`, filenames sanitized and redacted unless `debug_listing=true`).
  - Pre-download and post-download actual-size ceilings (5,000 files / 1 GiB hard limit; warnings at 3,000 files / 600 MiB).
  - Native Google Workspace export defaults to `md,csv,pptx,pdf` (Docs → `.md`, Sheets → `.csv`) so exported text files remain Git-diffable and secret-scannable.
- **Hardened Archive Extraction & Guardrails (`src/guardrails.py`)**:
  - Safe `.zip` extraction with CP437→GBK Chinese filename decoding, path traversal / drive-letter / symlink / NUL-byte blocks, optional `skip_nested_zips`, collision checks (loose-vs-ZIP, ZIP-vs-ZIP, duplicate entries, file-vs-dir), 64 KiB streaming byte ceilings (95 MiB per file / 500 MiB total), and real-time `MAX_STAGED_FILES` (default 5,000) file-count zip-bomb blocking.
  - Fail-closed `GuardrailError` handling for corrupt/invalid/unsupported-compression ZIPs (`CORRUPT_ZIP`) and encrypted/WinZip-AES/password-protected ZIPs (`ENCRYPTED_ZIP`) with zero raw tracebacks.
  - Warning emitted when `unzip_archives=false` stages `.zip` files without internal scanning.
  - Permanent hard blocks for `.git`, `.github`, `.vscode`, `.devcontainer`, `.idea`, `.husky`, `.githooks`, `.gitmodules`, `.gitattributes`, `.gitignore`, `.envrc`, and `.direnv` at any path depth (also enforced against nested `target_subdir` in `src/validate.sh`).
  - Default-blocked AI agent instruction and MCP configuration files (`.mcp.json`, `mcp.json`, `opencode.json`, `opencode.jsonc`, `.cursor/`, `.claude/`, `.gemini/`, `.windsurf/`, `.cline/`, `.roo/`, `.codex/`, `.continue/`, `.junie/`, `.kiro/`, `.amazonq/`, `.opencode/`, `.agent/`, `.agents/`, `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `AGENTS.override.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`, `.roorules`, `.aider.conf.yml`) in both staged files and `target_subdir` (including resolved symlinks), with explicit opt-in `allow_agent_config_files=true`.
  - Windows-safe path validation (forbidden chars, control chars, trailing space/dot, reserved device names) on both staged files and `target_subdir`, `O(depth)` ancestor directory case/file collision checks on `target_subdir`, pre-`mkdir -p` symlink realpath re-validation in `src/deliver.sh`, and directory-level case-collision detection against both staged entries and existing repo paths (`.git`-pruned).
  - High-precision credential filename rules (including `rclone.conf`, `.git-credentials`, `_netrc`, `terraform.tfstate*`, `*.tfvars`, `*.p8`, `*.ppk`, `*.ovpn`).
  - UTF-32/UTF-16 (including odd-length BOM-less UTF-16)/UTF-8 encoding detection, single-NUL polyglot defense, and structural validation + binary-payload evidence checks for PE (`MZ`), ID3v2 (`ID3`), gzip, JPEG, and ASCII-prefix formats (`GIF8`, `RIFF`, `OggS`, `%PDF-`, `ftyp`).
  - Overlapping 1 MiB chunk scanning across 20 secret classes (`GITHUB_TOKEN`, `GOOGLE_API_KEY`, `GOOGLE_OAUTH_CLIENT_SECRET`, `GOOGLE_OAUTH_ACCESS_TOKEN`, `API_KEY_SK`, `AWS_ACCESS_KEY` including `ASIA`, `PRIVATE_KEY` including PGP, `GCP_SA_JSON`, `JWT`, `BEARER_TOKEN`, `DB_URL_PASSWORD`, `STRIPE_KEY`, `SLACK_TOKEN`, `SLACK_WEBHOOK`, `GITLAB_TOKEN`, `HUGGINGFACE_TOKEN`, `NPM_TOKEN`, `PYPI_TOKEN`, `SENDGRID_API_KEY`, `TELEGRAM_BOT_TOKEN`) with zero secret echo and public-repo filename redaction.
  - Streaming SHA-256 allowlist (`exempt_github_token_sha256`) for exact synthetic `GITHUB_TOKEN` test fixtures.
- **Safe Delivery & Idempotent PR Mode (`src/deliver.sh`)**:
  - Two-phase snapshot mirror delete (`mirror_delete=false` default; blocks root target, empty pulls, and `max_age`; `PREVIEW` generates `DELETE:<count>:<sha256_16>`, public listings redacted unless `debug_listing=true`, dynamic tilde fences prevent Markdown escape; exact token required for `LC_ALL=C.UTF-8 rsync --delete` with fixed-prefix `*deleting   ` parsing).
  - Post-`rsync` `.gitignore` silent-loss check using `git check-ignore -z --stdin`, reporting `ignored_count` and emitting `::warning::` when non-zero.
  - Strict `GDRIVE_SA_JSON` schema check (`type == "service_account"`, non-empty `client_email` & `private_key`).
  - Branch safety via `target_branch` and `git symbolic-ref --quiet --short HEAD` (blocks detached HEAD in both `direct` and `pr` modes, plus `*/merge` refs); explicit fetch refspec (`+refs/heads/...:refs/remotes/origin/...`); whitespace-only `commit_message` fallback and NUL rejection.
  - Ephemeral `GIT_ASKPASS` HTTPS authentication using `github_token` (compatible with `actions/checkout` `persist-credentials: false`; never writes credentials to `.git/config`).
  - `push_mode: direct` retries transient non-fast-forward races up to 3 attempts (aborting immediately on merge conflicts or permanent errors).
  - `push_mode: pr` reuses deterministic branch (`pr_branch`, or `sync/gdrive` / subdir slug), skips redundant pushes when remote tree matches `HEAD^{tree}`, updates via `--force-with-lease`, avoids duplicate `gh pr edit` calls when an open PR already matches, and auto-recovers by calling `gh pr create` if a zombie branch has no open PR (emits `pr_ready` / `pr_tree_unchanged`).
  - `sync-reusable.yml` concurrency group keys on `${{ inputs.target_branch || github.ref_name }}` to prevent cross-branch races.
- **CI & Supply Chain**:
  - External Actions pinned to full 40-char commit SHAs.
  - `.github/workflows/sync-reusable.yml` pinned to the frozen `v1.0.0` runtime commit `5d81eb04f8e03d52068736690ff0763a815be747` (`action.yml` and `src/` are byte-for-byte identical to `v1.0.0`).
  - Pinned SHA-256 `actionlint v1.7.12` gate scanning `.github/workflows/*.yml` and `examples/*.yml`.
  - Dual-architecture CI matrix running on both `ubuntu-latest` (AMD64) and `ubuntu-24.04-arm` (ARM64), including live `rclone v1.76.1` SHA-256 verification and binary execution on both architectures.
