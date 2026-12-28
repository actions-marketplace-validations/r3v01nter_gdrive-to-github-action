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
- **Minimal token scope**: Drive secrets are scoped strictly to input validation and download steps (`0600`, deleted on step exit and via `if: always()`). `github_token` is scoped strictly to `deliver` (via an ephemeral `GIT_ASKPASS` script reading from env, never written to `.git/config` or argv) and the Pull Request creation step.
- **Public repository summaries**: `mirror_delete=true` snapshot previews, Drive duplicate-path errors, and `.gitignore` drop warnings redact filenames on public repositories unless `debug_listing=true` is explicitly enabled.
- **Regex scanner scope & binary boundaries**: automated checks catch high-confidence credential filenames and 15 secret patterns, but **cannot detect personal data such as ID numbers, invoices, or sensitive photos**, and do **not** inspect inside binary office/media formats (`.docx`, `.xlsx`, `.pptx`, `.pdf`) or unextracted `.zip` archives when `unzip_archives=false` (a warning is emitted). Default Google Workspace exports (`md,csv,pptx,pdf`) keep Docs and Sheets plaintext-scannable. Review Pull Requests (`push_mode: pr`) when ingesting untrusted content.
- **Runner requirements**: pinned `rclone v1.76.1` targets `Linux/x86_64` and `Linux/arm64` GitHub-hosted runners (e.g., `ubuntu-latest`, `ubuntu-24.04-arm`) with SHA-256 verification.

## Response Process

This project is maintained independently with no commercial SLA. Valid reports are handled as: reproduce → patch scripts and add regression tests in `tests/` → publish an updated release tag and advisory notes.
