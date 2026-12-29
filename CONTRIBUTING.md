# Contributing

Thanks for helping improve `gdrive-to-github-action`.

## Local Checks

Before opening a Pull Request, run the full local test suite (Linux/macOS or WSL2 recommended for shell suites):

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_validate.sh
bash tests/test_pull.sh
bash tests/test_deliver.sh
```

Dual-architecture CI (`.github/workflows/ci.yml`) additionally runs:
- YAML/schema/secret-hygiene/input-forwarding checks
- Pinned `actionlint v1.7.12`
- `bash -n` and `shellcheck --severity=warning`
- Live `rclone v1.76.1` SHA-256 verification and `:local:` filter integration tests on both `ubuntu-latest` (AMD64) and `ubuntu-24.04-arm` (ARM64)

## Two-Step Immutable SHA Release Process

Never commit mutable branch references or unpinned tags into release templates:

1. **Commit A (frozen runtime)**: merge code/test/governance changes to `main` and wait for dual-arch CI to pass on `<FROZEN_SHA>`.
2. **Commit B (SHA pin, zero edits to `action.yml` or `src/`)**: pin `.github/workflows/sync-reusable.yml`, `README.md` Quick Start, and inline examples to `<FROZEN_SHA> # vX.Y.Z`, update `CHANGELOG.md`, push to `main`, and verify `compare/<FROZEN_SHA>...HEAD` reports zero edits under `action.yml` or `src/`.
3. **Annotated tag & GitHub Release**: create an annotated tag (`git tag -a vX.Y.Z -m "vX.Y.Z"` or via GitHub Releases UI) on Commit B, publish the release, and verify the floating major tag `vX` only when ready.

Please do not paste real tokens, Service Account JSON keys, or private Drive file contents into issues, PRs, or fixtures.
