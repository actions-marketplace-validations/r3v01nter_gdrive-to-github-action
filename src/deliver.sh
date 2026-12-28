#!/usr/bin/env bash
set -euo pipefail

# Deliver staged files into the repository using two-phase snapshot mirror deletion,
# rsync, git commit/push (direct or PR branch), Step Summary reporting, and optional PR creation.

emit_output() {
  local key="$1"
  local value="$2"
  if [[ "${value}" == *$'\n'* || "${value}" == *$'\r'* ]]; then
    echo "::error::Refusing to emit multi-line value for output '${key}'."
    exit 1
  fi
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "${key}" "${value}" >> "${GITHUB_OUTPUT}"
  fi
}

open_pr() {
  if [ -z "${GH_TOKEN:-}" ]; then
    echo "::error::GH_TOKEN is required to open a Pull Request."
    exit 1
  fi
  if [ -z "${PR_HEAD:-}" ] || [ -z "${PR_COMMIT:-}" ] || [ -z "${GITHUB_REF_NAME:-}" ]; then
    echo "::error::PR_HEAD, PR_COMMIT, and GITHUB_REF_NAME must be set for --open-pr."
    exit 1
  fi
  local display_target="${CLEAN_SUBDIR:-.}"
  local pr_title="chore(sync): Google Drive delivery (${PR_COMMIT})"
  local pr_body="Automated sync from Google Drive (run \`${GITHUB_RUN_ID:-local}\`, commit \`${PR_COMMIT}\`, target \`${display_target}\`). Review before merging."
  local pr_url err_file err_msg
  err_file="$(mktemp)"
  if ! pr_url="$(gh pr create --base "${GITHUB_REF_NAME}" --head "${PR_HEAD}" --title "${pr_title}" --body "${pr_body}" 2>"${err_file}")"; then
    err_msg="$(cat "${err_file}")"
    rm -f "${err_file}"
    if printf '%s' "${err_msg}" | grep -qi 'not permitted to create or approve pull requests'; then
      echo "::error::Branch '${PR_HEAD}' has been pushed to remote, but GitHub Actions is not allowed to create Pull Requests in this repository. Enable 'Allow GitHub Actions to create and approve pull requests' under Settings → Actions → General → Workflow permissions (or switch to push_mode: direct)."
    else
      echo "::error::Failed to create Pull Request for branch '${PR_HEAD}': ${err_msg}"
    fi
    exit 1
  fi
  rm -f "${err_file}"
  echo "[INFO] Created PR: ${pr_url}"
  emit_output "pr_url" "${pr_url}"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo ""
      echo "Pull Request: ${pr_url}"
    } >> "${GITHUB_STEP_SUMMARY}"
  fi
}

if [ "${1:-}" = "--open-pr" ]; then
  open_pr
  exit 0
fi

STAGE_DIR="${STAGE_DIR:-${RUNNER_TEMP:-}/gdrive_stage}"
IS_ROOT_TARGET="${IS_ROOT_TARGET:-false}"
CLEAN_SUBDIR="${CLEAN_SUBDIR:-}"
UNZIP_ARCHIVES="${UNZIP_ARCHIVES:-true}"
EXPORT_GOOGLE_DOCS="${EXPORT_GOOGLE_DOCS:-false}"
GOOGLE_DOCS_EXPORT_FORMATS="${GOOGLE_DOCS_EXPORT_FORMATS:-md,docx,xlsx,pptx,pdf}"
DEBUG_LISTING="${DEBUG_LISTING:-false}"
MIRROR_DELETE="${MIRROR_DELETE:-false}"
MIRROR_DELETE_MODE="${MIRROR_DELETE_MODE:-OFF}"
EXPECTED_DELETE_COUNT="${EXPECTED_DELETE_COUNT:-0}"
EXPECTED_DELETE_HASH="${EXPECTED_DELETE_HASH:-}"
MAX_AGE="${MAX_AGE:-}"
PUSH_MODE="${PUSH_MODE:-direct}"
STAGED_COUNT="${STAGED_COUNT:-0}"
STAGED_BYTES="${STAGED_BYTES:-0}"
IS_PRIVATE_REPO="${IS_PRIVATE_REPO:-false}"

if [ -z "${GITHUB_REF_NAME:-}" ]; then
  echo "::error::GITHUB_REF_NAME must be set."
  exit 1
fi
if [ ! -d "${STAGE_DIR}" ]; then
  echo "::error::Staging directory does not exist: ${STAGE_DIR}"
  exit 1
fi
if ! command -v rsync >/dev/null 2>&1; then
  echo "::error::rsync is required."
  exit 1
fi

if [ "${IS_ROOT_TARGET}" = "true" ]; then
  TARGET_DIR="."
else
  if [ -z "${CLEAN_SUBDIR}" ]; then
    echo "::error::CLEAN_SUBDIR must be set when IS_ROOT_TARGET=false."
    exit 1
  fi
  TARGET_DIR="./${CLEAN_SUBDIR}"
fi

REPO_REAL="$(realpath .)"
mkdir -p "${TARGET_DIR}"
TARGET_REAL="$(realpath "${TARGET_DIR}")"
if [ "${TARGET_REAL}" != "${REPO_REAL}" ] && [[ "${TARGET_REAL}" != "${REPO_REAL}/"* ]]; then
  echo "::error::Target directory escapes repository root."
  exit 1
fi

PUSH_START="$(date +%s)"
DELETE_COUNT=0
CONFIRM_TOKEN=""

if [ "${MIRROR_DELETE}" = "true" ]; then
  if [ "${IS_ROOT_TARGET}" = "true" ]; then
    echo "::error::mirror_delete=true is forbidden for repository root."
    exit 1
  fi
  if [ "${STAGED_COUNT}" -eq 0 ]; then
    echo "::error::mirror_delete=true refused because staged file count is 0 (safety guard against wiping target directory)."
    exit 1
  fi

  DRY_RUN_OUT="$(LC_ALL=C.UTF-8 rsync -an --delete --itemize-changes --exclude='.git' --exclude='.github' "${STAGE_DIR}/" "${TARGET_DIR}/")"
  DELETE_LIST="$(printf '%s\n' "${DRY_RUN_OUT}" | grep '^\*deleting' | sed -E 's/^\*deleting[[:space:]]+//' | LC_ALL=C sort -u || true)"
  if [ -n "${DELETE_LIST}" ]; then
    DELETE_COUNT="$(printf '%s\n' "${DELETE_LIST}" | wc -l | tr -d '[:space:]')"
    DELETE_HASH16="$(printf '%s' "${DELETE_LIST}" | sha256sum | cut -c1-16)"
  else
    DELETE_COUNT=0
    DELETE_HASH16="0000000000000000"
  fi
  CONFIRM_TOKEN="DELETE:${DELETE_COUNT}:${DELETE_HASH16}"
  emit_output "planned_deletions" "${DELETE_COUNT}"
  emit_output "delete_snapshot_token" "${CONFIRM_TOKEN}"
  echo "[INFO] mirror_delete=true — planned deletions: ${DELETE_COUNT}, snapshot_sha256_16: ${DELETE_HASH16}"

  if [ "${DEBUG_LISTING}" = "true" ] && [ "${DELETE_COUNT}" -gt 0 ]; then
    echo "[DEBUG] Planned deletions:"
    printf '%s\n' "${DELETE_LIST}"
  fi

  if [ "${MIRROR_DELETE_MODE}" = "PREVIEW" ]; then
    if [ "${DELETE_COUNT}" -eq 0 ]; then
      NEXT_HINT="No files would be deleted."
    else
      NEXT_HINT="Re-run with confirm_mirror_delete=${CONFIRM_TOKEN} to execute."
    fi
    echo "[INFO] PREVIEW mode complete: no files deleted or committed. ${NEXT_HINT}"
    emit_output "has_changes" "false"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
      DISPLAY_TARGET="${CLEAN_SUBDIR:-. (repository root)}"
      {
        echo "### Google Drive Sync — Mirror Delete Snapshot Preview (Dry-Run)"
        echo ""
        echo "| Metric | Value |"
        echo "| :--- | :--- |"
        echo "| Target directory | \`${DISPLAY_TARGET}\` |"
        echo "| Staged files | ${STAGED_COUNT} |"
        echo "| Planned deletions | **${DELETE_COUNT}** |"
        echo "| Snapshot token | \`${CONFIRM_TOKEN}\` |"
        echo "| Action taken | None (dry-run; ${NEXT_HINT}) |"
        if [ "${DELETE_COUNT}" -gt 0 ]; then
          echo ""
          if [ "${IS_PRIVATE_REPO}" = "true" ] || [ "${DEBUG_LISTING}" = "true" ]; then
            echo "> Note: Actions Summary is visible to anyone who can view this repository's Actions runs."
            echo ""
            echo "<details><summary>Planned deletion list (${DELETE_COUNT} item(s), sorted)</summary>"
            echo ""
            echo '```text'
            printf '%s\n' "${DELETE_LIST}" | head -n 500
            if [ "${DELETE_COUNT}" -gt 500 ]; then
              echo "... (truncated; showing first 500 of ${DELETE_COUNT})"
            fi
            echo '```'
            echo "</details>"
          else
            echo "> Privacy guard: Filenames are redacted on public repositories when \`debug_listing=false\`. Re-run PREVIEW with \`debug_listing=true\` only if every filename is safe to expose publicly."
          fi
        fi
      } >> "${GITHUB_STEP_SUMMARY}"
    fi
    exit 0
  fi

  if [ "${DELETE_COUNT}" != "${EXPECTED_DELETE_COUNT}" ] || [ "${DELETE_HASH16}" != "${EXPECTED_DELETE_HASH}" ]; then
    echo "::error::Snapshot mismatch: live=${CONFIRM_TOKEN} != expected=DELETE:${EXPECTED_DELETE_COUNT}:${EXPECTED_DELETE_HASH}. Aborting with zero deletions."
    exit 1
  fi
  LC_ALL=C.UTF-8 rsync -a --delete --exclude='.git' --exclude='.github' "${STAGE_DIR}/" "${TARGET_DIR}/"
else
  emit_output "planned_deletions" "0"
  emit_output "delete_snapshot_token" ""
  LC_ALL=C.UTF-8 rsync -a --exclude='.git' --exclude='.github' "${STAGE_DIR}/" "${TARGET_DIR}/"
fi

git config core.autocrlf false
git config core.quotepath false
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

git add -A -- "${TARGET_DIR}"

COMMIT_SHA_OUT="No changes"
DELIVERED_BRANCH="${GITHUB_REF_NAME}"
if git diff --cached --quiet; then
  PUSH_END="$(date +%s)"
  echo "[TIMING] Push phase took $((PUSH_END - PUSH_START))s"
  echo "No changes detected after syncing from Google Drive. Skipping commit and push."
  emit_output "has_changes" "false"
else
  if [ -n "${CUSTOM_COMMIT_MSG:-}" ]; then
    COMMIT_MSG="${CUSTOM_COMMIT_MSG}"
  else
    UTC_TS="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    COMMIT_MSG="chore(sync): sync deliverables from Google Drive (${UTC_TS})"
  fi

  if [ "${PUSH_MODE}" = "pr" ]; then
    DELIVERED_BRANCH="sync/gdrive-$(date -u '+%Y%m%d-%H%M%S')-${GITHUB_RUN_ID:-0}"
    git checkout -b "${DELIVERED_BRANCH}"
  fi

  if [ "${DEBUG_LISTING}" = "true" ]; then
    git commit -m "${COMMIT_MSG}"
  else
    git commit -q -m "${COMMIT_MSG}"
  fi

  if [ "${PUSH_MODE}" = "direct" ]; then
    MAX_PUSH_ATTEMPTS=3
    PUSH_OK=false
    for ((attempt = 1; attempt <= MAX_PUSH_ATTEMPTS; attempt++)); do
      git fetch origin "${GITHUB_REF_NAME}" --depth=10
      if ! git rebase "origin/${GITHUB_REF_NAME}"; then
        git rebase --abort || true
        echo "[INFO] Shallow rebase failed; fetching full history for retry..."
        git fetch origin "${GITHUB_REF_NAME}" --unshallow || git fetch origin "${GITHUB_REF_NAME}"
        if ! git rebase "origin/${GITHUB_REF_NAME}"; then
          git rebase --abort || true
          echo "::error::Git rebase conflict with remote branch ${GITHUB_REF_NAME}. Please resolve locally and re-run."
          exit 1
        fi
      fi
      if git push -q origin "HEAD:${GITHUB_REF_NAME}"; then
        PUSH_OK=true
        break
      fi
      if [ "${attempt}" -lt "${MAX_PUSH_ATTEMPTS}" ]; then
        echo "[INFO] Push rejected on attempt ${attempt}/${MAX_PUSH_ATTEMPTS}; re-fetching and rebasing before retry..."
      fi
    done
    if [ "${PUSH_OK}" != "true" ]; then
      echo "::error::Failed to push to ${GITHUB_REF_NAME} after ${MAX_PUSH_ATTEMPTS} attempts."
      exit 1
    fi
  else
    git push -q origin "HEAD:refs/heads/${DELIVERED_BRANCH}"
  fi

  COMMIT_SHA_OUT="$(git rev-parse --short HEAD)"
  PUSH_END="$(date +%s)"
  echo "[INFO] Pushed commit ${COMMIT_SHA_OUT} to ${DELIVERED_BRANCH} (mode=${PUSH_MODE})"
  echo "[TIMING] Push phase took $((PUSH_END - PUSH_START))s"
  emit_output "has_changes" "true"
  emit_output "delivered_branch" "${DELIVERED_BRANCH}"
  emit_output "commit_sha" "${COMMIT_SHA_OUT}"
fi

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  DISPLAY_TARGET="${CLEAN_SUBDIR:-. (repository root)}"
  EXPORT_DISPLAY="\`${EXPORT_GOOGLE_DOCS}\`"
  if [ "${EXPORT_GOOGLE_DOCS}" = "true" ]; then
    EXPORT_DISPLAY="\`true\` (\`${GOOGLE_DOCS_EXPORT_FORMATS}\`)"
  fi
  {
    echo "### Google Drive Sync Summary"
    echo ""
    echo "| Metric | Value |"
    echo "| :--- | :--- |"
    echo "| Target directory | \`${DISPLAY_TARGET}\` |"
    echo "| Push mode | \`${PUSH_MODE}\` (\`${DELIVERED_BRANCH}\`) |"
    echo "| Staged files | ${STAGED_COUNT} |"
    echo "| Total size (bytes) | ${STAGED_BYTES} |"
    echo "| Unzip archives | \`${UNZIP_ARCHIVES}\` |"
    echo "| Export Google Docs | ${EXPORT_DISPLAY} |"
    echo "| Mirror delete | \`${MIRROR_DELETE}\` (deleted: ${DELETE_COUNT}) |"
    echo "| Max age filter | \`${MAX_AGE:-none}\` |"
    echo "| Commit | \`${COMMIT_SHA_OUT}\` |"
  } >> "${GITHUB_STEP_SUMMARY}"
fi
