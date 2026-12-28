#!/usr/bin/env bash
set -euo pipefail

# Deliver staged files into the repository using two-phase snapshot mirror deletion,
# rsync, .gitignore loss detection, git commit/push (direct with smart retry or PR
# branch), optional HTTPS token auth (compatible with persist-credentials: false),
# Step Summary reporting, and optional PR creation.

ASKPASS_FILE=""
cleanup_askpass() {
  if [ -n "${ASKPASS_FILE}" ]; then
    rm -f "${ASKPASS_FILE}"
  fi
}
trap cleanup_askpass EXIT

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

git_with_auth() {
  local origin_url origin_base
  origin_url="$(git remote get-url origin 2>/dev/null || true)"
  if [[ "${origin_url}" == https://* ]] && [ -n "${GITHUB_TOKEN:-}" ]; then
    origin_base="$(python3 -c 'import sys, urllib.parse; u = urllib.parse.urlparse(sys.argv[1]); print(f"{u.scheme}://{u.netloc}")' "${origin_url}")"
    if [ -z "${ASKPASS_FILE}" ] || [ ! -x "${ASKPASS_FILE}" ]; then
      ASKPASS_FILE="$(mktemp)"
      (
        umask 077
        cat > "${ASKPASS_FILE}" <<'ASKPASS'
#!/usr/bin/env bash
case "${1:-}" in
  *Username*|*username*) printf '%s\n' "x-access-token" ;;
  *Password*|*password*) printf '%s\n' "${GDRIVE_SYNC_GIT_TOKEN:-}" ;;
  *) printf '\n' ;;
esac
ASKPASS
        chmod 700 "${ASKPASS_FILE}"
      )
    fi
    # Clear any persisted checkout extraheader for this single invocation so GITHUB_TOKEN takes effect
    # without modifying .git/config or passing the token on argv.
    env \
      GIT_ASKPASS="${ASKPASS_FILE}" \
      GIT_TERMINAL_PROMPT=0 \
      GDRIVE_SYNC_GIT_TOKEN="${GITHUB_TOKEN}" \
      git \
      -c "credential.helper=" \
      -c "http.${origin_base}/.extraheader=" \
      "$@"
  else
    git "$@"
  fi
}

open_pr() {
  if [ -z "${GH_TOKEN:-}" ]; then
    echo "::error::GH_TOKEN is required to open a Pull Request."
    exit 1
  fi
  local pr_base="${PR_BASE:-${GITHUB_REF_NAME:-}}"
  if [ -z "${PR_HEAD:-}" ] || [ -z "${PR_COMMIT:-}" ] || [ -z "${pr_base}" ]; then
    echo "::error::PR_HEAD, PR_COMMIT, and PR_BASE (or GITHUB_REF_NAME) must be set for --open-pr."
    exit 1
  fi
  local display_target="${CLEAN_SUBDIR:-.}"
  local pr_title="chore(sync): Google Drive delivery (${PR_COMMIT})"
  local pr_body="Automated sync from Google Drive (run \`${GITHUB_RUN_ID:-local}\`, commit \`${PR_COMMIT}\`, target \`${display_target}\`). Review before merging."
  local pr_url err_file err_msg
  err_file="$(mktemp)"
  if ! pr_url="$(gh pr create --base "${pr_base}" --head "${PR_HEAD}" --title "${pr_title}" --body "${pr_body}" 2>"${err_file}")"; then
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
GOOGLE_DOCS_EXPORT_FORMATS="${GOOGLE_DOCS_EXPORT_FORMATS:-md,csv,pptx,pdf}"
DEBUG_LISTING="${DEBUG_LISTING:-false}"
MIRROR_DELETE="${MIRROR_DELETE:-false}"
MIRROR_DELETE_MODE="${MIRROR_DELETE_MODE:-OFF}"
EXPECTED_DELETE_COUNT="${EXPECTED_DELETE_COUNT:-0}"
EXPECTED_DELETE_HASH="${EXPECTED_DELETE_HASH:-}"
MAX_AGE="${MAX_AGE:-}"
PUSH_MODE="${PUSH_MODE:-direct}"
TARGET_BRANCH="${TARGET_BRANCH:-}"
STAGED_COUNT="${STAGED_COUNT:-0}"
STAGED_BYTES="${STAGED_BYTES:-0}"
IS_PRIVATE_REPO="${IS_PRIVATE_REPO:-false}"

if [ ! -d "${STAGE_DIR}" ]; then
  echo "::error::Staging directory does not exist: ${STAGE_DIR}"
  exit 1
fi
if ! command -v rsync >/dev/null 2>&1; then
  echo "::error::rsync is required."
  exit 1
fi

# Resolve actual checked-out branch instead of blindly trusting GITHUB_REF_NAME.
CHECKED_OUT_BRANCH="$(git symbolic-ref --quiet --short HEAD || true)"
if [ -n "${TARGET_BRANCH}" ]; then
  if [[ "${TARGET_BRANCH}" == -* || "${TARGET_BRANCH}" == */merge || "${TARGET_BRANCH}" == *..* ]] || ! git check-ref-format --branch "${TARGET_BRANCH}" >/dev/null 2>&1; then
    echo "::error::Invalid target_branch='${TARGET_BRANCH}'."
    exit 1
  fi
fi

if [ -z "${CHECKED_OUT_BRANCH}" ]; then
  if [ -z "${TARGET_BRANCH}" ]; then
    echo "::error::Repository is in detached HEAD state and no target_branch was specified. Aborting fail-closed."
    exit 1
  fi
  if [ "${PUSH_MODE}" = "direct" ]; then
    echo "::error::Repository is in detached HEAD state; cannot push in direct mode. Check out '${TARGET_BRANCH}' or use push_mode: pr."
    exit 1
  fi
  BASE_BRANCH="${TARGET_BRANCH}"
else
  if [[ "${CHECKED_OUT_BRANCH}" == */merge ]]; then
    echo "::error::Refusing to sync onto synthetic merge ref '${CHECKED_OUT_BRANCH}'."
    exit 1
  fi
  if [ -n "${TARGET_BRANCH}" ] && [ "${CHECKED_OUT_BRANCH}" != "${TARGET_BRANCH}" ]; then
    echo "::error::Checked-out branch '${CHECKED_OUT_BRANCH}' does not match target_branch '${TARGET_BRANCH}'. Aborting to avoid pushing to the wrong branch."
    exit 1
  fi
  BASE_BRANCH="${CHECKED_OUT_BRANCH}"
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
IGNORED_COUNT=0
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
  # Strip only the exact 12-byte rsync itemize prefix "*deleting   " so leading spaces in filenames are preserved.
  DELETE_LIST="$(printf '%s\n' "${DRY_RUN_OUT}" | sed -n 's/^\*deleting   //p' | LC_ALL=C sort -u || true)"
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
    emit_output "ignored_count" "0"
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

# Detect staged files silently dropped by .gitignore (excludes already-tracked files).
IGNORED_COUNT="$(python3 - "${STAGE_DIR}" "${IS_ROOT_TARGET}" "${CLEAN_SUBDIR}" "${DEBUG_LISTING}" << 'PYIGNORE'
import os
import subprocess
import sys

stage_dir = os.path.abspath(sys.argv[1])
is_root = sys.argv[2] == "true"
subdir = sys.argv[3]
debug_listing = sys.argv[4].strip().lower() == "true"

repo_paths = []
for dirpath, dirnames, filenames in os.walk(stage_dir):
    dirnames.sort()
    for fname in sorted(filenames):
        full = os.path.join(dirpath, fname)
        rel = os.path.relpath(full, stage_dir).replace(os.sep, "/")
        mapped = rel if is_root else f"{subdir}/{rel}"
        repo_paths.append(mapped)

if not repo_paths:
    print("0")
    sys.exit(0)

payload = ("\0".join(repo_paths) + "\0").encode("utf-8")
proc = subprocess.run(
    ["git", "check-ignore", "-z", "--stdin"],
    input=payload,
    capture_output=True,
)
if proc.returncode not in (0, 1):
    sys.stderr.write(proc.stderr.decode("utf-8", errors="replace"))
    sys.exit(proc.returncode)

ignored = [
    item.decode("utf-8", errors="replace")
    for item in proc.stdout.split(b"\0")
    if item
]
if ignored:
    sys.stderr.write(
        f"::warning::{len(ignored)} staged file(s) matched .gitignore and were not added to Git.\n"
    )
    if debug_listing:
        for p in ignored[:200]:
            sys.stderr.write(f"  - ignored: {p}\n")
        if len(ignored) > 200:
            sys.stderr.write(f"  ... ({len(ignored) - 200} more)\n")
print(len(ignored))
PYIGNORE
)"
emit_output "ignored_count" "${IGNORED_COUNT}"

git config core.autocrlf false
git config core.quotepath false
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

git add -A -- "${TARGET_DIR}"

COMMIT_SHA_OUT="No changes"
DELIVERED_BRANCH="${BASE_BRANCH}"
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
      git_with_auth fetch origin "${BASE_BRANCH}" --depth=10
      if ! git rebase "origin/${BASE_BRANCH}"; then
        git rebase --abort || true
        echo "[INFO] Shallow rebase failed; fetching full history for retry..."
        git_with_auth fetch origin "${BASE_BRANCH}" --unshallow || git_with_auth fetch origin "${BASE_BRANCH}"
        if ! git rebase "origin/${BASE_BRANCH}"; then
          git rebase --abort || true
          echo "::error::Git rebase conflict with remote branch ${BASE_BRANCH}. Please resolve locally and re-run."
          exit 1
        fi
      fi

      PUSH_ERR_FILE="$(mktemp)"
      if git_with_auth push -q origin "HEAD:${BASE_BRANCH}" 2>"${PUSH_ERR_FILE}"; then
        rm -f "${PUSH_ERR_FILE}"
        PUSH_OK=true
        break
      fi
      PUSH_ERR_MSG="$(cat "${PUSH_ERR_FILE}")"
      rm -f "${PUSH_ERR_FILE}"

      if printf '%s' "${PUSH_ERR_MSG}" | grep -Eqi 'protected branch|GH006|GH009|GH013|rule violations|push protection|permission|403|Authentication failed|denied to'; then
        echo "::error::Push failed with a non-retryable error: ${PUSH_ERR_MSG}"
        exit 1
      fi
      if ! printf '%s' "${PUSH_ERR_MSG}" | grep -Eqi 'non-fast-forward|fetch first|rejected'; then
        echo "::error::Push failed with a non-retryable error: ${PUSH_ERR_MSG}"
        exit 1
      fi
      if [ "${attempt}" -lt "${MAX_PUSH_ATTEMPTS}" ]; then
        echo "[INFO] Push rejected due to concurrent remote update (attempt ${attempt}/${MAX_PUSH_ATTEMPTS}); re-fetching and rebasing before retry..."
      else
        echo "::error::Failed to push to ${BASE_BRANCH} after ${MAX_PUSH_ATTEMPTS} attempts: ${PUSH_ERR_MSG}"
        exit 1
      fi
    done
    if [ "${PUSH_OK}" != "true" ]; then
      echo "::error::Failed to push to ${BASE_BRANCH} after ${MAX_PUSH_ATTEMPTS} attempts."
      exit 1
    fi
  else
    git_with_auth push -q origin "HEAD:refs/heads/${DELIVERED_BRANCH}"
  fi

  COMMIT_SHA_OUT="$(git rev-parse --short HEAD)"
  PUSH_END="$(date +%s)"
  echo "[INFO] Pushed commit ${COMMIT_SHA_OUT} to ${DELIVERED_BRANCH} (mode=${PUSH_MODE})"
  echo "[TIMING] Push phase took $((PUSH_END - PUSH_START))s"
  emit_output "has_changes" "true"
  emit_output "delivered_branch" "${DELIVERED_BRANCH}"
  emit_output "base_branch" "${BASE_BRANCH}"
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
    echo "| Base branch | \`${BASE_BRANCH}\` |"
    echo "| Push mode | \`${PUSH_MODE}\` (\`${DELIVERED_BRANCH}\`) |"
    echo "| Staged files | ${STAGED_COUNT} |"
    echo "| Ignored by .gitignore | ${IGNORED_COUNT} |"
    echo "| Total size (bytes) | ${STAGED_BYTES} |"
    echo "| Unzip archives | \`${UNZIP_ARCHIVES}\` |"
    echo "| Export Google Docs | ${EXPORT_DISPLAY} |"
    echo "| Mirror delete | \`${MIRROR_DELETE}\` (deleted: ${DELETE_COUNT}) |"
    echo "| Max age filter | \`${MAX_AGE:-none}\` |"
    echo "| Commit | \`${COMMIT_SHA_OUT}\` |"
  } >> "${GITHUB_STEP_SUMMARY}"
fi
