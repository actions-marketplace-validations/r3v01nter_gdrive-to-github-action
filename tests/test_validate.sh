#!/usr/bin/env bash
set -euo pipefail

# Test the real src/validate.sh script directly.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VALIDATE_SH="${REPO_ROOT}/src/validate.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

VALID_SA='{"type":"service_account","project_id":"demo"}'
VALID_FOLDER="1AbCdEfGhIjKlMnOpQrStUvWxYz"

run_validate() {
  local out_file="${TMP_DIR}/out.txt"
  : > "${out_file}"
  env \
    GITHUB_OUTPUT="${out_file}" \
    GDRIVE_SA_JSON="${VALID_SA}" \
    GDRIVE_FOLDER_ID="${VALID_FOLDER}" \
    "$@" \
    bash "${VALIDATE_SH}"
}

assert_fail() {
  local name="$1"
  local pattern="$2"
  shift 2
  local log
  if log="$(run_validate "$@" 2>&1)"; then
    echo "::error::[FAIL] ${name}: expected failure but exited 0"
    exit 1
  fi
  if ! printf '%s' "${log}" | grep -q "${pattern}"; then
    echo "::error::[FAIL] ${name}: missing error marker '${pattern}' in: ${log}"
    exit 1
  fi
  echo "[PASS] ${name}"
}

# 1. Defaults & whitespace-only target_subdir fallback
run_validate INPUT_TARGET_SUBDIR="   " VAR_TARGET_SUBDIR="notes/in" >/dev/null
grep -q '^clean_subdir=notes/in$' "${TMP_DIR}/out.txt"
grep -q '^unzip_archives=true$' "${TMP_DIR}/out.txt"
grep -q '^export_google_docs=false$' "${TMP_DIR}/out.txt"
grep -q '^google_docs_export_formats=md,csv,pptx,pdf$' "${TMP_DIR}/out.txt"
echo "[PASS] whitespace-target-subdir-fallback-to-var"

run_validate INPUT_TARGET_SUBDIR="   " VAR_TARGET_SUBDIR="  " >/dev/null
grep -q '^clean_subdir=inbox/gdrive$' "${TMP_DIR}/out.txt"
echo "[PASS] whitespace-target-subdir-fallback-to-default"

# 2. Explicit false booleans stay false
run_validate RAW_UNZIP_ARCHIVES="false" RAW_EXPORT_GOOGLE_DOCS="true" RAW_EXPORT_FORMATS="MD,PDF" >/dev/null
grep -q '^unzip_archives=false$' "${TMP_DIR}/out.txt"
grep -q '^export_google_docs=true$' "${TMP_DIR}/out.txt"
grep -q '^google_docs_export_formats=md,pdf$' "${TMP_DIR}/out.txt"
echo "[PASS] boolean-false-and-export-formats"

# 3. Root target allowed without mirror_delete, forbidden with mirror_delete
run_validate INPUT_TARGET_SUBDIR="ROOT" >/dev/null
grep -q '^is_root_target=true$' "${TMP_DIR}/out.txt"
grep -q '^clean_subdir=$' "${TMP_DIR}/out.txt"
echo "[PASS] root-target-without-mirror-delete"

assert_fail "root-with-mirror-delete-blocked" "strictly forbidden" \
  INPUT_TARGET_SUBDIR="." RAW_MIRROR_DELETE="true"

# 4. mirror_delete + max_age mutual exclusion
assert_fail "mirror-delete-plus-max-age-blocked" "cannot be combined with max_age" \
  RAW_MIRROR_DELETE="true" RAW_MAX_AGE="7d"

# 5. Two-phase confirm token parsing
run_validate RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="PREVIEW" >/dev/null
grep -q '^mirror_delete_mode=PREVIEW$' "${TMP_DIR}/out.txt"
echo "[PASS] mirror-delete-preview-mode"

run_validate RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="DELETE:3:0123456789abcdef" >/dev/null
grep -q '^mirror_delete_mode=EXECUTE$' "${TMP_DIR}/out.txt"
grep -q '^expected_delete_count=3$' "${TMP_DIR}/out.txt"
grep -q '^expected_delete_hash=0123456789abcdef$' "${TMP_DIR}/out.txt"
echo "[PASS] mirror-delete-execute-mode"

assert_fail "invalid-confirm-token" "Invalid confirm_mirror_delete" \
  RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="YES"

# 6. Protected dirs (including uppercase) and path traversal blocked
assert_fail "protected-github-dir" "protected directory" INPUT_TARGET_SUBDIR=".GitHub/workflows"
assert_fail "subdir-traversal" "containing '..'" INPUT_TARGET_SUBDIR="docs/../secret"

# 7. Invalid folder ID, push_mode, export format, and exempt hash blocked
assert_fail "invalid-folder-id" "Invalid GDRIVE_FOLDER_ID" GDRIVE_FOLDER_ID="bad"
assert_fail "invalid-push-mode" "Invalid push_mode" RAW_PUSH_MODE="force"
assert_fail "invalid-export-format" "Invalid google_docs_export_formats" RAW_EXPORT_FORMATS="md,--evil"
assert_fail "invalid-exempt-sha256" "Invalid exempt_github_token_sha256" RAW_EXEMPT_GH_SHA256="not-a-hash"
assert_fail "invalid-exempt-trailing-comma" "trailing comma" \
  RAW_EXEMPT_GH_SHA256="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,"

# 8. target_branch validation
run_validate RAW_TARGET_BRANCH="release/v1.0" >/dev/null
grep -q '^target_branch=release/v1.0$' "${TMP_DIR}/out.txt"
echo "[PASS] valid-target-branch"

assert_fail "invalid-target-branch-merge" "Invalid target_branch" RAW_TARGET_BRANCH="123/merge"
assert_fail "invalid-target-branch-dash" "Invalid target_branch" RAW_TARGET_BRANCH="-main"
assert_fail "invalid-target-branch-dotdot" "Invalid target_branch" RAW_TARGET_BRANCH="a..b"

echo "All validate.sh tests passed."
