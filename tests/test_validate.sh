#!/usr/bin/env bash
set -euo pipefail

# Test the real src/validate.sh script directly.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VALIDATE_SH="${REPO_ROOT}/src/validate.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

VALID_SA='{"type":"service_account","project_id":"demo","client_email":"svc@demo.iam.gserviceaccount.com","private_key":"stub-key-material"}'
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
  local expected_code="$3"
  shift 3
  local log
  if log="$(run_validate "$@" 2>&1)"; then
    echo "::error::[FAIL] ${name}: expected failure but exited 0"
    exit 1
  fi
  if ! printf '%s' "${log}" | grep -q "${pattern}"; then
    echo "::error::[FAIL] ${name}: missing error marker '${pattern}' in: ${log}"
    exit 1
  fi
  if ! grep -q "^error_code=${expected_code}$" "${TMP_DIR}/out.txt"; then
    echo "::error::[FAIL] ${name}: expected error_code=${expected_code}, got: $(cat "${TMP_DIR}/out.txt")"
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
grep -q '^allow_agent_config_files=false$' "${TMP_DIR}/out.txt"
echo "[PASS] whitespace-target-subdir-fallback-to-var"

run_validate INPUT_TARGET_SUBDIR="   " VAR_TARGET_SUBDIR="  " >/dev/null
grep -q '^clean_subdir=inbox/gdrive$' "${TMP_DIR}/out.txt"
echo "[PASS] whitespace-target-subdir-fallback-to-default"

# 2. Explicit booleans stay intact
run_validate RAW_UNZIP_ARCHIVES="false" RAW_EXPORT_GOOGLE_DOCS="true" RAW_EXPORT_FORMATS="MD,PDF" RAW_ALLOW_AGENT_CONFIG_FILES="true" >/dev/null
grep -q '^unzip_archives=false$' "${TMP_DIR}/out.txt"
grep -q '^export_google_docs=true$' "${TMP_DIR}/out.txt"
grep -q '^google_docs_export_formats=md,pdf$' "${TMP_DIR}/out.txt"
grep -q '^allow_agent_config_files=true$' "${TMP_DIR}/out.txt"
echo "[PASS] boolean-flags-and-export-formats"

# 3. Root target allowed without mirror_delete, forbidden with mirror_delete
run_validate INPUT_TARGET_SUBDIR="ROOT" >/dev/null
grep -q '^is_root_target=true$' "${TMP_DIR}/out.txt"
grep -q '^clean_subdir=$' "${TMP_DIR}/out.txt"
echo "[PASS] root-target-without-mirror-delete"

assert_fail "root-with-mirror-delete-blocked" "strictly forbidden" "INVALID_INPUT" \
  INPUT_TARGET_SUBDIR="." RAW_MIRROR_DELETE="true"

# 4. mirror_delete + max_age mutual exclusion
assert_fail "mirror-delete-plus-max-age-blocked" "cannot be combined with max_age" "INVALID_INPUT" \
  RAW_MIRROR_DELETE="true" RAW_MAX_AGE="7d"

# 5. Two-phase confirm token parsing
run_validate RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="PREVIEW" >/dev/null
grep -q '^mirror_delete_mode=PREVIEW$' "${TMP_DIR}/out.txt"
echo "[PASS] mirror-delete-preview-mode"

run_validate RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="DELETE:3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" >/dev/null
grep -q '^mirror_delete_mode=EXECUTE$' "${TMP_DIR}/out.txt"
grep -q '^expected_delete_count=3$' "${TMP_DIR}/out.txt"
grep -q '^expected_delete_hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef$' "${TMP_DIR}/out.txt"
echo "[PASS] mirror-delete-execute-mode"

assert_fail "legacy-16-hex-confirm-token-rejected" "Invalid confirm_mirror_delete" "INVALID_INPUT" \
  RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="DELETE:3:0123456789abcdef"

assert_fail "invalid-confirm-token" "Invalid confirm_mirror_delete" "INVALID_INPUT" \
  RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="YES"

# 6. Protected dirs (top-level AND nested, case-insensitive) and path traversal blocked
assert_fail "protected-github-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR=".GitHub/workflows"
assert_fail "nested-protected-github-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="docs/.github/workflows"
assert_fail "nested-protected-git-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="sub/.git"
assert_fail "nested-protected-vscode-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="a/.VSCode/settings"
assert_fail "nested-protected-idea-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="proj/.idea"
assert_fail "nested-protected-husky-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="pkg/.husky"
assert_fail "target-subdir-agent-dir-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR=".cursor/rules" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-nested-continue-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR="docs/.continue" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-opencode-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR=".opencode/plugins" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-agent-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR=".agent/workflows" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-agents-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR=".agents/skills" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-win-colon" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/a:b"
assert_fail "target-subdir-win-question" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/what?"
assert_fail "target-subdir-win-reserved" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/CON/notes"
assert_fail "target-subdir-win-reserved-ext" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/nul.txt"
assert_fail "target-subdir-win-trailing-dot" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/dir./notes"
assert_fail "target-subdir-win-trailing-space" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/dir /notes"
AGENT_DIR_WARN="$(run_validate INPUT_TARGET_SUBDIR=".cursor/rules" RAW_ALLOW_AGENT_CONFIG_FILES="true" 2>&1)"
if ! printf '%s' "${AGENT_DIR_WARN}" | grep -q '::warning::allow_agent_config_files=true'; then
  echo "::error::[FAIL] target-subdir-agent-dir-opt-in missing warning: ${AGENT_DIR_WARN}"
  exit 1
fi
grep -q '^clean_subdir=\.cursor/rules$' "${TMP_DIR}/out.txt"
echo "[PASS] target-subdir-agent-dir-opt-in-warns"
assert_fail "subdir-traversal" "containing '..'" "INVALID_INPUT" INPUT_TARGET_SUBDIR="docs/../secret"

# 7. Strict GDRIVE_SA_JSON schema checks
assert_fail "sa-wrong-type" "service_account" "INVALID_INPUT" \
  GDRIVE_SA_JSON='{"type":"authorized_user","client_email":"a@b","private_key":"k"}'
assert_fail "sa-missing-email" "client_email" "INVALID_INPUT" \
  GDRIVE_SA_JSON='{"type":"service_account","private_key":"k"}'
assert_fail "sa-blank-key" "private_key" "INVALID_INPUT" \
  GDRIVE_SA_JSON='{"type":"service_account","client_email":"a@b","private_key":"   "}'

# 8. Invalid folder ID, push_mode, export format, and exempt hash blocked
assert_fail "invalid-folder-id" "Invalid GDRIVE_FOLDER_ID" "INVALID_INPUT" GDRIVE_FOLDER_ID="bad"
assert_fail "invalid-push-mode" "Invalid push_mode" "INVALID_INPUT" RAW_PUSH_MODE="force"
assert_fail "invalid-export-format" "Invalid google_docs_export_formats" "INVALID_INPUT" RAW_EXPORT_FORMATS="md,--evil"
assert_fail "invalid-exempt-sha256" "Invalid exempt_github_token_sha256" "INVALID_INPUT" RAW_EXEMPT_GH_SHA256="not-a-hash"
assert_fail "invalid-exempt-trailing-comma" "trailing comma" "INVALID_INPUT" \
  RAW_EXEMPT_GH_SHA256="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,"

# 9. target_branch & pr_branch validation
run_validate RAW_TARGET_BRANCH="release/v1.0" RAW_PR_BRANCH="sync/release-v1" >/dev/null
grep -q '^target_branch=release/v1.0$' "${TMP_DIR}/out.txt"
grep -q '^pr_branch=sync/release-v1$' "${TMP_DIR}/out.txt"
echo "[PASS] valid-target-and-pr-branch"

assert_fail "invalid-target-branch-merge" "Invalid target_branch" "BRANCH_SAFETY_ERROR" RAW_TARGET_BRANCH="123/merge"
assert_fail "invalid-target-branch-dash" "Invalid target_branch" "BRANCH_SAFETY_ERROR" RAW_TARGET_BRANCH="-main"
assert_fail "invalid-target-branch-dotdot" "Invalid target_branch" "BRANCH_SAFETY_ERROR" RAW_TARGET_BRANCH="a..b"
assert_fail "pr-branch-matches-target-branch" "must differ from target_branch" "BRANCH_SAFETY_ERROR" \
  RAW_TARGET_BRANCH="main" RAW_PR_BRANCH="main"
assert_fail "invalid-pr-branch-merge" "Invalid pr_branch" "BRANCH_SAFETY_ERROR" RAW_PR_BRANCH="42/merge"

echo "All validate.sh tests passed."
