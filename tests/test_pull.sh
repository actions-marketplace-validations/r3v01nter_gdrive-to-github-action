#!/usr/bin/env bash
set -euo pipefail

# Offline tests for the real src/pull.sh using test-local stub tools on PATH.
# src/pull.sh itself remains unmodified with strict SHA-256 verification enabled.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PULL_SH="${REPO_ROOT}/src/pull.sh"
PINNED_SHA256_AMD64="76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31"
PINNED_SHA256_ARM64="3eef4b7ed3f71f9d8c37ab63939caafb35f61441819bb91c53b4ce5c1181c698"
VALID_SA='{"type":"service_account","project_id":"test","client_email":"svc@test.iam.gserviceaccount.com","private_key":"stub-key-material"}'

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

on_err() {
  local rc=$?
  echo "::error::test_pull.sh failed at line ${BASH_LINENO[0]}: ${BASH_COMMAND} (rc=${rc})" >&2
  if [ -n "${LAST_OUT:-}" ]; then
    echo "--- LAST_OUT ---" >&2
    printf '%s\n' "${LAST_OUT}" >&2
  fi
  if [ -n "${LAST_LOG:-}" ] && [ -f "${LAST_LOG}" ]; then
    echo "--- ${LAST_LOG} ---" >&2
    cat "${LAST_LOG}" >&2
  fi
  exit "${rc}"
}
trap on_err ERR
LAST_OUT=""
LAST_LOG=""

FAKE_BIN="${TMP_ROOT}/bin"
mkdir -p "${FAKE_BIN}"

cat > "${FAKE_BIN}/uname" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  -s) echo "${FAKE_UNAME_S:-Linux}" ;;
  -m) echo "${FAKE_UNAME_M:-x86_64}" ;;
  *) /usr/bin/uname "$@" ;;
esac
EOF
chmod +x "${FAKE_BIN}/uname"

cat > "${FAKE_BIN}/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    shift
    out="$1"
  elif [[ "$1" == https://* ]]; then
    url="$1"
  fi
  shift
done
if [ -z "${out}" ]; then
  echo "stub curl: missing -o" >&2
  exit 1
fi
if [ -n "${FAKE_CURL_LOG:-}" ]; then
  printf '%s\n' "${url}" >> "${FAKE_CURL_LOG}"
fi
printf 'stub-rclone-zip\n' > "${out}"
EOF
chmod +x "${FAKE_BIN}/curl"

cat > "${FAKE_BIN}/sha256sum" <<EOF
#!/usr/bin/env bash
set -euo pipefail
line="\$(cat)"
expected="\${EXPECTED_PINNED_SHA256:-${PINNED_SHA256_AMD64}}"
case "\${line}" in
  "\${expected}  "*) exit 0 ;;
  *)
    echo "stub sha256sum: unexpected hash line: \${line} (expected \${expected})" >&2
    exit 1
    ;;
esac
EOF
chmod +x "${FAKE_BIN}/sha256sum"

cat > "${FAKE_BIN}/unzip" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dest=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-d" ]; then
    shift
    dest="$1"
  fi
  shift
done
if [ -z "${dest}" ]; then
  echo "stub unzip: missing -d" >&2
  exit 1
fi
rclone_dir="${dest}/rclone-v1.76.1-${EXPECTED_RCLONE_ARCH:-linux-amd64}"
mkdir -p "${rclone_dir}"
cat > "${rclone_dir}/rclone" <<'FAKE_RCLONE'
#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"
if [ "${sub}" = "version" ]; then
  echo "rclone v1.76.1-stub"
  exit 0
fi
if [ -n "${FAKE_RCLONE_LOG:-}" ]; then
  printf '%s\n' "$*" >> "${FAKE_RCLONE_LOG}"
fi
if [ "${sub}" = "size" ]; then
  if [ -n "${FAKE_SIZE_JSON:-}" ]; then
    printf '%s\n' "${FAKE_SIZE_JSON}"
  else
    printf '{"count":1,"bytes":10}\n'
  fi
  exit 0
fi
if [ "${sub}" = "lsf" ]; then
  if [ -n "${FAKE_LSF_OUT:-}" ]; then
    printf '%s' "${FAKE_LSF_OUT}"
  else
    printf 'sample.md\n'
  fi
  exit 0
fi
if [ "${sub}" = "copy" ]; then
  raw_dir="${3:-}"
  if [ -n "${raw_dir}" ]; then
    mkdir -p "${raw_dir}"
    printf 'pulled\n' > "${raw_dir}/sample.md"
  fi
  exit 0
fi
echo "stub rclone: unexpected subcommand '${sub}'" >&2
exit 1
FAKE_RCLONE
chmod +x "${rclone_dir}/rclone"
EOF
chmod +x "${FAKE_BIN}/unzip"

run_pull() {
  local case_name="$1"
  shift
  local rt="${TMP_ROOT}/${case_name}"
  mkdir -p "${rt}"
  local log_file="${rt}/rclone.log"
  local out_file="${rt}/gh_out.txt"
  : > "${log_file}"
  : > "${out_file}"
  env \
    PATH="${FAKE_BIN}:${PATH}" \
    RUNNER_TEMP="${rt}" \
    GITHUB_OUTPUT="${out_file}" \
    GDRIVE_SA_JSON="${VALID_SA}" \
    GDRIVE_FOLDER_ID="1AbCdEfGhIjKlMnOpQrStUvWxYz" \
    FAKE_RCLONE_LOG="${log_file}" \
    "$@" \
    bash "${PULL_SH}"
}

assert_creds_cleaned() {
  local case_name="$1"
  local rt="${TMP_ROOT}/${case_name}"
  if [ -e "${rt}/gdrive-sa.json" ] || [ -e "${rt}/rclone.conf" ] || [ -e "${rt}/gdrive_lsf.txt" ]; then
    echo "::error::[FAIL] ${case_name}: temporary credential or lsf files were not cleaned up by trap EXIT"
    exit 1
  fi
}

# 1. export_google_docs=false passes --drive-skip-gdocs, --fast-list, and cleans credentials
LAST_LOG="${TMP_ROOT}/skip_gdocs/rclone.log"
if ! LAST_OUT="$(run_pull "skip_gdocs" EXPORT_GOOGLE_DOCS=false FAKE_SIZE_JSON='{"count":2,"bytes":128}' 2>&1)"; then
  echo "::error::[FAIL] skip_gdocs exited non-zero:" >&2
  printf '%s\n' "${LAST_OUT}" >&2
  exit 1
fi
OUT1="${LAST_OUT}"
grep -q '^size .*--fast-list.*--drive-skip-gdocs' "${TMP_ROOT}/skip_gdocs/rclone.log"
grep -q '^lsf -R --files-only .*--fast-list' "${TMP_ROOT}/skip_gdocs/rclone.log"
grep -q '^copy .*--fast-list' "${TMP_ROOT}/skip_gdocs/rclone.log"
if grep -q -- '--drive-export-formats' "${TMP_ROOT}/skip_gdocs/rclone.log"; then
  echo "::error::[FAIL] skip_gdocs unexpectedly passed --drive-export-formats"
  exit 1
fi
assert_creds_cleaned "skip_gdocs"
if ! printf '%s' "${OUT1}" | grep -q 'Pre-download count=2, bytes=128'; then
  echo "::error::[FAIL] skip_gdocs missing pre-download summary: ${OUT1}"
  exit 1
fi
echo "[PASS] pull-skip-gdocs-fast-list-and-cleanup"

# 2. export_google_docs=true passes --drive-export-formats and --max-age
run_pull "export_md" \
  EXPORT_GOOGLE_DOCS=true \
  GOOGLE_DOCS_EXPORT_FORMATS="md,csv" \
  MAX_AGE="7d" \
  FAKE_SIZE_JSON='{"count":1,"bytes":64}' >/dev/null 2>&1
grep -q -- '--drive-export-formats md,csv' "${TMP_ROOT}/export_md/rclone.log"
grep -q -- '--max-age 7d' "${TMP_ROOT}/export_md/rclone.log"
if grep -q -- '--drive-skip-gdocs' "${TMP_ROOT}/export_md/rclone.log"; then
  echo "::error::[FAIL] export_md unexpectedly passed --drive-skip-gdocs"
  exit 1
fi
assert_creds_cleaned "export_md"
echo "[PASS] pull-export-formats-and-max-age"

# 3. Warning thresholds emit ::warning:: without failing
OUT_WARN_FILES="$(run_pull "warn_files" \
  WARN_RAW_FILES_OVERRIDE=5 MAX_RAW_FILES_OVERRIDE=10 \
  FAKE_SIZE_JSON='{"count":5,"bytes":100}' 2>&1)"
if ! printf '%s' "${OUT_WARN_FILES}" | grep -q '::warning::Source approaching hard ceiling'; then
  echo "::error::[FAIL] warn_files did not emit ::warning:: ${OUT_WARN_FILES}"
  exit 1
fi
assert_creds_cleaned "warn_files"
echo "[PASS] pull-warn-file-threshold"

OUT_WARN_BYTES="$(run_pull "warn_bytes" \
  WARN_RAW_BYTES_OVERRIDE=500 MAX_RAW_BYTES_OVERRIDE=1000 \
  FAKE_SIZE_JSON='{"count":1,"bytes":500}' 2>&1)"
if ! printf '%s' "${OUT_WARN_BYTES}" | grep -q '::warning::Source approaching hard ceiling'; then
  echo "::error::[FAIL] warn_bytes did not emit ::warning:: ${OUT_WARN_BYTES}"
  exit 1
fi
assert_creds_cleaned "warn_bytes"
echo "[PASS] pull-warn-byte-threshold"

# 4. Hard ceilings fail before rclone copy, emit SIZE_CEILING_EXCEEDED, and clean creds
if OUT_MAX_FILES="$(run_pull "max_files" \
  WARN_RAW_FILES_OVERRIDE=3 MAX_RAW_FILES_OVERRIDE=5 \
  FAKE_SIZE_JSON='{"count":6,"bytes":100}' 2>&1)"; then
  echo "::error::[FAIL] max_files should have failed"
  exit 1
fi
if ! printf '%s' "${OUT_MAX_FILES}" | grep -q 'MAX_RAW_FILES'; then
  echo "::error::[FAIL] max_files missing MAX_RAW_FILES error: ${OUT_MAX_FILES}"
  exit 1
fi
grep -q '^error_code=SIZE_CEILING_EXCEEDED$' "${TMP_ROOT}/max_files/gh_out.txt"
if grep -q '^copy ' "${TMP_ROOT}/max_files/rclone.log"; then
  echo "::error::[FAIL] max_files invoked rclone copy after ceiling breach"
  exit 1
fi
assert_creds_cleaned "max_files"
echo "[PASS] pull-blocks-max-raw-files-and-cleans-creds"

if OUT_MAX_BYTES="$(run_pull "max_bytes" \
  WARN_RAW_BYTES_OVERRIDE=500 MAX_RAW_BYTES_OVERRIDE=1000 \
  FAKE_SIZE_JSON='{"count":2,"bytes":1001}' 2>&1)"; then
  echo "::error::[FAIL] max_bytes should have failed"
  exit 1
fi
if ! printf '%s' "${OUT_MAX_BYTES}" | grep -q 'MAX_RAW_BYTES'; then
  echo "::error::[FAIL] max_bytes missing MAX_RAW_BYTES error: ${OUT_MAX_BYTES}"
  exit 1
fi
grep -q '^error_code=SIZE_CEILING_EXCEEDED$' "${TMP_ROOT}/max_bytes/gh_out.txt"
if grep -q '^copy ' "${TMP_ROOT}/max_bytes/rclone.log"; then
  echo "::error::[FAIL] max_bytes invoked rclone copy after ceiling breach"
  exit 1
fi
assert_creds_cleaned "max_bytes"
echo "[PASS] pull-blocks-max-raw-bytes-and-cleans-creds"

# 5. Duplicate Drive paths fail closed with DUPLICATE_DRIVE_PATH; redact when debug_listing=false
DUP_LIST=$'docs/dup.md\ndocs/unique.md\ndocs/dup.md\n'
if OUT_DUP_QUIET="$(run_pull "dup_quiet" DEBUG_LISTING=false FAKE_LSF_OUT="${DUP_LIST}" 2>&1)"; then
  echo "::error::[FAIL] dup_quiet should have failed on duplicate paths"
  exit 1
fi
if ! printf '%s' "${OUT_DUP_QUIET}" | grep -q 'Found 1 duplicate relative path'; then
  echo "::error::[FAIL] dup_quiet missing duplicate count error: ${OUT_DUP_QUIET}"
  exit 1
fi
grep -q '^error_code=DUPLICATE_DRIVE_PATH$' "${TMP_ROOT}/dup_quiet/gh_out.txt"
if printf '%s' "${OUT_DUP_QUIET}" | grep -q 'docs/dup.md'; then
  echo "::error::[FAIL] dup_quiet leaked duplicate filename when debug_listing=false"
  exit 1
fi
if grep -q '^copy ' "${TMP_ROOT}/dup_quiet/rclone.log"; then
  echo "::error::[FAIL] dup_quiet invoked rclone copy despite duplicate paths"
  exit 1
fi
assert_creds_cleaned "dup_quiet"
echo "[PASS] pull-blocks-duplicate-paths-redacted"

if OUT_DUP_DBG="$(run_pull "dup_debug" DEBUG_LISTING=true FAKE_LSF_OUT="${DUP_LIST}" 2>&1)"; then
  echo "::error::[FAIL] dup_debug should have failed on duplicate paths"
  exit 1
fi
if ! printf '%s' "${OUT_DUP_DBG}" | grep -q 'docs/dup.md'; then
  echo "::error::[FAIL] dup_debug should show duplicate path when debug_listing=true: ${OUT_DUP_DBG}"
  exit 1
fi
assert_creds_cleaned "dup_debug"
echo "[PASS] pull-blocks-duplicate-paths-debug-listing"

# 5b. debug_listing neutralizes leading "::" workflow commands in Drive filenames
CMD_INJ_LIST=$'::set-env name=EVIL::1\nnormal.md\n'
OUT_CMD_INJ="$(run_pull "cmd_inj" DEBUG_LISTING=true FAKE_LSF_OUT="${CMD_INJ_LIST}" 2>&1)"
if printf '%s\n' "${OUT_CMD_INJ}" | grep -Eq '^::set-env'; then
  echo "::error::[FAIL] debug_listing emitted raw leading workflow command: ${OUT_CMD_INJ}"
  exit 1
fi
if ! printf '%s\n' "${OUT_CMD_INJ}" | grep -Fq '\::set-env name=EVIL::1'; then
  echo "::error::[FAIL] debug_listing did not neutralize workflow command: ${OUT_CMD_INJ}"
  exit 1
fi
assert_creds_cleaned "cmd_inj"
echo "[PASS] pull-debug-listing-neutralizes-workflow-commands"

# 6. ARM64 architecture selects pinned linux-arm64 archive and hash; unknown arch fails closed
ARM_CURL_LOG="${TMP_ROOT}/arm64_curl.log"
: > "${ARM_CURL_LOG}"
run_pull "arm64" \
  FAKE_UNAME_M="aarch64" \
  EXPECTED_RCLONE_ARCH="linux-arm64" \
  EXPECTED_PINNED_SHA256="${PINNED_SHA256_ARM64}" \
  FAKE_CURL_LOG="${ARM_CURL_LOG}" >/dev/null 2>&1
grep -q 'rclone-v1.76.1-linux-arm64.zip' "${ARM_CURL_LOG}"
assert_creds_cleaned "arm64"
echo "[PASS] pull-arm64-pinned-binary"

if OUT_BAD_ARCH="$(run_pull "bad_arch" FAKE_UNAME_M="riscv64" 2>&1)"; then
  echo "::error::[FAIL] bad_arch should have failed"
  exit 1
fi
if ! printf '%s' "${OUT_BAD_ARCH}" | grep -q 'Unsupported runner architecture'; then
  echo "::error::[FAIL] bad_arch missing architecture error: ${OUT_BAD_ARCH}"
  exit 1
fi
grep -q '^error_code=INVALID_INPUT$' "${TMP_ROOT}/bad_arch/gh_out.txt"
assert_creds_cleaned "bad_arch"
echo "[PASS] pull-rejects-unsupported-arch"

echo "All pull.sh offline tests passed."
