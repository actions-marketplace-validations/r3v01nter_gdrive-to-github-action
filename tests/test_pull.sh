#!/usr/bin/env bash
set -euo pipefail

# Offline tests for the real src/pull.sh using test-local stub tools on PATH.
# src/pull.sh itself remains unmodified with strict SHA-256 verification enabled.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PULL_SH="${REPO_ROOT}/src/pull.sh"
PINNED_SHA256="76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31"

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

cat > "${FAKE_BIN}/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    shift
    out="$1"
  fi
  shift
done
if [ -z "${out}" ]; then
  echo "stub curl: missing -o" >&2
  exit 1
fi
printf 'stub-rclone-zip\n' > "${out}"
EOF
chmod +x "${FAKE_BIN}/curl"

cat > "${FAKE_BIN}/sha256sum" <<EOF
#!/usr/bin/env bash
set -euo pipefail
line="\$(cat)"
case "\${line}" in
  "${PINNED_SHA256}  "*) exit 0 ;;
  *)
    echo "stub sha256sum: unexpected hash line: \${line}" >&2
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
mkdir -p "${dest}/rclone-v1.76.1-linux-amd64"
cat > "${dest}/rclone-v1.76.1-linux-amd64/rclone" <<'FAKE_RCLONE'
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
chmod +x "${dest}/rclone-v1.76.1-linux-amd64/rclone"
EOF
chmod +x "${FAKE_BIN}/unzip"

run_pull() {
  local case_name="$1"
  shift
  local rt="${TMP_ROOT}/${case_name}"
  mkdir -p "${rt}"
  local log_file="${rt}/rclone.log"
  : > "${log_file}"
  env \
    PATH="${FAKE_BIN}:${PATH}" \
    RUNNER_TEMP="${rt}" \
    GDRIVE_SA_JSON='{"type":"service_account","project_id":"test"}' \
    GDRIVE_FOLDER_ID="1AbCdEfGhIjKlMnOpQrStUvWxYz" \
    FAKE_RCLONE_LOG="${log_file}" \
    "$@" \
    bash "${PULL_SH}"
}

assert_creds_cleaned() {
  local case_name="$1"
  local rt="${TMP_ROOT}/${case_name}"
  if [ -e "${rt}/gdrive-sa.json" ] || [ -e "${rt}/rclone.conf" ]; then
    echo "::error::[FAIL] ${case_name}: credential files were not cleaned up by trap EXIT"
    exit 1
  fi
}

# 1. export_google_docs=false passes --drive-skip-gdocs and cleans credentials
LAST_LOG="${TMP_ROOT}/skip_gdocs/rclone.log"
if ! LAST_OUT="$(run_pull "skip_gdocs" EXPORT_GOOGLE_DOCS=false FAKE_SIZE_JSON='{"count":2,"bytes":128}' 2>&1)"; then
  echo "::error::[FAIL] skip_gdocs exited non-zero:" >&2
  printf '%s\n' "${LAST_OUT}" >&2
  exit 1
fi
OUT1="${LAST_OUT}"
grep -q '^size .*--drive-skip-gdocs' "${TMP_ROOT}/skip_gdocs/rclone.log"
if grep -q -- '--drive-export-formats' "${TMP_ROOT}/skip_gdocs/rclone.log"; then
  echo "::error::[FAIL] skip_gdocs unexpectedly passed --drive-export-formats"
  exit 1
fi
grep -q '^copy ' "${TMP_ROOT}/skip_gdocs/rclone.log"
assert_creds_cleaned "skip_gdocs"
if ! printf '%s' "${OUT1}" | grep -q 'Pre-download count=2, bytes=128'; then
  echo "::error::[FAIL] skip_gdocs missing pre-download summary: ${OUT1}"
  exit 1
fi
echo "[PASS] pull-skip-gdocs-and-cleanup"

# 2. export_google_docs=true passes --drive-export-formats and --max-age
run_pull "export_md" \
  EXPORT_GOOGLE_DOCS=true \
  GOOGLE_DOCS_EXPORT_FORMATS="md,pdf" \
  MAX_AGE="7d" \
  FAKE_SIZE_JSON='{"count":1,"bytes":64}' >/dev/null 2>&1
grep -q -- '--drive-export-formats md,pdf' "${TMP_ROOT}/export_md/rclone.log"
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

# 4. Hard ceilings fail before rclone copy and still clean credentials via trap EXIT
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
if grep -q '^copy ' "${TMP_ROOT}/max_bytes/rclone.log"; then
  echo "::error::[FAIL] max_bytes invoked rclone copy after ceiling breach"
  exit 1
fi
assert_creds_cleaned "max_bytes"
echo "[PASS] pull-blocks-max-raw-bytes-and-cleans-creds"

echo "All pull.sh offline tests passed."
