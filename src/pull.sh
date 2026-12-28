#!/usr/bin/env bash
set -euo pipefail

# Install SHA256-pinned rclone v1.76.1 (linux-amd64 / linux-arm64), check for
# duplicate Drive relative paths, enforce pre-download ceilings, and pull read-only.

RCLONE_VERSION="v1.76.1"
RCLONE_SHA256_AMD64="76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31"
RCLONE_SHA256_ARM64="3eef4b7ed3f71f9d8c37ab63939caafb35f61441819bb91c53b4ce5c1181c698"

MAX_RAW_FILES="${MAX_RAW_FILES_OVERRIDE:-5000}"
MAX_RAW_BYTES="${MAX_RAW_BYTES_OVERRIDE:-1073741824}"   # 1 GiB raw download ceiling
WARN_RAW_FILES="${WARN_RAW_FILES_OVERRIDE:-3000}"
WARN_RAW_BYTES="${WARN_RAW_BYTES_OVERRIDE:-629145600}"  # 600 MiB proactive archive warning

if [ -z "${RUNNER_TEMP:-}" ]; then
  echo "::error::RUNNER_TEMP must be set."
  exit 1
fi
if [ -z "${GDRIVE_SA_JSON:-}" ] || [ -z "${GDRIVE_FOLDER_ID:-}" ]; then
  echo "::error::Missing required GDRIVE_SA_JSON or GDRIVE_FOLDER_ID."
  exit 1
fi

SA_FILE="${RUNNER_TEMP}/gdrive-sa.json"
RCLONE_CONF="${RUNNER_TEMP}/rclone.conf"
RCLONE_DL="${RUNNER_TEMP}/rclone-dl"
RCLONE_BIN_DIR="${RUNNER_TEMP}/rclone-bin"
RCLONE_BIN="${RCLONE_BIN_DIR}/rclone"
RAW_DIR="${RUNNER_TEMP}/gdrive_raw"
LSF_FILE="${RUNNER_TEMP}/gdrive_lsf.txt"

cleanup() {
  rm -f "${SA_FILE}" "${RCLONE_CONF}" "${LSF_FILE}"
  rm -rf "${RCLONE_DL}"
}
trap cleanup EXIT

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [ "${OS_NAME}" != "Linux" ]; then
  echo "::error::Unsupported runner OS '${OS_NAME}'; pinned rclone binaries target Linux only."
  exit 1
fi
case "${ARCH_NAME}" in
  x86_64|amd64)
    RCLONE_ARCH="linux-amd64"
    RCLONE_SHA256="${RCLONE_SHA256_AMD64}"
    ;;
  aarch64|arm64)
    RCLONE_ARCH="linux-arm64"
    RCLONE_SHA256="${RCLONE_SHA256_ARM64}"
    ;;
  *)
    echo "::error::Unsupported runner architecture '${ARCH_NAME}'; expected x86_64 or arm64/aarch64."
    exit 1
    ;;
esac

RCLONE_ZIP="rclone-${RCLONE_VERSION}-${RCLONE_ARCH}.zip"
RCLONE_URL="https://github.com/rclone/rclone/releases/download/${RCLONE_VERSION}/${RCLONE_ZIP}"

if ! command -v rsync >/dev/null 2>&1; then
  echo "::error::rsync is required on runner."
  exit 1
fi

# Install pinned rclone into RUNNER_TEMP (no sudo required)
rm -rf "${RCLONE_DL}" "${RCLONE_BIN_DIR}"
mkdir -p "${RCLONE_DL}" "${RCLONE_BIN_DIR}"
curl -fsSL --retry 3 --max-time 60 "${RCLONE_URL}" -o "${RCLONE_DL}/${RCLONE_ZIP}"
echo "${RCLONE_SHA256}  ${RCLONE_DL}/${RCLONE_ZIP}" | sha256sum -c -
unzip -q -o "${RCLONE_DL}/${RCLONE_ZIP}" -d "${RCLONE_DL}"
install -m 755 "${RCLONE_DL}/rclone-${RCLONE_VERSION}-${RCLONE_ARCH}/rclone" "${RCLONE_BIN}"
rm -rf "${RCLONE_DL}"
"${RCLONE_BIN}" version | sed -n '1p'

CLEAN_FOLDER_ID="$(printf '%s' "${GDRIVE_FOLDER_ID}" | tr -d '[:space:]')"
if [ "${DEBUG_LISTING:-false}" = "true" ]; then
  echo "[DEBUG] CLEAN_FOLDER_ID length: ${#CLEAN_FOLDER_ID}"
fi

# Ensure credential files are owner-only from creation (0600)
(
  umask 077
  printf '%s' "${GDRIVE_SA_JSON}" > "${SA_FILE}"
  chmod 600 "${SA_FILE}"

  cat > "${RCLONE_CONF}" <<EOF
[gdrive_outbox]
type = drive
scope = drive.readonly
service_account_file = ${SA_FILE}
root_folder_id = ${CLEAN_FOLDER_ID}
EOF
  chmod 600 "${RCLONE_CONF}"
)

rm -rf "${RAW_DIR}"
mkdir -p "${RAW_DIR}"

RCLONE_ARGS=(
  --config "${RCLONE_CONF}"
  --fast-list
  --transfers 4
  --checkers 8
)

EXPORT_FORMATS="${GOOGLE_DOCS_EXPORT_FORMATS:-md,csv,pptx,pdf}"
if [ "${EXPORT_GOOGLE_DOCS:-false}" = "true" ]; then
  echo "[INFO] Exporting Google Workspace docs with formats: ${EXPORT_FORMATS}"
  RCLONE_ARGS+=(--drive-export-formats "${EXPORT_FORMATS}")
else
  RCLONE_ARGS+=(--drive-skip-gdocs)
fi

if [ -n "${MAX_AGE:-}" ]; then
  echo "[INFO] Filtering source folder with --max-age ${MAX_AGE}"
  RCLONE_ARGS+=(--max-age "${MAX_AGE}")
fi

echo "[INFO] Checking source folder summary (count & total size only):"
SIZE_JSON="$("${RCLONE_BIN}" size --json "gdrive_outbox:" "${RCLONE_ARGS[@]}")"
python3 - "${SIZE_JSON}" "${MAX_RAW_FILES}" "${MAX_RAW_BYTES}" "${WARN_RAW_FILES}" "${WARN_RAW_BYTES}" << 'PYSIZE'
import json
import sys

data = json.loads(sys.argv[1] or "{}")
count = int(data.get("count") or 0)
total_bytes = int(data.get("bytes") or 0)
max_files = int(sys.argv[2])
max_bytes = int(sys.argv[3])
warn_files = int(sys.argv[4])
warn_bytes = int(sys.argv[5])

print(f"[INFO] Pre-download count={count}, bytes={total_bytes}")
if count > max_files:
    print(f"::error::Source file count ({count}) exceeds MAX_RAW_FILES ceiling ({max_files}). Archive old files first.")
    sys.exit(1)
if total_bytes > max_bytes:
    print(f"::error::Source total size ({total_bytes} B) exceeds MAX_RAW_BYTES ceiling ({max_bytes} B). Archive old files first.")
    sys.exit(1)
if count >= warn_files or total_bytes >= warn_bytes:
    print(f"::warning::Source approaching hard ceiling (count={count}/{max_files}, bytes={total_bytes}/{max_bytes}). Archive old files or pass max_age.")
PYSIZE

echo "[INFO] Checking for duplicate relative paths in source folder..."
"${RCLONE_BIN}" lsf -R --files-only "gdrive_outbox:" "${RCLONE_ARGS[@]}" > "${LSF_FILE}"
python3 - "${DEBUG_LISTING:-false}" "${LSF_FILE}" << 'PYDUP'
import collections
import sys

debug_listing = sys.argv[1].strip().lower() == "true"
lsf_path = sys.argv[2]
# Preserve leading/trailing spaces inside filenames; strip only line endings.
with open(lsf_path, "r", encoding="utf-8", errors="replace") as fh:
    paths = [line.rstrip("\r\n") for line in fh if line.rstrip("\r\n") != ""]
counts = collections.Counter(paths)
dups = sorted(p for p, c in counts.items() if c > 1)
if dups:
    print(
        f"::error::Found {len(dups)} duplicate relative path(s) in Google Drive source folder. "
        "rclone silently skips duplicate names; rename, deduplicate, or remove colliding files/exports before re-running."
    )
    if debug_listing:
        for p in dups[:100]:
            print(f"  - duplicate ({counts[p]}x): {p}")
        if len(dups) > 100:
            print(f"  ... ({len(dups) - 100} more)")
    else:
        print("[INFO] Duplicate paths are redacted when debug_listing=false.")
    sys.exit(1)
print(f"[INFO] Duplicate path check passed ({len(paths)} unique file path(s)).")
PYDUP

if [ "${DEBUG_LISTING:-false}" = "true" ] && [ -s "${LSF_FILE}" ]; then
  echo "[DEBUG] debug_listing=true — listing filenames in gdrive_outbox:"
  cat "${LSF_FILE}"
fi

echo "[INFO] Downloading files from gdrive_outbox..."
DL_START="$(date +%s)"
"${RCLONE_BIN}" copy "gdrive_outbox:" "${RAW_DIR}" "${RCLONE_ARGS[@]}"
DL_END="$(date +%s)"
echo "[TIMING] Download phase took $((DL_END - DL_START))s"
