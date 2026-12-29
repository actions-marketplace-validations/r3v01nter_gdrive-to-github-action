#!/usr/bin/env bash
set -euo pipefail

# Deliver staged files into the repository using two-phase snapshot mirror deletion,
# rsync, .gitignore loss detection, git commit/push (direct with smart retry or
# idempotent PR branch reuse), optional HTTPS token auth (compatible with
# persist-credentials: false), safe Step Summary reporting, and PR create/update.

ASKPASS_FILE=""
EMPTY_DRY_TARGET=""
ERROR_CODE_EMITTED="false"
cleanup_askpass() {
  local rc=$?
  if [ -n "${ASKPASS_FILE}" ]; then
    rm -f "${ASKPASS_FILE}"
  fi
  if [ -n "${EMPTY_DRY_TARGET}" ]; then
    rm -rf "${EMPTY_DRY_TARGET}"
  fi
  if [ "${rc}" -ne 0 ] && [ "${ERROR_CODE_EMITTED}" != "true" ] && [ -n "${GITHUB_OUTPUT:-}" ]; then
    if ! grep -q '^error_code=' "${GITHUB_OUTPUT}" 2>/dev/null; then
      printf 'error_code=DELIVER_ERROR\n' >> "${GITHUB_OUTPUT}" || true
    fi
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
  if [ "${key}" = "error_code" ]; then
    ERROR_CODE_EMITTED="true"
  fi
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "${key}" "${value}" >> "${GITHUB_OUTPUT}"
  fi
}

safe_log_val() {
  python3 -c '
import re, sys
raw = sys.stdin.read()
cleaned = raw.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", cleaned)
if cleaned.startswith("::"):
    cleaned = "\\" + cleaned
sys.stdout.write(cleaned)
'
}

fail_with() {
  local code="$1"
  local msg="$2"
  emit_output "error_code" "${code}"
  echo "::error::${msg}"
  exit 1
}

safe_log_lines() {
  python3 -c '
import re, sys
for raw in sys.stdin:
    line = raw.rstrip("\r\n")
    cleaned = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", line)
    if cleaned.startswith("::"):
        cleaned = "\\" + cleaned
    print(cleaned)
'
}

derive_pr_branch() {
  local is_root="$1"
  local subdir="$2"
  python3 - "${is_root}" "${subdir}" << 'PYPRBR'
import hashlib
import re
import sys

is_root = sys.argv[1] == "true"
subdir = sys.argv[2]

if is_root:
    print("sync/gdrive-root")
    sys.exit(0)
if subdir == "inbox/gdrive":
    print("sync/gdrive")
    sys.exit(0)

slug = re.sub(r"[^a-z0-9_-]+", "-", subdir.lower()).strip("-_.")
digest = hashlib.sha256(subdir.encode("utf-8")).hexdigest()[:8]
if not slug:
    print(f"sync/gdrive-{digest}")
elif slug == subdir.lower().replace("/", "-") and len(slug) <= 48:
    print(f"sync/gdrive-{slug}")
else:
    print(f"sync/gdrive-{slug[:40].rstrip('-_.')}-{digest}")
PYPRBR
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

handle_gh_error() {
  local action_desc="$1"
  local err_msg="$2"
  local safe_err
  safe_err="$(printf '%s' "${err_msg}" | safe_log_val)"
  if printf '%s' "${err_msg}" | grep -qi 'not permitted to create or approve pull requests'; then
    fail_with "PR_PERMISSION_DENIED" "Branch '${PR_HEAD}' has been pushed to remote, but GitHub Actions is not allowed to create Pull Requests in this repository. Enable 'Allow GitHub Actions to create and approve pull requests' under Settings → Actions → General → Workflow permissions (or switch to push_mode: direct)."
  fi
  fail_with "PR_ERROR" "Failed to ${action_desc} for branch '${PR_HEAD}': ${safe_err}"
}

open_pr() {
  if [ -z "${GH_TOKEN:-}" ]; then
    fail_with "INVALID_INPUT" "GH_TOKEN is required to open a Pull Request."
  fi
  local pr_base="${PR_BASE:-${GITHUB_REF_NAME:-}}"
  if [ -z "${PR_HEAD:-}" ] || [ -z "${PR_COMMIT:-}" ] || [ -z "${pr_base}" ]; then
    fail_with "INVALID_INPUT" "PR_HEAD, PR_COMMIT, and PR_BASE (or GITHUB_REF_NAME) must be set for --open-pr."
  fi
  local display_target="${CLEAN_SUBDIR:-.}"
  local custom_title="${CUSTOM_PR_TITLE:-}"
  custom_title="$(printf '%s' "${custom_title}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  local pr_title="chore(sync): Google Drive delivery (${PR_COMMIT})"
  if [ -n "${custom_title}" ]; then
    pr_title="${custom_title}"
  fi
  local pr_body="Automated sync from Google Drive (run \`${GITHUB_RUN_ID:-local}\`, commit \`${PR_COMMIT}\`, target \`${display_target}\`). Review before merging."
  local pr_url existing_url err_file err_msg

  err_file="$(mktemp)"
  if ! existing_url="$(gh pr list --base "${pr_base}" --head "${PR_HEAD}" --state open --json url --jq '.[0].url // ""' 2>"${err_file}")"; then
    err_msg="$(cat "${err_file}")"
    rm -f "${err_file}"
    handle_gh_error "list open Pull Requests" "${err_msg}"
  fi
  rm -f "${err_file}"

  existing_url="$(printf '%s' "${existing_url}" | tr -d '[:space:]')"
  if [ -n "${existing_url}" ]; then
    if [ "${PR_TREE_UNCHANGED:-false}" = "true" ]; then
      pr_url="${existing_url}"
      if [ -n "${custom_title}" ]; then
        local current_title=""
        err_file="$(mktemp)"
        if current_title="$(gh pr view "${existing_url}" --json title --jq '.title' 2>"${err_file}")"; then
          rm -f "${err_file}"
          if [ "${current_title}" != "${pr_title}" ]; then
            err_file="$(mktemp)"
            if ! gh pr edit "${existing_url}" --title="${pr_title}" >/dev/null 2>"${err_file}"; then
              err_msg="$(cat "${err_file}")"
              rm -f "${err_file}"
              handle_gh_error "update existing Pull Request title" "${err_msg}"
            fi
            rm -f "${err_file}"
            echo "[INFO] Updated title on unchanged PR: ${pr_url}"
          else
            echo "[INFO] Existing open PR already matches remote tree and title: ${pr_url}"
          fi
        else
          err_msg="$(cat "${err_file}")"
          rm -f "${err_file}"
          local safe_view_err
          safe_view_err="$(printf '%s' "${err_msg}" | safe_log_val)"
          echo "::warning::Could not inspect existing PR title on ${pr_url}: ${safe_view_err}"
        fi
      else
        echo "[INFO] Existing open PR already matches remote tree: ${pr_url}"
      fi
    else
      err_file="$(mktemp)"
      if ! gh pr edit "${existing_url}" --title="${pr_title}" --body="${pr_body}" >/dev/null 2>"${err_file}"; then
        err_msg="$(cat "${err_file}")"
        rm -f "${err_file}"
        handle_gh_error "update existing Pull Request" "${err_msg}"
      fi
      rm -f "${err_file}"
      pr_url="${existing_url}"
      echo "[INFO] Updated existing PR: ${pr_url}"
    fi
  else
    err_file="$(mktemp)"
    if ! pr_url="$(gh pr create --base "${pr_base}" --head "${PR_HEAD}" --title="${pr_title}" --body="${pr_body}" 2>"${err_file}")"; then
      err_msg="$(cat "${err_file}")"
      rm -f "${err_file}"
      handle_gh_error "create Pull Request" "${err_msg}"
    fi
    rm -f "${err_file}"
    echo "[INFO] Created PR: ${pr_url}"
  fi

  if [ -n "${pr_url:-}" ] && [ -n "${PR_LABELS:-}" ]; then
    local lbl_tmp lbl err_lbl safe_err_lbl lbl_applied=0 lbl_failed=0
    lbl_tmp="$(mktemp)"
    if python3 - "${lbl_tmp}" << 'PYLBLPARSE'
import json
import os
import sys

out_path = sys.argv[1]
raw = os.environ.get("PR_LABELS", "").strip()
labels = None
if raw.startswith("["):
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            labels = [str(x).strip() for x in parsed if str(x).strip()]
    except json.JSONDecodeError:
        labels = None
if labels is None:
    labels = [x.strip() for x in raw.split(",") if x.strip()]
with open(out_path, "w", encoding="utf-8") as fh:
    for lbl in labels:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in lbl):
            sys.exit(1)
        fh.write(lbl + "\n")
PYLBLPARSE
    then
      while IFS= read -r lbl || [ -n "${lbl}" ]; do
        [ -z "${lbl}" ] && continue
        err_file="$(mktemp)"
        if gh pr edit "${pr_url}" --add-label="${lbl}" >/dev/null 2>"${err_file}"; then
          lbl_applied=$((lbl_applied + 1))
        else
          lbl_failed=$((lbl_failed + 1))
          err_lbl="$(cat "${err_file}")"
          safe_err_lbl="$(printf '%s' "${err_lbl}" | safe_log_val)"
          echo "::warning::Failed to apply label '${lbl}' to ${pr_url}: ${safe_err_lbl}"
        fi
        rm -f "${err_file}"
      done < "${lbl_tmp}"
      echo "[INFO] PR labels summary: applied=${lbl_applied} failed=${lbl_failed}"
      if [ "${lbl_failed}" -gt 0 ]; then
        echo "::warning::Some PR labels failed to apply on ${pr_url} (applied=${lbl_applied}, failed=${lbl_failed})."
      fi
    else
      echo "::warning::Skipping invalid pr_labels value; PR delivery itself succeeded."
    fi
    rm -f "${lbl_tmp}"
  fi

  emit_output "pr_url" "${pr_url}"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo ""
      echo "Pull Request: ${pr_url}"
      if [ -n "${PR_LABELS:-}" ]; then
        echo ""
        echo "| Metric | Value |"
        echo "| :--- | :--- |"
        echo "| PR labels | ${lbl_applied:-0} applied, ${lbl_failed:-0} failed |"
      fi
    } >> "${GITHUB_STEP_SUMMARY}"
  fi
}

compute_snapshot_meta() {
  local clean_subdir="$1"
  local target_dir="$2"
  local stage_dir="$3"
  local dry_run_tmp="$4"
  local del_list_tmp="$5"
  local base_head_sha="$6"
  local base_branch="$7"
  local push_mode="$8"
  local pr_branch="$9"
  python3 - "${clean_subdir}" "${target_dir}" "${stage_dir}" "${dry_run_tmp}" "${del_list_tmp}" "${DEBUG_LISTING}" "${IS_PRIVATE_REPO}" "${base_head_sha}" "${base_branch}" "${push_mode}" "${pr_branch}" << 'PYSNAP'
import hashlib
import os
import re
import stat
import sys

clean_subdir = sys.argv[1]
target_dir = os.path.abspath(sys.argv[2])
stage_dir = os.path.abspath(sys.argv[3])
dry_run_path = sys.argv[4]
del_list_path = sys.argv[5]
debug_listing = sys.argv[6].strip().lower() == "true"
is_private = sys.argv[7].strip().lower() == "true"
base_head_sha = sys.argv[8].strip()
base_branch = sys.argv[9].strip()
push_mode = sys.argv[10].strip()
pr_branch = sys.argv[11].strip()

PERMANENT_PROTECTED = frozenset({
    ".git", ".github", ".gitea", ".forgejo", ".buildkite", ".vscode", ".devcontainer", ".idea", ".husky",
    ".githooks", ".gitmodules", ".gitattributes", ".gitignore", ".envrc",
    ".direnv", ".gitconfig", ".lldbinit", ".pre-commit-config.yaml",
    ".gitlab-ci.yml", "jenkinsfile", ".circleci", ".zed",
})

def is_protected_deletion(rel_item: str) -> bool:
    rel_clean = rel_item.rstrip("/")
    parts = [p.lower() for p in rel_clean.split("/") if p]
    if any(p in PERMANENT_PROTECTED for p in parts):
        return True
    if parts and parts[-1].endswith(".code-workspace"):
        return True
    for idx in range(len(parts) - 1):
        if parts[idx] == ".pip" and parts[idx + 1] == "pip.conf":
            return True
    return False

def safe_log_str(value: str) -> str:
    cleaned = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", cleaned)
    if cleaned.startswith("::"):
        cleaned = "\\" + cleaned
    return cleaned

def stream_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as sf:
        while True:
            buf = sf.read(65536)
            if not buf:
                break
            digest.update(buf)
    return digest.hexdigest()

dels = set()
with open(dry_run_path, "r", encoding="utf-8", errors="replace") as fh:
    for raw in fh:
        line = raw.rstrip("\r\n")
        if line.startswith("*deleting   "):
            dels.add(line[12:])
del_lines = sorted(dels, key=lambda s: s.encode("utf-8"))

with open(del_list_path, "w", encoding="utf-8") as out_fh:
    for item in del_lines:
        out_fh.write(item + "\n")

staged = []
for dirpath, dirnames, filenames in os.walk(stage_dir, followlinks=False):
    dirnames.sort()
    for fname in sorted(filenames):
        full = os.path.join(dirpath, fname)
        rel = os.path.relpath(full, stage_dir).replace(os.sep, "/")
        staged.append((rel, full))
staged.sort(key=lambda pair: pair[0].encode("utf-8"))

h = hashlib.sha256()
h.update(b"base_head\0" + base_head_sha.encode("ascii") + b"\n")
h.update(b"base_branch\0" + base_branch.encode("utf-8") + b"\n")
h.update(b"push_mode\0" + push_mode.encode("utf-8") + b"\n")
h.update(b"pr_branch\0" + pr_branch.encode("utf-8") + b"\n")
h.update(b"target_subdir\0" + clean_subdir.encode("utf-8") + b"\n")
h.update(b"staged\0")
for rel, full in staged:
    st = os.lstat(full)
    mode = stat.S_IMODE(st.st_mode)
    if stat.S_ISLNK(st.st_mode):
        h.update(f"symlink\0{rel}\0{mode:04o}\0".encode("utf-8"))
        h.update(os.readlink(full).encode("utf-8", errors="surrogateescape") + b"\n")
    else:
        h.update(f"file\0{rel}\0{mode:04o}\0".encode("utf-8"))
        h.update(stream_sha256(full).encode("ascii") + b"\n")

# Hard boundary: refuse deleting any permanently protected path (even before issuing a token).
h.update(b"deletions\0")
for item in del_lines:
    if is_protected_deletion(item):
        if debug_listing or is_private:
            sys.stderr.write(f"[ERROR] Mirror delete refused for permanently protected path: {safe_log_str(item)}\n")
        else:
            sys.stderr.write("[ERROR] Mirror delete refused for a permanently protected path (<redacted>).\n")
        sys.exit(43)
    rel_key = item[:-1] if item.endswith("/") else item
    full = os.path.join(target_dir, rel_key)
    if "\x00" in item or not rel_key or not os.path.lexists(full):
        if debug_listing or is_private:
            sys.stderr.write(f"[ERROR] Unresolvable deletion path in target directory: {safe_log_str(item)}\n")
        else:
            sys.stderr.write("[ERROR] Unresolvable deletion path in target directory (<redacted>; set debug_listing=true only if filenames are safe to expose).\n")
        sys.exit(42)
    st = os.lstat(full)
    mode = stat.S_IMODE(st.st_mode)
    if stat.S_ISLNK(st.st_mode):
        h.update(f"symlink\0{item}\0".encode("utf-8"))
        h.update(os.readlink(full).encode("utf-8", errors="surrogateescape") + b"\n")
    elif stat.S_ISDIR(st.st_mode):
        h.update(f"dir\0{item}\0{mode:04o}\n".encode("utf-8"))
    elif stat.S_ISREG(st.st_mode):
        h.update(f"file\0{item}\0{mode:04o}\0".encode("utf-8"))
        h.update(stream_sha256(full).encode("ascii") + b"\n")
    else:
        h.update(f"other\0{item}\0{stat.S_IFMT(st.st_mode)}\0{mode:04o}\n".encode("utf-8"))

print(f"{len(del_lines)} {h.hexdigest()}")
PYSNAP
}

handle_snapshot_rc() {
  local rc="$1"
  rm -f "${DRY_RUN_TMP}" "${DEL_LIST_TMP}"
  if [ "${rc}" -eq 43 ]; then
    fail_with "PROTECTED_PATH_BLOCKED" "mirror_delete=true refused because one or more planned deletions hit permanently protected repository paths."
  fi
  if [ "${rc}" -eq 42 ]; then
    fail_with "INVALID_INPUT" "Mirror delete snapshot aborted: one or more planned deletion paths could not be resolved literally on disk (e.g., filenames with newlines or control characters)."
  fi
  fail_with "INVALID_INPUT" "Mirror delete snapshot calculation failed (exit ${rc})."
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
DRY_RUN="${DRY_RUN:-false}"
MAX_AGE="${MAX_AGE:-}"
PUSH_MODE="${PUSH_MODE:-direct}"
TARGET_BRANCH="${TARGET_BRANCH:-}"
PR_BRANCH="${PR_BRANCH:-}"
STAGED_COUNT="${STAGED_COUNT:-0}"
STAGED_BYTES="${STAGED_BYTES:-0}"
ALLOW_AGENT_CONFIG_FILES="${ALLOW_AGENT_CONFIG_FILES:-false}"
IS_PRIVATE_REPO="${IS_PRIVATE_REPO:-false}"

if [ ! -d "${STAGE_DIR}" ]; then
  fail_with "INVALID_INPUT" "Staging directory does not exist: ${STAGE_DIR}"
fi
if ! command -v rsync >/dev/null 2>&1; then
  fail_with "INVALID_INPUT" "rsync is required."
fi

# Independently validate STAGE_DIR entries (no symlinks/FIFOs/sockets/devices, no .git/.github)
# and count actual regular files to prevent spoofed STAGED_COUNT bypassing empty-stage guards.
PYCNT_RC=0
ACTUAL_STAGED_COUNT="$(python3 - "${STAGE_DIR}" << 'PYCNT'
import os, stat, sys
stage_dir = os.path.abspath(sys.argv[1])
count = 0
for dirpath, dirnames, filenames in os.walk(stage_dir, followlinks=False):
    for dn in dirnames:
        if dn.rstrip(" .").lower() in (".git", ".github"):
            sys.stderr.write("Protected .git/.github directory found in STAGE_DIR.\n")
            sys.exit(45)
        full = os.path.join(dirpath, dn)
        st = os.lstat(full)
        if not stat.S_ISDIR(st.st_mode):
            sys.stderr.write("Non-directory symlink/special entry found in STAGE_DIR.\n")
            sys.exit(44)
    for fn in filenames:
        if fn.rstrip(" .").lower() in (".git", ".github"):
            sys.stderr.write("Protected .git/.github entry found in STAGE_DIR.\n")
            sys.exit(45)
        full = os.path.join(dirpath, fn)
        st = os.lstat(full)
        if not stat.S_ISREG(st.st_mode):
            sys.stderr.write("Non-regular entry (symlink/FIFO/socket/device) found in STAGE_DIR.\n")
            sys.exit(44)
        count += 1
print(count)
PYCNT
)" || PYCNT_RC=$?
if [ "${PYCNT_RC}" -eq 45 ]; then
  fail_with "PROTECTED_PATH_BLOCKED" "STAGE_DIR contains protected .git or .github entry."
fi
if [ "${PYCNT_RC}" -ne 0 ]; then
  fail_with "INVALID_INPUT" "STAGE_DIR contains non-regular entries (symlink, FIFO, socket, or device)."
fi
if ! python3 - "${STAGED_COUNT}" "${ACTUAL_STAGED_COUNT}" << 'PYCMPCNT'
import re, sys
rep, act = sys.argv[1], sys.argv[2]
if not re.fullmatch(r"[0-9]+", rep):
    sys.exit(2)
if int(rep) != int(act):
    sys.exit(1)
PYCMPCNT
then
  fail_with "INVALID_INPUT" "Invalid or mismatched STAGED_COUNT: reported='${STAGED_COUNT}' vs actual='${ACTUAL_STAGED_COUNT}'."
fi
STAGED_COUNT="${ACTUAL_STAGED_COUNT}"

# Resolve actual checked-out branch instead of blindly trusting GITHUB_REF_NAME.
CHECKED_OUT_BRANCH="$(git symbolic-ref --quiet --short HEAD || true)"
if [ -n "${TARGET_BRANCH}" ]; then
  if [[ "${TARGET_BRANCH}" == -* || "${TARGET_BRANCH}" == */merge || "${TARGET_BRANCH}" == *..* ]] || ! git check-ref-format --branch "${TARGET_BRANCH}" >/dev/null 2>&1; then
    fail_with "BRANCH_SAFETY_ERROR" "Invalid target_branch='${TARGET_BRANCH}'."
  fi
fi

# Refuse detached HEAD in BOTH direct and pr modes to prevent stale-base commits or poison PRs.
if [ -z "${CHECKED_OUT_BRANCH}" ]; then
  fail_with "BRANCH_SAFETY_ERROR" "Repository is in detached HEAD state. Check out a branch explicitly before syncing (refused in both direct and pr modes)."
fi
if [[ "${CHECKED_OUT_BRANCH}" == */merge ]]; then
  fail_with "BRANCH_SAFETY_ERROR" "Refusing to sync onto synthetic merge ref '${CHECKED_OUT_BRANCH}'."
fi
if [ -n "${TARGET_BRANCH}" ] && [ "${CHECKED_OUT_BRANCH}" != "${TARGET_BRANCH}" ]; then
  fail_with "BRANCH_SAFETY_ERROR" "Checked-out branch '${CHECKED_OUT_BRANCH}' does not match target_branch '${TARGET_BRANCH}'. Aborting to avoid pushing to the wrong branch."
fi
BASE_BRANCH="${CHECKED_OUT_BRANCH}"

if [ "${PUSH_MODE}" = "pr" ]; then
  PR_BRANCH="$(printf '%s' "${PR_BRANCH}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  if [ -z "${PR_BRANCH}" ]; then
    PR_BRANCH="$(derive_pr_branch "${IS_ROOT_TARGET}" "${CLEAN_SUBDIR}")"
  fi
  if [[ "${PR_BRANCH}" == -* || "${PR_BRANCH}" == */merge || "${PR_BRANCH}" == *..* ]] || ! git check-ref-format --branch "${PR_BRANCH}" >/dev/null 2>&1; then
    fail_with "BRANCH_SAFETY_ERROR" "Invalid pr_branch='${PR_BRANCH}'."
  fi
  if [ "${PR_BRANCH}" = "${BASE_BRANCH}" ]; then
    fail_with "BRANCH_SAFETY_ERROR" "pr_branch ('${PR_BRANCH}') must differ from base branch '${BASE_BRANCH}'."
  fi
fi

if [ "${IS_ROOT_TARGET}" = "true" ]; then
  TARGET_DIR="."
else
  if [ -z "${CLEAN_SUBDIR}" ]; then
    fail_with "INVALID_INPUT" "CLEAN_SUBDIR must be set when IS_ROOT_TARGET=false."
  fi
  TARGET_DIR="./${CLEAN_SUBDIR}"
fi

# Resolve realpath BEFORE mkdir -p so even dangling symlinks pointing into protected dirs fail before directory creation.
REPO_REAL="$(python3 -c 'import os; print(os.path.realpath("."))')"
TARGET_REAL="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${TARGET_DIR}")"
if [ "${TARGET_REAL}" != "${REPO_REAL}" ] && [[ "${TARGET_REAL}" != "${REPO_REAL}/"* ]]; then
  fail_with "INVALID_INPUT" "Target directory escapes repository root."
fi
if [ "${TARGET_REAL}" != "${REPO_REAL}" ]; then
  TARGET_REL="$(python3 -c 'import os, sys; print(os.path.relpath(sys.argv[1], sys.argv[2]).replace(os.sep, "/"))' "${TARGET_REAL}" "${REPO_REAL}")"
  TARGET_REL_LOWER="$(printf '%s' "${TARGET_REL}" | tr '[:upper:]' '[:lower:]')"
  if printf '%s' "${TARGET_REL_LOWER}" | grep -Eq '(^|/)(\.git|\.github|\.gitea|\.forgejo|\.buildkite|\.vscode|\.devcontainer|\.idea|\.husky|\.githooks|\.direnv|\.circleci|\.zed|\.gitconfig|\.lldbinit|\.pre-commit-config\.yaml|\.gitlab-ci\.yml|jenkinsfile)(/|$)' || \
     printf '%s' "${TARGET_REL_LOWER}" | grep -Eq '\.code-workspace(/|$)' || \
     printf '%s' "${TARGET_REL_LOWER}" | grep -Eq '(^|/)\.pip/pip\.conf(/|$)'; then
    fail_with "PROTECTED_PATH_BLOCKED" "Target directory resolves into protected directory via symlink: ${TARGET_REL}"
  fi
  if printf '%s' "${TARGET_REL_LOWER}" | grep -Eq '(^|/)(\.cursor|\.claude|\.gemini|\.windsurf|\.cline|\.roo|\.codex|\.continue|\.junie|\.kiro|\.amazonq|\.opencode|\.agent|\.agents|\.trae)(/|$)'; then
    if [ "${ALLOW_AGENT_CONFIG_FILES}" != "true" ]; then
      fail_with "AGENT_CONFIG_BLOCKED" "Target directory resolves into AI agent config directory when allow_agent_config_files=false: ${TARGET_REL}"
    fi
    echo "::warning::allow_agent_config_files=true — target directory resolves into AI agent config directory: ${TARGET_REL}"
  fi
fi
# Reject any symlink in CLEAN_SUBDIR ancestor chain after protected/agent target checks so
# symlink aliases can never bypass git status DIRTY_WORKTREE isolation (M-01).
if [ "${IS_ROOT_TARGET}" != "true" ]; then
  if ! python3 - "${REPO_REAL}" "${CLEAN_SUBDIR}" << 'PYSYMANC'
import os, stat, sys
repo_real = sys.argv[1]
cur = repo_real
for part in sys.argv[2].split("/"):
    cur = os.path.join(cur, part)
    if not os.path.lexists(cur):
        break
    if stat.S_ISLNK(os.lstat(cur).st_mode):
        sys.stderr.write(f"target_subdir traverses symlink segment: {part}\n")
        sys.exit(1)
PYSYMANC
  then
    fail_with "PROTECTED_PATH_BLOCKED" "target_subdir cannot traverse symlink directories inside the repository."
  fi
fi

if [ "${DRY_RUN}" = "true" ]; then
  if [ -d "${TARGET_DIR}" ]; then
    RSYNC_TARGET="${TARGET_DIR}"
  else
    EMPTY_DRY_TARGET="$(mktemp -d)"
    RSYNC_TARGET="${EMPTY_DRY_TARGET}"
  fi
  GIT_RO=(git -c core.autocrlf=false -c core.quotepath=false)
  if ! "${GIT_RO[@]}" diff --cached --quiet; then
    fail_with "DIRTY_WORKTREE" "Git index already has staged changes before sync. Commit, stash, or unstage prior changes before running this Action."
  fi
  if [ "${IS_ROOT_TARGET}" = "true" ]; then
    if [ -n "$("${GIT_RO[@]}" status --porcelain --untracked-files=all)" ]; then
      fail_with "DIRTY_WORKTREE" "Repository working tree is dirty before root sync. Clean or ignore prior files before running with target_subdir='.'/'ROOT'."
    fi
  else
    if [ -n "$("${GIT_RO[@]}" status --porcelain --untracked-files=all -- "${TARGET_DIR}")" ]; then
      fail_with "DIRTY_WORKTREE" "Target directory '${TARGET_DIR}' contains uncommitted or untracked changes before sync."
    fi
  fi
else
  mkdir -p "${TARGET_DIR}"
  RSYNC_TARGET="${TARGET_DIR}"
  # Normalize git behavior before clean-worktree verification so line-ending settings never skew status.
  git config core.autocrlf false
  git config core.quotepath false

  # Pre-write worktree isolation check (fail-closed before rsync touches the workspace).
  if ! git diff --cached --quiet; then
    fail_with "DIRTY_WORKTREE" "Git index already has staged changes before sync. Commit, stash, or unstage prior changes before running this Action."
  fi
  if [ "${IS_ROOT_TARGET}" = "true" ]; then
    if [ -n "$(git status --porcelain --untracked-files=all)" ]; then
      fail_with "DIRTY_WORKTREE" "Repository working tree is dirty before root sync. Clean or ignore prior files before running with target_subdir='.'/'ROOT'."
    fi
  else
    if [ -n "$(git status --porcelain --untracked-files=all -- "${TARGET_DIR}")" ]; then
      fail_with "DIRTY_WORKTREE" "Target directory '${TARGET_DIR}' contains uncommitted or untracked changes before sync."
    fi
  fi
fi

# [M-02] Block untracked .gitignore conflicts before rsync overwrites or deletes local ignored files.
if [ -d "${TARGET_DIR}" ]; then
  if ! python3 - "${STAGE_DIR}" "${IS_ROOT_TARGET}" "${CLEAN_SUBDIR}" "${TARGET_DIR}" "${MIRROR_DELETE}" "${DEBUG_LISTING}" "${IS_PRIVATE_REPO}" << 'PYIGNCONFLICT'
import os, re, subprocess, sys

stage_dir = os.fsencode(os.path.abspath(sys.argv[1]))
is_root = sys.argv[2] == "true"
subdir_b = os.fsencode(sys.argv[3])
target_dir = sys.argv[4]
mirror_delete = sys.argv[5] == "true"
debug_listing = sys.argv[6].strip().lower() == "true"
is_private = sys.argv[7].strip().lower() == "true"

def safe_b(bval: bytes) -> str:
    s = bval.decode("utf-8", errors="replace")
    s = s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", s)
    return ("\\" + s) if s.startswith("::") else s

proc = subprocess.run(
    ["git", "-c", "core.autocrlf=false", "-c", "core.quotepath=false",
     "ls-files", "--others", "--ignored", "--exclude-standard", "-z", "--", target_dir],
    capture_output=True,
)
if proc.returncode != 0:
    sys.stderr.write("git ls-files ignored check failed.\n")
    sys.exit(2)

ignored_items = []
for raw in proc.stdout.split(b"\0"):
    if not raw:
        continue
    norm = raw
    while norm.startswith(b"./"):
        norm = norm[2:]
    if norm:
        ignored_items.append(norm)

if not ignored_items:
    sys.exit(0)

if mirror_delete:
    filtered = [p for p in ignored_items if p not in (b".git", b".github") and not p.startswith((b".git/", b".github/"))]
    if filtered:
        sys.stderr.write(f"Found {len(filtered)} untracked .gitignore file(s) inside target directory that mirror_delete would touch.\n")
        if debug_listing or is_private:
            for item in filtered[:20]:
                sys.stderr.write(f"  - ignored: {safe_b(item)}\n")
        sys.exit(1)
    sys.exit(0)

ignored_set = set(ignored_items)
ignored_dirs = set()
for item in ignored_items:
    parts = item.split(b"/")
    for idx in range(1, len(parts)):
        ignored_dirs.add(b"/".join(parts[:idx]))

conflicts = []
for dirpath, dirnames, filenames in os.walk(stage_dir, followlinks=False):
    for fn in filenames:
        full = os.path.join(dirpath, fn)
        rel = os.path.relpath(full, stage_dir).replace(os.sep.encode("ascii"), b"/")
        mapped = rel if is_root else (subdir_b + b"/" + rel)
        hit = mapped in ignored_set or mapped in ignored_dirs
        if not hit:
            mparts = mapped.split(b"/")
            for idx in range(1, len(mparts)):
                if b"/".join(mparts[:idx]) in ignored_set:
                    hit = True
                    break
        if hit:
            conflicts.append(mapped)

if conflicts:
    sys.stderr.write(f"Found {len(conflicts)} staged path(s) colliding with existing untracked .gitignore file(s).\n")
    if debug_listing or is_private:
        for c in conflicts[:20]:
            sys.stderr.write(f"  - conflict: {safe_b(c)}\n")
    sys.exit(1)
PYIGNCONFLICT
  then
    fail_with "DIRTY_WORKTREE" "Existing untracked .gitignore file(s) in '${TARGET_DIR}' would be overwritten or deleted by sync. Move or remove them before syncing."
  fi
fi

PUSH_START="$(date +%s)"
DELETE_COUNT=0
IGNORED_COUNT=0
CONFIRM_TOKEN=""
BASE_HEAD_SHA="$(git rev-parse HEAD)"

# Defense-in-depth rsync protect filters applied only on EXECUTE (never on PREVIEW so hard boundary catches deletions).
RSYNC_PROTECT_ARGS=(
  "--filter=P /.git"
  "--filter=P /.github"
  "--filter=P **/.git"
  "--filter=P **/.github"
  "--filter=P **/.gitea"
  "--filter=P **/.forgejo"
  "--filter=P **/.buildkite"
  "--filter=P **/.vscode"
  "--filter=P **/.devcontainer"
  "--filter=P **/.idea"
  "--filter=P **/.husky"
  "--filter=P **/.githooks"
  "--filter=P **/.gitmodules"
  "--filter=P **/.gitattributes"
  "--filter=P **/.gitignore"
  "--filter=P **/.envrc"
  "--filter=P **/.direnv"
  "--filter=P **/.gitconfig"
  "--filter=P **/.lldbinit"
  "--filter=P **/.pre-commit-config.yaml"
  "--filter=P **/.gitlab-ci.yml"
  "--filter=P **/Jenkinsfile"
  "--filter=P **/jenkinsfile"
  "--filter=P **/.circleci"
  "--filter=P **/.zed"
  "--filter=P **/*.code-workspace"
  "--filter=P **/.pip/pip.conf"
)

if [ "${DRY_RUN}" = "true" ]; then
  if [ "${MIRROR_DELETE}" = "true" ]; then
    if [ "${IS_ROOT_TARGET}" = "true" ]; then
      fail_with "INVALID_INPUT" "mirror_delete=true is forbidden for repository root."
    fi
    if [ "${ACTUAL_STAGED_COUNT}" -eq 0 ]; then
      fail_with "INVALID_INPUT" "mirror_delete=true refused because staged file count is 0 (safety guard against wiping target directory)."
    fi
  fi
  DRY_RUN_TMP="$(mktemp)"
  DEL_LIST_TMP="$(mktemp)"
  if [ "${MIRROR_DELETE}" = "true" ]; then
    LC_ALL=C.UTF-8 rsync -an --checksum --delete --itemize-changes --exclude='/.git' --exclude='/.github' "${STAGE_DIR}/" "${RSYNC_TARGET}/" > "${DRY_RUN_TMP}"
    PYSNAP_RC=0
    SNAPSHOT_META="$(compute_snapshot_meta "${CLEAN_SUBDIR}" "${RSYNC_TARGET}" "${STAGE_DIR}" "${DRY_RUN_TMP}" "${DEL_LIST_TMP}" "${BASE_HEAD_SHA}" "${BASE_BRANCH}" "${PUSH_MODE}" "${PR_BRANCH}")" || PYSNAP_RC=$?
    if [ "${PYSNAP_RC}" -ne 0 ]; then
      handle_snapshot_rc "${PYSNAP_RC}"
    fi
    DELETE_COUNT="$(printf '%s' "${SNAPSHOT_META}" | awk '{print $1}')"
    DELETE_HASH64="$(printf '%s' "${SNAPSHOT_META}" | awk '{print $2}')"
    CONFIRM_TOKEN="DELETE:${DELETE_COUNT}:${DELETE_HASH64}"
  else
    LC_ALL=C.UTF-8 rsync -an --checksum --itemize-changes --exclude='/.git' --exclude='/.github' "${STAGE_DIR}/" "${RSYNC_TARGET}/" > "${DRY_RUN_TMP}"
  fi

  DRY_STATS="$(python3 - "${DRY_RUN_TMP}" << 'PYDRYSTAT'
import sys
added = 0
updated = 0
with open(sys.argv[1], "r", encoding="utf-8", errors="replace") as fh:
    for raw in fh:
        line = raw.rstrip("\r\n")
        if len(line) < 12 or line.startswith("*deleting   "):
            continue
        code = line[:11]
        if code.startswith(">f") or code.startswith("cf") or code.startswith("cL"):
            if code.endswith("+++++++++"):
                added += 1
            else:
                updated += 1
print(f"{added} {updated}")
PYDRYSTAT
  )"
  DRY_ADDED="$(printf '%s' "${DRY_STATS}" | awk '{print $1}')"
  DRY_UPDATED="$(printf '%s' "${DRY_STATS}" | awk '{print $2}')"
  echo "[INFO] dry_run=true — planned adds=${DRY_ADDED}, updates=${DRY_UPDATED}, deletions=${DELETE_COUNT} (no files written, committed, or pushed)."
  emit_output "planned_deletions" "${DELETE_COUNT}"
  emit_output "delete_snapshot_token" "${CONFIRM_TOKEN}"
  emit_output "ignored_count" "0"
  emit_output "has_changes" "false"
  emit_output "pr_ready" "false"
  emit_output "pr_tree_unchanged" "false"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    DISPLAY_TARGET="${CLEAN_SUBDIR:-. (repository root)}"
    {
      echo "### Google Drive Sync — Dry-Run Preview (Zero Write)"
      echo ""
      echo "| Metric | Value |"
      echo "| :--- | :--- |"
      echo "| Target directory | \`${DISPLAY_TARGET}\` |"
      echo "| Base branch | \`${BASE_BRANCH}\` |"
      echo "| Push mode | \`${PUSH_MODE}\` |"
      echo "| Staged files | ${STAGED_COUNT} |"
      echo "| Total size (bytes) | ${STAGED_BYTES} |"
      echo "| Planned additions | ${DRY_ADDED} |"
      echo "| Planned updates | ${DRY_UPDATED} |"
      echo "| Planned deletions | ${DELETE_COUNT} |"
      if [ -n "${CONFIRM_TOKEN}" ]; then
        echo "| Snapshot token | \`${CONFIRM_TOKEN}\` |"
      fi
      echo "| Action taken | None (\`dry_run=true\`; workspace untouched) |"
      if [ "${IS_PRIVATE_REPO}" = "true" ] || [ "${DEBUG_LISTING}" = "true" ]; then
        if [ "${DELETE_COUNT}" -gt 0 ]; then
          echo ""
          echo "<details><summary>Planned deletion list (${DELETE_COUNT} item(s), sorted)</summary>"
          echo ""
          python3 - "${DELETE_COUNT}" "${DEL_LIST_TMP}" << 'PYDRYDEL'
import re, sys
total = int(sys.argv[1])
with open(sys.argv[2], "r", encoding="utf-8", errors="replace") as fh:
    lines = [re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", r.rstrip("\r\n")) for r in fh]
shown = lines[:500]
max_tildes = max((len(m.group(0)) for s in shown for m in re.finditer(r"~+", s)), default=0)
fence = "~" * max(4, max_tildes + 1)
print(f"{fence}text")
for s in shown:
    print(s)
if total > 500:
    print(f"... (truncated; showing first 500 of {total})")
print(fence)
PYDRYDEL
          echo "</details>"
        fi
      else
        echo ""
        echo "> Privacy guard: Filenames are redacted on public repositories when \`debug_listing=false\`."
      fi
    } >> "${GITHUB_STEP_SUMMARY}"
  fi
  rm -f "${DRY_RUN_TMP}" "${DEL_LIST_TMP}"
  exit 0
fi

if [ "${MIRROR_DELETE}" = "true" ]; then
  if [ "${IS_ROOT_TARGET}" = "true" ]; then
    fail_with "INVALID_INPUT" "mirror_delete=true is forbidden for repository root."
  fi
  if [ "${ACTUAL_STAGED_COUNT}" -eq 0 ]; then
    fail_with "INVALID_INPUT" "mirror_delete=true refused because staged file count is 0 (safety guard against wiping target directory)."
  fi

  DRY_RUN_TMP="$(mktemp)"
  LC_ALL=C.UTF-8 rsync -an --checksum --delete --itemize-changes --exclude='/.git' --exclude='/.github' "${STAGE_DIR}/" "${TARGET_DIR}/" > "${DRY_RUN_TMP}"
  DEL_LIST_TMP="$(mktemp)"
  PYSNAP_RC=0
  SNAPSHOT_META="$(compute_snapshot_meta "${CLEAN_SUBDIR}" "${TARGET_DIR}" "${STAGE_DIR}" "${DRY_RUN_TMP}" "${DEL_LIST_TMP}" "${BASE_HEAD_SHA}" "${BASE_BRANCH}" "${PUSH_MODE}" "${PR_BRANCH}")" || PYSNAP_RC=$?
  if [ "${PYSNAP_RC}" -ne 0 ]; then
    handle_snapshot_rc "${PYSNAP_RC}"
  fi
  rm -f "${DRY_RUN_TMP}"
  DELETE_COUNT="$(printf '%s' "${SNAPSHOT_META}" | awk '{print $1}')"
  DELETE_HASH64="$(printf '%s' "${SNAPSHOT_META}" | awk '{print $2}')"
  CONFIRM_TOKEN="DELETE:${DELETE_COUNT}:${DELETE_HASH64}"
  emit_output "planned_deletions" "${DELETE_COUNT}"
  emit_output "delete_snapshot_token" "${CONFIRM_TOKEN}"
  echo "[INFO] mirror_delete=true — planned deletions: ${DELETE_COUNT}, snapshot_sha256_64: ${DELETE_HASH64}"

  if [ "${DEBUG_LISTING}" = "true" ] && [ "${DELETE_COUNT}" -gt 0 ]; then
    echo "[DEBUG] Planned deletions:"
    safe_log_lines < "${DEL_LIST_TMP}"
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
            python3 - "${DELETE_COUNT}" "${DEL_LIST_TMP}" << 'PYDEL'
import re
import sys

total = int(sys.argv[1])
del_path = sys.argv[2]
with open(del_path, "r", encoding="utf-8", errors="replace") as fh:
    lines = [
        re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", raw.rstrip("\r\n"))
        for raw in fh
    ]
shown = lines[:500]
max_tildes = max((len(m.group(0)) for s in shown for m in re.finditer(r"~+", s)), default=0)
fence = "~" * max(4, max_tildes + 1)
print(f"{fence}text")
for s in shown:
    print(s)
if total > 500:
    print(f"... (truncated; showing first 500 of {total})")
print(fence)
PYDEL
            echo "</details>"
          else
            echo "> Privacy guard: Filenames are redacted on public repositories when \`debug_listing=false\`. Re-run PREVIEW with \`debug_listing=true\` only if every filename is safe to expose publicly."
          fi
        fi
      } >> "${GITHUB_STEP_SUMMARY}"
    fi
    rm -f "${DEL_LIST_TMP}"
    exit 0
  fi

  rm -f "${DEL_LIST_TMP}"
  if [ "${DELETE_COUNT}" != "${EXPECTED_DELETE_COUNT}" ] || [ "${DELETE_HASH64}" != "${EXPECTED_DELETE_HASH}" ]; then
    fail_with "SNAPSHOT_MISMATCH" "Snapshot mismatch: live=${CONFIRM_TOKEN} != expected=DELETE:${EXPECTED_DELETE_COUNT}:${EXPECTED_DELETE_HASH}. Aborting with zero deletions."
  fi
  LC_ALL=C.UTF-8 rsync -a --checksum --delete "${RSYNC_PROTECT_ARGS[@]}" --exclude='/.git' --exclude='/.github' "${STAGE_DIR}/" "${TARGET_DIR}/"
else
  emit_output "planned_deletions" "0"
  emit_output "delete_snapshot_token" ""
  LC_ALL=C.UTF-8 rsync -a --checksum --exclude='/.git' --exclude='/.github' "${STAGE_DIR}/" "${TARGET_DIR}/"
fi

# Detect staged files silently dropped by .gitignore (excludes already-tracked files)
# and build a NUL-separated literal pathspec list for precise staging (bytes-safe).
STAGE_LIST_TMP="$(mktemp)"
IGNORED_COUNT="$(python3 - "${STAGE_DIR}" "${IS_ROOT_TARGET}" "${CLEAN_SUBDIR}" "${DEBUG_LISTING}" "${STAGE_LIST_TMP}" << 'PYIGNORE'
import os
import re
import subprocess
import sys

stage_dir = os.fsencode(os.path.abspath(sys.argv[1]))
is_root = sys.argv[2] == "true"
subdir_b = os.fsencode(sys.argv[3])
debug_listing = sys.argv[4].strip().lower() == "true"
stage_list_out = sys.argv[5]

def safe_log_bytes(value: bytes) -> str:
    text = value.decode("utf-8", errors="replace")
    cleaned = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", cleaned)
    if cleaned.startswith("::"):
        cleaned = "\\" + cleaned
    return cleaned

repo_paths = []
for dirpath, dirnames, filenames in os.walk(stage_dir, followlinks=False):
    dirnames.sort()
    for fname in sorted(filenames):
        full = os.path.join(dirpath, fname)
        rel = os.path.relpath(full, stage_dir).replace(os.sep.encode("ascii"), b"/")
        mapped = rel if is_root else (subdir_b + b"/" + rel)
        repo_paths.append(mapped)

if not repo_paths:
    open(stage_list_out, "wb").close()
    print("0")
    sys.exit(0)

payload = b"\0".join(repo_paths) + b"\0"
proc = subprocess.run(
    ["git", "check-ignore", "-z", "--stdin"],
    input=payload,
    capture_output=True,
)
if proc.returncode not in (0, 1):
    sys.stderr.write(proc.stderr.decode("utf-8", errors="replace"))
    sys.exit(proc.returncode)

ignored = [item for item in proc.stdout.split(b"\0") if item]
ignored_set = set(ignored)
if ignored:
    sys.stderr.write(
        f"::warning::{len(ignored)} staged file(s) matched .gitignore and were not added to Git.\n"
    )
    if debug_listing:
        for p in ignored[:200]:
            sys.stderr.write(f"  - ignored: {safe_log_bytes(p)}\n")
        if len(ignored) > 200:
            sys.stderr.write(f"  ... ({len(ignored) - 200} more)\n")

to_stage = [p for p in repo_paths if p not in ignored_set]
with open(stage_list_out, "wb") as out_fh:
    for p in to_stage:
        out_fh.write(p + b"\0")
print(len(ignored))
PYIGNORE
)"
emit_output "ignored_count" "${IGNORED_COUNT}"

git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

if [ "${MIRROR_DELETE}" = "true" ]; then
  git add -A -- "${TARGET_DIR}"
elif [ -s "${STAGE_LIST_TMP}" ]; then
  git --literal-pathspecs add --pathspec-from-file="${STAGE_LIST_TMP}" --pathspec-file-nul
fi
rm -f "${STAGE_LIST_TMP}"

COMMIT_SHA_OUT="No changes"
DELIVERED_BRANCH="${BASE_BRANCH}"
if git diff --cached --quiet; then
  PUSH_END="$(date +%s)"
  echo "[TIMING] Push phase took $((PUSH_END - PUSH_START))s"
  echo "No changes detected after syncing from Google Drive. Skipping commit and push."
  emit_output "has_changes" "false"
  emit_output "pr_ready" "false"
  emit_output "pr_tree_unchanged" "false"
else
  TRIMMED_MSG="$(python3 - << 'PYMSG'
import os, sys
raw = os.environ.get("CUSTOM_COMMIT_MSG", "")
if "\x00" in raw:
    sys.exit(2)
sys.stdout.write(raw.strip())
PYMSG
  )" || fail_with "INVALID_INPUT" "commit_message must not contain NUL bytes."

  if [ -n "${TRIMMED_MSG}" ]; then
    COMMIT_MSG="${TRIMMED_MSG}"
  else
    UTC_TS="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    COMMIT_MSG="chore(sync): sync deliverables from Google Drive (${UTC_TS})"
  fi

  if [ "${PUSH_MODE}" = "pr" ]; then
    DELIVERED_BRANCH="${PR_BRANCH}"
    git checkout -B "${DELIVERED_BRANCH}"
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
      git_with_auth fetch origin --depth=10 "+refs/heads/${BASE_BRANCH}:refs/remotes/origin/${BASE_BRANCH}"
      if ! git rebase "origin/${BASE_BRANCH}"; then
        git rebase --abort || true
        echo "[INFO] Shallow rebase failed; fetching full history for retry..."
        git_with_auth fetch origin --unshallow "+refs/heads/${BASE_BRANCH}:refs/remotes/origin/${BASE_BRANCH}" \
          || git_with_auth fetch origin "+refs/heads/${BASE_BRANCH}:refs/remotes/origin/${BASE_BRANCH}"
        if ! git rebase "origin/${BASE_BRANCH}"; then
          git rebase --abort || true
          fail_with "REBASE_CONFLICT" "Git rebase conflict with remote branch ${BASE_BRANCH}. Please resolve locally and re-run."
        fi
      fi

      PUSH_ERR_FILE="$(mktemp)"
      if git_with_auth push -q origin "HEAD:${BASE_BRANCH}" 2>"${PUSH_ERR_FILE}"; then
        rm -f "${PUSH_ERR_FILE}"
        PUSH_OK=true
        break
      fi
      PUSH_ERR_MSG="$(safe_log_val < "${PUSH_ERR_FILE}")"
      rm -f "${PUSH_ERR_FILE}"

      if printf '%s' "${PUSH_ERR_MSG}" | grep -Eqi 'protected branch|GH006|GH009|GH013|rule violations|push protection|permission|403|Authentication failed|denied to'; then
        fail_with "PUSH_PERMANENT_ERROR" "Push failed with a non-retryable error: ${PUSH_ERR_MSG}"
      fi
      if ! printf '%s' "${PUSH_ERR_MSG}" | grep -Eqi 'non-fast-forward|fetch first|rejected'; then
        fail_with "PUSH_PERMANENT_ERROR" "Push failed with a non-retryable error: ${PUSH_ERR_MSG}"
      fi
      if [ "${attempt}" -lt "${MAX_PUSH_ATTEMPTS}" ]; then
        echo "[INFO] Push rejected due to concurrent remote update (attempt ${attempt}/${MAX_PUSH_ATTEMPTS}); re-fetching and rebasing before retry..."
      else
        fail_with "PUSH_PERMANENT_ERROR" "Failed to push to ${BASE_BRANCH} after ${MAX_PUSH_ATTEMPTS} attempts: ${PUSH_ERR_MSG}"
      fi
    done
    if [ "${PUSH_OK}" != "true" ]; then
      fail_with "PUSH_PERMANENT_ERROR" "Failed to push to ${BASE_BRANCH} after ${MAX_PUSH_ATTEMPTS} attempts."
    fi

    COMMIT_SHA_OUT="$(git rev-parse --short HEAD)"
    PUSH_END="$(date +%s)"
    echo "[INFO] Pushed commit ${COMMIT_SHA_OUT} to ${DELIVERED_BRANCH} (mode=direct)"
    echo "[TIMING] Push phase took $((PUSH_END - PUSH_START))s"
    emit_output "has_changes" "true"
    emit_output "delivered_branch" "${DELIVERED_BRANCH}"
    emit_output "base_branch" "${BASE_BRANCH}"
    emit_output "commit_sha" "${COMMIT_SHA_OUT}"
  else
    # Deterministic PR branch reuse prevents cron PR storms.
    NEW_TREE="$(git rev-parse 'HEAD^{tree}')"
    LSR_ERR_FILE="$(mktemp)"
    LSR_OUT=""
    if ! LSR_OUT="$(git_with_auth ls-remote --heads origin "refs/heads/${DELIVERED_BRANCH}" 2>"${LSR_ERR_FILE}")"; then
      LSR_ERR_MSG="$(safe_log_val < "${LSR_ERR_FILE}")"
      rm -f "${LSR_ERR_FILE}"
      fail_with "PUSH_PERMANENT_ERROR" "Failed to query remote PR branch '${DELIVERED_BRANCH}': ${LSR_ERR_MSG}"
    fi
    rm -f "${LSR_ERR_FILE}"
    REMOTE_PR_SHA="$(printf '%s' "${LSR_OUT}" | awk 'NR==1{print $1}')"

    if [ -n "${REMOTE_PR_SHA}" ]; then
      git_with_auth fetch origin --depth=1 "+refs/heads/${DELIVERED_BRANCH}:refs/remotes/origin/${DELIVERED_BRANCH}"
      REMOTE_PR_TREE="$(git rev-parse "refs/remotes/origin/${DELIVERED_BRANCH}^{tree}")"
      if [ "${REMOTE_PR_TREE}" = "${NEW_TREE}" ]; then
        COMMIT_SHA_OUT="$(git rev-parse --short "refs/remotes/origin/${DELIVERED_BRANCH}")"
        PUSH_END="$(date +%s)"
        echo "[INFO] Remote PR branch '${DELIVERED_BRANCH}' already matches tree ${NEW_TREE} (commit ${COMMIT_SHA_OUT}); skipping duplicate push."
        echo "[TIMING] Push phase took $((PUSH_END - PUSH_START))s"
        emit_output "has_changes" "false"
        emit_output "pr_ready" "true"
        emit_output "pr_tree_unchanged" "true"
        emit_output "delivered_branch" "${DELIVERED_BRANCH}"
        emit_output "base_branch" "${BASE_BRANCH}"
        emit_output "commit_sha" "${COMMIT_SHA_OUT}"
      else
        PUSH_ERR_FILE="$(mktemp)"
        if ! git_with_auth push -q --force-with-lease="refs/heads/${DELIVERED_BRANCH}:${REMOTE_PR_SHA}" origin "HEAD:refs/heads/${DELIVERED_BRANCH}" 2>"${PUSH_ERR_FILE}"; then
          PUSH_ERR_MSG="$(safe_log_val < "${PUSH_ERR_FILE}")"
          rm -f "${PUSH_ERR_FILE}"
          fail_with "PUSH_PERMANENT_ERROR" "Failed to update PR branch '${DELIVERED_BRANCH}' with --force-with-lease: ${PUSH_ERR_MSG}"
        fi
        rm -f "${PUSH_ERR_FILE}"
        COMMIT_SHA_OUT="$(git rev-parse --short HEAD)"
        PUSH_END="$(date +%s)"
        echo "[INFO] Updated PR branch ${DELIVERED_BRANCH} to commit ${COMMIT_SHA_OUT} (mode=pr)"
        echo "[TIMING] Push phase took $((PUSH_END - PUSH_START))s"
        emit_output "has_changes" "true"
        emit_output "pr_ready" "true"
        emit_output "pr_tree_unchanged" "false"
        emit_output "delivered_branch" "${DELIVERED_BRANCH}"
        emit_output "base_branch" "${BASE_BRANCH}"
        emit_output "commit_sha" "${COMMIT_SHA_OUT}"
      fi
    else
      PUSH_ERR_FILE="$(mktemp)"
      if ! git_with_auth push -q origin "HEAD:refs/heads/${DELIVERED_BRANCH}" 2>"${PUSH_ERR_FILE}"; then
        PUSH_ERR_MSG="$(safe_log_val < "${PUSH_ERR_FILE}")"
        rm -f "${PUSH_ERR_FILE}"
        fail_with "PUSH_PERMANENT_ERROR" "Failed to push new PR branch '${DELIVERED_BRANCH}': ${PUSH_ERR_MSG}"
      fi
      rm -f "${PUSH_ERR_FILE}"
      COMMIT_SHA_OUT="$(git rev-parse --short HEAD)"
      PUSH_END="$(date +%s)"
      echo "[INFO] Pushed new PR branch ${DELIVERED_BRANCH} at commit ${COMMIT_SHA_OUT} (mode=pr)"
      echo "[TIMING] Push phase took $((PUSH_END - PUSH_START))s"
      emit_output "has_changes" "true"
      emit_output "pr_ready" "true"
      emit_output "pr_tree_unchanged" "false"
      emit_output "delivered_branch" "${DELIVERED_BRANCH}"
      emit_output "base_branch" "${BASE_BRANCH}"
      emit_output "commit_sha" "${COMMIT_SHA_OUT}"
    fi
  fi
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
