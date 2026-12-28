#!/usr/bin/env bash
set -euo pipefail

# End-to-end tests invoking the real src/deliver.sh against temporary bare Git remotes.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DELIVER_SH="${REPO_ROOT}/src/deliver.sh"

if ! command -v rsync >/dev/null 2>&1; then
  echo "::error::rsync is required to run tests/test_deliver.sh."
  exit 1
fi

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

setup_repo() {
  local name="$1"
  local case_dir="${TMP_ROOT}/${name}"
  local bare="${case_dir}/remote.git"
  local work="${case_dir}/work"
  local stage="${case_dir}/stage"

  mkdir -p "${bare}" "${work}" "${stage}"
  git init --bare -b main "${bare}" >/dev/null 2>&1
  git clone "${bare}" "${work}" >/dev/null 2>&1 || {
    git init -b main "${work}" >/dev/null 2>&1
    git -C "${work}" remote add origin "${bare}"
  }
  git -C "${work}" config user.name "test"
  git -C "${work}" config user.email "test@example.com"
  git -C "${work}" config core.quotepath false

  mkdir -p "${work}/inbox/gdrive" "${work}/.github/workflows"
  printf 'keep\n' > "${work}/inbox/gdrive/keep.md"
  printf 'old a\n' > "${work}/inbox/gdrive/a.md"
  printf 'old b\n' > "${work}/inbox/gdrive/b.md"
  printf 'old zh\n' > "${work}/inbox/gdrive/测试删除.md"
  printf 'name: keep\n' > "${work}/.github/workflows/keep.yml"
  git -C "${work}" add -A
  git -C "${work}" commit -q -m "seed"
  git -C "${work}" push -q -u origin main

  printf '%s' "${case_dir}"
}

get_out() {
  local file="$1"
  local key="$2"
  grep "^${key}=" "${file}" | tail -n 1 | cut -d'=' -f2- || true
}

# --- 1. Safety refusals: root + mirror_delete, and empty stage + mirror_delete ---
CASE_REFUSE="$(setup_repo refuse)"
printf 'keep\n' > "${CASE_REFUSE}/stage/keep.md"
if (
  cd "${CASE_REFUSE}/work"
  env STAGE_DIR="${CASE_REFUSE}/stage" IS_ROOT_TARGET=true CLEAN_SUBDIR="" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 \
    GITHUB_REF_NAME=main bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] deliver.sh allowed mirror_delete on repo root"
  exit 1
fi
echo "[PASS] mirror-delete-refuses-root"

if (
  cd "${CASE_REFUSE}/work"
  env STAGE_DIR="${CASE_REFUSE}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=0 \
    GITHUB_REF_NAME=main bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] deliver.sh allowed mirror_delete with STAGED_COUNT=0"
  exit 1
fi
echo "[PASS] mirror-delete-refuses-empty-stage"

# --- 2. Two-phase snapshot delete: private preview, public redaction, mismatch, execute ---
CASE_SNAP="$(setup_repo snap)"
printf 'keep\n' > "${CASE_SNAP}/stage/keep.md"

OUT_PRIV="${CASE_SNAP}/out_priv.txt"
SUM_PRIV="${CASE_SNAP}/sum_priv.md"
: > "${OUT_PRIV}"; : > "${SUM_PRIV}"
(
  cd "${CASE_SNAP}/work"
  env STAGE_DIR="${CASE_SNAP}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    IS_PRIVATE_REPO=true DEBUG_LISTING=false GITHUB_REF_NAME=main \
    GITHUB_OUTPUT="${OUT_PRIV}" GITHUB_STEP_SUMMARY="${SUM_PRIV}" \
    bash "${DELIVER_SH}"
)
TOKEN="$(get_out "${OUT_PRIV}" delete_snapshot_token)"
if [[ ! "${TOKEN}" =~ ^DELETE:3:[0-9a-f]{16}$ ]]; then
  echo "::error::[FAIL] unexpected snapshot token: ${TOKEN}"
  exit 1
fi
if [ "$(get_out "${OUT_PRIV}" has_changes)" != "false" ]; then
  echo "::error::[FAIL] PREVIEW mode must emit has_changes=false"
  exit 1
fi
for fname in a.md b.md 测试删除.md; do
  if ! grep -q "${fname}" "${SUM_PRIV}"; then
    echo "::error::[FAIL] private preview summary missing ${fname}"
    exit 1
  fi
  if [ ! -f "${CASE_SNAP}/work/inbox/gdrive/${fname}" ]; then
    echo "::error::[FAIL] PREVIEW mode deleted ${fname}"
    exit 1
  fi
done
echo "[PASS] snapshot-preview-private-utf8 (${TOKEN})"

OUT_PUB="${CASE_SNAP}/out_pub.txt"
SUM_PUB="${CASE_SNAP}/sum_pub.md"
: > "${OUT_PUB}"; : > "${SUM_PUB}"
(
  cd "${CASE_SNAP}/work"
  env STAGE_DIR="${CASE_SNAP}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    IS_PRIVATE_REPO=false DEBUG_LISTING=false GITHUB_REF_NAME=main \
    GITHUB_OUTPUT="${OUT_PUB}" GITHUB_STEP_SUMMARY="${SUM_PUB}" \
    bash "${DELIVER_SH}"
)
if ! grep -q "Privacy guard: Filenames are redacted on public repositories" "${SUM_PUB}"; then
  echo "::error::[FAIL] public preview summary missing redaction notice"
  exit 1
fi
if grep -q "测试删除.md" "${SUM_PUB}"; then
  echo "::error::[FAIL] public preview summary leaked filename when debug_listing=false"
  exit 1
fi
echo "[PASS] snapshot-preview-public-redacted"

EXP_COUNT="$(printf '%s' "${TOKEN}" | cut -d':' -f2)"
EXP_HASH="$(printf '%s' "${TOKEN}" | cut -d':' -f3)"

# Mismatch test: different set of 3 files must abort with zero deletions
CASE_MISMATCH="$(setup_repo mismatch)"
rm "${CASE_MISMATCH}/work/inbox/gdrive/a.md" "${CASE_MISMATCH}/work/inbox/gdrive/b.md" "${CASE_MISMATCH}/work/inbox/gdrive/测试删除.md"
printf 'x\n' > "${CASE_MISMATCH}/work/inbox/gdrive/x.md"
printf 'y\n' > "${CASE_MISMATCH}/work/inbox/gdrive/y.md"
printf 'z\n' > "${CASE_MISMATCH}/work/inbox/gdrive/z.md"
printf 'keep\n' > "${CASE_MISMATCH}/stage/keep.md"
if MISMATCH_LOG="$(
  cd "${CASE_MISMATCH}/work"
  env STAGE_DIR="${CASE_MISMATCH}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${EXP_COUNT}" EXPECTED_DELETE_HASH="${EXP_HASH}" \
    STAGED_COUNT=1 GITHUB_REF_NAME=main bash "${DELIVER_SH}" 2>&1
)"; then
  echo "::error::[FAIL] EXECUTE accepted mismatched 3-file snapshot"
  exit 1
fi
if ! printf '%s' "${MISMATCH_LOG}" | grep -q "Snapshot mismatch" || [ ! -f "${CASE_MISMATCH}/work/inbox/gdrive/x.md" ]; then
  echo "::error::[FAIL] Mismatch test did not abort cleanly: ${MISMATCH_LOG}"
  exit 1
fi
echo "[PASS] snapshot-execute-rejects-mismatch"

# Exact match execute deletes the 3 planned files and pushes commit #2
OUT_EXEC="${CASE_SNAP}/out_exec.txt"
SUM_EXEC="${CASE_SNAP}/sum_exec.md"
: > "${OUT_EXEC}"; : > "${SUM_EXEC}"
(
  cd "${CASE_SNAP}/work"
  env STAGE_DIR="${CASE_SNAP}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${EXP_COUNT}" EXPECTED_DELETE_HASH="${EXP_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_REF_NAME=main \
    GITHUB_OUTPUT="${OUT_EXEC}" GITHUB_STEP_SUMMARY="${SUM_EXEC}" \
    bash "${DELIVER_SH}"
)
if [ "$(get_out "${OUT_EXEC}" has_changes)" != "true" ]; then
  echo "::error::[FAIL] EXECUTE did not report has_changes=true"
  exit 1
fi
if [ -f "${CASE_SNAP}/work/inbox/gdrive/测试删除.md" ] || [ ! -f "${CASE_SNAP}/work/inbox/gdrive/keep.md" ] || [ ! -f "${CASE_SNAP}/work/.github/workflows/keep.yml" ]; then
  echo "::error::[FAIL] EXECUTE deleted wrong files"
  exit 1
fi
COMMITS_SNAP="$(git --git-dir="${CASE_SNAP}/remote.git" rev-list --count main)"
if [ "${COMMITS_SNAP}" != "2" ]; then
  echo "::error::[FAIL] expected 2 commits after snapshot delete, got ${COMMITS_SNAP}"
  exit 1
fi
echo "[PASS] snapshot-execute-exact-match-utf8"

# --- 3. Direct push mode: new file, no-op re-run, and rebase over concurrent commit ---
CASE_DIRECT="$(setup_repo direct)"
cp -r "${CASE_DIRECT}/work/inbox/gdrive/." "${CASE_DIRECT}/stage/"
printf 'new content\n' > "${CASE_DIRECT}/stage/added.md"

OUT_DIR1="${CASE_DIRECT}/out1.txt"
: > "${OUT_DIR1}"
(
  cd "${CASE_DIRECT}/work"
  env STAGE_DIR="${CASE_DIRECT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=40 GITHUB_REF_NAME=main \
    GITHUB_OUTPUT="${OUT_DIR1}" bash "${DELIVER_SH}"
)
if [ "$(get_out "${OUT_DIR1}" has_changes)" != "true" ]; then
  echo "::error::[FAIL] direct push failed to emit has_changes=true"
  exit 1
fi

OUT_DIR2="${CASE_DIRECT}/out2.txt"
: > "${OUT_DIR2}"
(
  cd "${CASE_DIRECT}/work"
  env STAGE_DIR="${CASE_DIRECT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=40 GITHUB_REF_NAME=main \
    GITHUB_OUTPUT="${OUT_DIR2}" bash "${DELIVER_SH}"
)
if [ "$(get_out "${OUT_DIR2}" has_changes)" != "false" ]; then
  echo "::error::[FAIL] no-op re-run should emit has_changes=false"
  exit 1
fi
echo "[PASS] direct-push-and-noop"

# Advance remote from another clone, then push another staged file to test rebase
OTHER_CLONE="${CASE_DIRECT}/other"
git clone "${CASE_DIRECT}/remote.git" "${OTHER_CLONE}" >/dev/null 2>&1
git -C "${OTHER_CLONE}" config user.name "other"
git -C "${OTHER_CLONE}" config user.email "other@example.com"
printf 'remote edit\n' > "${OTHER_CLONE}/concurrent.md"
git -C "${OTHER_CLONE}" add concurrent.md
git -C "${OTHER_CLONE}" commit -q -m "remote commit"
git -C "${OTHER_CLONE}" push -q origin main

printf 'after remote\n' > "${CASE_DIRECT}/stage/after_remote.md"
OUT_DIR3="${CASE_DIRECT}/out3.txt"
: > "${OUT_DIR3}"
(
  cd "${CASE_DIRECT}/work"
  env STAGE_DIR="${CASE_DIRECT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=6 STAGED_BYTES=53 GITHUB_REF_NAME=main \
    GITHUB_OUTPUT="${OUT_DIR3}" bash "${DELIVER_SH}"
)
if [ ! -f "${CASE_DIRECT}/work/concurrent.md" ] || [ ! -f "${CASE_DIRECT}/work/inbox/gdrive/after_remote.md" ]; then
  echo "::error::[FAIL] rebase did not preserve both remote and local commits"
  exit 1
fi
echo "[PASS] direct-push-rebase-over-remote-commit"

# --- 3b. Deterministic concurrent push retry (non-FF on attempt 1 -> rebase -> succeeds on attempt 2) ---
CASE_RACE="$(setup_repo race)"
RACE_CLONE="${CASE_RACE}/other"
REAL_GIT="$(command -v git)"
RACE_BIN="${CASE_RACE}/race_bin"
RACE_MARKER="${CASE_RACE}/race_fired"
RACE_PUSH_COUNT="${CASE_RACE}/push_count"
mkdir -p "${RACE_BIN}"
printf '0\n' > "${RACE_PUSH_COUNT}"

git clone "${CASE_RACE}/remote.git" "${RACE_CLONE}" >/dev/null 2>&1
git -C "${RACE_CLONE}" config user.name "racer"
git -C "${RACE_CLONE}" config user.email "racer@example.com"

cat > "${RACE_BIN}/git" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "push" ]; then
  count="\$(cat "${RACE_PUSH_COUNT}")"
  count=\$((count + 1))
  printf '%s\n' "\${count}" > "${RACE_PUSH_COUNT}"
  if [ ! -f "${RACE_MARKER}" ]; then
    : > "${RACE_MARKER}"
    printf 'concurrent race edit\n' > "${RACE_CLONE}/race_remote.md"
    "${REAL_GIT}" -C "${RACE_CLONE}" add race_remote.md
    "${REAL_GIT}" -C "${RACE_CLONE}" commit -q -m "concurrent commit during push window"
    "${REAL_GIT}" -C "${RACE_CLONE}" push -q origin main
  fi
fi
exec "${REAL_GIT}" "\$@"
EOF
chmod +x "${RACE_BIN}/git"

cp -r "${CASE_RACE}/work/inbox/gdrive/." "${CASE_RACE}/stage/"
printf 'local race edit\n' > "${CASE_RACE}/stage/local_race.md"
OUT_RACE="${CASE_RACE}/out_race.txt"
: > "${OUT_RACE}"
RACE_LOG="$(
  cd "${CASE_RACE}/work"
  env PATH="${RACE_BIN}:${PATH}" STAGE_DIR="${CASE_RACE}/stage" IS_ROOT_TARGET=false \
    CLEAN_SUBDIR="inbox/gdrive" PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=42 \
    GITHUB_REF_NAME=main GITHUB_OUTPUT="${OUT_RACE}" bash "${DELIVER_SH}" 2>&1
)"
if [ "$(cat "${RACE_PUSH_COUNT}")" != "2" ]; then
  echo "::error::[FAIL] expected 2 push attempts during race retry, got $(cat "${RACE_PUSH_COUNT}"): ${RACE_LOG}"
  exit 1
fi
if [ "$(get_out "${OUT_RACE}" has_changes)" != "true" ]; then
  echo "::error::[FAIL] race retry did not emit has_changes=true"
  exit 1
fi
if ! git --git-dir="${CASE_RACE}/remote.git" show main:race_remote.md >/dev/null 2>&1 || \
   ! git --git-dir="${CASE_RACE}/remote.git" show main:inbox/gdrive/local_race.md >/dev/null 2>&1; then
  echo "::error::[FAIL] race retry did not preserve both concurrent commits on remote"
  exit 1
fi
echo "[PASS] direct-push-retries-and-recovers-from-concurrent-push"

# --- 3c. Real merge conflict fails closed immediately (no push retry, rebase aborted) ---
CASE_CONFLICT="$(setup_repo conflict)"
CONFLICT_CLONE="${CASE_CONFLICT}/other"
CONFLICT_BIN="${CASE_CONFLICT}/conflict_bin"
CONFLICT_PUSH_COUNT="${CASE_CONFLICT}/push_count"
mkdir -p "${CONFLICT_BIN}"
printf '0\n' > "${CONFLICT_PUSH_COUNT}"

git clone "${CASE_CONFLICT}/remote.git" "${CONFLICT_CLONE}" >/dev/null 2>&1
git -C "${CONFLICT_CLONE}" config user.name "other"
git -C "${CONFLICT_CLONE}" config user.email "other@example.com"
printf 'remote conflicting line\n' > "${CONFLICT_CLONE}/inbox/gdrive/keep.md"
git -C "${CONFLICT_CLONE}" add inbox/gdrive/keep.md
git -C "${CONFLICT_CLONE}" commit -q -m "remote conflict commit"
git -C "${CONFLICT_CLONE}" push -q origin main

cat > "${CONFLICT_BIN}/git" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "push" ]; then
  count="\$(cat "${CONFLICT_PUSH_COUNT}")"
  count=\$((count + 1))
  printf '%s\n' "\${count}" > "${CONFLICT_PUSH_COUNT}"
fi
exec "${REAL_GIT}" "\$@"
EOF
chmod +x "${CONFLICT_BIN}/git"

cp -r "${CASE_CONFLICT}/work/inbox/gdrive/." "${CASE_CONFLICT}/stage/"
printf 'local conflicting line\n' > "${CASE_CONFLICT}/stage/keep.md"
if CONFLICT_LOG="$(
  cd "${CASE_CONFLICT}/work"
  env PATH="${CONFLICT_BIN}:${PATH}" STAGE_DIR="${CASE_CONFLICT}/stage" IS_ROOT_TARGET=false \
    CLEAN_SUBDIR="inbox/gdrive" PUSH_MODE=direct STAGED_COUNT=4 STAGED_BYTES=38 \
    GITHUB_REF_NAME=main bash "${DELIVER_SH}" 2>&1
)"; then
  echo "::error::[FAIL] conflict case unexpectedly succeeded"
  exit 1
fi
if ! printf '%s' "${CONFLICT_LOG}" | grep -q 'Git rebase conflict'; then
  echo "::error::[FAIL] conflict case missing expected error: ${CONFLICT_LOG}"
  exit 1
fi
if [ "$(cat "${CONFLICT_PUSH_COUNT}")" != "0" ]; then
  echo "::error::[FAIL] conflict case attempted push $(cat "${CONFLICT_PUSH_COUNT}") time(s)"
  exit 1
fi
if [ -d "${CASE_CONFLICT}/work/.git/rebase-merge" ] || [ -d "${CASE_CONFLICT}/work/.git/rebase-apply" ]; then
  echo "::error::[FAIL] conflict case left unfinished rebase state"
  exit 1
fi
echo "[PASS] direct-push-conflict-fails-closed-without-retry"

# --- 4. PR mode: creates sync/gdrive-* branch + --open-pr invokes gh ---
CASE_PR="$(setup_repo pr)"
cp -r "${CASE_PR}/work/inbox/gdrive/." "${CASE_PR}/stage/"
printf 'pr file\n' > "${CASE_PR}/stage/pr_note.md"

OUT_PR="${CASE_PR}/out_pr.txt"
SUM_PR="${CASE_PR}/sum_pr.md"
: > "${OUT_PR}"; : > "${SUM_PR}"
(
  cd "${CASE_PR}/work"
  env STAGE_DIR="${CASE_PR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=36 GITHUB_REF_NAME=main \
    GITHUB_RUN_ID=424242 GITHUB_OUTPUT="${OUT_PR}" GITHUB_STEP_SUMMARY="${SUM_PR}" \
    bash "${DELIVER_SH}"
)
PR_BRANCH="$(get_out "${OUT_PR}" delivered_branch)"
PR_COMMIT="$(get_out "${OUT_PR}" commit_sha)"
if [[ ! "${PR_BRANCH}" =~ ^sync/gdrive-[0-9]{8}-[0-9]{6}-424242$ ]]; then
  echo "::error::[FAIL] unexpected PR branch: ${PR_BRANCH}"
  exit 1
fi
if [ "$(git --git-dir="${CASE_PR}/remote.git" rev-list --count main)" != "1" ]; then
  echo "::error::[FAIL] PR mode modified main branch"
  exit 1
fi
if [ "$(git --git-dir="${CASE_PR}/remote.git" rev-list --count "${PR_BRANCH}")" != "2" ]; then
  echo "::error::[FAIL] PR branch missing delivered commit"
  exit 1
fi

FAKE_BIN="${CASE_PR}/bin"
GH_ARGS_LOG="${CASE_PR}/gh_args.txt"
mkdir -p "${FAKE_BIN}"
cat > "${FAKE_BIN}/gh" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$@" > "${GH_ARGS_LOG}"
echo "https://github.com/example/repo/pull/99"
EOF
chmod +x "${FAKE_BIN}/gh"

OUT_PR_OPEN="${CASE_PR}/out_pr_open.txt"
: > "${OUT_PR_OPEN}"
(
  cd "${CASE_PR}/work"
  env PATH="${FAKE_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="${PR_BRANCH}" PR_COMMIT="${PR_COMMIT}" CLEAN_SUBDIR="inbox/gdrive" \
    GITHUB_REF_NAME=main GITHUB_RUN_ID=424242 \
    GITHUB_OUTPUT="${OUT_PR_OPEN}" GITHUB_STEP_SUMMARY="${SUM_PR}" \
    bash "${DELIVER_SH}" --open-pr
)
if [ "$(get_out "${OUT_PR_OPEN}" pr_url)" != "https://github.com/example/repo/pull/99" ]; then
  echo "::error::[FAIL] --open-pr did not emit expected pr_url"
  exit 1
fi
grep -q '^--base$' "${GH_ARGS_LOG}"
grep -q "^${PR_BRANCH}$" "${GH_ARGS_LOG}"
grep -q "https://github.com/example/repo/pull/99" "${SUM_PR}"
echo "[PASS] pr-mode-branch-push-and-open-pr"

# --- 4b. --open-pr emits actionable guidance on Actions PR permission denial ---
cat > "${FAKE_BIN}/gh" <<'EOF'
#!/usr/bin/env bash
echo "pull request create failed: GraphQL: GitHub Actions is not permitted to create or approve pull requests (createPullRequest)" >&2
exit 1
EOF
chmod +x "${FAKE_BIN}/gh"

if PR_DENY_LOG="$(
  cd "${CASE_PR}/work"
  env PATH="${FAKE_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="${PR_BRANCH}" PR_COMMIT="${PR_COMMIT}" CLEAN_SUBDIR="inbox/gdrive" \
    GITHUB_REF_NAME=main GITHUB_RUN_ID=424242 \
    bash "${DELIVER_SH}" --open-pr 2>&1
)"; then
  echo "::error::[FAIL] --open-pr should have failed on permission denial"
  exit 1
fi
if ! printf '%s' "${PR_DENY_LOG}" | grep -q 'Allow GitHub Actions to create and approve pull requests'; then
  echo "::error::[FAIL] --open-pr missing actionable PR permission hint: ${PR_DENY_LOG}"
  exit 1
fi
if ! printf '%s' "${PR_DENY_LOG}" | grep -q "${PR_BRANCH}"; then
  echo "::error::[FAIL] --open-pr permission hint did not mention pushed branch ${PR_BRANCH}: ${PR_DENY_LOG}"
  exit 1
fi
echo "[PASS] pr-mode-permission-denied-actionable-hint"

# --- 5. .gitignore silent drop detection (redacted vs debug, tracked file not miscounted) ---
CASE_IGN="$(setup_repo ignore)"
printf '*.ignored\n' > "${CASE_IGN}/work/.gitignore"
printf 'already tracked\n' > "${CASE_IGN}/work/inbox/gdrive/tracked.ignored"
git -C "${CASE_IGN}/work" add -f inbox/gdrive/tracked.ignored
git -C "${CASE_IGN}/work" add .gitignore
git -C "${CASE_IGN}/work" commit -q -m "add gitignore and tracked exception"
git -C "${CASE_IGN}/work" push -q origin main

cp -r "${CASE_IGN}/work/inbox/gdrive/." "${CASE_IGN}/stage/"
printf 'drop 1\n' > "${CASE_IGN}/stage/secret_drop_1.ignored"
printf 'drop 2\n' > "${CASE_IGN}/stage/secret_drop_2.ignored"
printf 'kept ok\n' > "${CASE_IGN}/stage/kept_ok.md"
OUT_IGN_Q="${CASE_IGN}/out_q.txt"
SUM_IGN_Q="${CASE_IGN}/sum_q.md"
: > "${OUT_IGN_Q}"; : > "${SUM_IGN_Q}"
IGN_Q_LOG="$(
  cd "${CASE_IGN}/work"
  env STAGE_DIR="${CASE_IGN}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct DEBUG_LISTING=false STAGED_COUNT=8 STAGED_BYTES=100 \
    GITHUB_OUTPUT="${OUT_IGN_Q}" GITHUB_STEP_SUMMARY="${SUM_IGN_Q}" \
    bash "${DELIVER_SH}" 2>&1
)"
if [ "$(get_out "${OUT_IGN_Q}" ignored_count)" != "2" ]; then
  echo "::error::[FAIL] expected ignored_count=2, got $(get_out "${OUT_IGN_Q}" ignored_count): ${IGN_Q_LOG}"
  exit 1
fi
if ! printf '%s' "${IGN_Q_LOG}" | grep -q '::warning::2 staged file(s) matched .gitignore'; then
  echo "::error::[FAIL] missing .gitignore warning: ${IGN_Q_LOG}"
  exit 1
fi
if printf '%s' "${IGN_Q_LOG}" | grep -q 'secret_drop_1.ignored'; then
  echo "::error::[FAIL] .gitignore warning leaked filename when debug_listing=false"
  exit 1
fi
grep -q '| Ignored by .gitignore | 2 |' "${SUM_IGN_Q}"

OUT_IGN_D="${CASE_IGN}/out_d.txt"
: > "${OUT_IGN_D}"
IGN_D_LOG="$(
  cd "${CASE_IGN}/work"
  env STAGE_DIR="${CASE_IGN}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct DEBUG_LISTING=true STAGED_COUNT=8 STAGED_BYTES=100 \
    GITHUB_OUTPUT="${OUT_IGN_D}" bash "${DELIVER_SH}" 2>&1
)"
if ! printf '%s' "${IGN_D_LOG}" | grep -q 'secret_drop_1.ignored'; then
  echo "::error::[FAIL] debug_listing=true should list ignored file"
  exit 1
fi
echo "[PASS] gitignore-drop-count-and-redaction"

# --- 6. Leading-space filename preserved in rsync *deleting prefix parsing ---
CASE_SPACE="$(setup_repo leadspace)"
SPACE_NAME=" leading_space.md"
printf 'space old\n' > "${CASE_SPACE}/work/inbox/gdrive/${SPACE_NAME}"
git -C "${CASE_SPACE}/work" add -A
git -C "${CASE_SPACE}/work" commit -q -m "add leading space file"
git -C "${CASE_SPACE}/work" push -q origin main
printf 'keep\n' > "${CASE_SPACE}/stage/keep.md"
printf 'old a\n' > "${CASE_SPACE}/stage/a.md"
printf 'old b\n' > "${CASE_SPACE}/stage/b.md"
printf 'old zh\n' > "${CASE_SPACE}/stage/测试删除.md"

OUT_SP_PREV="${CASE_SPACE}/out_prev.txt"
SUM_SP_PREV="${CASE_SPACE}/sum_prev.md"
: > "${OUT_SP_PREV}"; : > "${SUM_SP_PREV}"
(
  cd "${CASE_SPACE}/work"
  env STAGE_DIR="${CASE_SPACE}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW IS_PRIVATE_REPO=true DEBUG_LISTING=true \
    STAGED_COUNT=4 STAGED_BYTES=25 GITHUB_OUTPUT="${OUT_SP_PREV}" GITHUB_STEP_SUMMARY="${SUM_SP_PREV}" \
    bash "${DELIVER_SH}"
)
SP_TOKEN="$(get_out "${OUT_SP_PREV}" delete_snapshot_token)"
if ! grep -Fxq "${SPACE_NAME}" "${SUM_SP_PREV}"; then
  echo "::error::[FAIL] leading space was stripped in preview summary:"
  cat "${SUM_SP_PREV}"
  exit 1
fi
SP_CNT="$(printf '%s' "${SP_TOKEN}" | cut -d':' -f2)"
SP_HASH="$(printf '%s' "${SP_TOKEN}" | cut -d':' -f3)"
(
  cd "${CASE_SPACE}/work"
  env STAGE_DIR="${CASE_SPACE}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${SP_CNT}" EXPECTED_DELETE_HASH="${SP_HASH}" \
    STAGED_COUNT=4 STAGED_BYTES=25 bash "${DELIVER_SH}"
)
if [ -e "${CASE_SPACE}/work/inbox/gdrive/${SPACE_NAME}" ]; then
  echo "::error::[FAIL] EXECUTE failed to delete leading-space file"
  exit 1
fi
echo "[PASS] rsync-delete-preserves-leading-space"

# --- 7. Branch safety: checked-out branch wins over GITHUB_REF_NAME; mismatch/detached/merge rejected ---
CASE_BR="$(setup_repo branch)"
git -C "${CASE_BR}/work" checkout -q -b feature/real
git -C "${CASE_BR}/work" push -q -u origin feature/real
cp -r "${CASE_BR}/work/inbox/gdrive/." "${CASE_BR}/stage/"
printf 'feat\n' > "${CASE_BR}/stage/feat.md"
OUT_BR="${CASE_BR}/out_br.txt"
: > "${OUT_BR}"
(
  cd "${CASE_BR}/work"
  env STAGE_DIR="${CASE_BR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct GITHUB_REF_NAME=main STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_BR}" bash "${DELIVER_SH}"
)
if [ "$(get_out "${OUT_BR}" delivered_branch)" != "feature/real" ]; then
  echo "::error::[FAIL] expected push to checked-out branch feature/real"
  exit 1
fi
if [ "$(git --git-dir="${CASE_BR}/remote.git" rev-list --count main)" != "1" ]; then
  echo "::error::[FAIL] push leaked onto main instead of checked-out feature/real"
  exit 1
fi
if (
  cd "${CASE_BR}/work"
  env STAGE_DIR="${CASE_BR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct TARGET_BRANCH=main STAGED_COUNT=5 STAGED_BYTES=40 bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] mismatched target_branch should fail closed"
  exit 1
fi
git -C "${CASE_BR}/work" checkout -q --detach HEAD
if (
  cd "${CASE_BR}/work"
  env STAGE_DIR="${CASE_BR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=40 bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] detached HEAD without target_branch should fail closed"
  exit 1
fi
if (
  cd "${CASE_BR}/work"
  env STAGE_DIR="${CASE_BR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct TARGET_BRANCH=main STAGED_COUNT=5 STAGED_BYTES=40 bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] detached HEAD in direct mode should fail closed"
  exit 1
fi
git -C "${CASE_BR}/work" checkout -q -b 123/merge
if (
  cd "${CASE_BR}/work"
  env STAGE_DIR="${CASE_BR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=40 bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] synthetic merge ref 123/merge should fail closed"
  exit 1
fi
echo "[PASS] branch-safety-checked-out-mismatch-detached-merge"

# --- 8. Permanent (non-race) push rejection fails immediately on attempt 1 without retrying ---
CASE_PERM="$(setup_repo permfail)"
PERM_BIN="${CASE_PERM}/perm_bin"
PERM_COUNT="${CASE_PERM}/push_count"
mkdir -p "${PERM_BIN}"
printf '0\n' > "${PERM_COUNT}"
cat > "${PERM_BIN}/git" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "push" ]; then
  c="\$(cat "${PERM_COUNT}")"
  c=\$((c + 1))
  printf '%s\n' "\${c}" > "${PERM_COUNT}"
  echo "remote: error: GH006: Protected branch update failed for refs/heads/main." >&2
  exit 1
fi
exec "${REAL_GIT}" "\$@"
EOF
chmod +x "${PERM_BIN}/git"

cp -r "${CASE_PERM}/work/inbox/gdrive/." "${CASE_PERM}/stage/"
printf 'blocked\n' > "${CASE_PERM}/stage/blocked.md"
if PERM_LOG="$(
  cd "${CASE_PERM}/work"
  env PATH="${PERM_BIN}:${PATH}" STAGE_DIR="${CASE_PERM}/stage" IS_ROOT_TARGET=false \
    CLEAN_SUBDIR="inbox/gdrive" PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=45 \
    bash "${DELIVER_SH}" 2>&1
)"; then
  echo "::error::[FAIL] permanent push rejection should fail"
  exit 1
fi
if [ "$(cat "${PERM_COUNT}")" != "1" ]; then
  echo "::error::[FAIL] permanent rejection retried $(cat "${PERM_COUNT}") times instead of failing on attempt 1"
  exit 1
fi
if ! printf '%s' "${PERM_LOG}" | grep -q 'non-retryable' || ! printf '%s' "${PERM_LOG}" | grep -q 'GH006'; then
  echo "::error::[FAIL] permanent rejection did not surface original stderr: ${PERM_LOG}"
  exit 1
fi
echo "[PASS] direct-push-permanent-error-no-retry"

# --- 9. HTTPS GITHUB_TOKEN uses ephemeral GIT_ASKPASS (never .git/config or argv) ---
CASE_AUTH="$(setup_repo auth)"
AUTH_BIN="${CASE_AUTH}/auth_bin"
AUTH_LOG="${CASE_AUTH}/auth_args.txt"
AUTH_USER="${CASE_AUTH}/ask_user.txt"
AUTH_PASS="${CASE_AUTH}/ask_pass.txt"
AUTH_ASKPATH="${CASE_AUTH}/ask_path.txt"
mkdir -p "${AUTH_BIN}"
FAKE_PAT="stub_pat_value_for_askpass_test"
cat > "${AUTH_BIN}/git" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ "\${1:-}" = "remote" ] && [ "\${2:-}" = "get-url" ]; then
  echo "https://github.com/example/private-repo.git"
  exit 0
fi
if [ "\${1:-}" = "-c" ]; then
  printf '%s\n' "\$*" >> "${AUTH_LOG}"
  if [ -n "\${GIT_ASKPASS:-}" ]; then
    printf '%s\n' "\${GIT_ASKPASS}" > "${AUTH_ASKPATH}"
    "\${GIT_ASKPASS}" "Username for 'https://github.com': " > "${AUTH_USER}"
    "\${GIT_ASKPASS}" "Password for 'https://github.com': " > "${AUTH_PASS}"
  fi
  exit 0
fi
exec "${REAL_GIT}" "\$@"
EOF
chmod +x "${AUTH_BIN}/git"

cp -r "${CASE_AUTH}/work/inbox/gdrive/." "${CASE_AUTH}/stage/"
printf 'auth file\n' > "${CASE_AUTH}/stage/auth_test.md"
(
  cd "${CASE_AUTH}/work"
  env PATH="${AUTH_BIN}:${PATH}" GITHUB_TOKEN="${FAKE_PAT}" \
    STAGE_DIR="${CASE_AUTH}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=45 bash "${DELIVER_SH}" >/dev/null 2>&1
)
if grep -q "${FAKE_PAT}" "${AUTH_LOG}" || grep -q "${FAKE_PAT}" "${CASE_AUTH}/work/.git/config"; then
  echo "::error::[FAIL] GITHUB_TOKEN leaked into git argv or .git/config"
  exit 1
fi
if [ "$(cat "${AUTH_USER}")" != "x-access-token" ] || [ "$(cat "${AUTH_PASS}")" != "${FAKE_PAT}" ]; then
  echo "::error::[FAIL] GIT_ASKPASS returned unexpected credentials"
  exit 1
fi
if ! grep -q 'http.https://github.com/.extraheader=' "${AUTH_LOG}"; then
  echo "::error::[FAIL] expected extraheader reset flag for HTTPS token auth"
  exit 1
fi
if [ -e "$(cat "${AUTH_ASKPATH}")" ]; then
  echo "::error::[FAIL] ephemeral GIT_ASKPASS file was not cleaned up"
  exit 1
fi
echo "[PASS] https-github-token-ephemeral-askpass-no-leak"

echo "All deliver.sh end-to-end tests passed."
