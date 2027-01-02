#!/usr/bin/env bash
set -euo pipefail

# End-to-end tests invoking the real src/deliver.sh against temporary bare Git remotes.
# Clear ambient GITHUB_REPOSITORY so offline gh stubs deterministically test fallback mode
# unless a case explicitly sets GITHUB_REPOSITORY (e.g. case 25c).
unset GITHUB_REPOSITORY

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
OUT_REFUSE1="${CASE_REFUSE}/out1.txt"
: > "${OUT_REFUSE1}"
if (
  cd "${CASE_REFUSE}/work"
  env STAGE_DIR="${CASE_REFUSE}/stage" IS_ROOT_TARGET=true CLEAN_SUBDIR="" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 \
    GITHUB_OUTPUT="${OUT_REFUSE1}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] deliver.sh allowed mirror_delete on repo root"
  exit 1
fi
[ "$(get_out "${OUT_REFUSE1}" error_code)" = "INVALID_INPUT" ]
echo "[PASS] mirror-delete-refuses-root"

if (
  cd "${CASE_REFUSE}/work"
  env STAGE_DIR="${CASE_REFUSE}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=0 \
    bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] deliver.sh allowed mirror_delete with STAGED_COUNT=0"
  exit 1
fi
echo "[PASS] mirror-delete-refuses-empty-stage"

# --- 2. Two-phase snapshot delete: private preview (with fence-escape test), public redaction, mismatch, execute ---
CASE_SNAP="$(setup_repo snap)"
printf 'keep\n' > "${CASE_SNAP}/stage/keep.md"

OUT_PRIV="${CASE_SNAP}/out_priv.txt"
SUM_PRIV="${CASE_SNAP}/sum_priv.md"
: > "${OUT_PRIV}"; : > "${SUM_PRIV}"
(
  cd "${CASE_SNAP}/work"
  env STAGE_DIR="${CASE_SNAP}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    IS_PRIVATE_REPO=true DEBUG_LISTING=false \
    GITHUB_OUTPUT="${OUT_PRIV}" GITHUB_STEP_SUMMARY="${SUM_PRIV}" \
    bash "${DELIVER_SH}"
)
TOKEN="$(get_out "${OUT_PRIV}" delete_snapshot_token)"
if [[ ! "${TOKEN}" =~ ^DELETE:3:[0-9a-f]{64}$ ]]; then
  echo "::error::[FAIL] unexpected snapshot token: ${TOKEN}"
  exit 1
fi
if [ "$(get_out "${OUT_PRIV}" has_changes)" != "false" ]; then
  echo "::error::[FAIL] PREVIEW mode must emit has_changes=false"
  exit 1
fi
grep -q '^~~~~text$' "${SUM_PRIV}"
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
echo "[PASS] snapshot-preview-private-utf8-tilde-fence (${TOKEN})"

# Fence escape regression: filenames containing ~~~~ cannot break out of Step Summary fence
CASE_FENCE="$(setup_repo fence)"
printf 'evil\n' > "${CASE_FENCE}/work/inbox/gdrive/break~~~~out.md"
git -C "${CASE_FENCE}/work" add -A
git -C "${CASE_FENCE}/work" commit -q -m "add tilde filename"
git -C "${CASE_FENCE}/work" push -q origin main
printf 'keep\n' > "${CASE_FENCE}/stage/keep.md"
printf 'old a\n' > "${CASE_FENCE}/stage/a.md"
printf 'old b\n' > "${CASE_FENCE}/stage/b.md"
printf 'old zh\n' > "${CASE_FENCE}/stage/测试删除.md"
SUM_FENCE="${CASE_FENCE}/sum_fence.md"
: > "${SUM_FENCE}"
(
  cd "${CASE_FENCE}/work"
  env STAGE_DIR="${CASE_FENCE}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=4 STAGED_BYTES=25 \
    IS_PRIVATE_REPO=true GITHUB_STEP_SUMMARY="${SUM_FENCE}" \
    bash "${DELIVER_SH}"
)
grep -q '^~~~~~text$' "${SUM_FENCE}"
echo "[PASS] snapshot-preview-dynamic-tilde-fence-blocks-escape"

OUT_PUB="${CASE_SNAP}/out_pub.txt"
SUM_PUB="${CASE_SNAP}/sum_pub.md"
: > "${OUT_PUB}"; : > "${SUM_PUB}"
(
  cd "${CASE_SNAP}/work"
  env STAGE_DIR="${CASE_SNAP}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    IS_PRIVATE_REPO=false DEBUG_LISTING=false \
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

# Mismatch test: different set of 3 files must abort with zero deletions and SNAPSHOT_MISMATCH
CASE_MISMATCH="$(setup_repo mismatch)"
rm "${CASE_MISMATCH}/work/inbox/gdrive/a.md" "${CASE_MISMATCH}/work/inbox/gdrive/b.md" "${CASE_MISMATCH}/work/inbox/gdrive/测试删除.md"
printf 'x\n' > "${CASE_MISMATCH}/work/inbox/gdrive/x.md"
printf 'y\n' > "${CASE_MISMATCH}/work/inbox/gdrive/y.md"
printf 'z\n' > "${CASE_MISMATCH}/work/inbox/gdrive/z.md"
git -C "${CASE_MISMATCH}/work" add -A
git -C "${CASE_MISMATCH}/work" commit -q -m "replace target files before execute"
git -C "${CASE_MISMATCH}/work" push -q origin main
printf 'keep\n' > "${CASE_MISMATCH}/stage/keep.md"
OUT_MM="${CASE_MISMATCH}/out_mm.txt"
: > "${OUT_MM}"
if MISMATCH_LOG="$(
  cd "${CASE_MISMATCH}/work"
  env STAGE_DIR="${CASE_MISMATCH}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${EXP_COUNT}" EXPECTED_DELETE_HASH="${EXP_HASH}" \
    STAGED_COUNT=1 GITHUB_OUTPUT="${OUT_MM}" bash "${DELIVER_SH}" 2>&1
)"; then
  echo "::error::[FAIL] EXECUTE accepted mismatched 3-file snapshot"
  exit 1
fi
if ! printf '%s' "${MISMATCH_LOG}" | grep -q "Snapshot mismatch" || [ ! -f "${CASE_MISMATCH}/work/inbox/gdrive/x.md" ]; then
  echo "::error::[FAIL] Mismatch test did not abort cleanly: ${MISMATCH_LOG}"
  exit 1
fi
[ "$(get_out "${OUT_MM}" error_code)" = "SNAPSHOT_MISMATCH" ]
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
    STAGED_COUNT=1 STAGED_BYTES=5 \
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

# --- 3. Direct push mode: new file, whitespace-only commit_message fallback, no-op, rebase ---
CASE_DIRECT="$(setup_repo direct)"
cp -r "${CASE_DIRECT}/work/inbox/gdrive/." "${CASE_DIRECT}/stage/"
printf 'new content\n' > "${CASE_DIRECT}/stage/added.md"

OUT_DIR1="${CASE_DIRECT}/out1.txt"
: > "${OUT_DIR1}"
(
  cd "${CASE_DIRECT}/work"
  env STAGE_DIR="${CASE_DIRECT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct CUSTOM_COMMIT_MSG="   " STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_DIR1}" bash "${DELIVER_SH}"
)
if [ "$(get_out "${OUT_DIR1}" has_changes)" != "true" ]; then
  echo "::error::[FAIL] direct push failed to emit has_changes=true"
  exit 1
fi
if ! git -C "${CASE_DIRECT}/work" log -1 --pretty=%s | grep -q '^chore(sync): sync deliverables from Google Drive'; then
  echo "::error::[FAIL] whitespace-only commit_message did not fall back to default"
  exit 1
fi

OUT_DIR2="${CASE_DIRECT}/out2.txt"
: > "${OUT_DIR2}"
(
  cd "${CASE_DIRECT}/work"
  env STAGE_DIR="${CASE_DIRECT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_DIR2}" bash "${DELIVER_SH}"
)
if [ "$(get_out "${OUT_DIR2}" has_changes)" != "false" ]; then
  echo "::error::[FAIL] no-op re-run should emit has_changes=false"
  exit 1
fi
echo "[PASS] direct-push-whitespace-msg-and-noop"

# Advance remote from another clone, then push from a narrow fetch refspec to verify explicit refspec fetch
OTHER_CLONE="${CASE_DIRECT}/other"
git clone "${CASE_DIRECT}/remote.git" "${OTHER_CLONE}" >/dev/null 2>&1
git -C "${OTHER_CLONE}" config user.name "other"
git -C "${OTHER_CLONE}" config user.email "other@example.com"
printf 'remote edit\n' > "${OTHER_CLONE}/concurrent.md"
git -C "${OTHER_CLONE}" add concurrent.md
git -C "${OTHER_CLONE}" commit -q -m "remote commit"
git -C "${OTHER_CLONE}" push -q origin main

git -C "${CASE_DIRECT}/work" config --unset-all remote.origin.fetch || true
printf 'after remote\n' > "${CASE_DIRECT}/stage/after_remote.md"
OUT_DIR3="${CASE_DIRECT}/out3.txt"
: > "${OUT_DIR3}"
(
  cd "${CASE_DIRECT}/work"
  env STAGE_DIR="${CASE_DIRECT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=6 STAGED_BYTES=53 \
    GITHUB_OUTPUT="${OUT_DIR3}" bash "${DELIVER_SH}"
)
if [ ! -f "${CASE_DIRECT}/work/concurrent.md" ] || [ ! -f "${CASE_DIRECT}/work/inbox/gdrive/after_remote.md" ]; then
  echo "::error::[FAIL] explicit-refspec rebase did not preserve both remote and local commits"
  exit 1
fi
echo "[PASS] direct-push-explicit-refspec-rebase"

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
args=("\$@")
i=0
while [ "\${i}" -lt "\${#args[@]}" ]; do
  case "\${args[\$i]}" in
    -c) i=\$((i + 2)) ;;
    --literal-pathspecs) i=\$((i + 1)) ;;
    *) break ;;
  esac
done
if [ "\${args[\$i]:-}" = "push" ]; then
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
    GITHUB_OUTPUT="${OUT_RACE}" bash "${DELIVER_SH}" 2>&1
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

# --- 3c. Real merge conflict fails closed immediately with REBASE_CONFLICT ---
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
args=("\$@")
i=0
while [ "\${i}" -lt "\${#args[@]}" ]; do
  case "\${args[\$i]}" in
    -c) i=\$((i + 2)) ;;
    --literal-pathspecs) i=\$((i + 1)) ;;
    *) break ;;
  esac
done
if [ "\${args[\$i]:-}" = "push" ]; then
  count="\$(cat "${CONFLICT_PUSH_COUNT}")"
  count=\$((count + 1))
  printf '%s\n' "\${count}" > "${CONFLICT_PUSH_COUNT}"
fi
exec "${REAL_GIT}" "\$@"
EOF
chmod +x "${CONFLICT_BIN}/git"

cp -r "${CASE_CONFLICT}/work/inbox/gdrive/." "${CASE_CONFLICT}/stage/"
printf 'local conflicting line\n' > "${CASE_CONFLICT}/stage/keep.md"
OUT_CONF="${CASE_CONFLICT}/out_conf.txt"
: > "${OUT_CONF}"
if CONFLICT_LOG="$(
  cd "${CASE_CONFLICT}/work"
  env PATH="${CONFLICT_BIN}:${PATH}" STAGE_DIR="${CASE_CONFLICT}/stage" IS_ROOT_TARGET=false \
    CLEAN_SUBDIR="inbox/gdrive" PUSH_MODE=direct STAGED_COUNT=4 STAGED_BYTES=38 \
    GITHUB_OUTPUT="${OUT_CONF}" bash "${DELIVER_SH}" 2>&1
)"; then
  echo "::error::[FAIL] conflict case unexpectedly succeeded"
  exit 1
fi
if ! printf '%s' "${CONFLICT_LOG}" | grep -q 'Git rebase conflict'; then
  echo "::error::[FAIL] conflict case missing expected error: ${CONFLICT_LOG}"
  exit 1
fi
[ "$(get_out "${OUT_CONF}" error_code)" = "REBASE_CONFLICT" ]
if [ "$(cat "${CONFLICT_PUSH_COUNT}")" != "0" ]; then
  echo "::error::[FAIL] conflict case attempted push $(cat "${CONFLICT_PUSH_COUNT}") time(s)"
  exit 1
fi
if [ -d "${CASE_CONFLICT}/work/.git/rebase-merge" ] || [ -d "${CASE_CONFLICT}/work/.git/rebase-apply" ]; then
  echo "::error::[FAIL] conflict case left unfinished rebase state"
  exit 1
fi
echo "[PASS] direct-push-conflict-fails-closed-without-retry"

# --- 4. Idempotent PR mode: creates deterministic sync/gdrive, skips duplicate tree, updates via force-with-lease + gh pr edit ---
CASE_PR="$(setup_repo pr)"
cp -r "${CASE_PR}/work/inbox/gdrive/." "${CASE_PR}/stage/"
printf 'pr file v1\n' > "${CASE_PR}/stage/pr_note.md"

OUT_PR1="${CASE_PR}/out_pr1.txt"
SUM_PR="${CASE_PR}/sum_pr.md"
: > "${OUT_PR1}"; : > "${SUM_PR}"
(
  cd "${CASE_PR}/work"
  env STAGE_DIR="${CASE_PR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=36 GITHUB_RUN_ID=101 \
    GITHUB_OUTPUT="${OUT_PR1}" GITHUB_STEP_SUMMARY="${SUM_PR}" \
    bash "${DELIVER_SH}"
)
PR_BRANCH="$(get_out "${OUT_PR1}" delivered_branch)"
PR_COMMIT1="$(get_out "${OUT_PR1}" commit_sha)"
if [ "${PR_BRANCH}" != "sync/gdrive" ]; then
  echo "::error::[FAIL] expected deterministic PR branch sync/gdrive, got: ${PR_BRANCH}"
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
GH_LOG="${CASE_PR}/gh_calls.log"
GH_STATE="${CASE_PR}/pr_exists"
mkdir -p "${FAKE_BIN}"
: > "${GH_LOG}"
cat > "${FAKE_BIN}/gh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >> "${GH_LOG}"
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "list" ]; then
  if [ -f "${GH_STATE}" ]; then
    echo "https://github.com/example/repo/pull/99"
  fi
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "create" ]; then
  : > "${GH_STATE}"
  echo "https://github.com/example/repo/pull/99"
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "edit" ]; then
  exit 0
fi
echo "unexpected gh args: \$*" >&2
exit 1
EOF
chmod +x "${FAKE_BIN}/gh"

# 4a. First --open-pr calls gh pr create
OUT_PR_OPEN1="${CASE_PR}/out_pr_open1.txt"
: > "${OUT_PR_OPEN1}"
(
  cd "${CASE_PR}/work"
  env PATH="${FAKE_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="${PR_BRANCH}" PR_BASE="main" PR_COMMIT="${PR_COMMIT1}" CLEAN_SUBDIR="inbox/gdrive" \
    GITHUB_RUN_ID=101 GITHUB_OUTPUT="${OUT_PR_OPEN1}" GITHUB_STEP_SUMMARY="${SUM_PR}" \
    bash "${DELIVER_SH}" --open-pr
)
[ "$(get_out "${OUT_PR_OPEN1}" pr_url)" = "https://github.com/example/repo/pull/99" ]
grep -q '^pr create ' "${GH_LOG}"
grep -q "https://github.com/example/repo/pull/99" "${SUM_PR}"

# 4b. Second run on main with IDENTICAL content skips push, emits pr_ready=true & pr_tree_unchanged=true
git -C "${CASE_PR}/work" checkout -q main
OUT_PR2="${CASE_PR}/out_pr2.txt"
: > "${OUT_PR2}"
(
  cd "${CASE_PR}/work"
  env STAGE_DIR="${CASE_PR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=36 GITHUB_RUN_ID=102 \
    GITHUB_OUTPUT="${OUT_PR2}" bash "${DELIVER_SH}"
)
if [ "$(get_out "${OUT_PR2}" has_changes)" != "false" ]; then
  echo "::error::[FAIL] identical PR tree must emit has_changes=false"
  exit 1
fi
if [ "$(get_out "${OUT_PR2}" pr_ready)" != "true" ] || [ "$(get_out "${OUT_PR2}" pr_tree_unchanged)" != "true" ]; then
  echo "::error::[FAIL] identical PR tree must emit pr_ready=true and pr_tree_unchanged=true"
  exit 1
fi
if [ "$(get_out "${OUT_PR2}" delivered_branch)" != "sync/gdrive" ]; then
  echo "::error::[FAIL] identical PR tree should report matched PR branch"
  exit 1
fi

# 4b-i. Identical tree + existing open PR -> NO gh pr create AND NO gh pr edit, still emits pr_url
OUT_PR_OPEN2="${CASE_PR}/out_pr_open2.txt"
: > "${OUT_PR_OPEN2}"
(
  cd "${CASE_PR}/work"
  env PATH="${FAKE_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="${PR_BRANCH}" PR_BASE="main" PR_COMMIT="${PR_COMMIT1}" PR_TREE_UNCHANGED="true" \
    CLEAN_SUBDIR="inbox/gdrive" GITHUB_RUN_ID=102 GITHUB_OUTPUT="${OUT_PR_OPEN2}" \
    bash "${DELIVER_SH}" --open-pr
)
[ "$(get_out "${OUT_PR_OPEN2}" pr_url)" = "https://github.com/example/repo/pull/99" ]
if [ "$(grep -c '^pr create ' "${GH_LOG}")" != "1" ] || [ "$(grep -c '^pr edit ' "${GH_LOG}")" != "0" ]; then
  echo "::error::[FAIL] identical tree with open PR must skip create & edit, got: $(cat "${GH_LOG}")"
  exit 1
fi

# 4b-ii. Identical tree + NO open PR (zombie branch recovery after 403/closed PR) -> calls gh pr create
rm -f "${GH_STATE}"
OUT_PR_RECOVER="${CASE_PR}/out_pr_recover.txt"
: > "${OUT_PR_RECOVER}"
(
  cd "${CASE_PR}/work"
  env PATH="${FAKE_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="${PR_BRANCH}" PR_BASE="main" PR_COMMIT="${PR_COMMIT1}" PR_TREE_UNCHANGED="true" \
    CLEAN_SUBDIR="inbox/gdrive" GITHUB_RUN_ID=102 GITHUB_OUTPUT="${OUT_PR_RECOVER}" \
    bash "${DELIVER_SH}" --open-pr
)
[ "$(get_out "${OUT_PR_RECOVER}" pr_url)" = "https://github.com/example/repo/pull/99" ]
if [ "$(grep -c '^pr create ' "${GH_LOG}")" != "2" ]; then
  echo "::error::[FAIL] zombie branch recovery must call gh pr create, got: $(cat "${GH_LOG}")"
  exit 1
fi

# 4c. Third run on main with UPDATED content force-with-lease updates branch and edits existing PR
git -C "${CASE_PR}/work" checkout -q main
printf 'pr file v2 updated\n' > "${CASE_PR}/stage/pr_note.md"
OUT_PR3="${CASE_PR}/out_pr3.txt"
: > "${OUT_PR3}"
(
  cd "${CASE_PR}/work"
  env STAGE_DIR="${CASE_PR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=44 GITHUB_RUN_ID=103 \
    GITHUB_OUTPUT="${OUT_PR3}" bash "${DELIVER_SH}"
)
[ "$(get_out "${OUT_PR3}" has_changes)" = "true" ]
[ "$(get_out "${OUT_PR3}" pr_ready)" = "true" ]
[ "$(get_out "${OUT_PR3}" pr_tree_unchanged)" = "false" ]
PR_COMMIT3="$(get_out "${OUT_PR3}" commit_sha)"
[ "${PR_COMMIT3}" != "${PR_COMMIT1}" ]
if ! git --git-dir="${CASE_PR}/remote.git" show "${PR_BRANCH}:inbox/gdrive/pr_note.md" | grep -q 'v2 updated'; then
  echo "::error::[FAIL] updated PR branch missing v2 content"
  exit 1
fi

OUT_PR_OPEN3="${CASE_PR}/out_pr_open3.txt"
: > "${OUT_PR_OPEN3}"
(
  cd "${CASE_PR}/work"
  env PATH="${FAKE_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="${PR_BRANCH}" PR_BASE="main" PR_COMMIT="${PR_COMMIT3}" PR_TREE_UNCHANGED="false" \
    CLEAN_SUBDIR="inbox/gdrive" GITHUB_RUN_ID=103 GITHUB_OUTPUT="${OUT_PR_OPEN3}" \
    bash "${DELIVER_SH}" --open-pr
)
[ "$(get_out "${OUT_PR_OPEN3}" pr_url)" = "https://github.com/example/repo/pull/99" ]
if [ "$(grep -c '^pr create ' "${GH_LOG}")" != "2" ]; then
  echo "::error::[FAIL] expected exactly 2 gh pr create calls (initial + zombie recovery), got: $(cat "${GH_LOG}")"
  exit 1
fi
if [ "$(grep -c '^pr edit ' "${GH_LOG}")" != "1" ]; then
  echo "::error::[FAIL] expected exactly 1 gh pr edit call, got: $(cat "${GH_LOG}")"
  exit 1
fi
echo "[PASS] pr-mode-idempotent-branch-reuse-recovery-and-update"

# --- 4d. --open-pr emits PR_PERMISSION_DENIED and actionable guidance on Actions denial ---
cat > "${FAKE_BIN}/gh" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "list" ]; then
  exit 0
fi
echo "pull request create failed: GraphQL: GitHub Actions is not permitted to create or approve pull requests (createPullRequest)" >&2
exit 1
EOF
chmod +x "${FAKE_BIN}/gh"

OUT_PR_DENY="${CASE_PR}/out_pr_deny.txt"
: > "${OUT_PR_DENY}"
if PR_DENY_LOG="$(
  cd "${CASE_PR}/work"
  env PATH="${FAKE_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="${PR_BRANCH}" PR_BASE="main" PR_COMMIT="${PR_COMMIT3}" CLEAN_SUBDIR="inbox/gdrive" \
    GITHUB_OUTPUT="${OUT_PR_DENY}" bash "${DELIVER_SH}" --open-pr 2>&1
)"; then
  echo "::error::[FAIL] --open-pr should have failed on permission denial"
  exit 1
fi
[ "$(get_out "${OUT_PR_DENY}" error_code)" = "PR_PERMISSION_DENIED" ]
if ! printf '%s' "${PR_DENY_LOG}" | grep -q 'Allow GitHub Actions to create and approve pull requests'; then
  echo "::error::[FAIL] --open-pr missing actionable PR permission hint: ${PR_DENY_LOG}"
  exit 1
fi
echo "[PASS] pr-mode-permission-denied-actionable-hint"

# --- 4e. Custom pr_branch cannot equal base branch ---
git -C "${CASE_PR}/work" checkout -q main
OUT_PR_SAME="${CASE_PR}/out_pr_same.txt"
: > "${OUT_PR_SAME}"
if (
  cd "${CASE_PR}/work"
  env STAGE_DIR="${CASE_PR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr PR_BRANCH=main STAGED_COUNT=5 STAGED_BYTES=44 \
    GITHUB_OUTPUT="${OUT_PR_SAME}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] pr_branch equal to base branch should fail"
  exit 1
fi
[ "$(get_out "${OUT_PR_SAME}" error_code)" = "BRANCH_SAFETY_ERROR" ]
echo "[PASS] pr-mode-rejects-pr-branch-equal-base"

# --- 5. .gitignore silent drop detection (redacted vs debug, tracked file not miscounted) ---
CASE_IGN="$(setup_repo ignore)"
printf '*.ignored\n' > "${CASE_IGN}/work/.gitignore"
printf 'already tracked\n' > "${CASE_IGN}/work/inbox/gdrive/tracked.ignored"
git -C "${CASE_IGN}/work" add -f inbox/gdrive/tracked.ignored
git -C "${CASE_IGN}/work" add .gitignore
git -C "${CASE_IGN}/work" commit -q -m "add gitignore and tracked exception"
git -C "${CASE_IGN}/work" push -q origin main

cp -r "${CASE_IGN}/work/inbox/gdrive/." "${CASE_IGN}/stage/"
printf 'updated tracked content\n' > "${CASE_IGN}/stage/tracked.ignored"
printf 'drop 1\n' > "${CASE_IGN}/stage/secret_drop_1.ignored"
printf 'drop 2\n' > "${CASE_IGN}/stage/secret_drop_2.ignored"
printf 'kept ok\n' > "${CASE_IGN}/stage/kept_ok.md"
OUT_IGN_Q="${CASE_IGN}/out_q.txt"
SUM_IGN_Q="${CASE_IGN}/sum_q.md"
: > "${OUT_IGN_Q}"; : > "${SUM_IGN_Q}"
IGN_Q_LOG="$(
  cd "${CASE_IGN}/work"
  env STAGE_DIR="${CASE_IGN}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct DEBUG_LISTING=false STAGED_COUNT=8 STAGED_BYTES=120 \
    GITHUB_OUTPUT="${OUT_IGN_Q}" GITHUB_STEP_SUMMARY="${SUM_IGN_Q}" \
    bash "${DELIVER_SH}" 2>&1
)"
if [ "$(get_out "${OUT_IGN_Q}" ignored_count)" != "2" ]; then
  echo "::error::[FAIL] expected ignored_count=2, got $(get_out "${OUT_IGN_Q}" ignored_count): ${IGN_Q_LOG}"
  exit 1
fi
if ! git -C "${CASE_IGN}/work" show HEAD:inbox/gdrive/tracked.ignored | grep -q 'updated tracked content'; then
  echo "::error::[FAIL] tracked .gitignore file was not updated by precise staging"
  exit 1
fi
if git -C "${CASE_IGN}/work" ls-files | grep -q 'secret_drop_'; then
  echo "::error::[FAIL] untracked .gitignore file was unexpectedly committed"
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

# M-02: clean untracked ignored files before re-running the debug_listing test.
rm -f "${CASE_IGN}/work/inbox/gdrive/secret_drop_"*.ignored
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

# --- 7. Branch safety: checked-out branch wins; mismatch, detached (direct AND pr), and merge rejected ---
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
OUT_DET="${CASE_BR}/out_det.txt"
: > "${OUT_DET}"
if (
  cd "${CASE_BR}/work"
  env STAGE_DIR="${CASE_BR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=40 GITHUB_OUTPUT="${OUT_DET}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] detached HEAD in direct mode should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_DET}" error_code)" = "BRANCH_SAFETY_ERROR" ]
: > "${OUT_DET}"
if (
  cd "${CASE_BR}/work"
  env STAGE_DIR="${CASE_BR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr TARGET_BRANCH=main STAGED_COUNT=5 STAGED_BYTES=40 GITHUB_OUTPUT="${OUT_DET}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] detached HEAD in pr mode with target_branch should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_DET}" error_code)" = "BRANCH_SAFETY_ERROR" ]
git -C "${CASE_BR}/work" checkout -q -b 123/merge
if (
  cd "${CASE_BR}/work"
  env STAGE_DIR="${CASE_BR}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=40 bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] synthetic merge ref 123/merge should fail closed"
  exit 1
fi
echo "[PASS] branch-safety-checked-out-mismatch-detached-pr-merge"

# --- 8. Permanent (non-race) push rejection fails immediately on attempt 1 with PUSH_PERMANENT_ERROR ---
CASE_PERM="$(setup_repo permfail)"
PERM_BIN="${CASE_PERM}/perm_bin"
PERM_COUNT="${CASE_PERM}/push_count"
mkdir -p "${PERM_BIN}"
printf '0\n' > "${PERM_COUNT}"
cat > "${PERM_BIN}/git" <<EOF
#!/usr/bin/env bash
set -euo pipefail
args=("\$@")
i=0
while [ "\${i}" -lt "\${#args[@]}" ]; do
  case "\${args[\$i]}" in
    -c) i=\$((i + 2)) ;;
    --literal-pathspecs) i=\$((i + 1)) ;;
    *) break ;;
  esac
done
if [ "\${args[\$i]:-}" = "push" ]; then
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
OUT_PERM="${CASE_PERM}/out_perm.txt"
: > "${OUT_PERM}"
if PERM_LOG="$(
  cd "${CASE_PERM}/work"
  env PATH="${PERM_BIN}:${PATH}" STAGE_DIR="${CASE_PERM}/stage" IS_ROOT_TARGET=false \
    CLEAN_SUBDIR="inbox/gdrive" PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=45 \
    GITHUB_OUTPUT="${OUT_PERM}" bash "${DELIVER_SH}" 2>&1
)"; then
  echo "::error::[FAIL] permanent push rejection should fail"
  exit 1
fi
[ "$(get_out "${OUT_PERM}" error_code)" = "PUSH_PERMANENT_ERROR" ]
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
args=("\$@")
i=0
while [ "\${i}" -lt "\${#args[@]}" ]; do
  case "\${args[\$i]}" in
    -c) i=\$((i + 2)) ;;
    --literal-pathspecs) i=\$((i + 1)) ;;
    *) break ;;
  esac
done
if [ "\${args[\$i]:-}" = "remote" ] && [ "\${args[\$((i + 1))]:-}" = "get-url" ]; then
  echo "https://github.com/example/private-repo.git"
  exit 0
fi
if printf '%s' "\$*" | grep -Fq 'http.https://github.com/.extraheader='; then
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

# --- 10. Symlink target re-validation before mkdir -p (dangling .github + .cursor) ---
CASE_SYM="$(setup_repo symlink)"
ln -s "../.github/dangling_dir" "${CASE_SYM}/work/inbox/sym_gh"
ln -s "../.cursor/rules" "${CASE_SYM}/work/inbox/sym_agent"
printf 'safe\n' > "${CASE_SYM}/stage/safe.md"

OUT_SYM1="${CASE_SYM}/out_sym1.txt"
: > "${OUT_SYM1}"
if (
  cd "${CASE_SYM}/work"
  env STAGE_DIR="${CASE_SYM}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/sym_gh" \
    PUSH_MODE=direct STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_SYM1}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] dangling symlink into .github should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_SYM1}" error_code)" = "PROTECTED_PATH_BLOCKED" ]
if [ -e "${CASE_SYM}/work/.github/dangling_dir" ]; then
  echo "::error::[FAIL] deliver.sh created directory inside .github via dangling symlink before failing"
  exit 1
fi

OUT_SYM2="${CASE_SYM}/out_sym2.txt"
: > "${OUT_SYM2}"
if (
  cd "${CASE_SYM}/work"
  env STAGE_DIR="${CASE_SYM}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/sym_agent" \
    ALLOW_AGENT_CONFIG_FILES=false PUSH_MODE=direct STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_SYM2}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] symlink into .cursor should fail closed when allow_agent_config_files=false"
  exit 1
fi
[ "$(get_out "${OUT_SYM2}" error_code)" = "AGENT_CONFIG_BLOCKED" ]
if [ -e "${CASE_SYM}/work/.cursor/rules" ]; then
  echo "::error::[FAIL] deliver.sh created directory inside .cursor via dangling symlink before failing"
  exit 1
fi
echo "[PASS] symlink-target-revalidation-before-mkdir"

# --- 11. Worktree isolation (DIRTY_WORKTREE) & unrelated build artifact immunity ---
CASE_DIRTY="$(setup_repo dirty)"
printf 'incoming\n' > "${CASE_DIRTY}/stage/incoming.md"

# 11a. Root mode refuses untracked dirty file in repo
printf 'leftover\n' > "${CASE_DIRTY}/work/dirty.tmp"
OUT_DRT1="${CASE_DIRTY}/out_drt1.txt"
: > "${OUT_DRT1}"
if (
  cd "${CASE_DIRTY}/work"
  env STAGE_DIR="${CASE_DIRTY}/stage" IS_ROOT_TARGET=true CLEAN_SUBDIR="" \
    PUSH_MODE=direct STAGED_COUNT=1 STAGED_BYTES=9 \
    GITHUB_OUTPUT="${OUT_DRT1}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] root sync should reject dirty worktree"
  exit 1
fi
[ "$(get_out "${OUT_DRT1}" error_code)" = "DIRTY_WORKTREE" ]
if [ ! -f "${CASE_DIRTY}/work/dirty.tmp" ] || [ -f "${CASE_DIRTY}/work/incoming.md" ]; then
  echo "::error::[FAIL] root dirty check modified workspace or lost dirty file"
  exit 1
fi
rm -f "${CASE_DIRTY}/work/dirty.tmp"

# 11b. Non-empty index (pre-staged unrelated file) rejected even in subdir mode
printf 'prior staged\n' > "${CASE_DIRTY}/work/prestaged.txt"
git -C "${CASE_DIRTY}/work" add prestaged.txt
OUT_DRT2="${CASE_DIRTY}/out_drt2.txt"
: > "${OUT_DRT2}"
if (
  cd "${CASE_DIRTY}/work"
  env STAGE_DIR="${CASE_DIRTY}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=1 STAGED_BYTES=9 \
    GITHUB_OUTPUT="${OUT_DRT2}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] subdir sync should reject pre-staged git index"
  exit 1
fi
[ "$(get_out "${OUT_DRT2}" error_code)" = "DIRTY_WORKTREE" ]
git -C "${CASE_DIRTY}/work" reset -q HEAD -- prestaged.txt
rm -f "${CASE_DIRTY}/work/prestaged.txt"

# 11c. Subdir mode ignores unrelated build artifact outside target_subdir
mkdir -p "${CASE_DIRTY}/work/dist"
printf 'build output\n' > "${CASE_DIRTY}/work/dist/tmp.txt"
OUT_DRT3="${CASE_DIRTY}/out_drt3.txt"
: > "${OUT_DRT3}"
(
  cd "${CASE_DIRTY}/work"
  env STAGE_DIR="${CASE_DIRTY}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=1 STAGED_BYTES=9 \
    GITHUB_OUTPUT="${OUT_DRT3}" bash "${DELIVER_SH}"
)
[ "$(get_out "${OUT_DRT3}" has_changes)" = "true" ]
if git -C "${CASE_DIRTY}/work" show --name-only --pretty='' HEAD | grep -q '^dist/tmp.txt$'; then
  echo "::error::[FAIL] subdir sync committed unrelated dist/tmp.txt"
  exit 1
fi
if [ ! -f "${CASE_DIRTY}/work/dist/tmp.txt" ]; then
  echo "::error::[FAIL] subdir sync deleted unrelated dist/tmp.txt"
  exit 1
fi
echo "[PASS] worktree-isolation-and-precise-staging"

# --- 12. Full-state 64-hex snapshot binding: subdir, 1-byte stage change, concurrent target change ---
CASE_S64="$(setup_repo snap64)"
mkdir -p "${CASE_S64}/work/inbox/dir_a" "${CASE_S64}/work/inbox/dir_b"
printf 'same keep\n' > "${CASE_S64}/work/inbox/dir_a/keep.md"
printf 'same old\n' > "${CASE_S64}/work/inbox/dir_a/old.md"
printf 'same keep\n' > "${CASE_S64}/work/inbox/dir_b/keep.md"
printf 'same old\n' > "${CASE_S64}/work/inbox/dir_b/old.md"
git -C "${CASE_S64}/work" add -A
git -C "${CASE_S64}/work" commit -q -m "seed dir_a and dir_b"
git -C "${CASE_S64}/work" push -q origin main
printf 'same keep\n' > "${CASE_S64}/stage/keep.md"

OUT_S64_P="${CASE_S64}/out_p.txt"
: > "${OUT_S64_P}"
(
  cd "${CASE_S64}/work"
  env STAGE_DIR="${CASE_S64}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/dir_a" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=10 \
    GITHUB_OUTPUT="${OUT_S64_P}" bash "${DELIVER_SH}"
)
S64_TOK="$(get_out "${OUT_S64_P}" delete_snapshot_token)"
S64_CNT="$(printf '%s' "${S64_TOK}" | cut -d':' -f2)"
S64_HASH="$(printf '%s' "${S64_TOK}" | cut -d':' -f3)"
if [[ ! "${S64_TOK}" =~ ^DELETE:1:[0-9a-f]{64}$ ]]; then
  echo "::error::[FAIL] unexpected 64-hex token: ${S64_TOK}"
  exit 1
fi

# 12a. Reusing dir_a token against dir_b (identical deletion list) must fail
OUT_S64_DIR="${CASE_S64}/out_dir.txt"
: > "${OUT_S64_DIR}"
if (
  cd "${CASE_S64}/work"
  env STAGE_DIR="${CASE_S64}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/dir_b" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${S64_CNT}" EXPECTED_DELETE_HASH="${S64_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=10 GITHUB_OUTPUT="${OUT_S64_DIR}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] cross-directory token reuse should fail SNAPSHOT_MISMATCH"
  exit 1
fi
[ "$(get_out "${OUT_S64_DIR}" error_code)" = "SNAPSHOT_MISMATCH" ]
[ -f "${CASE_S64}/work/inbox/dir_b/old.md" ]

# 12b. Changing 1 byte in staged file (same deletion list) must fail
printf 'same keex\n' > "${CASE_S64}/stage/keep.md"
OUT_S64_BYTE="${CASE_S64}/out_byte.txt"
: > "${OUT_S64_BYTE}"
if (
  cd "${CASE_S64}/work"
  env STAGE_DIR="${CASE_S64}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/dir_a" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${S64_CNT}" EXPECTED_DELETE_HASH="${S64_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=10 GITHUB_OUTPUT="${OUT_S64_BYTE}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] 1-byte staged file mutation should fail SNAPSHOT_MISMATCH"
  exit 1
fi
[ "$(get_out "${OUT_S64_BYTE}" error_code)" = "SNAPSHOT_MISMATCH" ]
[ -f "${CASE_S64}/work/inbox/dir_a/old.md" ]
printf 'same keep\n' > "${CASE_S64}/stage/keep.md"

# 12c. Concurrent committed addition in target dir after PREVIEW must fail zero-delete
printf 'concurrent file\n' > "${CASE_S64}/work/inbox/dir_a/concurrent_new.md"
git -C "${CASE_S64}/work" add inbox/dir_a/concurrent_new.md
git -C "${CASE_S64}/work" commit -q -m "concurrent target change"
git -C "${CASE_S64}/work" push -q origin main
OUT_S64_CONC="${CASE_S64}/out_conc.txt"
: > "${OUT_S64_CONC}"
if (
  cd "${CASE_S64}/work"
  env STAGE_DIR="${CASE_S64}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/dir_a" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${S64_CNT}" EXPECTED_DELETE_HASH="${S64_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=10 GITHUB_OUTPUT="${OUT_S64_CONC}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] concurrent target change should fail SNAPSHOT_MISMATCH"
  exit 1
fi
[ "$(get_out "${OUT_S64_CONC}" error_code)" = "SNAPSHOT_MISMATCH" ]
[ -f "${CASE_S64}/work/inbox/dir_a/old.md" ]
[ -f "${CASE_S64}/work/inbox/dir_a/concurrent_new.md" ]
echo "[PASS] snapshot-64-binds-subdir-staged-bytes-and-concurrent-changes"

# --- 13. Special chars (leading space, Chinese, single quote, $, ~) in mirror delete PREVIEW -> EXECUTE ---
CASE_SPEC="$(setup_repo specname)"
SPEC_NAME=" 中文'a\$b~c.md"
printf 'special old\n' > "${CASE_SPEC}/work/inbox/gdrive/${SPEC_NAME}"
git -C "${CASE_SPEC}/work" add -A
git -C "${CASE_SPEC}/work" commit -q -m "add special filename"
git -C "${CASE_SPEC}/work" push -q origin main
printf 'keep\n' > "${CASE_SPEC}/stage/keep.md"
printf 'old a\n' > "${CASE_SPEC}/stage/a.md"
printf 'old b\n' > "${CASE_SPEC}/stage/b.md"
printf 'old zh\n' > "${CASE_SPEC}/stage/测试删除.md"

OUT_SPEC_P="${CASE_SPEC}/out_spec_p.txt"
SUM_SPEC_P="${CASE_SPEC}/sum_spec_p.md"
: > "${OUT_SPEC_P}"; : > "${SUM_SPEC_P}"
(
  cd "${CASE_SPEC}/work"
  env STAGE_DIR="${CASE_SPEC}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW IS_PRIVATE_REPO=true DEBUG_LISTING=true \
    STAGED_COUNT=4 STAGED_BYTES=25 GITHUB_OUTPUT="${OUT_SPEC_P}" GITHUB_STEP_SUMMARY="${SUM_SPEC_P}" \
    bash "${DELIVER_SH}"
)
if ! grep -Fxq "${SPEC_NAME}" "${SUM_SPEC_P}"; then
  echo "::error::[FAIL] special filename corrupted in preview summary:"
  cat "${SUM_SPEC_P}"
  exit 1
fi
SPEC_TOK="$(get_out "${OUT_SPEC_P}" delete_snapshot_token)"
SPEC_CNT="$(printf '%s' "${SPEC_TOK}" | cut -d':' -f2)"
SPEC_HASH="$(printf '%s' "${SPEC_TOK}" | cut -d':' -f3)"
(
  cd "${CASE_SPEC}/work"
  env STAGE_DIR="${CASE_SPEC}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${SPEC_CNT}" EXPECTED_DELETE_HASH="${SPEC_HASH}" \
    STAGED_COUNT=4 STAGED_BYTES=25 bash "${DELIVER_SH}"
)
if [ -e "${CASE_SPEC}/work/inbox/gdrive/${SPEC_NAME}" ]; then
  echo "::error::[FAIL] EXECUTE failed to delete special-char file"
  exit 1
fi
echo "[PASS] mirror-delete-special-chars-roundtrip"

# --- 14. P1-01: snapshot binds deletion file content, entry type/symlink target, and fails closed on newline names ---
CASE_DELBIND="$(setup_repo delbind)"
mkdir -p "${CASE_DELBIND}/work/inbox/deltest"
printf 'keep\n' > "${CASE_DELBIND}/work/inbox/deltest/keep.md"
printf 'v1 old\n' > "${CASE_DELBIND}/work/inbox/deltest/old.md"
printf 'regular\n' > "${CASE_DELBIND}/work/inbox/deltest/kind.md"
git -C "${CASE_DELBIND}/work" add -A
git -C "${CASE_DELBIND}/work" commit -q -m "seed deltest"
git -C "${CASE_DELBIND}/work" push -q origin main
printf 'keep\n' > "${CASE_DELBIND}/stage/keep.md"

# 14a. Mutate content of planned deletion file (same path, same count) -> SNAPSHOT_MISMATCH, then re-preview succeeds
OUT_DB1="${CASE_DELBIND}/out_db1.txt"
: > "${OUT_DB1}"
(
  cd "${CASE_DELBIND}/work"
  env STAGE_DIR="${CASE_DELBIND}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/deltest" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_DB1}" bash "${DELIVER_SH}"
)
DB1_TOK="$(get_out "${OUT_DB1}" delete_snapshot_token)"
DB1_CNT="$(printf '%s' "${DB1_TOK}" | cut -d':' -f2)"
DB1_HASH="$(printf '%s' "${DB1_TOK}" | cut -d':' -f3)"

printf 'v2 modified\n' > "${CASE_DELBIND}/work/inbox/deltest/old.md"
git -C "${CASE_DELBIND}/work" add inbox/deltest/old.md
git -C "${CASE_DELBIND}/work" commit -q -m "modify deletion target content"
git -C "${CASE_DELBIND}/work" push -q origin main

OUT_DB1E="${CASE_DELBIND}/out_db1e.txt"
: > "${OUT_DB1E}"
if (
  cd "${CASE_DELBIND}/work"
  env STAGE_DIR="${CASE_DELBIND}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/deltest" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${DB1_CNT}" EXPECTED_DELETE_HASH="${DB1_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_DB1E}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] mutated deletion file content should trigger SNAPSHOT_MISMATCH"
  exit 1
fi
[ "$(get_out "${OUT_DB1E}" error_code)" = "SNAPSHOT_MISMATCH" ]
grep -q 'v2 modified' "${CASE_DELBIND}/work/inbox/deltest/old.md"

OUT_DB1R="${CASE_DELBIND}/out_db1r.txt"
: > "${OUT_DB1R}"
(
  cd "${CASE_DELBIND}/work"
  env STAGE_DIR="${CASE_DELBIND}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/deltest" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_DB1R}" bash "${DELIVER_SH}"
)
DB1R_TOK="$(get_out "${OUT_DB1R}" delete_snapshot_token)"
DB1R_CNT="$(printf '%s' "${DB1R_TOK}" | cut -d':' -f2)"
DB1R_HASH="$(printf '%s' "${DB1R_TOK}" | cut -d':' -f3)"
(
  cd "${CASE_DELBIND}/work"
  env STAGE_DIR="${CASE_DELBIND}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/deltest" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${DB1R_CNT}" EXPECTED_DELETE_HASH="${DB1R_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=5 bash "${DELIVER_SH}"
)
if [ -e "${CASE_DELBIND}/work/inbox/deltest/old.md" ] || [ -e "${CASE_DELBIND}/work/inbox/deltest/kind.md" ]; then
  echo "::error::[FAIL] re-preview EXECUTE failed to delete updated targets"
  exit 1
fi

# 14b. Regular file replaced by symlink AND symlink target change (same path) -> SNAPSHOT_MISMATCH zero-delete
printf 'regular\n' > "${CASE_DELBIND}/work/inbox/deltest/kind.md"
git -C "${CASE_DELBIND}/work" add inbox/deltest/kind.md
git -C "${CASE_DELBIND}/work" commit -q -m "re-add regular kind.md"
git -C "${CASE_DELBIND}/work" push -q origin main

OUT_DB2A="${CASE_DELBIND}/out_db2a.txt"
: > "${OUT_DB2A}"
(
  cd "${CASE_DELBIND}/work"
  env STAGE_DIR="${CASE_DELBIND}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/deltest" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_DB2A}" bash "${DELIVER_SH}"
)
DB2A_TOK="$(get_out "${OUT_DB2A}" delete_snapshot_token)"
DB2A_CNT="$(printf '%s' "${DB2A_TOK}" | cut -d':' -f2)"
DB2A_HASH="$(printf '%s' "${DB2A_TOK}" | cut -d':' -f3)"

rm "${CASE_DELBIND}/work/inbox/deltest/kind.md"
ln -s "target_a.txt" "${CASE_DELBIND}/work/inbox/deltest/kind.md"
git -C "${CASE_DELBIND}/work" add -A inbox/deltest/kind.md
git -C "${CASE_DELBIND}/work" commit -q -m "replace regular file with symlink"
git -C "${CASE_DELBIND}/work" push -q origin main

OUT_DB2E="${CASE_DELBIND}/out_db2e.txt"
: > "${OUT_DB2E}"
if (
  cd "${CASE_DELBIND}/work"
  env STAGE_DIR="${CASE_DELBIND}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/deltest" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${DB2A_CNT}" EXPECTED_DELETE_HASH="${DB2A_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_DB2E}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] regular->symlink swap should trigger SNAPSHOT_MISMATCH"
  exit 1
fi
[ "$(get_out "${OUT_DB2E}" error_code)" = "SNAPSHOT_MISMATCH" ]
[ -L "${CASE_DELBIND}/work/inbox/deltest/kind.md" ]

OUT_DB2B="${CASE_DELBIND}/out_db2b.txt"
: > "${OUT_DB2B}"
(
  cd "${CASE_DELBIND}/work"
  env STAGE_DIR="${CASE_DELBIND}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/deltest" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_DB2B}" bash "${DELIVER_SH}"
)
DB2B_TOK="$(get_out "${OUT_DB2B}" delete_snapshot_token)"
DB2B_CNT="$(printf '%s' "${DB2B_TOK}" | cut -d':' -f2)"
DB2B_HASH="$(printf '%s' "${DB2B_TOK}" | cut -d':' -f3)"

ln -sf "target_b.txt" "${CASE_DELBIND}/work/inbox/deltest/kind.md"
git -C "${CASE_DELBIND}/work" add -A inbox/deltest/kind.md
git -C "${CASE_DELBIND}/work" commit -q -m "retarget symlink"
git -C "${CASE_DELBIND}/work" push -q origin main

OUT_DB2F="${CASE_DELBIND}/out_db2f.txt"
: > "${OUT_DB2F}"
if (
  cd "${CASE_DELBIND}/work"
  env STAGE_DIR="${CASE_DELBIND}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/deltest" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${DB2B_CNT}" EXPECTED_DELETE_HASH="${DB2B_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_DB2F}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] symlink target change should trigger SNAPSHOT_MISMATCH"
  exit 1
fi
[ "$(get_out "${OUT_DB2F}" error_code)" = "SNAPSHOT_MISMATCH" ]
[ "$(readlink "${CASE_DELBIND}/work/inbox/deltest/kind.md")" = "target_b.txt" ]

# 14c. Filename containing newline fails closed with INVALID_INPUT in PREVIEW (redacted on public repo)
NL_NAME=$'bad\nname.md'
printf 'nl payload\n' > "${CASE_DELBIND}/work/inbox/deltest/${NL_NAME}"
git -C "${CASE_DELBIND}/work" add -A inbox/deltest
git -C "${CASE_DELBIND}/work" commit -q -m "add newline filename"
git -C "${CASE_DELBIND}/work" push -q origin main

OUT_DB3="${CASE_DELBIND}/out_db3.txt"
: > "${OUT_DB3}"
if NL_LOG="$(
  cd "${CASE_DELBIND}/work"
  env STAGE_DIR="${CASE_DELBIND}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/deltest" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW IS_PRIVATE_REPO=false DEBUG_LISTING=false \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_DB3}" bash "${DELIVER_SH}" 2>&1
)"; then
  echo "::error::[FAIL] newline filename should fail closed in PREVIEW"
  exit 1
fi
[ "$(get_out "${OUT_DB3}" error_code)" = "INVALID_INPUT" ]
if printf '%s' "${NL_LOG}" | grep -q 'name\.md'; then
  echo "::error::[FAIL] newline filename error leaked raw filename on public repo: ${NL_LOG}"
  exit 1
fi
[ -f "${CASE_DELBIND}/work/inbox/deltest/${NL_NAME}" ]
echo "[PASS] p1-01-deletion-snapshot-content-symlink-and-newline"

# --- 15. v1.2.0: dry_run zero-write (direct, pr, dirty check, mirror_delete token) & custom PR title/labels ---
CASE_DRY="$(setup_repo dryrun)"
printf 'dry file 1\n' > "${CASE_DRY}/stage/new_one.md"
printf 'dry file 2\n' > "${CASE_DRY}/stage/new_two.md"

# 15a. dry_run=true direct on nonexistent target_subdir never creates dir or modifies git
OUT_DRY1="${CASE_DRY}/out_dry1.txt"
SUM_DRY1="${CASE_DRY}/sum_dry1.md"
: > "${OUT_DRY1}"; : > "${SUM_DRY1}"
HEAD_BEFORE="$(git -C "${CASE_DRY}/work" rev-parse HEAD)"
CFG_BEFORE="$(sha256sum "${CASE_DRY}/work/.git/config" | awk '{print $1}')"
(
  cd "${CASE_DRY}/work"
  env STAGE_DIR="${CASE_DRY}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/dry_new" \
    PUSH_MODE=direct DRY_RUN=true IS_PRIVATE_REPO=false DEBUG_LISTING=false \
    STAGED_COUNT=2 STAGED_BYTES=22 GITHUB_OUTPUT="${OUT_DRY1}" GITHUB_STEP_SUMMARY="${SUM_DRY1}" \
    bash "${DELIVER_SH}"
)
[ ! -e "${CASE_DRY}/work/inbox/dry_new" ]
[ "$(git -C "${CASE_DRY}/work" rev-parse HEAD)" = "${HEAD_BEFORE}" ]
[ "$(sha256sum "${CASE_DRY}/work/.git/config" | awk '{print $1}')" = "${CFG_BEFORE}" ]
[ "$(get_out "${OUT_DRY1}" has_changes)" = "false" ]
[ "$(get_out "${OUT_DRY1}" pr_ready)" = "false" ]
grep -q 'Dry-Run Preview (Zero Write)' "${SUM_DRY1}"
grep -q '| Planned additions | 2 |' "${SUM_DRY1}"
grep -q 'Privacy guard: Filenames are redacted' "${SUM_DRY1}"
if grep -q 'new_one.md' "${SUM_DRY1}"; then
  echo "::error::[FAIL] dry_run summary leaked filename on public repo"
  exit 1
fi

# 15b. dry_run=true pr mode leaves existing target and remote branches untouched
printf 'modified keep\n' > "${CASE_DRY}/stage/keep.md"
OUT_DRY2="${CASE_DRY}/out_dry2.txt"
: > "${OUT_DRY2}"
(
  cd "${CASE_DRY}/work"
  env STAGE_DIR="${CASE_DRY}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr DRY_RUN=true STAGED_COUNT=3 STAGED_BYTES=36 \
    GITHUB_OUTPUT="${OUT_DRY2}" bash "${DELIVER_SH}"
)
[ "$(get_out "${OUT_DRY2}" has_changes)" = "false" ]
[ "$(get_out "${OUT_DRY2}" pr_ready)" = "false" ]
grep -qx 'keep' "${CASE_DRY}/work/inbox/gdrive/keep.md"
if git --git-dir="${CASE_DRY}/remote.git" show-ref --verify --quiet refs/heads/sync/gdrive; then
  echo "::error::[FAIL] dry_run pr mode unexpectedly pushed sync/gdrive branch"
  exit 1
fi

# 15c. dry_run=true still rejects dirty target dir with DIRTY_WORKTREE
printf 'dirty\n' > "${CASE_DRY}/work/inbox/gdrive/dirty.md"
OUT_DRY3="${CASE_DRY}/out_dry3.txt"
: > "${OUT_DRY3}"
if (
  cd "${CASE_DRY}/work"
  env STAGE_DIR="${CASE_DRY}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct DRY_RUN=true STAGED_COUNT=3 STAGED_BYTES=36 \
    GITHUB_OUTPUT="${OUT_DRY3}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] dry_run should still reject dirty target dir"
  exit 1
fi
[ "$(get_out "${OUT_DRY3}" error_code)" = "DIRTY_WORKTREE" ]
rm -f "${CASE_DRY}/work/inbox/gdrive/dirty.md"

# 15d. dry_run=true + mirror_delete=true emits real 64-hex token and deletes zero files
rm -f "${CASE_DRY}/stage/new_one.md" "${CASE_DRY}/stage/new_two.md"
printf 'keep\n' > "${CASE_DRY}/stage/keep.md"
OUT_DRY4="${CASE_DRY}/out_dry4.txt"
: > "${OUT_DRY4}"
(
  cd "${CASE_DRY}/work"
  env STAGE_DIR="${CASE_DRY}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW DRY_RUN=true \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_DRY4}" bash "${DELIVER_SH}"
)
[ "$(get_out "${OUT_DRY4}" planned_deletions)" = "3" ]
DRY_TOK="$(get_out "${OUT_DRY4}" delete_snapshot_token)"
if [[ ! "${DRY_TOK}" =~ ^DELETE:3:[0-9a-f]{64}$ ]]; then
  echo "::error::[FAIL] dry_run mirror_delete emitted unexpected token: ${DRY_TOK}"
  exit 1
fi
[ -f "${CASE_DRY}/work/inbox/gdrive/a.md" ] && [ -f "${CASE_DRY}/work/inbox/gdrive/测试删除.md" ]
echo "[PASS] dry-run-zero-write-direct-pr-dirty-and-mirror-token"

# 15e. Custom pr_title & pr_labels (missing label warns without failing PR delivery)
FAKE_LBL_BIN="${CASE_DRY}/lbl_bin"
LBL_LOG="${CASE_DRY}/lbl_gh.log"
mkdir -p "${FAKE_LBL_BIN}"
: > "${LBL_LOG}"
cat > "${FAKE_LBL_BIN}/gh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >> "${LBL_LOG}"
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "list" ]; then
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "create" ]; then
  echo "https://github.com/example/repo/pull/105"
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "edit" ]; then
  if printf '%s' "\$*" | grep -q 'missing-lbl'; then
    echo "'missing-lbl' not found" >&2
    exit 1
  fi
  exit 0
fi
exit 1
EOF
chmod +x "${FAKE_LBL_BIN}/gh"

OUT_LBL="${CASE_DRY}/out_lbl.txt"
SUM_LBL="${CASE_DRY}/sum_lbl.md"
: > "${OUT_LBL}"
: > "${SUM_LBL}"
LBL_OUT="$(
  cd "${CASE_DRY}/work"
  env PATH="${FAKE_LBL_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="sync/gdrive" PR_BASE="main" PR_COMMIT="abc1234" \
    CUSTOM_PR_TITLE="chore(sync): custom Drive update" \
    PR_LABELS='["sync","missing-lbl"]' \
    CLEAN_SUBDIR="inbox/gdrive" GITHUB_OUTPUT="${OUT_LBL}" GITHUB_STEP_SUMMARY="${SUM_LBL}" \
    bash "${DELIVER_SH}" --open-pr 2>&1
)"
[ "$(get_out "${OUT_LBL}" pr_url)" = "https://github.com/example/repo/pull/105" ]
grep -q '| PR labels | 1 applied, 1 failed |' "${SUM_LBL}"
grep -q -- '--title=chore(sync): custom Drive update' "${LBL_LOG}"
grep -q -- '--add-label=sync' "${LBL_LOG}"
grep -q -- '--add-label=missing-lbl' "${LBL_LOG}"
if ! printf '%s' "${LBL_OUT}" | grep -q "::warning::Failed to apply label 'missing-lbl'"; then
  echo "::error::[FAIL] missing label did not emit ::warning:: ${LBL_OUT}"
  exit 1
fi
echo "[PASS] pr-custom-title-and-nonfatal-missing-labels"

# --- 16. Red-team regressions: F-06 spoofed STAGED_COUNT, F-07 --checksum, F-08 nested .github, F-05 HEAD/mode binding, F-20 unchanged PR labels ---
CASE_RT="$(setup_repo redteam)"

# 16a. F-06: empty stage with spoofed STAGED_COUNT=1 + mirror_delete=true fails closed
OUT_RT1="${CASE_RT}/out_rt1.txt"
: > "${OUT_RT1}"
if (
  cd "${CASE_RT}/work"
  env STAGE_DIR="${CASE_RT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 \
    GITHUB_OUTPUT="${OUT_RT1}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] F-06 empty stage with spoofed STAGED_COUNT=1 should fail"
  exit 1
fi
[ "$(get_out "${OUT_RT1}" error_code)" = "INVALID_INPUT" ]
[ -f "${CASE_RT}/work/inbox/gdrive/keep.md" ]

# 16b. F-07: same-size + same-mtime content change MUST be detected and synced (--checksum)
cp -r "${CASE_RT}/work/inbox/gdrive/." "${CASE_RT}/stage/"
printf 'aaaa\n' > "${CASE_RT}/work/inbox/gdrive/keep.md"
git -C "${CASE_RT}/work" add inbox/gdrive/keep.md
git -C "${CASE_RT}/work" commit -q -m "set keep.md to aaaa"
git -C "${CASE_RT}/work" push -q origin main
printf 'bbbb\n' > "${CASE_RT}/stage/keep.md"
touch -r "${CASE_RT}/work/inbox/gdrive/keep.md" "${CASE_RT}/stage/keep.md"
OUT_RT2="${CASE_RT}/out_rt2.txt"
: > "${OUT_RT2}"
(
  cd "${CASE_RT}/work"
  env STAGE_DIR="${CASE_RT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=4 STAGED_BYTES=25 \
    GITHUB_OUTPUT="${OUT_RT2}" bash "${DELIVER_SH}"
)
[ "$(get_out "${OUT_RT2}" has_changes)" = "true" ]
grep -qx 'bbbb' "${CASE_RT}/work/inbox/gdrive/keep.md"

# 16c. F-05: advancing HEAD (even empty commit) AND changing executable bit invalidate snapshot token
rm -f "${CASE_RT}/stage/a.md" "${CASE_RT}/stage/b.md" "${CASE_RT}/stage/测试删除.md"
OUT_RT3P="${CASE_RT}/out_rt3p.txt"
: > "${OUT_RT3P}"
(
  cd "${CASE_RT}/work"
  env STAGE_DIR="${CASE_RT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_RT3P}" bash "${DELIVER_SH}"
)
RT3_TOK="$(get_out "${OUT_RT3P}" delete_snapshot_token)"
RT3_CNT="$(printf '%s' "${RT3_TOK}" | cut -d':' -f2)"
RT3_HASH="$(printf '%s' "${RT3_TOK}" | cut -d':' -f3)"

git -C "${CASE_RT}/work" commit --allow-empty -q -m "advance HEAD"
git -C "${CASE_RT}/work" push -q origin main
OUT_RT3E="${CASE_RT}/out_rt3e.txt"
: > "${OUT_RT3E}"
if (
  cd "${CASE_RT}/work"
  env STAGE_DIR="${CASE_RT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${RT3_CNT}" EXPECTED_DELETE_HASH="${RT3_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_RT3E}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] F-05 advancing HEAD should invalidate snapshot token"
  exit 1
fi
[ "$(get_out "${OUT_RT3E}" error_code)" = "SNAPSHOT_MISMATCH" ]
[ -f "${CASE_RT}/work/inbox/gdrive/a.md" ]

OUT_RT4P="${CASE_RT}/out_rt4p.txt"
: > "${OUT_RT4P}"
(
  cd "${CASE_RT}/work"
  env STAGE_DIR="${CASE_RT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_RT4P}" bash "${DELIVER_SH}"
)
RT4_TOK="$(get_out "${OUT_RT4P}" delete_snapshot_token)"
RT4_CNT="$(printf '%s' "${RT4_TOK}" | cut -d':' -f2)"
RT4_HASH="$(printf '%s' "${RT4_TOK}" | cut -d':' -f3)"

chmod +x "${CASE_RT}/stage/keep.md"
OUT_RT4E="${CASE_RT}/out_rt4e.txt"
: > "${OUT_RT4E}"
if (
  cd "${CASE_RT}/work"
  env STAGE_DIR="${CASE_RT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${RT4_CNT}" EXPECTED_DELETE_HASH="${RT4_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_RT4E}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] F-05 staged file mode change should invalidate snapshot token"
  exit 1
fi
[ "$(get_out "${OUT_RT4E}" error_code)" = "SNAPSHOT_MISMATCH" ]
[ -f "${CASE_RT}/work/inbox/gdrive/a.md" ]
chmod -x "${CASE_RT}/stage/keep.md"

# 16d. M-09: independent defense in deliver.sh rejects nested .github in STAGE_DIR
mkdir -p "${CASE_RT}/stage/docs/.github"
printf 'nested file\n' > "${CASE_RT}/stage/docs/.github/note.md"
OUT_RT5="${CASE_RT}/out_rt5.txt"
: > "${OUT_RT5}"
if (
  cd "${CASE_RT}/work"
  env STAGE_DIR="${CASE_RT}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=2 STAGED_BYTES=17 \
    GITHUB_OUTPUT="${OUT_RT5}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] M-09 nested .github in STAGE_DIR should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_RT5}" error_code)" = "PROTECTED_PATH_BLOCKED" ]
rm -rf "${CASE_RT}/stage/docs"

# 16e. F-20: PR_TREE_UNCHANGED=true still applies PR_LABELS idempotently on existing open PR
UNCH_BIN="${CASE_RT}/unch_bin"
UNCH_LOG="${CASE_RT}/unch_gh.log"
mkdir -p "${UNCH_BIN}"
: > "${UNCH_LOG}"
cat > "${UNCH_BIN}/gh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >> "${UNCH_LOG}"
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "list" ]; then
  echo "https://github.com/example/repo/pull/202"
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "edit" ]; then
  exit 0
fi
exit 1
EOF
chmod +x "${UNCH_BIN}/gh"
OUT_RT6="${CASE_RT}/out_rt6.txt"
: > "${OUT_RT6}"
(
  cd "${CASE_RT}/work"
  env PATH="${UNCH_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="sync/gdrive" PR_BASE="main" PR_COMMIT="abc1234" \
    PR_TREE_UNCHANGED="true" PR_LABELS='["sync","keep"]' \
    CLEAN_SUBDIR="inbox/gdrive" GITHUB_OUTPUT="${OUT_RT6}" \
    bash "${DELIVER_SH}" --open-pr
)
[ "$(get_out "${OUT_RT6}" pr_url)" = "https://github.com/example/repo/pull/202" ]
grep -q -- '--add-label=sync' "${UNCH_LOG}"
grep -q -- '--add-label=keep' "${UNCH_LOG}"
echo "[PASS] f05-f06-f07-f08-f20-redteam-regressions"

# --- 17. M-01: target_subdir traversing a symlink alias (alias -> docs) fails closed ---
CASE_M01="$(setup_repo m01_sym)"
mkdir -p "${CASE_M01}/work/docs"
printf 'original\n' > "${CASE_M01}/work/docs/important.md"
git -C "${CASE_M01}/work" add docs/important.md
git -C "${CASE_M01}/work" commit -q -m "add docs"
git -C "${CASE_M01}/work" push -q origin main
printf 'uncommitted change\n' > "${CASE_M01}/work/docs/important.md"
ln -s "docs" "${CASE_M01}/work/alias"
printf 'overwrite\n' > "${CASE_M01}/stage/important.md"
OUT_M01="${CASE_M01}/out_m01.txt"
: > "${OUT_M01}"
if (
  cd "${CASE_M01}/work"
  env STAGE_DIR="${CASE_M01}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="alias" \
    PUSH_MODE=direct STAGED_COUNT=1 STAGED_BYTES=10 \
    GITHUB_OUTPUT="${OUT_M01}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] M-01 symlink alias target_subdir should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_M01}" error_code)" = "PROTECTED_PATH_BLOCKED" ]
grep -qx 'uncommitted change' "${CASE_M01}/work/docs/important.md"
echo "[PASS] m01-symlink-alias-target-subdir-blocked"

# --- 18. M-02: ignored untracked file collision blocked in both non-mirror and mirror modes ---
CASE_M02="$(setup_repo m02_ign)"
printf '*.local\n' > "${CASE_M02}/work/.gitignore"
git -C "${CASE_M02}/work" add .gitignore
git -C "${CASE_M02}/work" commit -q -m "ignore *.local"
git -C "${CASE_M02}/work" push -q origin main
printf 'precious local\n' > "${CASE_M02}/work/inbox/gdrive/notes.local"
printf 'incoming drive\n' > "${CASE_M02}/stage/notes.local"

OUT_M02A="${CASE_M02}/out_m02a.txt"
: > "${OUT_M02A}"
if (
  cd "${CASE_M02}/work"
  env STAGE_DIR="${CASE_M02}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=1 STAGED_BYTES=15 \
    GITHUB_OUTPUT="${OUT_M02A}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] M-02 non-mirror ignored untracked collision should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_M02A}" error_code)" = "DIRTY_WORKTREE" ]
grep -qx 'precious local' "${CASE_M02}/work/inbox/gdrive/notes.local"

rm -f "${CASE_M02}/stage/notes.local"
printf 'keep\n' > "${CASE_M02}/stage/keep.md"
OUT_M02B="${CASE_M02}/out_m02b.txt"
: > "${OUT_M02B}"
if (
  cd "${CASE_M02}/work"
  env STAGE_DIR="${CASE_M02}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_M02B}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] M-02 mirror mode ignored untracked deletion should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_M02B}" error_code)" = "DIRTY_WORKTREE" ]
grep -qx 'precious local' "${CASE_M02}/work/inbox/gdrive/notes.local"
echo "[PASS] m02-ignored-untracked-collision-blocked"

# --- 19. M-03: mirror_delete=true blocks deleting permanent protected paths with zero token ---
CASE_M03="$(setup_repo m03_prot)"
mkdir -p "${CASE_M03}/work/inbox/gdrive/.vscode"
printf '*.tmp\n' > "${CASE_M03}/work/inbox/gdrive/.gitignore"
printf '* text=auto\n' > "${CASE_M03}/work/inbox/gdrive/.gitattributes"
printf '{}\n' > "${CASE_M03}/work/inbox/gdrive/.vscode/settings.json"
git -C "${CASE_M03}/work" add -A inbox/gdrive
git -C "${CASE_M03}/work" commit -q -m "add protected files in target subdir"
git -C "${CASE_M03}/work" push -q origin main
printf 'keep\n' > "${CASE_M03}/stage/keep.md"
OUT_M03="${CASE_M03}/out_m03.txt"
: > "${OUT_M03}"
if (
  cd "${CASE_M03}/work"
  env STAGE_DIR="${CASE_M03}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW STAGED_COUNT=1 STAGED_BYTES=5 \
    GITHUB_OUTPUT="${OUT_M03}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] M-03 mirror_delete PREVIEW must block permanent protected paths"
  exit 1
fi
[ "$(get_out "${OUT_M03}" error_code)" = "PROTECTED_PATH_BLOCKED" ]
[ -z "$(get_out "${OUT_M03}" delete_snapshot_token)" ]
[ -f "${CASE_M03}/work/inbox/gdrive/.gitignore" ]
[ -f "${CASE_M03}/work/inbox/gdrive/.gitattributes" ]
[ -f "${CASE_M03}/work/inbox/gdrive/.vscode/settings.json" ]
echo "[PASS] m03-mirror-delete-protects-permanent-paths"

# --- 20. M-09: FIFO inside STAGE_DIR fails closed immediately without hanging ---
CASE_M09="$(setup_repo m09_fifo)"
if command -v mkfifo >/dev/null 2>&1; then
  mkfifo "${CASE_M09}/stage/pipe_trap"
  OUT_M09="${CASE_M09}/out_m09.txt"
  : > "${OUT_M09}"
  if (
    cd "${CASE_M09}/work"
    env STAGE_DIR="${CASE_M09}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
      PUSH_MODE=direct STAGED_COUNT=0 STAGED_BYTES=0 \
      GITHUB_OUTPUT="${OUT_M09}" bash "${DELIVER_SH}"
  ) >/dev/null 2>&1; then
    echo "::error::[FAIL] M-09 FIFO in STAGE_DIR should fail closed"
    exit 1
  fi
  [ "$(get_out "${OUT_M09}" error_code)" = "INVALID_INPUT" ]
  echo "[PASS] m09-fifo-in-stage-dir-fails-closed"
else
  echo "[SKIP] m09-fifo-in-stage-dir-fails-closed (mkfifo unavailable)"
fi

# --- 21. M-14: PR title sync on unchanged tree, [bot] label, ls-remote failure, invalid UTF-8 filename ---
CASE_M14="$(setup_repo m14_cli)"
M14_BIN="${CASE_M14}/bin"
M14_LOG="${CASE_M14}/gh.log"
mkdir -p "${M14_BIN}"
: > "${M14_LOG}"
cat > "${M14_BIN}/gh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >> "${M14_LOG}"
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "list" ]; then
  echo "https://github.com/example/repo/pull/303"
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "view" ]; then
  echo "Old PR Title"
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "edit" ]; then
  exit 0
fi
exit 1
EOF
chmod +x "${M14_BIN}/gh"
OUT_M14A="${CASE_M14}/out_m14a.txt"
: > "${OUT_M14A}"
(
  cd "${CASE_M14}/work"
  env PATH="${M14_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="sync/gdrive" PR_BASE="main" PR_COMMIT="abc1234" \
    PR_TREE_UNCHANGED="true" CUSTOM_PR_TITLE="New Custom Title" \
    PR_LABELS='[bot],sync' CLEAN_SUBDIR="inbox/gdrive" \
    GITHUB_OUTPUT="${OUT_M14A}" bash "${DELIVER_SH}" --open-pr
)
[ "$(get_out "${OUT_M14A}" pr_url)" = "https://github.com/example/repo/pull/303" ]
grep -q '^pr view ' "${M14_LOG}"
grep -q -- '--title=New Custom Title' "${M14_LOG}"
grep -q -- '--add-label=\[bot\]' "${M14_LOG}"
grep -q -- '--add-label=sync' "${M14_LOG}"

# ls-remote failure fails closed with PUSH_PERMANENT_ERROR (never swallowed as "missing branch")
LSR_BIN="${CASE_M14}/lsr_bin"
mkdir -p "${LSR_BIN}"
cat > "${LSR_BIN}/git" <<EOF
#!/usr/bin/env bash
set -euo pipefail
args=("\$@")
i=0
while [ "\${i}" -lt "\${#args[@]}" ]; do
  case "\${args[\$i]}" in
    -c) i=\$((i + 2)) ;;
    --literal-pathspecs) i=\$((i + 1)) ;;
    *) break ;;
  esac
done
if [ "\${args[\$i]:-}" = "ls-remote" ]; then
  echo "fatal: simulated network error" >&2
  exit 128
fi
exec "${REAL_GIT}" "\$@"
EOF
chmod +x "${LSR_BIN}/git"
cp -r "${CASE_M14}/work/inbox/gdrive/." "${CASE_M14}/stage/"
printf 'pr change\n' > "${CASE_M14}/stage/pr_change.md"
OUT_M14B="${CASE_M14}/out_m14b.txt"
: > "${OUT_M14B}"
if (
  cd "${CASE_M14}/work"
  env PATH="${LSR_BIN}:${PATH}" STAGE_DIR="${CASE_M14}/stage" IS_ROOT_TARGET=false \
    CLEAN_SUBDIR="inbox/gdrive" PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=36 \
    GITHUB_OUTPUT="${OUT_M14B}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] M-14 ls-remote failure should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_M14B}" error_code)" = "PUSH_PERMANENT_ERROR" ]

# Invalid UTF-8 byte filename handled cleanly by bytes-safe PYIGNORE
git -C "${CASE_M14}/work" checkout -q main
printf '*.ign\n' > "${CASE_M14}/work/.gitignore"
git -C "${CASE_M14}/work" add .gitignore
git -C "${CASE_M14}/work" commit -q -m "add gitignore for utf8 test"
git -C "${CASE_M14}/work" push -q origin main
python3 - "${CASE_M14}/stage" << 'PYBADUTF8'
import os, sys
p = os.path.join(sys.argv[1].encode("utf-8"), b"bad_\xff_name.ign")
with open(p, "wb") as fh:
    fh.write(b"ignored bytes\n")
PYBADUTF8
OUT_M14C="${CASE_M14}/out_m14c.txt"
: > "${OUT_M14C}"
(
  cd "${CASE_M14}/work"
  env STAGE_DIR="${CASE_M14}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=6 STAGED_BYTES=50 \
    GITHUB_OUTPUT="${OUT_M14C}" bash "${DELIVER_SH}"
) >/dev/null 2>&1
[ "$(get_out "${OUT_M14C}" ignored_count)" = "1" ]
echo "[PASS] m14-pr-title-bot-label-ls-remote-and-bytes-safe-pyignore"

# --- 22. Task #21: snapshot binds push_mode & pr_branch, PR label summary counts, trailing-dot/space .github variant ---
CASE_T21="$(setup_repo task21)"
printf 'keep\n' > "${CASE_T21}/stage/keep.md"

# 22a. F-05: PR PREVIEW token replayed under direct OR different pr_branch fails SNAPSHOT_MISMATCH
OUT_T21P="${CASE_T21}/out_p.txt"
: > "${OUT_T21P}"
(
  cd "${CASE_T21}/work"
  env STAGE_DIR="${CASE_T21}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr PR_BRANCH="sync/branch-a" MIRROR_DELETE=true MIRROR_DELETE_MODE=PREVIEW \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_T21P}" bash "${DELIVER_SH}"
)
T21_TOK="$(get_out "${OUT_T21P}" delete_snapshot_token)"
T21_CNT="$(printf '%s' "${T21_TOK}" | cut -d':' -f2)"
T21_HASH="$(printf '%s' "${T21_TOK}" | cut -d':' -f3)"

OUT_T21D="${CASE_T21}/out_d.txt"
: > "${OUT_T21D}"
if (
  cd "${CASE_T21}/work"
  env STAGE_DIR="${CASE_T21}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${T21_CNT}" EXPECTED_DELETE_HASH="${T21_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_T21D}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] F-05 PR snapshot token must not replay under direct mode"
  exit 1
fi
[ "$(get_out "${OUT_T21D}" error_code)" = "SNAPSHOT_MISMATCH" ]

OUT_T21B="${CASE_T21}/out_b.txt"
: > "${OUT_T21B}"
if (
  cd "${CASE_T21}/work"
  env STAGE_DIR="${CASE_T21}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr PR_BRANCH="sync/branch-b" MIRROR_DELETE=true MIRROR_DELETE_MODE=EXECUTE \
    EXPECTED_DELETE_COUNT="${T21_CNT}" EXPECTED_DELETE_HASH="${T21_HASH}" \
    STAGED_COUNT=1 STAGED_BYTES=5 GITHUB_OUTPUT="${OUT_T21B}" bash "${DELIVER_SH}"
) >/dev/null 2>&1; then
  echo "::error::[FAIL] F-05 PR snapshot token must not replay under different pr_branch"
  exit 1
fi
[ "$(get_out "${OUT_T21B}" error_code)" = "SNAPSHOT_MISMATCH" ]
[ -f "${CASE_T21}/work/inbox/gdrive/a.md" ]

# 22b. F-20: PR label partial failure summary counts visible in logs and Step Summary
T21_BIN="${CASE_T21}/bin"
mkdir -p "${T21_BIN}"
cat > "${T21_BIN}/gh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "list" ]; then
  echo "https://github.com/example/repo/pull/404"
  exit 0
fi
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "edit" ]; then
  if printf '%s' "$*" | grep -q 'missing'; then
    echo "label missing" >&2
    exit 1
  fi
  exit 0
fi
exit 1
EOF
chmod +x "${T21_BIN}/gh"
OUT_T21L="${CASE_T21}/out_l.txt"
SUM_T21L="${CASE_T21}/sum_l.md"
: > "${OUT_T21L}"; : > "${SUM_T21L}"
T21_LBL_LOG="$(
  cd "${CASE_T21}/work"
  env PATH="${T21_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    PR_HEAD="sync/branch-a" PR_BASE="main" PR_COMMIT="abc1234" \
    PR_TREE_UNCHANGED="true" PR_LABELS='["sync","missing"]' \
    CLEAN_SUBDIR="inbox/gdrive" GITHUB_OUTPUT="${OUT_T21L}" GITHUB_STEP_SUMMARY="${SUM_T21L}" \
    bash "${DELIVER_SH}" --open-pr 2>&1
)"
printf '%s' "${T21_LBL_LOG}" | grep -q 'PR labels summary: applied=1 failed=1'
grep -q '| PR labels | 1 applied, 1 failed |' "${SUM_T21L}"

# 22c. F-08: trailing dot/space .github variants rejected in STAGE_DIR
for bad_dir in ".github." ".github "; do
  STAGE_BAD="${CASE_T21}/stage_bad_${#bad_dir}"
  mkdir -p "${STAGE_BAD}/${bad_dir}"
  printf 'x\n' > "${STAGE_BAD}/${bad_dir}/evil.yml"
  OUT_T21G="${CASE_T21}/out_g_${#bad_dir}.txt"
  : > "${OUT_T21G}"
  if (
    cd "${CASE_T21}/work"
    env STAGE_DIR="${STAGE_BAD}" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
      PUSH_MODE=direct STAGED_COUNT=1 STAGED_BYTES=2 \
      GITHUB_OUTPUT="${OUT_T21G}" bash "${DELIVER_SH}"
  ) >/dev/null 2>&1; then
    echo "::error::[FAIL] F-08 trailing variant '${bad_dir}' in STAGE_DIR should fail closed"
    exit 1
  fi
  [ "$(get_out "${OUT_T21G}" error_code)" = "PROTECTED_PATH_BLOCKED" ]
done
echo "[PASS] task21-f05-f08-f20-regressions"

# --- 23. PR branch ownership check before --force-with-lease ---
CASE_OWN="$(setup_repo pr_owner)"
OWN_CLONE="${CASE_OWN}/other"
git clone "${CASE_OWN}/remote.git" "${OWN_CLONE}" >/dev/null 2>&1
cp -r "${CASE_OWN}/work/inbox/gdrive/." "${CASE_OWN}/stage/"
printf 'incoming v2\n' > "${CASE_OWN}/stage/new_sync.md"

# 23a. Human reviewer commit on PR branch -> BRANCH_SAFETY_ERROR, remote commit preserved
git -C "${OWN_CLONE}" checkout -q -b sync/gdrive
git -C "${OWN_CLONE}" config user.name "human-reviewer"
git -C "${OWN_CLONE}" config user.email "human@example.com"
printf 'human note\n' > "${OWN_CLONE}/human_note.md"
git -C "${OWN_CLONE}" add human_note.md
git -C "${OWN_CLONE}" commit -q -m "reviewer tweak"
git -C "${OWN_CLONE}" push -q origin sync/gdrive
HUMAN_SHA="$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)"

OUT_OWN1="${CASE_OWN}/out_own1.txt"
: > "${OUT_OWN1}"
if ! OWN1_LOG="$(
  cd "${CASE_OWN}/work"
  env STAGE_DIR="${CASE_OWN}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_OWN1}" bash "${DELIVER_SH}" 2>&1
)"; then
  printf '%s' "${OWN1_LOG}" | grep -q 'not owned by this sync Action'
else
  echo "::error::[FAIL] PR overwrite of human commit should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_OWN1}" error_code)" = "BRANCH_SAFETY_ERROR" ]
[ "$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)" = "${HUMAN_SHA}" ]
git --git-dir="${CASE_OWN}/remote.git" show sync/gdrive:human_note.md | grep -qx 'human note'

# 23b. Bot commit missing GDrive-Sync: true trailer -> BRANCH_SAFETY_ERROR, remote commit preserved
git -C "${CASE_OWN}/work" checkout -q main
git -C "${OWN_CLONE}" config user.name "github-actions[bot]"
git -C "${OWN_CLONE}" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
printf 'autofix\n' > "${OWN_CLONE}/autofix.md"
git -C "${OWN_CLONE}" add autofix.md
git -C "${OWN_CLONE}" commit -q -m "style: automated lint fix"
git -C "${OWN_CLONE}" push -q origin sync/gdrive
BOT_NOTRAILER_SHA="$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)"

OUT_OWN2="${CASE_OWN}/out_own2.txt"
: > "${OUT_OWN2}"
if ! OWN2_LOG="$(
  cd "${CASE_OWN}/work"
  env STAGE_DIR="${CASE_OWN}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_OWN2}" bash "${DELIVER_SH}" 2>&1
)"; then
  printf '%s' "${OWN2_LOG}" | grep -q 'not owned by this sync Action'
else
  echo "::error::[FAIL] PR overwrite of bot commit without GDrive-Sync trailer should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_OWN2}" error_code)" = "BRANCH_SAFETY_ERROR" ]
[ "$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)" = "${BOT_NOTRAILER_SHA}" ]

# 23c. Human commit spoofing GDrive-Sync: true trailer -> BRANCH_SAFETY_ERROR
git -C "${CASE_OWN}/work" checkout -q main
git -C "${OWN_CLONE}" config user.name "spoof-human"
git -C "${OWN_CLONE}" config user.email "spoof@example.com"
printf 'spoof\n' > "${OWN_CLONE}/spoof.md"
git -C "${OWN_CLONE}" add spoof.md
git -C "${OWN_CLONE}" commit -q -m "fake sync" -m "GDrive-Sync: true"
git -C "${OWN_CLONE}" push -q origin sync/gdrive
SPOOF_SHA="$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)"

OUT_OWN3="${CASE_OWN}/out_own3.txt"
: > "${OUT_OWN3}"
if ! OWN3_LOG="$(
  cd "${CASE_OWN}/work"
  env STAGE_DIR="${CASE_OWN}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_OWN3}" bash "${DELIVER_SH}" 2>&1
)"; then
  printf '%s' "${OWN3_LOG}" | grep -q 'not owned by this sync Action'
else
  echo "::error::[FAIL] PR overwrite of human commit spoofing trailer should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_OWN3}" error_code)" = "BRANCH_SAFETY_ERROR" ]
[ "$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)" = "${SPOOF_SHA}" ]

# 23e. Wrong author email with right name + trailer -> BRANCH_SAFETY_ERROR
git -C "${CASE_OWN}/work" checkout -q main
git -C "${OWN_CLONE}" config user.name "github-actions[bot]"
git -C "${OWN_CLONE}" config user.email "evil@example.com"
printf 'wrong email\n' > "${OWN_CLONE}/wrong_email.md"
git -C "${OWN_CLONE}" add wrong_email.md
git -C "${OWN_CLONE}" commit -q -m "fake email sync" -m "GDrive-Sync: true"
git -C "${OWN_CLONE}" push -q origin sync/gdrive
WRONG_EMAIL_SHA="$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)"

OUT_OWN3E="${CASE_OWN}/out_own3e.txt"
: > "${OUT_OWN3E}"
if ! OWN3E_LOG="$(
  cd "${CASE_OWN}/work"
  env STAGE_DIR="${CASE_OWN}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_OWN3E}" bash "${DELIVER_SH}" 2>&1
)"; then
  printf '%s' "${OWN3E_LOG}" | grep -q 'not owned by this sync Action'
else
  echo "::error::[FAIL] PR overwrite of wrong-email commit should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_OWN3E}" error_code)" = "BRANCH_SAFETY_ERROR" ]
[ "$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)" = "${WRONG_EMAIL_SHA}" ]

# 23f. Right author name/email + trailer but wrong committer -> BRANCH_SAFETY_ERROR
git -C "${CASE_OWN}/work" checkout -q main
git -C "${OWN_CLONE}" config user.name "github-actions[bot]"
git -C "${OWN_CLONE}" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
printf 'wrong committer\n' > "${OWN_CLONE}/wrong_committer.md"
git -C "${OWN_CLONE}" add wrong_committer.md
GIT_COMMITTER_NAME="other-bot" GIT_COMMITTER_EMAIL="other@example.com" \
  git -C "${OWN_CLONE}" commit -q -m "wrong committer sync" -m "GDrive-Sync: true"
git -C "${OWN_CLONE}" push -q origin sync/gdrive
WRONG_COMM_SHA="$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)"

OUT_OWN3F="${CASE_OWN}/out_own3f.txt"
: > "${OUT_OWN3F}"
if ! OWN3F_LOG="$(
  cd "${CASE_OWN}/work"
  env STAGE_DIR="${CASE_OWN}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_OWN3F}" bash "${DELIVER_SH}" 2>&1
)"; then
  printf '%s' "${OWN3F_LOG}" | grep -q 'not owned by this sync Action'
else
  echo "::error::[FAIL] PR overwrite of wrong-committer commit should fail closed"
  exit 1
fi
[ "$(get_out "${OUT_OWN3F}" error_code)" = "BRANCH_SAFETY_ERROR" ]
[ "$(git --git-dir="${CASE_OWN}/remote.git" rev-parse sync/gdrive)" = "${WRONG_COMM_SHA}" ]

# 23d. Valid prior sync commit (github-actions[bot] + GDrive-Sync: true) -> updates cleanly
git -C "${CASE_OWN}/work" checkout -q main
git -C "${OWN_CLONE}" config user.name "github-actions[bot]"
git -C "${OWN_CLONE}" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
printf 'old sync\n' > "${OWN_CLONE}/old_sync.md"
git -C "${OWN_CLONE}" add old_sync.md
git -C "${OWN_CLONE}" commit -q -m "chore(sync): prior sync" -m "GDrive-Sync: true"
git -C "${OWN_CLONE}" push -q origin sync/gdrive

OUT_OWN4="${CASE_OWN}/out_own4.txt"
: > "${OUT_OWN4}"
(
  cd "${CASE_OWN}/work"
  env STAGE_DIR="${CASE_OWN}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_OWN4}" bash "${DELIVER_SH}"
)
[ "$(get_out "${OUT_OWN4}" has_changes)" = "true" ]
git --git-dir="${CASE_OWN}/remote.git" show sync/gdrive:inbox/gdrive/new_sync.md | grep -qx 'incoming v2'
git --git-dir="${CASE_OWN}/remote.git" show -s --format='%B' sync/gdrive | grep -qx 'GDrive-Sync: true'
echo "[PASS] pr-branch-ownership-check-blocks-foreign-commits"

# --- 24. Task #34: core.hooksPath=/dev/null isolation + GDRIVE_* unset + .gdrive-sync-ignore protected ---
CASE_HOOK="$(setup_repo hook_iso)"
cat > "${CASE_HOOK}/work/.git/hooks/pre-commit" <<'EOF'
#!/usr/bin/env bash
echo "PRE_COMMIT_HOOK_EXECUTED" >&2
exit 1
EOF
cat > "${CASE_HOOK}/work/.git/hooks/pre-push" <<'EOF'
#!/usr/bin/env bash
echo "PRE_PUSH_HOOK_EXECUTED" >&2
exit 1
EOF
chmod +x "${CASE_HOOK}/work/.git/hooks/pre-commit" "${CASE_HOOK}/work/.git/hooks/pre-push"

REAL_RSYNC="$(command -v rsync)"
HOOK_BIN="${CASE_HOOK}/bin"
mkdir -p "${HOOK_BIN}"
cat > "${HOOK_BIN}/rsync" <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ -n "\${GDRIVE_SA_JSON:-}" ] || [ -n "\${GDRIVE_ACCESS_TOKEN:-}" ]; then
  echo "GDRIVE_CRED_LEAKED_TO_RSYNC" >&2
  exit 99
fi
if [ -n "\${RSYNC_ARGS_DUMP:-}" ]; then
  printf '%s\n' "\$*" >> "\${RSYNC_ARGS_DUMP}"
fi
exec "${REAL_RSYNC}" "\$@"
EOF
chmod +x "${HOOK_BIN}/rsync"

cp -r "${CASE_HOOK}/work/inbox/gdrive/." "${CASE_HOOK}/stage/"
printf 'hook safe\n' > "${CASE_HOOK}/stage/hook_safe.md"
OUT_HOOK="${CASE_HOOK}/out_hook.txt"
RSYNC_LOG="${CASE_HOOK}/rsync_args.log"
: > "${OUT_HOOK}"
: > "${RSYNC_LOG}"
HOOK_LOG="$(
  cd "${CASE_HOOK}/work"
  env PATH="${HOOK_BIN}:${PATH}" \
    RSYNC_ARGS_DUMP="${RSYNC_LOG}" \
    GDRIVE_SA_JSON="synthetic-leaked-sa" GDRIVE_ACCESS_TOKEN="synthetic-leaked-token" \
    STAGE_DIR="${CASE_HOOK}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=40 \
    GITHUB_OUTPUT="${OUT_HOOK}" bash "${DELIVER_SH}" 2>&1
)"
if printf '%s' "${HOOK_LOG}" | grep -q 'HOOK_EXECUTED\|GDRIVE_CRED_LEAKED'; then
  echo "::error::[FAIL] hook or Drive credential leaked during deliver.sh: ${HOOK_LOG}"
  exit 1
fi
grep -q -- "--exclude=/.git" "${RSYNC_LOG}"
grep -q -- "--exclude=/.github" "${RSYNC_LOG}"
grep -q -- "--exclude=/.gdrive-sync-ignore" "${RSYNC_LOG}"
[ "$(get_out "${OUT_HOOK}" has_changes)" = "true" ]
git --git-dir="${CASE_HOOK}/remote.git" show main:inbox/gdrive/hook_safe.md | grep -qx 'hook safe'
echo "[PASS] task34-git-hook-isolation-and-drive-cred-unset"

# --- 25. Task #40: Fork PR hijack prevention (isCrossRepository == false filter) ---
CASE_FORK="$(setup_repo fork_pr)"
FORK_BIN="${CASE_FORK}/bin"
FORK_LOG="${CASE_FORK}/gh.log"
mkdir -p "${FORK_BIN}"
: > "${FORK_LOG}"

cat > "${FORK_BIN}/gh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >> "${FORK_LOG}"
if [ "\${1:-}" = "api" ] && [ "\${2:-}" = "--paginate" ]; then
  if ! printf '%s' "\$*" | grep -Fq 'repos/example/repo/pulls?state=open&base=main&head=example%3Async%2Fgdrive&per_page=100'; then
    echo "unexpected gh api paginate query: \$*" >&2
    exit 93
  fi
  if [ -n "\${FAKE_API_PR_URLS:-}" ]; then
    printf '%s\n' "\${FAKE_API_PR_URLS}"
  fi
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "list" ]; then
  if ! printf '%s' "\$*" | grep -Fq -- '--limit 1000 --json url,isCrossRepository'; then
    echo "missing fork-safe gh pr list flags: \$*" >&2
    exit 91
  fi
  if ! printf '%s' "\$*" | grep -Fq 'select(.isCrossRepository == false)'; then
    echo "missing isCrossRepository == false filter: \$*" >&2
    exit 92
  fi
  python3 - "\${FAKE_PR_LIST_JSON:-[]}" << 'PYPR'
import json, sys
items = json.loads(sys.argv[1])
own = [x["url"] for x in items if x.get("isCrossRepository") is False]
print(own[0] if own else "")
PYPR
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "create" ]; then
  echo "https://github.com/example/repo/pull/500"
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "edit" ]; then
  exit 0
fi
exit 1
EOF
chmod +x "${FORK_BIN}/gh"

# 25a. External fork PR only -> must NOT call gh pr edit, must create own-repo PR
OUT_FORK1="${CASE_FORK}/out_fork1.txt"
: > "${OUT_FORK1}"
(
  cd "${CASE_FORK}/work"
  env PATH="${FORK_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    FAKE_PR_LIST_JSON='[{"url":"https://github.com/attacker/fork/pull/501","isCrossRepository":true}]' \
    PR_HEAD="sync/gdrive" PR_BASE="main" PR_COMMIT="abc1234" CLEAN_SUBDIR="inbox/gdrive" \
    GITHUB_OUTPUT="${OUT_FORK1}" bash "${DELIVER_SH}" --open-pr >/dev/null
)
if grep -q '^pr edit ' "${FORK_LOG}"; then
  echo "::error::[FAIL] open_pr edited an external fork PR: $(cat "${FORK_LOG}")"
  exit 1
fi
grep -q '^pr create ' "${FORK_LOG}"
[ "$(get_out "${OUT_FORK1}" pr_url)" = "https://github.com/example/repo/pull/500" ]

# 25b. Fork PR listed first + own-repo PR second -> updates ONLY own-repo PR
: > "${FORK_LOG}"
OUT_FORK2="${CASE_FORK}/out_fork2.txt"
: > "${OUT_FORK2}"
(
  cd "${CASE_FORK}/work"
  env PATH="${FORK_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    FAKE_PR_LIST_JSON='[{"url":"https://github.com/attacker/fork/pull/501","isCrossRepository":true},{"url":"https://github.com/example/repo/pull/502","isCrossRepository":false}]' \
    PR_HEAD="sync/gdrive" PR_BASE="main" PR_COMMIT="def5678" CLEAN_SUBDIR="inbox/gdrive" \
    GITHUB_OUTPUT="${OUT_FORK2}" bash "${DELIVER_SH}" --open-pr >/dev/null
)
if grep -q 'attacker/fork/pull/501' "${FORK_LOG}"; then
  echo "::error::[FAIL] open_pr touched external fork PR: $(cat "${FORK_LOG}")"
  exit 1
fi
grep -q '^pr edit https://github.com/example/repo/pull/502' "${FORK_LOG}"
[ "$(get_out "${OUT_FORK2}" pr_url)" = "https://github.com/example/repo/pull/502" ]

# 25c. With GITHUB_REPOSITORY set, uses server-side paginated gh api head=owner:branch filter
: > "${FORK_LOG}"
OUT_FORK3="${CASE_FORK}/out_fork3.txt"
: > "${OUT_FORK3}"
(
  cd "${CASE_FORK}/work"
  env PATH="${FORK_BIN}:${PATH}" GH_TOKEN="stub-token-for-test" \
    GITHUB_REPOSITORY="example/repo" \
    FAKE_API_PR_URLS='https://github.com/example/repo/pull/777' \
    PR_HEAD="sync/gdrive" PR_BASE="main" PR_COMMIT="fedcba9" CLEAN_SUBDIR="inbox/gdrive" \
    GITHUB_OUTPUT="${OUT_FORK3}" bash "${DELIVER_SH}" --open-pr >/dev/null
)
grep -q '^api --paginate repos/example/repo/pulls?state=open&base=main&head=example%3Async%2Fgdrive&per_page=100' "${FORK_LOG}"
grep -q '^pr edit https://github.com/example/repo/pull/777' "${FORK_LOG}"
[ "$(get_out "${OUT_FORK3}" pr_url)" = "https://github.com/example/repo/pull/777" ]
echo "[PASS] task40-fork-pr-hijack-prevented"

# --- 26. v1.5.0: Rich PR body (--body-file), --draft, --add-assignee, --add-reviewer (non-fatal) & exact counts ---
CASE_V150="$(setup_repo v150_ux)"
V150_BIN="${CASE_V150}/bin"
V150_LOG="${CASE_V150}/gh.log"
V150_BODY="${CASE_V150}/captured_body.md"
mkdir -p "${V150_BIN}"
cat > "${V150_BIN}/gh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "\$*" >> "${V150_LOG}"
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "list" ]; then
  printf '%s\n' "\${FAKE_PR_URL:-}"
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "create" ]; then
  args=("\$@")
  for ((i=0; i<\${#args[@]}; i++)); do
    if [ "\${args[\$i]}" = "--body-file" ] && [ \$((i+1)) -lt \${#args[@]} ]; then
      cp "\${args[\$((i+1))]}" "${V150_BODY}"
    fi
  done
  echo "https://github.com/example/repo/pull/900"
  exit 0
fi
if [ "\${1:-}" = "pr" ] && [ "\${2:-}" = "edit" ]; then
  args=("\$@")
  for ((i=0; i<\${#args[@]}; i++)); do
    if [ "\${args[\$i]}" = "--body-file" ] && [ \$((i+1)) -lt \${#args[@]} ]; then
      cp "\${args[\$((i+1))]}" "${V150_BODY}"
    fi
  done
  if printf '%s' "\$*" | grep -q -- '--add-reviewer=failteam/review'; then
    echo "team not found" >&2
    exit 1
  fi
  exit 0
fi
exit 1
EOF
chmod +x "${V150_BIN}/gh"

# 26a. dry_run emits added_count, modified_count, deleted_count
cp -a "${CASE_V150}/work/inbox/gdrive/." "${CASE_V150}/stage/"
printf 'updated a\n' > "${CASE_V150}/stage/a.md"
printf 'brand new\n' > "${CASE_V150}/stage/new_doc.md"
OUT_V150_DRY="${CASE_V150}/out_dry.txt"
: > "${OUT_V150_DRY}"
(
  cd "${CASE_V150}/work"
  env STAGE_DIR="${CASE_V150}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    DRY_RUN=true PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=50 \
    GITHUB_OUTPUT="${OUT_V150_DRY}" bash "${DELIVER_SH}" >/dev/null
)
[ "$(get_out "${OUT_V150_DRY}" added_count)" = "1" ]
[ "$(get_out "${OUT_V150_DRY}" modified_count)" = "1" ]
[ "$(get_out "${OUT_V150_DRY}" deleted_count)" = "0" ]

# 26b. PR delivery: exact counts, public redacted --body-file, --draft, assignees, non-fatal reviewer failure
OUT_V150_DEL="${CASE_V150}/out_del.txt"
SUM_V150_DEL="${CASE_V150}/sum_del.md"
RT_V150="${CASE_V150}/rt"
mkdir -p "${RT_V150}"
: > "${OUT_V150_DEL}"; : > "${SUM_V150_DEL}"; : > "${V150_LOG}"
(
  cd "${CASE_V150}/work"
  env RUNNER_TEMP="${RT_V150}" STAGE_DIR="${CASE_V150}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=pr PR_BRANCH="sync/v150-test" STAGED_COUNT=5 STAGED_BYTES=50 \
    GITHUB_OUTPUT="${OUT_V150_DEL}" GITHUB_STEP_SUMMARY="${SUM_V150_DEL}" bash "${DELIVER_SH}" >/dev/null
)
[ "$(get_out "${OUT_V150_DEL}" added_count)" = "1" ]
[ "$(get_out "${OUT_V150_DEL}" modified_count)" = "1" ]
[ "$(get_out "${OUT_V150_DEL}" deleted_count)" = "0" ]
grep -q '| Changes | `+1 / ~1 / -0` |' "${SUM_V150_DEL}"
V150_CHANGES="$(get_out "${OUT_V150_DEL}" changes_file)"
[ -f "${V150_CHANGES}" ]

OUT_V150_PR="${CASE_V150}/out_pr.txt"
SUM_V150_PR="${CASE_V150}/sum_pr.md"
: > "${OUT_V150_PR}"; : > "${SUM_V150_PR}"
V150_PR_LOG="$(
  cd "${CASE_V150}/work"
  env PATH="${V150_BIN}:${PATH}" GH_TOKEN="stub-token" \
    PR_HEAD="sync/v150-test" PR_BASE="main" PR_COMMIT="$(get_out "${OUT_V150_DEL}" commit_sha)" \
    CLEAN_SUBDIR="inbox/gdrive" PR_DRAFT="true" \
    PR_ASSIGNEES='["octocat","@me"]' PR_REVIEWERS='["alice","failteam/review"]' \
    ADDED_COUNT="1" MODIFIED_COUNT="1" DELETED_COUNT="0" \
    STAGED_COUNT="5" IGNORED_COUNT="0" UNZIPPED_COUNT="0" MIRROR_DELETE="false" \
    IS_PRIVATE_REPO="false" DEBUG_LISTING="false" PR_CHANGES_FILE="${V150_CHANGES}" \
    GITHUB_OUTPUT="${OUT_V150_PR}" GITHUB_STEP_SUMMARY="${SUM_V150_PR}" \
    bash "${DELIVER_SH}" --open-pr 2>&1
)"
grep -q '^pr create .*--body-file .*--draft' "${V150_LOG}"
grep -q '^pr edit https://github.com/example/repo/pull/900 --add-assignee=octocat' "${V150_LOG}"
grep -q '^pr edit https://github.com/example/repo/pull/900 --add-assignee=@me' "${V150_LOG}"
grep -q '^pr edit https://github.com/example/repo/pull/900 --add-reviewer=alice' "${V150_LOG}"
grep -q '^pr edit https://github.com/example/repo/pull/900 --add-reviewer=failteam/review' "${V150_LOG}"
printf '%s' "${V150_PR_LOG}" | grep -q '::warning::Failed to request reviewer'
grep -q 'redacted on public repositories' "${V150_BODY}"
! grep -q 'new_doc.md' "${V150_BODY}"
grep -q '| PR assignees | 2 applied, 0 failed |' "${SUM_V150_PR}"
grep -q '| PR reviewers | 1 applied, 1 failed |' "${SUM_V150_PR}"

# 26c. Updating existing open PR with IS_PRIVATE_REPO=true reveals paths & does NOT pass --draft
: > "${V150_LOG}"; : > "${V150_BODY}"
(
  cd "${CASE_V150}/work"
  env PATH="${V150_BIN}:${PATH}" GH_TOKEN="stub-token" \
    FAKE_PR_URL="https://github.com/example/repo/pull/900" \
    PR_HEAD="sync/v150-test" PR_BASE="main" PR_COMMIT="$(get_out "${OUT_V150_DEL}" commit_sha)" \
    CLEAN_SUBDIR="inbox/gdrive" PR_DRAFT="true" PR_TREE_UNCHANGED="false" \
    ADDED_COUNT="1" MODIFIED_COUNT="1" DELETED_COUNT="0" \
    STAGED_COUNT="5" IGNORED_COUNT="0" UNZIPPED_COUNT="0" MIRROR_DELETE="false" \
    IS_PRIVATE_REPO="true" DEBUG_LISTING="false" PR_CHANGES_FILE="${V150_CHANGES}" \
    GITHUB_OUTPUT="${OUT_V150_PR}" bash "${DELIVER_SH}" --open-pr >/dev/null
)
grep -q '^pr edit https://github.com/example/repo/pull/900 --title=.* --body-file ' "${V150_LOG}"
! grep -q -- '--draft' "${V150_LOG}"
grep -q 'new_doc.md' "${V150_BODY}"
grep -q '<details><summary>Changed files' "${V150_BODY}"

# 26d. No-op run emits 0/0/0 counts
OUT_V150_NOOP="${CASE_V150}/out_noop.txt"
: > "${OUT_V150_NOOP}"
(
  cd "${CASE_V150}/work"
  env STAGE_DIR="${CASE_V150}/stage" IS_ROOT_TARGET=false CLEAN_SUBDIR="inbox/gdrive" \
    PUSH_MODE=direct STAGED_COUNT=5 STAGED_BYTES=50 \
    GITHUB_OUTPUT="${OUT_V150_NOOP}" bash "${DELIVER_SH}" >/dev/null
)
[ "$(get_out "${OUT_V150_NOOP}" added_count)" = "0" ]
[ "$(get_out "${OUT_V150_NOOP}" modified_count)" = "0" ]
[ "$(get_out "${OUT_V150_NOOP}" deleted_count)" = "0" ]
echo "[PASS] v150-rich-pr-body-actors-draft-and-counts"

echo "All deliver.sh end-to-end tests passed."
