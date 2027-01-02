#!/usr/bin/env bash
set -euo pipefail

# Defense-in-depth: ensure Drive credentials never enter the delivery stage or child processes.
unset GDRIVE_SA_JSON GDRIVE_ACCESS_TOKEN

# Deliver staged files into the repository using two-phase snapshot mirror deletion,
# rsync, .gitignore loss detection, git commit/push (direct with smart retry or
# idempotent PR branch reuse), optional HTTPS token auth, safe Step Summary, and PR create/update.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DELIVER_LIB_DIR="${SCRIPT_DIR}/deliver_lib"
DELIVER_HELPERS="${DELIVER_LIB_DIR}/helpers.py"

# shellcheck source=deliver_lib/common.sh
source "${DELIVER_LIB_DIR}/common.sh"
# shellcheck source=deliver_lib/push.sh
source "${DELIVER_LIB_DIR}/push.sh"
# shellcheck source=deliver_lib/pr.sh
source "${DELIVER_LIB_DIR}/pr.sh"

trap cleanup_askpass EXIT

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

[ -d "${STAGE_DIR}" ] || fail_with "INVALID_INPUT" "Staging directory does not exist: ${STAGE_DIR}"
command -v rsync >/dev/null 2>&1 || fail_with "INVALID_INPUT" "rsync is required."

# Independently validate STAGE_DIR (no symlinks/special files, no .git/.github) and verify STAGED_COUNT.
PYCNT_RC=0
ACTUAL_STAGED_COUNT="$(python3 "${DELIVER_HELPERS}" count-stage "${STAGE_DIR}")" || PYCNT_RC=$?
[ "${PYCNT_RC}" -ne 45 ] || fail_with "PROTECTED_PATH_BLOCKED" "STAGE_DIR contains protected .git or .github entry."
[ "${PYCNT_RC}" -eq 0 ] || fail_with "INVALID_INPUT" "STAGE_DIR contains non-regular entries (symlink, FIFO, socket, or device)."
python3 "${DELIVER_HELPERS}" compare-count "${STAGED_COUNT}" "${ACTUAL_STAGED_COUNT}" \
  || fail_with "INVALID_INPUT" "Invalid or mismatched STAGED_COUNT: reported='${STAGED_COUNT}' vs actual='${ACTUAL_STAGED_COUNT}'."
STAGED_COUNT="${ACTUAL_STAGED_COUNT}"

# Resolve actual checked-out branch instead of blindly trusting GITHUB_REF_NAME.
CHECKED_OUT_BRANCH="$(git_safe symbolic-ref --quiet --short HEAD || true)"
if [ -n "${TARGET_BRANCH}" ]; then
  if [[ "${TARGET_BRANCH}" == -* || "${TARGET_BRANCH}" == */merge || "${TARGET_BRANCH}" == *..* ]] || ! git_safe check-ref-format --branch "${TARGET_BRANCH}" >/dev/null 2>&1; then
    fail_with "BRANCH_SAFETY_ERROR" "Invalid target_branch='${TARGET_BRANCH}'."
  fi
fi
[ -n "${CHECKED_OUT_BRANCH}" ] \
  || fail_with "BRANCH_SAFETY_ERROR" "Repository is in detached HEAD state. Check out a branch explicitly before syncing (refused in both direct and pr modes)."
[[ "${CHECKED_OUT_BRANCH}" != */merge ]] \
  || fail_with "BRANCH_SAFETY_ERROR" "Refusing to sync onto synthetic merge ref '${CHECKED_OUT_BRANCH}'."
if [ -n "${TARGET_BRANCH}" ] && [ "${CHECKED_OUT_BRANCH}" != "${TARGET_BRANCH}" ]; then
  fail_with "BRANCH_SAFETY_ERROR" "Checked-out branch '${CHECKED_OUT_BRANCH}' does not match target_branch '${TARGET_BRANCH}'. Aborting to avoid pushing to the wrong branch."
fi
BASE_BRANCH="${CHECKED_OUT_BRANCH}"

if [ "${PUSH_MODE}" = "pr" ]; then
  PR_BRANCH="$(printf '%s' "${PR_BRANCH}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  [ -n "${PR_BRANCH}" ] || PR_BRANCH="$(derive_pr_branch "${IS_ROOT_TARGET}" "${CLEAN_SUBDIR}")"
  if [[ "${PR_BRANCH}" == -* || "${PR_BRANCH}" == */merge || "${PR_BRANCH}" == *..* ]] || ! git_safe check-ref-format --branch "${PR_BRANCH}" >/dev/null 2>&1; then
    fail_with "BRANCH_SAFETY_ERROR" "Invalid pr_branch='${PR_BRANCH}'."
  fi
  [ "${PR_BRANCH}" != "${BASE_BRANCH}" ] \
    || fail_with "BRANCH_SAFETY_ERROR" "pr_branch ('${PR_BRANCH}') must differ from base branch '${BASE_BRANCH}'."
fi

if [ "${IS_ROOT_TARGET}" = "true" ]; then
  TARGET_DIR="."
else
  [ -n "${CLEAN_SUBDIR}" ] || fail_with "INVALID_INPUT" "CLEAN_SUBDIR must be set when IS_ROOT_TARGET=false."
  TARGET_DIR="./${CLEAN_SUBDIR}"
fi

validate_target_path "${TARGET_DIR}" "${IS_ROOT_TARGET}" "${CLEAN_SUBDIR}" "${ALLOW_AGENT_CONFIG_FILES}"

if [ "${DRY_RUN}" = "true" ]; then
  if [ -d "${TARGET_DIR}" ]; then
    RSYNC_TARGET="${TARGET_DIR}"
  else
    EMPTY_DRY_TARGET="$(mktemp -d)"
    RSYNC_TARGET="${EMPTY_DRY_TARGET}"
  fi
  check_clean_worktree "${IS_ROOT_TARGET}" "${TARGET_DIR}" "true"
else
  mkdir -p "${TARGET_DIR}"
  RSYNC_TARGET="${TARGET_DIR}"
  git_safe config core.autocrlf false
  git_safe config core.quotepath false
  check_clean_worktree "${IS_ROOT_TARGET}" "${TARGET_DIR}" "false"
fi

# [M-02] Block untracked .gitignore conflicts before rsync overwrites or deletes local ignored files.
if [ -d "${TARGET_DIR}" ]; then
  python3 "${DELIVER_HELPERS}" check-ignored "${STAGE_DIR}" "${IS_ROOT_TARGET}" "${CLEAN_SUBDIR}" "${TARGET_DIR}" "${MIRROR_DELETE}" "${DEBUG_LISTING}" "${IS_PRIVATE_REPO}" \
    || fail_with "DIRTY_WORKTREE" "Existing untracked .gitignore file(s) in '${TARGET_DIR}' would be overwritten or deleted by sync. Move or remove them before syncing."
fi

if [ "${MIRROR_DELETE}" = "true" ]; then
  [ "${IS_ROOT_TARGET}" != "true" ] || fail_with "INVALID_INPUT" "mirror_delete=true is strictly forbidden for repository root."
  [ "${ACTUAL_STAGED_COUNT}" -ne 0 ] || fail_with "INVALID_INPUT" "mirror_delete=true refused because staged file count is 0 (safety guard against wiping target directory)."
fi

PUSH_START="$(date +%s)"
DELETE_COUNT=0
IGNORED_COUNT=0
ADDED_COUNT=0
MODIFIED_COUNT=0
DELETED_COUNT=0
CHANGES_FILE=""
CONFIRM_TOKEN=""
BASE_HEAD_SHA="$(git_safe rev-parse HEAD)"

# Defense-in-depth rsync protect filters applied only on EXECUTE (never on PREVIEW).
RSYNC_PROTECT_ARGS=(
  "--filter=P /.git" "--filter=P /.github" "--filter=P /.gdrive-sync-ignore"
  "--filter=P **/.git" "--filter=P **/.github" "--filter=P **/.gdrive-sync-ignore"
  "--filter=P **/.gitea" "--filter=P **/.forgejo" "--filter=P **/.buildkite"
  "--filter=P **/.vscode" "--filter=P **/.devcontainer" "--filter=P **/.idea"
  "--filter=P **/.husky" "--filter=P **/.githooks" "--filter=P **/.gitmodules"
  "--filter=P **/.gitattributes" "--filter=P **/.gitignore" "--filter=P **/.envrc"
  "--filter=P **/.direnv" "--filter=P **/.gitconfig" "--filter=P **/.lldbinit"
  "--filter=P **/.pre-commit-config.yaml" "--filter=P **/.gitlab-ci.yml"
  "--filter=P **/Jenkinsfile" "--filter=P **/jenkinsfile" "--filter=P **/.circleci"
  "--filter=P **/.zed" "--filter=P **/*.code-workspace" "--filter=P **/.pip/pip.conf"
)

if [ "${DRY_RUN}" = "true" ]; then
  DRY_RUN_TMP="$(mktemp)"
  DEL_LIST_TMP="$(mktemp)"
  if [ "${MIRROR_DELETE}" = "true" ]; then
    LC_ALL=C.UTF-8 rsync -an --checksum --delete --itemize-changes --exclude='/.git' --exclude='/.github' --exclude='/.gdrive-sync-ignore' "${STAGE_DIR}/" "${RSYNC_TARGET}/" > "${DRY_RUN_TMP}"
    PYSNAP_RC=0
    SNAPSHOT_META="$(python3 "${DELIVER_HELPERS}" compute-snapshot "${CLEAN_SUBDIR}" "${RSYNC_TARGET}" "${STAGE_DIR}" "${DRY_RUN_TMP}" "${DEL_LIST_TMP}" "${DEBUG_LISTING}" "${IS_PRIVATE_REPO}" "${BASE_HEAD_SHA}" "${BASE_BRANCH}" "${PUSH_MODE}" "${PR_BRANCH}")" || PYSNAP_RC=$?
    [ "${PYSNAP_RC}" -eq 0 ] || handle_snapshot_rc "${PYSNAP_RC}"
    DELETE_COUNT="$(printf '%s' "${SNAPSHOT_META}" | awk '{print $1}')"
    DELETE_HASH64="$(printf '%s' "${SNAPSHOT_META}" | awk '{print $2}')"
    CONFIRM_TOKEN="DELETE:${DELETE_COUNT}:${DELETE_HASH64}"
  else
    LC_ALL=C.UTF-8 rsync -an --checksum --itemize-changes --exclude='/.git' --exclude='/.github' --exclude='/.gdrive-sync-ignore' "${STAGE_DIR}/" "${RSYNC_TARGET}/" > "${DRY_RUN_TMP}"
  fi
  DRY_STATS="$(python3 "${DELIVER_HELPERS}" dry-stats "${DRY_RUN_TMP}")"
  DRY_ADDED="$(printf '%s' "${DRY_STATS}" | awk '{print $1}')"
  DRY_UPDATED="$(printf '%s' "${DRY_STATS}" | awk '{print $2}')"
  echo "[INFO] dry_run=true — planned adds=${DRY_ADDED}, updates=${DRY_UPDATED}, deletions=${DELETE_COUNT} (no files written, committed, or pushed)."
  emit_output "planned_deletions" "${DELETE_COUNT}"
  emit_output "delete_snapshot_token" "${CONFIRM_TOKEN}"
  emit_output "ignored_count" "0"
  emit_output "added_count" "${DRY_ADDED}"
  emit_output "modified_count" "${DRY_UPDATED}"
  emit_output "deleted_count" "${DELETE_COUNT}"
  emit_output "has_changes" "false"
  emit_output "pr_ready" "false"
  emit_output "pr_tree_unchanged" "false"
  emit_output "changes_file" ""
  write_dry_run_summary "${CLEAN_SUBDIR}" "${BASE_BRANCH}" "${PUSH_MODE}" "${STAGED_COUNT}" "${STAGED_BYTES}" \
    "${DRY_ADDED}" "${DRY_UPDATED}" "${DELETE_COUNT}" "${CONFIRM_TOKEN}" "${DEL_LIST_TMP}" "${IS_PRIVATE_REPO}" "${DEBUG_LISTING}"
  rm -f "${DRY_RUN_TMP}" "${DEL_LIST_TMP}"
  exit 0
fi

if [ "${MIRROR_DELETE}" = "true" ]; then
  DRY_RUN_TMP="$(mktemp)"
  DEL_LIST_TMP="$(mktemp)"
  LC_ALL=C.UTF-8 rsync -an --checksum --delete --itemize-changes --exclude='/.git' --exclude='/.github' --exclude='/.gdrive-sync-ignore' "${STAGE_DIR}/" "${TARGET_DIR}/" > "${DRY_RUN_TMP}"
  PYSNAP_RC=0
  SNAPSHOT_META="$(python3 "${DELIVER_HELPERS}" compute-snapshot "${CLEAN_SUBDIR}" "${TARGET_DIR}" "${STAGE_DIR}" "${DRY_RUN_TMP}" "${DEL_LIST_TMP}" "${DEBUG_LISTING}" "${IS_PRIVATE_REPO}" "${BASE_HEAD_SHA}" "${BASE_BRANCH}" "${PUSH_MODE}" "${PR_BRANCH}")" || PYSNAP_RC=$?
  [ "${PYSNAP_RC}" -eq 0 ] || handle_snapshot_rc "${PYSNAP_RC}"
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
    NEXT_HINT="Re-run with confirm_mirror_delete=${CONFIRM_TOKEN} to execute."
    [ "${DELETE_COUNT}" -eq 0 ] && NEXT_HINT="No files would be deleted."
    echo "[INFO] PREVIEW mode complete: no files deleted or committed. ${NEXT_HINT}"
    emit_output "ignored_count" "0"
    emit_output "added_count" "0"
    emit_output "modified_count" "0"
    emit_output "deleted_count" "0"
    emit_output "has_changes" "false"
    emit_output "changes_file" ""
    write_preview_summary "${CLEAN_SUBDIR}" "${STAGED_COUNT}" "${DELETE_COUNT}" "${CONFIRM_TOKEN}" "${NEXT_HINT}" "${DEL_LIST_TMP}" "${IS_PRIVATE_REPO}" "${DEBUG_LISTING}"
    rm -f "${DEL_LIST_TMP}"
    exit 0
  fi
  rm -f "${DEL_LIST_TMP}"
  if [ "${DELETE_COUNT}" != "${EXPECTED_DELETE_COUNT}" ] || [ "${DELETE_HASH64}" != "${EXPECTED_DELETE_HASH}" ]; then
    fail_with "SNAPSHOT_MISMATCH" "Snapshot mismatch: live=${CONFIRM_TOKEN} != expected=DELETE:${EXPECTED_DELETE_COUNT}:${EXPECTED_DELETE_HASH}. Aborting with zero deletions."
  fi
  LC_ALL=C.UTF-8 rsync -a --checksum --delete "${RSYNC_PROTECT_ARGS[@]}" --exclude='/.git' --exclude='/.github' --exclude='/.gdrive-sync-ignore' "${STAGE_DIR}/" "${TARGET_DIR}/"
else
  emit_output "planned_deletions" "0"
  emit_output "delete_snapshot_token" ""
  LC_ALL=C.UTF-8 rsync -a --checksum --exclude='/.git' --exclude='/.github' --exclude='/.gdrive-sync-ignore' "${STAGE_DIR}/" "${TARGET_DIR}/"
fi

# Detect staged files silently dropped by .gitignore and write NUL-separated literal pathspecs.
STAGE_LIST_TMP="$(mktemp)"
IGNORED_COUNT="$(python3 "${DELIVER_HELPERS}" filter-stage "${STAGE_DIR}" "${IS_ROOT_TARGET}" "${CLEAN_SUBDIR}" "${DEBUG_LISTING}" "${STAGE_LIST_TMP}")"
emit_output "ignored_count" "${IGNORED_COUNT}"

git_safe config user.name "github-actions[bot]"
git_safe config user.email "41898282+github-actions[bot]@users.noreply.github.com"

if [ "${MIRROR_DELETE}" = "true" ]; then
  git_safe add -A -- "${TARGET_DIR}"
elif [ -s "${STAGE_LIST_TMP}" ]; then
  git_safe --literal-pathspecs add --pathspec-from-file="${STAGE_LIST_TMP}" --pathspec-file-nul
fi
rm -f "${STAGE_LIST_TMP}"

COMMIT_SHA_OUT="No changes"
DELIVERED_BRANCH="${BASE_BRANCH}"
if git_safe diff --cached --quiet; then
  echo "[TIMING] Push phase took $(($(date +%s) - PUSH_START))s"
  echo "No changes detected after syncing from Google Drive. Skipping commit and push."
  emit_output "added_count" "0"
  emit_output "modified_count" "0"
  emit_output "deleted_count" "0"
  emit_output "has_changes" "false"
  emit_output "pr_ready" "false"
  emit_output "pr_tree_unchanged" "false"
  emit_output "changes_file" ""
else
  if [ "${PUSH_MODE}" = "pr" ] && [ -n "${RUNNER_TEMP:-}" ] && [ -d "${RUNNER_TEMP}" ]; then
    DIFF_STATUS_TMP="$(mktemp "${RUNNER_TEMP}/gdrive-pr-changes.XXXXXX")"
  else
    DIFF_STATUS_TMP="$(mktemp)"
  fi
  chmod 600 "${DIFF_STATUS_TMP}"
  git_safe diff --cached --name-status -z > "${DIFF_STATUS_TMP}"
  DIFF_STATS="$(python3 "${DELIVER_HELPERS}" diff-stats "${DIFF_STATUS_TMP}")"
  ADDED_COUNT="$(printf '%s' "${DIFF_STATS}" | awk '{print $1}')"
  MODIFIED_COUNT="$(printf '%s' "${DIFF_STATS}" | awk '{print $2}')"
  DELETED_COUNT="$(printf '%s' "${DIFF_STATS}" | awk '{print $3}')"
  emit_output "added_count" "${ADDED_COUNT}"
  emit_output "modified_count" "${MODIFIED_COUNT}"
  emit_output "deleted_count" "${DELETED_COUNT}"
  if [ "${PUSH_MODE}" = "pr" ]; then
    CHANGES_FILE="${DIFF_STATUS_TMP}"
    emit_output "changes_file" "${CHANGES_FILE}"
  else
    rm -f "${DIFF_STATUS_TMP}"
    emit_output "changes_file" ""
  fi
  TRIMMED_MSG="$(python3 "${DELIVER_HELPERS}" trim-commit-msg)" \
    || fail_with "INVALID_INPUT" "commit_message must not contain NUL bytes."
  COMMIT_MSG="${TRIMMED_MSG:-chore(sync): sync deliverables from Google Drive ($(date -u '+%Y-%m-%d %H:%M:%S UTC'))}"
  if [ "${PUSH_MODE}" = "pr" ]; then
    DELIVERED_BRANCH="${PR_BRANCH}"
    git_safe checkout -B "${DELIVERED_BRANCH}"
  fi
  if [ "${DEBUG_LISTING}" = "true" ]; then
    git_safe commit -m "${COMMIT_MSG}" -m "GDrive-Sync: true"
  else
    git_safe commit -q -m "${COMMIT_MSG}" -m "GDrive-Sync: true"
  fi
  if [ "${PUSH_MODE}" = "direct" ]; then
    push_direct_commit "${BASE_BRANCH}" "${DELIVERED_BRANCH}" "${PUSH_START}"
  else
    push_pr_commit "${BASE_BRANCH}" "${DELIVERED_BRANCH}" "${PUSH_START}"
  fi
fi

write_sync_summary "${CLEAN_SUBDIR}" "${BASE_BRANCH}" "${PUSH_MODE}" "${DELIVERED_BRANCH}" \
  "${STAGED_COUNT}" "${IGNORED_COUNT}" "${STAGED_BYTES}" "${UNZIP_ARCHIVES}" "${EXPORT_GOOGLE_DOCS}" \
  "${GOOGLE_DOCS_EXPORT_FORMATS}" "${MIRROR_DELETE}" "${DELETE_COUNT}" "${MAX_AGE}" "${COMMIT_SHA_OUT}" \
  "${ADDED_COUNT}" "${MODIFIED_COUNT}" "${DELETED_COUNT}"
