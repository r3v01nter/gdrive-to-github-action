#!/usr/bin/env bash
# shellcheck shell=bash
# Shared logging, output, cleanup, Git auth, path-safety, and summary helpers for src/deliver.sh.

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
  python3 "${DELIVER_HELPERS}" safe-log
}

safe_log_lines() {
  python3 "${DELIVER_HELPERS}" safe-log-lines
}

fail_with() {
  local code="$1"
  local msg="$2"
  emit_output "error_code" "${code}"
  echo "::error::${msg}"
  exit 1
}

derive_pr_branch() {
  python3 "${DELIVER_HELPERS}" derive-pr-branch "$1" "$2"
}

git_safe() {
  git -c core.hooksPath=/dev/null "$@"
}

git_with_auth() {
  local origin_url origin_base
  origin_url="$(git_safe remote get-url origin 2>/dev/null || true)"
  if [[ "${origin_url}" == https://* ]] && [ -n "${GITHUB_TOKEN:-}" ]; then
    origin_base="$(python3 "${DELIVER_HELPERS}" url-base "${origin_url}")"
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
      -c "core.hooksPath=/dev/null" \
      -c "credential.helper=" \
      -c "http.${origin_base}/.extraheader=" \
      "$@"
  else
    git_safe "$@"
  fi
}

handle_snapshot_rc() {
  local rc="$1"
  rm -f "${DRY_RUN_TMP:-}" "${DEL_LIST_TMP:-}"
  if [ "${rc}" -eq 43 ]; then
    fail_with "PROTECTED_PATH_BLOCKED" "mirror_delete=true refused because one or more planned deletions hit permanently protected repository paths."
  fi
  if [ "${rc}" -eq 42 ]; then
    fail_with "INVALID_INPUT" "Mirror delete snapshot aborted: one or more planned deletion paths could not be resolved literally on disk (e.g., filenames with newlines or control characters)."
  fi
  fail_with "INVALID_INPUT" "Mirror delete snapshot calculation failed (exit ${rc})."
}

validate_target_path() {
  local target_dir="$1"
  local is_root="$2"
  local clean_subdir="$3"
  local allow_agent="$4"
  local repo_real target_real target_rel target_rel_lower

  # Resolve realpath BEFORE mkdir -p so dangling symlinks pointing into protected dirs fail early.
  repo_real="$(python3 -c 'import os; print(os.path.realpath("."))')"
  target_real="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${target_dir}")"
  if [ "${target_real}" != "${repo_real}" ] && [[ "${target_real}" != "${repo_real}/"* ]]; then
    fail_with "INVALID_INPUT" "Target directory escapes repository root."
  fi
  if [ "${target_real}" != "${repo_real}" ]; then
    target_rel="$(python3 -c 'import os, sys; print(os.path.relpath(sys.argv[1], sys.argv[2]).replace(os.sep, "/"))' "${target_real}" "${repo_real}")"
    target_rel_lower="$(printf '%s' "${target_rel}" | tr '[:upper:]' '[:lower:]')"
    if printf '%s' "${target_rel_lower}" | grep -Eq '(^|/)(\.git|\.github|\.gitea|\.forgejo|\.buildkite|\.vscode|\.devcontainer|\.idea|\.husky|\.githooks|\.direnv|\.circleci|\.zed|\.gitconfig|\.lldbinit|\.pre-commit-config\.yaml|\.gitlab-ci\.yml|jenkinsfile|\.gdrive-sync-ignore)(/|$)' || \
       printf '%s' "${target_rel_lower}" | grep -Eq '\.code-workspace(/|$)' || \
       printf '%s' "${target_rel_lower}" | grep -Eq '(^|/)\.pip/pip\.conf(/|$)'; then
      fail_with "PROTECTED_PATH_BLOCKED" "Target directory resolves into protected directory via symlink: ${target_rel}"
    fi
    if printf '%s' "${target_rel_lower}" | grep -Eq '(^|/)(\.cursor|\.claude|\.gemini|\.windsurf|\.cline|\.roo|\.codex|\.continue|\.junie|\.kiro|\.amazonq|\.opencode|\.agent|\.agents|\.trae)(/|$)'; then
      if [ "${allow_agent}" != "true" ]; then
        fail_with "AGENT_CONFIG_BLOCKED" "Target directory resolves into AI agent config directory when allow_agent_config_files=false: ${target_rel}"
      fi
      echo "::warning::allow_agent_config_files=true — target directory resolves into AI agent config directory: ${target_rel}"
    fi
  fi
  # Reject any symlink in CLEAN_SUBDIR ancestor chain so aliases cannot bypass DIRTY_WORKTREE isolation (M-01).
  if [ "${is_root}" != "true" ]; then
    if ! python3 "${DELIVER_HELPERS}" check-symlink-ancestors "${repo_real}" "${clean_subdir}"; then
      fail_with "PROTECTED_PATH_BLOCKED" "target_subdir cannot traverse symlink directories inside the repository."
    fi
  fi
}

check_clean_worktree() {
  local is_root="$1"
  local target_dir="$2"
  local read_only="$3"
  local git_cmd=(git_safe)
  if [ "${read_only}" = "true" ]; then
    git_cmd=(git_safe -c core.autocrlf=false -c core.quotepath=false)
  fi
  if ! "${git_cmd[@]}" diff --cached --quiet; then
    fail_with "DIRTY_WORKTREE" "Git index already has staged changes before sync. Commit, stash, or unstage prior changes before running this Action."
  fi
  if [ "${is_root}" = "true" ]; then
    if [ -n "$("${git_cmd[@]}" status --porcelain --untracked-files=all)" ]; then
      fail_with "DIRTY_WORKTREE" "Repository working tree is dirty before root sync. Clean or ignore prior files before running with target_subdir='.'/'ROOT'."
    fi
  else
    if [ -n "$("${git_cmd[@]}" status --porcelain --untracked-files=all -- "${target_dir}")" ]; then
      fail_with "DIRTY_WORKTREE" "Target directory '${target_dir}' contains uncommitted or untracked changes before sync."
    fi
  fi
}

write_deletion_preview_block() {
  local del_count="$1"
  local del_list_tmp="$2"
  local is_private="$3"
  local debug_listing="$4"
  local private_note="${5:-false}"
  [ "${del_count}" -gt 0 ] || return 0
  echo ""
  if [ "${is_private}" = "true" ] || [ "${debug_listing}" = "true" ]; then
    if [ "${private_note}" = "true" ]; then
      echo "> Note: Actions Summary is visible to anyone who can view this repository's Actions runs."
      echo ""
    fi
    echo "<details><summary>Planned deletion list (${del_count} item(s), sorted)</summary>"
    echo ""
    python3 "${DELIVER_HELPERS}" format-del-preview "${del_count}" "${del_list_tmp}"
    echo "</details>"
  else
    echo "> Privacy guard: Filenames are redacted on public repositories when \`debug_listing=false\`. Re-run PREVIEW with \`debug_listing=true\` only if every filename is safe to expose publicly."
  fi
}

write_dry_run_summary() {
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] || return 0
  local display_target="${1:-. (repository root)}"
  local base_branch="$2" push_mode="$3" staged_count="$4" staged_bytes="$5"
  local dry_added="$6" dry_updated="$7" del_count="$8" confirm_token="$9"
  local del_list_tmp="${10}" is_private="${11}" debug_listing="${12}"
  {
    echo "### Google Drive Sync — Dry-Run Preview (Zero Write)"
    echo ""
    echo "| Metric | Value |"
    echo "| :--- | :--- |"
    echo "| Target directory | \`${display_target}\` |"
    echo "| Base branch | \`${base_branch}\` |"
    echo "| Push mode | \`${push_mode}\` |"
    echo "| Staged files | ${staged_count} |"
    echo "| Total size (bytes) | ${staged_bytes} |"
    echo "| Planned additions | ${dry_added} |"
    echo "| Planned updates | ${dry_updated} |"
    echo "| Planned deletions | ${del_count} |"
    [ -n "${confirm_token}" ] && echo "| Snapshot token | \`${confirm_token}\` |"
    echo "| Action taken | None (\`dry_run=true\`; workspace untouched) |"
    if [ "${is_private}" = "true" ] || [ "${debug_listing}" = "true" ]; then
      write_deletion_preview_block "${del_count}" "${del_list_tmp}" "${is_private}" "${debug_listing}" "false"
    else
      echo ""
      echo "> Privacy guard: Filenames are redacted on public repositories when \`debug_listing=false\`."
    fi
  } >> "${GITHUB_STEP_SUMMARY}"
}

write_preview_summary() {
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] || return 0
  local display_target="${1:-. (repository root)}"
  local staged_count="$2" del_count="$3" confirm_token="$4" next_hint="$5"
  local del_list_tmp="$6" is_private="$7" debug_listing="$8"
  {
    echo "### Google Drive Sync — Mirror Delete Snapshot Preview (Dry-Run)"
    echo ""
    echo "| Metric | Value |"
    echo "| :--- | :--- |"
    echo "| Target directory | \`${display_target}\` |"
    echo "| Staged files | ${staged_count} |"
    echo "| Planned deletions | **${del_count}** |"
    echo "| Snapshot token | \`${confirm_token}\` |"
    echo "| Action taken | None (dry-run; ${next_hint}) |"
    write_deletion_preview_block "${del_count}" "${del_list_tmp}" "${is_private}" "${debug_listing}" "true"
  } >> "${GITHUB_STEP_SUMMARY}"
}

write_sync_summary() {
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] || return 0
  local display_target="${1:-. (repository root)}"
  local base_branch="$2" push_mode="$3" delivered_branch="$4"
  local staged_count="$5" ignored_count="$6" staged_bytes="$7"
  local unzip_archives="$8" export_docs="$9" export_formats="${10}"
  local mirror_delete="${11}" del_count="${12}" max_age="${13}" commit_sha="${14}"
  local added_count="${15:-0}" modified_count="${16:-0}" deleted_count="${17:-0}"
  local export_display="\`${export_docs}\`"
  [ "${export_docs}" = "true" ] && export_display="\`true\` (\`${export_formats}\`)"
  {
    echo "### Google Drive Sync Summary"
    echo ""
    echo "| Metric | Value |"
    echo "| :--- | :--- |"
    echo "| Target directory | \`${display_target}\` |"
    echo "| Base branch | \`${base_branch}\` |"
    echo "| Push mode | \`${push_mode}\` (\`${delivered_branch}\`) |"
    echo "| Changes | \`+${added_count} / ~${modified_count} / -${deleted_count}\` |"
    echo "| Staged files | ${staged_count} |"
    echo "| Ignored by .gitignore | ${ignored_count} |"
    echo "| Total size (bytes) | ${staged_bytes} |"
    echo "| Unzip archives | \`${unzip_archives}\` |"
    echo "| Export Google Docs | ${export_display} |"
    echo "| Mirror delete | \`${mirror_delete}\` (deleted: ${del_count}) |"
    echo "| Max age filter | \`${max_age:-none}\` |"
    echo "| Commit | \`${commit_sha}\` |"
  } >> "${GITHUB_STEP_SUMMARY}"
}
