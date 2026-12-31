#!/usr/bin/env bash
# shellcheck shell=bash
# Direct push retry loop and idempotent PR branch push logic for src/deliver.sh.

push_direct_commit() {
  local base_branch="$1"
  local delivered_branch="$2"
  local push_start="$3"
  local max_attempts=3
  local push_ok=false
  local attempt push_err_file push_err_msg

  for ((attempt = 1; attempt <= max_attempts; attempt++)); do
    git_with_auth fetch origin --depth=10 "+refs/heads/${base_branch}:refs/remotes/origin/${base_branch}"
    if ! git_safe rebase "origin/${base_branch}"; then
      git_safe rebase --abort || true
      echo "[INFO] Shallow rebase failed; fetching full history for retry..."
      git_with_auth fetch origin --unshallow "+refs/heads/${base_branch}:refs/remotes/origin/${base_branch}" \
        || git_with_auth fetch origin "+refs/heads/${base_branch}:refs/remotes/origin/${base_branch}"
      if ! git_safe rebase "origin/${base_branch}"; then
        git_safe rebase --abort || true
        fail_with "REBASE_CONFLICT" "Git rebase conflict with remote branch ${base_branch}. Please resolve locally and re-run."
      fi
    fi
    push_err_file="$(mktemp)"
    if git_with_auth push -q origin "HEAD:${base_branch}" 2>"${push_err_file}"; then
      rm -f "${push_err_file}"
      push_ok=true
      break
    fi
    push_err_msg="$(safe_log_val < "${push_err_file}")"
    rm -f "${push_err_file}"
    if printf '%s' "${push_err_msg}" | grep -Eqi 'protected branch|GH006|GH009|GH013|rule violations|push protection|permission|403|Authentication failed|denied to'; then
      fail_with "PUSH_PERMANENT_ERROR" "Push failed with a non-retryable error: ${push_err_msg}"
    fi
    if ! printf '%s' "${push_err_msg}" | grep -Eqi 'non-fast-forward|fetch first|rejected'; then
      fail_with "PUSH_PERMANENT_ERROR" "Push failed with a non-retryable error: ${push_err_msg}"
    fi
    if [ "${attempt}" -lt "${max_attempts}" ]; then
      echo "[INFO] Push rejected due to concurrent remote update (attempt ${attempt}/${max_attempts}); re-fetching and rebasing before retry..."
    else
      fail_with "PUSH_PERMANENT_ERROR" "Failed to push to ${base_branch} after ${max_attempts} attempts: ${push_err_msg}"
    fi
  done
  [ "${push_ok}" = "true" ] || fail_with "PUSH_PERMANENT_ERROR" "Failed to push to ${base_branch} after ${max_attempts} attempts."

  COMMIT_SHA_OUT="$(git_safe rev-parse --short HEAD)"
  echo "[INFO] Pushed commit ${COMMIT_SHA_OUT} to ${delivered_branch} (mode=direct)"
  echo "[TIMING] Push phase took $(($(date +%s) - push_start))s"
  emit_output "has_changes" "true"
  emit_output "delivered_branch" "${delivered_branch}"
  emit_output "base_branch" "${base_branch}"
  emit_output "commit_sha" "${COMMIT_SHA_OUT}"
}

push_pr_commit() {
  local base_branch="$1"
  local delivered_branch="$2"
  local push_start="$3"
  local new_tree lsr_err_file lsr_out lsr_err_msg remote_pr_sha remote_pr_tree remote_head_an remote_head_ae remote_head_cn remote_head_ce remote_head_body push_err_file push_err_msg
  local bot_name="github-actions[bot]"
  local bot_email="41898282+github-actions[bot]@users.noreply.github.com"

  new_tree="$(git_safe rev-parse 'HEAD^{tree}')"
  lsr_err_file="$(mktemp)"
  if ! lsr_out="$(git_with_auth ls-remote --heads origin "refs/heads/${delivered_branch}" 2>"${lsr_err_file}")"; then
    lsr_err_msg="$(safe_log_val < "${lsr_err_file}")"
    rm -f "${lsr_err_file}"
    fail_with "PUSH_PERMANENT_ERROR" "Failed to query remote PR branch '${delivered_branch}': ${lsr_err_msg}"
  fi
  rm -f "${lsr_err_file}"
  remote_pr_sha="$(printf '%s' "${lsr_out}" | awk 'NR==1{print $1}')"

  if [ -n "${remote_pr_sha}" ]; then
    git_with_auth fetch origin --depth=1 "+refs/heads/${delivered_branch}:refs/remotes/origin/${delivered_branch}"
    remote_pr_tree="$(git_safe rev-parse "refs/remotes/origin/${delivered_branch}^{tree}")"
    if [ "${remote_pr_tree}" = "${new_tree}" ]; then
      COMMIT_SHA_OUT="$(git_safe rev-parse --short "refs/remotes/origin/${delivered_branch}")"
      echo "[INFO] Remote PR branch '${delivered_branch}' already matches tree ${new_tree} (commit ${COMMIT_SHA_OUT}); skipping duplicate push."
      emit_output "has_changes" "false"
      emit_output "pr_ready" "true"
      emit_output "pr_tree_unchanged" "true"
    else
      remote_head_an="$(git_safe show -s --format='%an' "refs/remotes/origin/${delivered_branch}")"
      remote_head_ae="$(git_safe show -s --format='%ae' "refs/remotes/origin/${delivered_branch}")"
      remote_head_cn="$(git_safe show -s --format='%cn' "refs/remotes/origin/${delivered_branch}")"
      remote_head_ce="$(git_safe show -s --format='%ce' "refs/remotes/origin/${delivered_branch}")"
      remote_head_body="$(git_safe show -s --format='%B' "refs/remotes/origin/${delivered_branch}")"
      if [ "${remote_head_an}" != "${bot_name}" ] || [ "${remote_head_ae}" != "${bot_email}" ] \
        || [ "${remote_head_cn}" != "${bot_name}" ] || [ "${remote_head_ce}" != "${bot_email}" ] \
        || ! printf '%s\n' "${remote_head_body}" | grep -qx 'GDrive-Sync: true'; then
        fail_with "BRANCH_SAFETY_ERROR" "Refusing to force-update PR branch '${delivered_branch}': remote HEAD commit is not owned by this sync Action (requires author/committer '${bot_name} <${bot_email}>' and trailer 'GDrive-Sync: true'). Choose a different pr_branch or reconcile manually."
      fi
      push_err_file="$(mktemp)"
      if ! git_with_auth push -q --force-with-lease="refs/heads/${delivered_branch}:${remote_pr_sha}" origin "HEAD:refs/heads/${delivered_branch}" 2>"${push_err_file}"; then
        push_err_msg="$(safe_log_val < "${push_err_file}")"
        rm -f "${push_err_file}"
        fail_with "PUSH_PERMANENT_ERROR" "Failed to update PR branch '${delivered_branch}' with --force-with-lease: ${push_err_msg}"
      fi
      rm -f "${push_err_file}"
      COMMIT_SHA_OUT="$(git_safe rev-parse --short HEAD)"
      echo "[INFO] Updated PR branch ${delivered_branch} to commit ${COMMIT_SHA_OUT} (mode=pr)"
      emit_output "has_changes" "true"
      emit_output "pr_ready" "true"
      emit_output "pr_tree_unchanged" "false"
    fi
  else
    push_err_file="$(mktemp)"
    if ! git_with_auth push -q origin "HEAD:refs/heads/${delivered_branch}" 2>"${push_err_file}"; then
      push_err_msg="$(safe_log_val < "${push_err_file}")"
      rm -f "${push_err_file}"
      fail_with "PUSH_PERMANENT_ERROR" "Failed to push new PR branch '${delivered_branch}': ${push_err_msg}"
    fi
    rm -f "${push_err_file}"
    COMMIT_SHA_OUT="$(git_safe rev-parse --short HEAD)"
    echo "[INFO] Pushed new PR branch ${delivered_branch} at commit ${COMMIT_SHA_OUT} (mode=pr)"
    emit_output "has_changes" "true"
    emit_output "pr_ready" "true"
    emit_output "pr_tree_unchanged" "false"
  fi
  echo "[TIMING] Push phase took $(($(date +%s) - push_start))s"
  emit_output "delivered_branch" "${delivered_branch}"
  emit_output "base_branch" "${base_branch}"
  emit_output "commit_sha" "${COMMIT_SHA_OUT}"
}
