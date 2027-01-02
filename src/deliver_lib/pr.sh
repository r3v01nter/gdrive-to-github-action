#!/usr/bin/env bash
# shellcheck shell=bash
# Idempotent Pull Request creation, update, title sync, label application, and summary reporting.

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
  local custom_title="${CUSTOM_PR_TITLE:-}"
  custom_title="$(printf '%s' "${custom_title}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
  local pr_title="chore(sync): Google Drive delivery (${PR_COMMIT})"
  if [ -n "${custom_title}" ]; then
    pr_title="${custom_title}"
  fi
  local body_file pr_url existing_url err_file err_msg
  body_file="$(mktemp)"
  if ! PR_BASE="${pr_base}" python3 "${DELIVER_HELPERS}" build-pr-body "${body_file}"; then
    rm -f "${body_file}"
    fail_with "INVALID_INPUT" "Failed to render Pull Request body."
  fi

  if [[ "${GITHUB_REPOSITORY:-}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    local repo_owner enc_base enc_owner_head
    repo_owner="${GITHUB_REPOSITORY%%/*}"
    enc_base="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "${pr_base}")"
    enc_owner_head="$(python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "${repo_owner}:${PR_HEAD}")"
    err_file="$(mktemp)"
    if ! existing_url="$(gh api --paginate "repos/${GITHUB_REPOSITORY}/pulls?state=open&base=${enc_base}&head=${enc_owner_head}&per_page=100" --jq '.[].html_url' 2>"${err_file}")"; then
      err_msg="$(cat "${err_file}")"
      rm -f "${err_file}" "${body_file}"
      handle_gh_error "list open Pull Requests" "${err_msg}"
    fi
    rm -f "${err_file}"
    existing_url="$(printf '%s\n' "${existing_url}" | sed -n '1p')"
  else
    err_file="$(mktemp)"
    if ! existing_url="$(gh pr list --base "${pr_base}" --head "${PR_HEAD}" --state open --limit 1000 --json url,isCrossRepository --jq '[.[] | select(.isCrossRepository == false)][0].url // ""' 2>"${err_file}")"; then
      err_msg="$(cat "${err_file}")"
      rm -f "${err_file}" "${body_file}"
      handle_gh_error "list open Pull Requests" "${err_msg}"
    fi
    rm -f "${err_file}"
  fi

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
              rm -f "${err_file}" "${body_file}"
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
      if ! gh pr edit "${existing_url}" --title="${pr_title}" --body-file "${body_file}" >/dev/null 2>"${err_file}"; then
        err_msg="$(cat "${err_file}")"
        rm -f "${err_file}" "${body_file}"
        handle_gh_error "update existing Pull Request" "${err_msg}"
      fi
      rm -f "${err_file}"
      pr_url="${existing_url}"
      echo "[INFO] Updated existing PR: ${pr_url}"
    fi
  else
    local create_args=(--base "${pr_base}" --head "${PR_HEAD}" --title="${pr_title}" --body-file "${body_file}")
    if [ "${PR_DRAFT:-false}" = "true" ]; then
      create_args+=(--draft)
    fi
    err_file="$(mktemp)"
    if ! pr_url="$(gh pr create "${create_args[@]}" 2>"${err_file}")"; then
      err_msg="$(cat "${err_file}")"
      rm -f "${err_file}" "${body_file}"
      handle_gh_error "create Pull Request" "${err_msg}"
    fi
    rm -f "${err_file}"
    echo "[INFO] Created PR: ${pr_url}"
  fi
  rm -f "${body_file}"

  local lbl_applied=0 lbl_failed=0
  if [ -n "${pr_url:-}" ] && [ -n "${PR_LABELS:-}" ]; then
    local lbl_tmp lbl err_lbl safe_err_lbl
    lbl_tmp="$(mktemp)"
    if python3 "${DELIVER_HELPERS}" parse-labels "${lbl_tmp}"; then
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

  local ass_applied=0 ass_failed=0
  if [ -n "${pr_url:-}" ] && [ -n "${PR_ASSIGNEES:-}" ]; then
    local ass_tmp assignee err_ass safe_err_ass
    ass_tmp="$(mktemp)"
    if python3 "${DELIVER_HELPERS}" parse-assignees "${ass_tmp}"; then
      while IFS= read -r assignee || [ -n "${assignee}" ]; do
        [ -z "${assignee}" ] && continue
        err_file="$(mktemp)"
        if gh pr edit "${pr_url}" --add-assignee="${assignee}" >/dev/null 2>"${err_file}"; then
          ass_applied=$((ass_applied + 1))
        else
          ass_failed=$((ass_failed + 1))
          err_ass="$(cat "${err_file}")"
          safe_err_ass="$(printf '%s' "${err_ass}" | safe_log_val)"
          echo "::warning::Failed to add assignee '${assignee}' to ${pr_url}: ${safe_err_ass}"
        fi
        rm -f "${err_file}"
      done < "${ass_tmp}"
      echo "[INFO] PR assignees summary: applied=${ass_applied} failed=${ass_failed}"
      if [ "${ass_failed}" -gt 0 ]; then
        echo "::warning::Some PR assignees failed to apply on ${pr_url} (applied=${ass_applied}, failed=${ass_failed})."
      fi
    else
      echo "::warning::Skipping invalid pr_assignees value; PR delivery itself succeeded."
    fi
    rm -f "${ass_tmp}"
  fi

  local rev_applied=0 rev_failed=0
  if [ -n "${pr_url:-}" ] && [ -n "${PR_REVIEWERS:-}" ]; then
    local rev_tmp reviewer err_rev safe_err_rev
    rev_tmp="$(mktemp)"
    if python3 "${DELIVER_HELPERS}" parse-reviewers "${rev_tmp}"; then
      while IFS= read -r reviewer || [ -n "${reviewer}" ]; do
        [ -z "${reviewer}" ] && continue
        err_file="$(mktemp)"
        if gh pr edit "${pr_url}" --add-reviewer="${reviewer}" >/dev/null 2>"${err_file}"; then
          rev_applied=$((rev_applied + 1))
        else
          rev_failed=$((rev_failed + 1))
          err_rev="$(cat "${err_file}")"
          safe_err_rev="$(printf '%s' "${err_rev}" | safe_log_val)"
          echo "::warning::Failed to request reviewer '${reviewer}' on ${pr_url}: ${safe_err_rev}"
        fi
        rm -f "${err_file}"
      done < "${rev_tmp}"
      echo "[INFO] PR reviewers summary: applied=${rev_applied} failed=${rev_failed}"
      if [ "${rev_failed}" -gt 0 ]; then
        echo "::warning::Some PR reviewers failed to apply on ${pr_url} (applied=${rev_applied}, failed=${rev_failed})."
      fi
    else
      echo "::warning::Skipping invalid pr_reviewers value; PR delivery itself succeeded."
    fi
    rm -f "${rev_tmp}"
  fi

  emit_output "pr_url" "${pr_url}"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
      echo ""
      echo "Pull Request: ${pr_url}"
      if [ -n "${PR_LABELS:-}" ] || [ -n "${PR_ASSIGNEES:-}" ] || [ -n "${PR_REVIEWERS:-}" ]; then
        echo ""
        echo "| Metric | Value |"
        echo "| :--- | :--- |"
        if [ -n "${PR_LABELS:-}" ]; then
          echo "| PR labels | ${lbl_applied} applied, ${lbl_failed} failed |"
        fi
        if [ -n "${PR_ASSIGNEES:-}" ]; then
          echo "| PR assignees | ${ass_applied} applied, ${ass_failed} failed |"
        fi
        if [ -n "${PR_REVIEWERS:-}" ]; then
          echo "| PR reviewers | ${rev_applied} applied, ${rev_failed} failed |"
        fi
      fi
    } >> "${GITHUB_STEP_SUMMARY}"
  fi
}
