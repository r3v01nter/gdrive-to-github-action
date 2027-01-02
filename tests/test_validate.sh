#!/usr/bin/env bash
set -euo pipefail

# Test the real src/validate.sh script directly.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VALIDATE_SH="${REPO_ROOT}/src/validate.sh"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

VALID_SA='{"type":"service_account","project_id":"demo","client_email":"svc@demo.iam.gserviceaccount.com","private_key":"stub-key-material"}'
VALID_FOLDER="1AbCdEfGhIjKlMnOpQrStUvWxYz"

run_validate() {
  local out_file="${TMP_DIR}/out.txt"
  : > "${out_file}"
  env \
    GITHUB_OUTPUT="${out_file}" \
    GDRIVE_SA_JSON="${VALID_SA}" \
    GDRIVE_FOLDER_ID="${VALID_FOLDER}" \
    "$@" \
    bash "${VALIDATE_SH}"
}

assert_fail() {
  local name="$1"
  local pattern="$2"
  local expected_code="$3"
  shift 3
  local log
  if log="$(run_validate "$@" 2>&1)"; then
    echo "::error::[FAIL] ${name}: expected failure but exited 0"
    exit 1
  fi
  if ! printf '%s' "${log}" | grep -q "${pattern}"; then
    echo "::error::[FAIL] ${name}: missing error marker '${pattern}' in: ${log}"
    exit 1
  fi
  if ! grep -q "^error_code=${expected_code}$" "${TMP_DIR}/out.txt"; then
    echo "::error::[FAIL] ${name}: expected error_code=${expected_code}, got: $(cat "${TMP_DIR}/out.txt")"
    exit 1
  fi
  echo "[PASS] ${name}"
}

# 1. Defaults & whitespace-only target_subdir fallback
run_validate INPUT_TARGET_SUBDIR="   " VAR_TARGET_SUBDIR="notes/in" >/dev/null
grep -q '^clean_subdir=notes/in$' "${TMP_DIR}/out.txt"
grep -q '^unzip_archives=true$' "${TMP_DIR}/out.txt"
grep -q '^export_google_docs=false$' "${TMP_DIR}/out.txt"
grep -q '^google_docs_export_formats=md,csv,pptx,pdf$' "${TMP_DIR}/out.txt"
grep -q '^allow_agent_config_files=false$' "${TMP_DIR}/out.txt"
grep -q '^allow_build_config_files=false$' "${TMP_DIR}/out.txt"
echo "[PASS] whitespace-target-subdir-fallback-to-var"

run_validate INPUT_TARGET_SUBDIR="   " VAR_TARGET_SUBDIR="  " >/dev/null
grep -q '^clean_subdir=inbox/gdrive$' "${TMP_DIR}/out.txt"
echo "[PASS] whitespace-target-subdir-fallback-to-default"

# 2. Explicit booleans stay intact
run_validate RAW_UNZIP_ARCHIVES="false" RAW_EXPORT_GOOGLE_DOCS="true" RAW_EXPORT_FORMATS="MD,PDF" RAW_ALLOW_AGENT_CONFIG_FILES="true" RAW_ALLOW_BUILD_CONFIG_FILES="true" >/dev/null
grep -q '^unzip_archives=false$' "${TMP_DIR}/out.txt"
grep -q '^export_google_docs=true$' "${TMP_DIR}/out.txt"
grep -q '^google_docs_export_formats=md,pdf$' "${TMP_DIR}/out.txt"
grep -q '^allow_agent_config_files=true$' "${TMP_DIR}/out.txt"
grep -q '^allow_build_config_files=true$' "${TMP_DIR}/out.txt"
echo "[PASS] boolean-flags-and-export-formats"

# 3. Root target allowed without mirror_delete, forbidden with mirror_delete
run_validate INPUT_TARGET_SUBDIR="ROOT" >/dev/null
grep -q '^is_root_target=true$' "${TMP_DIR}/out.txt"
grep -q '^clean_subdir=$' "${TMP_DIR}/out.txt"
echo "[PASS] root-target-without-mirror-delete"

assert_fail "root-with-mirror-delete-blocked" "strictly forbidden" "INVALID_INPUT" \
  INPUT_TARGET_SUBDIR="." RAW_MIRROR_DELETE="true"

# 4. mirror_delete + max_age mutual exclusion
assert_fail "mirror-delete-plus-max-age-blocked" "cannot be combined with max_age" "INVALID_INPUT" \
  RAW_MIRROR_DELETE="true" RAW_MAX_AGE="7d"

# 5. Two-phase confirm token parsing
run_validate RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="PREVIEW" >/dev/null
grep -q '^mirror_delete_mode=PREVIEW$' "${TMP_DIR}/out.txt"
echo "[PASS] mirror-delete-preview-mode"

run_validate RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="DELETE:3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" >/dev/null
grep -q '^mirror_delete_mode=EXECUTE$' "${TMP_DIR}/out.txt"
grep -q '^expected_delete_count=3$' "${TMP_DIR}/out.txt"
grep -q '^expected_delete_hash=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef$' "${TMP_DIR}/out.txt"
echo "[PASS] mirror-delete-execute-mode"

assert_fail "legacy-16-hex-confirm-token-rejected" "Invalid confirm_mirror_delete" "INVALID_INPUT" \
  RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="DELETE:3:0123456789abcdef"

assert_fail "invalid-confirm-token" "Invalid confirm_mirror_delete" "INVALID_INPUT" \
  RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE="YES"

# 6. Protected dirs (top-level AND nested, case-insensitive) and path traversal blocked
assert_fail "protected-github-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR=".GitHub/workflows"
assert_fail "nested-protected-github-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="docs/.github/workflows"
assert_fail "nested-protected-git-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="sub/.git"
assert_fail "nested-protected-vscode-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="a/.VSCode/settings"
assert_fail "nested-protected-idea-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="proj/.idea"
assert_fail "nested-protected-husky-dir" "protected directory" "PROTECTED_PATH_BLOCKED" INPUT_TARGET_SUBDIR="pkg/.husky"
assert_fail "target-subdir-agent-dir-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR=".cursor/rules" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-nested-continue-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR="docs/.continue" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-opencode-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR=".opencode/plugins" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-agent-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR=".agent/workflows" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-agents-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR=".agents/skills" RAW_ALLOW_AGENT_CONFIG_FILES="false"
assert_fail "target-subdir-win-colon" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/a:b"
assert_fail "target-subdir-win-question" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/what?"
assert_fail "target-subdir-win-reserved" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/CON/notes"
assert_fail "target-subdir-win-reserved-ext" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/nul.txt"
assert_fail "target-subdir-win-trailing-dot" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/dir./notes"
assert_fail "target-subdir-win-trailing-space" "not Windows-safe" "WINDOWS_UNSAFE_FILENAME" \
  INPUT_TARGET_SUBDIR="docs/dir /notes"
AGENT_DIR_WARN="$(run_validate INPUT_TARGET_SUBDIR=".cursor/rules" RAW_ALLOW_AGENT_CONFIG_FILES="true" 2>&1)"
if ! printf '%s' "${AGENT_DIR_WARN}" | grep -q '::warning::allow_agent_config_files=true'; then
  echo "::error::[FAIL] target-subdir-agent-dir-opt-in missing warning: ${AGENT_DIR_WARN}"
  exit 1
fi
grep -q '^clean_subdir=\.cursor/rules$' "${TMP_DIR}/out.txt"
echo "[PASS] target-subdir-agent-dir-opt-in-warns"
assert_fail "subdir-traversal" "containing '..'" "INVALID_INPUT" INPUT_TARGET_SUBDIR="docs/../secret"

# 7. Strict GDRIVE_SA_JSON schema checks
assert_fail "sa-wrong-type" "service_account" "INVALID_INPUT" \
  GDRIVE_SA_JSON='{"type":"authorized_user","client_email":"a@b","private_key":"k"}'
assert_fail "sa-missing-email" "client_email" "INVALID_INPUT" \
  GDRIVE_SA_JSON='{"type":"service_account","private_key":"k"}'
assert_fail "sa-blank-key" "private_key" "INVALID_INPUT" \
  GDRIVE_SA_JSON='{"type":"service_account","client_email":"a@b","private_key":"   "}'

# 8. Invalid folder ID, push_mode, export format, and exempt hash blocked
assert_fail "invalid-folder-id" "Invalid GDRIVE_FOLDER_ID" "INVALID_INPUT" GDRIVE_FOLDER_ID="bad"
assert_fail "invalid-push-mode" "Invalid push_mode" "INVALID_INPUT" RAW_PUSH_MODE="force"
assert_fail "invalid-export-format" "Invalid google_docs_export_formats" "INVALID_INPUT" RAW_EXPORT_FORMATS="md,--evil"
assert_fail "invalid-exempt-sha256" "Invalid exempt_github_token_sha256" "INVALID_INPUT" RAW_EXEMPT_GH_SHA256="not-a-hash"
assert_fail "invalid-exempt-trailing-comma" "trailing comma" "INVALID_INPUT" \
  RAW_EXEMPT_GH_SHA256="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef,"

# 9. target_branch & pr_branch validation
run_validate RAW_TARGET_BRANCH="release/v1.0" RAW_PR_BRANCH="sync/release-v1" >/dev/null
grep -q '^target_branch=release/v1.0$' "${TMP_DIR}/out.txt"
grep -q '^pr_branch=sync/release-v1$' "${TMP_DIR}/out.txt"
echo "[PASS] valid-target-and-pr-branch"

assert_fail "invalid-target-branch-merge" "Invalid target_branch" "BRANCH_SAFETY_ERROR" RAW_TARGET_BRANCH="123/merge"
assert_fail "invalid-target-branch-dash" "Invalid target_branch" "BRANCH_SAFETY_ERROR" RAW_TARGET_BRANCH="-main"
assert_fail "invalid-target-branch-dotdot" "Invalid target_branch" "BRANCH_SAFETY_ERROR" RAW_TARGET_BRANCH="a..b"
assert_fail "pr-branch-matches-target-branch" "must differ from target_branch" "BRANCH_SAFETY_ERROR" \
  RAW_TARGET_BRANCH="main" RAW_PR_BRANCH="main"
assert_fail "invalid-pr-branch-merge" "Invalid pr_branch" "BRANCH_SAFETY_ERROR" RAW_PR_BRANCH="42/merge"

# 10. Auth mode mutual exclusion & WIF access token checks
run_validate >/dev/null
grep -q '^auth_mode=service_account$' "${TMP_DIR}/out.txt"
echo "[PASS] auth-mode-defaults-to-service-account"

VALID_TOK="synthetic_oauth_access_token_value_123456"
TOK_LOG="$(run_validate GDRIVE_SA_JSON="" GDRIVE_ACCESS_TOKEN="${VALID_TOK}" 2>&1)"
grep -q '^auth_mode=access_token$' "${TMP_DIR}/out.txt"
if ! printf '%s' "${TOK_LOG}" | grep -Fq "::add-mask::${VALID_TOK}"; then
  echo "::error::[FAIL] valid access token was not masked with ::add-mask::"
  exit 1
fi
if grep -Fq "${VALID_TOK}" "${TMP_DIR}/out.txt"; then
  echo "::error::[FAIL] access token leaked into GITHUB_OUTPUT"
  exit 1
fi
echo "[PASS] auth-mode-access-token-masked-not-emitted"

assert_fail "auth-both-empty" "Missing authentication" "INVALID_INPUT" \
  GDRIVE_SA_JSON="" GDRIVE_ACCESS_TOKEN=""
assert_fail "auth-both-set" "Provide exactly one" "INVALID_INPUT" \
  GDRIVE_ACCESS_TOKEN="${VALID_TOK}"
assert_fail "auth-token-too-short" "Invalid GDRIVE_ACCESS_TOKEN" "INVALID_INPUT" \
  GDRIVE_SA_JSON="" GDRIVE_ACCESS_TOKEN="short_tok"
assert_fail "auth-token-with-quote" "Invalid GDRIVE_ACCESS_TOKEN" "INVALID_INPUT" \
  GDRIVE_SA_JSON="" GDRIVE_ACCESS_TOKEN='synthetic_token_"quoted"_12345'
assert_fail "auth-token-with-newline" "Invalid GDRIVE_ACCESS_TOKEN" "INVALID_INPUT" \
  GDRIVE_SA_JSON="" GDRIVE_ACCESS_TOKEN=$'synthetic_token_line1\nline2_12345'

# 11. Shared Drive ID validation
run_validate RAW_TEAM_DRIVE_ID="0ABcDeFgHiJkLmNoPqR" >/dev/null
grep -q '^team_drive_id=0ABcDeFgHiJkLmNoPqR$' "${TMP_DIR}/out.txt"
echo "[PASS] valid-team-drive-id"
assert_fail "invalid-team-drive-id-short" "Invalid gdrive_team_drive_id" "INVALID_INPUT" RAW_TEAM_DRIVE_ID="short"
assert_fail "invalid-team-drive-id-ini" "Invalid gdrive_team_drive_id" "INVALID_INPUT" RAW_TEAM_DRIVE_ID='0ABc]injected'
assert_fail "invalid-team-drive-id-newline" "must not contain newline" "INVALID_INPUT" RAW_TEAM_DRIVE_ID=$'0ABcDeFg\nHiJk'

# 12. include_patterns / exclude_patterns validation and mirror_delete mutual exclusion
run_validate RAW_INCLUDE_PATTERNS='*.{md,txt}, drafts/**' RAW_EXCLUDE_PATTERNS=$'*.tmp\nprivate/**' >/dev/null
grep -qxF 'include_patterns=["*.{md,txt}","drafts/**"]' "${TMP_DIR}/out.txt"
grep -qxF 'exclude_patterns=["*.tmp","private/**"]' "${TMP_DIR}/out.txt"
echo "[PASS] patterns-brace-aware-json-normalization"

assert_fail "patterns-with-mirror-delete-blocked" "cannot be combined with include_patterns or exclude_patterns" "INVALID_INPUT" \
  RAW_MIRROR_DELETE="true" RAW_EXCLUDE_PATTERNS="*.tmp"
assert_fail "include-with-mirror-delete-blocked" "cannot be combined with include_patterns or exclude_patterns" "INVALID_INPUT" \
  RAW_MIRROR_DELETE="true" RAW_INCLUDE_PATTERNS="*.md"
assert_fail "patterns-control-char-blocked" "Invalid exclude_patterns" "INVALID_INPUT" \
  RAW_EXCLUDE_PATTERNS=$'good\x07bad'
MANY_RULES="$(python3 -c 'print(",".join(f"f{i}.txt" for i in range(101)))')"
assert_fail "patterns-over-100-blocked" "Invalid include_patterns" "INVALID_INPUT" \
  RAW_INCLUDE_PATTERNS="${MANY_RULES}"
LONG_RULE="$(python3 -c 'print("a" * 257)')"
assert_fail "patterns-over-256-chars-blocked" "Invalid exclude_patterns" "INVALID_INPUT" \
  RAW_EXCLUDE_PATTERNS="${LONG_RULE}"

# 13. dry_run validation
run_validate RAW_DRY_RUN="true" >/dev/null
grep -q '^dry_run=true$' "${TMP_DIR}/out.txt"
assert_fail "invalid-dry-run-bool" "Invalid boolean value for dry_run" "INVALID_INPUT" RAW_DRY_RUN="maybe"
echo "[PASS] dry-run-bool-validation"

# 14. pr_title & pr_labels validation
run_validate RAW_PR_TITLE="chore: custom sync title" RAW_PR_LABELS="sync, docs , automated" >/dev/null
grep -qxF 'pr_title=chore: custom sync title' "${TMP_DIR}/out.txt"
grep -qxF 'pr_labels=["sync","docs","automated"]' "${TMP_DIR}/out.txt"
echo "[PASS] valid-pr-title-and-labels"

assert_fail "pr-title-newline-blocked" "Invalid pr_title" "INVALID_INPUT" RAW_PR_TITLE=$'line1\nline2'
LONG_TITLE="$(python3 -c 'print("t" * 201)')"
assert_fail "pr-title-too-long-blocked" "Invalid pr_title" "INVALID_INPUT" RAW_PR_TITLE="${LONG_TITLE}"
assert_fail "pr-labels-too-many-blocked" "Invalid pr_labels" "INVALID_INPUT" RAW_PR_LABELS="l1,l2,l3,l4,l5,l6,l7,l8,l9,l10,l11"
LONG_LBL="$(python3 -c 'print("x" * 51)')"
assert_fail "pr-label-too-long-blocked" "Invalid pr_labels" "INVALID_INPUT" RAW_PR_LABELS="${LONG_LBL}"
assert_fail "pr-label-ctrl-char-blocked" "Invalid pr_labels" "INVALID_INPUT" RAW_PR_LABELS=$'ok,bad\x08lbl'

# 15. F-19: strict brace matching and leading rclone filter modifier rejection
assert_fail "patterns-unclosed-brace-blocked" "Invalid include_patterns" "INVALID_INPUT" \
  RAW_INCLUDE_PATTERNS='*.{md,txt'
assert_fail "patterns-extra-closing-brace-blocked" "Invalid exclude_patterns" "INVALID_INPUT" \
  RAW_EXCLUDE_PATTERNS='*.tmp}'
assert_fail "patterns-deep-brace-nesting-blocked" "Invalid include_patterns" "INVALID_INPUT" \
  RAW_INCLUDE_PATTERNS='a/{b/{c/{d/{e}}}}'
assert_fail "patterns-leading-plus-modifier-blocked" "Invalid include_patterns" "INVALID_INPUT" \
  RAW_INCLUDE_PATTERNS='+ secret.txt'
assert_fail "patterns-leading-comment-blocked" "Invalid exclude_patterns" "INVALID_INPUT" \
  RAW_EXCLUDE_PATTERNS='# comment'
assert_fail "patterns-leading-semicolon-blocked" "Invalid exclude_patterns" "INVALID_INPUT" \
  RAW_EXCLUDE_PATTERNS='; comment'
assert_fail "patterns-leading-minus-modifier-blocked" "Invalid include_patterns" "INVALID_INPUT" \
  RAW_INCLUDE_PATTERNS='- *.md'
assert_fail "patterns-leading-bang-modifier-blocked" "Invalid exclude_patterns" "INVALID_INPUT" \
  RAW_EXCLUDE_PATTERNS='! keep.md'

# 16. F-17: mask_secret escapes %, CR, and LF for ::add-mask:: and masks SA private_key lines
PCT_TOK=$'synthetic%tok\nline2_123456'
PCT_LOG="$(run_validate GDRIVE_SA_JSON="" GDRIVE_ACCESS_TOKEN="${PCT_TOK}" 2>&1 || true)"
if ! printf '%s\n' "${PCT_LOG}" | grep -Fq '::add-mask::synthetic%25tok%0Aline2_123456'; then
  echo "::error::[FAIL] mask_secret did not escape % and newline: ${PCT_LOG}"
  exit 1
fi
SA_MASK_LOG="$(run_validate GDRIVE_SA_JSON='{"type":"service_account","client_email":"svc@demo.iam.gserviceaccount.com","private_key":"pk_line_1\npk_line%2"}' 2>&1)"
if ! printf '%s\n' "${SA_MASK_LOG}" | grep -Fq '::add-mask::pk_line_1'; then
  echo "::error::[FAIL] SA private_key line 1 was not masked"
  exit 1
fi
if ! printf '%s\n' "${SA_MASK_LOG}" | grep -Fq '::add-mask::pk_line%252'; then
  echo "::error::[FAIL] SA private_key line 2 was not escaped and masked"
  exit 1
fi
if ! printf '%s\n' "${SA_MASK_LOG}" | grep -Fq '::add-mask::pk_line_1\npk_line%252'; then
  echo "::error::[FAIL] SA JSON-escaped private_key was not masked: ${SA_MASK_LOG}"
  exit 1
fi
echo "[PASS] f17-token-redaction-escaping-and-sa-pk"

# 18. Task #21: .gitea, .forgejo, .buildkite target_subdir blocked
assert_fail "protected-gitea-target-subdir" "protected directory" "PROTECTED_PATH_BLOCKED" \
  INPUT_TARGET_SUBDIR=".gitea/workflows"
assert_fail "protected-forgejo-target-subdir" "protected directory" "PROTECTED_PATH_BLOCKED" \
  INPUT_TARGET_SUBDIR=".forgejo/workflows"
assert_fail "protected-buildkite-target-subdir" "protected directory" "PROTECTED_PATH_BLOCKED" \
  INPUT_TARGET_SUBDIR=".buildkite"
echo "[PASS] task21-ci-dirs-target-subdir-blocked"

# 17. Task #20: empty {}, unclosed [, valid [a-z].md, allow_build_config_files, new protected target_subdirs, CONFIRM_DEL escaping
assert_fail "patterns-empty-braces-blocked" "Invalid include_patterns" "INVALID_INPUT" \
  RAW_INCLUDE_PATTERNS='*.{}'
assert_fail "patterns-unclosed-bracket-blocked" "Invalid exclude_patterns" "INVALID_INPUT" \
  RAW_EXCLUDE_PATTERNS='[abc'
run_validate RAW_INCLUDE_PATTERNS='[a-z].md' >/dev/null
grep -qxF 'include_patterns=["[a-z].md"]' "${TMP_DIR}/out.txt"
echo "[PASS] m14-patterns-bracket-and-empty-brace-checks"

assert_fail "invalid-allow-build-config-bool" "Invalid boolean value for allow_build_config_files" "INVALID_INPUT" \
  RAW_ALLOW_BUILD_CONFIG_FILES="yes"
assert_fail "protected-gitconfig-target-subdir" "protected directory" "PROTECTED_PATH_BLOCKED" \
  INPUT_TARGET_SUBDIR=".gitconfig"
assert_fail "protected-code-workspace-target-subdir" "protected directory" "PROTECTED_PATH_BLOCKED" \
  INPUT_TARGET_SUBDIR="dir/app.code-workspace"
assert_fail "protected-pip-conf-target-subdir" "protected directory" "PROTECTED_PATH_BLOCKED" \
  INPUT_TARGET_SUBDIR=".pip/pip.conf"
assert_fail "agent-trae-target-subdir-blocked" "AI agent config directory" "AGENT_CONFIG_BLOCKED" \
  INPUT_TARGET_SUBDIR=".trae/rules" RAW_ALLOW_AGENT_CONFIG_FILES="false"
echo "[PASS] m07-validate-new-protected-and-build-flag"

CONFIRM_INJ_LOG="$(run_validate RAW_MIRROR_DELETE="true" RAW_CONFIRM_MIRROR_DELETE='::evil%bad' 2>&1 || true)"
if printf '%s\n' "${CONFIRM_INJ_LOG}" | grep -Eq '^::evil'; then
  echo "::error::[FAIL] confirm_mirror_delete emitted raw workflow command"
  exit 1
fi
if ! printf '%s\n' "${CONFIRM_INJ_LOG}" | grep -Fq '%25bad'; then
  echo "::error::[FAIL] confirm_mirror_delete was not percent-escaped: ${CONFIRM_INJ_LOG}"
  exit 1
fi
echo "[PASS] m14-confirm-mirror-delete-sanitized"

# 19. Task #34: Prerequisite host command checks
make_min_bin() {
  local dir="$1"
  shift
  rm -rf "${dir}"
  mkdir -p "${dir}"
  local skip=" $* "
  local tool src
  for tool in bash python3 grep sed tr awk cut cat rm dirname env printf mkdir ls head tail sort wc curl unzip git rsync gh; do
    case "${skip}" in
      *" ${tool} "*) continue ;;
    esac
    if src="$(command -v "${tool}" 2>/dev/null)"; then
      ln -sf "${src}" "${dir}/${tool}"
    fi
  done
}

MINBIN="${TMP_DIR}/minbin"
make_min_bin "${MINBIN}" curl
assert_fail "prereq-missing-curl" "Missing required command 'curl'" "INVALID_INPUT" PATH="${MINBIN}"

make_min_bin "${MINBIN}" rsync
assert_fail "prereq-missing-rsync-when-not-dry-run" "Missing required command 'rsync'" "INVALID_INPUT" \
  PATH="${MINBIN}" RAW_DRY_RUN="false"

make_min_bin "${MINBIN}" gh
assert_fail "prereq-missing-gh-when-pr-mode" "Missing required command 'gh'" "INVALID_INPUT" \
  PATH="${MINBIN}" RAW_PUSH_MODE="pr" RAW_DRY_RUN="false"

make_min_bin "${MINBIN}" git rsync gh
run_validate PATH="${MINBIN}" RAW_PUSH_MODE="pr" RAW_DRY_RUN="true" >/dev/null
grep -q '^dry_run=true$' "${TMP_DIR}/out.txt"
echo "[PASS] task34-prereq-host-command-checks"

# 20. Task #34: .gdrive-sync-ignore blocked as target_subdir
assert_fail "protected-gdrive-sync-ignore-target-subdir" "protected directory" "PROTECTED_PATH_BLOCKED" \
  INPUT_TARGET_SUBDIR=".gdrive-sync-ignore"
echo "[PASS] task34-gdrive-sync-ignore-subdir-blocked"

# 21. v1.5.0: pr_draft, pr_assignees, pr_reviewers, max_depth validation
run_validate \
  RAW_PR_DRAFT="true" \
  RAW_PR_ASSIGNEES='octocat, @me' \
  RAW_PR_REVIEWERS='["alice","my-org/sec_team"]' \
  RAW_MAX_DEPTH="2" >/dev/null
grep -q '^pr_draft=true$' "${TMP_DIR}/out.txt"
grep -qxF 'pr_assignees=["octocat","@me"]' "${TMP_DIR}/out.txt"
grep -qxF 'pr_reviewers=["alice","my-org/sec_team"]' "${TMP_DIR}/out.txt"
grep -q '^max_depth=2$' "${TMP_DIR}/out.txt"
run_validate RAW_MAX_DEPTH="1" >/dev/null
grep -q '^max_depth=1$' "${TMP_DIR}/out.txt"
run_validate RAW_MAX_DEPTH="20" >/dev/null
grep -q '^max_depth=20$' "${TMP_DIR}/out.txt"
echo "[PASS] v150-valid-pr-draft-actors-and-max-depth"

assert_fail "invalid-pr-draft-bool" "Invalid boolean value for pr_draft" "INVALID_INPUT" RAW_PR_DRAFT="yes"
assert_fail "invalid-pr-assignee-flag" "Invalid pr_assignees" "INVALID_INPUT" RAW_PR_ASSIGNEES="-evil"
assert_fail "invalid-pr-assignee-ctrl" "Invalid pr_assignees" "INVALID_INPUT" RAW_PR_ASSIGNEES=$'ok,\x07bad'
assert_fail "invalid-pr-assignee-over10" "Invalid pr_assignees" "INVALID_INPUT" RAW_PR_ASSIGNEES="u1,u2,u3,u4,u5,u6,u7,u8,u9,u10,u11"
assert_fail "invalid-pr-reviewer-at-me" "Invalid pr_reviewers" "INVALID_INPUT" RAW_PR_REVIEWERS="@me"
assert_fail "invalid-pr-reviewer-flag" "Invalid pr_reviewers" "INVALID_INPUT" RAW_PR_REVIEWERS="--add-label"
assert_fail "invalid-max-depth-zero" "Invalid max_depth" "INVALID_INPUT" RAW_MAX_DEPTH="0"
assert_fail "invalid-max-depth-21" "Invalid max_depth" "INVALID_INPUT" RAW_MAX_DEPTH="21"
assert_fail "invalid-max-depth-float" "Invalid max_depth" "INVALID_INPUT" RAW_MAX_DEPTH="1.5"
assert_fail "invalid-max-depth-alpha" "Invalid max_depth" "INVALID_INPUT" RAW_MAX_DEPTH="abc"
assert_fail "max-depth-with-mirror-delete-blocked" "cannot be combined with max_depth" "INVALID_INPUT" \
  RAW_MIRROR_DELETE="true" RAW_MAX_DEPTH="1"

echo "All validate.sh tests passed."
