#!/usr/bin/env bash
set -euo pipefail

# Validate required secrets and normalize Action options.
# Writes validated values (and machine-readable error_code on failure) to
# GITHUB_OUTPUT when set.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILTER_RULES_PY="${SCRIPT_DIR}/filter_rules.py"

emit_output() {
  local key="$1"
  local value="$2"
  if [[ "${value}" == *$'\n'* || "${value}" == *$'\r'* ]]; then
    echo "::error::Internal validation error: output '${key}' contains newline characters."
    exit 1
  fi
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf '%s=%s\n' "${key}" "${value}" >> "${GITHUB_OUTPUT}"
  else
    printf '%s=%s\n' "${key}" "${value}"
  fi
}

fail_with() {
  local code="$1"
  local msg="$2"
  emit_output "error_code" "${code}"
  echo "::error::${msg}"
  exit 1
}

safe_log_val() {
  local val="$1"
  printf '%s' "${val}" | python3 -c '
import re, sys
s = sys.stdin.read()
s = s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
s = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", s)
if s.startswith("::"):
    s = "\\" + s
sys.stdout.write(s)
'
}

normalize_bool() {
  local name="$1"
  local raw="$2"
  local default_val="$3"
  local cleaned
  cleaned="$(printf '%s' "${raw}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
  if [ -z "${cleaned}" ]; then
    cleaned="${default_val}"
  fi
  if [ "${cleaned}" != "true" ] && [ "${cleaned}" != "false" ]; then
    emit_output "error_code" "INVALID_INPUT"
    echo "::error::Invalid boolean value for ${name}='${cleaned}' (expected 'true' or 'false')." >&2
    exit 1
  fi
  printf '%s' "${cleaned}"
}

validate_branch_name() {
  local label="$1"
  local val="$2"
  if [[ "${val}" == -* || "${val}" == */merge || "${val}" == *..* ]]; then
    fail_with "BRANCH_SAFETY_ERROR" "Invalid ${label} '${val}'."
  fi
  if command -v git >/dev/null 2>&1; then
    if ! git check-ref-format --branch "${val}" >/dev/null 2>&1; then
      fail_with "BRANCH_SAFETY_ERROR" "Invalid git branch name for ${label}='${val}'."
    fi
  elif ! printf '%s' "${val}" | grep -Eq '^[A-Za-z0-9._/-]+$'; then
    fail_with "BRANCH_SAFETY_ERROR" "Invalid branch name for ${label}='${val}'."
  fi
}

mask_secret() {
  local val="$1"
  [ -z "${val}" ] && return 0
  local escaped
  escaped="$(printf '%s' "${val}" | python3 -c 'import sys; s = sys.stdin.read(); print(s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))')"
  printf '::add-mask::%s\n' "${escaped}"
}

if ! command -v python3 >/dev/null 2>&1; then
  fail_with "INVALID_INPUT" "Missing required command 'python3' on runner."
fi

if [ -n "${GDRIVE_ACCESS_TOKEN:-}" ]; then
  mask_secret "${GDRIVE_ACCESS_TOKEN}"
fi

SA_NONEMPTY=false
TOK_NONEMPTY=false
if printf '%s' "${GDRIVE_SA_JSON:-}" | grep -q '[^[:space:]]'; then
  SA_NONEMPTY=true
fi
if printf '%s' "${GDRIVE_ACCESS_TOKEN:-}" | grep -q '[^[:space:]]'; then
  TOK_NONEMPTY=true
fi

if [ "${SA_NONEMPTY}" = "true" ] && [ "${TOK_NONEMPTY}" = "true" ]; then
  fail_with "INVALID_INPUT" "Provide exactly one of GDRIVE_SA_JSON or GDRIVE_ACCESS_TOKEN (both were set)."
fi
if [ "${SA_NONEMPTY}" = "false" ] && [ "${TOK_NONEMPTY}" = "false" ]; then
  fail_with "INVALID_INPUT" "Missing authentication credentials: provide either GDRIVE_SA_JSON or GDRIVE_ACCESS_TOKEN."
fi

if [ "${TOK_NONEMPTY}" = "true" ]; then
  if ! python3 - << 'PYTOK' >/dev/null 2>&1
import os
import sys

tok = os.environ["GDRIVE_ACCESS_TOKEN"]
if len(tok) < 20:
    sys.exit(1)
if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch in ('"', "\\") for ch in tok):
    sys.exit(1)
PYTOK
  then
    fail_with "INVALID_INPUT" "Invalid GDRIVE_ACCESS_TOKEN format (must be at least 20 chars with no whitespace, control chars, quotes, or backslashes)."
  fi
  AUTH_MODE="access_token"
else
  if ! python3 - << 'PYSA' >/dev/null 2>&1
import json
import os
import sys

data = json.loads(os.environ["GDRIVE_SA_JSON"])
if not isinstance(data, dict):
    sys.exit(1)
if data.get("type") != "service_account":
    sys.exit(1)
for key in ("client_email", "private_key"):
    val = data.get(key)
    if not isinstance(val, str) or not val.strip():
        sys.exit(1)
PYSA
  then
    fail_with "INVALID_INPUT" "GDRIVE_SA_JSON must be a valid Google Cloud Service Account JSON object with type='service_account', client_email, and private_key."
  fi
  AUTH_MODE="service_account"
  while IFS= read -r pk_line; do
    [ -n "${pk_line}" ] && mask_secret "${pk_line}"
  done < <(python3 - << 'PYMASKPK'
import json, os
pk = json.loads(os.environ["GDRIVE_SA_JSON"])["private_key"]
for line in pk.splitlines():
    if line:
        print(line)
escaped = json.dumps(pk)[1:-1]
if escaped:
    print(escaped)
PYMASKPK
  )
fi

if [ -z "${GDRIVE_FOLDER_ID:-}" ]; then
  fail_with "INVALID_INPUT" "Missing required input/secret GDRIVE_FOLDER_ID."
fi

CLEAN_FOLDER_ID="$(printf '%s' "${GDRIVE_FOLDER_ID}" | tr -d '[:space:]')"
if ! printf '%s' "${CLEAN_FOLDER_ID}" | grep -Eq '^[A-Za-z0-9_-]{10,128}$'; then
  fail_with "INVALID_INPUT" "Invalid GDRIVE_FOLDER_ID format (expected Google Drive folder ID, 10-128 URL-safe chars)."
fi

if [[ "${RAW_TEAM_DRIVE_ID:-}" == *$'\n'* || "${RAW_TEAM_DRIVE_ID:-}" == *$'\r'* ]]; then
  fail_with "INVALID_INPUT" "gdrive_team_drive_id must not contain newline characters."
fi
CLEAN_TEAM_DRIVE_ID="$(printf '%s' "${RAW_TEAM_DRIVE_ID:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
if [ -n "${CLEAN_TEAM_DRIVE_ID}" ]; then
  if ! printf '%s' "${CLEAN_TEAM_DRIVE_ID}" | grep -Eq '^[A-Za-z0-9_-]{8,128}$'; then
    fail_with "INVALID_INPUT" "Invalid gdrive_team_drive_id format (expected 8-128 URL-safe chars)."
  fi
fi

UNZIP_ARCHIVES="$(normalize_bool "unzip_archives" "${RAW_UNZIP_ARCHIVES:-}" "true")"
EXPORT_GOOGLE_DOCS="$(normalize_bool "export_google_docs" "${RAW_EXPORT_GOOGLE_DOCS:-}" "false")"
DEBUG_LISTING="$(normalize_bool "debug_listing" "${RAW_DEBUG_LISTING:-}" "false")"
MIRROR_DELETE="$(normalize_bool "mirror_delete" "${RAW_MIRROR_DELETE:-}" "false")"
SKIP_NESTED_ZIPS="$(normalize_bool "skip_nested_zips" "${RAW_SKIP_NESTED_ZIPS:-}" "false")"
ALLOW_AGENT_CONFIG_FILES="$(normalize_bool "allow_agent_config_files" "${RAW_ALLOW_AGENT_CONFIG_FILES:-}" "false")"
ALLOW_BUILD_CONFIG_FILES="$(normalize_bool "allow_build_config_files" "${RAW_ALLOW_BUILD_CONFIG_FILES:-}" "false")"
DRY_RUN="$(normalize_bool "dry_run" "${RAW_DRY_RUN:-}" "false")"
PR_DRAFT="$(normalize_bool "pr_draft" "${RAW_PR_DRAFT:-}" "false")"

parse_patterns() {
  local label="$1"
  local raw_env="$2"
  local parsed
  if ! parsed="$(python3 "${FILTER_RULES_PY}" validate "${label}" "${raw_env}")"; then
    emit_output "error_code" "INVALID_INPUT"
    echo "::error::Invalid ${label} (check control characters, braces, brackets, modifiers, max 100 rules, and max 256 chars per rule)." >&2
    exit 1
  fi
  printf '%s' "${parsed}"
}

CLEAN_INCLUDE_PATTERNS="$(parse_patterns "include_patterns" "RAW_INCLUDE_PATTERNS")"
CLEAN_EXCLUDE_PATTERNS="$(parse_patterns "exclude_patterns" "RAW_EXCLUDE_PATTERNS")"
if [ "${MIRROR_DELETE}" = "true" ] && { [ -n "${CLEAN_INCLUDE_PATTERNS}" ] || [ -n "${CLEAN_EXCLUDE_PATTERNS}" ]; }; then
  fail_with "INVALID_INPUT" "mirror_delete=true cannot be combined with include_patterns or exclude_patterns (would delete excluded files)."
fi

CLEAN_EXPORT_FORMATS="$(printf '%s' "${RAW_EXPORT_FORMATS:-md,csv,pptx,pdf}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
if [ -z "${CLEAN_EXPORT_FORMATS}" ]; then
  CLEAN_EXPORT_FORMATS="md,csv,pptx,pdf"
fi
ALLOWED_FORMATS_RE='^(md|docx|xlsx|pptx|pdf|txt|csv|tsv|html|rtf|odt|ods|odp|epub|svg|png|jpg|jpeg)(,(md|docx|xlsx|pptx|pdf|txt|csv|tsv|html|rtf|odt|ods|odp|epub|svg|png|jpg|jpeg))*$'
if ! printf '%s' "${CLEAN_EXPORT_FORMATS}" | grep -Eq "${ALLOWED_FORMATS_RE}"; then
  fail_with "INVALID_INPUT" "Invalid google_docs_export_formats='${CLEAN_EXPORT_FORMATS}' (expected comma-separated formats such as md,csv,pptx,pdf)."
fi

CLEAN_PUSH_MODE="$(printf '%s' "${RAW_PUSH_MODE:-direct}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
if [ -z "${CLEAN_PUSH_MODE}" ]; then
  CLEAN_PUSH_MODE="direct"
fi
if [ "${CLEAN_PUSH_MODE}" != "direct" ] && [ "${CLEAN_PUSH_MODE}" != "pr" ]; then
  fail_with "INVALID_INPUT" "Invalid push_mode='${CLEAN_PUSH_MODE}' (expected 'direct' or 'pr')."
fi

for req_cmd in curl unzip; do
  if ! command -v "${req_cmd}" >/dev/null 2>&1; then
    fail_with "INVALID_INPUT" "Missing required command '${req_cmd}' on runner."
  fi
done
if [ "${DRY_RUN}" != "true" ]; then
  for req_cmd in git rsync; do
    if ! command -v "${req_cmd}" >/dev/null 2>&1; then
      fail_with "INVALID_INPUT" "Missing required command '${req_cmd}' on runner (required when dry_run=false)."
    fi
  done
  if [ "${CLEAN_PUSH_MODE}" = "pr" ] && ! command -v gh >/dev/null 2>&1; then
    fail_with "INVALID_INPUT" "Missing required command 'gh' on runner (required when push_mode=pr and dry_run=false)."
  fi
fi

CLEAN_EXEMPT="$(printf '%s' "${RAW_EXEMPT_GH_SHA256:-}" | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]')"
if [ -n "${CLEAN_EXEMPT}" ]; then
  IFS=',' read -r -a EXEMPT_ARR <<< "${CLEAN_EXEMPT}"
  for h in "${EXEMPT_ARR[@]}"; do
    if ! printf '%s' "${h}" | grep -Eq '^[0-9a-f]{64}$'; then
      fail_with "INVALID_INPUT" "Invalid exempt_github_token_sha256 entry (expected 64-char hex SHA256)."
    fi
  done
  if [[ "${CLEAN_EXEMPT}" == *, ]]; then
    fail_with "INVALID_INPUT" "Invalid exempt_github_token_sha256 entry (trailing comma not allowed)."
  fi
fi

CONFIRM_DEL="$(printf '%s' "${RAW_CONFIRM_MIRROR_DELETE:-}" | tr -d '[:space:]')"
if [ "${MIRROR_DELETE}" = "true" ]; then
  if [ -z "${CONFIRM_DEL}" ] || [ "${CONFIRM_DEL}" = "PREVIEW" ]; then
    MIRROR_DELETE_MODE="PREVIEW"
    EXPECTED_DELETE_COUNT="0"
    EXPECTED_DELETE_HASH=""
    echo "[INFO] mirror_delete=true in PREVIEW mode (dry-run only, no files will be deleted)."
  elif printf '%s' "${CONFIRM_DEL}" | grep -Eq '^DELETE:[1-9][0-9]*:[0-9a-f]{64}$'; then
    MIRROR_DELETE_MODE="EXECUTE"
    EXPECTED_DELETE_COUNT="$(printf '%s' "${CONFIRM_DEL}" | cut -d':' -f2)"
    EXPECTED_DELETE_HASH="$(printf '%s' "${CONFIRM_DEL}" | cut -d':' -f3)"
    echo "[INFO] mirror_delete=true armed for snapshot DELETE:${EXPECTED_DELETE_COUNT}:${EXPECTED_DELETE_HASH}"
  else
    fail_with "INVALID_INPUT" "Invalid confirm_mirror_delete='$(safe_log_val "${CONFIRM_DEL}")'. Use empty/'PREVIEW' first, then 'DELETE:<count>:<sha256_64>'."
  fi
else
  MIRROR_DELETE_MODE="OFF"
  EXPECTED_DELETE_COUNT="0"
  EXPECTED_DELETE_HASH=""
fi

CLEAN_MAX_AGE="$(printf '%s' "${RAW_MAX_AGE:-}" | tr -d '[:space:]')"
if [ -n "${CLEAN_MAX_AGE}" ]; then
  if ! printf '%s' "${CLEAN_MAX_AGE}" | grep -Eq '^[0-9]+(ms|s|m|h|d|w|M|y)$'; then
    fail_with "INVALID_INPUT" "Invalid max_age format '${CLEAN_MAX_AGE}' (expected e.g. 24h, 7d, 30m)."
  fi
  if [ "${MIRROR_DELETE}" = "true" ]; then
    fail_with "INVALID_INPUT" "mirror_delete=true cannot be combined with max_age (would delete older files)."
  fi
fi

CLEAN_MAX_DEPTH="$(printf '%s' "${RAW_MAX_DEPTH:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
if [[ "${RAW_MAX_DEPTH:-}" == *$'\n'* || "${RAW_MAX_DEPTH:-}" == *$'\r'* ]]; then
  fail_with "INVALID_INPUT" "max_depth must not contain newline characters."
fi
if [ -n "${CLEAN_MAX_DEPTH}" ]; then
  if ! printf '%s' "${CLEAN_MAX_DEPTH}" | grep -Eq '^([1-9]|1[0-9]|20)$'; then
    fail_with "INVALID_INPUT" "Invalid max_depth='${CLEAN_MAX_DEPTH}' (expected positive integer between 1 and 20)."
  fi
  if [ "${MIRROR_DELETE}" = "true" ]; then
    fail_with "INVALID_INPUT" "mirror_delete=true cannot be combined with max_depth (would delete deeper files)."
  fi
fi

# Trim whitespace BEFORE fallback so whitespace-only input falls through cleanly to VAR/default.
DEFAULT_SUBDIR="inbox/gdrive"
if [[ "${INPUT_TARGET_SUBDIR:-}" == *$'\n'* || "${INPUT_TARGET_SUBDIR:-}" == *$'\r'* ]]; then
  fail_with "INVALID_INPUT" "target_subdir must not contain newline characters."
fi
if [[ "${VAR_TARGET_SUBDIR:-}" == *$'\n'* || "${VAR_TARGET_SUBDIR:-}" == *$'\r'* ]]; then
  fail_with "INVALID_INPUT" "TARGET_SUBDIR variable must not contain newline characters."
fi

TRIM_INPUT="$(printf '%s' "${INPUT_TARGET_SUBDIR:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
TRIM_VAR="$(printf '%s' "${VAR_TARGET_SUBDIR:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
if [ -n "${TRIM_INPUT}" ]; then
  TRIMMED_SUBDIR="${TRIM_INPUT}"
elif [ -n "${TRIM_VAR}" ]; then
  TRIMMED_SUBDIR="${TRIM_VAR}"
else
  TRIMMED_SUBDIR="${DEFAULT_SUBDIR}"
fi

if [ "${TRIMMED_SUBDIR}" = "." ] || [ "${TRIMMED_SUBDIR}" = "ROOT" ] || [ "${TRIMMED_SUBDIR}" = "root" ]; then
  if [ "${MIRROR_DELETE}" = "true" ]; then
    fail_with "INVALID_INPUT" "mirror_delete=true is strictly forbidden when target directory is repository root."
  fi
  IS_ROOT_TARGET="true"
  CLEAN_SUBDIR=""
  echo "[INFO] Target directory explicitly set to repository root."
else
  CLEAN_SUBDIR="$(printf '%s' "${TRIMMED_SUBDIR}" | sed 's#\\#/#g; s#//*#/#g; s#^\(\./\)*##; s#^/*##; s#/*$##')"
  if [ -z "${CLEAN_SUBDIR}" ]; then
    fail_with "INVALID_INPUT" "Target directory resolved to empty. Set target_subdir or pass '.' / 'ROOT' explicitly."
  fi
  if printf '%s' "${CLEAN_SUBDIR}" | grep -Eq '(^|/)\.\.(/|$)'; then
    fail_with "INVALID_INPUT" "Invalid target_subdir containing '..': ${CLEAN_SUBDIR}"
  fi
  CLEAN_SUBDIR_LOWER="$(printf '%s' "${CLEAN_SUBDIR}" | tr '[:upper:]' '[:lower:]')"
  if printf '%s' "${CLEAN_SUBDIR_LOWER}" | grep -Eq '(^|/)(\.git|\.github|\.gitea|\.forgejo|\.buildkite|\.vscode|\.devcontainer|\.idea|\.husky|\.githooks|\.direnv|\.circleci|\.zed|\.gitconfig|\.lldbinit|\.pre-commit-config\.yaml|\.gitlab-ci\.yml|jenkinsfile|\.gdrive-sync-ignore)(/|$)' || \
     printf '%s' "${CLEAN_SUBDIR_LOWER}" | grep -Eq '\.code-workspace(/|$)' || \
     printf '%s' "${CLEAN_SUBDIR_LOWER}" | grep -Eq '(^|/)\.pip/pip\.conf(/|$)'; then
    fail_with "PROTECTED_PATH_BLOCKED" "target_subdir cannot point into protected directory: ${CLEAN_SUBDIR}"
  fi
  if ! python3 - "${CLEAN_SUBDIR}" << 'PYWIN'
import sys

reserved = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
forbidden = set('<>:"|?*')
for part in sys.argv[1].split("/"):
    if any(ord(ch) < 0x20 or ch in forbidden for ch in part):
        sys.stderr.write(f"segment contains forbidden Windows/control character: {part!r}\n")
        sys.exit(1)
    if part.endswith(" ") or part.endswith("."):
        sys.stderr.write(f"segment ends with trailing space or dot: {part!r}\n")
        sys.exit(1)
    stem = part.split(".", 1)[0].rstrip(" ").upper()
    if stem in reserved:
        sys.stderr.write(f"segment uses reserved Windows device name ({stem}): {part!r}\n")
        sys.exit(1)
PYWIN
  then
    fail_with "WINDOWS_UNSAFE_FILENAME" "target_subdir is not Windows-safe: ${CLEAN_SUBDIR}"
  fi
  if printf '%s' "${CLEAN_SUBDIR_LOWER}" | grep -Eq '(^|/)(\.cursor|\.claude|\.gemini|\.windsurf|\.cline|\.roo|\.codex|\.continue|\.junie|\.kiro|\.amazonq|\.opencode|\.agent|\.agents|\.trae)(/|$)'; then
    if [ "${ALLOW_AGENT_CONFIG_FILES}" != "true" ]; then
      fail_with "AGENT_CONFIG_BLOCKED" "target_subdir cannot point into AI agent config directory when allow_agent_config_files=false: ${CLEAN_SUBDIR}"
    fi
    echo "::warning::allow_agent_config_files=true — target_subdir points into AI agent config directory: ${CLEAN_SUBDIR}"
  fi
  IS_ROOT_TARGET="false"
  echo "[INFO] Target directory: ${CLEAN_SUBDIR}"
fi

if [[ "${RAW_TARGET_BRANCH:-}" == *$'\n'* || "${RAW_TARGET_BRANCH:-}" == *$'\r'* ]]; then
  fail_with "BRANCH_SAFETY_ERROR" "target_branch must not contain newline characters."
fi
CLEAN_TARGET_BRANCH="$(printf '%s' "${RAW_TARGET_BRANCH:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
if [ -n "${CLEAN_TARGET_BRANCH}" ]; then
  validate_branch_name "target_branch" "${CLEAN_TARGET_BRANCH}"
fi

if [[ "${RAW_PR_BRANCH:-}" == *$'\n'* || "${RAW_PR_BRANCH:-}" == *$'\r'* ]]; then
  fail_with "BRANCH_SAFETY_ERROR" "pr_branch must not contain newline characters."
fi
CLEAN_PR_BRANCH="$(printf '%s' "${RAW_PR_BRANCH:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
if [ -n "${CLEAN_PR_BRANCH}" ]; then
  validate_branch_name "pr_branch" "${CLEAN_PR_BRANCH}"
  if [ -n "${CLEAN_TARGET_BRANCH}" ] && [ "${CLEAN_PR_BRANCH}" = "${CLEAN_TARGET_BRANCH}" ]; then
    fail_with "BRANCH_SAFETY_ERROR" "pr_branch ('${CLEAN_PR_BRANCH}') must differ from target_branch."
  fi
fi

CLEAN_PR_TITLE=""
if [ -n "${RAW_PR_TITLE:-}" ]; then
  if ! CLEAN_PR_TITLE="$(python3 - << 'PYPRTITLE'
import os
import sys

raw = os.environ.get("RAW_PR_TITLE", "")
if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
    sys.stderr.write("pr_title contains control characters or newlines\n")
    sys.exit(1)
trimmed = raw.strip()
if len(trimmed) > 200:
    sys.stderr.write(f"pr_title exceeds max length of 200 chars ({len(trimmed)})\n")
    sys.exit(1)
sys.stdout.write(trimmed)
PYPRTITLE
  )"; then
    fail_with "INVALID_INPUT" "Invalid pr_title (must be single-line, no control chars, max 200 chars)."
  fi
fi

CLEAN_PR_LABELS=""
if [ -n "${RAW_PR_LABELS:-}" ]; then
  if ! CLEAN_PR_LABELS="$(python3 - << 'PYPRLBL'
import json
import os
import sys

raw = os.environ.get("RAW_PR_LABELS", "")
if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
    sys.stderr.write("pr_labels contains control characters or newlines\n")
    sys.exit(1)
labels = [part.strip() for part in raw.split(",") if part.strip()]
if len(labels) > 10:
    sys.stderr.write(f"pr_labels exceeds max count of 10 ({len(labels)})\n")
    sys.exit(1)
for lbl in labels:
    if len(lbl) > 50:
        sys.stderr.write(f"pr_labels entry exceeds max length of 50 chars: {lbl!r}\n")
        sys.exit(1)
if labels:
    sys.stdout.write(json.dumps(labels, separators=(",", ":")))
PYPRLBL
  )"; then
    fail_with "INVALID_INPUT" "Invalid pr_labels (no control chars, max 10 labels, max 50 chars each)."
  fi
fi

CLEAN_PR_ASSIGNEES=""
if [ -n "${RAW_PR_ASSIGNEES:-}" ]; then
  if ! CLEAN_PR_ASSIGNEES="$(python3 - "${SCRIPT_DIR}/deliver_lib" << 'PYPRASS'
import json, os, sys
sys.path.insert(0, sys.argv[1])
import helpers
items = helpers.parse_assignees(os.environ.get("RAW_PR_ASSIGNEES", ""))
if items:
    sys.stdout.write(json.dumps(items, separators=(",", ":")))
PYPRASS
  )"; then
    fail_with "INVALID_INPUT" "Invalid pr_assignees (expected comma-separated or JSON array of GitHub usernames or '@me', max 10)."
  fi
fi

CLEAN_PR_REVIEWERS=""
if [ -n "${RAW_PR_REVIEWERS:-}" ]; then
  if ! CLEAN_PR_REVIEWERS="$(python3 - "${SCRIPT_DIR}/deliver_lib" << 'PYPRREV'
import json, os, sys
sys.path.insert(0, sys.argv[1])
import helpers
items = helpers.parse_reviewers(os.environ.get("RAW_PR_REVIEWERS", ""))
if items:
    sys.stdout.write(json.dumps(items, separators=(",", ":")))
PYPRREV
  )"; then
    fail_with "INVALID_INPUT" "Invalid pr_reviewers (expected comma-separated or JSON array of GitHub usernames or 'org/team-slug', max 10)."
  fi
fi

emit_output "auth_mode" "${AUTH_MODE}"
emit_output "team_drive_id" "${CLEAN_TEAM_DRIVE_ID}"
emit_output "include_patterns" "${CLEAN_INCLUDE_PATTERNS}"
emit_output "exclude_patterns" "${CLEAN_EXCLUDE_PATTERNS}"
emit_output "dry_run" "${DRY_RUN}"
emit_output "unzip_archives" "${UNZIP_ARCHIVES}"
emit_output "export_google_docs" "${EXPORT_GOOGLE_DOCS}"
emit_output "google_docs_export_formats" "${CLEAN_EXPORT_FORMATS}"
emit_output "debug_listing" "${DEBUG_LISTING}"
emit_output "mirror_delete" "${MIRROR_DELETE}"
emit_output "mirror_delete_mode" "${MIRROR_DELETE_MODE}"
emit_output "expected_delete_count" "${EXPECTED_DELETE_COUNT}"
emit_output "expected_delete_hash" "${EXPECTED_DELETE_HASH}"
emit_output "skip_nested_zips" "${SKIP_NESTED_ZIPS}"
emit_output "allow_agent_config_files" "${ALLOW_AGENT_CONFIG_FILES}"
emit_output "allow_build_config_files" "${ALLOW_BUILD_CONFIG_FILES}"
emit_output "push_mode" "${CLEAN_PUSH_MODE}"
emit_output "target_branch" "${CLEAN_TARGET_BRANCH}"
emit_output "pr_branch" "${CLEAN_PR_BRANCH}"
emit_output "pr_title" "${CLEAN_PR_TITLE}"
emit_output "pr_labels" "${CLEAN_PR_LABELS}"
emit_output "pr_draft" "${PR_DRAFT}"
emit_output "pr_assignees" "${CLEAN_PR_ASSIGNEES}"
emit_output "pr_reviewers" "${CLEAN_PR_REVIEWERS}"
emit_output "exempt_gh_sha256" "${CLEAN_EXEMPT}"
emit_output "max_age" "${CLEAN_MAX_AGE}"
emit_output "max_depth" "${CLEAN_MAX_DEPTH}"
emit_output "is_root_target" "${IS_ROOT_TARGET}"
emit_output "clean_subdir" "${CLEAN_SUBDIR}"
