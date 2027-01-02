#!/usr/bin/env bash
set -euo pipefail

# Install SHA256-pinned rclone v1.76.1 (linux-amd64 / linux-arm64), check for
# duplicate Drive relative paths, enforce pre-download ceilings, and pull read-only.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FILTER_RULES_PY="${SCRIPT_DIR}/filter_rules.py"

RCLONE_VERSION="v1.76.1"
RCLONE_SHA256_AMD64="76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31"
RCLONE_SHA256_ARM64="3eef4b7ed3f71f9d8c37ab63939caafb35f61441819bb91c53b4ce5c1181c698"
RCLONE_BIN_SHA256_AMD64="61cf690cecc327eb3d9cfa0fcb2555f1a068c580ab59ae2bbd87f15ddd9c2192"
RCLONE_BIN_SHA256_ARM64="80f1eda994a7488173c699743d6cfdb03b163ebd7ca39bb782cf0bd2bec889c0"

MAX_RAW_FILES="${MAX_RAW_FILES_OVERRIDE:-5000}"
MAX_RAW_BYTES="${MAX_RAW_BYTES_OVERRIDE:-1073741824}"   # 1 GiB raw download ceiling
WARN_RAW_FILES="${WARN_RAW_FILES_OVERRIDE:-3000}"
WARN_RAW_BYTES="${WARN_RAW_BYTES_OVERRIDE:-629145600}"  # 600 MiB proactive archive warning

emit_error_code() {
  local code="$1"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then
    printf 'error_code=%s\n' "${code}" >> "${GITHUB_OUTPUT}"
  fi
}

fail_with() {
  local code="$1"
  local msg="$2"
  emit_error_code "${code}"
  echo "::error::${msg}"
  exit 1
}

mask_secret() {
  local val="$1"
  [ -z "${val}" ] && return 0
  local escaped
  escaped="$(printf '%s' "${val}" | python3 -c 'import sys; s = sys.stdin.read(); print(s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A"))')"
  printf '::add-mask::%s\n' "${escaped}"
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

if [ -n "${GDRIVE_ACCESS_TOKEN:-}" ]; then
  mask_secret "${GDRIVE_ACCESS_TOKEN}"
fi

if [ -z "${RUNNER_TEMP:-}" ]; then
  fail_with "INVALID_INPUT" "RUNNER_TEMP must be set."
fi
if [ -z "${GDRIVE_FOLDER_ID:-}" ]; then
  fail_with "INVALID_INPUT" "Missing required GDRIVE_FOLDER_ID."
fi

SA_NONEMPTY=false
TOK_NONEMPTY=false
if printf '%s' "${GDRIVE_SA_JSON:-}" | grep -q '[^[:space:]]'; then
  SA_NONEMPTY=true
fi
if printf '%s' "${GDRIVE_ACCESS_TOKEN:-}" | grep -q '[^[:space:]]'; then
  TOK_NONEMPTY=true
fi

RESOLVED_AUTH_MODE="${AUTH_MODE:-}"
if [ -z "${RESOLVED_AUTH_MODE}" ]; then
  if [ "${SA_NONEMPTY}" = "true" ] && [ "${TOK_NONEMPTY}" = "true" ]; then
    fail_with "INVALID_INPUT" "Provide exactly one of GDRIVE_SA_JSON or GDRIVE_ACCESS_TOKEN (both were set)."
  elif [ "${TOK_NONEMPTY}" = "true" ]; then
    RESOLVED_AUTH_MODE="access_token"
  elif [ "${SA_NONEMPTY}" = "true" ]; then
    RESOLVED_AUTH_MODE="service_account"
  else
    fail_with "INVALID_INPUT" "Missing required GDRIVE_SA_JSON or GDRIVE_ACCESS_TOKEN."
  fi
fi

if [ "${RESOLVED_AUTH_MODE}" = "service_account" ]; then
  if [ "${SA_NONEMPTY}" != "true" ]; then
    fail_with "INVALID_INPUT" "Missing required GDRIVE_SA_JSON for auth_mode=service_account."
  fi
elif [ "${RESOLVED_AUTH_MODE}" = "access_token" ]; then
  if [ "${TOK_NONEMPTY}" != "true" ]; then
    fail_with "INVALID_INPUT" "Missing required GDRIVE_ACCESS_TOKEN for auth_mode=access_token."
  fi
else
  fail_with "INVALID_INPUT" "Unsupported auth_mode='${RESOLVED_AUTH_MODE}'."
fi

PULL_TMP_DIR=""
RAW_DIR=""
RCLONE_ARCH=""
RCLONE_SHA256=""
RCLONE_BIN_SHA256=""

cleanup() {
  local rc=$?
  if [ -n "${PULL_TMP_DIR:-}" ]; then
    rm -rf "${PULL_TMP_DIR}"
  fi
  if [ "${rc}" -ne 0 ] && [ -n "${RAW_DIR:-}" ]; then
    rm -rf "${RAW_DIR}"
  fi
}
trap cleanup EXIT

PULL_TMP_DIR="$(mktemp -d "${RUNNER_TEMP}/gdrive-pull.XXXXXX")"
chmod 700 "${PULL_TMP_DIR}"
SA_FILE="${PULL_TMP_DIR}/gdrive-sa.json"
RCLONE_CONF="${PULL_TMP_DIR}/rclone.conf"
FILTER_FILE="${PULL_TMP_DIR}/rclone-filter.txt"
RCLONE_DL="${PULL_TMP_DIR}/rclone-dl"
RCLONE_BIN_DIR="${PULL_TMP_DIR}/rclone-bin"
RCLONE_BIN="${RCLONE_BIN_DIR}/rclone"
RAW_DIR="$(mktemp -d "${RUNNER_TEMP}/gdrive-raw.XXXXXX")"
chmod 700 "${RAW_DIR}"
LSF_FILE="${PULL_TMP_DIR}/gdrive_lsf.txt"
RCLONE_ERR="${PULL_TMP_DIR}/rclone.err"

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'raw_dir=%s\n' "${RAW_DIR}" >> "${GITHUB_OUTPUT}"
fi

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
if [ "${OS_NAME}" != "Linux" ]; then
  fail_with "INVALID_INPUT" "Unsupported runner OS '${OS_NAME}'; pinned rclone binaries target Linux only."
fi
case "${ARCH_NAME}" in
  x86_64|amd64)
    RCLONE_ARCH="linux-amd64"
    RCLONE_SHA256="${RCLONE_SHA256_AMD64}"
    RCLONE_BIN_SHA256="${RCLONE_BIN_SHA256_AMD64}"
    ;;
  aarch64|arm64)
    RCLONE_ARCH="linux-arm64"
    RCLONE_SHA256="${RCLONE_SHA256_ARM64}"
    RCLONE_BIN_SHA256="${RCLONE_BIN_SHA256_ARM64}"
    ;;
  *)
    fail_with "INVALID_INPUT" "Unsupported runner architecture '${ARCH_NAME}'; expected x86_64 or arm64/aarch64."
    ;;
esac

RCLONE_ZIP="rclone-${RCLONE_VERSION}-${RCLONE_ARCH}.zip"
RCLONE_URL="https://github.com/rclone/rclone/releases/download/${RCLONE_VERSION}/${RCLONE_ZIP}"

if ! command -v rsync >/dev/null 2>&1; then
  fail_with "INVALID_INPUT" "rsync is required on runner."
fi

# Reuse pinned rclone from RUNNER_TOOL_CACHE when present and version-matched;
# otherwise download with strict SHA-256 verification and best-effort populate cache.
RCLONE_CACHE_HIT=false
RCLONE_CACHE_DIR=""
RCLONE_CACHE_BIN=""
if [ -n "${RUNNER_TOOL_CACHE:-}" ]; then
  RCLONE_CACHE_DIR="${RUNNER_TOOL_CACHE}/rclone/${RCLONE_VERSION}/${RCLONE_ARCH}"
  RCLONE_CACHE_BIN="${RCLONE_CACHE_DIR}/rclone"
  if [ -f "${RCLONE_CACHE_BIN}" ] && [ ! -L "${RCLONE_CACHE_BIN}" ] && [ -x "${RCLONE_CACHE_BIN}" ]; then
    # Copy into the job-private 0700 temp directory BEFORE verifying and executing (eliminates TOCTOU).
    rm -rf "${RCLONE_BIN_DIR}"
    mkdir -p "${RCLONE_BIN_DIR}"
    if ! install -m 755 "${RCLONE_CACHE_BIN}" "${RCLONE_BIN}" 2>/dev/null; then
      echo "[WARNING] Failed to copy cached rclone binary into private temp directory; downloading verified release."
    elif ! echo "${RCLONE_BIN_SHA256}  ${RCLONE_BIN}" | sha256sum -c - >/dev/null 2>&1; then
      rm -f "${RCLONE_BIN}"
      echo "[WARNING] Cached rclone binary failed SHA-256 verification; discarding cache and downloading verified release."
    else
      CACHED_VER="$("${RCLONE_BIN}" version 2>/dev/null | sed -n '1p' || true)"
      VER_RE="^rclone ${RCLONE_VERSION//./\\.}([[:space:]-]|$)"
      if printf '%s' "${CACHED_VER}" | grep -Eq "${VER_RE}"; then
        RCLONE_CACHE_HIT=true
        echo "[INFO] Reusing cached rclone binary (private copy, SHA-256 verified): ${CACHED_VER}"
      else
        rm -f "${RCLONE_BIN}"
        echo "[INFO] Ignoring stale cached rclone binary (got '${CACHED_VER:-none}', expected '${RCLONE_VERSION}')."
      fi
    fi
  fi
fi

if [ "${RCLONE_CACHE_HIT}" != "true" ]; then
  rm -rf "${RCLONE_DL}" "${RCLONE_BIN_DIR}"
  mkdir -p "${RCLONE_DL}" "${RCLONE_BIN_DIR}"
  if ! curl -fsSL --retry 3 --max-time 60 "${RCLONE_URL}" -o "${RCLONE_DL}/${RCLONE_ZIP}"; then
    fail_with "PULL_FAILED" "Failed to download pinned rclone archive (${RCLONE_ZIP})."
  fi
  if ! echo "${RCLONE_SHA256}  ${RCLONE_DL}/${RCLONE_ZIP}" | sha256sum -c -; then
    fail_with "PULL_FAILED" "SHA-256 verification failed for ${RCLONE_ZIP}."
  fi
  unzip -q -o "${RCLONE_DL}/${RCLONE_ZIP}" -d "${RCLONE_DL}"
  install -m 755 "${RCLONE_DL}/rclone-${RCLONE_VERSION}-${RCLONE_ARCH}/rclone" "${RCLONE_BIN}"
  rm -rf "${RCLONE_DL}"
  if ! echo "${RCLONE_BIN_SHA256}  ${RCLONE_BIN}" | sha256sum -c - >/dev/null 2>&1; then
    fail_with "PULL_FAILED" "SHA-256 verification failed for extracted rclone binary (${RCLONE_ARCH})."
  fi
  if [ -n "${RCLONE_CACHE_BIN}" ] && mkdir -p "${RCLONE_CACHE_DIR}" 2>/dev/null && [ -w "${RCLONE_CACHE_DIR}" ]; then
    CACHE_TMP="$(mktemp "${RCLONE_CACHE_DIR}/.rclone.tmp.XXXXXX" 2>/dev/null || true)"
    if [ -n "${CACHE_TMP}" ] && install -m 755 "${RCLONE_BIN}" "${CACHE_TMP}" 2>/dev/null && mv -f "${CACHE_TMP}" "${RCLONE_CACHE_BIN}" 2>/dev/null; then
      echo "[INFO] Cached rclone ${RCLONE_VERSION} (${RCLONE_ARCH}) in RUNNER_TOOL_CACHE."
    elif [ -n "${CACHE_TMP}" ]; then
      rm -f "${CACHE_TMP}" 2>/dev/null || true
    fi
  fi
fi
"${RCLONE_BIN}" version | sed -n '1p'

CLEAN_FOLDER_ID="$(printf '%s' "${GDRIVE_FOLDER_ID}" | tr -d '[:space:]')"
if [ "${DEBUG_LISTING:-false}" = "true" ]; then
  echo "[DEBUG] CLEAN_FOLDER_ID length: ${#CLEAN_FOLDER_ID}"
fi

CLEAN_TEAM_DRIVE_ID="$(printf '%s' "${TEAM_DRIVE_ID:-}" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
if [ -n "${CLEAN_TEAM_DRIVE_ID}" ] && ! printf '%s' "${CLEAN_TEAM_DRIVE_ID}" | grep -Eq '^[A-Za-z0-9_-]{8,128}$'; then
  fail_with "INVALID_INPUT" "Invalid TEAM_DRIVE_ID format (expected 8-128 URL-safe chars)."
fi

# Mask service account private_key lines before writing any files.
if [ "${RESOLVED_AUTH_MODE}" = "service_account" ]; then
  while IFS= read -r pk_line; do
    [ -n "${pk_line}" ] && mask_secret "${pk_line}"
  done < <(python3 - << 'PYMASKPK'
import json, os, sys
try:
    data = json.loads(os.environ["GDRIVE_SA_JSON"])
    pk = data.get("private_key", "")
    if isinstance(pk, str):
        for line in pk.splitlines():
            if line:
                print(line)
        escaped = json.dumps(pk)[1:-1]
        if escaped:
            print(escaped)
except Exception:
    sys.stderr.write("::warning::Could not parse GDRIVE_SA_JSON while masking private_key lines.\n")
    sys.exit(0)
PYMASKPK
  )
fi

# Create credential files atomically with O_EXCL | O_NOFOLLOW and 0600 inside the exclusive PULL_TMP_DIR.
python3 - "${RESOLVED_AUTH_MODE}" "${SA_FILE}" "${RCLONE_CONF}" "${CLEAN_FOLDER_ID}" "${CLEAN_TEAM_DRIVE_ID}" << 'PYCRED'
import datetime
import json
import os
import sys

auth_mode, sa_path, conf_path, folder_id, team_drive_id = sys.argv[1:6]
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
if hasattr(os, "O_NOFOLLOW"):
    flags |= os.O_NOFOLLOW

def write_secret_file(path: str, content: str) -> None:
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(content)

lines = [
    "[gdrive_outbox]",
    "type = drive",
    "scope = drive.readonly",
]
if auth_mode == "service_account":
    sa_json = os.environ["GDRIVE_SA_JSON"]
    write_secret_file(sa_path, sa_json)
    lines.append(f"service_account_file = {sa_path}")
else:
    tok = os.environ["GDRIVE_ACCESS_TOKEN"]
    if len(tok) < 20 or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch in ('"', "\\") for ch in tok):
        sys.stderr.write("::error::Invalid GDRIVE_ACCESS_TOKEN format.\n")
        sys.exit(1)
    expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=55)).strftime("%Y-%m-%dT%H:%M:%SZ")
    tok_json = json.dumps({"access_token": tok, "token_type": "Bearer", "expiry": expiry}, separators=(",", ":"))
    lines.append(f"token = {tok_json}")

lines.append(f"root_folder_id = {folder_id}")
if team_drive_id:
    lines.append(f"team_drive = {team_drive_id}")
write_secret_file(conf_path, "\n".join(lines) + "\n")
PYCRED

RCLONE_ARGS=(
  --config "${RCLONE_CONF}"
  --fast-list
  --transfers 4
  --checkers 8
  --contimeout 15s
  --timeout 60s
  --retries 3
  --tpslimit 10
)

HAS_FILTERS="$(python3 "${FILTER_RULES_PY}" compile "${FILTER_FILE}")" \
  || fail_with "INVALID_INPUT" "Failed to compile include_patterns/exclude_patterns into rclone filter file."

if [ "${HAS_FILTERS}" = "true" ]; then
  echo "[INFO] Applying fine-grained rclone --filter-from rules."
  RCLONE_ARGS+=(--filter-from "${FILTER_FILE}")
fi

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

if [ -n "${MAX_DEPTH:-}" ]; then
  if ! printf '%s' "${MAX_DEPTH}" | grep -Eq '^([1-9]|1[0-9]|20)$'; then
    fail_with "INVALID_INPUT" "Invalid MAX_DEPTH='${MAX_DEPTH}' (expected positive integer between 1 and 20)."
  fi
  echo "[INFO] Limiting source traversal with --max-depth ${MAX_DEPTH}"
  RCLONE_ARGS+=(--max-depth "${MAX_DEPTH}")
fi

report_rclone_failure() {
  local op="$1"
  local raw_err=""
  if [ -f "${RCLONE_ERR}" ]; then
    raw_err="$(cat "${RCLONE_ERR}")"
  fi
  if [ "${op}" = "rclone copy" ] && [ -d "${RAW_DIR}" ]; then
    find "${RAW_DIR}" -mindepth 1 -delete 2>/dev/null || true
  fi
  if printf '%s' "${raw_err}" | grep -Eqi 'max[- ]transfer limit reached'; then
    emit_error_code "SIZE_CEILING_EXCEEDED"
    echo "::error::${op} aborted: transferred bytes exceeded MAX_RAW_BYTES (${MAX_RAW_BYTES} B). Archive old files or narrow filters."
    if [ "${DEBUG_LISTING:-false}" = "true" ] && [ -n "${raw_err}" ]; then
      echo "[DEBUG] Sanitized ${op} stderr: $(safe_log_val "${raw_err}")"
    elif [ -n "${raw_err}" ]; then
      echo "[INFO] Detailed rclone stderr is redacted when debug_listing=false."
    fi
    exit 1
  fi
  local hint="Check Google Drive folder sharing, network connectivity, and rclone arguments."
  if printf '%s' "${raw_err}" | grep -Eqi '401|invalid_grant|token expired|unauthenticated|invalid credentials'; then
    hint="Authentication failed (401/expired/invalid_grant). Verify GDRIVE_SA_JSON or refresh GDRIVE_ACCESS_TOKEN."
  elif printf '%s' "${raw_err}" | grep -Eqi '403|permission|insufficient|forbidden|shared drive|team drive'; then
    hint="Access denied (403). Confirm the Service Account/token has Viewer access and set gdrive_team_drive_id for Shared Drives."
  elif printf '%s' "${raw_err}" | grep -Eqi '429|ratelimit|rate limit|quota'; then
    hint="Google Drive API rate limit reached (429). Retry later or reduce sync frequency."
  elif printf '%s' "${raw_err}" | grep -Eqi '404|not found|file not found|directory not found'; then
    hint="Source folder not found (404). Verify GDRIVE_FOLDER_ID and sharing permissions."
  fi
  emit_error_code "PULL_FAILED"
  echo "::error::${op} failed. ${hint}"
  if [ "${DEBUG_LISTING:-false}" = "true" ] && [ -n "${raw_err}" ]; then
    echo "[DEBUG] Sanitized ${op} stderr: $(safe_log_val "${raw_err}")"
  elif [ -n "${raw_err}" ]; then
    echo "[INFO] Detailed rclone stderr is redacted when debug_listing=false."
  fi
  exit 1
}

echo "[INFO] Checking source folder summary (count & total size only):"
: > "${RCLONE_ERR}"
if ! SIZE_JSON="$("${RCLONE_BIN}" size --json "gdrive_outbox:" "${RCLONE_ARGS[@]}" 2>"${RCLONE_ERR}")"; then
  report_rclone_failure "rclone size"
fi

if ! python3 - "${SIZE_JSON}" "${MAX_RAW_FILES}" "${MAX_RAW_BYTES}" "${WARN_RAW_FILES}" "${WARN_RAW_BYTES}" "${GITHUB_OUTPUT:-}" << 'PYSIZE'
import json
import sys

data = json.loads(sys.argv[1] or "{}")
count = int(data.get("count") or 0)
total_bytes = int(data.get("bytes") or 0)
max_files = int(sys.argv[2])
max_bytes = int(sys.argv[3])
warn_files = int(sys.argv[4])
warn_bytes = int(sys.argv[5])
out_file = sys.argv[6]

def emit_code(code: str) -> None:
    if out_file:
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write(f"error_code={code}\n")

print(f"[INFO] Pre-download count={count}, bytes={total_bytes}")
if count > max_files:
    emit_code("SIZE_CEILING_EXCEEDED")
    print(f"::error::Source file count ({count}) exceeds MAX_RAW_FILES ceiling ({max_files}). Archive old files first.")
    sys.exit(1)
if total_bytes > max_bytes:
    emit_code("SIZE_CEILING_EXCEEDED")
    print(f"::error::Source total size ({total_bytes} B) exceeds MAX_RAW_BYTES ceiling ({max_bytes} B). Archive old files first.")
    sys.exit(1)
if count >= warn_files or total_bytes >= warn_bytes:
    print(f"::warning::Source approaching hard ceiling (count={count}/{max_files}, bytes={total_bytes}/{max_bytes}). Archive old files or pass max_age.")
PYSIZE
then
  exit 1
fi

echo "[INFO] Checking for duplicate relative paths in source folder..."
: > "${RCLONE_ERR}"
if ! "${RCLONE_BIN}" lsf -R --files-only "gdrive_outbox:" "${RCLONE_ARGS[@]}" > "${LSF_FILE}" 2>"${RCLONE_ERR}"; then
  report_rclone_failure "rclone lsf"
fi

if ! python3 - "${DEBUG_LISTING:-false}" "${LSF_FILE}" "${GITHUB_OUTPUT:-}" << 'PYDUP'
import collections
import re
import sys
import unicodedata

debug_listing = sys.argv[1].strip().lower() == "true"
lsf_path = sys.argv[2]
out_file = sys.argv[3]

def safe_log_str(value: str) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", value)
    if cleaned.startswith("::"):
        cleaned = "\\" + cleaned
    return cleaned

# Preserve leading/trailing spaces inside filenames; strip only line endings.
with open(lsf_path, "r", encoding="utf-8", errors="replace") as fh:
    paths = [line.rstrip("\r\n") for line in fh if line.rstrip("\r\n") != ""]
groups = collections.defaultdict(list)
for p in paths:
    key = unicodedata.normalize("NFC", p).casefold()
    groups[key].append(p)
dup_keys = sorted(k for k, items in groups.items() if len(items) > 1)
if dup_keys:
    if out_file:
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write("error_code=DUPLICATE_DRIVE_PATH\n")
    print(
        f"::error::Found {len(dup_keys)} duplicate relative path(s) in Google Drive source folder (NFC/casefold). "
        "rclone silently skips or collides on duplicate names; rename, deduplicate, or remove colliding files/exports before re-running."
    )
    if debug_listing:
        for k in dup_keys[:100]:
            items = groups[k]
            display = " | ".join(safe_log_str(x) for x in sorted(set(items)))
            print(f"  - duplicate ({len(items)}x): {display}")
        if len(dup_keys) > 100:
            print(f"  ... ({len(dup_keys) - 100} more)")
    else:
        print("[INFO] Duplicate paths are redacted when debug_listing=false.")
    sys.exit(1)
print(f"[INFO] Duplicate path check passed ({len(paths)} unique file path(s)).")
if debug_listing and paths:
    print("[DEBUG] debug_listing=true — listing filenames in gdrive_outbox:")
    for p in paths:
        print(f"  - {safe_log_str(p)}")
PYDUP
then
  exit 1
fi

echo "[INFO] Downloading files from gdrive_outbox..."
DL_START="$(date +%s)"
: > "${RCLONE_ERR}"
if ! "${RCLONE_BIN}" copy "gdrive_outbox:" "${RAW_DIR}" "${RCLONE_ARGS[@]}" --max-transfer "${MAX_RAW_BYTES}B" 2>"${RCLONE_ERR}"; then
  report_rclone_failure "rclone copy"
fi
if ! python3 - "${RAW_DIR}" "${MAX_RAW_FILES}" "${MAX_RAW_BYTES}" "${GITHUB_OUTPUT:-}" << 'PYPOST'
import os
import shutil
import stat
import sys

raw_dir, max_files_s, max_bytes_s, out_file = sys.argv[1:5]
max_files = int(max_files_s)
max_bytes = int(max_bytes_s)

count = 0
total_bytes = 0
for dirpath, _dirnames, filenames in os.walk(raw_dir, followlinks=False):
    for name in filenames:
        fp = os.path.join(dirpath, name)
        st = os.lstat(fp)
        if stat.S_ISREG(st.st_mode):
            count += 1
            total_bytes += st.st_size

print(f"[INFO] Post-copy actual count={count}, bytes={total_bytes}")
if count > max_files or total_bytes > max_bytes:
    for entry in os.listdir(raw_dir):
        ep = os.path.join(raw_dir, entry)
        if os.path.isdir(ep) and not os.path.islink(ep):
            shutil.rmtree(ep)
        else:
            os.unlink(ep)
    if out_file:
        with open(out_file, "a", encoding="utf-8") as fh:
            fh.write("error_code=SIZE_CEILING_EXCEEDED\n")
    print(
        f"::error::Downloaded content (count={count}/{max_files}, bytes={total_bytes}/{max_bytes}) "
        "exceeded ceiling after rclone copy. Staging area cleared (TOCTOU guard)."
    )
    sys.exit(1)
PYPOST
then
  exit 1
fi
DL_END="$(date +%s)"
echo "[TIMING] Download phase took $((DL_END - DL_START))s"
