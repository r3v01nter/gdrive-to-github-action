#!/usr/bin/env bash
set -euo pipefail

# Offline tests for the real src/pull.sh using test-local stub tools on PATH.
# src/pull.sh itself remains unmodified with strict SHA-256 verification enabled.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PULL_SH="${REPO_ROOT}/src/pull.sh"
PINNED_SHA256_AMD64="76e009a1d5d9325eeec3f9e0f6140c48f7b06a8cc66cec4d8ce8f1024ffa6c31"
PINNED_SHA256_ARM64="3eef4b7ed3f71f9d8c37ab63939caafb35f61441819bb91c53b4ce5c1181c698"
PINNED_BIN_SHA256_AMD64="61cf690cecc327eb3d9cfa0fcb2555f1a068c580ab59ae2bbd87f15ddd9c2192"
PINNED_BIN_SHA256_ARM64="80f1eda994a7488173c699743d6cfdb03b163ebd7ca39bb782cf0bd2bec889c0"
VALID_SA='{"type":"service_account","project_id":"test","client_email":"svc@test.iam.gserviceaccount.com","private_key":"stub-key-material"}'

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "${TMP_ROOT}"' EXIT

on_err() {
  local rc=$?
  echo "::error::test_pull.sh failed at line ${BASH_LINENO[0]}: ${BASH_COMMAND} (rc=${rc})" >&2
  if [ -n "${LAST_OUT:-}" ]; then
    echo "--- LAST_OUT ---" >&2
    printf '%s\n' "${LAST_OUT}" >&2
  fi
  if [ -n "${LAST_LOG:-}" ] && [ -f "${LAST_LOG}" ]; then
    echo "--- ${LAST_LOG} ---" >&2
    cat "${LAST_LOG}" >&2
  fi
  exit "${rc}"
}
trap on_err ERR
LAST_OUT=""
LAST_LOG=""

FAKE_BIN="${TMP_ROOT}/bin"
mkdir -p "${FAKE_BIN}"

cat > "${FAKE_BIN}/uname" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  -s) echo "${FAKE_UNAME_S:-Linux}" ;;
  -m) echo "${FAKE_UNAME_M:-x86_64}" ;;
  *) /usr/bin/uname "$@" ;;
esac
EOF
chmod +x "${FAKE_BIN}/uname"

cat > "${FAKE_BIN}/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-o" ]; then
    shift
    out="$1"
  elif [[ "$1" == https://* ]]; then
    url="$1"
  fi
  shift
done
if [ -z "${out}" ]; then
  echo "stub curl: missing -o" >&2
  exit 1
fi
if [ -n "${FAKE_CURL_LOG:-}" ]; then
  printf '%s\n' "${url}" >> "${FAKE_CURL_LOG}"
fi
printf 'stub-rclone-zip\n' > "${out}"
EOF
chmod +x "${FAKE_BIN}/curl"

cat > "${FAKE_BIN}/sha256sum" <<EOF
#!/usr/bin/env bash
set -euo pipefail
line="\$(cat)"
hash="\${line%%  *}"
target="\${line#*  }"
if [[ "\${target}" == *.zip ]]; then
  expected="\${EXPECTED_PINNED_SHA256:-${PINNED_SHA256_AMD64}}"
  if [ "\${hash}" != "\${expected}" ]; then
    echo "stub sha256sum: unexpected archive hash line: \${line} (expected \${expected})" >&2
    exit 1
  fi
  exit 0
fi
expected_bin="\${EXPECTED_PINNED_BIN_SHA256:-${PINNED_BIN_SHA256_AMD64}}"
if [ "\${hash}" != "\${expected_bin}" ]; then
  echo "stub sha256sum: unexpected binary hash line: \${line} (expected \${expected_bin})" >&2
  exit 1
fi
if [ -f "\${target}" ] && grep -q 'TAMPERED_RCLONE_MARKER' "\${target}"; then
  echo "stub sha256sum: tampered binary detected: \${target}" >&2
  exit 1
fi
exit 0
EOF
chmod +x "${FAKE_BIN}/sha256sum"

cat > "${FAKE_BIN}/unzip" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
dest=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-d" ]; then
    shift
    dest="$1"
  fi
  shift
done
if [ -z "${dest}" ]; then
  echo "stub unzip: missing -d" >&2
  exit 1
fi
rclone_dir="${dest}/rclone-v1.76.1-${EXPECTED_RCLONE_ARCH:-linux-amd64}"
mkdir -p "${rclone_dir}"
cat > "${rclone_dir}/rclone" <<'FAKE_RCLONE'
#!/usr/bin/env bash
set -euo pipefail
sub="${1:-}"
if [ "${sub}" = "version" ]; then
  if [ -n "${FAKE_RCLONE_ARGV0_DUMP:-}" ]; then
    printf '%s\n' "$0" >> "${FAKE_RCLONE_ARGV0_DUMP}"
  fi
  echo "rclone v1.76.1-stub"
  exit 0
fi
if [ -n "${FAKE_RCLONE_LOG:-}" ]; then
  printf '%s\n' "$*" >> "${FAKE_RCLONE_LOG}"
fi
if [ -n "${FAKE_CONF_DUMP:-}" ] && [ ! -f "${FAKE_CONF_DUMP}" ]; then
  cfg=""
  flt=""
  args=("$@")
  for ((i=0; i<${#args[@]}; i++)); do
    if [ "${args[$i]}" = "--config" ] && [ $((i+1)) -lt ${#args[@]} ]; then
      cfg="${args[$((i+1))]}"
    elif [ "${args[$i]}" = "--filter-from" ] && [ $((i+1)) -lt ${#args[@]} ]; then
      flt="${args[$((i+1))]}"
    fi
  done
  if [ -n "${cfg}" ] && [ -f "${cfg}" ]; then
    stat -c '%a' "${cfg}" > "${FAKE_CONF_MODE_DUMP:-/dev/null}"
    cp "${cfg}" "${FAKE_CONF_DUMP}"
  fi
  if [ -n "${flt}" ] && [ -f "${flt}" ] && [ -n "${FAKE_FILTER_DUMP:-}" ]; then
    stat -c '%a' "${flt}" > "${FAKE_FILTER_MODE_DUMP:-/dev/null}"
    cp "${flt}" "${FAKE_FILTER_DUMP}"
  fi
fi
if [ "${sub}" = "size" ]; then
  if [ -n "${FAKE_SIZE_ERR:-}" ]; then
    printf '%s\n' "${FAKE_SIZE_ERR}" >&2
    exit 1
  fi
  if [ -n "${FAKE_SIZE_JSON:-}" ]; then
    printf '%s\n' "${FAKE_SIZE_JSON}"
  else
    printf '{"count":1,"bytes":10}\n'
  fi
  exit 0
fi
if [ "${sub}" = "lsf" ]; then
  if [ -n "${FAKE_LSF_OUT:-}" ]; then
    printf '%s' "${FAKE_LSF_OUT}"
  else
    printf 'sample.md\n'
  fi
  exit 0
fi
if [ "${sub}" = "copy" ]; then
  if [ -n "${FAKE_COPY_ERR:-}" ]; then
    printf '%s\n' "${FAKE_COPY_ERR}" >&2
    exit "${FAKE_COPY_EXIT:-1}"
  fi
  raw_dir="${3:-}"
  if [ -n "${raw_dir}" ]; then
    mkdir -p "${raw_dir}"
    if [ -n "${FAKE_COPY_EXTRA_BYTES:-}" ]; then
      python3 - "${raw_dir}/oversize.bin" "${FAKE_COPY_EXTRA_BYTES}" << 'PYB'
import sys
with open(sys.argv[1], "wb") as fh:
    fh.write(b"X" * int(sys.argv[2]))
PYB
    elif [ -n "${FAKE_COPY_EXTRA_FILES:-}" ]; then
      for ((idx=1; idx<=FAKE_COPY_EXTRA_FILES; idx++)); do
        printf 'f%s\n' "${idx}" > "${raw_dir}/f_${idx}.md"
      done
    else
      printf 'pulled\n' > "${raw_dir}/sample.md"
    fi
  fi
  exit 0
fi
echo "stub rclone: unexpected subcommand '${sub}'" >&2
exit 1
FAKE_RCLONE
chmod +x "${rclone_dir}/rclone"
EOF
chmod +x "${FAKE_BIN}/unzip"

run_pull() {
  local case_name="$1"
  shift
  local rt="${TMP_ROOT}/${case_name}"
  mkdir -p "${rt}"
  local log_file="${rt}/rclone.log"
  local out_file="${rt}/gh_out.txt"
  : > "${log_file}"
  : > "${out_file}"
  env \
    PATH="${FAKE_BIN}:${PATH}" \
    RUNNER_TEMP="${rt}" \
    GITHUB_OUTPUT="${out_file}" \
    GDRIVE_SA_JSON="${VALID_SA}" \
    GDRIVE_FOLDER_ID="1AbCdEfGhIjKlMnOpQrStUvWxYz" \
    FAKE_RCLONE_LOG="${log_file}" \
    "$@" \
    bash "${PULL_SH}"
}

assert_creds_cleaned() {
  local case_name="$1"
  local rt="${TMP_ROOT}/${case_name}"
  if [ -e "${rt}/gdrive-sa.json" ] || [ -e "${rt}/rclone.conf" ] || [ -e "${rt}/rclone-filter.txt" ] || [ -e "${rt}/gdrive_lsf.txt" ] || [ -e "${rt}/rclone-dl" ] || [ -e "${rt}/rclone-bin" ]; then
    echo "::error::[FAIL] ${case_name}: temporary credential, filter, lsf, or rclone dirs leaked directly in RUNNER_TEMP"
    exit 1
  fi
  if [ -n "$(find "${rt}" -maxdepth 1 -name 'gdrive-pull.*' -print -quit)" ]; then
    echo "::error::[FAIL] ${case_name}: exclusive gdrive-pull.* temp directory was not cleaned up"
    exit 1
  fi
}

# 1. export_google_docs=false passes --drive-skip-gdocs, --fast-list, and cleans credentials
LAST_LOG="${TMP_ROOT}/skip_gdocs/rclone.log"
if ! LAST_OUT="$(run_pull "skip_gdocs" EXPORT_GOOGLE_DOCS=false FAKE_SIZE_JSON='{"count":2,"bytes":128}' 2>&1)"; then
  echo "::error::[FAIL] skip_gdocs exited non-zero:" >&2
  printf '%s\n' "${LAST_OUT}" >&2
  exit 1
fi
OUT1="${LAST_OUT}"
grep -q '^size .*--fast-list.*--drive-skip-gdocs' "${TMP_ROOT}/skip_gdocs/rclone.log"
grep -q '^lsf -R --files-only .*--fast-list' "${TMP_ROOT}/skip_gdocs/rclone.log"
grep -q '^copy .*--fast-list' "${TMP_ROOT}/skip_gdocs/rclone.log"
if grep -q -- '--drive-export-formats' "${TMP_ROOT}/skip_gdocs/rclone.log"; then
  echo "::error::[FAIL] skip_gdocs unexpectedly passed --drive-export-formats"
  exit 1
fi
assert_creds_cleaned "skip_gdocs"
if ! printf '%s' "${OUT1}" | grep -q 'Pre-download count=2, bytes=128'; then
  echo "::error::[FAIL] skip_gdocs missing pre-download summary: ${OUT1}"
  exit 1
fi
echo "[PASS] pull-skip-gdocs-fast-list-and-cleanup"

# 2. export_google_docs=true passes --drive-export-formats and --max-age
run_pull "export_md" \
  EXPORT_GOOGLE_DOCS=true \
  GOOGLE_DOCS_EXPORT_FORMATS="md,csv" \
  MAX_AGE="7d" \
  FAKE_SIZE_JSON='{"count":1,"bytes":64}' >/dev/null 2>&1
grep -q -- '--drive-export-formats md,csv' "${TMP_ROOT}/export_md/rclone.log"
grep -q -- '--max-age 7d' "${TMP_ROOT}/export_md/rclone.log"
if grep -q -- '--drive-skip-gdocs' "${TMP_ROOT}/export_md/rclone.log"; then
  echo "::error::[FAIL] export_md unexpectedly passed --drive-skip-gdocs"
  exit 1
fi
assert_creds_cleaned "export_md"
echo "[PASS] pull-export-formats-and-max-age"

# 3. Warning thresholds emit ::warning:: without failing
OUT_WARN_FILES="$(run_pull "warn_files" \
  WARN_RAW_FILES_OVERRIDE=5 MAX_RAW_FILES_OVERRIDE=10 \
  FAKE_SIZE_JSON='{"count":5,"bytes":100}' 2>&1)"
if ! printf '%s' "${OUT_WARN_FILES}" | grep -q '::warning::Source approaching hard ceiling'; then
  echo "::error::[FAIL] warn_files did not emit ::warning:: ${OUT_WARN_FILES}"
  exit 1
fi
assert_creds_cleaned "warn_files"
echo "[PASS] pull-warn-file-threshold"

OUT_WARN_BYTES="$(run_pull "warn_bytes" \
  WARN_RAW_BYTES_OVERRIDE=500 MAX_RAW_BYTES_OVERRIDE=1000 \
  FAKE_SIZE_JSON='{"count":1,"bytes":500}' 2>&1)"
if ! printf '%s' "${OUT_WARN_BYTES}" | grep -q '::warning::Source approaching hard ceiling'; then
  echo "::error::[FAIL] warn_bytes did not emit ::warning:: ${OUT_WARN_BYTES}"
  exit 1
fi
assert_creds_cleaned "warn_bytes"
echo "[PASS] pull-warn-byte-threshold"

# 4. Hard ceilings fail before rclone copy, emit SIZE_CEILING_EXCEEDED, and clean creds
if OUT_MAX_FILES="$(run_pull "max_files" \
  WARN_RAW_FILES_OVERRIDE=3 MAX_RAW_FILES_OVERRIDE=5 \
  FAKE_SIZE_JSON='{"count":6,"bytes":100}' 2>&1)"; then
  echo "::error::[FAIL] max_files should have failed"
  exit 1
fi
if ! printf '%s' "${OUT_MAX_FILES}" | grep -q 'MAX_RAW_FILES'; then
  echo "::error::[FAIL] max_files missing MAX_RAW_FILES error: ${OUT_MAX_FILES}"
  exit 1
fi
grep -q '^error_code=SIZE_CEILING_EXCEEDED$' "${TMP_ROOT}/max_files/gh_out.txt"
if grep -q '^copy ' "${TMP_ROOT}/max_files/rclone.log"; then
  echo "::error::[FAIL] max_files invoked rclone copy after ceiling breach"
  exit 1
fi
assert_creds_cleaned "max_files"
echo "[PASS] pull-blocks-max-raw-files-and-cleans-creds"

if OUT_MAX_BYTES="$(run_pull "max_bytes" \
  WARN_RAW_BYTES_OVERRIDE=500 MAX_RAW_BYTES_OVERRIDE=1000 \
  FAKE_SIZE_JSON='{"count":2,"bytes":1001}' 2>&1)"; then
  echo "::error::[FAIL] max_bytes should have failed"
  exit 1
fi
if ! printf '%s' "${OUT_MAX_BYTES}" | grep -q 'MAX_RAW_BYTES'; then
  echo "::error::[FAIL] max_bytes missing MAX_RAW_BYTES error: ${OUT_MAX_BYTES}"
  exit 1
fi
grep -q '^error_code=SIZE_CEILING_EXCEEDED$' "${TMP_ROOT}/max_bytes/gh_out.txt"
if grep -q '^copy ' "${TMP_ROOT}/max_bytes/rclone.log"; then
  echo "::error::[FAIL] max_bytes invoked rclone copy after ceiling breach"
  exit 1
fi
assert_creds_cleaned "max_bytes"
echo "[PASS] pull-blocks-max-raw-bytes-and-cleans-creds"

# 5. Duplicate Drive paths fail closed with DUPLICATE_DRIVE_PATH; redact when debug_listing=false
DUP_LIST=$'docs/dup.md\ndocs/unique.md\ndocs/dup.md\n'
if OUT_DUP_QUIET="$(run_pull "dup_quiet" DEBUG_LISTING=false FAKE_LSF_OUT="${DUP_LIST}" 2>&1)"; then
  echo "::error::[FAIL] dup_quiet should have failed on duplicate paths"
  exit 1
fi
if ! printf '%s' "${OUT_DUP_QUIET}" | grep -q 'Found 1 duplicate relative path'; then
  echo "::error::[FAIL] dup_quiet missing duplicate count error: ${OUT_DUP_QUIET}"
  exit 1
fi
grep -q '^error_code=DUPLICATE_DRIVE_PATH$' "${TMP_ROOT}/dup_quiet/gh_out.txt"
if printf '%s' "${OUT_DUP_QUIET}" | grep -q 'docs/dup.md'; then
  echo "::error::[FAIL] dup_quiet leaked duplicate filename when debug_listing=false"
  exit 1
fi
if grep -q '^copy ' "${TMP_ROOT}/dup_quiet/rclone.log"; then
  echo "::error::[FAIL] dup_quiet invoked rclone copy despite duplicate paths"
  exit 1
fi
assert_creds_cleaned "dup_quiet"
echo "[PASS] pull-blocks-duplicate-paths-redacted"

if OUT_DUP_DBG="$(run_pull "dup_debug" DEBUG_LISTING=true FAKE_LSF_OUT="${DUP_LIST}" 2>&1)"; then
  echo "::error::[FAIL] dup_debug should have failed on duplicate paths"
  exit 1
fi
if ! printf '%s' "${OUT_DUP_DBG}" | grep -q 'docs/dup.md'; then
  echo "::error::[FAIL] dup_debug should show duplicate path when debug_listing=true: ${OUT_DUP_DBG}"
  exit 1
fi
assert_creds_cleaned "dup_debug"
echo "[PASS] pull-blocks-duplicate-paths-debug-listing"

# 5b. debug_listing neutralizes leading "::" workflow commands in Drive filenames
CMD_INJ_LIST=$'::set-env name=EVIL::1\nnormal.md\n'
OUT_CMD_INJ="$(run_pull "cmd_inj" DEBUG_LISTING=true FAKE_LSF_OUT="${CMD_INJ_LIST}" 2>&1)"
if printf '%s\n' "${OUT_CMD_INJ}" | grep -Eq '^::set-env'; then
  echo "::error::[FAIL] debug_listing emitted raw leading workflow command: ${OUT_CMD_INJ}"
  exit 1
fi
if ! printf '%s\n' "${OUT_CMD_INJ}" | grep -Fq '\::set-env name=EVIL::1'; then
  echo "::error::[FAIL] debug_listing did not neutralize workflow command: ${OUT_CMD_INJ}"
  exit 1
fi
assert_creds_cleaned "cmd_inj"
echo "[PASS] pull-debug-listing-neutralizes-workflow-commands"

# 6. ARM64 architecture selects pinned linux-arm64 archive and hash; unknown arch fails closed
ARM_CURL_LOG="${TMP_ROOT}/arm64_curl.log"
: > "${ARM_CURL_LOG}"
run_pull "arm64" \
  FAKE_UNAME_M="aarch64" \
  EXPECTED_RCLONE_ARCH="linux-arm64" \
  EXPECTED_PINNED_SHA256="${PINNED_SHA256_ARM64}" \
  EXPECTED_PINNED_BIN_SHA256="${PINNED_BIN_SHA256_ARM64}" \
  FAKE_CURL_LOG="${ARM_CURL_LOG}" >/dev/null 2>&1
grep -q 'rclone-v1.76.1-linux-arm64.zip' "${ARM_CURL_LOG}"
assert_creds_cleaned "arm64"
echo "[PASS] pull-arm64-pinned-binary"

if OUT_BAD_ARCH="$(run_pull "bad_arch" FAKE_UNAME_M="riscv64" 2>&1)"; then
  echo "::error::[FAIL] bad_arch should have failed"
  exit 1
fi
if ! printf '%s' "${OUT_BAD_ARCH}" | grep -q 'Unsupported runner architecture'; then
  echo "::error::[FAIL] bad_arch missing architecture error: ${OUT_BAD_ARCH}"
  exit 1
fi
grep -q '^error_code=INVALID_INPUT$' "${TMP_ROOT}/bad_arch/gh_out.txt"
assert_creds_cleaned "bad_arch"
echo "[PASS] pull-rejects-unsupported-arch"

# 7. Keyless WIF access_token mode + Shared Drive team_drive + zero token leak + 0600 cleanup
WIF_TOK="synthetic_wif_bearer_token_9876543210"
WIF_CONF_DUMP="${TMP_ROOT}/wif_conf.dump"
WIF_MODE_DUMP="${TMP_ROOT}/wif_mode.dump"
WIF_OUT="$(run_pull "wif_token" \
  AUTH_MODE="access_token" \
  GDRIVE_SA_JSON="" \
  GDRIVE_ACCESS_TOKEN="${WIF_TOK}" \
  TEAM_DRIVE_ID="0ABcDeFgHiJkLmNoPqR" \
  FAKE_CONF_DUMP="${WIF_CONF_DUMP}" \
  FAKE_CONF_MODE_DUMP="${WIF_MODE_DUMP}" 2>&1)"
[ "$(cat "${WIF_MODE_DUMP}")" = "600" ]
grep -q '^scope = drive.readonly$' "${WIF_CONF_DUMP}"
grep -q '^team_drive = 0ABcDeFgHiJkLmNoPqR$' "${WIF_CONF_DUMP}"
if grep -q '^service_account_file' "${WIF_CONF_DUMP}"; then
  echo "::error::[FAIL] access_token mode must not write service_account_file"
  exit 1
fi
python3 - "${WIF_CONF_DUMP}" "${WIF_TOK}" << 'PYWIFCHK'
import datetime, json, sys
conf_path, expected_tok = sys.argv[1], sys.argv[2]
tok_line = None
with open(conf_path, "r", encoding="utf-8") as fh:
    for line in fh:
        if line.startswith("token = "):
            tok_line = line[len("token = "):].strip()
assert tok_line, "missing token line in rclone.conf"
obj = json.loads(tok_line)
assert obj["access_token"] == expected_tok
assert obj["token_type"] == "Bearer"
exp = datetime.datetime.strptime(obj["expiry"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
assert exp > datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=30)
PYWIFCHK
if printf '%s' "${WIF_OUT}" | grep -v '^::add-mask::' | grep -Fq "${WIF_TOK}"; then
  echo "::error::[FAIL] WIF access token leaked outside ::add-mask:: line"
  exit 1
fi
assert_creds_cleaned "wif_token"
echo "[PASS] pull-wif-access-token-team-drive-0600-and-cleanup"

# 8. include_patterns + exclude_patterns write 0600 --filter-from in exact rule order for size/lsf/copy
FLT_DUMP="${TMP_ROOT}/flt.dump"
FLT_MODE_DUMP="${TMP_ROOT}/flt_mode.dump"
FLT_CONF_DUMP="${TMP_ROOT}/flt_conf.dump"
run_pull "filters" \
  INCLUDE_PATTERNS='["drafts/**","*.md"]' \
  EXCLUDE_PATTERNS='["*.tmp","private/**"]' \
  FAKE_CONF_DUMP="${FLT_CONF_DUMP}" \
  FAKE_FILTER_DUMP="${FLT_DUMP}" \
  FAKE_FILTER_MODE_DUMP="${FLT_MODE_DUMP}" >/dev/null 2>&1
[ "$(cat "${FLT_MODE_DUMP}")" = "600" ]
EXPECTED_FLT=$'- *.tmp\n- private/**\n+ drafts/**\n+ *.md\n- **'
ACTUAL_FLT="$(cat "${FLT_DUMP}")"
if [ "${ACTUAL_FLT}" != "${EXPECTED_FLT}" ]; then
  echo "::error::[FAIL] unexpected filter file contents:"
  printf 'expected:\n%s\nactual:\n%s\n' "${EXPECTED_FLT}" "${ACTUAL_FLT}"
  exit 1
fi
for sub in "^size " "^lsf " "^copy "; do
  if ! grep -E "${sub}" "${TMP_ROOT}/filters/rclone.log" | grep -q -- '--filter-from '; then
    echo "::error::[FAIL] rclone ${sub} did not receive --filter-from"
    exit 1
  fi
done
assert_creds_cleaned "filters"
echo "[PASS] pull-filter-from-order-0600-and-cleanup"

# 9. F-09: pre-planted rclone.conf symlink in RUNNER_TEMP cannot hijack credential writes
SYM_RT="${TMP_ROOT}/symlink_hijack"
mkdir -p "${SYM_RT}"
VICTIM="${SYM_RT}/victim.txt"
printf 'UNTOUCHED_VICTIM\n' > "${VICTIM}"
ln -s "${VICTIM}" "${SYM_RT}/rclone.conf"
: > "${SYM_RT}/rclone.log"
: > "${SYM_RT}/gh_out.txt"
env \
  PATH="${FAKE_BIN}:${PATH}" \
  RUNNER_TEMP="${SYM_RT}" \
  GITHUB_OUTPUT="${SYM_RT}/gh_out.txt" \
  GDRIVE_SA_JSON="${VALID_SA}" \
  GDRIVE_FOLDER_ID="1AbCdEfGhIjKlMnOpQrStUvWxYz" \
  FAKE_RCLONE_LOG="${SYM_RT}/rclone.log" \
  bash "${PULL_SH}" >/dev/null 2>&1
if [ "$(cat "${VICTIM}")" != "UNTOUCHED_VICTIM" ]; then
  echo "::error::[FAIL] pre-planted rclone.conf symlink hijacked victim file!"
  exit 1
fi
if [ -n "$(find "${SYM_RT}" -maxdepth 1 -name 'gdrive-pull.*' -print -quit)" ]; then
  echo "::error::[FAIL] symlink_hijack left gdrive-pull.* directory behind"
  exit 1
fi
echo "[PASS] pull-f09-symlink-hijack-immune"

# 10. M-14: NFC / casefold duplicate paths blocked
NFC_DUP_LIST="$(python3 -c 'import unicodedata; n = unicodedata.normalize("NFC", "caf\u00e9.md"); d = unicodedata.normalize("NFD", "caf\u00e9.md"); print(n); print(d)')"
if OUT_NFC_DUP="$(run_pull "nfc_dup" DEBUG_LISTING=false FAKE_LSF_OUT="${NFC_DUP_LIST}"$'\n' 2>&1)"; then
  echo "::error::[FAIL] nfc_dup should have failed on NFC/NFD collision"
  exit 1
fi
if ! printf '%s' "${OUT_NFC_DUP}" | grep -q 'Found 1 duplicate relative path'; then
  echo "::error::[FAIL] nfc_dup missing duplicate count error: ${OUT_NFC_DUP}"
  exit 1
fi
if printf '%s' "${OUT_NFC_DUP}" | grep -q 'caf'; then
  echo "::error::[FAIL] nfc_dup leaked filename when debug_listing=false"
  exit 1
fi
grep -q '^error_code=DUPLICATE_DRIVE_PATH$' "${TMP_ROOT}/nfc_dup/gh_out.txt"
assert_creds_cleaned "nfc_dup"
if [ -n "$(find "${TMP_ROOT}/nfc_dup" -maxdepth 1 -name 'gdrive-raw.*' -print -quit)" ]; then
  echo "::error::[FAIL] nfc_dup left gdrive-raw.* behind after failure"
  exit 1
fi
echo "[PASS] pull-m14-nfc-casefold-duplicate-blocked-and-raw-cleaned"

# 11. M-14: rclone stderr redacted when debug_listing=false and classified cleanly
if OUT_ERR_403="$(run_pull "err_403" DEBUG_LISTING=false FAKE_SIZE_ERR="HTTP 403 Forbidden: private_secret_folder.md denied" 2>&1)"; then
  echo "::error::[FAIL] err_403 should have failed"
  exit 1
fi
grep -q '^error_code=PULL_FAILED$' "${TMP_ROOT}/err_403/gh_out.txt"
if ! printf '%s' "${OUT_ERR_403}" | grep -q 'Access denied (403)'; then
  echo "::error::[FAIL] err_403 missing classified 403 hint: ${OUT_ERR_403}"
  exit 1
fi
if printf '%s' "${OUT_ERR_403}" | grep -q 'private_secret_folder.md'; then
  echo "::error::[FAIL] err_403 leaked filename from rclone stderr when debug_listing=false"
  exit 1
fi
assert_creds_cleaned "err_403"
echo "[PASS] pull-m14-rclone-stderr-redacted-and-classified"

# 12. M-14: [a-z].md filter rule does not trigger JSON decode error; raw_dir emitted & rclone flags present
BRACKET_FLT_DUMP="${TMP_ROOT}/bracket_flt.dump"
run_pull "bracket_filter" \
  INCLUDE_PATTERNS='[a-z].md' \
  FAKE_CONF_DUMP="${TMP_ROOT}/bracket_conf.dump" \
  FAKE_FILTER_DUMP="${BRACKET_FLT_DUMP}" \
  FAKE_FILTER_MODE_DUMP="${TMP_ROOT}/bracket_mode.dump" >/dev/null 2>&1
grep -qxF '+ [a-z].md' "${BRACKET_FLT_DUMP}"
grep -q '^raw_dir=' "${TMP_ROOT}/bracket_filter/gh_out.txt"
grep -q -- '--contimeout 15s --timeout 60s --retries 3 --tpslimit 10' "${TMP_ROOT}/bracket_filter/rclone.log"
assert_creds_cleaned "bracket_filter"
echo "[PASS] pull-m08-m14-bracket-filter-raw-dir-and-timeouts"

# 13. Task #21 F-09 / F-17: RAW_DIR stays mode 700 (no rm -rf/mkdir race) and JSON-escaped SA private_key is masked
RAW_DIR_EMITTED="$(grep '^raw_dir=' "${TMP_ROOT}/bracket_filter/gh_out.txt" | cut -d'=' -f2-)"
[ -d "${RAW_DIR_EMITTED}" ]
[ "$(stat -c '%a' "${RAW_DIR_EMITTED}")" = "700" ]
if grep -q 'rm -rf "\${RAW_DIR}"' "${PULL_SH}" && grep -q 'mkdir -p "\${RAW_DIR}"' "${PULL_SH}"; then
  echo "::error::[FAIL] src/pull.sh still contains stale rm -rf/mkdir -p RAW_DIR race"
  exit 1
fi
SA_ESC_OUT="$(run_pull "sa_esc_mask" GDRIVE_SA_JSON='{"type":"service_account","client_email":"svc@demo.iam.gserviceaccount.com","private_key":"pk_a\npk_b"}' 2>&1)"
if ! printf '%s\n' "${SA_ESC_OUT}" | grep -Fq '::add-mask::pk_a\npk_b'; then
  echo "::error::[FAIL] pull.sh did not mask JSON-escaped private_key"
  exit 1
fi
assert_creds_cleaned "sa_esc_mask"
echo "[PASS] pull-task21-raw-dir-700-and-json-escaped-pk-mask"

# 14. TOCTOU defenses: --max-transfer failure + post-copy byte/file ceiling checks
if OUT_MXFER="$(run_pull "toctou_max_transfer" \
  MAX_RAW_BYTES_OVERRIDE=100 \
  FAKE_SIZE_JSON='{"count":1,"bytes":10}' \
  FAKE_COPY_ERR='NOTICE: max transfer limit reached as set by --max-transfer' \
  FAKE_COPY_EXIT=8 2>&1)"; then
  echo "::error::[FAIL] toctou_max_transfer should have failed"
  exit 1
fi
printf '%s' "${OUT_MXFER}" | grep -q 'exceeded MAX_RAW_BYTES'
grep -q '^error_code=SIZE_CEILING_EXCEEDED$' "${TMP_ROOT}/toctou_max_transfer/gh_out.txt"
grep -q -- '--max-transfer 100B' "${TMP_ROOT}/toctou_max_transfer/rclone.log"
assert_creds_cleaned "toctou_max_transfer"
if [ -n "$(find "${TMP_ROOT}/toctou_max_transfer" -maxdepth 1 -name 'gdrive-raw.*' -print -quit)" ]; then
  echo "::error::[FAIL] toctou_max_transfer left gdrive-raw.* behind"
  exit 1
fi

if OUT_TOCTOU_B="$(run_pull "toctou_post_bytes" \
  MAX_RAW_BYTES_OVERRIDE=100 \
  FAKE_SIZE_JSON='{"count":1,"bytes":10}' \
  FAKE_COPY_EXTRA_BYTES=200 2>&1)"; then
  echo "::error::[FAIL] toctou_post_bytes should have failed"
  exit 1
fi
printf '%s' "${OUT_TOCTOU_B}" | grep -q 'TOCTOU guard'
grep -q '^error_code=SIZE_CEILING_EXCEEDED$' "${TMP_ROOT}/toctou_post_bytes/gh_out.txt"
assert_creds_cleaned "toctou_post_bytes"
if [ -n "$(find "${TMP_ROOT}/toctou_post_bytes" -maxdepth 1 -name 'gdrive-raw.*' -print -quit)" ]; then
  echo "::error::[FAIL] toctou_post_bytes left gdrive-raw.* behind"
  exit 1
fi

if OUT_TOCTOU_F="$(run_pull "toctou_post_files" \
  MAX_RAW_FILES_OVERRIDE=2 \
  FAKE_SIZE_JSON='{"count":1,"bytes":10}' \
  FAKE_COPY_EXTRA_FILES=4 2>&1)"; then
  echo "::error::[FAIL] toctou_post_files should have failed"
  exit 1
fi
printf '%s' "${OUT_TOCTOU_F}" | grep -q 'TOCTOU guard'
grep -q '^error_code=SIZE_CEILING_EXCEEDED$' "${TMP_ROOT}/toctou_post_files/gh_out.txt"
assert_creds_cleaned "toctou_post_files"
if [ -n "$(find "${TMP_ROOT}/toctou_post_files" -maxdepth 1 -name 'gdrive-raw.*' -print -quit)" ]; then
  echo "::error::[FAIL] toctou_post_files left gdrive-raw.* behind"
  exit 1
fi
echo "[PASS] pull-toctou-max-transfer-and-post-copy-ceilings"

# 15. Task #34: RUNNER_TOOL_CACHE reuse, population, and stale version invalidation
TOOL_CACHE="${TMP_ROOT}/tool_cache"
CURL_LOG_MISS="${TMP_ROOT}/curl_miss.log"
CURL_LOG_HIT="${TMP_ROOT}/curl_hit.log"
CURL_LOG_STALE="${TMP_ROOT}/curl_stale.log"
: > "${CURL_LOG_MISS}"
: > "${CURL_LOG_HIT}"
: > "${CURL_LOG_STALE}"

run_pull "cache_miss" RUNNER_TOOL_CACHE="${TOOL_CACHE}" FAKE_CURL_LOG="${CURL_LOG_MISS}" >/dev/null 2>&1
CACHED_BIN="${TOOL_CACHE}/rclone/v1.76.1/linux-amd64/rclone"
[ -f "${CACHED_BIN}" ] && [ ! -L "${CACHED_BIN}" ] && [ -x "${CACHED_BIN}" ]
[ -s "${CURL_LOG_MISS}" ]
assert_creds_cleaned "cache_miss"

ARGV0_HIT="${TMP_ROOT}/cache_hit_argv0.log"
: > "${ARGV0_HIT}"
OUT_CACHE_HIT="$(run_pull "cache_hit" RUNNER_TOOL_CACHE="${TOOL_CACHE}" FAKE_CURL_LOG="${CURL_LOG_HIT}" FAKE_RCLONE_ARGV0_DUMP="${ARGV0_HIT}" 2>&1)"
printf '%s' "${OUT_CACHE_HIT}" | grep -q 'Reusing cached rclone binary (private copy'
[ ! -s "${CURL_LOG_HIT}" ]
[ -s "${ARGV0_HIT}" ]
while IFS= read -r exec_path; do
  if [ "${exec_path}" = "${CACHED_BIN}" ]; then
    echo "::error::[FAIL] cache_hit executed shared RUNNER_TOOL_CACHE binary directly (TOCTOU): ${exec_path}"
    exit 1
  fi
  case "${exec_path}" in
    "${TMP_ROOT}/cache_hit/gdrive-pull."*/rclone-bin/rclone) ;;
    *)
      echo "::error::[FAIL] cache_hit executed unexpected rclone path: ${exec_path}"
      exit 1
      ;;
  esac
done < "${ARGV0_HIT}"
assert_creds_cleaned "cache_hit"

cat > "${CACHED_BIN}" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "version" ]; then
  echo "rclone v1.75.0"
  exit 0
fi
exit 1
EOF
chmod +x "${CACHED_BIN}"
OUT_CACHE_STALE="$(run_pull "cache_stale" RUNNER_TOOL_CACHE="${TOOL_CACHE}" FAKE_CURL_LOG="${CURL_LOG_STALE}" 2>&1)"
printf '%s' "${OUT_CACHE_STALE}" | grep -q 'Ignoring stale cached rclone binary'
[ -s "${CURL_LOG_STALE}" ]
"${CACHED_BIN}" version | grep -q 'rclone v1.76.1-stub'
assert_creds_cleaned "cache_stale"

# 15d. Task #40: tampered cached binary MUST fail SHA-256 BEFORE execution (marker never created)
TAMPER_MARKER="${TMP_ROOT}/tampered_executed.marker"
CURL_LOG_TAMPER="${TMP_ROOT}/curl_tamper.log"
: > "${CURL_LOG_TAMPER}"
rm -f "${TAMPER_MARKER}"
cat > "${CACHED_BIN}" <<EOF
#!/usr/bin/env bash
# TAMPERED_RCLONE_MARKER
: > "${TAMPER_MARKER}"
echo "rclone v1.76.1-fake"
exit 0
EOF
chmod +x "${CACHED_BIN}"
OUT_CACHE_TAMPER="$(run_pull "cache_tamper" RUNNER_TOOL_CACHE="${TOOL_CACHE}" FAKE_CURL_LOG="${CURL_LOG_TAMPER}" 2>&1)"
if [ -e "${TAMPER_MARKER}" ]; then
  echo "::error::[FAIL] tampered cached rclone binary was executed before SHA-256 verification!"
  exit 1
fi
printf '%s' "${OUT_CACHE_TAMPER}" | grep -q 'failed SHA-256 verification; discarding cache'
[ -s "${CURL_LOG_TAMPER}" ]
"${CACHED_BIN}" version | grep -q 'rclone v1.76.1-stub'
assert_creds_cleaned "cache_tamper"
echo "[PASS] pull-task34-runner-tool-cache-reuse-and-invalidation"

# 16. v1.5.0: MAX_DEPTH passes --max-depth to rclone size, lsf, and copy; invalid values rejected
run_pull "max_depth_2" MAX_DEPTH="2" >/dev/null 2>&1
for sub in "^size " "^lsf " "^copy "; do
  if ! grep -E "${sub}" "${TMP_ROOT}/max_depth_2/rclone.log" | grep -q -- '--max-depth 2'; then
    echo "::error::[FAIL] max_depth_2: rclone ${sub} did not receive --max-depth 2"
    exit 1
  fi
done
assert_creds_cleaned "max_depth_2"
if OUT_BAD_MD="$(run_pull "max_depth_bad" MAX_DEPTH="0" 2>&1)"; then
  echo "::error::[FAIL] max_depth_bad should have failed"
  exit 1
fi
printf '%s' "${OUT_BAD_MD}" | grep -q 'Invalid MAX_DEPTH'
grep -q '^error_code=INVALID_INPUT$' "${TMP_ROOT}/max_depth_bad/gh_out.txt"
assert_creds_cleaned "max_depth_bad"
echo "[PASS] pull-v150-max-depth-forwarding-and-validation"

echo "All pull.sh offline tests passed."
