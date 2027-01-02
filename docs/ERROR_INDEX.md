# Error Lookup Index (Fast Token-Saving Reference)

**AI Agent Rule: grep this file FIRST before reading any other doc!** Stop immediately on a match; consult [ERROR_CODES.md](./ERROR_CODES.md) only if an error code is missing here or needs full policy context.

## 1. Google Drive & GCP Setup Errors

| Error Keyword / Symptom | Root Cause (1 line) | 1-Step Fix |
| :--- | :--- | :--- |
| Green run, `Staged 0 file(s)` | Folder not shared with Service Account email, or wrong folder ID | Share the exact Drive folder with `...@...iam.gserviceaccount.com` as **Viewer** |
| `Error 403: Google Drive API has not been used` / `accessNotConfigured` | Drive API disabled in the GCP project owning the SA key | Enable **Google Drive API** in that exact GCP project and wait ~60s |
| `Missing authentication credentials` / missing `GDRIVE_SA_JSON` | Neither `GDRIVE_SA_JSON` nor `GDRIVE_ACCESS_TOKEN` secret is set/passed | Add `GDRIVE_SA_JSON` in repo secrets and map it under `secrets:`/`with:` |
| `Invalid GDRIVE_SA_JSON format` | Truncated JSON, wrong key type, or missing `client_email`/`private_key` | Re-pipe the untouched `.json` key via `gh secret set GDRIVE_SA_JSON` |
| `Invalid GDRIVE_FOLDER_ID` | Pasted full Drive URL, trailing `?usp=...`, or parent directory ID | Copy only the 10–128 char ID right after `/folders/` |
| Shared Drive `404` or empty listing | Missing `gdrive_team_drive_id`, or SA not added to Shared Drive | Add SA as Shared Drive **Viewer** and pass `gdrive_team_drive_id` |
| `Provide exactly one of GDRIVE_SA_JSON or GDRIVE_ACCESS_TOKEN` | Both auth inputs were supplied at the same time | Pass only Service Account JSON **or** WIF access token, never both |
| WIF `Unable to acquire impersonated credentials` / `id-token` error | Caller job lacks `permissions: { id-token: write }` or wrong provider | Add `id-token: write` to the isolated sync job and verify WIF IAM binding |
| `PULL_FAILED` with `401` / `invalid_grant` | Revoked SA key or expired short-lived WIF token | Rotate SA key / update `GDRIVE_SA_JSON`, or re-mint WIF `access_token` |
| `PULL_FAILED` with `429` / `rateLimitExceeded` | Too many Drive API calls in a short window | Reduce cron frequency or narrow scope with `max_depth` / `include_patterns` |

## 2. GitHub Actions UI & Workflow Traps

| Error Keyword / Symptom | Root Cause (1 line) | 1-Step Fix |
| :--- | :--- | :--- |
| Edited YAML, clicked **Re-run**, same old error | GitHub `Re-run` replays the **old** workflow snapshot | Click **Run workflow** (fresh dispatch) instead of **Re-run** |
| Secret name rejected / garbled YAML on save | Browser auto-translate mutated field names or YAML keywords | Turn off browser auto-translate and re-enter exact names |
| Checked `Enable debug logging`, guardrail still blocks | Actions debug logging does not bypass security guardrails | Fix the underlying `error_code` (use `debug_listing: true` only for safe filenames) |
| `PR_PERMISSION_DENIED` (`not permitted to create or approve pull requests`) | Repo blocks GitHub Actions from opening Pull Requests | Enable `Allow GitHub Actions to create and approve pull requests` in Actions settings |
| `PR_ERROR` | GitHub API error while listing, creating, or updating the Pull Request | Check workflow log error details, `pull-requests: write`, and existing PR state; the branch is already pushed |
| Sync PR opened, downstream `pull_request` CI never runs | Built-in `github.token` does not trigger downstream workflows | Chain a read-only job in the same workflow (`caller-mobile-auto.yml`) or pass PAT/App `GH_TOKEN` |
| `PUSH_PERMANENT_ERROR` (`GH006` / `GH013` / `protected branch`) | `push_mode: direct` cannot push to a protected branch | Switch to `push_mode: pr` and merge via Pull Request |
| Mobile run shows `cancelled` | User tapped Cancel or closed confirmation incorrectly | Re-trigger `Run workflow` and close the app without cancelling |
| `Missing required command` (`INVALID_INPUT`) | Minimal/self-hosted runner lacks `python3`, `curl`, `unzip`, `git`, `rsync`, or `gh` | Use `ubuntu-latest`/`ubuntu-24.04-arm` or install missing CLI tools |
| `Invalid max_depth` | Non-integer or value outside `1..20` | Pass a positive integer string `"1"` through `"20"` (or leave empty) |
| `Invalid pr_assignees` / `Invalid pr_reviewers` | Invalid username/`org/team-slug`, leading `-`, control char, or `>10` items | Supply ≤10 valid GitHub usernames (or `@me` for assignees; `org/team-slug` for reviewers) |

## 3. Guardrails, Secrets & Archives (`error_code` Quick Map)

| Error Keyword / Symptom | Root Cause (1 line) | 1-Step Fix |
| :--- | :--- | :--- |
| `SECRET_DETECTED` (real credential) | Live token/key/password matched content or path rules (`.env`, `rclone.conf`, etc.) | Remove file from Drive and **rotate the credential immediately** |
| `SECRET_DETECTED` (synthetic test fixture) | Fake/example value triggered content secret scan | Add a scoped repo-root `.gdrive-sync-ignore` rule (`secret:<RULE>:<glob>`) or `exempt_github_token_sha256` |
| `SECRET_DETECTED` (`<Q7M2...>` / `${Q7M2...}`) | High-entropy uppercase wrapped value is no longer treated as a placeholder | Replace with a real placeholder phrase like `<YOUR_API_KEY_HERE>` or `${DB_PASSWORD}` |
| `PROTECTED_PATH_BLOCKED` | File/path hits `.git`, `.github`, `.vscode`, `.husky`, `.gdrive-sync-ignore`, `*.code-workspace`, or symlink ancestor | Remove the protected path/symlink from Drive; permanent paths cannot be opted in |
| `AGENT_CONFIG_BLOCKED` | Contains AI rules or MCP configs (`.cursor/`, `CLAUDE.md`, `AGENTS.md`, `.mcp.json`, etc.) | Remove from Drive, or set `allow_agent_config_files: true` only if trusted |
| `BUILD_CONFIG_BLOCKED` | Contains build scripts (`Makefile`, `setup.py`, `pyproject.toml`, `build.rs`, `justfile`, etc.) | Remove from Drive, or set `allow_build_config_files: true` only if trusted |
| `WINDOWS_UNSAFE_FILENAME` | Contains `<>:"\|?*\`, control/bidi chars, trailing space/dot, or `CON`/`NUL`/`COM1` names | Rename file/folder to a portable ASCII/UTF-8 name |
| `CASE_COLLISION` / `PATH_COLLISION` | Two names differ only by case/Unicode normalization, or file collides with folder | Deduplicate or rename colliding entries in Drive or inside `.zip` |
| `DUPLICATE_DRIVE_PATH` | Drive folder has multiple files with the same `NFC + casefold()` relative path | Rename or remove duplicate Drive files/exports (`debug_listing: true` reveals names) |
| `DISGUISED_ARCHIVE` | Non-archive extension (e.g. `.md`/`.txt`/`.jar`) holds ZIP structure, or nesting > 3 | Rename real bundles to `.zip` or flatten archives nested deeper than 3 layers |
| `UNSUPPORTED_ARCHIVE` | Contains `7z`, `RAR`, `zstd` (`.zst`/`.tar.zst`), or TAR sparse (`GNU.sparse.*` / type `S`) | Re-pack as standard unencrypted `.zip` or non-sparse `.tar`/`.tar.gz`, or extract first |
| `ENCRYPTED_ZIP` | Password-protected or WinZip AES-encrypted archive | Upload an unencrypted archive; encrypted archives always fail closed |
| `CORRUPT_ZIP` | Truncated `.xz`, malformed ZIP/tar, non-zero dir payload, or corrupt `bzip2`/`LZMA` member | Recreate or remove the broken archive |
| `SIZE_CEILING_EXCEEDED` (`.xz` memlimit) | `.xz` stream dictionary exceeds 64 MiB decoder cap (`MAX_LZMA_MEMLIMIT`) | Recompress `xz -9` / >=64 MiB-dictionary archives using `xz -6` (or `.tar.gz`/`.zip`) |
| `SIZE_CEILING_EXCEEDED` (file/batch/metadata) | Single file > 95 MiB, batch > 1 GiB / 500 MiB unzip, PAX/gzip header over cap, or >64 embedded gz probes | Archive old folders, set `max_age`/`max_depth`/`exclude_patterns`, or split large batches |
| `ZIP_FILE_COUNT_EXCEEDED` | Archive has > 10,000 entries or extracted stage > 5,000 files | Split oversized archives into smaller batches |
| `SCAN_TIMEOUT` | Scan/extraction exceeded 120s deadline | Exclude bulky binaries or split the Drive folder into smaller runs |
| `INVALID_INPUT` (`.gdrive-sync-ignore` glob) | Glob > 256 chars, > 4 `**` wildcards, unclosed `[`, empty `[]`, or reversed `[z-a]` | Simplify the glob pattern at repo-root `.gdrive-sync-ignore` |

## 4. Delivery, Git & Mirror Delete

| Error Keyword / Symptom | Root Cause (1 line) | 1-Step Fix |
| :--- | :--- | :--- |
| `DIRTY_WORKTREE` | Non-empty index, dirty `target_subdir`, or collision with untracked `.gitignore` file | Start from a clean checkout and move/commit conflicting ignored files |
| `BRANCH_SAFETY_ERROR` (HEAD / ref) | Detached HEAD, `target_branch` mismatch, `*/merge` ref, or `pr_branch == target_branch` | Check out the intended branch and use a distinct `pr_branch` |
| `BRANCH_SAFETY_ERROR` (PR ownership) | Remote PR branch HEAD lacks `github-actions[bot]` author/committer or `GDrive-Sync: true` trailer | Reconcile collaborator commits manually or pick a new `pr_branch` |
| `REBASE_CONFLICT` | Concurrent edit conflicted on the same lines in `push_mode: direct` | Resolve conflicts locally or switch to `push_mode: pr` |
| `SNAPSHOT_MISMATCH` | Repo/Drive state changed between `PREVIEW` and `DELETE:<count>:<sha256_64>` | Re-run with `confirm_mirror_delete: PREVIEW` and use the new 64-hex token |
| `mirror_delete=true` refused (`INVALID_INPUT`) | Combined with root `.`, empty stage, `max_age`, `max_depth`, or include/exclude filters | Keep `mirror_delete: false` or target a non-empty subdir with no filters/limits |

## 5. Google Docs / Sheets & Large Folder Quirks

| Error Keyword / Symptom | Root Cause (1 line) | 1-Step Fix |
| :--- | :--- | :--- |
| Exported Docs `.md` is multi-megabyte | Inline pasted images exported as giant Base64 blobs | Keep images as linked files or reduce image resolution inside the Google Doc |
| Exported Sheets `.csv` misses extra tabs | CSV format can export only the first sheet tab | Use `google_docs_export_formats: "md,xlsx,pptx,pdf"` to preserve all tabs |
| Scheduled sync gets slower over time | Historical archive subfolders are re-listed and scanned every run | Move old files under `archive/`, set `max_depth: "1"`, or add `exclude_patterns: "archive/**"` |
| `ignored_count > 0` (files missing from commit) | Target repo `.gitignore` matched synced filenames | Inspect `::warning::` (with `debug_listing: true` if safe) and adjust `.gitignore` |

## Appending a New Error (For AI Maintainers)

Keep entries redacted (zero secrets/private names) and append one single line under the matching section:

```markdown
| `<EXACT_CODE_OR_SHORT_SYMPTOM>` | <1-line root cause> | <1-line concrete fix> |
```

Full enum specifications and remediation details live in [ERROR_CODES.md](./ERROR_CODES.md).
