# Google Drive to GitHub Sync

[![CI](https://github.com/r3v01nter/gdrive-to-github-action/actions/workflows/ci.yml/badge.svg)](https://github.com/r3v01nter/gdrive-to-github-action/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/r3v01nter/gdrive-to-github-action)](https://github.com/r3v01nter/gdrive-to-github-action/releases/latest)
[![Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-GDrive%20to%20GitHub%20Sync-blue?logo=github)](https://github.com/marketplace/actions/gdrive-to-github-sync)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Pull files, `.zip` bundles, and native Google Docs from a Google Drive folder into any GitHub repository with SHA256-pinned `rclone`, hardened archive extraction, AI rules-file backdoor protection, secret scanning, two-phase snapshot deletion, and idempotent Pull Request delivery — a **zero-trust hand, not a brain**.

> **Quick Links:** [Beginner Step-by-Step Guide](./docs/BEGINNER_GUIDE.md) · [AI Agent Guide (Interactive Wizard)](./AGENT_GUIDE.md) · [Error Lookup Index](./docs/ERROR_INDEX.md) · [llms.txt](./llms.txt) · [Security](./SECURITY.md)

## Design Goals

- **Zero-trust hand, not a brain:** Treat Google Drive and upstream AI outputs strictly as an untrusted data plane — never execute synced code and never hand GitHub write tokens to AI apps.
- **Zero third-party runtime deps & immutable pinning:** Pure Python stdlib + pinned `rclone v1.76.1` (SHA-256 verified) and full 40-char commit SHA references everywhere.
- **Fail-closed safety over convenience:** Block secrets, disguised/sparse/encrypted archives, Windows-unsafe names, AI/build configs, and unconfirmed deletions before commit.
- **PC-optional, mobile & AI native:** Drop files from any device, batch into one deterministic PR, and review/merge from your phone.
- **Honest security boundaries:** Clearly disclose what regexes/static scans cannot detect (natural-language prompt injection, arbitrary PII, unextracted ZIPs when `unzip_archives: false`).

## Token-Saving Documentation Index

| File | Purpose | When to Read |
| :--- | :--- | :--- |
| [AGENT_GUIDE.md](./AGENT_GUIDE.md) | AI Agent read routing + 4-step multiple-choice setup wizard | First turn when collaborating with an AI assistant |
| [docs/BEGINNER_GUIDE.md](./docs/BEGINNER_GUIDE.md) | Click-by-click GCP, Drive, GitHub, and first Dry-Run guide | Setting up from scratch (zero experience) |
| [docs/ERROR_INDEX.md](./docs/ERROR_INDEX.md) | High-density 1-line error symptom → fix lookup table | **First stop** when any run fails or behaves unexpectedly |
| [docs/ERROR_CODES.md](./docs/ERROR_CODES.md) | Full `error_code` enum definitions & triggers | When `ERROR_INDEX.md` does not cover an edge case |
| [docs/AI_MOBILE_GUIDE.md](./docs/AI_MOBILE_GUIDE.md) | Scheduled mobile drop-box + copy-paste AI prompt cards | Daily phone / AI app workflow |
| [llms.txt](./llms.txt) | Single-file compact context card for AI apps | Paste or link once in ChatGPT/Claude/Gemini/DeepSeek |
| [SECURITY.md](./SECURITY.md) | Threat model, credential rotation, trust boundaries & CVE notes | Security or compliance review |

> **For AI Agents (Quick Launch Rule):** Do not read the entire repo. On errors, **`grep` [docs/ERROR_INDEX.md](./docs/ERROR_INDEX.md) first**. For setup, follow the multiple-choice wizard in [AGENT_GUIDE.md](./AGENT_GUIDE.md) and reply in the user's language.

```mermaid
flowchart LR
    U["Upstream\n(AI Agents / Mobile / Automation)"] --> D["Google Drive Folder\n(drive.readonly)"]
    D --> P["Pinned rclone v1.76.1\n(SHA-256 + --fast-list + Dup Check)"]
    P --> G["Guardrails Firewall\n(Safe Unzip / Rules & Win / 20 Secrets)"]
    G --> R["Deliver Gate\n(Snapshot Delete / .gitignore Check)"]
    R --> GH["GitHub Repo\n(Direct Retry or Idempotent PR)"]
```

## Quick Start (Composite Action)

Add this step to any workflow on Linux (`amd64` / `arm64`) after checking out your repository:

```yaml
permissions:
  contents: write
  pull-requests: write # required only when push_mode: pr

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      fetch-depth: 10
      persist-credentials: false

  - uses: r3v01nter/gdrive-to-github-action@c80acb08c2856ee74f2a59cd7cdee97bbc22ae65 # v1.5.0
    with:
      gdrive_sa_json: ${{ secrets.GDRIVE_SA_JSON }}
      gdrive_folder_id: ${{ secrets.GDRIVE_FOLDER_ID }}
      target_subdir: "inbox/gdrive"
      export_google_docs: true
      push_mode: pr
```

For keyless **GCP Workload Identity Federation (WIF / OIDC)** without JSON keys (add `id-token: write` to the caller job `permissions:`):

```yaml
permissions:
  contents: write
  pull-requests: write # required only when push_mode: pr
  id-token: write

steps:
  - id: auth
    uses: google-github-actions/auth@9f7340860df7cdfaba9f643d21e26ff0024a5e77 # v3.1.0
    with:
      workload_identity_provider: ${{ vars.GCP_WIF_PROVIDER }}
      service_account: ${{ vars.GCP_SERVICE_ACCOUNT }}
      token_format: "access_token"
      access_token_scopes: "https://www.googleapis.com/auth/drive.readonly"
      create_credentials_file: false
  - uses: r3v01nter/gdrive-to-github-action@c80acb08c2856ee74f2a59cd7cdee97bbc22ae65 # v1.5.0
    with:
      gdrive_access_token: ${{ steps.auth.outputs.access_token }}
      gdrive_folder_id: ${{ secrets.GDRIVE_FOLDER_ID }}
      push_mode: pr
```

> **WIF job-isolation warning:** `id-token: write` applies to the **entire job**. Keep the auth + sync steps in a dedicated minimal job and never mix them with untrusted build/test steps.

> **CI trigger note:** commits and PRs created with the built-in `GITHUB_TOKEN` do **not** trigger downstream GitHub Actions workflows (auto-opened PRs will not run PR checks automatically). Pass a fine-grained PAT or GitHub App token via `github_token` (or secret `GH_TOKEN` on `sync-reusable.yml`) if you require automatic checks on synced PRs.

Examples: [caller-action.yml](./examples/caller-action.yml) | [caller-action-wif.yml](./examples/caller-action-wif.yml) | [caller-multi-folder.yml](./examples/caller-multi-folder.yml) | [caller-reusable.yml](./examples/caller-reusable.yml) | [caller-with-failure-alert.yml](./examples/caller-with-failure-alert.yml).

## Setup Requirements

1. Create a Google Cloud Service Account JSON key and store it as secret `GDRIVE_SA_JSON`.
2. Share only your dedicated source folder with the Service Account `client_email` as **Viewer** (`drive.readonly`).
3. Store the folder ID from its URL as secret `GDRIVE_FOLDER_ID`.
4. Grant workflow permissions: `contents: write` (and `pull-requests: write` when `push_mode: pr`). For `push_mode: pr`, also enable `Allow GitHub Actions to create and approve pull requests` under `Settings → Actions → General → Workflow permissions`.
5. Optional custom token for reusable workflows: pass a PAT/App token via secret `GH_TOKEN` (avoids the reserved `GITHUB_*` secret prefix; defaults to `github.token`).

## Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `gdrive_sa_json` | `""` | Google Cloud Service Account JSON key (`type: service_account`, `client_email`, `private_key`). Mutually exclusive with `gdrive_access_token`. |
| `gdrive_access_token` | `""` | Short-lived OAuth2 access token for keyless GCP WIF (`google-github-actions/auth`, `create_credentials_file: false`). Mutually exclusive with `gdrive_sa_json`. |
| `gdrive_folder_id` | *required* | Google Drive folder ID (10–128 URL-safe chars). |
| `gdrive_team_drive_id` | `""` | Optional Google Shared Drive (Team Drive) ID (8–128 URL-safe chars). |
| `include_patterns` | `""` | Comma- or newline-separated `rclone` glob includes (brace-aware; incompatible with `mirror_delete`). |
| `exclude_patterns` | `""` | Comma- or newline-separated `rclone` glob excludes (brace-aware; incompatible with `mirror_delete`). |
| `dry_run` | `"false"` | Full validate/pull/guardrails + read-only diff & summary; never creates directories, commits, pushes, or opens PRs. |
| `target_subdir` | `""` | Destination subdir (defaults to `inbox/gdrive`; `.` or `ROOT` targets repo root; nested protected dirs blocked). |
| `target_branch` | `""` | Optional expected branch (auto-checked out by `sync-reusable.yml`; aborts on mismatch or detached HEAD). |
| `pr_branch` | `""` | Optional deterministic PR branch for `push_mode: pr` (defaults to `sync/gdrive` or a slug per `target_subdir`). |
| `pr_title` | `""` | Optional custom single-line PR title (max 200 chars). |
| `pr_labels` | `""` | Optional comma-separated PR labels (max 10 labels, 50 chars each; missing labels warn without failing). |
| `pr_draft` | `"false"` | Open **new** PRs as draft when `push_mode: pr` (never toggles existing open PRs). |
| `pr_assignees` | `""` | Optional comma-separated or JSON array of GitHub usernames (or `@me`, max 10; non-fatal). |
| `pr_reviewers` | `""` | Optional comma-separated or JSON array of GitHub usernames or `org/team-slug` (max 10; non-fatal). |
| `max_depth` | `""` | Optional positive integer (`1`–`20`) passed as `rclone --max-depth`; incompatible with `mirror_delete`. |
| `unzip_archives` | `"true"` | Safely extract `.zip` files and skip raw `.zip` archives. |
| `export_google_docs` | `"false"` | Export native Google Docs/Sheets/Slides instead of skipping them. |
| `google_docs_export_formats` | `"md,csv,pptx,pdf"` | Ordered export formats (Docs → `.md`, Sheets → `.csv`, Slides → `.pptx`). |
| `push_mode` | `"direct"` | `direct` (smart rebase & push retry) or `pr` (reuse deterministic branch & create/update PR). |
| `commit_message` | `""` | Custom commit message (whitespace-only falls back to timestamped `chore(sync)`). |
| `debug_listing` | `"false"` | Print sanitized filenames in logs and public preview/duplicate/ignored diagnostics. |
| `skip_nested_zips` | `"false"` | Warn and skip nested `.zip` archives instead of failing. |
| `allow_agent_config_files` | `"false"` | Opt-in to allow AI rules / MCP config files (`CLAUDE.md`, `AGENTS.md`, `.mcp.json`, `.cursor/`, `.trae/`, etc.) with a warning. |
| `allow_build_config_files` | `"false"` | Opt-in to allow build/packaging scripts (`Makefile`, `setup.py`, `pyproject.toml`, `build.rs`, `.cargo/config.toml`, `.yarnrc.yml`) with a warning. |
| `mirror_delete` | `"false"` | High-risk two-phase snapshot deletion (`rsync --delete`). |
| `confirm_mirror_delete` | `""` | Run with empty/`PREVIEW` first, then `DELETE:<count>:<sha256_64>`. |
| `max_age` | `""` | Optional `rclone --max-age` filter (e.g. `24h`, `7d`); incompatible with `mirror_delete`. |
| `exempt_github_token_sha256` | `""` | Comma-separated 64-hex SHA-256 allowlist for synthetic `GITHUB_TOKEN` test fixtures. |
| `github_token` | `${{ github.token }}` | Used for HTTPS Git auth (`GIT_ASKPASS`, works with `persist-credentials: false`) and PR create/update. |

> **Usage boundaries:** Callers using the Composite Action directly should pass `target_subdir: ${{ vars.TARGET_SUBDIR }}` explicitly for repo-variable fallback (`sync-reusable.yml` reads it automatically). Pre-write checks require an empty Git index and a clean target directory (or clean full worktree when `target_subdir` is `.`/`ROOT`), failing closed with `DIRTY_WORKTREE` otherwise; non-mirror runs stage only synced paths via literal NUL-separated pathspecs.

## Outputs

| Output | Description |
| :--- | :--- |
| `has_changes` | `'true'` when a new commit was pushed (false on no-op or identical PR tree). |
| `delivered_branch` | Target branch that received the commit (or matching PR branch). |
| `commit_sha` | Short SHA of the delivered (or matching PR) commit. |
| `pr_url` | Created, updated, or reused Pull Request URL when `push_mode: pr` (`pr_ready='true'`). |
| `staged_count` | Number of staged files that passed guardrails. |
| `staged_bytes` | Total byte count of staged files. |
| `added_count` | Added files (`A`/`C` in `git diff --cached`, or planned adds in `dry_run`). |
| `modified_count` | Modified files (`M`/`T`/`R` in `git diff --cached`, or planned updates in `dry_run`). |
| `deleted_count` | Deleted files (`D` in `git diff --cached`, or planned deletions in `dry_run`). |
| `ignored_count` | Number of staged files skipped by `.gitignore` during `git add`. |
| `planned_deletions` | Planned deletion count when `mirror_delete: true`. |
| `delete_snapshot_token` | `DELETE:<count>:<sha256_64>` full-state token when `mirror_delete: true`. |
| `error_code` | Machine-readable failure enum (empty string on success); see [docs/ERROR_CODES.md](./docs/ERROR_CODES.md). Use `if: always()` / `if: failure()` in downstream jobs to read on failure. |

## Two-Phase Mirror Delete

`mirror_delete` is disabled by default, forbidden on repo root (`.` / `ROOT`), refused on empty pulls, and incompatible with `max_age`:

1. **Preview**: set `mirror_delete: true` with `confirm_mirror_delete: PREVIEW` (or empty). No files are deleted; inspect the Step Summary or `delete_snapshot_token` output. On public repositories, filenames are redacted unless `debug_listing: true`.
2. **Execute**: re-run with `confirm_mirror_delete: DELETE:<count>:<sha256_64>`. The 64-hex SHA-256 binds `target_subdir`, every staged file hash, and each planned deletion entry's path, type/symlink target, and content SHA-256; any mismatch aborts with zero deletions (`SNAPSHOT_MISMATCH`). Unresolvable paths (e.g. newlines/control chars) fail closed (`INVALID_INPUT`).

## Security Guardrails

- **Pinned multi-arch toolchain**: `rclone v1.76.1` (`linux-amd64` and `linux-arm64`) verified by SHA-256 inside `RUNNER_TEMP` with `--fast-list` and `RUNNER_TOOL_CACHE` reuse (version-verified, best-effort atomic cache write); external Actions pinned by full commit SHA; `drive.readonly` scope.
- **Duplicate & size gates**: rejects duplicate Drive relative paths before download; enforces 5,000 files / 1 GiB ceilings before and after download (warnings at 3,000 / 600 MiB) plus a 5,000-file `MAX_STAGED_FILES` ceiling during extraction to stop file-count zip bombs.
- **Hardened archive inspection & Windows safety**: unconditional ZIP structure sniffing (header magic, `zipfile.is_zipfile`, EOCD/SFX central directory) on **all** extensions, pre-flight EOCD/ZIP64 entry/bounds checks (`MAX_ZIP_ENTRIES=10000`), bounded recursive container scans (`MAX_CONTAINER_DEPTH=3`, shared `ScanBudget`) for Office containers (`.docx`/`.xlsx`/`.pptx`/`.odt`/`.ods`/`.odp`/`.epub`), `gzip`, and `tar`, full-file `7z`/`RAR` offset search (`UNSUPPORTED_ARCHIVE`), disguised-ZIP blocking (`DISGUISED_ARCHIVE`), CP437→GBK Chinese names, and Unicode `NFC + casefold()` / Windows / bidi safety.
- **Tiered path protection & IDE RCE defense**: permanently blocks `.git`, `.github`, `.gitea`, `.forgejo`, `.buildkite`, `.vscode`, `.devcontainer`, `.idea`, `.husky`, `.githooks`, `.direnv`, `.circleci`, `.zed`, `.gitconfig`, `.lldbinit`, `.pre-commit-config.yaml`, `.gitlab-ci.yml`, `jenkinsfile`, `.gitmodules`, `.gitattributes`, `.gitignore`, `.envrc`, `.gdrive-sync-ignore`, `.pip/pip.conf`, and `*.code-workspace` (including `mirror_delete` hard blocks and symlink ancestors). AI agent configs (incl. `.trae/`, `.muserules`, `.goosehints`) and build scripts (`Makefile`, `setup.py`, `pyproject.toml`, `build.rs`, `.cargo/config.toml`, `.yarnrc.yml`, `justfile`, `Taskfile.yml`) require opt-in flags.
- **Repo-side false-positive allowlist (`.gdrive-sync-ignore`)**: optional committed file at **repository root only** (symlinks rejected, max 200 rules, permanently blocked from upstream Drive) using `secret:<RULE_NAME>:<rel_posix_glob>` (e.g. `secret:GENERIC_SECRET_ASSIGNMENT:docs/fixtures/*.md` or `secret:*:tests/fixtures/synthetic.txt`). Exempts content secret hits only with explicit `::warning::` annotations — never protected paths, archives, or sensitive filenames (`.env`, `id_ed25519`, embedded container names).
- **Secret scanning & log hygiene**: path-level credential rules (incl. `.aws/credentials`, `.docker/config.json`, `.kube/config`, `.gnupg/`, `.azure/`, `.composer/auth.json`, `.m2/settings.xml`, `rclone.conf`), quoted/hyphenated high-entropy assignments, zero-width byte stripping for binary/wide runs, glued-prefix text rules, overlapping 1 MiB scan with `SCAN_TIMEOUT` (120s), sanitized logs, public redaction, and zero secret echo.
- **Secret isolation & delivery hardening**: Drive credentials (`gdrive_sa_json` or masked `gdrive_access_token`) are scoped only to `validate`/`pull` (`0600` temp files in `RUNNER_TEMP`, deleted on exit and in `always()`, and defensively unset at `deliver.sh` entry); all delivery `git` calls run with `-c core.hooksPath=/dev/null`, and non-mirror `rsync` enforces root-anchored `--exclude='/.git' --exclude='/.github' --exclude='/.gdrive-sync-ignore'`. `github_token` is scoped only to `deliver` (via ephemeral `GIT_ASKPASS`, never written to `.git/config`) and `open_pr`. Direct Composite Action `direct` runs need only `contents: write`. In `sync-reusable.yml`, `sync_dry_run` runs strictly read-only (`contents: read`) on an independent concurrency queue, `sync_direct` runtime tokens hold only `contents: write`, `pull-requests: write` is isolated to `sync_pr`, and no `id-token` permission is added (due to GitHub Actions `workflow_call` static validation, callers must still declare the union of permissions requested by the reusable workflow).
- **Supply-chain hardening**: dual-arch CI enforces `ruff`, `mypy`, `coverage`, `actionlint v1.7.12`, SHA-256-verified `zizmor v1.34.0`, and `ShellCheck`, alongside weekly Dependabot updates (7-day cooldown + grouped minor/patch), OpenSSF Scorecard (`scorecard.yml`), and an active `v*.*.*` tag protection ruleset on this repository.

> **Security Boundaries & Limitations:**
> - A passing scan does **not** guarantee files are secret-free: regexes/entropy rules cannot catch all custom credential formats or PII (IDs, invoices, private photos).
> - Office containers (`.docx`/`.xlsx`/`.pptx`/`.odt`/`.ods`/`.odp`/`.epub`), `gzip`, and `tar` are inspected read-only under bounded budgets; unextracted `.zip` archives (`unzip_archives: false`) are **not** inspected internally. Encrypted archives fail closed (`ENCRYPTED_ZIP`), and `7z`/`RAR` fail closed (`UNSUPPORTED_ARCHIVE`).
> - Real `rclone v1.76.1` `:local:` filter integration and deterministic fuzzing run on Linux `amd64`/`arm64` CI; live online E2E against real GCP WIF / Google Shared Drive remains pending manual maintainer execution in `e2e-sandbox`. Note that `examples/caller-reusable.yml` cannot self-pin its own release commit SHA before publishing — pin it after release. For critical repos or untrusted sources, use `push_mode: pr` and review diffs before merging.

## Upstream Compatibility

| Input Track | Compatible Ecosystem |
| :--- | :--- |
| Loose files & `.zip` bundles | Claude, Grok, Manus, Meta Muse, Mistral Vibe, Google Drive MCP, n8n/Zapier, or manual mobile uploads writing to the Drive folder. |
| Native Google Docs & Sheets | Gemini, ChatGPT, or Google Workspace Docs/Sheets/Slides (default `md,csv,pptx,pdf` keeps Docs and Sheets Git-diffable and secret-scannable). |
| Zero-token firewall | Cloud agents never need GitHub write credentials; this Action gates everything before commit. |

## Architecture & Development

- `action.yml` — Composite Action entry point and Marketplace metadata.
- `src/validate.sh`, `src/pull.sh` & `src/filter_rules.py` — validation, pinned `rclone` (`amd64`/`arm64`) with `--fast-list` and duplicate checks, plus shared brace-aware filter parser/compiler.
- `src/guardrails.py` & `src/guardrails_lib/` — thin facade + modular stdlib-only archive (pre-budgeted TLV/metadata & streaming ZIP64 scanning), secret, encoding, path, and scanner package.
- `src/deliver.sh` & `src/deliver_lib/` — thin orchestration layer (`common.sh`, `push.sh`, `pr.sh`, `helpers.py`) for two-phase snapshot delete, `.gitignore` checks, `GIT_ASKPASS` push retry, idempotent PR reuse, and safe Step Summary.

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v
bash tests/test_validate.sh
bash tests/test_pull.sh
bash tests/test_deliver.sh
```

See [docs/ERROR_CODES.md](./docs/ERROR_CODES.md) for error codes, [CHANGELOG.md](./CHANGELOG.md) for release notes, [SUPPORT.md](./SUPPORT.md) for help & support boundaries, and [SECURITY.md](./SECURITY.md) for vulnerability reporting and credential rotation. Maintainers use `scripts/prepare_release.py` for two-step SHA pinning / verification and [.github/workflows/live-e2e.yml](./.github/workflows/live-e2e.yml) for isolated sandbox E2E. Licensed under [MIT](./LICENSE).
