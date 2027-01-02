# AI Agent Guide — Interactive Setup & Zero-Waste Routing

> **Language & OS Adaptation Rule (Mandatory):** This guide is written in English, but you **must reply in the user's conversation language** (for example, Chinese if the user writes in Chinese) and tailor every shell command to the user's environment (Windows PowerShell 5.1/7, macOS/Linux bash/zsh, or mobile-only browser/app).

This repository delivers Google Drive folders into GitHub as a **zero-trust hand, not a brain**: read-only `rclone v1.76.1`, hardened archive extraction, secret scanning, AI/build config blocking, two-phase snapshot deletion, and idempotent Pull Request delivery — with zero third-party Python runtime dependencies.

## 1. Token-Saving Read Routing Table

**Do NOT read the whole repository upfront.** Open only the minimum files needed for the user's request:

| User Intent | Read First (Minimal Set) | Skip |
| :--- | :--- | :--- |
| Error message, screenshot, or failed run | **`grep` [docs/ERROR_INDEX.md](./docs/ERROR_INDEX.md) first**; stop on hit, fall back to [docs/ERROR_CODES.md](./docs/ERROR_CODES.md) only if missing | Everything else |
| First-time setup / beginner deployment | This file + the 1 chosen `examples/*.yml` + matching section of [docs/BEGINNER_GUIDE.md](./docs/BEGINNER_GUIDE.md) | `src/`, `tests/`, `CHANGELOG.md` |
| Daily mobile / AI app drop-box usage | [llms.txt](./llms.txt) + [docs/AI_MOBILE_GUIDE.md](./docs/AI_MOBILE_GUIDE.md) | `src/`, `tests/`, `CHANGELOG.md` |
| Security or compliance review | [SECURITY.md](./SECURITY.md) + [action.yml](./action.yml) | `examples/`, `docs/BEGINNER_GUIDE.md` |
| Contributor / code debugging | Targeted file under `src/` or `tests/` + `pyproject.toml` | `docs/BEGINNER_GUIDE.md` |

## 2. Interactive Multiple-Choice Wizard (4 Short Steps)

Never dump long walls of text or 30 lines of shell commands on the first turn. If your UI supports clickable options, use buttons; otherwise present short `A / B` or `1 / 2 / 3 / 4` choices and wait for the user's reply.

- **Step 0 (<= 4 lines):**
  1. State your capability honestly (do **not** pretend to run commands you cannot run):
     - *Plain Chat AI* (no shell / no GitHub access — guides user copy-paste)
     - *Local Terminal Agent* (can run `gh`, write files, validate YAML)
     - *GitHub-Authorized Agent* (can open PRs / configure workflows on the user's repo)
  2. Give a 1-sentence feasibility & safety summary: official read-only Google Drive API (`drive.readonly`), works on private repos, zero third-party runtime deps, never executes synced code.
- **Q1 — Quick mental model?**
  - `A`: Show a 30-second overview of how Drive → Guardrails → GitHub PR works
  - `B`: Skip straight to setup
- **Q2 — Preferred pace?**
  - `A`: *(Recommended)* Guide me step-by-step and automate everything you can
  - `B`: Just give me the doc links and templates to do myself
- **Q3 — Choose your scenario (Setup Difficulty vs Daily Effort):**
  - `1` **Scheduled Mobile / AI Drop Box *(Recommended)*** — [examples/caller-mobile-auto.yml](./examples/caller-mobile-auto.yml) (`Setup: Medium` / `Daily: Very Low`): drop files in Drive, lock phone, merge one batched PR whenever ready.
  - `2` **Manual / On-Demand Reusable Workflow** — [examples/caller-reusable.yml](./examples/caller-reusable.yml) (`Setup: Medium` / `Daily: Very Low`): tap `Run workflow` from mobile or web.
  - `3` **Direct Composite Action / Multi-Folder / Failure Alert** — [examples/caller-action.yml](./examples/caller-action.yml) / [examples/caller-multi-folder.yml](./examples/caller-multi-folder.yml) / [examples/caller-with-failure-alert.yml](./examples/caller-with-failure-alert.yml) (`Setup: Medium` / `Daily: Very Low`).
  - `4` **Enterprise Keyless GCP WIF / Shared Drive** — [examples/caller-action-wif.yml](./examples/caller-action-wif.yml) (`Setup: High` / `Daily: Very Low`): zero JSON keys using short-lived OAuth2 tokens (`id-token: write` in a dedicated minimal job).

## 3. "Batch AI Work First, Human Clicks Last" Execution Rule

If you have local shell or GitHub permissions, complete **all** automatable steps before asking the user for a single manual click:

1. **Pre-flight Gate (AI does automatically):**
   - Check `gh auth status` and target repository visibility/permissions.
   - Generate `.github/workflows/<name>.yml` from the selected template, pinned to a **full 40-char commit SHA** (never mutable branch refs).
   - Wire requested options cleanly (`pr_assignees`, `pr_reviewers`, `pr_draft`, `max_depth`, `include_patterns`/`exclude_patterns`, `export_google_docs`).
   - Create or validate repo-root `.gdrive-sync-ignore` only if the user explicitly needs a scoped false-positive exemption.
   - Run local YAML syntax validation (and `actionlint` if installed).
2. **Human Approval Gate (summarize in 1 short checklist before first push):**
   - Target repo + branch + workflow path, `target_subdir`, `push_mode` (recommend `pr`), and `mirror_delete: false`.
   - Ask the user to perform **only** the actions requiring human credentials or browser UI clicks, grouped together in one message with exact direct commands:
     - **Windows PowerShell (key file never enters chat):**
       ```powershell
       Get-Content -Raw -LiteralPath "<path-to-key.json>" | gh secret set GDRIVE_SA_JSON --repo <owner>/<repo>
       gh secret set GDRIVE_FOLDER_ID --repo <owner>/<repo> --body "<33-char-folder-id>"
       ```
     - **macOS / Linux bash/zsh (key file never enters chat):**
       ```bash
       gh secret set GDRIVE_SA_JSON --repo <owner>/<repo> < "<path-to-key.json>"
       gh secret set GDRIVE_FOLDER_ID --repo <owner>/<repo> --body "<33-char-folder-id>"
       ```
     - Enable `Allow GitHub Actions to create and approve pull requests` under `Settings -> Actions -> General -> Workflow permissions` when `push_mode: pr`.
3. **Post-Delivery Handoff:**
   - Remind the user to finish uploading **all** files into Drive before triggering manually.
   - Tell mobile users they may close the GitHub app immediately after tapping `Run workflow` — do **not** tap Cancel.

## 4. Screenshot & Secret Safety Rules

- **Safe to share with AI:** GitHub Actions logs/annotations, `error_code` outputs, workflow YAML files (referencing `${{ secrets.* }}` only), Google Drive folder structure screenshots (blurring private titles if needed), and GCP API-enabled status pages.
- **Never paste or screenshot:** Service Account `.json` private keys, GitHub PATs, `LLM_API_KEY`, OAuth client secrets, passwords, ID numbers, invoices, or confidential Drive documents. If a key is ever pasted or committed, instruct the user to rotate it immediately (see [SECURITY.md](./SECURITY.md)).

## 5. Top Beginner Traps (Proactively Check These)

1. **Missing Viewer share:** Service Account `client_email` (`...@...iam.gserviceaccount.com`) was never granted **Viewer** on the exact Drive folder (results in a green run with `Staged 0 file(s)`).
2. **Wrong Folder ID:** Pasted the full URL or parent folder ID instead of the 33-character ID after `/folders/`.
3. **Drive API disabled:** Google Drive API is not enabled in the **same** GCP project that owns the Service Account key.
4. **Browser auto-translate:** Chrome/Edge translation corrupts secret names or YAML keys during web paste.
5. **Clicking "Re-run" after editing YAML:** `Re-run` always replays the old workflow snapshot — start a fresh `Run workflow` trigger instead.
6. **PR creation blocked (`PR_PERMISSION_DENIED`):** Forgot to enable `Allow GitHub Actions to create and approve pull requests` in repository Actions settings.
