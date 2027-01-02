# Beginner Step-by-Step Setup Guide

This click-by-click guide takes you from zero to a safe, working Google Drive → GitHub Pull Request sync in about **10 minutes** (one-time setup), after which daily usage takes about **10 seconds**.

> **Tip:** Prefer interactive guidance? Hand [AGENT_GUIDE.md](../AGENT_GUIDE.md) to your AI assistant and let it walk you through with multiple-choice questions and automate everything it can.

## Before You Start (2-Minute Check)

- **One-time setup (~10 min)** vs **daily use (~10 sec):** You only configure Google Cloud and GitHub once. After that, you just drop files into one Drive folder and merge the PR when convenient.
- **Safety guarantee:** This Action only requests **read-only** Drive access (`drive.readonly`), never gives AI apps GitHub write tokens, blocks secrets and dangerous paths, and never deletes existing repository files unless you run two-phase `mirror_delete` manually.
- **Private repositories:** Fully supported. On public repositories, filenames are automatically redacted in failure/preview logs unless `debug_listing: true`.
- **Disable browser auto-translate** on Google Cloud and GitHub settings pages so secret names like `GDRIVE_SA_JSON` are never altered.

---

## Part 1 — Google Cloud & Google Drive (~5 Minutes)

1. **Create or pick a Google Cloud project**
   - Open [Google Cloud Console](https://console.cloud.google.com/) and create a dedicated project (e.g. `gdrive-sync-readonly`) or select an existing project.
2. **Enable the Google Drive API**
   - Go to **APIs & Services → Library**, search for **Google Drive API**, and click **Enable**.
   - *Checkpoint:* Make sure the button changes to **Manage** (and confirm you are in the **same** project where you will create the key).
3. **Create a Service Account with NO project roles**
   - Go to **IAM & Admin → Service Accounts → Create Service Account**.
   - Name it (e.g. `github-sync-reader`), click **Create and Continue**, **skip assigning any roles**, and click **Done**.
   - Copy its email address (looks like `github-sync-reader@<project-id>.iam.gserviceaccount.com`).
4. **Download a JSON key**
   - Open the new Service Account → **Keys → Add key → Create new key → JSON → Create**.
   - Save the downloaded `.json` file somewhere private on your computer. **Never commit it to Git or paste it into any AI chat.**
5. **Create a dedicated Google Drive folder & share it as Viewer**
   - Open [Google Drive](https://drive.google.com/), create a dedicated folder (e.g. `GitHub-Inbox`).
   - Right-click the folder → **Share** → paste the Service Account email → set role to **Viewer** (NOT Editor) → uncheck "Notify people" → **Share**.
6. **Copy the Folder ID**
   - Open the folder in your browser. Look at the URL:
     `https://drive.google.com/drive/folders/1AbCdEfGhIjKlMnOpQrStUvWxYz123456`
   - Copy **only** the ID segment after `/folders/` (no slashes, no `?usp=...`).
   - *Checkpoint:* You now have (a) the `.json` file on disk and (b) the Folder ID string.

---

## Part 2 — GitHub Repository Setup (~3 Minutes)

1. **Add two repository secrets: `GDRIVE_SA_JSON` and `GDRIVE_FOLDER_ID`**

   - **Option A — Recommended CLI pipe (key file never enters chat or browser clipboard):**
     - Windows PowerShell:
       ```powershell
       Get-Content -Raw -LiteralPath "C:\path\to\key.json" | gh secret set GDRIVE_SA_JSON --repo <owner>/<repo>
       gh secret set GDRIVE_FOLDER_ID --repo <owner>/<repo> --body "<your-folder-id>"
       ```
     - macOS / Linux (bash/zsh):
       ```bash
       gh secret set GDRIVE_SA_JSON --repo <owner>/<repo> < "/path/to/key.json"
       gh secret set GDRIVE_FOLDER_ID --repo <owner>/<repo> --body "<your-folder-id>"
       ```
   - **Option B — GitHub web UI:**
     - Go to your repo → **Settings → Secrets and variables → Actions → New repository secret**.
     - Confirm browser auto-translate is **off**.
     - Add `GDRIVE_SA_JSON` (paste the full `.json` contents) and `GDRIVE_FOLDER_ID` (paste only the ID after `/folders/`).

2. **Allow GitHub Actions to open Pull Requests**
   - Go to **Settings → Actions → General → Workflow permissions**.
   - Check **Allow GitHub Actions to create and approve pull requests** and click **Save**.
   - *(Note: If your organization blocks this toggle, pass a fine-grained PAT or GitHub App token via secret `GH_TOKEN` or switch to `push_mode: direct`.)*

3. **Add your workflow file**
   - Pick the template matching your needs (copy into `.github/workflows/sync-from-gdrive.yml`):
     - **Scheduled Mobile / AI Drop Box (recommended):** [examples/caller-mobile-auto.yml](../examples/caller-mobile-auto.yml)
     - **Manual one-tap reusable trigger:** [examples/caller-reusable.yml](../examples/caller-reusable.yml)
     - **Step inside an existing workflow:** [examples/caller-action.yml](../examples/caller-action.yml)
   - *Optional quality-of-life tweak:* add `pr_assignees: "<your-github-username>"` (and/or `pr_draft: true`) under `with:` so GitHub notifies your phone whenever new deliverables arrive.
   - *Checkpoint:* Open the **Actions** tab and confirm your new workflow appears in the left sidebar.

---

## Part 3 — First Safe Verification: Dry-Run → Live PR (~2 Minutes)

1. Upload one tiny harmless file named `hello.md` containing `Hello from Google Drive!` into your shared Drive folder.
2. **Test zero-write first (recommended):**
   - Run with `dry_run: true` (or temporarily set `dry_run: true` in your workflow) and trigger **Run workflow**.
   - *Checkpoint:* The run turns green, Step Summary shows `Planned additions: 1` (`added_count=1`), and **zero** commits or PRs were created.
3. **Run your first live PR sync:**
   - Set `dry_run: false`, keep `push_mode: pr` and `mirror_delete: false`, and trigger **Run workflow**.
   - *Checkpoint:* Open the Pull Request link printed in the Step Summary (or **Pull requests** tab). Confirm you see the compact delivery metrics table (`+1 / ~0 / -0`, staged count, workflow run link) and click **Merge**.
   - Delete your local `.json` key copy once verified, or move it to an encrypted password manager.

---

## Part 4 — Daily Usage & Safe Cleanup

- **Desktop or Mobile drop-in:** Save/upload `.md`, `.csv`, `.txt`, Google Docs/Sheets, or standard unencrypted `.zip` archives into your shared Drive folder.
- **Triggering manually:** Finish uploading **all** files first, then tap **Run workflow**. Once it starts, you may close the GitHub app — **do not tap Cancel**.
- **Scheduled mode:** Just drop files in Drive and lock your phone; incoming files consolidate into one deterministic PR branch (`sync/mobile-inbox`).
- **Something went wrong?** Open [docs/ERROR_INDEX.md](./ERROR_INDEX.md) first (or paste the `error_code` / redacted error line to your AI assistant).
- **Safe deletion:** Keep `mirror_delete: false` for everyday automation. Only run two-phase `mirror_delete: true` (`PREVIEW` first, then `DELETE:<count>:<sha256_64>`) during deliberate, human-supervised directory cleanup.

---

## Part 5 — Optional Upgrades

- **Keep big folders fast (`max_depth`):** Set `max_depth: "1"` (or `2`..`20`) to skip deeply nested archive subdirectories (cannot be combined with `mirror_delete: true`).
- **Single-issue failure alerts:** Use [examples/caller-with-failure-alert.yml](../examples/caller-with-failure-alert.yml) to maintain one open alert issue on failures without issue storms.
- **Keyless enterprise auth (GCP WIF / OIDC & Shared Drives):** Follow [examples/caller-action-wif.yml](../examples/caller-action-wif.yml) (remember `id-token: write` applies to the whole job — keep it isolated).
- **Mobile & AI prompt card:** See [docs/AI_MOBILE_GUIDE.md](./AI_MOBILE_GUIDE.md) for copy-paste custom instructions.
