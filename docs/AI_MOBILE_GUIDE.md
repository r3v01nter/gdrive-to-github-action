# Mobile & AI App Workflow Guide

This guide describes the lowest-friction way to move outputs from mobile/web AI apps (DeepSeek, Gemini, ChatGPT, Claude) into GitHub via Google Drive — **without** giving any AI app GitHub write tokens and **without** fighting merge clutter.

> **Reality check:** Most mobile AI apps cannot write directly into a Google Drive folder. You typically save or share the generated text/file into Google Docs or your dedicated Drive folder yourself. Once it lands in Drive, this Action handles pulling, scanning, and batching automatically.

## 3-Step Low-Friction Workflow

1. **Set up once (`examples/caller-mobile-auto.yml`)**
   - Copy [caller-mobile-auto.yml](../examples/caller-mobile-auto.yml) into your target repository as `.github/workflows/sync-mobile.yml`.
   - Add secrets `GDRIVE_SA_JSON` (read-only Service Account JSON) and `GDRIVE_FOLDER_ID` (your dedicated Drive folder ID).
   - Enable `Allow GitHub Actions to create and approve pull requests` under `Settings → Actions → General → Workflow permissions` (or provide a PAT/App token via secret `GH_TOKEN`).
   - Keep `push_mode: "pr"` and `mirror_delete: false`. Hourly drops are batched into a single deterministic PR branch (`sync/mobile-inbox`).

2. **Use your phone normally**
   - Save or share AI outputs (`.md`, Google Docs/Sheets, or standard unencrypted `.zip`) into your shared Google Drive folder and lock your phone.
   - Wait for the scheduled run (default: minute 17 of every hour UTC, or trigger manually via `workflow_dispatch`).

3. **Review and merge once**
   - Open the GitHub mobile app whenever convenient.
   - Review the single consolidated PR (`sync/mobile-inbox`) and tap **Merge** once.
   - Note: `mirror_delete` (`DELETE:<count>:<sha256_64>`) is strictly for rare, human-supervised cleanup — never automate around it.

## Copy-Paste AI Prompt Card

Give your mobile/web AI app [llms.txt](../llms.txt) once, or paste one of these 4-line blocks into its **Custom Instructions** so generated files pass guardrails on the first try:

### English (4 lines)

```text
When preparing files for my Google Drive -> GitHub sync folder:
1. Prefer plain .md, .csv, .txt, or standard unencrypted .zip (never .rar, .7z, or encrypted archives).
2. Never generate .github/, .git/, .vscode/, .env, .cursorrules, AGENTS.md, or .gdrive-sync-ignore.
3. Never write realistic credential prefixes (ghp_, sk-, AKIA, BEGIN PRIVATE KEY) in docs; use <YOUR_TOKEN> placeholders.
4. Keep filenames portable (no <>:"|?*, trailing spaces/dots, or Windows reserved names like CON/NUL).
```

### 中文（4 行精简版）

```text
为我的 Google Drive → GitHub 同步文件夹生成交付物时，请遵守：
1. 优先输出 .md / .csv / .txt 或标准未加密 .zip（严禁 .rar / .7z / 加密压缩包）。
2. 严禁生成 .github/、.git/、.vscode/、.env、.cursorrules、AGENTS.md、.gdrive-sync-ignore。
3. 文档样例中不要写逼真的密钥前缀（如 ghp_ / sk- / AKIA / 私钥头），统一使用 <YOUR_TOKEN> 占位符。
4. 文件名保持跨平台安全（不含 <>:"|?*、末尾空格/点号，也不用 CON/NUL 等 Windows 保留名）。
```

## Optional: In-Workflow AI Advisory Review (`ENABLE_AI_PR_REVIEW`)

PRs created with the default `github.token` do **not** trigger downstream `pull_request` workflows. Instead of using `pull_request_target` or handing out a PAT, [caller-mobile-auto.yml](../examples/caller-mobile-auto.yml) includes an optional **`ai_advisory_review`** job chained inside the same workflow (disabled by default):

- **How to enable**:
  1. Set Repository Variable `ENABLE_AI_PR_REVIEW` = `true`.
  2. Set Repository Secret `LLM_API_KEY` (OpenAI-compatible API key).
  3. Optional variables: `LLM_BASE_URL` (default `https://api.deepseek.com`, must start with `https://`) and `LLM_MODEL` (default `deepseek-flash`).
- **What it checks**: Posts or updates a single PR comment (`<!-- gdrive-ai-advisory -->`) with (a) short change summary, (b) suspected natural-language prompt injection, (c) suspected PII (IDs, phone numbers, invoices, addresses), and (d) obvious typos/formatting issues.
- **Data privacy warning**: Enabling `ENABLE_AI_PR_REVIEW=true` sends up to **24,000 characters (24 KB)** of the PR diff to your configured external `LLM_BASE_URL` API endpoint. Keep it **off** for repositories containing private or regulated data unless you explicitly trust that provider.
- **Security boundary**: The review job holds `contents: read` and `pull-requests: write` only (no checkout, no code execution, no Drive credentials, no `id-token`). Its comment is **advisory only and is not a security guarantee**.

## Troubleshooting Fast Path

- Sync blocked? Check the `error_code` output against [ERROR_CODES.md](./ERROR_CODES.md).
- Known synthetic doc false positive? Add a scoped line to repo-root `.gdrive-sync-ignore` (`secret:<RULE_NAME>:<rel_posix_glob>`), never inside Google Drive.
- Need help or found a security issue? See [SUPPORT.md](../SUPPORT.md) and [SECURITY.md](../SECURITY.md).
