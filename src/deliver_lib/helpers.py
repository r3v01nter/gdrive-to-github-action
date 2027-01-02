#!/usr/bin/env python3
"""Pure-stdlib helper functions and CLI subcommands for src/deliver.sh."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import urllib.parse

PERMANENT_PROTECTED = frozenset({
    ".git",
    ".github",
    ".gitea",
    ".forgejo",
    ".buildkite",
    ".vscode",
    ".devcontainer",
    ".idea",
    ".husky",
    ".githooks",
    ".gitmodules",
    ".gitattributes",
    ".gitignore",
    ".envrc",
    ".direnv",
    ".gitconfig",
    ".lldbinit",
    ".pre-commit-config.yaml",
    ".gitlab-ci.yml",
    "jenkinsfile",
    ".circleci",
    ".zed",
    ".gdrive-sync-ignore",
})

def safe_log_str(value: str) -> str:
    cleaned = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    cleaned = re.sub(
        r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]",
        lambda m: f"\\x{ord(m.group(0)):02x}",
        cleaned,
    )
    if cleaned.startswith("::"):
        cleaned = "\\" + cleaned
    return cleaned

def safe_log_bytes(value: bytes) -> str:
    return safe_log_str(value.decode("utf-8", errors="replace"))

def _norm_segment(segment: str) -> str:
    return segment.rstrip(" .").lower()

def is_protected_deletion(rel_item: str) -> bool:
    """Return True if a planned deletion hits any permanently protected path (trailing dots/spaces normalized)."""
    rel_clean = rel_item.rstrip("/")
    parts = [_norm_segment(p) for p in rel_clean.split("/") if p]
    if any(p in PERMANENT_PROTECTED for p in parts):
        return True
    if parts and parts[-1].endswith(".code-workspace"):
        return True
    for idx in range(len(parts) - 1):
        if parts[idx] == ".pip" and parts[idx + 1] == "pip.conf":
            return True
    return False

def stream_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as sf:
        while True:
            buf = sf.read(65536)
            if not buf:
                break
            digest.update(buf)
    return digest.hexdigest()

def derive_pr_branch(is_root: bool, subdir: str) -> str:
    if is_root:
        return "sync/gdrive-root"
    if subdir == "inbox/gdrive":
        return "sync/gdrive"
    slug = re.sub(r"[^a-z0-9_-]+", "-", subdir.lower()).strip("-_.")
    digest = hashlib.sha256(subdir.encode()).hexdigest()[:8]
    if not slug:
        return f"sync/gdrive-{digest}"
    if slug == subdir.lower().replace("/", "-") and len(slug) <= 48:
        return f"sync/gdrive-{slug}"
    return f"sync/gdrive-{slug[:40].rstrip('-_.')}-{digest}"

def count_stage(stage_dir: str) -> int:
    """Validate STAGE_DIR entries (no symlinks/special files, no .git/.github) and return regular file count."""
    root = os.path.abspath(stage_dir)
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for dn in dirnames:
            if _norm_segment(dn) in (".git", ".github", ".gdrive-sync-ignore"):
                sys.stderr.write("Protected .git/.github/.gdrive-sync-ignore directory found in STAGE_DIR.\n")
                raise SystemExit(45)
            st = os.lstat(os.path.join(dirpath, dn))
            if not stat.S_ISDIR(st.st_mode):
                sys.stderr.write("Non-directory symlink/special entry found in STAGE_DIR.\n")
                raise SystemExit(44)
        for fn in filenames:
            if _norm_segment(fn) in (".git", ".github", ".gdrive-sync-ignore"):
                sys.stderr.write("Protected .git/.github/.gdrive-sync-ignore entry found in STAGE_DIR.\n")
                raise SystemExit(45)
            st = os.lstat(os.path.join(dirpath, fn))
            if not stat.S_ISREG(st.st_mode):
                sys.stderr.write("Non-regular entry (symlink/FIFO/socket/device) found in STAGE_DIR.\n")
                raise SystemExit(44)
            count += 1
    return count

def check_symlink_ancestors(repo_real: str, clean_subdir: str) -> None:
    """Reject any symlink segment along clean_subdir inside repo_real."""
    cur = repo_real
    for part in clean_subdir.split("/"):
        cur = os.path.join(cur, part)
        if not os.path.lexists(cur):
            break
        if stat.S_ISLNK(os.lstat(cur).st_mode):
            sys.stderr.write(f"target_subdir traverses symlink segment: {part}\n")
            raise SystemExit(1)

def check_ignored_conflicts(
    stage_dir: str,
    is_root: bool,
    clean_subdir: str,
    target_dir: str,
    mirror_delete: bool,
    debug_listing: bool,
    is_private: bool,
) -> None:
    """Block untracked .gitignore collisions before rsync overwrites or deletes local ignored files."""
    stage_b = os.fsencode(os.path.abspath(stage_dir))
    subdir_b = os.fsencode(clean_subdir)
    proc = subprocess.run(
        [
            "git", "-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false", "-c", "core.quotepath=false",
            "ls-files", "--others", "--ignored", "--exclude-standard", "-z", "--", target_dir,
        ],
        capture_output=True,
    )
    if proc.returncode != 0:
        sys.stderr.write("git ls-files ignored check failed.\n")
        raise SystemExit(2)

    ignored_items: list[bytes] = []
    for raw in proc.stdout.split(b"\0"):
        if not raw:
            continue
        norm = raw
        while norm.startswith(b"./"):
            norm = norm[2:]
        if norm:
            ignored_items.append(norm)
    if not ignored_items:
        return

    if mirror_delete:
        filtered = [
            p for p in ignored_items
            if p not in (b".git", b".github") and not p.startswith((b".git/", b".github/"))
        ]
        if filtered:
            sys.stderr.write(
                f"Found {len(filtered)} untracked .gitignore file(s) inside target directory that mirror_delete would touch.\n"
            )
            if debug_listing or is_private:
                for item in filtered[:20]:
                    sys.stderr.write(f"  - ignored: {safe_log_bytes(item)}\n")
            raise SystemExit(1)
        return

    ignored_set = set(ignored_items)
    ignored_dirs = set()
    for item in ignored_items:
        parts = item.split(b"/")
        for idx in range(1, len(parts)):
            ignored_dirs.add(b"/".join(parts[:idx]))

    conflicts: list[bytes] = []
    for dirpath, _dirnames, filenames in os.walk(stage_b, followlinks=False):
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, stage_b).replace(os.sep.encode("ascii"), b"/")
            mapped = rel if is_root else (subdir_b + b"/" + rel)
            hit = mapped in ignored_set or mapped in ignored_dirs
            if not hit:
                mparts = mapped.split(b"/")
                for idx in range(1, len(mparts)):
                    if b"/".join(mparts[:idx]) in ignored_set:
                        hit = True
                        break
            if hit:
                conflicts.append(mapped)

    if conflicts:
        sys.stderr.write(
            f"Found {len(conflicts)} staged path(s) colliding with existing untracked .gitignore file(s).\n"
        )
        if debug_listing or is_private:
            for item in conflicts[:20]:
                sys.stderr.write(f"  - conflict: {safe_log_bytes(item)}\n")
        raise SystemExit(1)

def compute_snapshot_meta(
    clean_subdir: str,
    target_dir: str,
    stage_dir: str,
    dry_run_path: str,
    del_list_path: str,
    debug_listing: bool,
    is_private: bool,
    base_head_sha: str,
    base_branch: str,
    push_mode: str,
    pr_branch: str,
) -> tuple[int, str]:
    """Compute the full-state 64-hex mirror-delete snapshot hash binding state, modes, and deletions."""
    target_abs = os.path.abspath(target_dir)
    stage_abs = os.path.abspath(stage_dir)

    dels = set()
    with open(dry_run_path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if line.startswith("*deleting   "):
                dels.add(line[12:])
    del_lines = sorted(dels, key=lambda s: s.encode())

    with open(del_list_path, "w", encoding="utf-8") as out_fh:
        for item in del_lines:
            out_fh.write(item + "\n")

    staged: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(stage_abs, followlinks=False):
        dirnames.sort()
        for fname in sorted(filenames):
            full = os.path.join(dirpath, fname)
            rel = os.path.relpath(full, stage_abs).replace(os.sep, "/")
            staged.append((rel, full))
    staged.sort(key=lambda pair: pair[0].encode())

    h = hashlib.sha256()
    h.update(b"base_head\0" + base_head_sha.strip().encode("ascii") + b"\n")
    h.update(b"base_branch\0" + base_branch.strip().encode() + b"\n")
    h.update(b"push_mode\0" + push_mode.strip().encode() + b"\n")
    h.update(b"pr_branch\0" + pr_branch.strip().encode() + b"\n")
    h.update(b"target_subdir\0" + clean_subdir.encode() + b"\n")
    h.update(b"staged\0")
    for rel, full in staged:
        st = os.lstat(full)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            h.update(f"symlink\0{rel}\0{mode:04o}\0".encode())
            h.update(os.readlink(full).encode("utf-8", errors="surrogateescape") + b"\n")
        else:
            h.update(f"file\0{rel}\0{mode:04o}\0".encode())
            h.update(stream_sha256(full).encode("ascii") + b"\n")

    h.update(b"deletions\0")
    for item in del_lines:
        if is_protected_deletion(item):
            if debug_listing or is_private:
                sys.stderr.write(
                    f"[ERROR] Mirror delete refused for permanently protected path: {safe_log_str(item)}\n"
                )
            else:
                sys.stderr.write("[ERROR] Mirror delete refused for a permanently protected path (<redacted>).\n")
            raise SystemExit(43)
        rel_key = item[:-1] if item.endswith("/") else item
        full = os.path.join(target_abs, rel_key)
        if "\x00" in item or not rel_key or not os.path.lexists(full):
            if debug_listing or is_private:
                sys.stderr.write(
                    f"[ERROR] Unresolvable deletion path in target directory: {safe_log_str(item)}\n"
                )
            else:
                sys.stderr.write(
                    "[ERROR] Unresolvable deletion path in target directory (<redacted>; set debug_listing=true only if filenames are safe to expose).\n"
                )
            raise SystemExit(42)
        st = os.lstat(full)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            h.update(f"symlink\0{item}\0".encode())
            h.update(os.readlink(full).encode("utf-8", errors="surrogateescape") + b"\n")
        elif stat.S_ISDIR(st.st_mode):
            h.update(f"dir\0{item}\0{mode:04o}\n".encode())
        elif stat.S_ISREG(st.st_mode):
            h.update(f"file\0{item}\0{mode:04o}\0".encode())
            h.update(stream_sha256(full).encode("ascii") + b"\n")
        else:
            h.update(f"other\0{item}\0{stat.S_IFMT(st.st_mode)}\0{mode:04o}\n".encode())

    return len(del_lines), h.hexdigest()

def collect_dry_stats(dry_run_path: str) -> tuple[int, int]:
    added = 0
    updated = 0
    with open(dry_run_path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if len(line) < 12 or line.startswith("*deleting   "):
                continue
            code = line[:11]
            if code.startswith(">f") or code.startswith("cf") or code.startswith("cL"):
                if code.endswith("+++++++++"):
                    added += 1
                else:
                    updated += 1
    return added, updated

def format_del_preview(total: int, del_list_path: str) -> str:
    with open(del_list_path, encoding="utf-8", errors="replace") as fh:
        lines = [
            re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", r.rstrip("\r\n"))
            for r in fh
        ]
    shown = lines[:500]
    max_tildes = max((len(m.group(0)) for s in shown for m in re.finditer(r"~+", s)), default=0)
    fence = "~" * max(4, max_tildes + 1)
    out = [f"{fence}text", *shown]
    if total > 500:
        out.append(f"... (truncated; showing first 500 of {total})")
    out.append(fence)
    return "\n".join(out)

def filter_stage_paths(
    stage_dir: str,
    is_root: bool,
    clean_subdir: str,
    debug_listing: bool,
    stage_list_out: str,
) -> int:
    """Filter untracked .gitignore hits (bytes-safe) and write NUL-separated literal pathspecs."""
    stage_b = os.fsencode(os.path.abspath(stage_dir))
    subdir_b = os.fsencode(clean_subdir)
    repo_paths: list[bytes] = []
    for dirpath, dirnames, filenames in os.walk(stage_b, followlinks=False):
        dirnames.sort()
        for fname in sorted(filenames):
            full = os.path.join(dirpath, fname)
            rel = os.path.relpath(full, stage_b).replace(os.sep.encode("ascii"), b"/")
            mapped = rel if is_root else (subdir_b + b"/" + rel)
            repo_paths.append(mapped)

    if not repo_paths:
        open(stage_list_out, "wb").close()
        return 0

    payload = b"\0".join(repo_paths) + b"\0"
    proc = subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "check-ignore", "-z", "--stdin"],
        input=payload,
        capture_output=True,
    )
    if proc.returncode not in (0, 1):
        sys.stderr.write(proc.stderr.decode("utf-8", errors="replace"))
        raise SystemExit(proc.returncode)

    ignored = [item for item in proc.stdout.split(b"\0") if item]
    ignored_set = set(ignored)
    if ignored:
        sys.stderr.write(
            f"::warning::{len(ignored)} staged file(s) matched .gitignore and were not added to Git.\n"
        )
        if debug_listing:
            for p in ignored[:200]:
                sys.stderr.write(f"  - ignored: {safe_log_bytes(p)}\n")
            if len(ignored) > 200:
                sys.stderr.write(f"  ... ({len(ignored) - 200} more)\n")

    to_stage = [p for p in repo_paths if p not in ignored_set]
    with open(stage_list_out, "wb") as out_fh:
        for p in to_stage:
            out_fh.write(p + b"\0")
    return len(ignored)

def parse_labels(raw: str, out_path: str | None = None) -> list[str]:
    """Parse PR labels from JSON array or comma-separated string; reject control characters."""
    stripped = raw.strip()
    labels: list[str] | None = None
    if stripped.startswith("["):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, list):
                labels = [str(x).strip() for x in parsed if str(x).strip()]
        except json.JSONDecodeError:
            labels = None
    if labels is None:
        labels = [x.strip() for x in stripped.split(",") if x.strip()]
    for lbl in labels:
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in lbl):
            raise ValueError("PR label contains forbidden control character.")
    if out_path is not None:
        with open(out_path, "w", encoding="utf-8") as fh:
            for lbl in labels:
                fh.write(lbl + "\n")
    return labels

_GH_USER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_GH_REVIEWER_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?(?:/[A-Za-z0-9][A-Za-z0-9_-]{0,99})?$"
)
MAX_PR_ACTORS = 10
MAX_PR_BODY_BYTES = 32 * 1024
MAX_PR_FILES_SHOWN = 50
_SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SAFE_RUN_ID_RE = re.compile(r"^[0-9]+$")
_SAFE_SERVER_URL_RE = re.compile(r"^https://[A-Za-z0-9.-]+(?::[0-9]+)?$")

def _parse_actor_list(raw: str, *, allow_me: bool, pattern: re.Pattern[str], label: str) -> list[str]:
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError(f"{label} contains forbidden control character.")
    stripped = raw.strip()
    if not stripped:
        return []
    items: list[str]
    if stripped.startswith("["):
        parsed = json.loads(stripped)
        if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
            raise ValueError(f"{label} JSON array must contain only strings.")
        items = [x.strip() for x in parsed if x.strip()]
    else:
        items = [x.strip() for x in stripped.split(",") if x.strip()]
    if len(items) > MAX_PR_ACTORS:
        raise ValueError(f"{label} exceeds maximum count ({MAX_PR_ACTORS}).")
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item.startswith("-"):
            raise ValueError(f"{label} entry must not start with '-'.")
        if not ((allow_me and item == "@me") or pattern.fullmatch(item)):
            raise ValueError(f"Invalid {label} entry: {item!r}")
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out

def parse_assignees(raw: str, out_path: str | None = None) -> list[str]:
    items = _parse_actor_list(raw, allow_me=True, pattern=_GH_USER_RE, label="pr_assignees")
    if out_path is not None:
        with open(out_path, "w", encoding="utf-8") as fh:
            for item in items:
                fh.write(item + "\n")
    return items

def parse_reviewers(raw: str, out_path: str | None = None) -> list[str]:
    items = _parse_actor_list(raw, allow_me=False, pattern=_GH_REVIEWER_RE, label="pr_reviewers")
    if out_path is not None:
        with open(out_path, "w", encoding="utf-8") as fh:
            for item in items:
                fh.write(item + "\n")
    return items

def parse_diff_status_z(raw: bytes) -> tuple[int, int, int, list[str]]:
    """Parse NUL-delimited ``git diff --cached --name-status -z`` into (added, modified, deleted, lines)."""
    tokens = raw.split(b"\0")
    added = 0
    modified = 0
    deleted = 0
    entries: list[str] = []
    idx = 0
    total = len(tokens)
    while idx < total:
        status_b = tokens[idx]
        idx += 1
        if not status_b:
            continue
        status = status_b.decode("ascii", errors="replace")
        code = status[0]
        if code in ("R", "C"):
            if idx + 1 >= total:
                break
            old_p = tokens[idx].decode("utf-8", errors="replace")
            new_p = tokens[idx + 1].decode("utf-8", errors="replace")
            idx += 2
            if code == "C":
                added += 1
                entries.append(f"A  {new_p}")
            else:
                modified += 1
                entries.append(f"R  {old_p} -> {new_p}")
        else:
            if idx >= total:
                break
            path_s = tokens[idx].decode("utf-8", errors="replace")
            idx += 1
            if code == "A":
                added += 1
                entries.append(f"A  {path_s}")
            elif code in ("M", "T"):
                modified += 1
                entries.append(f"{code}  {path_s}")
            elif code == "D":
                deleted += 1
                entries.append(f"D  {path_s}")
    return added, modified, deleted, entries

def _safe_int_str(raw: str) -> str:
    cleaned = raw.strip()
    return cleaned if re.fullmatch(r"[0-9]+", cleaned) else "0"

def _md_table_code(val: str, *, max_len: int) -> str:
    if len(val) > max_len:
        val = val[: max(0, max_len - 3)] + "..."
    escaped = val.replace("|", "\\|")
    max_ticks = max((len(m.group(0)) for m in re.finditer(r"`+", escaped)), default=0)
    fence = "`" * (max_ticks + 1)
    if escaped.startswith("`") or escaped.endswith("`"):
        return f"{fence} {escaped} {fence}"
    return f"{fence}{escaped}{fence}"

def build_pr_body(env: dict[str, str] | None = None) -> str:
    """Build a compact, privacy-aware, size-capped Markdown PR body."""
    cfg = os.environ if env is None else env
    pr_commit = safe_log_str(cfg.get("PR_COMMIT", "").strip() or "unknown")
    pr_base = safe_log_str(cfg.get("PR_BASE", "").strip() or "unknown")
    target = safe_log_str(cfg.get("CLEAN_SUBDIR", "").strip() or ".")
    is_private = _parse_bool(cfg.get("IS_PRIVATE_REPO", "false"))
    debug_listing = _parse_bool(cfg.get("DEBUG_LISTING", "false"))
    mirror_delete = _parse_bool(cfg.get("MIRROR_DELETE", "false"))
    staged_count = _safe_int_str(cfg.get("STAGED_COUNT", "0"))
    ignored_count = _safe_int_str(cfg.get("IGNORED_COUNT", "0"))
    unzipped_count = _safe_int_str(cfg.get("UNZIPPED_COUNT", "0"))
    added = _safe_int_str(cfg.get("ADDED_COUNT", "0"))
    modified = _safe_int_str(cfg.get("MODIFIED_COUNT", "0"))
    deleted = _safe_int_str(cfg.get("DELETED_COUNT", "0"))

    server_url = cfg.get("GITHUB_SERVER_URL", "").strip().rstrip("/")
    repo = cfg.get("GITHUB_REPOSITORY", "").strip()
    run_id = cfg.get("GITHUB_RUN_ID", "").strip()
    if (
        _SAFE_SERVER_URL_RE.fullmatch(server_url)
        and _SAFE_REPO_RE.fullmatch(repo)
        and _SAFE_RUN_ID_RE.fullmatch(run_id)
    ):
        run_cell = f"[#{run_id}]({server_url}/{repo}/actions/runs/{run_id})"
    else:
        run_cell = _md_table_code(safe_log_str(run_id or "local"), max_len=64)

    entries: list[str] = []
    changes_file = cfg.get("PR_CHANGES_FILE", "").strip()
    if changes_file and os.path.isfile(changes_file):
        with open(changes_file, "rb") as fh:
            raw_diff = fh.read()
        d_add, d_mod, d_del, entries = parse_diff_status_z(raw_diff)
        if added == "0" and modified == "0" and deleted == "0" and (d_add or d_mod or d_del):
            added, modified, deleted = str(d_add), str(d_mod), str(d_del)

    header_lines = [
        "### Google Drive Sync Delivery",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Target subdir | {_md_table_code(target, max_len=256)} |",
        f"| Base branch | {_md_table_code(pr_base, max_len=256)} |",
        f"| Commit SHA | {_md_table_code(pr_commit, max_len=64)} |",
        f"| Workflow run | {run_cell} |",
        f"| Changes | `+{added} / ~{modified} / -{deleted}` |",
        f"| Staged files | {staged_count} |",
        f"| Ignored by `.gitignore` | {ignored_count} |",
        f"| Unzipped archives | {unzipped_count} |",
        f"| Mirror delete | `{'true' if mirror_delete else 'false'}` |",
    ]
    footer = "\n\nReview before merging.\n"
    base_text = "\n".join(header_lines)

    if is_private or debug_listing:
        if entries:
            shown = [safe_log_str(line) for line in entries[:MAX_PR_FILES_SHOWN]]
            max_tildes = max((len(m.group(0)) for s in shown for m in re.finditer(r"~+", s)), default=0)
            fence = "~" * max(4, max_tildes + 1)
            details_open = f"\n\n<details><summary>Changed files (showing up to {MAX_PR_FILES_SHOWN} of {len(entries)})</summary>\n\n{fence}text\n"
            details_close = f"\n{fence}\n</details>"
            suffix_trunc = f"\n... (truncated; showing first {{k}} of {len(entries)})"
            overhead = len((base_text + details_open + details_close + footer).encode("utf-8"))
            if overhead + 96 > MAX_PR_BODY_BYTES:
                body = base_text + footer
            else:
                budget = MAX_PR_BODY_BYTES - overhead - 96
                kept: list[str] = []
                used = 0
                for idx_e, sline in enumerate(shown):
                    add_len = len(sline.encode("utf-8")) + (1 if idx_e > 0 else 0)
                    if used + add_len > budget:
                        break
                    kept.append(sline)
                    used += add_len
                if len(entries) > len(kept):
                    kept.append(suffix_trunc.format(k=len(kept)).lstrip("\n"))
                body = base_text + details_open + "\n".join(kept) + details_close + footer
        else:
            body = base_text + footer
    else:
        privacy_note = (
            "\n\n> Privacy guard: Changed filenames are redacted on public repositories "
            "when `debug_listing=false`."
        )
        body = base_text + privacy_note + footer

    encoded = body.encode("utf-8")
    if len(encoded) > MAX_PR_BODY_BYTES:
        footer_b = footer.encode("utf-8")
        keep_head = max(0, MAX_PR_BODY_BYTES - len(footer_b))
        return encoded[:keep_head].decode("utf-8", errors="ignore") + footer
    return body

def _parse_bool(val: str) -> bool:
    return val.strip().lower() == "true"

def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        sys.stderr.write("Usage: helpers.py <subcommand> ...\n")
        return 2
    cmd = args[0]

    if cmd == "safe-log":
        sys.stdout.write(safe_log_str(sys.stdin.read()))
        return 0
    if cmd == "safe-log-lines":
        for raw in sys.stdin:
            line = raw.rstrip("\r\n")
            cleaned = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", line)
            if cleaned.startswith("::"):
                cleaned = "\\" + cleaned
            print(cleaned)
        return 0
    if cmd == "url-base":
        u = urllib.parse.urlparse(args[1])
        print(f"{u.scheme}://{u.netloc}")
        return 0
    if cmd == "derive-pr-branch":
        print(derive_pr_branch(_parse_bool(args[1]), args[2]))
        return 0
    if cmd == "count-stage":
        print(count_stage(args[1]))
        return 0
    if cmd == "compare-count":
        rep, act = args[1], args[2]
        if not re.fullmatch(r"[0-9]+", rep):
            return 2
        return 0 if int(rep) == int(act) else 1
    if cmd == "check-symlink-ancestors":
        check_symlink_ancestors(args[1], args[2])
        return 0
    if cmd == "check-ignored":
        check_ignored_conflicts(
            args[1],
            _parse_bool(args[2]),
            args[3],
            args[4],
            _parse_bool(args[5]),
            _parse_bool(args[6]),
            _parse_bool(args[7]),
        )
        return 0
    if cmd == "compute-snapshot":
        cnt, digest = compute_snapshot_meta(
            args[1],
            args[2],
            args[3],
            args[4],
            args[5],
            _parse_bool(args[6]),
            _parse_bool(args[7]),
            args[8],
            args[9],
            args[10],
            args[11],
        )
        print(f"{cnt} {digest}")
        return 0
    if cmd == "dry-stats":
        added, updated = collect_dry_stats(args[1])
        print(f"{added} {updated}")
        return 0
    if cmd == "format-del-preview":
        print(format_del_preview(int(args[1]), args[2]))
        return 0
    if cmd == "filter-stage":
        print(filter_stage_paths(args[1], _parse_bool(args[2]), args[3], _parse_bool(args[4]), args[5]))
        return 0
    if cmd == "parse-labels":
        try:
            parse_labels(os.environ.get("PR_LABELS", ""), args[1])
            return 0
        except ValueError:
            return 1
    if cmd == "parse-assignees":
        try:
            parse_assignees(os.environ.get("PR_ASSIGNEES", ""), args[1])
            return 0
        except ValueError:
            return 1
    if cmd == "parse-reviewers":
        try:
            parse_reviewers(os.environ.get("PR_REVIEWERS", ""), args[1])
            return 0
        except ValueError:
            return 1
    if cmd == "diff-stats":
        with open(args[1], "rb") as fh:
            add_c, mod_c, del_c, _ = parse_diff_status_z(fh.read())
        print(f"{add_c} {mod_c} {del_c}")
        return 0
    if cmd == "build-pr-body":
        body_text = build_pr_body()
        with open(args[1], "w", encoding="utf-8") as fh:
            fh.write(body_text)
        return 0
    if cmd == "trim-commit-msg":
        raw = os.environ.get("CUSTOM_COMMIT_MSG", "")
        if "\x00" in raw:
            return 2
        sys.stdout.write(raw.strip())
        return 0

    sys.stderr.write(f"Unknown subcommand: {cmd}\n")
    return 2

if __name__ == "__main__":
    sys.exit(main())
