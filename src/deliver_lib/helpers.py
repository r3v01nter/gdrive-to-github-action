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
from typing import List, Optional, Tuple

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
    digest = hashlib.sha256(subdir.encode("utf-8")).hexdigest()[:8]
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

    ignored_items: List[bytes] = []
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

    conflicts: List[bytes] = []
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
) -> Tuple[int, str]:
    """Compute the full-state 64-hex mirror-delete snapshot hash binding state, modes, and deletions."""
    target_abs = os.path.abspath(target_dir)
    stage_abs = os.path.abspath(stage_dir)

    dels = set()
    with open(dry_run_path, "r", encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if line.startswith("*deleting   "):
                dels.add(line[12:])
    del_lines = sorted(dels, key=lambda s: s.encode("utf-8"))

    with open(del_list_path, "w", encoding="utf-8") as out_fh:
        for item in del_lines:
            out_fh.write(item + "\n")

    staged: List[Tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(stage_abs, followlinks=False):
        dirnames.sort()
        for fname in sorted(filenames):
            full = os.path.join(dirpath, fname)
            rel = os.path.relpath(full, stage_abs).replace(os.sep, "/")
            staged.append((rel, full))
    staged.sort(key=lambda pair: pair[0].encode("utf-8"))

    h = hashlib.sha256()
    h.update(b"base_head\0" + base_head_sha.strip().encode("ascii") + b"\n")
    h.update(b"base_branch\0" + base_branch.strip().encode("utf-8") + b"\n")
    h.update(b"push_mode\0" + push_mode.strip().encode("utf-8") + b"\n")
    h.update(b"pr_branch\0" + pr_branch.strip().encode("utf-8") + b"\n")
    h.update(b"target_subdir\0" + clean_subdir.encode("utf-8") + b"\n")
    h.update(b"staged\0")
    for rel, full in staged:
        st = os.lstat(full)
        mode = stat.S_IMODE(st.st_mode)
        if stat.S_ISLNK(st.st_mode):
            h.update(f"symlink\0{rel}\0{mode:04o}\0".encode("utf-8"))
            h.update(os.readlink(full).encode("utf-8", errors="surrogateescape") + b"\n")
        else:
            h.update(f"file\0{rel}\0{mode:04o}\0".encode("utf-8"))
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
            h.update(f"symlink\0{item}\0".encode("utf-8"))
            h.update(os.readlink(full).encode("utf-8", errors="surrogateescape") + b"\n")
        elif stat.S_ISDIR(st.st_mode):
            h.update(f"dir\0{item}\0{mode:04o}\n".encode("utf-8"))
        elif stat.S_ISREG(st.st_mode):
            h.update(f"file\0{item}\0{mode:04o}\0".encode("utf-8"))
            h.update(stream_sha256(full).encode("ascii") + b"\n")
        else:
            h.update(f"other\0{item}\0{stat.S_IFMT(st.st_mode)}\0{mode:04o}\n".encode("utf-8"))

    return len(del_lines), h.hexdigest()


def collect_dry_stats(dry_run_path: str) -> Tuple[int, int]:
    added = 0
    updated = 0
    with open(dry_run_path, "r", encoding="utf-8", errors="replace") as fh:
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
    with open(del_list_path, "r", encoding="utf-8", errors="replace") as fh:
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
    repo_paths: List[bytes] = []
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


def parse_labels(raw: str, out_path: Optional[str] = None) -> List[str]:
    """Parse PR labels from JSON array or comma-separated string; reject control characters."""
    stripped = raw.strip()
    labels: Optional[List[str]] = None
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


def _parse_bool(val: str) -> bool:
    return val.strip().lower() == "true"


def main(argv: List[str] | None = None) -> int:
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
