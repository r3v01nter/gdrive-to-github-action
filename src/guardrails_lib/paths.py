"""Tiered path policies, Windows/bidi safety, symlink checks, and collision registration."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Iterable
from pathlib import Path, PurePosixPath

from .constants import (
    AGENT_CONFIG_DIRS,
    AGENT_CONFIG_FILES,
    BIDI_CONTROL_CHARS,
    BUILD_CONFIG_FILES,
    PERMANENT_PROTECTED_NAMES,
    WINDOWS_FORBIDDEN_CHARS,
    WINDOWS_RESERVED_NAMES,
    GuardrailError,
)
from .encoding import collision_key, format_display_path, safe_log_str

MAX_IGNORE_RULES = 200
MAX_IGNORE_FILE_BYTES = 256 * 1024
MAX_GLOB_DOUBLESTARS = 4
_IGNORE_RULE_NAME_RE = re.compile(r"^(?:\*|[A-Z][A-Z0-9_]*)$")
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

def _normalize_glob_doublestars(pattern: str) -> str:
    """Collapse consecutive '**/**' segments and repeated '****' runs to bound regex backtracking."""
    collapsed_stars = re.sub(r"\*{3,}", "**", pattern)
    segs = collapsed_stars.split("/")
    out_segs: list[str] = []
    for seg in segs:
        if seg == "**" and out_segs and out_segs[-1] == "**":
            continue
        out_segs.append(seg)
    return "/".join(out_segs)

def _posix_glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Translate a POSIX relative glob to regex where '*' does not cross '/'."""
    norm_pattern = _normalize_glob_doublestars(pattern)
    if norm_pattern.count("**") > MAX_GLOB_DOUBLESTARS:
        raise GuardrailError(
            f"[INVALID_INPUT] Glob pattern exceeds maximum '**' count ({MAX_GLOB_DOUBLESTARS}).",
            error_code="INVALID_INPUT",
        )
    out: list[str] = ["^"]
    idx = 0
    length = len(norm_pattern)
    while idx < length:
        ch = norm_pattern[idx]
        if ch == "*":
            if idx + 1 < length and norm_pattern[idx + 1] == "*":
                if idx + 2 < length and norm_pattern[idx + 2] == "/":
                    out.append("(?:.*/)?")
                    idx += 3
                else:
                    out.append(".*")
                    idx += 2
            else:
                out.append("[^/]*")
                idx += 1
        elif ch == "?":
            out.append("[^/]")
            idx += 1
        elif ch == "[":
            end = norm_pattern.find("]", idx + 1)
            if end == -1:
                out.append(re.escape(ch))
                idx += 1
            else:
                body = norm_pattern[idx + 1 : end]
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append("[" + body + "]")
                idx = end + 1
        else:
            out.append(re.escape(ch))
            idx += 1
    out.append("$")
    return re.compile("".join(out))

def load_ignore_rules(
    repo_root: Path | None,
    *,
    show_names: bool = False,
) -> list[tuple[str, re.Pattern[str]]]:
    """Load repo-root .gdrive-sync-ignore rules strictly from a regular non-symlink file.

    Syntax per non-empty, non-comment line (max 200 rules):
      secret:<RULE_NAME>:<rel_posix_glob>
    """
    if repo_root is None:
        return []
    ignore_path = repo_root / ".gdrive-sync-ignore"
    if not os.path.lexists(ignore_path):
        return []
    st = os.lstat(ignore_path)
    if stat.S_ISLNK(st.st_mode):
        raise GuardrailError(
            "[PROTECTED_PATH_BLOCKED] Refusing to read symlink .gdrive-sync-ignore from repository root.",
            error_code="PROTECTED_PATH_BLOCKED",
        )
    if not stat.S_ISREG(st.st_mode):
        raise GuardrailError(
            "[INVALID_INPUT] .gdrive-sync-ignore must be a regular file.",
            error_code="INVALID_INPUT",
        )
    if st.st_size > MAX_IGNORE_FILE_BYTES:
        raise GuardrailError(
            f"[INVALID_INPUT] .gdrive-sync-ignore exceeds maximum size ({MAX_IGNORE_FILE_BYTES} B).",
            error_code="INVALID_INPUT",
        )
    try:
        content = ignore_path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        raise GuardrailError(
            f"[INVALID_INPUT] .gdrive-sync-ignore must be valid UTF-8: {safe_log_str(str(exc))}",
            error_code="INVALID_INPUT",
        ) from exc

    rules: list[tuple[str, re.Pattern[str]]] = []
    for lineno, raw_line in enumerate(content.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if len(rules) >= MAX_IGNORE_RULES:
            raise GuardrailError(
                f"[INVALID_INPUT] .gdrive-sync-ignore exceeds maximum rule count ({MAX_IGNORE_RULES}).",
                error_code="INVALID_INPUT",
            )
        parts = line.split(":", 2)
        if len(parts) != 3 or parts[0] != "secret":
            raise GuardrailError(
                f"[INVALID_INPUT] Invalid .gdrive-sync-ignore syntax on line {lineno} "
                "(expected 'secret:<RULE_NAME>:<rel_posix_glob>').",
                error_code="INVALID_INPUT",
            )
        rule_name, raw_glob = parts[1], parts[2].replace("\\", "/")
        if not _IGNORE_RULE_NAME_RE.fullmatch(rule_name):
            raise GuardrailError(
                f"[INVALID_INPUT] Invalid rule name in .gdrive-sync-ignore on line {lineno}.",
                error_code="INVALID_INPUT",
            )
        if (
            not raw_glob
            or raw_glob.startswith("/")
            or _WIN_DRIVE_PREFIX_RE.match(raw_glob)
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_glob)
            or ".." in PurePosixPath(raw_glob).parts
        ):
            hint = f" ({format_display_path(raw_glob, show_names)})" if show_names else ""
            raise GuardrailError(
                f"[INVALID_INPUT] Invalid relative glob in .gdrive-sync-ignore on line {lineno}{hint}.",
                error_code="INVALID_INPUT",
            )
        try:
            compiled = _posix_glob_to_regex(_normalize_glob_doublestars(raw_glob))
        except GuardrailError:
            raise
        except re.error as exc:
            raise GuardrailError(
                f"[INVALID_INPUT] Invalid glob pattern in .gdrive-sync-ignore on line {lineno}: "
                f"{safe_log_str(str(exc))}",
                error_code="INVALID_INPUT",
            ) from exc
        rules.append((rule_name, compiled))
    return rules

def match_ignore_rule(
    rule_name: str,
    candidates: Iterable[str],
    rules: list[tuple[str, re.Pattern[str]]],
) -> bool:
    """Return True if a content secret rule matches any candidate relative POSIX path."""
    if not rules:
        return False
    norm_candidates = tuple(PurePosixPath(c).as_posix() for c in candidates if c)
    for pat_rule, pat_rx in rules:
        if pat_rule != "*" and pat_rule != rule_name:
            continue
        if any(pat_rx.fullmatch(cand) for cand in norm_candidates):
            return True
    return False

def has_permanent_protected_part(parts: Iterable[str]) -> bool:
    low_parts = [part.lower() for part in parts]
    if any(p in PERMANENT_PROTECTED_NAMES for p in low_parts):
        return True
    if low_parts and low_parts[-1].endswith(".code-workspace"):
        return True
    for idx in range(len(low_parts) - 1):
        if low_parts[idx] == ".pip" and low_parts[idx + 1] == "pip.conf":
            return True
    return False

def is_agent_config_path(parts: tuple[str, ...]) -> bool:
    if not parts:
        return False
    if any(part.lower() in AGENT_CONFIG_DIRS for part in parts):
        return True
    return parts[-1].lower() in AGENT_CONFIG_FILES

def is_build_config_path(parts: tuple[str, ...]) -> bool:
    if not parts:
        return False
    low_parts = [part.lower() for part in parts]
    if low_parts[-1] in BUILD_CONFIG_FILES:
        return True
    for idx in range(len(low_parts) - 1):
        if low_parts[idx] == ".cargo" and low_parts[idx + 1] == "config.toml":
            return True
    return False

def find_windows_unsafe_reason(parts: Iterable[str]) -> str | None:
    for part in parts:
        if any(
            ord(ch) < 0x20
            or ord(ch) == 0x7F
            or (0x80 <= ord(ch) <= 0x9F)
            or ch in BIDI_CONTROL_CHARS
            or ch in WINDOWS_FORBIDDEN_CHARS
            for ch in part
        ):
            return "contains forbidden Windows/control/bidi character"
        if part.endswith(" ") or part.endswith("."):
            return "ends with trailing space or dot"
        stem = part.split(".", 1)[0].rstrip(" ").upper()
        if stem in WINDOWS_RESERVED_NAMES:
            return f"uses reserved Windows device name ({stem})"
    return None

def dir_prefixes(rel_posix: str) -> list[str]:
    parts = PurePosixPath(rel_posix).parts[:-1]
    prefixes: list[str] = []
    cur = ""
    for part in parts:
        cur = f"{cur}/{part}" if cur else part
        prefixes.append(cur)
    return prefixes

def ensure_parent_dirs(
    target: Path,
    stage_root: Path,
    rel_posix: str,
    show_names: bool,
) -> None:
    cur = target.parent
    to_check: list[Path] = []
    while cur != stage_root and stage_root in cur.parents:
        to_check.append(cur)
        cur = cur.parent
    for anc in reversed(to_check):
        if anc.exists() and not anc.is_dir():
            rel_disp = format_display_path(rel_posix, show_names)
            anc_disp = format_display_path(anc.relative_to(stage_root).as_posix(), show_names)
            raise GuardrailError(
                f"[PATH_COLLISION] {rel_disp} conflicts with existing file at parent path {anc_disp}",
                error_code="PATH_COLLISION",
            )
    target.parent.mkdir(parents=True, exist_ok=True)

def register_staged_path(
    rel_posix: str,
    source_label: str,
    staged_exact: dict[str, str],
    staged_lower: dict[str, tuple[str, str]],
    staged_dirs_lower: dict[str, str],
    target: Path,
    show_names: bool,
) -> None:
    rel_disp = format_display_path(rel_posix, show_names)
    src_disp = format_display_path(source_label, show_names)

    for d_prefix in dir_prefixes(rel_posix):
        d_key = collision_key(d_prefix)
        if d_key in staged_dirs_lower and staged_dirs_lower[d_key] != d_prefix:
            prev_dir_disp = format_display_path(staged_dirs_lower[d_key], show_names)
            d_disp = format_display_path(d_prefix, show_names)
            raise GuardrailError(
                f"[DIR_CASE_COLLISION] directory {d_disp} ({src_disp}) conflicts with {prev_dir_disp}",
                error_code="CASE_COLLISION",
            )
        staged_dirs_lower[d_key] = d_prefix

    if rel_posix in staged_exact:
        prev_src_disp = format_display_path(staged_exact[rel_posix], show_names)
        raise GuardrailError(
            f"[PATH_COLLISION] {rel_disp} from {src_disp} would overwrite existing staged file from {prev_src_disp}",
            error_code="PATH_COLLISION",
        )
    rel_key = collision_key(rel_posix)
    if rel_key in staged_lower and staged_lower[rel_key][0] != rel_posix:
        prev_path, prev_src = staged_lower[rel_key]
        prev_disp = format_display_path(prev_path, show_names)
        prev_src_disp = format_display_path(prev_src, show_names)
        raise GuardrailError(
            f"[CASE_COLLISION] {rel_disp} ({src_disp}) conflicts with {prev_disp} ({prev_src_disp})",
            error_code="CASE_COLLISION",
        )
    if target.exists():
        raise GuardrailError(
            f"[PATH_COLLISION] {rel_disp} from {src_disp} conflicts with an existing destination entry",
            error_code="PATH_COLLISION",
        )
    staged_exact[rel_posix] = source_label
    staged_lower[rel_key] = (rel_posix, source_label)

def check_target_ancestors(repo_root: Path, target_root: Path, show_names: bool) -> None:
    """Walk target_root's ancestor segments under repo_root via os.scandir (O(depth))."""
    repo_res = repo_root.resolve()
    target_abs = Path(os.path.normpath(os.path.abspath(target_root)))
    rel: Path | None = None
    for candidate_base in (
        Path(os.path.normpath(os.path.abspath(repo_root))),
        Path(os.path.normpath(os.path.abspath(repo_res))),
    ):
        try:
            rel = target_abs.relative_to(candidate_base)
            break
        except ValueError:
            continue
    if rel is None or rel == Path("."):
        return

    cur = repo_res
    for idx, segment in enumerate(rel.parts):
        if not cur.exists() or not cur.is_dir():
            break
        is_last = idx == len(rel.parts) - 1
        seg_key = collision_key(segment)
        try:
            with os.scandir(cur) as entries:
                for entry in entries:
                    if collision_key(entry.name) != seg_key:
                        continue
                    rel_so_far = (cur / segment).relative_to(repo_res).as_posix()
                    existing_rel = (cur / entry.name).relative_to(repo_res).as_posix()
                    rel_disp = format_display_path(rel_so_far, show_names)
                    ex_disp = format_display_path(existing_rel, show_names)
                    if entry.is_symlink():
                        raise GuardrailError(
                            f"[PROTECTED_PATH_BLOCKED] target_subdir segment {rel_disp} traverses symlink {ex_disp}",
                            error_code="PROTECTED_PATH_BLOCKED",
                        )
                    if entry.name != segment:
                        raise GuardrailError(
                            f"[CASE_COLLISION_WITH_REPO] target_subdir segment {rel_disp} conflicts with existing {ex_disp}",
                            error_code="CASE_COLLISION",
                        )
                    if not entry.is_dir(follow_symlinks=False):
                        kind = "target directory" if is_last else "parent directory"
                        raise GuardrailError(
                            f"[PATH_COLLISION] {kind} {rel_disp} conflicts with existing file {ex_disp}",
                            error_code="PATH_COLLISION",
                        )
                    break
        except FileNotFoundError:
            break
        cur = cur / segment
