#!/usr/bin/env python3
"""Pure-stdlib release helper for gdrive-to-github-action two-step SHA pinning."""

from __future__ import annotations

import argparse
import pathlib
import re
import shlex
import sys

REPO_SLUG = "r3v01nter/gdrive-to-github-action"
VERSION_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
DEFAULT_MAX_README_LINES = 240

COMPOSITE_PIN_FILES = (
    ".github/workflows/sync-reusable.yml",
    "README.md",
    "examples/caller-action.yml",
    "examples/caller-action-wif.yml",
    "examples/caller-multi-folder.yml",
)

REUSABLE_PIN_FILES = (
    "examples/caller-reusable.yml",
    "examples/caller-mobile-auto.yml",
    "examples/caller-with-failure-alert.yml",
)

ALL_PIN_FILES = (
    *COMPOSITE_PIN_FILES,
    *REUSABLE_PIN_FILES,
    "llms.txt",
    ".github/ISSUE_TEMPLATE/bug_report.yml",
)

SKIP_PARTS = frozenset({".git", "__pycache__", ".venv", "node_modules"})

_COMPOSITE_REF_RE = re.compile(
    rf"({re.escape(REPO_SLUG)})@(?:[0-9a-f]{{40}}|main|v[0-9]+\.[0-9]+\.[0-9]+)(?:[ \t]*#[ \t]*v[0-9]+\.[0-9]+\.[0-9]+)?"
)
_REUSABLE_REF_RE = re.compile(
    rf"({re.escape(REPO_SLUG)}/\.github/workflows/sync-reusable\.yml)@(?:[0-9a-f]{{40}}|main|v[0-9]+\.[0-9]+\.[0-9]+)(?:[ \t]*#[ \t]*v[0-9]+\.[0-9]+\.[0-9]+)?"
)
_ANY_ACTION_SHA_RE = re.compile(
    rf"{re.escape(REPO_SLUG)}(?:/\.github/workflows/sync-reusable\.yml)?@([0-9a-f]{{40}})"
)
_LINK_RE = re.compile(r"\[[^\]]*\]\((\.{1,2}/[^)#]+)(?:#[^)]*)?\)")
_REF_LINK_RE = re.compile(
    r"^[ ]{0,3}\[[^\]]+\]:[ \t]*<?(\.{1,2}/[^>\s#]+)(?:#[^>\s]*)?>?",
    re.MULTILINE,
)


def _validate_version(version: str) -> str:
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"Invalid version '{version}' (expected vX.Y.Z).")
    return version


def _validate_sha(sha: str, label: str) -> str:
    if not SHA40_RE.fullmatch(sha):
        raise ValueError(f"Invalid {label} '{sha}' (expected 40 lowercase hex chars).")
    return sha


def _read_lf(path: pathlib.Path) -> str:
    raw = path.read_bytes()
    if b"\r\n" in raw:
        raise ValueError(f"CRLF detected in {path}")
    return raw.decode("utf-8")


def _write_lf(path: pathlib.Path, text: str) -> None:
    if "\r\n" in text:
        raise ValueError(f"Refusing to write CRLF to {path}")
    path.write_bytes(text.encode("utf-8"))


def _pin_composite_file(path: pathlib.Path, version: str, runtime_sha: str) -> bool:
    orig = _read_lf(path)
    target = f"{REPO_SLUG}@{runtime_sha} # {version}"
    updated = _COMPOSITE_REF_RE.sub(target, orig)
    if path.name == "sync-reusable.yml":
        updated = re.sub(
            r"# (?:Temporarily (?:@main|pinned to the frozen v[0-9]+\.[0-9]+\.[0-9]+).*|Pinned to the frozen v[0-9]+\.[0-9]+\.[0-9]+ runtime commit.*)",
            f"# Pinned to the frozen {version} runtime commit (action.yml and src/ are byte-for-byte identical to {version}).",
            updated,
        )
    else:
        updated = re.sub(
            r"# Pinned to the frozen v[0-9]+\.[0-9]+\.[0-9]+ full 40-char commit SHA \(immutable supply chain\)\.",
            f"# Pinned to the frozen {version} full 40-char commit SHA (immutable supply chain).",
            updated,
        )
    if updated != orig:
        _write_lf(path, updated)
        return True
    return False


def _pin_reusable_file(path: pathlib.Path, version: str, runtime_sha: str, release_sha: str | None) -> bool:
    orig = _read_lf(path)
    if release_sha is None:
        new_ref = f"{REPO_SLUG}/.github/workflows/sync-reusable.yml@{version}"
        new_comment = f"# Pre-release placeholder: pin to the published {version} release commit SHA after publishing."
    else:
        new_ref = f"{REPO_SLUG}/.github/workflows/sync-reusable.yml@{release_sha} # {version}"
        new_comment = (
            f"# Pinned to the published {version} release commit SHA "
            f"(internally pins action.yml/src/ to frozen SHA {runtime_sha})."
        )
    updated = _REUSABLE_REF_RE.sub(new_ref, orig)
    updated = re.sub(
        r"# (?:Pre-release placeholder:.*|Pinned to the published v[0-9]+\.[0-9]+\.[0-9]+ release commit SHA.*)",
        new_comment,
        updated,
    )
    if updated != orig:
        _write_lf(path, updated)
        return True
    return False


def _pin_llms_txt(path: pathlib.Path, version: str, runtime_sha: str, release_sha: str | None) -> bool:
    orig = _read_lf(path)
    updated = re.sub(
        r"^# gdrive-to-github-action \(`v[0-9]+\.[0-9]+\.[0-9]+`\)$",
        f"# gdrive-to-github-action (`{version}`)",
        orig,
        flags=re.MULTILINE,
    )
    updated = re.sub(
        r"^## Current Pinned References \(`v[0-9]+\.[0-9]+\.[0-9]+`\)$",
        f"## Current Pinned References (`{version}`)",
        updated,
        flags=re.MULTILINE,
    )
    updated = _COMPOSITE_REF_RE.sub(f"{REPO_SLUG}@{runtime_sha} # {version}", updated)
    if release_sha is None:
        reusable_line = (
            f"  `{REPO_SLUG}/.github/workflows/sync-reusable.yml@{version}` "
            f"*(pre-release placeholder — pin to the published `{version}` release commit SHA after release)*"
        )
    else:
        reusable_line = f"  `{REPO_SLUG}/.github/workflows/sync-reusable.yml@{release_sha} # {version}`"
    updated = re.sub(
        rf"^  `{re.escape(REPO_SLUG)}/\.github/workflows/sync-reusable\.yml@[^`]+`.*$",
        reusable_line,
        updated,
        flags=re.MULTILINE,
    )
    if updated != orig:
        _write_lf(path, updated)
        return True
    return False


def _pin_bug_report(path: pathlib.Path, version: str, runtime_sha: str) -> bool:
    orig = _read_lf(path)
    updated = re.sub(
        r"placeholder: e\.g\. [0-9a-f]{8}\.\.\. \(# v[0-9]+\.[0-9]+\.[0-9]+\)",
        f"placeholder: e.g. {runtime_sha[:8]}... (# {version})",
        orig,
    )
    if updated != orig:
        _write_lf(path, updated)
        return True
    return False


def pin_runtime(root: pathlib.Path, version: str, runtime_sha: str) -> list[str]:
    """Pin composite refs to runtime_sha and reusable refs to pre-release @version."""
    _validate_version(version)
    _validate_sha(runtime_sha, "runtime_sha")
    changed: list[str] = []
    for rel in COMPOSITE_PIN_FILES:
        if _pin_composite_file(root / rel, version, runtime_sha):
            changed.append(rel)
    for rel in REUSABLE_PIN_FILES:
        if _pin_reusable_file(root / rel, version, runtime_sha, release_sha=None):
            changed.append(rel)
    if _pin_llms_txt(root / "llms.txt", version, runtime_sha, release_sha=None):
        changed.append("llms.txt")
    if _pin_bug_report(root / ".github/ISSUE_TEMPLATE/bug_report.yml", version, runtime_sha):
        changed.append(".github/ISSUE_TEMPLATE/bug_report.yml")
    return changed


def pin_reusable(root: pathlib.Path, version: str, runtime_sha: str, release_sha: str) -> list[str]:
    """Pin reusable workflow caller refs and llms.txt to release_sha."""
    _validate_version(version)
    _validate_sha(runtime_sha, "runtime_sha")
    _validate_sha(release_sha, "release_sha")
    changed: list[str] = []
    for rel in REUSABLE_PIN_FILES:
        if _pin_reusable_file(root / rel, version, runtime_sha, release_sha=release_sha):
            changed.append(rel)
    if _pin_llms_txt(root / "llms.txt", version, runtime_sha, release_sha=release_sha):
        changed.append("llms.txt")
    return changed


def verify_repo(
    root: pathlib.Path,
    version: str,
    runtime_sha: str,
    *,
    release_sha: str | None = None,
    max_readme_lines: int = DEFAULT_MAX_README_LINES,
) -> list[str]:
    """Return a list of error strings (empty when the repository passes all release-pin checks)."""
    _validate_version(version)
    _validate_sha(runtime_sha, "runtime_sha")
    if release_sha is not None:
        _validate_sha(release_sha, "release_sha")

    errors: list[str] = []
    resolved_root = root.resolve()

    expected_comp = f"{REPO_SLUG}@{runtime_sha} # {version}"
    for rel in COMPOSITE_PIN_FILES:
        fp = resolved_root / rel
        if not fp.is_file():
            errors.append(f"MISSING_FILE: {rel}")
            continue
        txt = fp.read_bytes().decode("utf-8", errors="replace")
        matches = _COMPOSITE_REF_RE.findall(txt)
        if not matches:
            errors.append(f"NO_COMPOSITE_REF: {rel}")
        for m in _COMPOSITE_REF_RE.finditer(txt):
            if m.group(0) != expected_comp:
                errors.append(f"BAD_COMPOSITE_REF {rel}: got '{m.group(0)}', expected '{expected_comp}'")

    expected_reuse = (
        f"{REPO_SLUG}/.github/workflows/sync-reusable.yml@{version}"
        if release_sha is None
        else f"{REPO_SLUG}/.github/workflows/sync-reusable.yml@{release_sha} # {version}"
    )
    for rel in REUSABLE_PIN_FILES:
        fp = resolved_root / rel
        if not fp.is_file():
            errors.append(f"MISSING_FILE: {rel}")
            continue
        txt = fp.read_bytes().decode("utf-8", errors="replace")
        matches = list(_REUSABLE_REF_RE.finditer(txt))
        if not matches:
            errors.append(f"NO_REUSABLE_REF: {rel}")
        for m in matches:
            if m.group(0) != expected_reuse:
                errors.append(f"BAD_REUSABLE_REF {rel}: got '{m.group(0)}', expected '{expected_reuse}'")

    llms_fp = resolved_root / "llms.txt"
    if not llms_fp.is_file():
        errors.append("MISSING_FILE: llms.txt")
    else:
        llms_txt = llms_fp.read_bytes().decode("utf-8", errors="replace")
        if expected_comp not in llms_txt:
            errors.append(f"BAD_LLMS_COMPOSITE: missing '{expected_comp}'")
        if expected_reuse not in llms_txt:
            errors.append(f"BAD_LLMS_REUSABLE: missing '{expected_reuse}'")
        if f"# gdrive-to-github-action (`{version}`)" not in llms_txt:
            errors.append(f"BAD_LLMS_HEADER: expected version {version}")

    bug_fp = resolved_root / ".github/ISSUE_TEMPLATE/bug_report.yml"
    if not bug_fp.is_file():
        errors.append("MISSING_FILE: .github/ISSUE_TEMPLATE/bug_report.yml")
    else:
        bug_txt = bug_fp.read_bytes().decode("utf-8", errors="replace")
        expected_ph = f"placeholder: e.g. {runtime_sha[:8]}... (# {version})"
        if expected_ph not in bug_txt:
            errors.append(f"BAD_BUG_TEMPLATE: missing '{expected_ph}'")

    allowed_shas = {runtime_sha}
    if release_sha is not None:
        allowed_shas.add(release_sha)

    for fp in sorted(resolved_root.rglob("*")):
        if not fp.is_file() or any(part in SKIP_PARTS for part in fp.parts):
            continue
        rel = fp.relative_to(resolved_root).as_posix()
        raw = fp.read_bytes()
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if b"\r\n" in raw:
            errors.append(f"CRLF: {rel}")
        if not rel.startswith("tests/") and rel != "scripts/prepare_release.py":
            for lineno, line in enumerate(txt.splitlines(), 1):
                if "@main" in line and not (rel == "llms.txt" and "never mutable `@main`" in line):
                    errors.append(f"MUTABLE_MAIN {rel}:{lineno}")
        if rel not in ("CHANGELOG.md", "scripts/prepare_release.py"):
            for m in _ANY_ACTION_SHA_RE.finditer(txt):
                found_sha = m.group(1)
                if found_sha not in allowed_shas:
                    errors.append(f"STALE_SHA {rel}: {found_sha}")
        if fp.suffix == ".md":
            for m in _LINK_RE.finditer(txt):
                target = (fp.parent / m.group(1)).resolve()
                if not target.exists():
                    errors.append(f"BROKEN_LINK {rel} -> {m.group(1)}")
            for m in _REF_LINK_RE.finditer(txt):
                target = (fp.parent / m.group(1)).resolve()
                if not target.exists():
                    errors.append(f"BROKEN_LINK {rel} -> {m.group(1)}")

    readme_fp = resolved_root / "README.md"
    if readme_fp.is_file():
        line_count = len(readme_fp.read_bytes().decode("utf-8", errors="replace").splitlines())
        if line_count > max_readme_lines:
            errors.append(f"README_TOO_LONG: {line_count} > {max_readme_lines}")

    return errors


def format_tag_commands(version: str, release_sha: str, title: str | None = None) -> str:
    """Return local SSH-signed tag, v1 advance, and Draft Release commands."""
    _validate_version(version)
    _validate_sha(release_sha, "release_sha")
    msg = title if title is not None else f"{version} — Release"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in msg):
        raise ValueError("Tag title must not contain newlines or control characters.")
    q_msg = shlex.quote(msg)
    return "\n".join([
        "# Run locally with your SSH-signed Git config (tag.gpgsign=true / gpg.format=ssh):",
        "git fetch origin",
        f"git tag -s {version} {release_sha} -m {q_msg}",
        f"git tag -v {version}",
        f"git push origin refs/tags/{version}",
        f"gh api -X PATCH repos/{REPO_SLUG}/git/refs/tags/v1 -f sha={release_sha} -F force=true",
        (
            f"gh release create {version} --repo {REPO_SLUG} --draft --target {release_sha} "
            f"--title {q_msg} --notes-file release_notes.md"
        ),
    ])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Release pinning & verification helper (pure stdlib).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ver = sub.add_parser("verify", help="Verify release SHA alignment, links, CRLF, and README size.")
    p_ver.add_argument("--version", required=True)
    p_ver.add_argument("--runtime-sha", required=True)
    p_ver.add_argument("--release-sha", default=None)
    p_ver.add_argument("--root", default=".")
    p_ver.add_argument("--max-readme-lines", type=int, default=DEFAULT_MAX_README_LINES)

    p_rt = sub.add_parser("pin-runtime", help="Pin composite refs to frozen runtime SHA and reusable refs to @vX.Y.Z.")
    p_rt.add_argument("--version", required=True)
    p_rt.add_argument("--runtime-sha", required=True)
    p_rt.add_argument("--root", default=".")

    p_re = sub.add_parser("pin-reusable", help="Pin reusable workflow caller refs to published release SHA.")
    p_re.add_argument("--version", required=True)
    p_re.add_argument("--runtime-sha", required=True)
    p_re.add_argument("--release-sha", required=True)
    p_re.add_argument("--root", default=".")

    p_tag = sub.add_parser("print-tag-cmd", help="Print local SSH-signed tag and Draft Release commands.")
    p_tag.add_argument("--version", required=True)
    p_tag.add_argument("--release-sha", required=True)
    p_tag.add_argument("--title", default=None)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "verify":
            errs = verify_repo(
                pathlib.Path(args.root),
                args.version,
                args.runtime_sha,
                release_sha=args.release_sha,
                max_readme_lines=args.max_readme_lines,
            )
            if errs:
                for e in errs:
                    print(f"[FAIL] {e}", file=sys.stderr)
                return 1
            print(f"[PASS] Release pin verification clean for {args.version}.")
            return 0
        if args.cmd == "pin-runtime":
            changed = pin_runtime(pathlib.Path(args.root), args.version, args.runtime_sha)
            print(f"[OK] Updated {len(changed)} file(s): {', '.join(changed) or 'none'}")
            return 0
        if args.cmd == "pin-reusable":
            changed = pin_reusable(pathlib.Path(args.root), args.version, args.runtime_sha, args.release_sha)
            print(f"[OK] Updated {len(changed)} file(s): {', '.join(changed) or 'none'}")
            return 0
        if args.cmd == "print-tag-cmd":
            print(format_tag_commands(args.version, args.release_sha, title=args.title))
            return 0
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
