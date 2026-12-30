#!/usr/bin/env python3
"""Shared rclone include/exclude filter rule parser, validator, and compiler (stdlib only)."""

from __future__ import annotations

import json
import os
import sys

MAX_RULES = 100
MAX_RULE_LEN = 256
MAX_BRACE_DEPTH = 3
FORBIDDEN_PREFIXES = ("#", ";", "+ ", "- ", "! ")

class FilterRuleError(ValueError):
    """Validation failure with stable CLI exit code."""

    def __init__(self, message: str, exit_code: int = 5) -> None:
        super().__init__(message)
        self.exit_code = exit_code

def validate_pattern(pat: str, label: str = "pattern") -> None:
    """Validate a single rclone glob pattern (controls, modifiers, braces, brackets, length)."""
    if len(pat) > MAX_RULE_LEN:
        raise FilterRuleError(
            f"{label} rule exceeds maximum length of {MAX_RULE_LEN} chars",
            exit_code=2,
        )
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in pat):
        raise FilterRuleError(f"{label} contains forbidden control character", exit_code=3)
    if pat.startswith(FORBIDDEN_PREFIXES):
        raise FilterRuleError(
            f"{label} rule uses forbidden leading rclone filter modifier",
            exit_code=4,
        )

    depth = 0
    in_bracket = False
    bracket_len = 0
    escaped = False
    # Tracks character count of the current comma-delimited branch at each brace depth.
    brace_seg_len: list[int] = []

    for ch in pat:
        if escaped:
            escaped = False
            if in_bracket:
                bracket_len += 1
            if brace_seg_len:
                brace_seg_len[-1] += 1
            continue
        if ch == "\\":
            escaped = True
            if brace_seg_len:
                brace_seg_len[-1] += 1
            continue
        if in_bracket:
            if ch == "]":
                if bracket_len == 0:
                    raise FilterRuleError(
                        f"{label} contains empty character class '[]'",
                        exit_code=5,
                    )
                in_bracket = False
            else:
                bracket_len += 1
            if brace_seg_len:
                brace_seg_len[-1] += 1
            continue
        if ch == "[":
            in_bracket = True
            bracket_len = 0
            if brace_seg_len:
                brace_seg_len[-1] += 1
        elif ch == "{":
            depth += 1
            if depth > MAX_BRACE_DEPTH:
                raise FilterRuleError(
                    f"{label} exceeds max brace nesting depth of {MAX_BRACE_DEPTH}",
                    exit_code=5,
                )
            brace_seg_len.append(0)
        elif ch == ",":
            if brace_seg_len:
                if brace_seg_len[-1] == 0:
                    raise FilterRuleError(
                        f"{label} rule contains empty brace branch",
                        exit_code=5,
                    )
                brace_seg_len[-1] = 0
        elif ch == "}":
            if depth == 0:
                raise FilterRuleError(
                    f"{label} contains unmatched closing brace '}}'",
                    exit_code=5,
                )
            if brace_seg_len.pop() == 0:
                raise FilterRuleError(
                    f"{label} rule contains empty brace group '{{}}' or empty branch",
                    exit_code=5,
                )
            depth -= 1
            if brace_seg_len:
                brace_seg_len[-1] += 1
        else:
            if brace_seg_len:
                brace_seg_len[-1] += 1

    if escaped:
        raise FilterRuleError(f"{label} contains dangling trailing backslash '\\'", exit_code=5)
    if depth != 0:
        raise FilterRuleError(f"{label} contains unclosed opening brace '{{'", exit_code=5)
    if in_bracket:
        raise FilterRuleError(f"{label} contains unclosed character class '['", exit_code=5)

def parse_raw_patterns(raw: str, label: str = "pattern") -> list[str]:
    """Split comma/newline-separated glob rules while respecting braces, brackets, and escapes."""
    items: list[str] = []
    for line in raw.splitlines():
        buf: list[str] = []
        depth = 0
        in_bracket = False
        escaped = False
        for ch in line:
            if ord(ch) < 0x20 or ord(ch) == 0x7F:
                raise FilterRuleError(f"{label} contains forbidden control character", exit_code=3)
            if escaped:
                escaped = False
                buf.append(ch)
                continue
            if ch == "\\":
                escaped = True
                buf.append(ch)
                continue
            if in_bracket:
                if ch == "]":
                    in_bracket = False
                buf.append(ch)
                continue
            if ch == "[":
                in_bracket = True
                buf.append(ch)
            elif ch == "{":
                depth += 1
                if depth > MAX_BRACE_DEPTH:
                    raise FilterRuleError(
                        f"{label} exceeds max brace nesting depth of {MAX_BRACE_DEPTH}",
                        exit_code=5,
                    )
                buf.append(ch)
            elif ch == "}":
                if depth == 0:
                    raise FilterRuleError(
                        f"{label} contains unmatched closing brace '}}'",
                        exit_code=5,
                    )
                depth -= 1
                buf.append(ch)
            elif ch == "," and depth == 0:
                part = "".join(buf).strip()
                if part:
                    items.append(part)
                buf = []
            else:
                buf.append(ch)
        if escaped:
            raise FilterRuleError(f"{label} contains dangling trailing backslash '\\'", exit_code=5)
        if depth != 0:
            raise FilterRuleError(f"{label} contains unclosed opening brace '{{'", exit_code=5)
        if in_bracket:
            raise FilterRuleError(f"{label} contains unclosed character class '['", exit_code=5)
        tail = "".join(buf).strip()
        if tail:
            items.append(tail)

    if len(items) > MAX_RULES:
        raise FilterRuleError(
            f"{label} exceeds maximum of {MAX_RULES} rules ({len(items)})",
            exit_code=2,
        )
    for item in items:
        validate_pattern(item, label)
    return items

def load_patterns(raw: str, label: str = "pattern") -> list[str]:
    """Load patterns from either a validated JSON string array or a raw comma/newline string."""
    stripped = raw.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = None
        if data is not None:
            if not isinstance(data, list) or not all(isinstance(x, str) for x in data):
                raise FilterRuleError(f"{label} JSON array must contain strings only", exit_code=2)
            items = [x.strip() for x in data if x.strip()]
            if len(items) > MAX_RULES:
                raise FilterRuleError(
                    f"{label} exceeds maximum of {MAX_RULES} rules ({len(items)})",
                    exit_code=2,
                )
            for item in items:
                validate_pattern(item, label)
            return items
    return parse_raw_patterns(raw, label)

def compile_filter_file(include_raw: str, exclude_raw: str, filter_path: str) -> bool:
    """Validate include/exclude rules and write an exclusive 0600 rclone --filter-from file."""
    includes = load_patterns(include_raw, "include_patterns")
    excludes = load_patterns(exclude_raw, "exclude_patterns")
    if not includes and not excludes:
        return False

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(filter_path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        for pat in excludes:
            fh.write(f"- {pat}\n")
        if includes:
            for pat in includes:
                fh.write(f"+ {pat}\n")
            fh.write("- **\n")
    return True

def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        sys.stderr.write("Usage: filter_rules.py <validate|compile> ...\n")
        return 2
    cmd = args[0]
    try:
        if cmd == "validate":
            if len(args) != 3:
                sys.stderr.write("Usage: filter_rules.py validate <label> <env_name>\n")
                return 2
            label, env_name = args[1], args[2]
            items = load_patterns(os.environ.get(env_name, ""), label)
            if items:
                print(json.dumps(items, separators=(",", ":")))
            return 0
        if cmd == "compile":
            if len(args) != 2:
                sys.stderr.write("Usage: filter_rules.py compile <filter_path>\n")
                return 2
            wrote = compile_filter_file(
                os.environ.get("INCLUDE_PATTERNS", ""),
                os.environ.get("EXCLUDE_PATTERNS", ""),
                args[1],
            )
            print("true" if wrote else "false")
            return 0
        sys.stderr.write(f"Unknown subcommand: {cmd}\n")
        return 2
    except FilterRuleError as exc:
        sys.stderr.write(f"{exc}\n")
        return exc.exit_code

if __name__ == "__main__":
    sys.exit(main())
