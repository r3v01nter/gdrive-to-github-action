"""Streaming secret scanning for text, wide encodings, and binary printable runs."""

from __future__ import annotations

import base64
import codecs
import json
import math
import re
import time
from pathlib import Path
from typing import IO

from .constants import (
    ASCII_PRINTABLE_RUN_RE,
    BIN_CHUNK_OVERLAP,
    BINARY_SECRET_RULES,
    CHUNK_BYTES,
    CHUNK_OVERLAP,
    GENERIC_ANCHORS_LOW,
    GENERIC_ASSIGNMENT_RE,
    GENERIC_KEY_SEP_RE,
    JWT_EW_RE,
    JWT_EY_RE,
    PLACEHOLDER_ALLOWED_WORDS,
    PLACEHOLDER_MARKER_WORDS,
    PRINTABLE_ASCII_BYTES,
    REPEATED_MASK_RE,
    RULE_ANCHORS_LOW,
    SCAN_LITERAL_ANCHORS_LOW,
    SECRET_RULES,
    STRIDE2_NUL8,
    UTF16BE_PRINTABLE_RUN_RE,
    UTF16LE_TAIL_RUN_RE,
    UTF32BE_PRINTABLE_RUN_RE,
    UTF32LE_TAIL_RUN_RE,
    GuardrailError,
)
from .encoding import detect_text_encoding, normalize_for_scan, strip_zero_width_bytes


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())

def is_valid_jwt_candidate(token: str) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    for seg in parts[:2]:
        padded = seg + "=" * (-len(seg) % 4)
        try:
            decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            obj = json.loads(decoded.decode("utf-8"))
            if not isinstance(obj, dict):
                return False
        except Exception:
            return False
    return True

_TEMPLATE_UPPER_ALPHA_RE = re.compile(r"^[A-Z][A-Z_]{1,63}$")
_TEMPLATE_UPPER_MIXED_RE = re.compile(r"^[A-Z][A-Z0-9_.-]{1,63}$")
_TEMPLATE_LOWER_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")
_TEMPLATE_VERSION_SEG_RE = re.compile(r"^v[0-9]{1,2}$")
_TEMPLATE_EXTRA_LOWER_WORDS = frozenset({
    "get", "set", "read", "fetch", "load", "env", "var", "db", "app",
    "service", "svc", "host", "port", "user", "username", "pw", "id",
    "name", "url", "uri", "cert", "region", "org", "repo", "project",
    "account", "default", "config", "cfg",
})
_TEMPLATE_UPPER_ENV_WORDS = (
    PLACEHOLDER_ALLOWED_WORDS
    | _TEMPLATE_EXTRA_LOWER_WORDS
    | frozenset({
        "oauth", "oauth2", "oidc", "jwt", "saml", "tls", "ssl", "ssh",
        "gpg", "pgp", "hmac", "kms", "s3", "ec2", "iam", "gcp", "aws",
        "azure", "github", "gitlab", "prod", "staging", "stage", "dev",
        "local", "ci", "cd", "primary", "secondary", "read", "write",
        "admin", "bot", "refresh", "signing", "encrypt", "encryption",
        "webhook", "session", "bearer", "basic", "public", "master",
        "root", "pass", "pat",
    })
)

def _is_placeholder_word_phrase(val: str) -> bool:
    if REPEATED_MASK_RE.fullmatch(val):
        return True
    tokens = [tok for tok in re.split(r"[_.\-]+", val.lower()) if tok]
    if not tokens:
        return True
    if not any(tok in PLACEHOLDER_MARKER_WORDS for tok in tokens):
        return False
    return all(tok in PLACEHOLDER_ALLOWED_WORDS or tok.isdigit() for tok in tokens)

def _is_template_wrapped(val: str) -> bool:
    inner: str | None = None
    if val.startswith("<") and val.endswith(">") and len(val) >= 3 and not any(ch.isspace() for ch in val):
        inner = val[1:-1]
    elif val.startswith("${") and val.endswith("}") and len(val) >= 4:
        inner = val[2:-1]
    elif val.startswith("{{") and val.endswith("}}") and len(val) >= 5:
        inner = val[2:-2]
    elif val.startswith("$(") and val.endswith(")") and len(val) >= 4:
        inner = val[2:-1]
    if inner is None or not inner:
        return False
    if _TEMPLATE_UPPER_ALPHA_RE.fullmatch(inner):
        if _is_placeholder_word_phrase(inner):
            return True
        tokens = [tok for tok in inner.lower().split("_") if tok]
        if len(tokens) == 1 and (len(tokens[0]) <= 11 or tokens[0] in _TEMPLATE_UPPER_ENV_WORDS):
            return True
        return bool(tokens) and not any(
            len(tok) >= 12 and tok not in _TEMPLATE_UPPER_ENV_WORDS
            for tok in tokens
        )
    if _TEMPLATE_UPPER_MIXED_RE.fullmatch(inner):
        if _is_placeholder_word_phrase(inner):
            return True
        tokens = [tok for tok in re.split(r"[_.\-]+", inner.lower()) if tok]
        has_rand_seg = any(
            len(tok) >= 12 and any(ch.isalpha() for ch in tok) and any(ch.isdigit() for ch in tok)
            for tok in tokens
        )
        if (
            not has_rand_seg
            and len(tokens) >= 2
            and all(tok in _TEMPLATE_UPPER_ENV_WORDS or _TEMPLATE_VERSION_SEG_RE.fullmatch(tok) for tok in tokens)
        ):
            return True
        return False
    if _TEMPLATE_LOWER_RE.fullmatch(inner):
        tokens = [tok for tok in re.split(r"[_.\-]+", inner) if tok]
        if tokens and all(
            tok in PLACEHOLDER_ALLOWED_WORDS or tok in _TEMPLATE_EXTRA_LOWER_WORDS
            for tok in tokens
        ):
            return True
    return _is_placeholder_word_phrase(inner)

def is_placeholder_value(val: str) -> bool:
    """Return True only when the entire candidate value is a template or placeholder phrase."""
    if not val:
        return True
    if _is_template_wrapped(val):
        return True
    return _is_placeholder_word_phrase(val)

def is_high_signal_url_basic_auth(user: str, password: str, host: str) -> bool:
    if not user or not password or not host:
        return False
    if _is_template_wrapped(user) or _is_template_wrapped(password) or _is_template_wrapped(host):
        return False
    if is_placeholder_value(password) or is_placeholder_value(user):
        return False
    low_pw = password.lower()
    if low_pw in ("password", "changeme", "placeholder", "your_password"):
        return False
    return True

def is_high_signal_secret_value(val: str) -> bool:
    if is_placeholder_value(val):
        return False
    if shannon_entropy(val) >= 3.5:
        return True
    classes = sum([
        any(c.islower() for c in val),
        any(c.isupper() for c in val),
        any(c.isdigit() for c in val),
        any(not c.isalnum() for c in val),
    ])
    return classes >= 3

def check_deadline(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() > deadline:
        raise GuardrailError(
            "Secret scan timed out before completing (fail-closed).",
            error_code="SCAN_TIMEOUT",
        )

def scan_text_for_hits(
    text: str,
    hits: list[str],
    *,
    rules: tuple[tuple[str, re.Pattern[str]], ...] = SECRET_RULES,
    deadline: float | None = None,
) -> None:
    if not text:
        return
    check_deadline(deadline)
    normalized = normalize_for_scan(text)
    low = normalized.lower()
    has_jwt_anchor = ("." in normalized) and ("ey" in normalized or "ew" in normalized)
    if not has_jwt_anchor and not any(anchor in low for anchor in SCAN_LITERAL_ANCHORS_LOW):
        return
    is_binary_rules = rules is BINARY_SECRET_RULES
    for rule_name, rx in rules:
        if rule_name in hits:
            continue
        if rule_name == "JWT":
            if has_jwt_anchor:
                n_len = len(normalized)
                for prefix, jrx in (("ey", JWT_EY_RE), ("ew", JWT_EW_RE)):
                    if prefix not in normalized:
                        continue
                    found_jwt = False
                    for m in jrx.finditer(normalized):
                        if not is_binary_rules:
                            st, en = m.start(), m.end()
                            if (st > 0 and (normalized[st - 1].isalnum() or normalized[st - 1] == "_")) or (
                                en < n_len and (normalized[en].isalnum() or normalized[en] == "_")
                            ):
                                continue
                        if is_valid_jwt_candidate(m.group(0)):
                            hits.append(rule_name)
                            found_jwt = True
                            break
                    if found_jwt:
                        break
            continue
        if rule_name == "TELEGRAM_BOT_TOKEN":
            if ":AA" in normalized and rx.search(normalized):
                hits.append(rule_name)
            continue
        rule_anchors = RULE_ANCHORS_LOW.get(rule_name)
        if rule_anchors is not None and not any(a in low for a in rule_anchors):
            continue
        if rule_name == "URL_BASIC_AUTH":
            for m in rx.finditer(normalized):
                if is_high_signal_url_basic_auth(m.group(1), m.group(2), m.group(3)):
                    hits.append(rule_name)
                    break
        elif rx.search(normalized):
            hits.append(rule_name)
    if (
        "GENERIC_SECRET_ASSIGNMENT" not in hits
        and (":" in low or "=" in low)
        and any(a in low for a in GENERIC_ANCHORS_LOW)
        and GENERIC_KEY_SEP_RE.search(normalized)
    ):
        for m in GENERIC_ASSIGNMENT_RE.finditer(normalized):
            cand = m.group(1)
            end = m.end(1)
            for opener, closer in (("${", "}"), ("{{", "}}"), ("$(", ")")):
                if cand.startswith(opener) and normalized.startswith(closer, end):
                    after = end + len(closer)
                    if after == len(normalized) or normalized[after] in " \t\r\n\"'`,;":
                        cand = cand + closer
                    break
            if is_high_signal_secret_value(cand):
                hits.append("GENERIC_SECRET_ASSIGNMENT")
                break

def scan_binary_runs(
    raw_buf: bytes,
    hits: list[str],
    *,
    include_ascii: bool,
    deadline: float | None = None,
) -> None:
    """Strip zero-width byte sequences, then extract ASCII/UTF-16/UTF-32 printable runs with cheap prefilters."""
    check_deadline(deadline)
    cleaned_buf = strip_zero_width_bytes(raw_buf)
    if include_ascii:
        ascii_runs = [m.group(0).decode("ascii") for m in ASCII_PRINTABLE_RUN_RE.finditer(cleaned_buf)]
        if ascii_runs:
            scan_text_for_hits("\n".join(ascii_runs), hits, rules=BINARY_SECRET_RULES, deadline=deadline)
    if b"\x00" not in cleaned_buf:
        return

    # Any >=8-char UTF-16LE/BE printable run places 8 consecutive NULs on even or odd stride-2 indices.
    if (STRIDE2_NUL8 in cleaned_buf[0::2]) or (STRIDE2_NUL8 in cleaned_buf[1::2]):
        u16le_runs: list[str] = []
        for m in UTF16LE_TAIL_RUN_RE.finditer(cleaned_buf):
            st = m.start()
            if st > 0 and cleaned_buf[st - 1] in PRINTABLE_ASCII_BYTES:
                u16le_runs.append(cleaned_buf[st - 1 : m.end()].decode("utf-16-le"))
        if u16le_runs:
            scan_text_for_hits("\n".join(u16le_runs), hits, rules=BINARY_SECRET_RULES, deadline=deadline)

        u16be_runs = [m.group(0).decode("utf-16-be") for m in UTF16BE_PRINTABLE_RUN_RE.finditer(cleaned_buf)]
        if u16be_runs:
            scan_text_for_hits("\n".join(u16be_runs), hits, rules=BINARY_SECRET_RULES, deadline=deadline)

    if b"\x00\x00\x00" in cleaned_buf:
        u32le_runs: list[str] = []
        for m in UTF32LE_TAIL_RUN_RE.finditer(cleaned_buf):
            st = m.start()
            if st > 0 and cleaned_buf[st - 1] in PRINTABLE_ASCII_BYTES:
                u32le_runs.append(cleaned_buf[st - 1 : m.end()].decode("utf-32-le"))
        if u32le_runs:
            scan_text_for_hits("\n".join(u32le_runs), hits, rules=BINARY_SECRET_RULES, deadline=deadline)

        u32be_runs = [m.group(0).decode("utf-32-be") for m in UTF32BE_PRINTABLE_RUN_RE.finditer(cleaned_buf)]
        if u32be_runs:
            scan_text_for_hits("\n".join(u32be_runs), hits, rules=BINARY_SECRET_RULES, deadline=deadline)

def scan_bytes_streaming(
    fh: IO[bytes],
    hits: list[str],
    *,
    max_bytes: int,
    total_budget_used: int,
    max_total_bytes: int,
    deadline: float | None,
    label: str,
) -> int:
    raw_tail = b""
    read_file_bytes = 0
    while True:
        check_deadline(deadline)
        chunk = fh.read(CHUNK_BYTES)
        if not chunk:
            break
        read_file_bytes += len(chunk)
        total_budget_used += len(chunk)
        if read_file_bytes > max_bytes:
            raise GuardrailError(
                f"Blocked oversized archive member ({label}): exceeded single-entry byte ceiling.",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        if total_budget_used > max_total_bytes:
            raise GuardrailError(
                f"Blocked archive scan ({label}): total uncompressed bytes exceeded ceiling.",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        buf = raw_tail + chunk
        scan_binary_runs(buf, hits, include_ascii=True, deadline=deadline)
        try:
            scan_text_for_hits(buf.decode("utf-8", errors="ignore"), hits, deadline=deadline)
        except Exception:
            pass
        raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf
    return total_budget_used

def scan_fileobj_for_secrets(fh: IO[bytes], hits: list[str], *, deadline: float | None = None) -> list[str]:
    """Scan a seekable binary stream using overlapping 1 MiB chunks."""
    fh.seek(0)
    head = fh.read(8192)
    enc = detect_text_encoding(head)
    fh.seek(0)
    if enc is None:
        raw_tail = b""
        while True:
            check_deadline(deadline)
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            buf = raw_tail + chunk
            scan_binary_runs(buf, hits, include_ascii=True, deadline=deadline)
            raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf
        return hits

    decoder = codecs.getincrementaldecoder(enc)(errors="ignore")
    tail = ""
    raw_tail = b""
    is_wide = enc.startswith(("utf-16", "utf-32"))
    while True:
        check_deadline(deadline)
        chunk = fh.read(CHUNK_BYTES)
        if not chunk:
            text = tail + decoder.decode(b"", final=True)
            scan_text_for_hits(text, hits, deadline=deadline)
            break
        text = tail + decoder.decode(chunk, final=False)
        scan_text_for_hits(text, hits, deadline=deadline)
        buf = raw_tail + chunk
        if is_wide:
            scan_binary_runs(buf, hits, include_ascii=True, deadline=deadline)
        elif b"\x00" in buf:
            scan_binary_runs(buf, hits, include_ascii=False, deadline=deadline)
        raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf
        tail = text[-CHUNK_OVERLAP:]
    return hits

def scan_file_for_secrets(fp: Path, *, deadline: float | None = None) -> list[str]:
    """Scan a file in overlapping 1 MiB chunks and return matched rule names only."""
    hits: list[str] = []
    with open(fp, "rb") as fh:
        scan_fileobj_for_secrets(fh, hits, deadline=deadline)
    return hits
