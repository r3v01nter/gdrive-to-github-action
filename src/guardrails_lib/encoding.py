"""Encoding detection, zero-width normalization, magic validators, and log escaping."""

from __future__ import annotations

import codecs
import hashlib
import os
import re
import unicodedata
import zipfile
from pathlib import Path
from typing import IO

from .constants import (
    BINARY_MAGICS,
    BZIP2_BLOCK_MAGIC,
    BZIP2_MAGIC_PREFIX,
    JSON_UNICODE_ESCAPE_RE,
    MAX_GZIP_HEADER_BYTES,
    STREAM_CHUNK,
    XZ_MAGIC,
    ZERO_WIDTH_BYTES_RE,
    ZERO_WIDTH_RE,
    ZSTD_MAGIC,
    ZSTD_SUFFIXES,
    ZW_UTF8_GUARDS,
    ZW_UTF16_GUARDS,
    GuardrailError,
)


def safe_log_str(value: str) -> str:
    """Escape control characters/newlines and neutralize leading GitHub Actions '::' commands."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m.group(0)):02x}", value)
    if cleaned.startswith("::"):
        cleaned = "\\" + cleaned
    return cleaned

def format_display_path(rel_path: str, show_names: bool) -> str:
    if show_names:
        return safe_log_str(rel_path)
    digest = hashlib.sha256(rel_path.encode("utf-8", errors="replace")).hexdigest()[:8]
    return f"<redacted:{digest}>"

def parse_bool(value: str, default: bool = False) -> bool:
    cleaned = (value or "").strip().lower()
    if not cleaned:
        return default
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    raise ValueError(f"Invalid boolean value: {value!r}")

def sha256_file(fp: Path, chunk_size: int = STREAM_CHUNK) -> str:
    """Compute SHA-256 hex digest using bounded streaming reads."""
    digest = hashlib.sha256()
    with open(fp, "rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            digest.update(buf)
    return digest.hexdigest()

def decode_zip_name(info: zipfile.ZipInfo) -> str:
    """Decode legacy non-UTF-8 ZIP member names via CP437 -> GBK fallback."""
    name = info.filename
    if (info.flag_bits & 0x800) == 0:
        try:
            raw_bytes = name.encode("cp437")
            name = raw_bytes.decode("gbk")
        except (UnicodeEncodeError, UnicodeDecodeError):
            pass
    return name.replace("\\", "/")

def has_real_binary_evidence(head: bytes) -> bool:
    """Return True only when sample bytes are non-UTF-8 or exceed 10% NUL bytes."""
    if not head:
        return False
    if (head.count(0) / len(head)) > 0.10:
        return True
    try:
        codecs.getincrementaldecoder("utf-8")(errors="strict").decode(head, final=False)
    except UnicodeDecodeError:
        return True
    return False

def is_pe_executable(head: bytes) -> bool:
    if len(head) < 64 or head[:2] != b"MZ":
        return False
    e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
    return (
        64 <= e_lfanew
        and e_lfanew + 4 < len(head)
        and head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
        and has_real_binary_evidence(head[e_lfanew + 4 :])
    )

def is_id3v2_audio(head: bytes) -> bool:
    return (
        len(head) > 10
        and head[:3] == b"ID3"
        and head[3] in (2, 3, 4)
        and head[4] == 0
        and all(b < 0x80 for b in head[6:10])
        and has_real_binary_evidence(head[10:])
    )

def is_gzip_archive(head: bytes) -> bool:
    return (
        len(head) > 10
        and head[:2] == b"\x1f\x8b"
        and head[2] == 8
        and (head[3] & 0xE0) == 0
        and has_real_binary_evidence(head[10:])
    )

def has_valid_gzip_header_stream(
    fh: IO[bytes],
    *,
    max_header_bytes: int = MAX_GZIP_HEADER_BYTES,
    max_bytes: int | None = None,
) -> bool:
    """Validate an RFC 1952 gzip header from the current stream position without binary heuristics.

    Restores the original stream position before returning. Raises ``SIZE_CEILING_EXCEEDED``
    if optional header fields exceed ``max_header_bytes``.
    """
    start_pos = fh.tell()
    consumed = 0
    limit = max_bytes if max_bytes is not None else None

    def _read_bounded(n: int) -> bytes:
        nonlocal consumed
        if n <= 0:
            return b""
        if limit is not None and consumed + n > limit:
            return b""
        data = fh.read(n)
        consumed += len(data)
        return data

    try:
        fixed = _read_bounded(10)
        if len(fixed) < 10:
            return False
        if fixed[0] != 0x1F or fixed[1] != 0x8B or fixed[2] != 8:
            return False
        flg = fixed[3]
        if (flg & 0xE0) != 0:
            return False

        if flg & 0x04:  # FEXTRA
            xlen_raw = _read_bounded(2)
            if len(xlen_raw) < 2:
                return False
            xlen = int.from_bytes(xlen_raw, "little")
            if consumed + xlen > max_header_bytes:
                raise GuardrailError(
                    f"Blocked oversized gzip header: FEXTRA length exceeded limit ({max_header_bytes} B).",
                    error_code="SIZE_CEILING_EXCEEDED",
                )
            remaining = xlen
            while remaining > 0:
                piece = _read_bounded(min(4096, remaining))
                if not piece:
                    return False
                remaining -= len(piece)

        for flag_bit in (0x08, 0x10):  # FNAME, FCOMMENT
            if not (flg & flag_bit):
                continue
            found_nul = False
            while not found_nul:
                if consumed >= max_header_bytes:
                    raise GuardrailError(
                        f"Blocked oversized gzip header: metadata field exceeded limit ({max_header_bytes} B).",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )
                step = min(4096, max_header_bytes - consumed)
                if limit is not None:
                    step = min(step, limit - consumed)
                if step <= 0:
                    return False
                cur_pos = fh.tell()
                chunk = fh.read(step)
                if not chunk:
                    return False
                nul_idx = chunk.find(b"\x00")
                if nul_idx != -1:
                    advance = nul_idx + 1
                    consumed += advance
                    fh.seek(cur_pos + advance, os.SEEK_SET)
                    found_nul = True
                else:
                    consumed += len(chunk)

        if flg & 0x02:  # FHCRC
            if consumed + 2 > max_header_bytes:
                raise GuardrailError(
                    f"Blocked oversized gzip header: exceeded limit ({max_header_bytes} B).",
                    error_code="SIZE_CEILING_EXCEEDED",
                )
            if len(_read_bounded(2)) < 2:
                return False

        # Must have room left for the 8-byte RFC 1952 trailer (CRC32 + ISIZE).
        return len(_read_bounded(8)) == 8
    finally:
        fh.seek(start_pos, os.SEEK_SET)

def is_bzip2_archive(head: bytes) -> bool:
    return (
        len(head) >= 10
        and head[:3] == BZIP2_MAGIC_PREFIX
        and head[3:4] in b"123456789"
        and head[4:10] == BZIP2_BLOCK_MAGIC
    )

def is_xz_archive(head: bytes) -> bool:
    return head.startswith(XZ_MAGIC)

def is_zstd_archive(head: bytes) -> bool:
    return head.startswith(ZSTD_MAGIC)

def is_zstd_suffix(name: str) -> bool:
    return name.lower().endswith(ZSTD_SUFFIXES)

def is_jpeg_image(head: bytes) -> bool:
    if len(head) <= 4 or head[:3] != b"\xff\xd8\xff":
        return False
    marker = head[3]
    valid_marker = (0xE0 <= marker <= 0xEF) or marker in (0xDB, 0xFE, 0xC0, 0xC2, 0xC4, 0xDD)
    return valid_marker and has_real_binary_evidence(head[4:])

def is_ascii_magic_binary(head: bytes) -> bool:
    if len(head) > 14 and head[:6] in (b"GIF87a", b"GIF89a"):
        return has_real_binary_evidence(head[6:])
    if len(head) > 12 and head[:4] == b"RIFF" and head[8:12] in (b"WAVE", b"WEBP", b"AVI ", b"RMID", b"RMP3"):
        return has_real_binary_evidence(head[12:])
    if len(head) > 28 and head[:4] == b"OggS" and head[4] == 0:
        return has_real_binary_evidence(head[28:])
    if len(head) > 5 and head.startswith(b"%PDF-"):
        return has_real_binary_evidence(head[5:])
    if len(head) > 12 and head[4:8] == b"ftyp" and int.from_bytes(head[0:4], "big") >= 16:
        return has_real_binary_evidence(head[12:])
    return False

def is_known_binary_header(head: bytes) -> bool:
    return (
        head.startswith(BINARY_MAGICS)
        or is_pe_executable(head)
        or is_id3v2_audio(head)
        or is_gzip_archive(head)
        or is_bzip2_archive(head)
        or is_xz_archive(head)
        or is_jpeg_image(head)
        or is_ascii_magic_binary(head)
    )

def detect_text_encoding(head: bytes) -> str | None:
    if head.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32-le"
    if head.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32-be"
    if head.startswith(b"\xff\xfe"):
        return "utf-16-le"
    if head.startswith(b"\xfe\xff"):
        return "utf-16-be"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"

    if is_known_binary_header(head):
        return None

    if len(head) >= 8:
        aligned = head[: (len(head) // 4) * 4]
        n_chars = len(aligned) // 4
        le_zero_high = sum(
            1 for i in range(0, len(aligned), 4)
            if aligned[i + 2] == 0 and aligned[i + 3] == 0 and aligned[i] != 0
        )
        be_zero_high = sum(
            1 for i in range(0, len(aligned), 4)
            if aligned[i] == 0 and aligned[i + 1] == 0 and aligned[i + 3] != 0
        )
        if le_zero_high > n_chars * 0.6:
            return "utf-32-le"
        if be_zero_high > n_chars * 0.6:
            return "utf-32-be"

    if len(head) >= 4:
        aligned16 = head[: (len(head) // 2) * 2]
        even_zero = sum(1 for i in range(0, len(aligned16), 2) if aligned16[i] == 0)
        odd_zero = sum(1 for i in range(1, len(aligned16), 2) if aligned16[i] == 0)
        half = len(aligned16) / 2
        if odd_zero > half * 0.6 and even_zero < half * 0.1:
            return "utf-16-le"
        if even_zero > half * 0.6 and odd_zero < half * 0.1:
            return "utf-16-be"

    sample = head
    if head.startswith((b"\x1f\x8b", b"ID3")) and len(head) > 10:
        sample = head[10:]
    elif head.startswith(b"\xff\xd8\xff") and len(head) > 4:
        sample = head[4:]
    elif head[:2] == b"MZ" and len(head) >= 64:
        e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
        if 64 <= e_lfanew and e_lfanew + 4 < len(head) and head[e_lfanew : e_lfanew + 4] == b"PE\x00\x00":
            sample = head[e_lfanew + 4 :]
    if sample and (sample.count(0) / len(sample)) > 0.10:
        return None
    if len(sample) >= 256:
        try:
            codecs.getincrementaldecoder("utf-8")(errors="strict").decode(sample, final=False)
        except UnicodeDecodeError:
            valid_bytes = codecs.getincrementaldecoder("utf-8")(errors="ignore").decode(sample, final=False).encode("utf-8")
            if (len(sample) - len(valid_bytes)) / len(sample) > 0.10:
                return None
    return "utf-8"

def collision_key(value: str) -> str:
    return unicodedata.normalize("NFC", value).casefold()

def normalize_for_scan(text: str) -> str:
    if not text:
        return text
    cleaned = text if text.isascii() else ZERO_WIDTH_RE.sub("", text)
    if "\\u" in cleaned:
        cleaned = JSON_UNICODE_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), cleaned)
    return cleaned

def strip_zero_width_bytes(raw_buf: bytes) -> bytes:
    """Remove UTF-32, UTF-16, and UTF-8 zero-width byte sequences only when lead signatures exist."""
    if not raw_buf:
        return raw_buf
    has_utf8_zw = any(g in raw_buf for g in ZW_UTF8_GUARDS)
    has_wide_zw = (b"\x00\x00" in raw_buf) or any(g in raw_buf for g in ZW_UTF16_GUARDS)
    if not has_utf8_zw and not has_wide_zw:
        return raw_buf
    return ZERO_WIDTH_BYTES_RE.sub(b"", raw_buf)
