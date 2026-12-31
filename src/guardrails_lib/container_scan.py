"""Read-only bounded recursive scanning for Office ZIP, tar, gzip, and ZIP64 metadata streams."""

from __future__ import annotations

import bisect
import bz2
import contextlib
import gzip
import io
import lzma
import re
import struct
import tarfile
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import IO, cast

from .constants import (
    BIN_CHUNK_OVERLAP,
    CHUNK_BYTES,
    GZIP_MAGIC,
    MAX_CONTAINER_DEPTH,
    MAX_EMBEDDED_GZ_PROBES,
    MAX_GZIP_HEADER_BYTES,
    MAX_LZMA_MEMLIMIT,
    MAX_TAR_METADATA_BYTES,
    MAX_TAR_PAX_RECORDS,
    MAX_TAR_TOTAL_METADATA_BYTES,
    MAX_TAR_TOTAL_PAX_RECORDS,
    SENSITIVE_PATH_REGEXES,
    SENSITIVE_REGEXES,
    STREAM_CHUNK,
    ZIP_MAGICS,
    GuardrailError,
)
from .encoding import (
    decode_zip_name,
    has_valid_gzip_header_stream,
    is_bzip2_archive,
    is_xz_archive,
    is_zstd_archive,
    is_zstd_suffix,
)
from .paths import has_permanent_protected_part
from .secrets import check_deadline, scan_binary_runs, scan_fileobj_for_secrets, scan_text_for_hits
from .zip_preflight import (
    _ZIP_SNIFF_OVERLAP,
    ScanBudget,
    _fileobj_has_unsupported_archive,
    _preflight_zip_fileobj,
    _read_at,
    contains_unsupported_archive_magic,
    has_tar_magic,
    is_tar_suffix,
    is_zip_like_fileobj,
)


def _spool_file_range(
    fh: IO[bytes],
    start: int,
    length: int,
    rel_disp: str,
    *,
    max_single_bytes: int,
    deadline: float | None = None,
) -> tempfile.SpooledTemporaryFile[bytes]:
    """Copy [start, start + length) in STREAM_CHUNK pieces into a 1 MiB-spooled temp file."""
    if length > max_single_bytes:
        raise GuardrailError(
            f"Blocked oversized archive metadata ({rel_disp}): exceeded single-entry byte ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)
    try:
        remaining = length
        offset = start
        while remaining > 0:
            check_deadline(deadline)
            to_read = min(STREAM_CHUNK, remaining)
            fh.seek(offset)
            buf = fh.read(to_read)
            if not buf:
                break
            offset += len(buf)
            remaining -= len(buf)
            spool.write(buf)
        spool.seek(0)
        return spool
    except Exception:
        spool.close()
        raise

def _try_parse_stream_tlvs(
    fh: IO[bytes],
    start: int,
    length: int,
    *,
    max_entries: int,
    deadline: float | None = None,
) -> list[tuple[int, int]] | None:
    """Zero-copy probe for APPNOTE 4.4.14 (<HI) or standard (<HH) TLV records filling length exactly."""
    if length <= 0:
        return None
    end = start + length
    for fmt, hdr_size in (("<HI", 6), ("<HH", 4)):
        pos = start
        count = 0
        out: list[tuple[int, int]] = []
        valid = True
        while pos < end:
            check_deadline(deadline)
            count += 1
            if count > max_entries or pos + hdr_size > end:
                valid = False
                break
            hdr = _read_at(fh, pos, hdr_size)
            if len(hdr) != hdr_size:
                valid = False
                break
            _hdr_id, pay_len = struct.unpack_from(fmt, hdr, 0)
            pay_start = pos + hdr_size
            if pay_start + pay_len > end:
                valid = False
                break
            out.append((pay_start, pay_len))
            pos = pay_start + pay_len
        if valid and pos == end and out:
            return out
    return None

def _range_contains_any(
    fh: IO[bytes],
    start: int,
    length: int,
    needles: tuple[bytes, ...],
    *,
    deadline: float | None = None,
) -> bool:
    remaining = length
    offset = start
    tail = b""
    while remaining > 0:
        check_deadline(deadline)
        to_read = min(CHUNK_BYTES, remaining)
        fh.seek(offset)
        chunk = fh.read(to_read)
        if not chunk:
            break
        offset += len(chunk)
        remaining -= len(chunk)
        buf = tail + chunk
        for nd in needles:
            if nd in buf:
                return True
        tail = buf[-_ZIP_SNIFF_OVERLAP:] if len(buf) > _ZIP_SNIFF_OVERLAP else buf
    return False

def _range_has_valid_gzip(fh: IO[bytes], start: int, length: int | None) -> bool:
    pos = fh.tell()
    try:
        fh.seek(start)
        return has_valid_gzip_header_stream(fh, max_bytes=length)
    finally:
        fh.seek(pos)

def _read_exact_stream(stream: IO[bytes], length: int, deadline: float | None = None) -> bytes:
    buf = bytearray()
    remaining = length
    while remaining > 0:
        check_deadline(deadline)
        chunk = stream.read(min(STREAM_CHUNK, remaining))
        if not chunk:
            break
        buf.extend(chunk)
        remaining -= len(chunk)
    return bytes(buf)

class _PrependStream:
    """Replay an already-read prefix before delegating subsequent reads to the inner stream."""

    def __init__(self, prefix: bytes, inner: IO[bytes]) -> None:
        self._prefix = memoryview(prefix)
        self._pos = 0
        self._inner = inner

    def read(self, size: int = -1) -> bytes:
        if self._pos < len(self._prefix):
            if size is None or size < 0:
                head = self._prefix[self._pos :].tobytes()
                self._pos = len(self._prefix)
                return head + self._inner.read(-1)
            end = min(len(self._prefix), self._pos + size)
            head = self._prefix[self._pos : end].tobytes()
            self._pos = end
            if len(head) < size:
                return head + self._inner.read(size - len(head))
            return head
        return self._inner.read(size)

    def tell(self) -> int:
        return self._inner.tell() - (len(self._prefix) - self._pos)

class _BoundedXZStream:
    """Streaming .xz/.lzma reader enforcing memlimit and handling concatenated streams."""

    def __init__(self, fh: IO[bytes], *, label: str, memlimit: int = MAX_LZMA_MEMLIMIT) -> None:
        self._fh = fh
        self._label = label
        self._memlimit = memlimit
        self._decomp: lzma.LZMADecompressor | None = lzma.LZMADecompressor(
            format=lzma.FORMAT_AUTO,
            memlimit=self._memlimit,
        )
        self._pending = b""
        self._eof = False

    def __enter__(self) -> _BoundedXZStream:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self._decomp = None
        self._pending = b""

    def _raise_lzma(self, exc: lzma.LZMAError) -> None:
        if "memory" in str(exc).lower():
            raise GuardrailError(
                f"Blocked xz archive ({self._label}): decoder memory usage exceeded limit ({self._memlimit} B).",
                error_code="SIZE_CEILING_EXCEEDED",
            ) from exc
        raise GuardrailError(
            f"Blocked invalid/corrupt xz archive: {self._label}",
            error_code="CORRUPT_ZIP",
        ) from exc

    def _advance_stream(self) -> bool:
        """Start a fresh decompressor for concatenated .xz streams, skipping zero padding."""
        while True:
            if not self._pending:
                if self._eof:
                    self._decomp = None
                    return False
                chunk = self._fh.read(STREAM_CHUNK)
                if not chunk:
                    self._eof = True
                    self._decomp = None
                    return False
                self._pending = chunk
            stripped = self._pending.lstrip(b"\x00")
            if stripped:
                self._pending = stripped
                self._decomp = lzma.LZMADecompressor(
                    format=lzma.FORMAT_AUTO,
                    memlimit=self._memlimit,
                )
                return True
            self._pending = b""

    def read(self, size: int = -1) -> bytes:
        out = bytearray()
        want_all = size is None or size < 0
        remaining = 0 if want_all else size
        if not want_all and remaining == 0:
            return b""
        while self._decomp is not None and (want_all or remaining > 0):
            if self._decomp.eof:
                self._pending = self._decomp.unused_data + self._pending
                if not self._advance_stream():
                    break
                continue
            if self._pending:
                src = self._pending
                self._pending = b""
            elif self._decomp.needs_input:
                if self._eof:
                    raise GuardrailError(
                        f"Blocked invalid/corrupt xz archive (truncated stream): {self._label}",
                        error_code="CORRUPT_ZIP",
                    )
                src = self._fh.read(STREAM_CHUNK)
                if not src:
                    self._eof = True
                    raise GuardrailError(
                        f"Blocked invalid/corrupt xz archive (truncated stream): {self._label}",
                        error_code="CORRUPT_ZIP",
                    )
            else:
                src = b""
            max_len = STREAM_CHUNK if want_all else min(STREAM_CHUNK, remaining)
            try:
                piece = self._decomp.decompress(src, max_length=max_len)
            except lzma.LZMAError as exc:
                self._raise_lzma(exc)
                return b""
            if piece:
                out.extend(piece)
                if not want_all:
                    remaining -= len(piece)
            elif not self._decomp.eof and not self._decomp.needs_input:
                continue
            elif not self._decomp.eof and not self._pending and self._eof:
                raise GuardrailError(
                    f"Blocked invalid/corrupt xz archive (truncated stream): {self._label}",
                    error_code="CORRUPT_ZIP",
                )
        return bytes(out)

def _count_pax_records(
    buf: bytes,
    label: str,
    deadline: float | None,
    *,
    total_used: int = 0,
) -> int:
    pos = 0
    rec_count = 0
    buf_len = len(buf)
    while pos < buf_len and buf[pos] != 0:
        check_deadline(deadline)
        sp = buf.find(b" ", pos)
        if sp == -1 or sp == pos:
            break
        len_bytes = buf[pos:sp]
        if not len_bytes.isdigit() or len(len_bytes) > 10:
            break
        length = int(len_bytes)
        if length < 5 or pos + length > buf_len:
            break
        rec_end = pos + length
        eq = buf.find(b"=", sp + 1, rec_end)
        if eq != -1 and buf[sp + 1 : eq].startswith(b"GNU.sparse."):
            raise GuardrailError(
                f"[UNSUPPORTED_ARCHIVE] Blocked unsupported TAR sparse archive: {label}",
                error_code="UNSUPPORTED_ARCHIVE",
            )
        rec_count += 1
        if rec_count > MAX_TAR_PAX_RECORDS:
            raise GuardrailError(
                f"Blocked tar archive ({label}): PAX header record count exceeded limit ({MAX_TAR_PAX_RECORDS}).",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        if total_used + rec_count > MAX_TAR_TOTAL_PAX_RECORDS:
            raise GuardrailError(
                f"Blocked tar archive ({label}): cumulative PAX record count exceeded limit ({MAX_TAR_TOTAL_PAX_RECORDS}).",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        pos = rec_end
    return rec_count

def _make_bounded_tarinfo_cls(label: str, budget: ScanBudget) -> type[tarfile.TarInfo]:
    """Build a per-archive TarInfo subclass capping PAX/GNU metadata size, record count, and blocking sparse entries."""
    meta_bytes_used = 0
    meta_header_count = 0
    total_pax_records = 0

    def _reserve_header(size: int) -> int:
        nonlocal meta_bytes_used, meta_header_count
        check_deadline(budget.deadline)
        if size < 0:
            raise GuardrailError(
                f"Blocked invalid/corrupt tar archive (negative header size): {label}",
                error_code="CORRUPT_ZIP",
            )
        if size > MAX_TAR_METADATA_BYTES:
            raise GuardrailError(
                f"Blocked tar archive ({label}): extended header exceeded single-header limit ({MAX_TAR_METADATA_BYTES} B).",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        block_len = ((size + 511) // 512) * 512
        meta_header_count += 1
        if meta_header_count > budget.max_entries:
            raise GuardrailError(
                f"Blocked tar archive ({label}): extended header count exceeded MAX_ZIP_ENTRIES ({budget.max_entries}).",
                error_code="ZIP_FILE_COUNT_EXCEEDED",
            )
        if meta_bytes_used + size > MAX_TAR_TOTAL_METADATA_BYTES or meta_bytes_used + block_len > MAX_TAR_TOTAL_METADATA_BYTES:
            raise GuardrailError(
                f"Blocked tar archive ({label}): cumulative extended headers exceeded limit ({MAX_TAR_TOTAL_METADATA_BYTES} B).",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        meta_bytes_used += block_len
        return block_len

    class _BoundedTarInfo(tarfile.TarInfo):
        def _proc_sparse(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
            del tarfile_obj
            raise GuardrailError(
                f"[UNSUPPORTED_ARCHIVE] Blocked unsupported GNU sparse tar archive: {label}",
                error_code="UNSUPPORTED_ARCHIVE",
            )

        def _proc_gnulong(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
            _reserve_header(self.size)
            try:
                return super()._proc_gnulong(tarfile_obj)  # type: ignore[misc]
            except (ValueError, OverflowError, TypeError, IndexError) as exc:
                raise GuardrailError(
                    f"Blocked invalid/corrupt tar archive (malformed GNU long header): {label}",
                    error_code="CORRUPT_ZIP",
                ) from exc

        def _proc_pax(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
            nonlocal total_pax_records
            block_len = _reserve_header(self.size)
            orig_raw = tarfile_obj.fileobj
            orig_io = cast(IO[bytes], orig_raw)
            buf = _read_exact_stream(orig_io, block_len, budget.deadline)
            if len(buf) < block_len:
                raise GuardrailError(
                    f"Blocked invalid/corrupt tar archive (truncated PAX header): {label}",
                    error_code="CORRUPT_ZIP",
                )
            total_pax_records += _count_pax_records(
                buf,
                label,
                budget.deadline,
                total_used=total_pax_records,
            )
            tarfile_obj.fileobj = cast(IO[bytes], _PrependStream(buf, orig_io))
            try:
                return super()._proc_pax(tarfile_obj)  # type: ignore[misc]
            except (ValueError, OverflowError, TypeError, IndexError) as exc:
                raise GuardrailError(
                    f"Blocked invalid/corrupt tar archive (malformed PAX header): {label}",
                    error_code="CORRUPT_ZIP",
                ) from exc
            finally:
                tarfile_obj.fileobj = orig_raw

    return _BoundedTarInfo

def _merge_hits(target: list[str], incoming: list[str]) -> None:
    for item in incoming:
        if item not in target:
            target.append(item)

def _scan_embedded_container_range(
    fh: IO[bytes],
    range_start: int,
    range_len: int,
    rel_disp: str,
    hits: list[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> bool:
    """Spool [range_start, range_start + range_len) and recursively scan if it is a ZIP/GZIP/TAR container."""
    if range_len < 12:
        return False
    spool = _spool_file_range(
        fh,
        range_start,
        range_len,
        rel_disp,
        max_single_bytes=max_single_bytes,
        deadline=budget.deadline,
    )
    try:
        head = spool.read(512)
        spool.seek(0)
        if is_zip_like_fileobj(spool, deadline=budget.deadline):
            if depth >= MAX_CONTAINER_DEPTH:
                raise GuardrailError(
                    f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                    error_code="DISGUISED_ARCHIVE",
                )
            spool.seek(0)
            _merge_hits(
                hits,
                _scan_office_zip_fileobj(
                    spool,
                    rel_disp,
                    depth=depth + 1,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                ),
            )
            return True
        if head.startswith(GZIP_MAGIC) and _range_has_valid_gzip(spool, 0, None):
            if depth >= MAX_CONTAINER_DEPTH:
                raise GuardrailError(
                    f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                    error_code="DISGUISED_ARCHIVE",
                )
            spool.seek(0)
            _merge_hits(
                hits,
                _scan_tar_or_gzip_fileobj(
                    spool,
                    rel_disp,
                    is_tar=False,
                    depth=depth + 1,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                ),
            )
            return True
        if has_tar_magic(head):
            if depth >= MAX_CONTAINER_DEPTH:
                raise GuardrailError(
                    f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                    error_code="DISGUISED_ARCHIVE",
                )
            spool.seek(0)
            _merge_hits(
                hits,
                _scan_tar_or_gzip_fileobj(
                    spool,
                    rel_disp,
                    is_tar=True,
                    compression="none",
                    depth=depth + 1,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                ),
            )
            return True
        return False
    finally:
        spool.close()

def _probe_embedded_gzip_range(
    fh: IO[bytes],
    gz_abs: int,
    range_end: int,
    rel_disp: str,
    hits: list[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> bool:
    """Stream-decompress a single RFC 1952 gzip member from gz_abs using zlib, ignoring trailing bytes."""
    gz_len = range_end - gz_abs
    if gz_len < 18:
        return False

    out_spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)
    written = 0

    def _emit_piece(piece: bytes) -> None:
        nonlocal written
        if not piece:
            return
        written += len(piece)
        if written > max_single_bytes:
            raise GuardrailError(
                f"Blocked oversized archive member ({rel_disp}): exceeded single-entry byte ceiling.",
                error_code="SIZE_CEILING_EXCEEDED",
            )
        budget.consume_bytes(len(piece), rel_disp)
        out_spool.write(piece)

    try:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        remaining = gz_len
        offset = gz_abs
        first_probe = True
        while remaining > 0 and not decomp.eof:
            check_deadline(budget.deadline)
            read_size = 4096 if first_probe else STREAM_CHUNK
            to_read = min(read_size, remaining)
            fh.seek(offset)
            chunk = fh.read(to_read)
            if not chunk:
                break
            offset += len(chunk)
            remaining -= len(chunk)
            try:
                piece = decomp.decompress(chunk, STREAM_CHUNK)
            except zlib.error:
                return False
            first_probe = False
            _emit_piece(piece)
            while decomp.unconsumed_tail and not decomp.eof:
                check_deadline(budget.deadline)
                try:
                    piece = decomp.decompress(decomp.unconsumed_tail, STREAM_CHUNK)
                except zlib.error:
                    return False
                _emit_piece(piece)
        if not decomp.eof:
            return False
        try:
            tail_piece = decomp.flush()
        except zlib.error:
            return False
        _emit_piece(tail_piece)
        if written == 0:
            return False
        if depth >= MAX_CONTAINER_DEPTH:
            raise GuardrailError(
                f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                error_code="DISGUISED_ARCHIVE",
            )
        budget.consume_entry(rel_disp)
        out_spool.seek(0)
        _inspect_spooled_stream(
            out_spool,
            rel_disp,
            rel_disp,
            hits,
            depth=depth + 1,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )
        return True
    finally:
        out_spool.close()

def _merge_spans(spans: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    if not spans:
        return [], []
    ordered = sorted(spans)
    merged: list[tuple[int, int]] = [ordered[0]]
    for lo, hi in ordered[1:]:
        prev_lo, prev_hi = merged[-1]
        if lo <= prev_hi:
            if hi > prev_hi:
                merged[-1] = (prev_lo, hi)
        else:
            merged.append((lo, hi))
    return [lo for lo, _ in merged], [hi for _, hi in merged]

def _pos_in_spans(pos: int, starts: list[int], ends: list[int]) -> bool:
    if not starts:
        return False
    idx = bisect.bisect_right(starts, pos) - 1
    return idx >= 0 and pos < ends[idx]

def _collect_gz_candidates(
    buf: bytes,
    buf_base: int,
    range_start: int,
    seen: set[int],
    out: list[int],
    *,
    label: str = "metadata",
) -> None:
    s_idx = 0
    while True:
        pos = buf.find(b"\x1f\x8b\x08", s_idx)
        if pos == -1:
            break
        if pos + 4 <= len(buf) and (buf[pos + 3] & 0xE0) == 0:
            gz_abs = buf_base + pos
            if gz_abs > range_start and gz_abs not in seen:
                seen.add(gz_abs)
                out.append(gz_abs)
                if len(out) > MAX_EMBEDDED_GZ_PROBES:
                    raise GuardrailError(
                        f"Blocked container metadata ({label}): embedded gzip candidate count exceeded limit ({MAX_EMBEDDED_GZ_PROBES}).",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )
        s_idx = pos + 1

def _scan_stream_range(
    fh: IO[bytes],
    start: int,
    length: int,
    rel_disp: str,
    hits: list[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> None:
    """Stream-scan a bounded byte range in CHUNK_BYTES windows with bounded nested container recursion."""
    if length <= 0:
        return
    if length > max_single_bytes:
        raise GuardrailError(
            f"Blocked oversized archive metadata ({rel_disp}): exceeded single-entry byte ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    range_end = start + length
    remaining = length
    offset = start
    tail = b""
    has_zip_sig = False
    seen_gz: set[int] = set()
    gz_candidates: list[int] = []
    while remaining > 0:
        check_deadline(budget.deadline)
        to_read = min(CHUNK_BYTES, remaining)
        fh.seek(offset)
        chunk = fh.read(to_read)
        if not chunk:
            break
        buf_base = offset - len(tail)
        offset += len(chunk)
        remaining -= len(chunk)
        budget.consume_bytes(len(chunk), rel_disp)
        buf = tail + chunk
        if contains_unsupported_archive_magic(buf):
            raise GuardrailError(
                f"[UNSUPPORTED_ARCHIVE] Blocked unsupported archive inside container metadata: {rel_disp}",
                error_code="UNSUPPORTED_ARCHIVE",
            )
        if not has_zip_sig and (b"PK\x03\x04" in buf or b"PK\x05\x06" in buf or b"PK\x06\x07" in buf):
            has_zip_sig = True
        _collect_gz_candidates(buf, buf_base, start, seen_gz, gz_candidates, label=rel_disp)
        scan_binary_runs(buf, hits, include_ascii=True, deadline=budget.deadline)
        scan_text_for_hits(buf.decode("utf-8", errors="ignore"), hits, deadline=budget.deadline)
        tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf

    if length < 12:
        return

    # 1. Whole-range container starting at offset 0 (gzip / tar / ZIP).
    head0 = _read_at(fh, start, min(512, length))
    if (
        head0.startswith(ZIP_MAGICS)
        or (head0.startswith(GZIP_MAGIC) and _range_has_valid_gzip(fh, start, length))
        or has_tar_magic(head0)
    ):
        if _scan_embedded_container_range(
            fh,
            start,
            length,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        ):
            return

    # 2. Zero-copy APPNOTE 4.4.14 (<HI) or standard (<HH) TLV framing scan.
    scanned_spans: list[tuple[int, int]] = []
    tlvs = _try_parse_stream_tlvs(fh, start, length, max_entries=budget.max_entries, deadline=budget.deadline)
    if tlvs is not None:
        for pay_start, pay_len in tlvs:
            if pay_len < 12:
                continue
            pay_head = _read_at(fh, pay_start, min(512, pay_len))
            may_be_container = (
                pay_head.startswith(ZIP_MAGICS)
                or (pay_head.startswith(GZIP_MAGIC) and _range_has_valid_gzip(fh, pay_start, pay_len))
                or has_tar_magic(pay_head)
                or (
                    has_zip_sig
                    and _range_contains_any(
                        fh, pay_start, pay_len, (b"PK\x03\x04", b"PK\x05\x06", b"PK\x06\x07"), deadline=budget.deadline
                    )
                )
            )
            if may_be_container and _scan_embedded_container_range(
                fh,
                pay_start,
                pay_len,
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            ):
                scanned_spans.append((pay_start, pay_start + pay_len))
    elif has_zip_sig:
        # 3. Non-TLV range carrying ZIP signatures: fail-closed via full container check.
        if _scan_embedded_container_range(
            fh,
            start,
            length,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        ):
            return

    # 4. Probe non-zero-offset gzip candidates not already covered by a scanned container span.
    span_starts, span_ends = _merge_spans(scanned_spans)
    for gz_abs in gz_candidates:
        check_deadline(budget.deadline)
        if _pos_in_spans(gz_abs, span_starts, span_ends):
            continue
        _probe_embedded_gzip_range(
            fh,
            gz_abs,
            range_end,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )

class _BudgetedStream:
    """Read-through wrapper charging every decompressed byte against ScanBudget and deadline."""

    def __init__(
        self,
        raw: IO[bytes] | gzip.GzipFile | bz2.BZ2File | _BoundedXZStream,
        label: str,
        budget: ScanBudget,
        *,
        max_read_bytes: int | None = None,
    ) -> None:
        self._raw = raw
        self._label = label
        self._budget = budget
        self._max_read_bytes = max_read_bytes

    def read(self, size: int = -1) -> bytes:
        check_deadline(self._budget.deadline)
        if size == 0:
            return b""
        if size is None or size < 0 or size > STREAM_CHUNK:
            buf = bytearray()
            remaining = None if (size is None or size < 0) else size
            while remaining is None or remaining > 0:
                check_deadline(self._budget.deadline)
                rem_budget = self._budget.remaining
                to_read = STREAM_CHUNK if remaining is None else min(STREAM_CHUNK, remaining)
                to_read = min(to_read, rem_budget + 1)
                chunk = self._raw.read(to_read)
                if not chunk:
                    break
                if self._max_read_bytes is not None and len(buf) + len(chunk) > self._max_read_bytes:
                    raise GuardrailError(
                        f"Blocked oversized archive stream read ({self._label}): exceeded single-read ceiling.",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )
                self._budget.consume_bytes(len(chunk), self._label)
                buf.extend(chunk)
                if remaining is not None:
                    remaining -= len(chunk)
            return bytes(buf)
        to_read = min(size, self._budget.remaining + 1)
        chunk = self._raw.read(to_read)
        if chunk:
            if self._max_read_bytes is not None and len(chunk) > self._max_read_bytes:
                raise GuardrailError(
                    f"Blocked oversized archive stream read ({self._label}): exceeded single-read ceiling.",
                    error_code="SIZE_CEILING_EXCEEDED",
                )
            self._budget.consume_bytes(len(chunk), self._label)
        return chunk


class _ZipReadErrorStream:
    """Wrap a ZipExtFile so read() OSError maps cleanly to CORRUPT_ZIP without wrapping sink writes."""

    def __init__(self, raw: IO[bytes], label: str) -> None:
        self._raw = raw
        self._label = label

    def read(self, size: int = -1) -> bytes:
        try:
            return self._raw.read(size)
        except OSError as exc:
            raise GuardrailError(
                f"Blocked corrupt ZIP/office container member stream: {self._label}",
                error_code="CORRUPT_ZIP",
            ) from exc


def _spool_member_stream(
    src: IO[bytes] | gzip.GzipFile | bz2.BZ2File | _BoundedXZStream | _ZipReadErrorStream,
    label: str,
    *,
    max_single_bytes: int,
    budget: ScanBudget,
    charge_budget: bool = True,
) -> tempfile.SpooledTemporaryFile[bytes]:
    spool: tempfile.SpooledTemporaryFile[bytes] = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)
    written = 0
    try:
        while True:
            check_deadline(budget.deadline)
            buf = src.read(STREAM_CHUNK)
            if not buf:
                break
            written += len(buf)
            if written > max_single_bytes:
                raise GuardrailError(
                    f"Blocked oversized archive member ({label}): exceeded single-entry byte ceiling.",
                    error_code="SIZE_CEILING_EXCEEDED",
                )
            if charge_budget:
                budget.consume_bytes(len(buf), label)
            spool.write(buf)
        spool.seek(0)
        return spool
    except Exception:
        spool.close()
        raise

def _inspect_spooled_stream(
    spool: IO[bytes],
    member_name: str,
    rel_disp: str,
    hits: list[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> None:
    """Inspect an already-spooled, budgeted stream for unsupported magics, secrets, and nested containers."""
    if _fileobj_has_unsupported_archive(spool, deadline=budget.deadline):
        raise GuardrailError(
            f"[UNSUPPORTED_ARCHIVE] Blocked unsupported archive inside container: {rel_disp}",
            error_code="UNSUPPORTED_ARCHIVE",
        )
    spool.seek(0)
    head = spool.read(512)
    if is_zstd_archive(head) or is_zstd_suffix(member_name):
        raise GuardrailError(
            f"[UNSUPPORTED_ARCHIVE] Blocked unsupported zstd archive inside container: {rel_disp}",
            error_code="UNSUPPORTED_ARCHIVE",
        )
    if is_zip_like_fileobj(spool, deadline=budget.deadline):
        if depth >= MAX_CONTAINER_DEPTH:
            raise GuardrailError(
                f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                error_code="DISGUISED_ARCHIVE",
            )
        spool.seek(0)
        nested_hits = _scan_office_zip_fileobj(
            spool,
            rel_disp,
            depth=depth + 1,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )
        _merge_hits(hits, nested_hits)
        return

    # Always run direct content scan first so fake-magic plaintext reports SUSPECTED_SECRET.
    direct_hits: list[str] = []
    scan_fileobj_for_secrets(spool, direct_hits, deadline=budget.deadline)
    _merge_hits(hits, direct_hits)

    low_member = member_name.lower()
    tar_like = is_tar_suffix(member_name) or has_tar_magic(head)
    gz_like = head.startswith(GZIP_MAGIC) and (_range_has_valid_gzip(spool, 0, None) or low_member.endswith(".gz"))
    bz2_like = is_bzip2_archive(head) or low_member.endswith(".bz2")
    xz_like = is_xz_archive(head) or low_member.endswith(".xz")
    if tar_like or gz_like or bz2_like or xz_like:
        if depth >= MAX_CONTAINER_DEPTH:
            raise GuardrailError(
                f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
                error_code="DISGUISED_ARCHIVE",
            )
        comp = "none"
        if gz_like:
            comp = "gz"
        elif bz2_like:
            comp = "bz2"
        elif xz_like:
            comp = "xz"
        spool.seek(0)
        try:
            nested_hits = _scan_tar_or_gzip_fileobj(
                spool,
                rel_disp,
                is_tar=tar_like,
                compression=comp,
                depth=depth + 1,
                max_single_bytes=max_single_bytes,
                budget=budget,
            )
            _merge_hits(hits, nested_hits)
        except GuardrailError as exc:
            if exc.error_code == "CORRUPT_ZIP" and direct_hits:
                return
            raise

def _inspect_member_stream(
    src: IO[bytes] | gzip.GzipFile | bz2.BZ2File | _BoundedXZStream | _ZipReadErrorStream,
    member_name: str,
    rel_disp: str,
    hits: list[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
    charge_budget: bool = True,
) -> None:
    spool = _spool_member_stream(
        src,
        rel_disp,
        max_single_bytes=max_single_bytes,
        budget=budget,
        charge_budget=charge_budget,
    )
    try:
        _inspect_spooled_stream(
            spool,
            member_name,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )
    finally:
        spool.close()

def _scan_metadata_bytes(
    raw: bytes,
    rel_disp: str,
    hits: list[str],
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
    check_containers: bool = True,
    charge_budget: bool = True,
) -> bool:
    """Scan ZIP metadata bytes with full text/binary/unsupported-archive rules and optional container recursion.

    Returns True if ``raw`` was recognized and recursively scanned as an embedded ZIP container.
    """
    if not raw:
        return False
    if len(raw) > max_single_bytes:
        raise GuardrailError(
            f"Blocked oversized archive metadata ({rel_disp}): exceeded single-entry byte ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    if charge_budget:
        budget.consume_bytes(len(raw), rel_disp)
    if contains_unsupported_archive_magic(raw):
        raise GuardrailError(
            f"[UNSUPPORTED_ARCHIVE] Blocked unsupported archive inside container metadata: {rel_disp}",
            error_code="UNSUPPORTED_ARCHIVE",
        )
    scan_binary_runs(raw, hits, include_ascii=True, deadline=budget.deadline)
    scan_text_for_hits(raw.decode("utf-8", errors="ignore"), hits, deadline=budget.deadline)
    if check_containers and len(raw) >= 12:
        bio = io.BytesIO(raw)
        if (
            raw.startswith(ZIP_MAGICS)
            or (raw.startswith(GZIP_MAGIC) and _range_has_valid_gzip(bio, 0, len(raw)))
            or has_tar_magic(raw)
        ):
            if _scan_embedded_container_range(
                bio,
                0,
                len(raw),
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            ):
                return raw.startswith(ZIP_MAGICS)
        scanned_spans: list[tuple[int, int]] = []
        has_zip_sig = b"PK\x03\x04" in raw or b"PK\x05\x06" in raw or b"PK\x06\x07" in raw
        tlvs = _try_parse_stream_tlvs(bio, 0, len(raw), max_entries=budget.max_entries, deadline=budget.deadline)
        if tlvs is not None:
            for pay_start, pay_len in tlvs:
                if pay_len < 12:
                    continue
                pay_slice = raw[pay_start : pay_start + pay_len]
                may_be_container = (
                    pay_slice.startswith(ZIP_MAGICS)
                    or (pay_slice.startswith(GZIP_MAGIC) and _range_has_valid_gzip(bio, pay_start, pay_len))
                    or has_tar_magic(pay_slice)
                    or b"PK\x03\x04" in pay_slice
                    or b"PK\x05\x06" in pay_slice
                    or b"PK\x06\x07" in pay_slice
                )
                if may_be_container and _scan_embedded_container_range(
                    bio,
                    pay_start,
                    pay_len,
                    rel_disp,
                    hits,
                    depth=depth,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                ):
                    scanned_spans.append((pay_start, pay_start + pay_len))
        elif has_zip_sig:
            if _scan_embedded_container_range(
                bio,
                0,
                len(raw),
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            ):
                return True
        gz_candidates: list[int] = []
        _collect_gz_candidates(raw, 0, 0, set(), gz_candidates, label=rel_disp)
        span_starts, span_ends = _merge_spans(scanned_spans)
        for gz_abs in gz_candidates:
            check_deadline(budget.deadline)
            if _pos_in_spans(gz_abs, span_starts, span_ends):
                continue
            _probe_embedded_gzip_range(
                bio,
                gz_abs,
                len(raw),
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            )
    return False

def _scan_office_zip_fileobj(
    fh: IO[bytes],
    rel_disp: str,
    *,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
) -> list[str]:
    if depth > MAX_CONTAINER_DEPTH:
        raise GuardrailError(
            f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
            error_code="DISGUISED_ARCHIVE",
        )
    hits: list[str] = []

    def _on_metadata(blob: bytes) -> None:
        _scan_metadata_bytes(
            blob,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )

    def _on_extra(raw_extra: bytes, tlvs: list[tuple[int, bytes]]) -> None:
        found_zip_tlv = False
        payload_bytes = 0
        for _hdr_id, payload in tlvs:
            if not payload:
                continue
            payload_bytes += len(payload)
            if _scan_metadata_bytes(
                payload,
                rel_disp,
                hits,
                depth=depth,
                max_single_bytes=max_single_bytes,
                budget=budget,
            ):
                found_zip_tlv = True
        header_bytes = len(raw_extra) - payload_bytes
        if header_bytes > 0:
            budget.consume_bytes(header_bytes, rel_disp)
        # Skip redundant container check on the TLV wrapper when a TLV payload already passed ZIP recursion;
        # raw cross-TLV magic/secret/binary scans always execute without double-charging payload bytes.
        _scan_metadata_bytes(
            raw_extra,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
            check_containers=not found_zip_tlv,
            charge_budget=False,
        )

    def _on_metadata_stream(stream_fh: IO[bytes], start: int, length: int) -> None:
        _scan_stream_range(
            stream_fh,
            start,
            length,
            rel_disp,
            hits,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=budget,
        )

    expected_entries = _preflight_zip_fileobj(
        fh,
        budget.max_entries,
        rel_disp,
        allow_sfx=False,
        deadline=budget.deadline,
        budget=budget,
        max_single_bytes=max_single_bytes,
        on_metadata=_on_metadata,
        on_extra=_on_extra,
        on_metadata_stream=_on_metadata_stream,
    )
    try:
        with zipfile.ZipFile(fh, "r") as zf:
            infos = zf.infolist()
            if len(infos) != expected_entries:
                raise GuardrailError(
                    f"Blocked invalid/corrupt zip archive ({rel_disp}): zipfile entry count mismatch ({len(infos)} != {expected_entries}).",
                    error_code="CORRUPT_ZIP",
                )
            for info in infos:
                check_deadline(budget.deadline)
                budget.consume_entry(rel_disp)
                member_name = decode_zip_name(info)
                if (info.flag_bits & 0x1) or info.compress_type == 99:
                    raise GuardrailError(
                        f"Blocked encrypted container: {rel_disp}",
                        error_code="ENCRYPTED_ZIP",
                    )
                if info.is_dir():
                    if info.file_size != 0 or info.compress_size != 0:
                        raise GuardrailError(
                            f"Blocked corrupt ZIP/office container (directory entry has data): {rel_disp}",
                            error_code="CORRUPT_ZIP",
                        )
                    continue
                if info.file_size > max_single_bytes:
                    raise GuardrailError(
                        f"Blocked oversized member inside container: {rel_disp}",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )
                if any(srx.search(PurePosixPath(member_name).name) for srx in SENSITIVE_REGEXES) or any(
                    srx.search(member_name) for srx in SENSITIVE_PATH_REGEXES
                ):
                    if "SENSITIVE_EMBEDDED_NAME" not in hits:
                        hits.append("SENSITIVE_EMBEDDED_NAME")
                try:
                    try:
                        raw_src = zf.open(info, "r")
                    except OSError as exc:
                        raise GuardrailError(
                            f"Blocked corrupt ZIP/office container member stream: {rel_disp}",
                            error_code="CORRUPT_ZIP",
                        ) from exc
                    with raw_src as src:
                        _inspect_member_stream(
                            _ZipReadErrorStream(src, rel_disp),
                            member_name,
                            rel_disp,
                            hits,
                            depth=depth,
                            max_single_bytes=max_single_bytes,
                            budget=budget,
                        )
                except NotImplementedError as exc:
                    if (info.flag_bits & 0x1) or info.compress_type == 99:
                        raise GuardrailError(
                            f"Blocked encrypted container: {rel_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise GuardrailError(
                        f"Blocked unsupported compression inside container: {rel_disp}",
                        error_code="CORRUPT_ZIP",
                    ) from exc
                except RuntimeError as exc:
                    if "encrypted" in str(exc).lower() or "password" in str(exc).lower():
                        raise GuardrailError(
                            f"Blocked encrypted container: {rel_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise
    except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError) as exc:
        raise GuardrailError(
            f"Blocked corrupt ZIP/office container: {rel_disp}",
            error_code="CORRUPT_ZIP",
        ) from exc
    return hits

def scan_office_zip_readonly(
    zip_path: Path,
    rel_disp: str,
    *,
    max_zip_entries: int,
    max_single_bytes: int,
    max_unzip_total: int,
    deadline: float | None,
    depth: int = 1,
    budget: ScanBudget | None = None,
) -> list[str]:
    active_budget = budget or ScanBudget(
        max_bytes=max_unzip_total, max_entries=max_zip_entries, deadline=deadline
    )
    with open(zip_path, "rb") as fh:
        return _scan_office_zip_fileobj(
            fh,
            rel_disp,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=active_budget,
        )

def _open_decompressed_stream(
    fh: IO[bytes],
    compression: str | None,
    *,
    label: str = "",
) -> contextlib.AbstractContextManager[IO[bytes] | gzip.GzipFile | bz2.BZ2File | _BoundedXZStream]:
    if compression == "gz":
        return gzip.GzipFile(fileobj=fh, mode="rb")
    if compression == "bz2":
        return bz2.BZ2File(fh, mode="rb")
    if compression == "xz":
        return _BoundedXZStream(fh, label=label, memlimit=MAX_LZMA_MEMLIMIT)
    return contextlib.nullcontext(fh)


def _scan_gzip_header_metadata(
    fh: IO[bytes],
    rel_disp: str,
    hits: list[str],
    *,
    budget: ScanBudget,
    max_header_bytes: int = MAX_GZIP_HEADER_BYTES,
) -> None:
    """Scan RFC 1952 FEXTRA/FNAME/FCOMMENT fields within max_header_bytes before decompressing."""
    start_pos = fh.tell()
    consumed = 0
    fields: list[bytes] = []
    try:
        fh.seek(0)
        fixed = fh.read(10)
        if len(fixed) < 10 or fixed[0] != 0x1F or fixed[1] != 0x8B or fixed[2] != 8:
            return
        flg = fixed[3]
        if (flg & 0xE0) != 0 or not (flg & (0x04 | 0x08 | 0x10)):
            return
        consumed = 10
        if flg & 0x04:  # FEXTRA
            xlen_raw = fh.read(2)
            if len(xlen_raw) < 2:
                return
            consumed += 2
            xlen = int.from_bytes(xlen_raw, "little")
            if consumed + xlen > max_header_bytes:
                raise GuardrailError(
                    f"Blocked oversized gzip header ({rel_disp}): FEXTRA exceeded limit ({max_header_bytes} B).",
                    error_code="SIZE_CEILING_EXCEEDED",
                )
            extra = _read_exact_stream(fh, xlen, budget.deadline)
            consumed += len(extra)
            if extra:
                fields.append(extra)
        for flag_bit in (0x08, 0x10):  # FNAME, FCOMMENT
            if not (flg & flag_bit):
                continue
            buf = bytearray()
            found_nul = False
            while not found_nul:
                check_deadline(budget.deadline)
                if consumed >= max_header_bytes:
                    raise GuardrailError(
                        f"Blocked oversized gzip header ({rel_disp}): metadata field exceeded limit ({max_header_bytes} B).",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )
                cur_pos = fh.tell()
                chunk = fh.read(min(4096, max_header_bytes - consumed))
                if not chunk:
                    break
                nul_idx = chunk.find(b"\x00")
                if nul_idx != -1:
                    buf.extend(chunk[:nul_idx])
                    consumed += nul_idx + 1
                    fh.seek(cur_pos + nul_idx + 1)
                    found_nul = True
                else:
                    buf.extend(chunk)
                    consumed += len(chunk)
            if buf:
                fields.append(bytes(buf))
        for raw_field in fields:
            scan_binary_runs(raw_field, hits, include_ascii=True, deadline=budget.deadline)
            scan_text_for_hits(raw_field.decode("utf-8", errors="ignore"), hits, deadline=budget.deadline)
    finally:
        fh.seek(start_pos)


def _scan_tar_or_gzip_fileobj(
    fh: IO[bytes],
    rel_disp: str,
    *,
    is_tar: bool,
    depth: int,
    max_single_bytes: int,
    budget: ScanBudget,
    compression: str | None = None,
) -> list[str]:
    if depth > MAX_CONTAINER_DEPTH:
        raise GuardrailError(
            f"[DISGUISED_ARCHIVE] Container nesting depth exceeded limit ({MAX_CONTAINER_DEPTH}): {rel_disp}",
            error_code="DISGUISED_ARCHIVE",
        )
    fh.seek(0)
    head = fh.read(512)
    fh.seek(0)
    detected_comp: str | None = compression
    if detected_comp == "none":
        detected_comp = None
    elif detected_comp is None:
        low_rel = rel_disp.lower()
        if head.startswith(GZIP_MAGIC) and (_range_has_valid_gzip(fh, 0, None) or low_rel.endswith((".gz", ".tgz", ".tar.gz"))):
            detected_comp = "gz"
        elif is_bzip2_archive(head) or low_rel.endswith((".bz2", ".tbz2", ".tar.bz2")):
            detected_comp = "bz2"
        elif is_xz_archive(head) or low_rel.endswith((".xz", ".txz", ".tar.xz")):
            detected_comp = "xz"

    hits: list[str] = []
    if detected_comp == "gz":
        _scan_gzip_header_metadata(fh, rel_disp, hits, budget=budget)
        fh.seek(0)
    if is_tar:
        try:
            with _open_decompressed_stream(fh, detected_comp, label=rel_disp) as raw_stream:
                budgeted = _BudgetedStream(
                    raw_stream,
                    rel_disp,
                    budget,
                    max_read_bytes=max(max_single_bytes, MAX_TAR_METADATA_BYTES, 4096),
                )
                bounded_tarinfo = _make_bounded_tarinfo_cls(rel_disp, budget)
                # Sequential streaming mode ensures oversized PAX/GNU headers consume ScanBudget immediately.
                with tarfile.open(fileobj=cast(IO[bytes], budgeted), mode="r|", tarinfo=bounded_tarinfo) as tf:
                    for member in tf:
                        check_deadline(budget.deadline)
                        budget.consume_entry(rel_disp)
                        if member.name:
                            scan_text_for_hits(member.name, hits, deadline=budget.deadline)
                        if member.linkname:
                            scan_text_for_hits(member.linkname, hits, deadline=budget.deadline)
                        for pk, pv in member.pax_headers.items():
                            scan_text_for_hits(f"{pk}={pv}", hits, deadline=budget.deadline)
                        mname = member.name.replace("\\", "/")
                        if "\x00" in mname or mname.startswith("/") or re.match(r"^[A-Za-z]:", mname) or ".." in PurePosixPath(mname).parts:
                            raise GuardrailError(
                                f"Blocked unsafe tar member path in {rel_disp}",
                                error_code="PROTECTED_PATH_BLOCKED",
                            )
                        if member.issym() or member.islnk() or member.isdev():
                            raise GuardrailError(
                                f"Blocked symlink/device member inside tar archive: {rel_disp}",
                                error_code="PROTECTED_PATH_BLOCKED",
                            )
                        mparts = PurePosixPath(mname).parts
                        if has_permanent_protected_part(mparts):
                            raise GuardrailError(
                                f"Blocked protected path inside tar archive: {rel_disp}",
                                error_code="PROTECTED_PATH_BLOCKED",
                            )
                        if not member.isfile():
                            if member.size != 0:
                                raise GuardrailError(
                                    f"Blocked non-regular tar member with non-zero payload in {rel_disp}",
                                    error_code="CORRUPT_ZIP",
                                )
                            continue
                        if any(srx.search(PurePosixPath(mname).name) for srx in SENSITIVE_REGEXES) or any(
                            srx.search(mname) for srx in SENSITIVE_PATH_REGEXES
                        ):
                            if "SENSITIVE_EMBEDDED_NAME" not in hits:
                                hits.append("SENSITIVE_EMBEDDED_NAME")
                        if member.size > max_single_bytes:
                            raise GuardrailError(
                                f"Blocked oversized tar member in {rel_disp}",
                                error_code="SIZE_CEILING_EXCEEDED",
                            )
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            with extracted:
                                _inspect_member_stream(
                                    extracted,
                                    mname,
                                    rel_disp,
                                    hits,
                                    depth=depth,
                                    max_single_bytes=max_single_bytes,
                                    budget=budget,
                                    charge_budget=False,
                                )
                    for pk, pv in tf.pax_headers.items():
                        scan_text_for_hits(f"{pk}={pv}", hits, deadline=budget.deadline)
        except (tarfile.TarError, gzip.BadGzipFile, lzma.LZMAError, zlib.error, EOFError, OSError) as exc:
            raise GuardrailError(
                f"Blocked invalid/corrupt tar archive: {rel_disp}",
                error_code="CORRUPT_ZIP",
            ) from exc
    else:
        comp_kind = detected_comp or "gz"
        suffix_map = {"gz": ".gz", "bz2": ".bz2", "xz": ".xz"}
        label_map = {"gz": "gzip", "bz2": "bzip2", "xz": "xz"}
        suf = suffix_map.get(comp_kind, ".gz")
        inner_name = rel_disp[: -len(suf)] if rel_disp.lower().endswith(suf) else rel_disp
        try:
            with _open_decompressed_stream(fh, comp_kind, label=rel_disp) as comp_stream:
                budget.consume_entry(rel_disp)
                _inspect_member_stream(
                    comp_stream,
                    inner_name,
                    rel_disp,
                    hits,
                    depth=depth,
                    max_single_bytes=max_single_bytes,
                    budget=budget,
                )
        except (gzip.BadGzipFile, lzma.LZMAError, zlib.error, EOFError, OSError) as exc:
            raise GuardrailError(
                f"Blocked invalid/corrupt {label_map.get(comp_kind, 'compressed')} archive: {rel_disp}",
                error_code="CORRUPT_ZIP",
            ) from exc
    return hits

def scan_tar_or_gzip_readonly(
    fp: Path,
    rel_disp: str,
    *,
    is_tar: bool,
    max_zip_entries: int,
    max_single_bytes: int,
    max_unzip_total: int,
    deadline: float | None,
    depth: int = 1,
    budget: ScanBudget | None = None,
) -> list[str]:
    active_budget = budget or ScanBudget(
        max_bytes=max_unzip_total, max_entries=max_zip_entries, deadline=deadline
    )
    with open(fp, "rb") as fh:
        return _scan_tar_or_gzip_fileobj(
            fh,
            rel_disp,
            is_tar=is_tar,
            depth=depth,
            max_single_bytes=max_single_bytes,
            budget=active_budget,
        )
