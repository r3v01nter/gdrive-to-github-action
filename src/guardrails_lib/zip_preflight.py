"""ZIP/ZIP64 EOCD/CD/LFH/Data Descriptor/TLV preflight, SFX sniffing, and pre-budgeting."""

from __future__ import annotations

import os
import struct
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from .constants import (
    CHUNK_BYTES,
    MAGIC_CHUNK_OVERLAP,
    RAR_MAGICS,
    SEVENZ_MAGIC,
    TAR_SUFFIXES,
    ZIP_MAGICS,
    GuardrailError,
)
from .secrets import check_deadline


@dataclass
class ScanBudget:
    """Shared mutable budget across nested read-only container scans."""

    max_bytes: int
    max_entries: int
    deadline: float | None = None
    bytes_used: int = 0
    entries_used: int = 0

    @property
    def remaining(self) -> int:
        return max(0, self.max_bytes - self.bytes_used)

    def consume_entry(self, label: str) -> None:
        self.entries_used += 1
        if self.entries_used > self.max_entries:
            raise GuardrailError(
                f"Blocked container ({label}): total entry count exceeded MAX_ZIP_ENTRIES ({self.max_entries}).",
                error_code="ZIP_FILE_COUNT_EXCEEDED",
            )

    def consume_bytes(self, n: int, label: str) -> None:
        self.bytes_used += n
        if self.bytes_used > self.max_bytes:
            raise GuardrailError(
                f"Blocked container scan ({label}): total uncompressed bytes exceeded ceiling.",
                error_code="SIZE_CEILING_EXCEEDED",
            )

def contains_unsupported_archive_magic(buf: bytes) -> bool:
    return SEVENZ_MAGIC in buf or any(m in buf for m in RAR_MAGICS)

def _fileobj_has_unsupported_archive(fh: IO[bytes], *, deadline: float | None = None) -> bool:
    fh.seek(0)
    tail = b""
    while True:
        check_deadline(deadline)
        chunk = fh.read(CHUNK_BYTES)
        if not chunk:
            break
        buf = tail + chunk
        if contains_unsupported_archive_magic(buf):
            return True
        tail = buf[-MAGIC_CHUNK_OVERLAP:] if len(buf) > MAGIC_CHUNK_OVERLAP else buf
    return False

def has_embedded_unsupported_archive(fp: Path, *, deadline: float | None = None) -> bool:
    """Stream-search the entire file (with 16B overlap) for 7z/RAR signatures at any offset."""
    with open(fp, "rb") as fh:
        return _fileobj_has_unsupported_archive(fh, deadline=deadline)

def has_tar_magic(head: bytes) -> bool:
    return len(head) >= 263 and head[257:263] in (b"ustar\x00", b"ustar ")

def is_tar_suffix(name: str) -> bool:
    return name.lower().endswith(TAR_SUFFIXES)

def _stream_size(fh: IO[bytes]) -> int:
    pos = fh.tell()
    fh.seek(0, os.SEEK_END)
    size = fh.tell()
    fh.seek(pos)
    return size

_VALID_ZIP_METHODS = frozenset({0, 8, 9, 12, 14, 99})
_ZIP_SNIFF_OVERLAP = 64

def _read_at(fh: IO[bytes], offset: int, length: int) -> bytes:
    if offset < 0 or length <= 0:
        return b""
    fh.seek(offset)
    return fh.read(length)

def _is_plausible_local_header(hdr: bytes) -> bool:
    if len(hdr) < 30 or hdr[:4] != b"PK\x03\x04":
        return False
    ver_needed = struct.unpack_from("<H", hdr, 4)[0]
    comp_method = struct.unpack_from("<H", hdr, 8)[0]
    fname_len = struct.unpack_from("<H", hdr, 26)[0]
    return ver_needed <= 63 and comp_method in _VALID_ZIP_METHODS and 0 < fname_len < 4096

def _is_plausible_cd_header(hdr: bytes) -> bool:
    if len(hdr) < 46 or hdr[:4] != b"PK\x01\x02":
        return False
    ver_needed = struct.unpack_from("<H", hdr, 6)[0]
    comp_method = struct.unpack_from("<H", hdr, 10)[0]
    fname_len = struct.unpack_from("<H", hdr, 28)[0]
    return ver_needed <= 63 and comp_method in _VALID_ZIP_METHODS and 0 < fname_len < 4096

def _stream_contains_any(fh: IO[bytes], end_offset: int, needles: tuple[bytes, ...], *, deadline: float | None = None) -> bool:
    if end_offset <= 0:
        return False
    fh.seek(0)
    remaining = end_offset
    tail = b""
    while remaining > 0:
        check_deadline(deadline)
        to_read = min(CHUNK_BYTES, remaining)
        chunk = fh.read(to_read)
        if not chunk:
            break
        remaining -= len(chunk)
        buf = tail + chunk
        for nd in needles:
            if nd in buf:
                return True
        tail = buf[-_ZIP_SNIFF_OVERLAP:] if len(buf) > _ZIP_SNIFF_OVERLAP else buf
    return False

def _parse_extra_tlv(extra: bytes, zip_disp: str) -> list[tuple[int, bytes]]:
    """Strictly parse ZIP Extra Field TLV records per PKWARE APPNOTE 4.5."""
    records: list[tuple[int, bytes]] = []
    idx = 0
    end = len(extra)
    while idx < end:
        if idx + 4 > end:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): truncated extra field TLV header.",
                error_code="CORRUPT_ZIP",
            )
        hdr_id, data_size = struct.unpack_from("<HH", extra, idx)
        idx += 4
        if idx + data_size > end:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): extra field TLV payload overflows bounds.",
                error_code="CORRUPT_ZIP",
            )
        records.append((hdr_id, extra[idx : idx + data_size]))
        idx += data_size
    return records

def _parse_zip64_extra(
    extra: bytes,
    uncomp_size32: int,
    comp_size32: int,
    local_off32: int | None = None,
) -> tuple[int | None, int | None, int | None, bool]:
    """Parse ZIP64 extra field 0x0001 per PKWARE APPNOTE 4.5.3.

    Returns ``(uncomp_size, comp_size, local_off, found_zip64_or_err)``.
    Malformed/truncated extra fields return ``(None, None, None, True)``.
    """
    idx = 0
    end = len(extra)
    while idx + 4 <= end:
        hdr_id, data_size = struct.unpack_from("<HH", extra, idx)
        idx += 4
        if idx + data_size > end:
            return None, None, None, True
        if hdr_id == 0x0001:
            sub = idx
            sub_end = idx + data_size
            uncomp_val: int | None = uncomp_size32
            comp_val: int | None = comp_size32
            off_val: int | None = local_off32
            if uncomp_size32 == 0xFFFFFFFF:
                if sub + 8 > sub_end:
                    return None, None, None, True
                uncomp_val = struct.unpack_from("<Q", extra, sub)[0]
                sub += 8
            if comp_size32 == 0xFFFFFFFF:
                if sub + 8 > sub_end:
                    return None, None, None, True
                comp_val = struct.unpack_from("<Q", extra, sub)[0]
                sub += 8
            if local_off32 == 0xFFFFFFFF:
                if sub + 8 > sub_end:
                    return None, None, None, True
                off_val = struct.unpack_from("<Q", extra, sub)[0]
            return uncomp_val, comp_val, off_val, True
        idx += data_size
    return uncomp_size32, comp_size32, local_off32, False

def is_zip_like_fileobj(fh: IO[bytes], *, deadline: float | None = None) -> bool:
    """Detect ZIP structure across the entire file (header magic, is_zipfile, EOCD/CD, or header pair)."""
    try:
        fh.seek(0)
        if fh.read(4).startswith(ZIP_MAGICS):
            return True
        check_deadline(deadline)
        try:
            fh.seek(0)
            if zipfile.is_zipfile(fh):
                return True
        except Exception:
            pass

        size = _stream_size(fh)
        if size < 22:
            return False

        has_local = False
        has_cd = False
        next_pos = 0
        tail = b""
        while next_pos < size:
            check_deadline(deadline)
            fh.seek(next_pos)
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            buf_base = next_pos - len(tail)
            buf = tail + chunk
            next_pos += len(chunk)

            # Check every EOCD candidate at any offset (handles >64 KiB trailing padding).
            s_idx = 0
            eocd_iters = 0
            while True:
                eocd_iters += 1
                if eocd_iters % 256 == 0:
                    check_deadline(deadline)
                pos = buf.find(b"PK\x05\x06", s_idx)
                if pos == -1:
                    break
                eocd_abs = buf_base + pos
                if eocd_abs + 22 <= size:
                    if eocd_abs >= 20 and _read_at(fh, eocd_abs - 20, 4) == b"PK\x06\x07":
                        return True
                    rec = _read_at(fh, eocd_abs, 22)
                    if len(rec) == 22:
                        total_entries, cd_size, cd_offset = struct.unpack_from("<HII", rec, 10)
                        if total_entries > 0 and cd_size >= 46:
                            for cd_pos in (eocd_abs - cd_size, cd_offset):
                                if 0 <= cd_pos <= eocd_abs - 46:
                                    cd_hdr = _read_at(fh, cd_pos, 46)
                                    if len(cd_hdr) == 46 and cd_hdr[:4] == b"PK\x01\x02":
                                        fn, ex, cm = struct.unpack_from("<HHH", cd_hdr, 28)
                                        if 46 + fn + ex + cm <= cd_size:
                                            return True
                s_idx = pos + 1

            # Also detect corrupted/EOCD-less ZIPs containing both plausible local and CD headers.
            if not has_local:
                l_idx = 0
                lfh_iters = 0
                while True:
                    lfh_iters += 1
                    if lfh_iters % 256 == 0:
                        check_deadline(deadline)
                    pos = buf.find(b"PK\x03\x04", l_idx)
                    if pos == -1:
                        break
                    hdr = _read_at(fh, buf_base + pos, 30)
                    if _is_plausible_local_header(hdr):
                        has_local = True
                        break
                    l_idx = pos + 1

            if not has_cd:
                c_idx = 0
                cd_iters = 0
                while True:
                    cd_iters += 1
                    if cd_iters % 256 == 0:
                        check_deadline(deadline)
                    pos = buf.find(b"PK\x01\x02", c_idx)
                    if pos == -1:
                        break
                    hdr = _read_at(fh, buf_base + pos, 46)
                    if _is_plausible_cd_header(hdr):
                        has_cd = True
                        break
                    c_idx = pos + 1

            if has_local and has_cd:
                return True

            tail = buf[-_ZIP_SNIFF_OVERLAP:] if len(buf) > _ZIP_SNIFF_OVERLAP else buf
        return False
    finally:
        fh.seek(0)

def is_zip_like_file(fp: Path, *, deadline: float | None = None) -> bool:
    with open(fp, "rb") as fh:
        return is_zip_like_fileobj(fh, deadline=deadline)

def _check_metadata_budget(
    byte_len: int,
    zip_disp: str,
    *,
    max_single_bytes: int | None,
    budget: ScanBudget | None,
) -> None:
    if byte_len <= 0:
        return
    if max_single_bytes is not None and byte_len > max_single_bytes:
        raise GuardrailError(
            f"Blocked oversized archive metadata ({zip_disp}): exceeded single-entry byte ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    if budget is not None and budget.bytes_used + byte_len > budget.max_bytes:
        raise GuardrailError(
            f"Blocked container scan ({zip_disp}): total uncompressed bytes exceeded ceiling.",
            error_code="SIZE_CEILING_EXCEEDED",
        )

def _preflight_zip_fileobj(
    fh: IO[bytes],
    max_zip_entries: int,
    zip_disp: str,
    *,
    allow_sfx: bool = True,
    deadline: float | None = None,
    budget: ScanBudget | None = None,
    max_single_bytes: int | None = None,
    on_metadata: Callable[[bytes], None] | None = None,
    on_extra: Callable[[bytes, list[tuple[int, bytes]]], None] | None = None,
    on_metadata_stream: Callable[[IO[bytes], int, int], None] | None = None,
) -> int:
    """Strictly validate EOCD uniqueness, ZIP64 consistency, prefix cleanliness, LFH<->CD parity, and tight span coverage.

    When metadata callbacks are supplied, each metadata record is budget-checked
    before allocation and scanned immediately without accumulating duplicate copies.
    Returns the verified ``expected_entries`` count before ``zipfile.ZipFile`` is invoked.
    """
    size = _stream_size(fh)
    if size < 22:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): file smaller than EOCD record.",
            error_code="CORRUPT_ZIP",
        )

    tail_len = min(size, 65536 + 22)
    tail_start = size - tail_len
    fh.seek(tail_start)
    tail = fh.read(tail_len)

    valid_candidates = []
    search_start = 0
    while True:
        pos = tail.find(b"PK\x05\x06", search_start)
        if pos == -1:
            break
        if pos + 22 <= len(tail):
            eocd_abs = tail_start + pos
            disk_num, cd_disk, disk_entries, total_entries, cd_size, cd_offset, comment_len = struct.unpack_from(
                "<HHHHIIH", tail, pos + 4
            )
            if eocd_abs + 22 + comment_len == size:
                valid_candidates.append(
                    (pos, eocd_abs, disk_num, cd_disk, disk_entries, total_entries, cd_size, cd_offset, comment_len)
                )
        search_start = pos + 1

    if len(valid_candidates) == 0:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): missing or invalid EOCD record.",
            error_code="CORRUPT_ZIP",
        )
    if len(valid_candidates) > 1:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): ambiguous multiple valid EOCD records.",
            error_code="CORRUPT_ZIP",
        )

    pos, eocd_abs, disk_num, cd_disk, disk_entries, total_entries, cd_size, cd_offset, _comment_len = valid_candidates[0]
    eocd_comment = tail[pos + 22 :]
    if b"PK\x05\x06" in eocd_comment:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): embedded EOCD signature in ZIP comment.",
            error_code="CORRUPT_ZIP",
        )
    if on_metadata is not None and eocd_comment:
        _check_metadata_budget(len(eocd_comment), zip_disp, max_single_bytes=max_single_bytes, budget=budget)
        on_metadata(eocd_comment)

    needs_zip64 = (
        disk_num == 0xFFFF
        or cd_disk == 0xFFFF
        or disk_entries == 0xFFFF
        or total_entries == 0xFFFF
        or cd_size == 0xFFFFFFFF
        or cd_offset == 0xFFFFFFFF
    )
    has_loc = pos >= 20 and tail[pos - 20 : pos - 16] == b"PK\x06\x07"
    if needs_zip64 and not has_loc:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): ZIP64 sentinel without locator.",
            error_code="CORRUPT_ZIP",
        )
    if not needs_zip64 and (disk_num != 0 or cd_disk != 0 or disk_entries != total_entries):
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): multi-volume or mismatched disk entry counts.",
            error_code="CORRUPT_ZIP",
        )

    if has_loc:
        eocd64_loc_abs = eocd_abs - 20
        loc_disk, eocd64_off, total_disks = struct.unpack_from("<IQI", tail, pos - 16)
        if loc_disk != 0 or total_disks not in (0, 1):
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): multi-volume ZIP64 archive rejected.",
                error_code="CORRUPT_ZIP",
            )
        rec = b""
        eocd64_abs = -1
        z64_rec_size = 0
        for cand_abs in (eocd64_off, eocd64_loc_abs - 56):
            if 0 <= cand_abs <= eocd64_loc_abs - 56:
                probe = _read_at(fh, cand_abs, 56)
                if len(probe) == 56 and probe[:4] == b"PK\x06\x06":
                    rec_size = struct.unpack_from("<Q", probe, 4)[0]
                    if rec_size >= 44 and cand_abs + 12 + rec_size == eocd64_loc_abs:
                        rec = probe
                        eocd64_abs = cand_abs
                        z64_rec_size = rec_size
                        break
        if not rec:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): invalid ZIP64 EOCD record.",
                error_code="CORRUPT_ZIP",
            )
        z64_disk, z64_cd_disk = struct.unpack_from("<II", rec, 16)
        z64_disk_entries, z64_total_entries, z64_cd_size, z64_cd_offset = struct.unpack_from("<QQQQ", rec, 24)
        if z64_disk != 0 or z64_cd_disk != 0 or z64_disk_entries != z64_total_entries:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): inconsistent ZIP64 disk/entry fields.",
                error_code="CORRUPT_ZIP",
            )
        if z64_total_entries > max_zip_entries:
            raise GuardrailError(
                f"Blocked zip archive ({zip_disp}): EOCD entry count ({z64_total_entries}) exceeds MAX_ZIP_ENTRIES ({max_zip_entries}).",
                error_code="ZIP_FILE_COUNT_EXCEEDED",
            )
        if z64_rec_size > 44 and (on_metadata is not None or on_metadata_stream is not None):
            z64_ext_start = eocd64_abs + 56
            z64_ext_len = eocd64_loc_abs - z64_ext_start
            if z64_ext_len > 0:
                _check_metadata_budget(z64_ext_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
                if z64_ext_len <= CHUNK_BYTES and on_metadata is not None:
                    z64_ext = _read_at(fh, z64_ext_start, z64_ext_len)
                    if z64_ext:
                        on_metadata(z64_ext)
                elif on_metadata_stream is not None:
                    on_metadata_stream(fh, z64_ext_start, z64_ext_len)
                elif on_metadata is not None:
                    rem = z64_ext_len
                    off = z64_ext_start
                    while rem > 0:
                        check_deadline(deadline)
                        take = min(CHUNK_BYTES, rem)
                        part = _read_at(fh, off, take)
                        if not part:
                            break
                        off += len(part)
                        rem -= len(part)
                        on_metadata(part)
        total_entries = z64_total_entries
        cd_size = z64_cd_size
        cd_offset = z64_cd_offset
        cd_end = eocd64_abs
    else:
        cd_end = eocd_abs

    # Entry-count ceiling check MUST execute before any CD traversal or zipfile.ZipFile call.
    if total_entries > max_zip_entries:
        raise GuardrailError(
            f"Blocked zip archive ({zip_disp}): EOCD entry count ({total_entries}) exceeds MAX_ZIP_ENTRIES ({max_zip_entries}).",
            error_code="ZIP_FILE_COUNT_EXCEEDED",
        )

    actual_cd_start = cd_end - cd_size
    base_offset = actual_cd_start - cd_offset
    if actual_cd_start < 0 or base_offset < 0 or cd_offset + cd_size > cd_end:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory exceeds file bounds.",
            error_code="CORRUPT_ZIP",
        )

    if total_entries == 0 and (cd_size != 0 or actual_cd_start != base_offset):
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): zero-entry EOCD with non-empty central directory.",
            error_code="CORRUPT_ZIP",
        )
    if total_entries > 0 and cd_size < total_entries * 46:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory smaller than entry count.",
            error_code="CORRUPT_ZIP",
        )

    # Prefix gate: read-only Office/nested containers forbid any prepended bytes;
    # SFX ZIPs forbid any hidden LFH/CD/EOCD structure before base_offset.
    if base_offset > 0:
        if not allow_sfx:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): unexpected prepended bytes before archive start.",
                error_code="CORRUPT_ZIP",
            )
        if _stream_contains_any(fh, base_offset, (b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06"), deadline=deadline):
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): hidden ZIP structure before declared base offset.",
                error_code="CORRUPT_ZIP",
            )

    # Strictly walk every central directory entry, verify LFH<->CD consistency and Data Descriptors,
    # and collect exact byte spans for tight gap-free/overlap-free coverage validation.
    entries: list[tuple[int, list[int]]] = []
    cur_pos = actual_cd_start
    walked = 0
    while cur_pos < cd_end:
        check_deadline(deadline)
        if walked >= total_entries or cur_pos + 46 > cd_end:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory entry count mismatch.",
                error_code="CORRUPT_ZIP",
            )
        hdr = _read_at(fh, cur_pos, 46)
        if len(hdr) != 46 or hdr[:4] != b"PK\x01\x02":
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): invalid central directory signature.",
                error_code="CORRUPT_ZIP",
            )
        cd_flags, cd_method = struct.unpack_from("<HH", hdr, 8)
        cd_crc, cd_comp32, cd_uncomp32 = struct.unpack_from("<III", hdr, 16)
        fname_len, extra_len, cmt_len = struct.unpack_from("<HHH", hdr, 28)
        local_off32 = struct.unpack_from("<I", hdr, 42)[0]
        next_pos = cur_pos + 46 + fname_len + extra_len + cmt_len
        if next_pos > cd_end:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory entry overflows bounds.",
                error_code="CORRUPT_ZIP",
            )
        if on_metadata is not None or on_extra is not None:
            _check_metadata_budget(fname_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
        cd_fname = _read_at(fh, cur_pos + 46, fname_len) if fname_len else b""
        if on_metadata is not None and cd_fname:
            on_metadata(cd_fname)
        if on_metadata is not None or on_extra is not None:
            _check_metadata_budget(extra_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
        cd_extra = _read_at(fh, cur_pos + 46 + fname_len, extra_len) if extra_len else b""
        cd_tlvs = _parse_extra_tlv(cd_extra, zip_disp)
        if cd_extra:
            if on_extra is not None:
                on_extra(cd_extra, cd_tlvs)
            elif on_metadata is not None:
                for _hdr_id, payload in cd_tlvs:
                    if payload:
                        on_metadata(payload)
        if on_metadata is not None and cmt_len:
            _check_metadata_budget(cmt_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
            cd_comment = _read_at(fh, cur_pos + 46 + fname_len + extra_len, cmt_len)
            if cd_comment:
                on_metadata(cd_comment)
        cd_uncomp_size, cd_comp_size, local_off, cd_has_z64 = _parse_zip64_extra(
            cd_extra, cd_uncomp32, cd_comp32, local_off32
        )
        if cd_uncomp_size is None or cd_comp_size is None or local_off is None:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): invalid ZIP64 extra field in central directory.",
                error_code="CORRUPT_ZIP",
            )
        if (cd_uncomp32 == 0xFFFFFFFF or cd_comp32 == 0xFFFFFFFF or local_off32 == 0xFFFFFFFF) and not cd_has_z64:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): missing ZIP64 extra field in central directory.",
                error_code="CORRUPT_ZIP",
            )

        local_abs = base_offset + local_off
        if local_abs < base_offset or local_abs > actual_cd_start - 30:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory points outside local area.",
                error_code="CORRUPT_ZIP",
            )
        lfh = _read_at(fh, local_abs, 30)
        if len(lfh) != 30 or lfh[:4] != b"PK\x03\x04":
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory points to invalid local header.",
                error_code="CORRUPT_ZIP",
            )
        _lfh_ver, lfh_flags, lfh_method = struct.unpack_from("<HHH", lfh, 4)
        lfh_crc, lfh_comp32, lfh_uncomp32 = struct.unpack_from("<III", lfh, 14)
        lfh_fname_len, lfh_extra_len = struct.unpack_from("<HH", lfh, 26)
        if lfh_method != cd_method or lfh_flags != cd_flags:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): local header flags/method mismatch central directory.",
                error_code="CORRUPT_ZIP",
            )
        data_start = local_abs + 30 + lfh_fname_len + lfh_extra_len
        data_end = data_start + cd_comp_size
        if data_end > actual_cd_start:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): local entry payload overflows central directory.",
                error_code="CORRUPT_ZIP",
            )
        lfh_fname = _read_at(fh, local_abs + 30, lfh_fname_len) if lfh_fname_len else b""
        if lfh_fname != cd_fname:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): local header filename mismatch central directory.",
                error_code="CORRUPT_ZIP",
            )
        if on_metadata is not None or on_extra is not None:
            _check_metadata_budget(lfh_extra_len, zip_disp, max_single_bytes=max_single_bytes, budget=budget)
        lfh_extra = _read_at(fh, local_abs + 30 + lfh_fname_len, lfh_extra_len) if lfh_extra_len else b""
        lfh_tlvs = _parse_extra_tlv(lfh_extra, zip_disp)
        if lfh_extra:
            if on_extra is not None:
                on_extra(lfh_extra, lfh_tlvs)
            elif on_metadata is not None:
                for _hdr_id, payload in lfh_tlvs:
                    if payload:
                        on_metadata(payload)

        if (cd_flags & 0x08) == 0:
            lfh_uncomp_size = lfh_uncomp32
            lfh_comp_size = lfh_comp32
            if lfh_uncomp32 == 0xFFFFFFFF or lfh_comp32 == 0xFFFFFFFF:
                lfh_uncomp_size, lfh_comp_size, _unused, lfh_has_z64 = _parse_zip64_extra(
                    lfh_extra, lfh_uncomp32, lfh_comp32, None
                )
                if not lfh_has_z64 or lfh_uncomp_size is None or lfh_comp_size is None:
                    raise GuardrailError(
                        f"Blocked invalid/corrupt zip archive ({zip_disp}): invalid ZIP64 extra field in local header.",
                        error_code="CORRUPT_ZIP",
                    )
            if lfh_crc != cd_crc or lfh_comp_size != cd_comp_size or lfh_uncomp_size != cd_uncomp_size:
                raise GuardrailError(
                    f"Blocked invalid/corrupt zip archive ({zip_disp}): local header size/CRC mismatch central directory.",
                    error_code="CORRUPT_ZIP",
                )
            candidate_ends = [data_end]
        else:
            dd = _read_at(fh, data_end, min(24, actual_cd_start - data_end))
            candidate_ends = []
            if cd_comp_size < 0xFFFFFFFF and cd_uncomp_size < 0xFFFFFFFF:
                sig16 = b"PK\x07\x08" + struct.pack("<III", cd_crc, cd_comp_size, cd_uncomp_size)
                if len(dd) >= 16 and dd[:16] == sig16:
                    candidate_ends.append(data_end + 16)
                unsig12 = struct.pack("<III", cd_crc, cd_comp_size, cd_uncomp_size)
                if len(dd) >= 12 and dd[:12] == unsig12:
                    candidate_ends.append(data_end + 12)
            sig24 = b"PK\x07\x08" + struct.pack("<IQQ", cd_crc, cd_comp_size, cd_uncomp_size)
            if len(dd) >= 24 and dd[:24] == sig24:
                candidate_ends.append(data_end + 24)
            unsig20 = struct.pack("<IQQ", cd_crc, cd_comp_size, cd_uncomp_size)
            if len(dd) >= 20 and dd[:20] == unsig20:
                candidate_ends.append(data_end + 20)
            if not candidate_ends:
                raise GuardrailError(
                    f"Blocked invalid/corrupt zip archive ({zip_disp}): missing or invalid data descriptor.",
                    error_code="CORRUPT_ZIP",
                )

        entries.append((local_abs, candidate_ends))
        cur_pos = next_pos
        walked += 1

    if cur_pos != cd_end or walked != total_entries:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): central directory walk mismatch.",
            error_code="CORRUPT_ZIP",
        )

    # Tight, gap-free, overlap-free coverage check eliminates orphan LFHs and hidden unindexed data.
    entries.sort(key=lambda item: item[0])
    cursor = base_offset
    for idx, (start_i, candidate_ends_i) in enumerate(entries):
        if start_i != cursor:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): unregistered gap or overlapping local entry.",
                error_code="CORRUPT_ZIP",
            )
        target_next = entries[idx + 1][0] if idx + 1 < len(entries) else actual_cd_start
        if target_next not in candidate_ends_i:
            raise GuardrailError(
                f"Blocked invalid/corrupt zip archive ({zip_disp}): unregistered data or overlapping entry boundary.",
                error_code="CORRUPT_ZIP",
            )
        cursor = target_next

    if cursor != actual_cd_start:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive ({zip_disp}): local entries do not tightly fill archive bounds.",
            error_code="CORRUPT_ZIP",
        )

    fh.seek(0)
    return int(total_entries)

def preflight_zip_entry_count(
    zip_path: Path,
    max_zip_entries: int,
    zip_disp: str,
    *,
    allow_sfx: bool = True,
    deadline: float | None = None,
) -> int:
    with open(zip_path, "rb") as fh:
        return _preflight_zip_fileobj(
            fh, max_zip_entries, zip_disp, allow_sfx=allow_sfx, deadline=deadline
        )
