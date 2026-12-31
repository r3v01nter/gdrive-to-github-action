"""Safe ZIP extraction and backwards-compatible re-exports for zip_preflight and container_scan."""

from __future__ import annotations

import lzma
import re
import stat
import zipfile
import zlib
from pathlib import Path, PurePosixPath

from .constants import (
    DEFAULT_MAX_ZIP_ENTRIES,
    OFFICE_ZIP_EXTS,
    STREAM_CHUNK,
    ZIP_MAGICS,
    GuardrailError,
)
from .container_scan import (  # noqa: F401
    _collect_gz_candidates,
    _inspect_member_stream,
    _inspect_spooled_stream,
    _merge_hits,
    _merge_spans,
    _pos_in_spans,
    _probe_embedded_gzip_range,
    _range_contains_any,
    _scan_embedded_container_range,
    _scan_metadata_bytes,
    _scan_office_zip_fileobj,
    _scan_stream_range,
    _scan_tar_or_gzip_fileobj,
    _spool_file_range,
    _spool_member_stream,
    _try_parse_stream_tlvs,
    scan_office_zip_readonly,
    scan_tar_or_gzip_readonly,
)
from .encoding import collision_key, decode_zip_name, format_display_path
from .paths import (
    ensure_parent_dirs,
    find_windows_unsafe_reason,
    has_permanent_protected_part,
    is_agent_config_path,
    is_build_config_path,
    register_staged_path,
)
from .secrets import check_deadline
from .zip_preflight import (  # noqa: F401
    _VALID_ZIP_METHODS,
    _ZIP_SNIFF_OVERLAP,
    ScanBudget,
    _check_metadata_budget,
    _fileobj_has_unsupported_archive,
    _is_plausible_cd_header,
    _is_plausible_local_header,
    _parse_extra_tlv,
    _parse_zip64_extra,
    _preflight_zip_fileobj,
    _read_at,
    _stream_contains_any,
    _stream_size,
    contains_unsupported_archive_magic,
    has_embedded_unsupported_archive,
    has_tar_magic,
    is_tar_suffix,
    is_zip_like_file,
    is_zip_like_fileobj,
    preflight_zip_entry_count,
)


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    stage_root: Path,
    staged_exact: dict[str, str],
    staged_lower: dict[str, tuple[str, str]],
    staged_dirs_lower: dict[str, str],
    *,
    max_staged_files: int,
    max_zip_entries: int = DEFAULT_MAX_ZIP_ENTRIES,
    max_single_bytes: int,
    max_unzip_total: int,
    skip_nested_zips: bool,
    allow_agent_config_files: bool,
    allow_build_config_files: bool = False,
    show_names: bool,
    extracted_total: int,
    deadline: float | None = None,
    budget: ScanBudget | None = None,
) -> tuple[int, int, int, int]:
    """Safely extract a ZIP archive with preflight EOCD check, streaming limits, and security checks."""
    dest_resolved = dest_dir.resolve()
    stage_resolved = stage_root.resolve()
    skipped_nested = 0
    agent_cfg_count = 0
    build_cfg_count = 0
    zip_disp = format_display_path(zip_path.name, show_names)
    expected_entries = preflight_zip_entry_count(
        zip_path, max_zip_entries, zip_disp, allow_sfx=True, deadline=deadline
    )

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) != expected_entries:
                raise GuardrailError(
                    f"Blocked invalid/corrupt zip archive ({zip_disp}): zipfile entry count mismatch ({len(infos)} != {expected_entries}).",
                    error_code="CORRUPT_ZIP",
                )
            seen_entries = 0
            for info in infos:
                check_deadline(deadline)
                seen_entries += 1
                if seen_entries > max_zip_entries:
                    raise GuardrailError(
                        f"Blocked zip extraction ({zip_disp}): total entry count exceeded MAX_ZIP_ENTRIES ({max_zip_entries}).",
                        error_code="ZIP_FILE_COUNT_EXCEEDED",
                    )
                if budget is not None:
                    budget.consume_entry(zip_disp)
                decoded_name = decode_zip_name(info)
                member_disp = format_display_path(decoded_name, show_names)
                if (info.flag_bits & 0x1) or info.compress_type == 99:
                    raise GuardrailError(
                        f"Blocked encrypted/password-protected zip archive: {zip_disp} -> {member_disp}",
                        error_code="ENCRYPTED_ZIP",
                    )
                if info.is_dir():
                    if info.file_size != 0 or info.compress_size != 0:
                        raise GuardrailError(
                            f"Blocked invalid/corrupt zip archive (directory entry has data): {zip_disp} -> {member_disp}",
                            error_code="CORRUPT_ZIP",
                        )
                    continue
                if len(staged_exact) >= max_staged_files:
                    raise GuardrailError(
                        f"Blocked zip extraction ({zip_disp}): staged file count exceeded MAX_STAGED_FILES ({max_staged_files}).",
                        error_code="ZIP_FILE_COUNT_EXCEEDED",
                    )
                if "\x00" in decoded_name:
                    raise GuardrailError(
                        f"Blocked unsafe zip entry containing NUL byte: {zip_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if decoded_name.startswith("/") or re.match(r"^[A-Za-z]:", decoded_name):
                    raise GuardrailError(
                        f"Blocked unsafe zip path traversal: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                member_path = PurePosixPath(decoded_name)
                if member_path.is_absolute() or ".." in member_path.parts:
                    raise GuardrailError(
                        f"Blocked unsafe zip path traversal: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if not member_path.parts or member_path == PurePosixPath("."):
                    raise GuardrailError(
                        f"Blocked empty/invalid zip member path in {zip_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if stat.S_ISLNK(info.external_attr >> 16):
                    raise GuardrailError(
                        f"Blocked symlink entry inside zip: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if has_permanent_protected_part(member_path.parts):
                    raise GuardrailError(
                        f"Blocked protected directory/file inside zip: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if is_agent_config_path(member_path.parts):
                    if not allow_agent_config_files:
                        raise GuardrailError(
                            f"[AGENT_CONFIG_BLOCKED] Blocked AI agent instruction/MCP config inside zip: {zip_disp} -> {member_disp}",
                            error_code="AGENT_CONFIG_BLOCKED",
                        )
                    agent_cfg_count += 1
                if is_build_config_path(member_path.parts):
                    if not allow_build_config_files:
                        raise GuardrailError(
                            f"[BUILD_CONFIG_BLOCKED] Blocked build execution config inside zip: {zip_disp} -> {member_disp}",
                            error_code="BUILD_CONFIG_BLOCKED",
                        )
                    build_cfg_count += 1
                win_reason = find_windows_unsafe_reason(member_path.parts)
                if win_reason:
                    raise GuardrailError(
                        f"[WINDOWS_UNSAFE_FILENAME] Blocked unsafe zip entry ({win_reason}): {zip_disp} -> {member_disp}",
                        error_code="WINDOWS_UNSAFE_FILENAME",
                    )
                if info.flag_bits & 0x1:
                    raise GuardrailError(
                        f"Blocked encrypted/password-protected zip archive: {zip_disp} -> {member_disp}",
                        error_code="ENCRYPTED_ZIP",
                    )
                member_ext = member_path.suffix.lower()
                if member_ext == ".zip":
                    if skip_nested_zips:
                        skipped_nested += 1
                        print(
                            f"::warning::Skipped nested zip archive inside {zip_disp} (skip_nested_zips=true)."
                        )
                        continue
                    raise GuardrailError(
                        f"Blocked nested zip archive inside zip: {zip_disp} -> {member_disp}",
                        error_code="PROTECTED_PATH_BLOCKED",
                    )
                if info.file_size > max_single_bytes:
                    raise GuardrailError(
                        f"Blocked oversized file inside zip (>limit): {member_disp} ({info.file_size} B)",
                        error_code="SIZE_CEILING_EXCEEDED",
                    )

                target = (dest_dir / Path(*member_path.parts)).resolve()
                if dest_resolved not in target.parents and target != dest_resolved:
                    raise GuardrailError(
                        f"Blocked zip target escape: {member_disp}",
                        error_code="PATH_COLLISION",
                    )
                dest_rel = dest_resolved.relative_to(stage_resolved)
                rel_posix = (
                    member_path.as_posix()
                    if dest_rel == Path(".")
                    else (PurePosixPath(dest_rel.as_posix()) / member_path).as_posix()
                )
                ensure_parent_dirs(target, stage_resolved, rel_posix, show_names)
                register_staged_path(
                    rel_posix,
                    f"zip:{zip_path.name}:{decoded_name}",
                    staged_exact,
                    staged_lower,
                    staged_dirs_lower,
                    target,
                    show_names,
                )

                written = 0
                first_magic = b""
                try:
                    try:
                        raw_src = zf.open(info, "r")
                    except OSError as exc:
                        raise GuardrailError(
                            f"Blocked invalid/corrupt zip member stream: {zip_disp} -> {member_disp}",
                            error_code="CORRUPT_ZIP",
                        ) from exc
                    with raw_src as src, open(target, "wb") as dst:
                        while True:
                            check_deadline(deadline)
                            try:
                                buf = src.read(STREAM_CHUNK)
                            except OSError as exc:
                                raise GuardrailError(
                                    f"Blocked invalid/corrupt zip member stream: {zip_disp} -> {member_disp}",
                                    error_code="CORRUPT_ZIP",
                                ) from exc
                            if not buf:
                                break
                            if len(first_magic) < 8:
                                first_magic += buf[: 8 - len(first_magic)]
                            written += len(buf)
                            extracted_total += len(buf)
                            if written > max_single_bytes:
                                raise GuardrailError(
                                    f"Blocked oversized streamed zip entry: {member_disp}",
                                    error_code="SIZE_CEILING_EXCEEDED",
                                )
                            if budget is not None:
                                budget.consume_bytes(len(buf), zip_disp)
                            elif extracted_total > max_unzip_total:
                                raise GuardrailError(
                                    "Blocked zip extraction: total uncompressed bytes exceeded ceiling.",
                                    error_code="SIZE_CEILING_EXCEEDED",
                                )
                            dst.write(buf)
                except GuardrailError:
                    if target.exists():
                        target.unlink()
                    raise
                except NotImplementedError as exc:
                    if target.exists():
                        target.unlink()
                    if (info.flag_bits & 0x1) or info.compress_type == 99:
                        raise GuardrailError(
                            f"Blocked encrypted/password-protected zip archive: {zip_disp} -> {member_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise GuardrailError(
                        f"Blocked unsupported/corrupt zip compression method: {zip_disp} -> {member_disp}",
                        error_code="CORRUPT_ZIP",
                    ) from exc
                except RuntimeError as exc:
                    if target.exists():
                        target.unlink()
                    err_lower = str(exc).lower()
                    if "encrypted" in err_lower or "password" in err_lower:
                        raise GuardrailError(
                            f"Blocked encrypted/password-protected zip archive: {zip_disp} -> {member_disp}",
                            error_code="ENCRYPTED_ZIP",
                        ) from exc
                    raise
                except Exception:
                    if target.exists():
                        target.unlink()
                    raise

                # Catch disguised nested ZIP containers (including prepended-data SFX ZIPs like inner.jar).
                if member_ext not in OFFICE_ZIP_EXTS and (
                    first_magic.startswith(ZIP_MAGICS) or is_zip_like_file(target, deadline=deadline)
                ):
                    target.unlink(missing_ok=True)
                    staged_exact.pop(rel_posix, None)
                    staged_lower.pop(collision_key(rel_posix), None)
                    if skip_nested_zips:
                        skipped_nested += 1
                        print(
                            f"::warning::Skipped disguised nested zip archive inside {zip_disp} (skip_nested_zips=true)."
                        )
                    else:
                        raise GuardrailError(
                            f"Blocked disguised nested zip archive inside zip: {zip_disp} -> {member_disp}",
                            error_code="DISGUISED_ARCHIVE",
                        )
    except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError) as exc:
        raise GuardrailError(
            f"Blocked invalid/corrupt zip archive: {zip_disp}",
            error_code="CORRUPT_ZIP",
        ) from exc

    return extracted_total, skipped_nested, agent_cfg_count, build_cfg_count

__all__ = [
    "ScanBudget",
    "contains_unsupported_archive_magic",
    "has_embedded_unsupported_archive",
    "has_tar_magic",
    "is_tar_suffix",
    "is_zip_like_file",
    "is_zip_like_fileobj",
    "preflight_zip_entry_count",
    "safe_extract_zip",
    "scan_office_zip_readonly",
    "scan_tar_or_gzip_readonly",
]
