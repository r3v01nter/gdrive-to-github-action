"""Main guardrails pipeline orchestrator and CLI entry point."""

from __future__ import annotations

import argparse
import codecs
import os
import shutil
import tempfile
import time
from pathlib import Path
from typing import IO

from .archives import (
    ScanBudget,
    _scan_office_zip_fileobj,
    _scan_tar_or_gzip_fileobj,
    contains_unsupported_archive_magic,
    has_tar_magic,
    is_tar_suffix,
    is_zip_like_fileobj,
    safe_extract_zip,
)
from .constants import (
    BIN_CHUNK_OVERLAP,
    CHUNK_BYTES,
    CHUNK_OVERLAP,
    DEFAULT_MAX_RAW_BYTES,
    DEFAULT_MAX_RAW_FILES,
    DEFAULT_MAX_SINGLE_BYTES,
    DEFAULT_MAX_STAGED_FILES,
    DEFAULT_MAX_UNZIP_TOTAL,
    DEFAULT_MAX_ZIP_ENTRIES,
    DEFAULT_SCAN_TIMEOUT_SEC,
    ERROR_CODE_PRIORITY,
    GZIP_MAGIC,
    OFFICE_ZIP_EXTS,
    SENSITIVE_PATH_REGEXES,
    SENSITIVE_REGEXES,
    STREAM_CHUNK,
    ZIP_MAGICS,
    GuardrailError,
    GuardrailResult,
)
from .encoding import (
    collision_key,
    detect_text_encoding,
    format_display_path,
    has_valid_gzip_header_stream,
    is_bzip2_archive,
    is_xz_archive,
    is_zstd_archive,
    is_zstd_suffix,
    parse_bool,
    safe_log_str,
    sha256_file,
)
from .paths import (
    check_target_ancestors,
    dir_prefixes,
    ensure_parent_dirs,
    find_windows_unsafe_reason,
    has_permanent_protected_part,
    is_agent_config_path,
    is_build_config_path,
    load_ignore_rules,
    match_ignore_rule,
    register_staged_path,
)
from .secrets import (
    check_deadline,
    scan_binary_runs,
    scan_fileobj_for_secrets,
    scan_text_for_hits,
)


def _write_outputs(output_path: Path | None, result: GuardrailResult) -> None:
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        fh.write(f"staged_count={result.staged_count}\n")
        fh.write(f"staged_bytes={result.staged_bytes}\n")
        fh.write(f"unzipped_count={result.unzipped_count}\n")
        fh.write(f"skipped_nested_count={result.skipped_nested_count}\n")


def _write_error_code(output_path: Path | None, code: str) -> None:
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        fh.write(f"error_code={code}\n")


_FORBIDDEN_STAGE_EXACT = frozenset(
    Path(p)
    for p in (
        "/etc", "/usr", "/bin", "/sbin", "/var",
        "/lib", "/lib64", "/proc", "/sys", "/dev",
        "/boot", "/root", "/opt",
    )
)
_FORBIDDEN_STAGE_PREFIXES = frozenset(
    Path(p)
    for p in ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev", "/boot")
)

def _paths_overlap(a: Path, b: Path) -> bool:
    return a == b or a.is_relative_to(b) or b.is_relative_to(a)

def _validate_stage_dir_safe(
    stage_dir: Path,
    raw_dir: Path,
    target_dir: Path | None = None,
) -> None:
    if stage_dir.is_symlink():
        raise GuardrailError(
            "Blocked unsafe stage_dir: staging path must not be a symlink.",
            error_code="INVALID_INPUT",
        )
    stage_res = stage_dir.resolve()
    if stage_res == stage_res.parent:
        raise GuardrailError(
            "Blocked unsafe stage_dir: staging path must not be a filesystem root.",
            error_code="INVALID_INPUT",
        )
    try:
        home_res: Path | None = Path.home().resolve()
    except RuntimeError:
        home_res = None
    if home_res is not None and stage_res == home_res:
        raise GuardrailError(
            "Blocked unsafe stage_dir: staging path must not be the home directory.",
            error_code="INVALID_INPUT",
        )
    if stage_res == Path(tempfile.gettempdir()).resolve():
        raise GuardrailError(
            "Blocked unsafe stage_dir: staging path must not be the system temp root.",
            error_code="INVALID_INPUT",
        )
    for sys_dir in _FORBIDDEN_STAGE_EXACT:
        if stage_res == sys_dir.resolve():
            raise GuardrailError(
                "Blocked unsafe stage_dir: staging path must not be a system directory.",
                error_code="INVALID_INPUT",
            )
    for crit_dir in _FORBIDDEN_STAGE_PREFIXES:
        if stage_res.is_relative_to(crit_dir.resolve()):
            raise GuardrailError(
                "Blocked unsafe stage_dir: staging path must not reside inside a system directory.",
                error_code="INVALID_INPUT",
            )
    protected: list[tuple[str, Path]] = [
        ("raw_dir", raw_dir.resolve()),
        ("current working directory", Path.cwd().resolve()),
    ]
    if target_dir is not None:
        protected.append(("target_root", target_dir.resolve()))
    for label, p_res in protected:
        if _paths_overlap(stage_res, p_res):
            raise GuardrailError(
                f"Blocked unsafe stage_dir: staging path overlaps {label}.",
                error_code="INVALID_INPUT",
            )

def _copy_file_with_deadline(src: Path, dst: Path, deadline: float | None) -> None:
    try:
        with open(src, "rb") as sfh, open(dst, "wb") as dfh:
            while True:
                check_deadline(deadline)
                buf = sfh.read(STREAM_CHUNK)
                if not buf:
                    break
                check_deadline(deadline)
                dfh.write(buf)
        shutil.copystat(src, dst)
    except Exception:
        dst.unlink(missing_ok=True)
        raise

def _inspect_file_single_pass(
    fh: IO[bytes],
    rel_disp: str,
    ext: str,
    *,
    deadline: float | None,
) -> tuple[bytes, bool, list[str], bool]:
    """Single-pass streaming read returning (magic_head, has_zip_signal, secret_hits, did_scan_secrets)."""
    head = fh.read(8192)
    magic_head = head[:512]
    saw_zip_magic = magic_head[:4].startswith(ZIP_MAGICS)
    saw_eocd_sig = False
    saw_lfh_sig = False
    saw_cd_sig = False
    scan_secrets_inline = not (ext in OFFICE_ZIP_EXTS and saw_zip_magic)
    secret_hits: list[str] = []

    enc = detect_text_encoding(head) if scan_secrets_inline else None
    decoder = codecs.getincrementaldecoder(enc)(errors="ignore") if enc is not None else None
    is_wide = bool(enc is not None and enc.startswith(("utf-16", "utf-32")))
    text_tail = ""
    raw_tail = b""

    def _process_chunk(chunk: bytes) -> None:
        nonlocal raw_tail, text_tail, saw_eocd_sig, saw_lfh_sig, saw_cd_sig
        check_deadline(deadline)
        buf = raw_tail + chunk if raw_tail else chunk
        if contains_unsupported_archive_magic(buf):
            raise GuardrailError(
                f"[UNSUPPORTED_ARCHIVE] Blocked unsupported archive format: {rel_disp}",
                error_code="UNSUPPORTED_ARCHIVE",
            )
        if not saw_zip_magic:
            if not saw_eocd_sig and b"PK\x05\x06" in buf:
                saw_eocd_sig = True
            if not saw_lfh_sig and b"PK\x03\x04" in buf:
                saw_lfh_sig = True
            if not saw_cd_sig and b"PK\x01\x02" in buf:
                saw_cd_sig = True
        if scan_secrets_inline:
            if enc is None:
                scan_binary_runs(buf, secret_hits, include_ascii=True, deadline=deadline)
            else:
                assert decoder is not None
                text = text_tail + decoder.decode(chunk, final=False)
                scan_text_for_hits(text, secret_hits, deadline=deadline)
                if is_wide:
                    scan_binary_runs(buf, secret_hits, include_ascii=True, deadline=deadline)
                elif b"\x00" in buf:
                    scan_binary_runs(buf, secret_hits, include_ascii=False, deadline=deadline)
                text_tail = text[-CHUNK_OVERLAP:]
        raw_tail = buf[-BIN_CHUNK_OVERLAP:] if len(buf) > BIN_CHUNK_OVERLAP else buf

    if len(head) < 8192:
        if head:
            _process_chunk(head)
    else:
        fh.seek(0)
        while True:
            chunk = fh.read(CHUNK_BYTES)
            if not chunk:
                break
            _process_chunk(chunk)

    if scan_secrets_inline and decoder is not None:
        scan_text_for_hits(text_tail + decoder.decode(b"", final=True), secret_hits, deadline=deadline)

    has_zip_signal = saw_zip_magic or saw_eocd_sig or (saw_lfh_sig and saw_cd_sig)
    return magic_head, has_zip_signal, secret_hits, scan_secrets_inline

def _pick_error_code(codes: set[str]) -> str:
    for candidate in ERROR_CODE_PRIORITY:
        if candidate in codes:
            return candidate
    return "GUARDRAIL_BLOCKED"

def run_guardrails(
    raw_dir: Path,
    stage_dir: Path,
    target_root: Path,
    *,
    repo_root: Path | None = None,
    unzip_archives: bool = True,
    debug_listing: bool = False,
    skip_nested_zips: bool = False,
    allow_agent_config_files: bool = False,
    allow_build_config_files: bool = False,
    is_private_repo: bool = False,
    exempt_gh_sha256: set[str] | None = None,
    max_raw_files: int = DEFAULT_MAX_RAW_FILES,
    max_staged_files: int = DEFAULT_MAX_STAGED_FILES,
    max_zip_entries: int = DEFAULT_MAX_ZIP_ENTRIES,
    max_raw_bytes: int = DEFAULT_MAX_RAW_BYTES,
    max_single_bytes: int = DEFAULT_MAX_SINGLE_BYTES,
    max_unzip_total: int = DEFAULT_MAX_UNZIP_TOTAL,
    scan_timeout_sec: float = DEFAULT_SCAN_TIMEOUT_SEC,
    output_file: Path | None = None,
) -> GuardrailResult:
    """Validate downloaded files, safely stage/extract them, and enforce guardrails."""
    phase_start = time.monotonic()
    deadline = phase_start + scan_timeout_sec if scan_timeout_sec > 0 else None
    show_names = bool(is_private_repo or debug_listing)
    exempt_set = {h.strip().lower() for h in (exempt_gh_sha256 or set()) if h.strip()}

    if repo_root is not None:
        check_target_ancestors(repo_root, target_root, show_names)
    ignore_rules = load_ignore_rules(repo_root, show_names=show_names)

    if not raw_dir.exists():
        raise GuardrailError(
            f"Raw download directory does not exist: {safe_log_str(str(raw_dir))}",
            error_code="INVALID_INPUT",
        )

    raw_files: list[Path] = []
    for p in sorted(raw_dir.rglob("*")):
        check_deadline(deadline)
        rel_disp = format_display_path(p.relative_to(raw_dir).as_posix(), show_names)
        if p.is_symlink():
            raise GuardrailError(
                f"Blocked symlink in source directory: {rel_disp}",
                error_code="PROTECTED_PATH_BLOCKED",
            )
        if p.is_file():
            raw_files.append(p)

    actual_raw_bytes = sum(p.stat().st_size for p in raw_files)
    print(f"[INFO] Post-download actual count={len(raw_files)}, bytes={actual_raw_bytes}")
    if len(raw_files) > max_raw_files:
        raise GuardrailError(
            f"Downloaded file count ({len(raw_files)}) exceeds MAX_RAW_FILES ({max_raw_files}). Archive old files first.",
            error_code="SIZE_CEILING_EXCEEDED",
        )
    if actual_raw_bytes > max_raw_bytes:
        raise GuardrailError(
            f"Downloaded total size ({actual_raw_bytes} B) exceeds MAX_RAW_BYTES ({max_raw_bytes} B). Archive old files first.",
            error_code="SIZE_CEILING_EXCEEDED",
        )

    _validate_stage_dir_safe(stage_dir, raw_dir, target_root)
    if stage_dir.exists():
        _validate_stage_dir_safe(stage_dir, raw_dir, target_root)
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)
    stage_resolved = stage_dir.resolve()

    try:
        loose_files: list[Path] = []
        zip_files: list[Path] = []
        allowed_agent_cfg_count = 0
        allowed_build_cfg_count = 0
        for src in raw_files:
            check_deadline(deadline)
            rel = src.relative_to(raw_dir)
            rel_disp = format_display_path(rel.as_posix(), show_names)
            if has_permanent_protected_part(rel.parts):
                raise GuardrailError(
                    f"[PROTECTED_PATH_BLOCKED] Blocked protected path in source folder: {rel_disp}",
                    error_code="PROTECTED_PATH_BLOCKED",
                )
            if is_agent_config_path(rel.parts):
                if not allow_agent_config_files:
                    raise GuardrailError(
                        f"[AGENT_CONFIG_BLOCKED] Blocked AI agent instruction/MCP config in source folder: {rel_disp}",
                        error_code="AGENT_CONFIG_BLOCKED",
                    )
                allowed_agent_cfg_count += 1
            if is_build_config_path(rel.parts):
                if not allow_build_config_files:
                    raise GuardrailError(
                        f"[BUILD_CONFIG_BLOCKED] Blocked build execution config in source folder: {rel_disp}",
                        error_code="BUILD_CONFIG_BLOCKED",
                    )
                allowed_build_cfg_count += 1
            win_reason = find_windows_unsafe_reason(rel.parts)
            if win_reason:
                raise GuardrailError(
                    f"[WINDOWS_UNSAFE_FILENAME] Blocked unsafe source path ({win_reason}): {rel_disp}",
                    error_code="WINDOWS_UNSAFE_FILENAME",
                )
            if unzip_archives and src.suffix.lower() == ".zip":
                zip_files.append(src)
            else:
                loose_files.append(src)

        staged_exact: dict[str, str] = {}
        staged_lower: dict[str, tuple[str, str]] = {}
        staged_dirs_lower: dict[str, str] = {}

        for src in loose_files:
            check_deadline(deadline)
            if len(staged_exact) >= max_staged_files:
                raise GuardrailError(
                    f"Staged file count exceeded MAX_STAGED_FILES ({max_staged_files}).",
                    error_code="ZIP_FILE_COUNT_EXCEEDED",
                )
            rel = src.relative_to(raw_dir)
            rel_posix = rel.as_posix()
            rel_disp = format_display_path(rel_posix, show_names)
            dst = (stage_resolved / rel).resolve()
            if stage_resolved not in dst.parents:
                raise GuardrailError(
                    f"Blocked source path escape: {rel_disp}",
                    error_code="PATH_COLLISION",
                )
            ensure_parent_dirs(dst, stage_resolved, rel_posix, show_names)
            register_staged_path(
                rel_posix,
                f"file:{rel_posix}",
                staged_exact,
                staged_lower,
                staged_dirs_lower,
                dst,
                show_names,
            )
            _copy_file_with_deadline(src, dst, deadline)

        unzipped_count = 0
        raw_zip_bytes = 0
        extracted_total = 0
        skipped_nested_count = 0
        run_budget = ScanBudget(
            max_bytes=max_unzip_total,
            max_entries=max_zip_entries,
            deadline=deadline,
        )
        for src in zip_files:
            check_deadline(deadline)
            rel = src.relative_to(raw_dir)
            unzipped_count += 1
            raw_zip_bytes += src.stat().st_size
            if debug_listing:
                print(f"[UNZIP] Extracting {safe_log_str(rel.as_posix())} (skipping original .zip)")
            extracted_total, skipped, zip_agent_cfg, zip_build_cfg = safe_extract_zip(
                src,
                stage_resolved / rel.parent,
                stage_resolved,
                staged_exact,
                staged_lower,
                staged_dirs_lower,
                max_staged_files=max_staged_files,
                max_zip_entries=max_zip_entries,
                max_single_bytes=max_single_bytes,
                max_unzip_total=max_unzip_total,
                skip_nested_zips=skip_nested_zips,
                allow_agent_config_files=allow_agent_config_files,
                allow_build_config_files=allow_build_config_files,
                show_names=show_names,
                extracted_total=extracted_total,
                deadline=deadline,
                budget=run_budget,
            )
            skipped_nested_count += skipped
            allowed_agent_cfg_count += zip_agent_cfg
            allowed_build_cfg_count += zip_build_cfg

        if allow_agent_config_files and allowed_agent_cfg_count > 0:
            print(
                f"::warning::allow_agent_config_files=true — {allowed_agent_cfg_count} AI agent instruction/MCP config file(s) staged. Review diffs carefully."
            )
        if allow_build_config_files and allowed_build_cfg_count > 0:
            print(
                f"::warning::allow_build_config_files=true — {allowed_build_cfg_count} build execution config file(s) staged. Review diffs carefully."
            )

        if unzipped_count >= 5 or raw_zip_bytes > 50 * 1024 * 1024:
            print(
                f"::warning::Source contains {unzipped_count} .zip archive(s) ({raw_zip_bytes} B). Archive old ZIPs or pass max_age to keep Actions fast."
            )

        violations: list[str] = []
        violation_codes: set[str] = set()
        staged_files: list[Path] = []
        for p in sorted(stage_resolved.rglob("*")):
            check_deadline(deadline)
            if p.is_file():
                staged_files.append(p)
        if len(staged_files) > max_staged_files:
            raise GuardrailError(
                f"Staged file count ({len(staged_files)}) exceeds MAX_STAGED_FILES ({max_staged_files}).",
                error_code="ZIP_FILE_COUNT_EXCEEDED",
            )
        if not unzip_archives:
            unscanned_zips = sum(1 for p in staged_files if p.suffix.lower() == ".zip")
            if unscanned_zips > 0:
                print(
                    f"::warning::unzip_archives=false — {unscanned_zips} .zip archive(s) were staged without scanning their internal contents."
                )

        total_bytes = 0
        seen_lower: dict[str, str] = {}
        seen_dirs_lower: dict[str, str] = {}

        existing_lower: dict[str, str] = {}
        existing_dirs_lower: dict[str, str] = {}
        if target_root.exists():
            target_root_resolved = target_root.resolve()
            for dirpath, dirnames, filenames in os.walk(target_root_resolved):
                check_deadline(deadline)
                dir_p = Path(dirpath)
                dirnames[:] = [
                    d for d in dirnames if d != ".git" and not (dir_p / d).is_symlink()
                ]
                for dname in dirnames:
                    dp = dir_p / dname
                    drel = dp.relative_to(target_root_resolved).as_posix()
                    existing_dirs_lower[collision_key(drel)] = drel
                for fname in filenames:
                    ep = dir_p / fname
                    if ep.is_file():
                        erel = ep.relative_to(target_root_resolved).as_posix()
                        existing_lower[collision_key(erel)] = erel

        for fp in staged_files:
            check_deadline(deadline)
            rel_path = fp.relative_to(stage_resolved)
            rel_str = rel_path.as_posix()
            rel_key = collision_key(rel_str)
            rel_disp = format_display_path(rel_str, show_names)
            ext = fp.suffix.lower()

            if has_permanent_protected_part(rel_path.parts):
                violations.append(f"[PROTECTED_PATH_BLOCKED] {rel_disp}")
                violation_codes.add("PROTECTED_PATH_BLOCKED")

            if not allow_agent_config_files and is_agent_config_path(rel_path.parts):
                violations.append(f"[AGENT_CONFIG_BLOCKED] {rel_disp}")
                violation_codes.add("AGENT_CONFIG_BLOCKED")

            if not allow_build_config_files and is_build_config_path(rel_path.parts):
                violations.append(f"[BUILD_CONFIG_BLOCKED] {rel_disp}")
                violation_codes.add("BUILD_CONFIG_BLOCKED")

            win_reason = find_windows_unsafe_reason(rel_path.parts)
            if win_reason:
                violations.append(f"[WINDOWS_UNSAFE_FILENAME:{win_reason}] {rel_disp}")
                violation_codes.add("WINDOWS_UNSAFE_FILENAME")

            for d_prefix in dir_prefixes(rel_str):
                d_key = collision_key(d_prefix)
                if d_key in seen_dirs_lower and seen_dirs_lower[d_key] != d_prefix:
                    prev_d = format_display_path(seen_dirs_lower[d_key], show_names)
                    cur_d = format_display_path(d_prefix, show_names)
                    violations.append(f"[DIR_CASE_COLLISION] {cur_d} conflicts with {prev_d}")
                    violation_codes.add("CASE_COLLISION")
                seen_dirs_lower[d_key] = d_prefix
                if d_key in existing_dirs_lower and existing_dirs_lower[d_key] != d_prefix:
                    ex_d = format_display_path(existing_dirs_lower[d_key], show_names)
                    cur_d = format_display_path(d_prefix, show_names)
                    violations.append(
                        f"[DIR_CASE_COLLISION_WITH_REPO] {cur_d} conflicts with existing {ex_d}"
                    )
                    violation_codes.add("CASE_COLLISION")
                if d_key in existing_lower:
                    ex_f = format_display_path(existing_lower[d_key], show_names)
                    cur_d = format_display_path(d_prefix, show_names)
                    violations.append(
                        f"[CASE_COLLISION_WITH_REPO] directory {cur_d} conflicts with existing file {ex_f}"
                    )
                    violation_codes.add("CASE_COLLISION")

            if rel_key in seen_lower and seen_lower[rel_key] != rel_str:
                prev_disp = format_display_path(seen_lower[rel_key], show_names)
                violations.append(f"[CASE_COLLISION] {rel_disp} conflicts with {prev_disp}")
                violation_codes.add("CASE_COLLISION")
            seen_lower[rel_key] = rel_str

            if rel_key in existing_lower and existing_lower[rel_key] != rel_str:
                ex_disp = format_display_path(existing_lower[rel_key], show_names)
                violations.append(
                    f"[CASE_COLLISION_WITH_REPO] {rel_disp} conflicts with existing {ex_disp}"
                )
                violation_codes.add("CASE_COLLISION")
            if rel_key in existing_dirs_lower:
                ex_d = format_display_path(existing_dirs_lower[rel_key], show_names)
                violations.append(
                    f"[CASE_COLLISION_WITH_REPO] file {rel_disp} conflicts with existing directory {ex_d}"
                )
                violation_codes.add("CASE_COLLISION")

            matched_sens = False
            for srx in SENSITIVE_REGEXES:
                if srx.search(fp.name):
                    violations.append(f"[SENSITIVE_NAME:{srx.pattern}] {rel_disp}")
                    violation_codes.add("SECRET_DETECTED")
                    matched_sens = True
                    break
            if not matched_sens:
                for prx in SENSITIVE_PATH_REGEXES:
                    if prx.search(rel_str):
                        violations.append(f"[SENSITIVE_PATH:{prx.pattern}] {rel_disp}")
                        violation_codes.add("SECRET_DETECTED")
                        break

            size = fp.stat().st_size
            total_bytes += size
            if size > max_single_bytes:
                violations.append(f"[SIZE>95MB:{size}B] {rel_disp}")
                violation_codes.add("SIZE_CEILING_EXCEEDED")
                continue

            # Single-pass streaming inspection: 7z/RAR check, ZIP signal sniff, magic header, and secret scan.
            repo_rel_str: str | None = None
            if repo_root is not None:
                try:
                    target_rel = target_root.resolve().relative_to(repo_root.resolve()).as_posix()
                except ValueError:
                    target_rel = ""
                repo_rel_str = rel_str if target_rel in ("", ".") else f"{target_rel}/{rel_str}"
            ignore_candidates = (
                (rel_str,) if (repo_rel_str is None or repo_rel_str == rel_str) else (rel_str, repo_rel_str)
            )
            with open(fp, "rb") as fh:
                magic_head, has_zip_signal, secret_hits, did_scan_secrets = _inspect_file_single_pass(
                    fh,
                    rel_disp,
                    ext,
                    deadline=deadline,
                )

                # Unconditional ZIP structure sniffing when a ZIP signal appeared in the single pass.
                if ext != ".zip" and has_zip_signal and is_zip_like_fileobj(fh, deadline=deadline):
                    if ext in OFFICE_ZIP_EXTS:
                        for rule_name in _scan_office_zip_fileobj(
                            fh,
                            rel_disp,
                            depth=1,
                            max_single_bytes=max_single_bytes,
                            budget=run_budget,
                        ):
                            if rule_name != "SENSITIVE_EMBEDDED_NAME" and match_ignore_rule(
                                rule_name, ignore_candidates, ignore_rules
                            ):
                                print(
                                    f"::warning::Ignore rule applied (.gdrive-sync-ignore): {rule_name} on {rel_disp}"
                                )
                                continue
                            violations.append(f"[SUSPECTED_SECRET:{rule_name}] {rel_disp}")
                            violation_codes.add("SECRET_DETECTED")
                        continue
                    raise GuardrailError(
                        f"[DISGUISED_ARCHIVE] Blocked ZIP container with non-.zip extension: {rel_disp}",
                        error_code="DISGUISED_ARCHIVE",
                    )

                if not did_scan_secrets:
                    scan_fileobj_for_secrets(fh, secret_hits, deadline=deadline)

                # Direct content scan runs before tar/gzip decoding so fake-magic plaintext reports SUSPECTED_SECRET.
                file_sha256: str | None = None
                file_secret_flagged = False
                for rule_name in secret_hits:
                    if rule_name == "GITHUB_TOKEN" and exempt_set:
                        if file_sha256 is None:
                            file_sha256 = sha256_file(fp)
                        if file_sha256 in exempt_set:
                            print(
                                f"::warning::Allowlist exemption applied (exempt_github_token_sha256 exact SHA256 match): {rel_disp}"
                            )
                            continue
                    if match_ignore_rule(rule_name, ignore_candidates, ignore_rules):
                        print(f"::warning::Ignore rule applied (.gdrive-sync-ignore): {rule_name} on {rel_disp}")
                        continue
                    violations.append(f"[SUSPECTED_SECRET:{rule_name}] {rel_disp}")
                    violation_codes.add("SECRET_DETECTED")
                    file_secret_flagged = True

                if is_zstd_archive(magic_head) or is_zstd_suffix(fp.name):
                    raise GuardrailError(
                        f"[UNSUPPORTED_ARCHIVE] Blocked unsupported zstd archive format: {rel_disp}",
                        error_code="UNSUPPORTED_ARCHIVE",
                    )

                has_tar = is_tar_suffix(fp.name) or has_tar_magic(magic_head)
                fh.seek(0)
                has_real_gz = magic_head.startswith(GZIP_MAGIC) and (has_valid_gzip_header_stream(fh) or ext == ".gz")
                has_bz2 = is_bzip2_archive(magic_head) or ext == ".bz2"
                has_xz = is_xz_archive(magic_head) or ext == ".xz"
                if has_tar or has_real_gz or has_bz2 or has_xz:
                    comp: str | None = None
                    if has_real_gz:
                        comp = "gz"
                    elif has_bz2:
                        comp = "bz2"
                    elif has_xz:
                        comp = "xz"
                    try:
                        for rule_name in _scan_tar_or_gzip_fileobj(
                            fh,
                            rel_disp,
                            is_tar=has_tar,
                            compression=comp,
                            depth=1,
                            max_single_bytes=max_single_bytes,
                            budget=run_budget,
                        ):
                            if rule_name != "SENSITIVE_EMBEDDED_NAME" and match_ignore_rule(
                                rule_name, ignore_candidates, ignore_rules
                            ):
                                print(
                                    f"::warning::Ignore rule applied (.gdrive-sync-ignore): {rule_name} on {rel_disp}"
                                )
                                continue
                            violations.append(f"[SUSPECTED_SECRET:{rule_name}] {rel_disp}")
                            violation_codes.add("SECRET_DETECTED")
                    except GuardrailError as exc:
                        if exc.error_code == "CORRUPT_ZIP" and file_secret_flagged:
                            continue
                        raise

        if violations:
            lines = ["Sync blocked by security/size/case guardrails:"]
            lines.extend(f"  - {v}" for v in violations)
            if not show_names:
                lines.append(
                    "[INFO] Filenames are redacted on public repositories when debug_listing=false."
                )
            raise GuardrailError("\n".join(lines), error_code=_pick_error_code(violation_codes))
    except Exception:
        if stage_dir.exists():
            try:
                _validate_stage_dir_safe(stage_dir, raw_dir, target_root)
                shutil.rmtree(stage_dir)
            except GuardrailError:
                pass
        raise

    elapsed = time.monotonic() - phase_start
    result = GuardrailResult(
        staged_count=len(staged_files),
        staged_bytes=total_bytes,
        unzipped_count=unzipped_count,
        skipped_nested_count=skipped_nested_count,
        elapsed_seconds=elapsed,
    )
    print(
        f"[GUARDRAILS PASS] Staged {result.staged_count} file(s), {result.staged_bytes} B, "
        f"unzipped {result.unzipped_count} archive(s), skipped_nested={result.skipped_nested_count}, 0 violations."
    )
    print(f"[TIMING] Extract & scan phase took {result.elapsed_seconds:.1f}s")
    _write_outputs(output_file, result)
    return result

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Extract ZIPs and run security guardrails.")
    parser.add_argument("--raw-dir", type=Path, default=None, help="Source directory (default: $RUNNER_TEMP/gdrive_raw)")
    parser.add_argument("--stage-dir", type=Path, default=None, help="Staging directory (default: $RUNNER_TEMP/gdrive_stage)")
    parser.add_argument("--target-root", type=Path, default=None, help="Target repo directory (default: ./$CLEAN_SUBDIR)")
    parser.add_argument("--output-file", type=Path, default=None, help="Output key=value file (default: $GITHUB_OUTPUT)")
    parser.add_argument("--unzip-archives", default=None, help="true|false (default: $UNZIP_ARCHIVES or true)")
    parser.add_argument("--debug-listing", default=None, help="true|false (default: $DEBUG_LISTING or false)")
    parser.add_argument("--skip-nested-zips", default=None, help="true|false (default: $SKIP_NESTED_ZIPS or false)")
    parser.add_argument("--allow-agent-config-files", default=None, help="true|false (default: $ALLOW_AGENT_CONFIG_FILES or false)")
    parser.add_argument("--allow-build-config-files", default=None, help="true|false (default: $ALLOW_BUILD_CONFIG_FILES or false)")
    parser.add_argument("--is-private-repo", default=None, help="true|false (default: $IS_PRIVATE_REPO or false)")
    parser.add_argument("--exempt-gh-sha256", default=None, help="Comma-separated 64-hex SHA256 allowlist")
    return parser

def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    runner_temp = os.environ.get("RUNNER_TEMP", "")
    raw_env = os.environ.get("RAW_DIR", "").strip()
    stage_env = os.environ.get("STAGE_DIR", "").strip()

    if not runner_temp and (args.raw_dir is None and not raw_env):
        print("::error::RUNNER_TEMP or --raw-dir must be set.")
        return 1

    raw_dir = args.raw_dir if args.raw_dir is not None else (Path(raw_env) if raw_env else Path(runner_temp) / "gdrive_raw")
    output_env = os.environ.get("GITHUB_OUTPUT", "").strip()
    output_file = args.output_file if args.output_file is not None else (Path(output_env) if output_env else None)

    emit_stage_dir = False
    if args.stage_dir is not None:
        stage_dir = args.stage_dir
    elif stage_env:
        stage_dir = Path(stage_env)
    elif output_file is not None and runner_temp:
        stage_dir = Path(tempfile.mkdtemp(prefix="gdrive-stage.", dir=runner_temp))
        os.chmod(stage_dir, 0o700)
        emit_stage_dir = True
    else:
        stage_dir = Path(runner_temp) / "gdrive_stage"

    clean_subdir = os.environ.get("CLEAN_SUBDIR", "").strip()
    repo_root = Path(".").resolve() if args.target_root is None else None
    target_root = args.target_root if args.target_root is not None else (Path(".") / clean_subdir if clean_subdir else Path("."))

    try:
        unzip_archives = parse_bool(
            args.unzip_archives if args.unzip_archives is not None else os.environ.get("UNZIP_ARCHIVES", "true"),
            default=True,
        )
        debug_listing = parse_bool(
            args.debug_listing if args.debug_listing is not None else os.environ.get("DEBUG_LISTING", "false"),
            default=False,
        )
        skip_nested_zips = parse_bool(
            args.skip_nested_zips if args.skip_nested_zips is not None else os.environ.get("SKIP_NESTED_ZIPS", "false"),
            default=False,
        )
        allow_agent_config_files = parse_bool(
            args.allow_agent_config_files
            if args.allow_agent_config_files is not None
            else os.environ.get("ALLOW_AGENT_CONFIG_FILES", "false"),
            default=False,
        )
        allow_build_config_files = parse_bool(
            args.allow_build_config_files
            if args.allow_build_config_files is not None
            else os.environ.get("ALLOW_BUILD_CONFIG_FILES", "false"),
            default=False,
        )
        is_private_repo = parse_bool(
            args.is_private_repo if args.is_private_repo is not None else os.environ.get("IS_PRIVATE_REPO", "false"),
            default=False,
        )
        exempt_raw = (
            args.exempt_gh_sha256
            if args.exempt_gh_sha256 is not None
            else os.environ.get("EXEMPT_GH_SHA256", "")
        )
        exempt_set = {h.strip().lower() for h in exempt_raw.split(",") if h.strip()}

        max_raw_files = int(os.environ.get("MAX_RAW_FILES_OVERRIDE", str(DEFAULT_MAX_RAW_FILES)))
        max_staged_files = int(os.environ.get("MAX_STAGED_FILES_OVERRIDE", str(DEFAULT_MAX_STAGED_FILES)))
        max_zip_entries = int(os.environ.get("MAX_ZIP_ENTRIES_OVERRIDE", str(DEFAULT_MAX_ZIP_ENTRIES)))
        max_raw_bytes = int(os.environ.get("MAX_RAW_BYTES_OVERRIDE", str(DEFAULT_MAX_RAW_BYTES)))
        max_single_bytes = int(os.environ.get("MAX_SINGLE_BYTES_OVERRIDE", str(DEFAULT_MAX_SINGLE_BYTES)))
        max_unzip_total = int(os.environ.get("MAX_UNZIP_TOTAL_OVERRIDE", str(DEFAULT_MAX_UNZIP_TOTAL)))
        scan_timeout_sec = float(os.environ.get("SCAN_TIMEOUT_SEC_OVERRIDE", str(DEFAULT_SCAN_TIMEOUT_SEC)))

        run_guardrails(
            raw_dir=raw_dir,
            stage_dir=stage_dir,
            target_root=target_root,
            repo_root=repo_root,
            unzip_archives=unzip_archives,
            debug_listing=debug_listing,
            skip_nested_zips=skip_nested_zips,
            allow_agent_config_files=allow_agent_config_files,
            allow_build_config_files=allow_build_config_files,
            is_private_repo=is_private_repo,
            exempt_gh_sha256=exempt_set,
            max_raw_files=max_raw_files,
            max_staged_files=max_staged_files,
            max_zip_entries=max_zip_entries,
            max_raw_bytes=max_raw_bytes,
            max_single_bytes=max_single_bytes,
            max_unzip_total=max_unzip_total,
            scan_timeout_sec=scan_timeout_sec,
            output_file=output_file,
        )
        if emit_stage_dir and output_file is not None:
            with open(output_file, "a", encoding="utf-8") as fh:
                fh.write(f"stage_dir={stage_dir}\n")
    except GuardrailError as exc:
        _write_error_code(output_file, exc.error_code)
        lines = str(exc).splitlines()
        print(f"::error::{safe_log_str(lines[0])}")
        for line in lines[1:]:
            print(safe_log_str(line))
        return 1
    except ValueError as exc:
        _write_error_code(output_file, "INVALID_INPUT")
        print(f"::error::Invalid guardrails configuration: {safe_log_str(str(exc))}")
        return 1
    except OSError as exc:
        _write_error_code(output_file, "GUARDRAIL_BLOCKED")
        print(f"::error::Filesystem error during guardrails: {safe_log_str(str(exc))}")
        return 1
    return 0
