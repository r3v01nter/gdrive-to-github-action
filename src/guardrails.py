#!/usr/bin/env python3
"""Backwards-compatible CLI and import facade for ``src/guardrails_lib``.

Delegates all scanning, archive inspection, and path-policy logic to the
modular standard-library-only ``guardrails_lib`` package while preserving
every public symbol previously imported from ``guardrails``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_SRC_DIR = str(Path(__file__).resolve().parent)
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import guardrails_lib as _lib  # noqa: E402
from guardrails_lib import (  # noqa: E402,F401
    DEFAULT_MAX_RAW_BYTES,
    DEFAULT_MAX_RAW_FILES,
    DEFAULT_MAX_SINGLE_BYTES,
    DEFAULT_MAX_STAGED_FILES,
    DEFAULT_MAX_UNZIP_TOTAL,
    DEFAULT_MAX_ZIP_ENTRIES,
    DEFAULT_SCAN_TIMEOUT_SEC,
    MAX_CONTAINER_DEPTH,
    GuardrailError,
    GuardrailResult,
    ScanBudget,
    build_parser,
    check_deadline,
    check_target_ancestors,
    collision_key,
    contains_unsupported_archive_magic,
    decode_zip_name,
    detect_text_encoding,
    dir_prefixes,
    ensure_parent_dirs,
    find_windows_unsafe_reason,
    format_display_path,
    has_embedded_unsupported_archive,
    has_permanent_protected_part,
    has_tar_magic,
    has_valid_gzip_header_stream,
    is_agent_config_path,
    is_ascii_magic_binary,
    is_build_config_path,
    is_gzip_archive,
    is_high_signal_secret_value,
    is_id3v2_audio,
    is_jpeg_image,
    is_known_binary_header,
    is_pe_executable,
    is_tar_suffix,
    is_valid_jwt_candidate,
    is_zip_like_file,
    is_zip_like_fileobj,
    main,
    normalize_for_scan,
    parse_bool,
    preflight_zip_entry_count,
    register_staged_path,
    run_guardrails,
    safe_extract_zip,
    safe_log_str,
    scan_binary_runs,
    scan_bytes_streaming,
    scan_file_for_secrets,
    scan_fileobj_for_secrets,
    scan_office_zip_readonly,
    scan_tar_or_gzip_readonly,
    scan_text_for_hits,
    sha256_file,
    shannon_entropy,
    strip_zero_width_bytes,
)

__all__ = ["os", *_lib.__all__]

if __name__ == "__main__":
    sys.exit(main())
