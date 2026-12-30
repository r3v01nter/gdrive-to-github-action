#!/usr/bin/env python3
"""Split guardrail test suite: GuardrailsCoreTestSuite."""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
import os
import pathlib
import random
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
import zlib
from unittest import mock

_TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _guardrails_test_base import *  # noqa: E402,F401,F403
from _guardrails_test_base import GuardrailsTestBase  # noqa: E402


class GuardrailsCoreTestSuite(GuardrailsTestBase):
    def test_public_repo_redaction_and_safe_log_str(self):
        self.assertEqual(guardrails.safe_log_str("::error::spoof\nline2"), r"\::error::spoof\x0aline2")

        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "private_diary.md").write_text("tok=" + FAKE_GH, encoding="utf-8")

        with self.assertRaises(guardrails.GuardrailError) as pub_ctx:
            self._run_case(setup, is_private_repo=False, debug_listing=False)
        self.assertNotIn("private_diary.md", str(pub_ctx.exception))
        self.assertIn("<redacted:", str(pub_ctx.exception))

        with self.assertRaises(guardrails.GuardrailError) as priv_ctx:
            self._run_case(setup, is_private_repo=True, debug_listing=False)
        self.assertIn("private_diary.md", str(priv_ctx.exception))

    def test_unzip_disabled_warns_about_unscanned_zip(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "archive.zip", "w") as zf:
                zf.writestr("inside.md", "# inside")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = self._run_case(setup, unzip_archives=False)
        self.assertEqual(res.staged_count, 1)
        self.assertEqual(res.unzipped_count, 0)
        self.assertIn("::warning::unzip_archives=false", buf.getvalue())

    def test_root_scan_prunes_git_dir(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            (target_dir / ".git" / "objects" / "aa").mkdir(parents=True)
            (target_dir / ".git" / "objects" / "aa" / "bbcc").write_bytes(b"obj")
            (target_dir / "README.md").write_text("# Root", encoding="utf-8")
            (raw_dir / "note.md").write_text("# Incoming", encoding="utf-8")

            visited_dirs: list[str] = []
            real_walk = os.walk

            def spy_walk(top, *args, **kwargs):
                for dirpath, dirnames, filenames in real_walk(top, *args, **kwargs):
                    visited_dirs.append(dirpath)
                    yield dirpath, dirnames, filenames

            with mock.patch.object(guardrails.os, "walk", side_effect=spy_walk):
                res = guardrails.run_guardrails(raw_dir, stage_dir, target_dir)

            self.assertEqual(res.staged_count, 1)
            for d in visited_dirs:
                self.assertNotIn(".git", pathlib.Path(d).parts)

            # Regular root files are still scanned for Windows case collisions.
            (raw_dir / "readme.md").write_text("collision", encoding="utf-8")
            with self.assertRaisesRegex(guardrails.GuardrailError, "CASE_COLLISION_WITH_REPO"):
                guardrails.run_guardrails(raw_dir, stage_dir, target_dir)

    def test_post_download_raw_bytes_ceiling(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "big.txt").write_bytes(b"A" * 2048)

        with self.assertRaisesRegex(guardrails.GuardrailError, "MAX_RAW_BYTES") as ctx:
            self._run_case(setup, max_raw_bytes=1024)
        self.assertEqual(ctx.exception.error_code, "SIZE_CEILING_EXCEEDED")

    def test_cli_invocation_writes_github_output_and_error_code(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "gdrive_raw"
            target_dir = td_path / "repo"
            out_file = td_path / "gh_output.txt"
            raw_dir.mkdir()
            target_dir.mkdir()
            (raw_dir / "hello.md").write_text("# Hello", encoding="utf-8")

            env = dict(os.environ)
            env["RUNNER_TEMP"] = str(td_path)
            env["GITHUB_OUTPUT"] = str(out_file)
            env["UNZIP_ARCHIVES"] = "true"
            env["DEBUG_LISTING"] = "false"
            env["SKIP_NESTED_ZIPS"] = "false"
            env["ALLOW_AGENT_CONFIG_FILES"] = "false"
            env["IS_PRIVATE_REPO"] = "false"
            env["EXEMPT_GH_SHA256"] = ""
            env["CLEAN_SUBDIR"] = ""

            proc = subprocess.run(
                [sys.executable, str(GUARDRAILS_PATH)],
                cwd=str(target_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            out_txt = out_file.read_text(encoding="utf-8")
            self.assertIn("staged_count=1", out_txt)
            self.assertIn("staged_bytes=7", out_txt)
            self.assertIn("unzipped_count=0", out_txt)
            self.assertIn("skipped_nested_count=0", out_txt)

            # Corrupt ZIP via CLI must emit error_code=CORRUPT_ZIP
            out_file.write_text("", encoding="utf-8")
            (raw_dir / "broken.zip").write_text("not a zip", encoding="utf-8")
            proc2 = subprocess.run(
                [sys.executable, str(GUARDRAILS_PATH)],
                cwd=str(target_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc2.returncode, 0)
            self.assertIn("error_code=CORRUPT_ZIP", out_file.read_text(encoding="utf-8"))
            self.assertNotIn("broken.zip", proc2.stdout + proc2.stderr)

    def test_validate_stage_dir_safe_blocks_dangerous_paths(self):
        from guardrails_lib import scanner as gs

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            (raw_dir / "note.md").write_text("safe\n", encoding="utf-8")
            sentinel_parent = td_path / "sentinel.txt"
            sentinel_parent.write_text("KEEP_PARENT", encoding="utf-8")
            sentinel_target = target_dir / "keep_target.txt"
            sentinel_target.write_text("KEEP_TARGET", encoding="utf-8")

            # stage_dir == raw_dir parent, raw_dir itself, target_dir, cwd, home, system dir
            for bad_stage in (td_path, raw_dir, target_dir, pathlib.Path.cwd(), pathlib.Path.home(), pathlib.Path("/etc")):
                with self.subTest(bad_stage=str(bad_stage)):
                    with self.assertRaises(guardrails.GuardrailError) as ctx:
                        gs._validate_stage_dir_safe(bad_stage, raw_dir, target_dir)
                    self.assertEqual(ctx.exception.error_code, "INVALID_INPUT")

            # Confirm run_guardrails refuses to wipe raw_dir.parent and preserves sentinel files
            with self.assertRaises(guardrails.GuardrailError) as ctx_run:
                guardrails.run_guardrails(raw_dir, td_path, target_dir)
            self.assertEqual(ctx_run.exception.error_code, "INVALID_INPUT")
            self.assertTrue(sentinel_parent.is_file())
            self.assertTrue((raw_dir / "note.md").is_file())
            self.assertTrue(sentinel_target.is_file())

            # Symlink stage_dir refused without touching symlink target
            real_stage_target = td_path / "real_stage_target"
            real_stage_target.mkdir()
            sentinel_sym = real_stage_target / "keep_sym.txt"
            sentinel_sym.write_text("KEEP_SYM", encoding="utf-8")
            sym_stage = td_path / "sym_stage"
            try:
                os.symlink(real_stage_target, sym_stage)
            except (OSError, NotImplementedError):
                return
            with self.assertRaises(guardrails.GuardrailError) as ctx_sym:
                guardrails.run_guardrails(raw_dir, sym_stage, target_dir)
            self.assertEqual(ctx_sym.exception.error_code, "INVALID_INPUT")
            self.assertTrue(sentinel_sym.is_file())

    def test_deadline_enforced_during_extract_copy_and_cleans_stage(self):
        import time as _time
        from guardrails_lib import archives as ga
        from guardrails_lib import scanner as gs

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()

            # 1. Expired deadline inside safe_extract_zip fails with SCAN_TIMEOUT and writes zero files
            zpath = raw_dir / "sample.zip"
            with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.txt", b"A" * (200 * 1024))
            stage_dir.mkdir()
            with self.assertRaises(guardrails.GuardrailError) as ctx_exp:
                ga.safe_extract_zip(
                    zpath,
                    stage_dir,
                    stage_dir,
                    {},
                    {},
                    {},
                    max_staged_files=100,
                    max_single_bytes=1024 * 1024,
                    max_unzip_total=2 * 1024 * 1024,
                    skip_nested_zips=False,
                    allow_agent_config_files=False,
                    show_names=True,
                    extracted_total=0,
                    deadline=_time.monotonic() - 1.0,
                )
            self.assertEqual(ctx_exp.exception.error_code, "SCAN_TIMEOUT")
            self.assertEqual(list(stage_dir.rglob("*")), [])

            # 2. Mid-stream timeout inside safe_extract_zip unlinks partial file
            calls = {"n": 0}
            def fail_on_4th(deadline):
                calls["n"] += 1
                if calls["n"] >= 4:
                    raise guardrails.GuardrailError("timeout", error_code="SCAN_TIMEOUT")
            with mock.patch.object(ga, "check_deadline", side_effect=fail_on_4th):
                with self.assertRaises(guardrails.GuardrailError) as ctx_mid_z:
                    ga.safe_extract_zip(
                        zpath,
                        stage_dir,
                        stage_dir,
                        {},
                        {},
                        {},
                        max_staged_files=100,
                        max_single_bytes=1024 * 1024,
                        max_unzip_total=2 * 1024 * 1024,
                        skip_nested_zips=False,
                        allow_agent_config_files=False,
                        show_names=True,
                        extracted_total=0,
                        deadline=_time.monotonic() + 60.0,
                    )
            self.assertEqual(ctx_mid_z.exception.error_code, "SCAN_TIMEOUT")
            self.assertEqual(list(stage_dir.rglob("*")), [])

            # 3. Mid-copy timeout inside run_guardrails cleans stage_dir completely
            zpath.unlink()
            (raw_dir / "big_loose.bin").write_bytes(b"B" * (200 * 1024))
            copy_calls = {"n": 0}
            def fail_copy_midway(deadline):
                copy_calls["n"] += 1
                if copy_calls["n"] >= 5:
                    raise guardrails.GuardrailError("copy timeout", error_code="SCAN_TIMEOUT")
            with mock.patch.object(gs, "check_deadline", side_effect=fail_copy_midway):
                with self.assertRaises(guardrails.GuardrailError) as ctx_mid_c:
                    guardrails.run_guardrails(raw_dir, stage_dir, target_dir, scan_timeout_sec=60.0)
            self.assertEqual(ctx_mid_c.exception.error_code, "SCAN_TIMEOUT")
            self.assertFalse(stage_dir.exists())

            # 4. Tiny wall-clock deadline fails closed with SCAN_TIMEOUT and leaves no partial stage
            with self.assertRaises(guardrails.GuardrailError) as ctx_real:
                guardrails.run_guardrails(raw_dir, stage_dir, target_dir, scan_timeout_sec=1e-9)
            self.assertEqual(ctx_real.exception.error_code, "SCAN_TIMEOUT")
            self.assertFalse(stage_dir.exists())

    def test_single_pass_binary_throughput_over_20mbs(self):
        from guardrails_lib import scanner as gs

        payload = random.Random(20261230).randbytes(16 * 1024 * 1024)
        with tempfile.TemporaryDirectory() as td:
            fp = pathlib.Path(td) / "benign_16m.bin"
            fp.write_bytes(payload)
            t0 = time.monotonic()
            with open(fp, "rb") as fh:
                _magic, has_zip, hits, did_scan = gs._inspect_file_single_pass(
                    fh, "benign_16m.bin", ".bin", deadline=None
                )
            elapsed = time.monotonic() - t0
            throughput = 16.0 / max(elapsed, 1e-6)
            print(f"\n[PERF] 16 MiB benign random binary single-pass: {elapsed:.3f}s ({throughput:.1f} MB/s)")
            self.assertFalse(has_zip)
            self.assertEqual(hits, [])
            self.assertTrue(did_scan)
            self.assertLess(elapsed, 2.5)

    def test_single_pass_opens_file_once_and_preserves_priorities(self):
        import builtins

        # 1. Benign non-container binary opened strictly once during guardrails inspection
        target_name = "single_open.bin"
        open_count = 0
        real_open = builtins.open

        def counting_open(file, *args, **kwargs):
            nonlocal open_count
            if pathlib.Path(file).name == target_name and (not args or "r" in str(args[0])):
                open_count += 1
            return real_open(file, *args, **kwargs)

        data = random.Random(7).randbytes(128 * 1024)

        def setup_single(raw: pathlib.Path, target: pathlib.Path):
            (raw / target_name).write_bytes(data)

        with mock.patch("builtins.open", side_effect=counting_open):
            res = self._run_case(setup_single)
        self.assertEqual(res.staged_count, 1)
        # 1 read inside _copy_file_with_deadline + 1 read inside _inspect_file_single_pass == 2 total
        self.assertEqual(open_count, 2)

        # 2. UNSUPPORTED_ARCHIVE beats DISGUISED_ARCHIVE and SECRET_DETECTED
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a.txt", ("tok=" + FAKE_GH).encode("utf-8"))
        disguised_plus_7z = buf.getvalue() + b"7z\xbc\xaf\x27\x1c" + b"\x00" * 16

        def setup_prio(raw: pathlib.Path, target: pathlib.Path):
            (raw / "combo.md").write_bytes(disguised_plus_7z)

        with self.assertRaises(guardrails.GuardrailError) as ctx_p:
            self._run_case(setup_prio)
        self.assertEqual(ctx_p.exception.error_code, "UNSUPPORTED_ARCHIVE")

        # 3. Fake gzip magic + plaintext secret still reports SECRET_DETECTED before CORRUPT_ZIP
        def setup_fake_gz(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fake.gz").write_bytes(b"\x1f\x8b\x08\x00" + b" " * 12 + ("tok=" + FAKE_GH).encode("utf-8"))

        with self.assertRaises(guardrails.GuardrailError) as ctx_gz:
            self._run_case(setup_fake_gz)
        self.assertEqual(ctx_gz.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_gz.exception))

        # 4. exempt_github_token_sha256 exact match still passes in single-pass flow
        tok_bytes = ("fixture=" + FAKE_GH + "\n").encode("utf-8")
        digest = hashlib.sha256(tok_bytes).hexdigest()

        def setup_exempt(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fixture.txt").write_bytes(tok_bytes)

        self.assertEqual(self._run_case(setup_exempt, exempt_gh_sha256={digest}).staged_count, 1)

    def test_global_scan_budget_across_multiple_containers(self):
        # 4 gzipped files each expanding to 300 KiB (< 1 MiB individually, 1200 KiB > 1 MiB combined)
        gz_blob = gzip.compress(b"A" * (300 * 1024))

        def setup_multi_gz(raw: pathlib.Path, target: pathlib.Path):
            for idx in range(4):
                (raw / f"part_{idx}.gz").write_bytes(gz_blob)

        with self.assertRaises(guardrails.GuardrailError) as ctx_gz:
            self._run_case(
                setup_multi_gz,
                max_single_bytes=512 * 1024,
                max_unzip_total=1024 * 1024,
            )
        self.assertEqual(ctx_gz.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # Mix of 2 .docx + 2 .gz containers each expanding to 300 KiB -> combined exceeds 1 MiB
        docx_buf = io.BytesIO()
        with zipfile.ZipFile(docx_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("word/document.xml", b"X" * (300 * 1024))
        docx_blob = docx_buf.getvalue()

        def setup_mixed(raw: pathlib.Path, target: pathlib.Path):
            for idx in range(2):
                (raw / f"doc_{idx}.docx").write_bytes(docx_blob)
                (raw / f"arc_{idx}.gz").write_bytes(gz_blob)

        with self.assertRaises(guardrails.GuardrailError) as ctx_mix:
            self._run_case(
                setup_mixed,
                max_single_bytes=512 * 1024,
                max_unzip_total=1024 * 1024,
            )
        self.assertEqual(ctx_mix.exception.error_code, "SIZE_CEILING_EXCEEDED")

    def test_global_scan_budget_includes_zip_extraction_bytes(self):
        # ZIP extracts 600 KiB and .gz expands 600 KiB; individually < 1 MiB, combined 1200 KiB > 1 MiB
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("payload.txt", b"Z" * (600 * 1024))
        zip_blob = zip_buf.getvalue()
        gz_blob = gzip.compress(b"G" * (600 * 1024))

        def setup_combo(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bundle.zip").write_bytes(zip_blob)
            (raw / "extra.gz").write_bytes(gz_blob)

        with self.assertRaises(guardrails.GuardrailError) as ctx:
            self._run_case(
                setup_combo,
                max_single_bytes=800 * 1024,
                max_unzip_total=1024 * 1024,
            )
        self.assertEqual(ctx.exception.error_code, "SIZE_CEILING_EXCEEDED")

    def test_single_pass_utf16_and_large_overlap_boundary(self):
        boundary = 1024 * 1024
        tok_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        # Place secret straddling the 1 MiB chunk boundary inside a valid UTF-8 doc
        utf8_cross = b"A" * (boundary - 10) + tok_bytes + b"B" * 1024

        def setup_u8(raw: pathlib.Path, target: pathlib.Path):
            (raw / "cross_u8.txt").write_bytes(utf8_cross)

        with self.assertRaises(guardrails.GuardrailError) as ctx_u8:
            self._run_case(setup_u8, max_single_bytes=4 * 1024 * 1024)
        self.assertEqual(ctx_u8.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_u8.exception))

        # Place UTF-16LE secret straddling the 1 MiB chunk boundary inside random binary
        rng = random.Random(99)
        u16_tok = ("tok=" + FAKE_GH).encode("utf-16-le")
        bin_cross = rng.randbytes(boundary - 12) + u16_tok + rng.randbytes(1024)

        def setup_u16(raw: pathlib.Path, target: pathlib.Path):
            (raw / "cross_u16.bin").write_bytes(bin_cross)

        with self.assertRaises(guardrails.GuardrailError) as ctx_u16:
            self._run_case(setup_u16, max_single_bytes=4 * 1024 * 1024)
        self.assertEqual(ctx_u16.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_u16.exception))


if __name__ == "__main__":
    unittest.main()
