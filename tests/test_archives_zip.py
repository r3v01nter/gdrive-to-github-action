#!/usr/bin/env python3
"""Split guardrail test suite: ArchivesZipTestSuite."""

from __future__ import annotations

import gzip
import io
import pathlib
import stat
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib
from unittest import mock

_TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _guardrails_test_base import FAKE_GH, GuardrailsTestBase, guardrails  # noqa: E402


class ArchivesZipTestSuite(GuardrailsTestBase):
    def test_zip_symlink_blocked(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "sym.zip", "w") as zf:
                info = zipfile.ZipInfo("link.txt")
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(info, "/etc/passwd")

        with self.assertRaisesRegex(guardrails.GuardrailError, "symlink"):
            self._run_case(setup)

    def test_zip_nested_block_and_skip(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as izf:
                izf.writestr(".env", "SECRET=1")
            with zipfile.ZipFile(raw / "outer.zip", "w") as ozf:
                ozf.writestr("clean.md", "# clean")
                ozf.writestr("nested/inner.zip", inner.getvalue())

        with self.assertRaisesRegex(guardrails.GuardrailError, "nested zip archive"):
            self._run_case(setup)

        res = self._run_case(setup, skip_nested_zips=True)
        self.assertEqual(res.staged_count, 1)
        self.assertEqual(res.skipped_nested_count, 1)

    def test_zip_gbk_chinese_filename(self):
        # Build a genuine legacy non-UTF-8 (flag_bits & 0x800 == 0) GBK-encoded ZIP archive.
        filename_bytes = "中文测试.md".encode("gbk")
        payload = "# 中文".encode()
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        local_hdr = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, 0, 0, 0, 0, crc, len(payload), len(payload), len(filename_bytes), 0,
        )
        cd_offset = len(local_hdr) + len(filename_bytes) + len(payload)
        cd_hdr = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, 0, 0, 0, 0, crc, len(payload), len(payload),
            len(filename_bytes), 0, 0, 0, 0, 0, 0,
        )
        eocd = struct.pack(
            "<IHHHHIIH",
            0x06054B50, 0, 0, 1, 1, len(cd_hdr) + len(filename_bytes), cd_offset, 0,
        )
        raw_zip = local_hdr + filename_bytes + payload + cd_hdr + filename_bytes + eocd

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            (raw_dir / "zh.zip").write_bytes(raw_zip)
            res = guardrails.run_guardrails(raw_dir, stage_dir, target_dir)
            self.assertEqual(res.staged_count, 1)
            self.assertTrue((stage_dir / "中文测试.md").is_file())
            self.assertEqual((stage_dir / "中文测试.md").read_text(encoding="utf-8"), "# 中文")

    def test_zip_stream_bomb_limit(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "big.zip", "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("inflate.txt", b"A" * 200000)

        with self.assertRaisesRegex(guardrails.GuardrailError, "exceeded ceiling") as ctx:
            self._run_case(setup, max_unzip_total=100000)
        self.assertEqual(ctx.exception.error_code, "SIZE_CEILING_EXCEEDED")

    def test_zip_file_count_bomb_blocked_before_full_extraction(self):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            with zipfile.ZipFile(raw_dir / "many.zip", "w") as zf:
                for idx in range(20):
                    zf.writestr(f"f_{idx:02d}.txt", "x")

            with self.assertRaisesRegex(guardrails.GuardrailError, "MAX_STAGED_FILES") as ctx:
                guardrails.run_guardrails(raw_dir, stage_dir, target_dir, max_staged_files=10)
            self.assertEqual(ctx.exception.error_code, "ZIP_FILE_COUNT_EXCEEDED")
            extracted = [p for p in stage_dir.rglob("*") if p.is_file()]
            self.assertLessEqual(len(extracted), 10)

    def test_corrupt_zip_blocked_with_guardrail_error(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "corrupt.zip").write_text("not a real zip archive", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "invalid/corrupt zip archive") as ctx:
            self._run_case(setup)
        self.assertEqual(ctx.exception.error_code, "CORRUPT_ZIP")

    def test_encrypted_zip_blocked_with_guardrail_error(self):
        filename_bytes = b"secret.md"
        payload = b"# hidden"
        crc = zlib.crc32(payload) & 0xFFFFFFFF
        enc_flag = 0x1
        local_hdr = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 20, enc_flag, 0, 0, 0, crc, len(payload), len(payload), len(filename_bytes), 0,
        )
        cd_offset = len(local_hdr) + len(filename_bytes) + len(payload)
        cd_hdr = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 20, 20, enc_flag, 0, 0, 0, crc, len(payload), len(payload),
            len(filename_bytes), 0, 0, 0, 0, 0, 0,
        )
        eocd = struct.pack(
            "<IHHHHIIH",
            0x06054B50, 0, 0, 1, 1, len(cd_hdr) + len(filename_bytes), cd_offset, 0,
        )
        encrypted_zip = local_hdr + filename_bytes + payload + cd_hdr + filename_bytes + eocd

        def setup_flag(raw: pathlib.Path, target: pathlib.Path):
            (raw / "encrypted.zip").write_bytes(encrypted_zip)

        with self.assertRaisesRegex(guardrails.GuardrailError, "encrypted") as ctx:
            self._run_case(setup_flag)
        self.assertEqual(ctx.exception.error_code, "ENCRYPTED_ZIP")

        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            with zipfile.ZipFile(raw_dir / "pw.zip", "w") as zf:
                zf.writestr("locked.md", "hidden")
            with mock.patch.object(
                zipfile.ZipFile,
                "open",
                side_effect=RuntimeError("File 'locked.md' is encrypted, password required for extraction"),
            ):
                with self.assertRaisesRegex(guardrails.GuardrailError, "encrypted") as ctx2:
                    guardrails.run_guardrails(raw_dir, stage_dir, target_dir)
                self.assertEqual(ctx2.exception.error_code, "ENCRYPTED_ZIP")

    def test_not_implemented_zip_compression_mapped_to_guardrail_error(self):
        # Case 1: compress_type == 99 (WinZip AES-256) -> ENCRYPTED_ZIP
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            with zipfile.ZipFile(raw_dir / "aes.zip", "w") as zf:
                zf.writestr("aes.md", "hidden")
            real_infolist = zipfile.ZipFile.infolist

            def fake_aes_infolist(self):
                infos = real_infolist(self)
                for i in infos:
                    i.compress_type = 99
                return infos

            with mock.patch.object(zipfile.ZipFile, "infolist", fake_aes_infolist):
                with mock.patch.object(zipfile.ZipFile, "open", side_effect=NotImplementedError("compression type 99 (AES)")):
                    with self.assertRaisesRegex(guardrails.GuardrailError, "encrypted") as ctx:
                        guardrails.run_guardrails(raw_dir, stage_dir, target_dir)
                    self.assertEqual(ctx.exception.error_code, "ENCRYPTED_ZIP")

        # Case 2: unsupported non-encrypted compression (e.g. Deflate64) -> CORRUPT_ZIP
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            with zipfile.ZipFile(raw_dir / "d64.zip", "w") as zf:
                zf.writestr("d64.md", "data")
            with mock.patch.object(zipfile.ZipFile, "open", side_effect=NotImplementedError("compression type 9 (deflate64)")):
                with self.assertRaisesRegex(guardrails.GuardrailError, "unsupported/corrupt zip compression") as ctx2:
                    guardrails.run_guardrails(raw_dir, stage_dir, target_dir)
                self.assertEqual(ctx2.exception.error_code, "CORRUPT_ZIP")

    def test_m12_zip_preflight_eocd_and_20000_dir_bomb(self):
        # Synthetic EOCD claiming 15,000 entries rejected BEFORE zipfile.ZipFile()
        fake_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 15000, 15000, 0, 0, 0)

        def setup_eocd(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof_eocd.zip").write_bytes(fake_eocd)

        with mock.patch.object(zipfile, "ZipFile", side_effect=AssertionError("ZipFile must not be opened before EOCD preflight")):
            with self.assertRaises(guardrails.GuardrailError) as ctx:
                self._run_case(setup_eocd, max_zip_entries=10000)
            self.assertEqual(ctx.exception.error_code, "ZIP_FILE_COUNT_EXCEEDED")

        # Real 20,000-directory-entry ZIP bomb blocked by preflight EOCD check
        def setup_dir_bomb(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "dirbomb.zip", "w", zipfile.ZIP_STORED) as zf:
                for idx in range(20000):
                    zf.writestr(f"d{idx}/", b"")

        with self.assertRaises(guardrails.GuardrailError) as ctx2:
            self._run_case(setup_dir_bomb, max_zip_entries=10000)
        self.assertEqual(ctx2.exception.error_code, "ZIP_FILE_COUNT_EXCEEDED")

    def test_task21_sfx_zip_all_exts_recursive_containers_and_offset_magics(self):
        def _zip_bytes(entries: dict[str, bytes]) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                for k, v in entries.items():
                    zf.writestr(k, v)
            return buf.getvalue()

        plain_zip = _zip_bytes({"hello.txt": b"clean"})
        secret_zip = _zip_bytes({"leak.txt": ("tok=" + FAKE_GH).encode()})

        # Disguised ZIPs including prepended text/binary SFX ZIPs across text & jar extensions
        sfx_cases = (
            ("bundle.md", plain_zip),
            ("bundle_sfx.md", b"# Markdown intro\nSome prose before zip\n" + plain_zip),
            ("bundle_sfx.txt", b"\x00\x01\x02\x03BINARY_PREFIX" + plain_zip),
            ("inner_sfx.jar", b"#!/bin/sh\necho sfx\n" + plain_zip),
        )
        for fname, blob in sfx_cases:
            with self.subTest(disguised=fname):
                def setup_disg(raw: pathlib.Path, target: pathlib.Path, fn=fname, b=blob):
                    (raw / fn).write_bytes(b)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_disg)
                self.assertEqual(ctx.exception.error_code, "DISGUISED_ARCHIVE")

        # Clean .docx passes deep read-only scan
        clean_docx = _zip_bytes({"word/document.xml": b"<w:t>Hello world</w:t>"})
        def setup_clean_docx(raw: pathlib.Path, target: pathlib.Path):
            (raw / "clean.docx").write_bytes(clean_docx)
        self.assertEqual(self._run_case(setup_clean_docx).staged_count, 1)

        # Spoofed/corrupt EOCD where cd_offset + cd_size exceeds file size -> CORRUPT_ZIP
        bad_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, 500, 500, 0)
        def setup_bad_eocd(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof.zip").write_bytes(bad_eocd)
        with self.assertRaises(guardrails.GuardrailError) as ctx_eocd:
            self._run_case(setup_bad_eocd)
        self.assertEqual(ctx_eocd.exception.error_code, "CORRUPT_ZIP")

        # Depth 2/3 recursive container secret detection
        docx_with_zip = _zip_bytes({
            "word/document.xml": b"<w:t>innocent</w:t>",
            "word/embeddings/inner.zip": secret_zip,
        })
        def setup_docx_zip(raw: pathlib.Path, target: pathlib.Path):
            (raw / "nested.docx").write_bytes(docx_with_zip)
        with self.assertRaises(guardrails.GuardrailError) as ctx_dz:
            self._run_case(setup_docx_zip)
        self.assertEqual(ctx_dz.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_dz.exception))

        secret_docx = _zip_bytes({"word/document.xml": f"<w:t>{FAKE_GH}</w:t>".encode()})
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("docs/secret.docx")
            ti.size = len(secret_docx)
            tf.addfile(ti, io.BytesIO(secret_docx))
        def setup_targz_docx(raw: pathlib.Path, target: pathlib.Path):
            (raw / "pack.tar.gz").write_bytes(tar_buf.getvalue())
        with self.assertRaises(guardrails.GuardrailError) as ctx_tgd:
            self._run_case(setup_targz_docx)
        self.assertEqual(ctx_tgd.exception.error_code, "SECRET_DETECTED")

        def setup_gz_zip(raw: pathlib.Path, target: pathlib.Path):
            (raw / "wrapped.gz").write_bytes(gzip.compress(secret_zip))
        with self.assertRaises(guardrails.GuardrailError) as ctx_gz:
            self._run_case(setup_gz_zip)
        self.assertEqual(ctx_gz.exception.error_code, "SECRET_DETECTED")

        # Depth 4 nesting (a.gz -> b.gz -> c.gz -> d.gz) fails closed with DISGUISED_ARCHIVE
        deep = b"harmless"
        for _ in range(4):
            deep = gzip.compress(deep)
        def setup_deep_gz(raw: pathlib.Path, target: pathlib.Path):
            (raw / "a.gz").write_bytes(deep)
        with self.assertRaises(guardrails.GuardrailError) as ctx_deep:
            self._run_case(setup_deep_gz)
        self.assertEqual(ctx_deep.exception.error_code, "DISGUISED_ARCHIVE")

        # Non-zero offset 7z and RAR magics -> UNSUPPORTED_ARCHIVE
        for fname, blob in (
            ("offset7z.bin", b"HEADER_PREFIX_1234" + b"7z\xbc\xaf\x27\x1c\x00\x04"),
            ("offsetrar.bin", b"PREFIX_BYTES_" + b"Rar!\x1a\x07\x01\x00\xaa"),
        ):
            with self.subTest(offset_magic=fname):
                def setup_off(raw: pathlib.Path, target: pathlib.Path, fn=fname, b=blob):
                    (raw / fn).write_bytes(b)

                with self.assertRaises(guardrails.GuardrailError) as ctx_off:
                    self._run_case(setup_off)
                self.assertEqual(ctx_off.exception.error_code, "UNSUPPORTED_ARCHIVE")

    def test_task22_strict_eocd_confusion_muse_70k_sfx_and_3layer_nested(self):
        def _zip_bytes(entries: dict[str, bytes], *, comment: bytes = b"", force_zip64: bool = False) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, allowZip64=force_zip64) as zf:
                for k, v in entries.items():
                    zi = zipfile.ZipInfo(k)
                    if force_zip64:
                        zf.writestr(zi, v, compress_type=zipfile.ZIP_DEFLATED, compresslevel=None)
                    else:
                        zf.writestr(zi, v)
                zf.comment = comment
            return buf.getvalue()

        def _with_comment(zip_blob: bytes, new_comment: bytes) -> bytes:
            pos = zip_blob.rfind(b"PK\x05\x06")
            assert pos != -1
            return zip_blob[: pos + 20] + struct.pack("<H", len(new_comment)) + new_comment

        def _build_zip64_single_file(name: str, payload: bytes, comment: bytes = b"") -> bytes:
            fn = name.encode()
            crc = zlib.crc32(payload) & 0xFFFFFFFF
            local_hdr = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, 45, 0x800, 0, 0, 0, crc, len(payload), len(payload), len(fn), 0,
            )
            cd_start = len(local_hdr) + len(fn) + len(payload)
            cd_hdr = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 45, 45, 0x800, 0, 0, 0, crc, len(payload), len(payload),
                len(fn), 0, 0, 0, 0, 0, 0,
            )
            cd_size = len(cd_hdr) + len(fn)
            eocd64_off = cd_start + cd_size
            eocd64 = struct.pack(
                "<IQHHIIQQQQ",
                0x06064B50, 44, 45, 45, 0, 0, 1, 1, cd_size, cd_start,
            )
            loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, len(comment),
            )
            return local_hdr + fn + payload + cd_hdr + fn + eocd64 + loc64 + eocd + comment

        secret_bytes = ("tok=" + FAKE_GH).encode()
        fake_empty_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 0, 0, 0, 0, 0)
        fake_low_count_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, 46, 0, 0)
        fake_offset_eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 2, 2, 999, 12345, 0)

        # 1. Normal Office ZIPs (.docx / .xlsx / .pptx): clean passes, secret blocks
        for ext, xml_path in (
            (".docx", "word/document.xml"),
            (".xlsx", "xl/worksheets/sheet1.xml"),
            (".pptx", "ppt/slides/slide1.xml"),
        ):
            with self.subTest(office_clean=ext):
                def setup_oc(raw: pathlib.Path, target: pathlib.Path, e=ext, xp=xml_path):
                    (raw / f"clean{e}").write_bytes(_zip_bytes({xp: b"<t>safe</t>"}))
                self.assertEqual(self._run_case(setup_oc).staged_count, 1)
            with self.subTest(office_secret=ext):
                def setup_os(raw: pathlib.Path, target: pathlib.Path, e=ext, xp=xml_path):
                    (raw / f"sec{e}").write_bytes(_zip_bytes({xp: secret_bytes}))
                with self.assertRaises(guardrails.GuardrailError) as ctx_os:
                    self._run_case(setup_os)
                self.assertEqual(ctx_os.exception.error_code, "SECRET_DETECTED")

        # 2. Normal text ZIP comment: clean passes, comment with secret blocks
        def setup_cmt_ok(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ok.docx").write_bytes(_zip_bytes({"word/document.xml": b"<t>ok</t>"}, comment=b"benign comment"))
        self.assertEqual(self._run_case(setup_cmt_ok).staged_count, 1)

        def setup_cmt_sec(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bad.docx").write_bytes(_zip_bytes({"word/document.xml": b"<t>ok</t>"}, comment=secret_bytes))
        with self.assertRaises(guardrails.GuardrailError) as ctx_cmt:
            self._run_case(setup_cmt_sec)
        self.assertEqual(ctx_cmt.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_cmt.exception))

        # 3. GPT PoC: fake empty EOCD inside comment on .docx / .xlsx / .pptx -> CORRUPT_ZIP
        for ext, xml_path in (
            (".docx", "word/document.xml"),
            (".xlsx", "xl/worksheets/sheet1.xml"),
            (".pptx", "ppt/slides/slide1.xml"),
        ):
            with self.subTest(fake_empty_eocd_comment=ext):
                blob = _with_comment(_zip_bytes({xml_path: secret_bytes}), fake_empty_eocd)
                def setup_fe(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"malicious{e}").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_fe:
                    self._run_case(setup_fe)
                self.assertEqual(ctx_fe.exception.error_code, "CORRUPT_ZIP")

        # 4. Fake low entry count EOCD in comment (2 real files, fake 1-file EOCD) -> CORRUPT_ZIP
        two_file_zip = _zip_bytes({"a.txt": b"clean", "b.txt": secret_bytes})
        def setup_low(raw: pathlib.Path, target: pathlib.Path):
            (raw / "low.zip").write_bytes(_with_comment(two_file_zip, fake_low_count_eocd))
        with self.assertRaises(guardrails.GuardrailError) as ctx_low:
            self._run_case(setup_low)
        self.assertEqual(ctx_low.exception.error_code, "CORRUPT_ZIP")

        # 5. Fake CD offset EOCD in comment -> CORRUPT_ZIP
        def setup_off(raw: pathlib.Path, target: pathlib.Path):
            (raw / "off.zip").write_bytes(_with_comment(two_file_zip, fake_offset_eocd))
        with self.assertRaises(guardrails.GuardrailError) as ctx_off:
            self._run_case(setup_off)
        self.assertEqual(ctx_off.exception.error_code, "CORRUPT_ZIP")

        # 6. SFX ZIP + normal comment: .md -> DISGUISED_ARCHIVE; legal .zip extracts cleanly
        sfx_clean = b"SFX_TEXT_HEADER\n" + _zip_bytes({"hello.md": b"# hi"}, comment=b"sfx note")
        def setup_sfx_md(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bundle.md").write_bytes(sfx_clean)
        with self.assertRaises(guardrails.GuardrailError) as ctx_sm:
            self._run_case(setup_sfx_md)
        self.assertEqual(ctx_sm.exception.error_code, "DISGUISED_ARCHIVE")

        def setup_sfx_zip(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bundle.zip").write_bytes(sfx_clean)
        self.assertEqual(self._run_case(setup_sfx_zip).staged_count, 1)

        # 7. SFX ZIP + fake EOCD in comment -> CORRUPT_ZIP
        sfx_spoof = b"SFX_TEXT_HEADER\n" + _with_comment(_zip_bytes({"secret.txt": secret_bytes}), fake_empty_eocd)
        def setup_sfx_sp(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof_sfx.zip").write_bytes(sfx_spoof)
        with self.assertRaises(guardrails.GuardrailError) as ctx_ss:
            self._run_case(setup_sfx_sp)
        self.assertEqual(ctx_ss.exception.error_code, "CORRUPT_ZIP")

        # 8. Nested ZIP inside .docx carrying fake EOCD comment -> CORRUPT_ZIP
        spoof_inner = _with_comment(_zip_bytes({"leak.txt": secret_bytes}), fake_empty_eocd)
        docx_nested_spoof = _zip_bytes({
            "word/document.xml": b"<t>ok</t>",
            "word/embeddings/inner.zip": spoof_inner,
        })
        def setup_nested_sp(raw: pathlib.Path, target: pathlib.Path):
            (raw / "nested_spoof.docx").write_bytes(docx_nested_spoof)
        with self.assertRaises(guardrails.GuardrailError) as ctx_ns:
            self._run_case(setup_nested_sp)
        self.assertEqual(ctx_ns.exception.error_code, "CORRUPT_ZIP")

        # 9. Genuine empty ZIP (22 bytes) passes cleanly
        empty_zip = _zip_bytes({})
        self.assertEqual(len(empty_zip), 22)
        def setup_empty(raw: pathlib.Path, target: pathlib.Path):
            (raw / "empty.zip").write_bytes(empty_zip)
        self.assertEqual(self._run_case(setup_empty).staged_count, 0)

        # 10. ZIP64 + fake EOCD in comment -> CORRUPT_ZIP (and genuine ZIP64 clean passes)
        z64_ok = _build_zip64_single_file("note.txt", b"clean")
        def setup_z64_ok(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ok64.zip").write_bytes(z64_ok)
        self.assertEqual(self._run_case(setup_z64_ok).staged_count, 1)

        z64_spoof = _build_zip64_single_file("secret.txt", secret_bytes, comment=fake_empty_eocd)
        def setup_z64_sp(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof64.zip").write_bytes(z64_spoof)
        with self.assertRaises(guardrails.GuardrailError) as ctx_z64:
            self._run_case(setup_z64_sp)
        self.assertEqual(ctx_z64.exception.error_code, "CORRUPT_ZIP")

        # 11. Spliced fake 0-entry EOCD appended without updating original comment_len -> CORRUPT_ZIP
        def setup_spliced(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spliced.docx").write_bytes(_zip_bytes({"word/document.xml": secret_bytes}) + fake_empty_eocd)
        with self.assertRaises(guardrails.GuardrailError) as ctx_spl:
            self._run_case(setup_spliced)
        self.assertEqual(ctx_spl.exception.error_code, "CORRUPT_ZIP")

        # 12. Muse PoC: SFX ZIP + >64 KiB trailing padding (70,000 bytes)
        muse_blob = b"# markdown prefix\n" + _zip_bytes({"secret.txt": secret_bytes}) + b"\n" + b"X" * 70000
        def setup_muse_md(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bundle.md").write_bytes(muse_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_mm:
            self._run_case(setup_muse_md)
        self.assertEqual(ctx_mm.exception.error_code, "DISGUISED_ARCHIVE")

        def setup_muse_docx(raw: pathlib.Path, target: pathlib.Path):
            (raw / "bundle.docx").write_bytes(muse_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_md:
            self._run_case(setup_muse_docx)
        self.assertEqual(ctx_md.exception.error_code, "CORRUPT_ZIP")

        # 13. GPT explicit 3-layer positive secret detection: tar.gz -> nested.docx -> inner.zip -> secret.txt
        inner_zip = _zip_bytes({"secret.txt": secret_bytes})
        nested_docx = _zip_bytes({"word/document.xml": b"<t>safe</t>", "word/embeddings/inner.zip": inner_zip})
        tar3_buf = io.BytesIO()
        with tarfile.open(fileobj=tar3_buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo("nested.docx")
            ti.size = len(nested_docx)
            tf.addfile(ti, io.BytesIO(nested_docx))
        def setup_3layer(raw: pathlib.Path, target: pathlib.Path):
            (raw / "deep3.tar.gz").write_bytes(tar3_buf.getvalue())
        with self.assertRaises(guardrails.GuardrailError) as ctx_3l:
            self._run_case(setup_3layer)
        self.assertEqual(ctx_3l.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_3l.exception))

    def test_task23_unregistered_orphan_lfh_and_data_descriptor_validation(self):
        def _raw_deflate(data: bytes) -> bytes:
            comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-zlib.MAX_WBITS)
            return comp.compress(data) + comp.flush()

        def _make_entry(
            name: str,
            raw_data: bytes,
            *,
            compress: bool = True,
            use_dd: bool = False,
            dd_mode: str = "sig16",
            zip64_ver: bool = False,
            cd_fname_override: bytes | None = None,
        ) -> tuple[bytes, bytes, int, int, int]:
            fn = name.encode()
            crc = zlib.crc32(raw_data) & 0xFFFFFFFF
            if compress:
                method = 8
                payload = _raw_deflate(raw_data)
            else:
                method = 0
                payload = raw_data
            ver = 45 if zip64_ver else 20
            flags = 0x800 | (0x08 if use_dd else 0)
            lfh_crc = 0 if use_dd else crc
            lfh_comp = 0 if use_dd else len(payload)
            lfh_uncomp = 0 if use_dd else len(raw_data)
            lfh = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, ver, flags, method, 0, 0, lfh_crc, lfh_comp, lfh_uncomp, len(fn), 0,
            ) + fn + payload
            if use_dd:
                if dd_mode == "sig16":
                    lfh += b"PK\x07\x08" + struct.pack("<III", crc, len(payload), len(raw_data))
                elif dd_mode == "unsig12":
                    lfh += struct.pack("<III", crc, len(payload), len(raw_data))
                elif dd_mode == "sig24":
                    lfh += b"PK\x07\x08" + struct.pack("<IQQ", crc, len(payload), len(raw_data))
                elif dd_mode == "unsig20":
                    lfh += struct.pack("<IQQ", crc, len(payload), len(raw_data))
            cd_fn = cd_fname_override if cd_fname_override is not None else fn
            cd_fields = (ver, ver, flags, method, crc, len(payload), len(raw_data), cd_fn)
            return lfh, cd_fields, crc, len(payload), len(raw_data)  # type: ignore[return-value]

        def _assemble_zip(
            local_parts: list[bytes],
            registered_cd: list[tuple[int, tuple]],
            *,
            prefix: bytes = b"",
            zip64: bool = False,
        ) -> bytes:
            cd_buf = bytearray()
            for rel_off, fields in registered_cd:
                ver_m, ver_n, flags, method, crc, csz, usz, cd_fn = fields
                cd_buf += struct.pack(
                    "<IHHHHHHIIIHHHHHII",
                    0x02014B50, ver_m, ver_n, flags, method, 0, 0, crc, csz, usz,
                    len(cd_fn), 0, 0, 0, 0, 0, rel_off,
                ) + cd_fn
            body = b"".join(local_parts)
            cd_start = len(body)
            cd_bytes = bytes(cd_buf)
            if zip64:
                eocd64_off = cd_start + len(cd_bytes)
                eocd64 = struct.pack(
                    "<IQHHIIQQQQ",
                    0x06064B50, 44, 45, 45, 0, 0,
                    len(registered_cd), len(registered_cd), len(cd_bytes), cd_start,
                )
                loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
                eocd = struct.pack(
                    "<IHHHHIIH",
                    0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0,
                )
                return prefix + body + cd_bytes + eocd64 + loc64 + eocd
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, len(registered_cd), len(registered_cd), len(cd_bytes), cd_start, 0,
            )
            return prefix + body + cd_bytes + eocd

        secret_bytes = ("tok=" + FAKE_GH).encode()
        safe_lfh, safe_cd, *_ = _make_entry("safe.txt", b"harmless")
        xml_lfh, xml_cd, *_ = _make_entry("word/document.xml", b"<w:t>safe</w:t>")
        b_lfh, b_cd, *_ = _make_entry("b.txt", b"also safe")
        orphan_lfh, _orphan_cd, *_ = _make_entry("orphan.txt", secret_bytes, compress=True)

        # 1. Plain ZIP with unregistered orphan DEFLATE secret LFH -> CORRUPT_ZIP
        plain_orphan = _assemble_zip([safe_lfh, orphan_lfh], [(0, safe_cd)])
        def setup_plain(raw: pathlib.Path, target: pathlib.Path):
            (raw / "plain.zip").write_bytes(plain_orphan)
        with self.assertRaises(guardrails.GuardrailError) as ctx1:
            self._run_case(setup_plain)
        self.assertEqual(ctx1.exception.error_code, "CORRUPT_ZIP")

        # 2. Office ZIPs (.docx / .xlsx / .pptx) with unregistered orphan LFH (GPT PoC) -> CORRUPT_ZIP
        office_orphan = _assemble_zip([xml_lfh, orphan_lfh], [(0, xml_cd)])
        for ext in (".docx", ".xlsx", ".pptx"):
            with self.subTest(office_orphan=ext):
                def setup_off(raw: pathlib.Path, target: pathlib.Path, e=ext):
                    (raw / f"evil{e}").write_bytes(office_orphan)
                with self.assertRaises(guardrails.GuardrailError) as ctx_o:
                    self._run_case(setup_off)
                self.assertEqual(ctx_o.exception.error_code, "CORRUPT_ZIP")

        # 3. SFX ZIP with orphan LFH after normal entry AND before base_offset -> both CORRUPT_ZIP
        sfx_after = _assemble_zip([safe_lfh, orphan_lfh], [(0, safe_cd)], prefix=b"SFX_PREFIX\n")
        sfx_before = _assemble_zip([safe_lfh], [(0, safe_cd)], prefix=b"SFX_PREFIX\n" + orphan_lfh)
        for label, blob in (("after", sfx_after), ("before", sfx_before)):
            with self.subTest(sfx_orphan=label):
                def setup_sfx(raw: pathlib.Path, target: pathlib.Path, b=blob):
                    (raw / "sfx.zip").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_s:
                    self._run_case(setup_sfx)
                self.assertEqual(ctx_s.exception.error_code, "CORRUPT_ZIP")

        # 4. ZIP64 with unregistered orphan LFH -> CORRUPT_ZIP
        z64_safe_lfh, z64_safe_cd, *_ = _make_entry("safe.txt", b"ok", zip64_ver=True)
        z64_orphan = _assemble_zip([z64_safe_lfh, orphan_lfh], [(0, z64_safe_cd)], zip64=True)
        def setup_z64(raw: pathlib.Path, target: pathlib.Path):
            (raw / "z64.zip").write_bytes(z64_orphan)
        with self.assertRaises(guardrails.GuardrailError) as ctx4:
            self._run_case(setup_z64)
        self.assertEqual(ctx4.exception.error_code, "CORRUPT_ZIP")

        # 5. Sandwiched orphan: a.txt (registered) + orphan.txt (unregistered) + b.txt (registered) -> CORRUPT_ZIP
        sandwich = _assemble_zip(
            [safe_lfh, orphan_lfh, b_lfh],
            [(0, safe_cd), (len(safe_lfh) + len(orphan_lfh), b_cd)],
        )
        def setup_sand(raw: pathlib.Path, target: pathlib.Path):
            (raw / "sandwich.zip").write_bytes(sandwich)
        with self.assertRaises(guardrails.GuardrailError) as ctx5:
            self._run_case(setup_sand)
        self.assertEqual(ctx5.exception.error_code, "CORRUPT_ZIP")

        # 6. Orphan LFH carrying a nested ZIP with secret -> CORRUPT_ZIP
        inner_buf = io.BytesIO()
        with zipfile.ZipFile(inner_buf, "w", zipfile.ZIP_DEFLATED) as izf:
            izf.writestr("leak.txt", secret_bytes)
        nested_orphan_lfh, _unused, *_ = _make_entry("hidden.zip", inner_buf.getvalue(), compress=False)
        nested_orphan_zip = _assemble_zip([safe_lfh, nested_orphan_lfh], [(0, safe_cd)])
        def setup_nest_orph(raw: pathlib.Path, target: pathlib.Path):
            (raw / "nested_orphan.docx").write_bytes(nested_orphan_zip)
        with self.assertRaises(guardrails.GuardrailError) as ctx6:
            self._run_case(setup_nest_orph)
        self.assertEqual(ctx6.exception.error_code, "CORRUPT_ZIP")

        # 7. Legitimate Data Descriptor ZIPs (16B signed, 12B unsigned, 24B ZIP64 signed, 20B ZIP64 unsigned) pass on both .zip and .docx
        for dd_mode, use_z64 in (("sig16", False), ("unsig12", False), ("sig24", True), ("unsig20", True)):
            clean_lfh, clean_cd, *_ = _make_entry(
                "word/document.xml", b"<w:t>valid dd</w:t>", use_dd=True, dd_mode=dd_mode, zip64_ver=use_z64
            )
            sec_lfh, sec_cd, *_ = _make_entry(
                "word/document.xml", secret_bytes, use_dd=True, dd_mode=dd_mode, zip64_ver=use_z64
            )
            clean_dd_blob = _assemble_zip([clean_lfh], [(0, clean_cd)], zip64=use_z64)
            sec_dd_blob = _assemble_zip([sec_lfh], [(0, sec_cd)], zip64=use_z64)
            for ext in (".zip", ".docx"):
                with self.subTest(dd_mode=dd_mode, ext=ext, kind="clean"):
                    def setup_ddc(raw: pathlib.Path, target: pathlib.Path, e=ext, b=clean_dd_blob):
                        (raw / f"dd_ok{e}").write_bytes(b)
                    self.assertEqual(self._run_case(setup_ddc).staged_count, 1)
                with self.subTest(dd_mode=dd_mode, ext=ext, kind="secret"):
                    def setup_dds(raw: pathlib.Path, target: pathlib.Path, e=ext, b=sec_dd_blob):
                        (raw / f"dd_sec{e}").write_bytes(b)
                    with self.assertRaises(guardrails.GuardrailError) as ctx_dd:
                        self._run_case(setup_dds)
                    self.assertEqual(ctx_dd.exception.error_code, "SECRET_DETECTED")
                    self.assertNotIn(FAKE_GH, str(ctx_dd.exception))

        # 8a. Office .docx with non-empty prefix (base_offset > 0) -> CORRUPT_ZIP
        prefixed_docx = _assemble_zip([xml_lfh], [(0, xml_cd)], prefix=b"HIDDEN_PREFIX\n")
        def setup_pref_docx(raw: pathlib.Path, target: pathlib.Path):
            (raw / "prefixed.docx").write_bytes(prefixed_docx)
        with self.assertRaises(guardrails.GuardrailError) as ctx8a:
            self._run_case(setup_pref_docx)
        self.assertEqual(ctx8a.exception.error_code, "CORRUPT_ZIP")

        # 8b. LFH filename != CD filename spoofing -> CORRUPT_ZIP
        spoof_lfh, spoof_cd, *_ = _make_entry("real.txt", b"data", cd_fname_override=b"fake.txt")
        spoof_name_zip = _assemble_zip([spoof_lfh], [(0, spoof_cd)])
        def setup_spoof_fn(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof_fn.zip").write_bytes(spoof_name_zip)
        with self.assertRaises(guardrails.GuardrailError) as ctx8b:
            self._run_case(setup_spoof_fn)
        self.assertEqual(ctx8b.exception.error_code, "CORRUPT_ZIP")

    def test_zip_dir_entry_payload_encrypted_and_corrupt_lzma(self):
        def _build_zip(entries: list[tuple[str, int, int, bytes]]) -> bytes:
            local_buf = bytearray()
            cd_buf = bytearray()
            for name, flags, method, payload in entries:
                fn = name.encode("utf-8")
                crc = zlib.crc32(payload) & 0xFFFFFFFF
                ver = 63 if method == 14 else 20
                rel_off = len(local_buf)
                local_buf += struct.pack(
                    "<IHHHHHIIIHH",
                    0x04034B50, ver, flags, method, 0, 0, crc, len(payload), len(payload), len(fn), 0,
                ) + fn + payload
                cd_buf += struct.pack(
                    "<IHHHHHHIIIHHHHHII",
                    0x02014B50, ver, ver, flags, method, 0, 0, crc, len(payload), len(payload),
                    len(fn), 0, 0, 0, 0, 0, rel_off,
                ) + fn
            cd_start = len(local_buf)
            cd_bytes = bytes(cd_buf)
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, len(entries), len(entries), len(cd_bytes), cd_start, 0,
            )
            return bytes(local_buf) + cd_bytes + eocd

        secret_bytes = ("tok=" + FAKE_GH).encode("utf-8")

        # plain_dir_payload.zip -> CORRUPT_ZIP
        def setup_plain_dir(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "plain_dir_payload.zip").write_bytes(_build_zip([("a/", 0x800, 0, secret_bytes)]))

        with self.assertRaises(guardrails.GuardrailError) as ctx_pd:
            self._run_case(setup_plain_dir)
        self.assertEqual(ctx_pd.exception.error_code, "CORRUPT_ZIP")

        # enc_dir.zip -> ENCRYPTED_ZIP
        def setup_enc_dir(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "enc_dir.zip").write_bytes(_build_zip([("a/", 0x800 | 0x1, 0, secret_bytes)]))

        with self.assertRaises(guardrails.GuardrailError) as ctx_ed:
            self._run_case(setup_enc_dir)
        self.assertEqual(ctx_ed.exception.error_code, "ENCRYPTED_ZIP")

        # Corrupt LZMA (method 14) .zip -> CORRUPT_ZIP (no uncaught lzma.LZMAError)
        corrupt_lzma = b"\x09\x14\x05\x00\x5d\x00\x00\x80\x00" + b"\xff" * 16

        def setup_lzma_zip(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "corrupt_lzma.zip").write_bytes(_build_zip([("note.txt", 0x800, 14, corrupt_lzma)]))

        with self.assertRaises(guardrails.GuardrailError) as ctx_lz:
            self._run_case(setup_lzma_zip)
        self.assertEqual(ctx_lz.exception.error_code, "CORRUPT_ZIP")

    def test_zip_corrupt_bzip2_member_maps_to_corrupt_zip(self):
        fn = b"note.txt"
        bad_bz2 = b"BZh9NOTVALIDDATA"
        crc = zlib.crc32(bad_bz2) & 0xFFFFFFFF
        local_hdr = struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50, 46, 0x800, 12, 0, 0, crc, len(bad_bz2), 32, len(fn), 0,
        ) + fn + bad_bz2
        cd_hdr = struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50, 46, 46, 0x800, 12, 0, 0, crc, len(bad_bz2), 32,
            len(fn), 0, 0, 0, 0, 0, 0,
        ) + fn
        eocd = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(cd_hdr), len(local_hdr), 0)
        bad_zip = local_hdr + cd_hdr + eocd

        def setup_bad_bz2_zip(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "corrupt_bzip2.zip").write_bytes(bad_zip)

        with self.assertRaises(guardrails.GuardrailError) as ctx_bz:
            self._run_case(setup_bad_bz2_zip)
        self.assertEqual(ctx_bz.exception.error_code, "CORRUPT_ZIP")


if __name__ == "__main__":
    unittest.main()
