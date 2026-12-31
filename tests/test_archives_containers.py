#!/usr/bin/env python3
"""Split guardrail test suite: ArchivesContainersTestSuite."""

from __future__ import annotations

import bz2
import gzip
import io
import json
import lzma
import pathlib
import struct
import sys
import tarfile
import time
import unittest
import zipfile
import zlib
from unittest import mock

_TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _guardrails_test_base import FAKE_GH, GuardrailsTestBase, guardrails  # noqa: E402


class ArchivesContainersTestSuite(GuardrailsTestBase):
    def test_m04_container_magic_office_tar_gzip_and_unsupported(self):
        # Disguised ZIP (.md) -> DISGUISED_ARCHIVE
        def setup_disguised_md(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "bundle.md", "w") as zf:
                zf.writestr("hello.txt", "hi")

        with self.assertRaises(guardrails.GuardrailError) as ctx:
            self._run_case(setup_disguised_md)
        self.assertEqual(ctx.exception.error_code, "DISGUISED_ARCHIVE")

        # Nested disguised ZIP (inner.jar inside outer.zip) -> DISGUISED_ARCHIVE
        def setup_nested_jar(raw: pathlib.Path, target: pathlib.Path):
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as izf:
                izf.writestr("payload.txt", "x")
            with zipfile.ZipFile(raw / "outer.zip", "w") as ozf:
                ozf.writestr("lib/inner.jar", inner.getvalue())

        with self.assertRaises(guardrails.GuardrailError) as ctx_jar:
            self._run_case(setup_nested_jar)
        self.assertEqual(ctx_jar.exception.error_code, "DISGUISED_ARCHIVE")

        # Clean .pptx passes; secret-bearing .docx and .pptx fail closed
        def setup_clean_pptx(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "deck.pptx", "w") as zf:
                zf.writestr("ppt/slides/slide1.xml", "<a:t>Hello slides</a:t>")

        self.assertEqual(self._run_case(setup_clean_pptx).staged_count, 1)

        for ext, inner_path in ((".docx", "word/document.xml"), (".pptx", "ppt/slides/slide1.xml")):
            with self.subTest(office_ext=ext):
                def setup_secret_office(raw: pathlib.Path, target: pathlib.Path, e=ext, ip=inner_path):
                    with zipfile.ZipFile(raw / f"secret{e}", "w") as zf:
                        zf.writestr(ip, f"<t>{FAKE_GH}</t>")

                with self.assertRaises(guardrails.GuardrailError) as ctx_off:
                    self._run_case(setup_secret_office)
                self.assertEqual(ctx_off.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_off.exception))

        # .tar.gz and .gz containing secret -> SECRET_DETECTED
        def setup_targz(raw: pathlib.Path, target: pathlib.Path):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                data = ("tok=" + FAKE_GH).encode("utf-8")
                ti = tarfile.TarInfo("dir/secret.txt")
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            (raw / "pack.tar.gz").write_bytes(buf.getvalue())

        with self.assertRaises(guardrails.GuardrailError) as ctx_tg:
            self._run_case(setup_targz)
        self.assertEqual(ctx_tg.exception.error_code, "SECRET_DETECTED")

        def setup_gz(raw: pathlib.Path, target: pathlib.Path):
            (raw / "blob.gz").write_bytes(gzip.compress(("tok=" + FAKE_GH).encode("utf-8")))

        with self.assertRaises(guardrails.GuardrailError) as ctx_gz:
            self._run_case(setup_gz)
        self.assertEqual(ctx_gz.exception.error_code, "SECRET_DETECTED")

        # 7z and RAR magics -> UNSUPPORTED_ARCHIVE
        for fname, magic in (("a.7z", b"7z\xbc\xaf\x27\x1c\x00\x04"), ("b.rar", b"Rar!\x1a\x07\x01\x00")):
            with self.subTest(archive=fname):
                def setup_unsup(raw: pathlib.Path, target: pathlib.Path, fn=fname, m=magic):
                    (raw / fn).write_bytes(m + b"\x00" * 16)

                with self.assertRaises(guardrails.GuardrailError) as ctx_un:
                    self._run_case(setup_unsup)
                self.assertEqual(ctx_un.exception.error_code, "UNSUPPORTED_ARCHIVE")

    def test_task24_zip_file_metadata_tlv_and_comment_secret_scanning(self):
        def _tlv(hdr_id: int, payload: bytes) -> bytes:
            return struct.pack("<HH", hdr_id, len(payload)) + payload

        def _build_meta_zip(
            entries: list[tuple[str, bytes, bytes, bytes, bytes]],
            *,
            zip64: bool = False,
            z64_ext_data: bytes = b"",
            archive_comment: bytes = b"",
        ) -> bytes:
            """Build a ZIP where each entry is (name, data, lfh_extra, cd_extra, cd_comment)."""
            local_buf = bytearray()
            cd_buf = bytearray()
            for name, data, lfh_extra, cd_extra, cd_comment in entries:
                fn = name.encode("utf-8")
                crc = zlib.crc32(data) & 0xFFFFFFFF
                ver = 45 if zip64 else 20
                flags = 0x800
                rel_off = len(local_buf)
                local_buf += struct.pack(
                    "<IHHHHHIIIHH",
                    0x04034B50, ver, flags, 0, 0, 0, crc, len(data), len(data), len(fn), len(lfh_extra),
                ) + fn + lfh_extra + data
                cd_buf += struct.pack(
                    "<IHHHHHHIIIHHHHHII",
                    0x02014B50, ver, ver, flags, 0, 0, 0, crc, len(data), len(data),
                    len(fn), len(cd_extra), len(cd_comment), 0, 0, 0, rel_off,
                ) + fn + cd_extra + cd_comment
            cd_start = len(local_buf)
            cd_bytes = bytes(cd_buf)
            if zip64:
                eocd64_off = cd_start + len(cd_bytes)
                rec_size = 44 + len(z64_ext_data)
                eocd64 = struct.pack(
                    "<IQHHIIQQQQ",
                    0x06064B50, rec_size, 45, 45, 0, 0,
                    len(entries), len(entries), len(cd_bytes), cd_start,
                ) + z64_ext_data
                loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
                eocd = struct.pack(
                    "<IHHHHIIH",
                    0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, len(archive_comment),
                )
                return bytes(local_buf) + cd_bytes + eocd64 + loc64 + eocd + archive_comment
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, len(entries), len(entries), len(cd_bytes), cd_start, len(archive_comment),
            )
            return bytes(local_buf) + cd_bytes + eocd + archive_comment

        secret_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        xml_by_ext = (
            (".docx", "word/document.xml"),
            (".xlsx", "xl/worksheets/sheet1.xml"),
            (".pptx", "ppt/slides/slide1.xml"),
        )

        # 1. Clean body + FAKE_GH in ZipInfo.comment (member comment) across .docx/.xlsx/.pptx
        for ext, xml_path in xml_by_ext:
            with self.subTest(member_comment_secret=ext):
                blob = _build_meta_zip([(xml_path, b"<t>safe</t>", b"", b"", secret_bytes)])
                def setup_mc(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"mc{e}").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_mc:
                    self._run_case(setup_mc)
                self.assertEqual(ctx_mc.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_mc.exception))

        # 2. Clean body + FAKE_GH in ZipInfo.extra (unknown TLV 0x9999) across .docx/.xlsx/.pptx
        cd_secret_tlv = _tlv(0x9999, secret_bytes)
        for ext, xml_path in xml_by_ext:
            with self.subTest(cd_extra_secret=ext):
                blob = _build_meta_zip([(xml_path, b"<t>safe</t>", b"", cd_secret_tlv, b"")])
                def setup_ce(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"ce{e}").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_ce:
                    self._run_case(setup_ce)
                self.assertEqual(ctx_ce.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_ce.exception))

        # 3. Clean body, empty cd_extra & cd_comment, FAKE_GH ONLY in LFH Extra Field (TLV 0x8888)
        lfh_secret_tlv = _tlv(0x8888, secret_bytes)
        for ext, xml_path in xml_by_ext:
            with self.subTest(lfh_only_extra_secret=ext):
                blob = _build_meta_zip([(xml_path, b"<t>safe</t>", lfh_secret_tlv, b"", b"")])
                def setup_le(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"le{e}").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_le:
                    self._run_case(setup_le)
                self.assertEqual(ctx_le.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_le.exception))

        # 4. Clean body + FAKE_GH in ZIP64 EOCD extensible data sector (rec_size > 44)
        z64_ext_blob = _build_meta_zip(
            [("word/document.xml", b"<t>safe</t>", b"", b"", b"")],
            zip64=True,
            z64_ext_data=secret_bytes,
        )
        def setup_z64_ext(raw: pathlib.Path, target: pathlib.Path):
            (raw / "z64_ext.docx").write_bytes(z64_ext_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_z64e:
            self._run_case(setup_z64_ext)
        self.assertEqual(ctx_z64e.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_z64e.exception))

        # 5. Clean body + FAKE_GH in member filename
        fname_blob = _build_meta_zip([(f"word/{FAKE_GH}.xml", b"<t>safe</t>", b"", b"", b"")])
        def setup_fname(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fname_sec.docx").write_bytes(fname_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_fn:
            self._run_case(setup_fname)
        self.assertEqual(ctx_fn.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_fn.exception))

        # 6. gzip.compress(secret_bytes) inside ZipInfo.extra TLV 0x9999 -> SECRET_DETECTED
        gz_secret_tlv = _tlv(0x9999, gzip.compress(secret_bytes))
        gz_blob = _build_meta_zip([("word/document.xml", b"<t>safe</t>", b"", gz_secret_tlv, b"")])
        def setup_gz_tlv(raw: pathlib.Path, target: pathlib.Path):
            (raw / "gz_tlv.docx").write_bytes(gz_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_gz:
            self._run_case(setup_gz_tlv)
        self.assertEqual(ctx_gz.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_gz.exception))

        # 6b. Embedded valid secret ZIP inside ZipInfo.extra TLV 0x9999 -> SECRET_DETECTED (not masked by CORRUPT_ZIP)
        inner_zip_buf = io.BytesIO()
        with zipfile.ZipFile(inner_zip_buf, "w", zipfile.ZIP_DEFLATED) as izf:
            izf.writestr("leak.txt", secret_bytes)
        zip_tlv_blob = _build_meta_zip(
            [("word/document.xml", b"<t>safe</t>", b"", _tlv(0x9999, inner_zip_buf.getvalue()), b"")]
        )
        def setup_zip_tlv(raw: pathlib.Path, target: pathlib.Path):
            (raw / "zip_tlv.docx").write_bytes(zip_tlv_blob)
        with self.assertRaises(guardrails.GuardrailError) as ctx_zt:
            self._run_case(setup_zip_tlv)
        self.assertEqual(ctx_zt.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_zt.exception))

        # 7. UTF-16LE + zero-width obfuscated token AND JSON high-entropy password in member comment / LFH extra
        zw_utf16_tok = ("tok=" + FAKE_GH[:4] + "\u200b" + FAKE_GH[4:]).encode("utf-16-le")
        synth_pw = "".join(["Kx9!", "mQ2#", "vL7$", "pR4@", "nT8"])
        json_pw = json.dumps({"password": synth_pw}).encode("utf-8")
        for label, entry in (
            ("comment_utf16_zw", ("word/document.xml", b"<t>safe</t>", b"", b"", zw_utf16_tok)),
            ("lfh_utf16_zw", ("word/document.xml", b"<t>safe</t>", _tlv(0x8888, zw_utf16_tok), b"", b"")),
            ("comment_json_pw", ("word/document.xml", b"<t>safe</t>", b"", b"", json_pw)),
            ("lfh_json_pw", ("word/document.xml", b"<t>safe</t>", _tlv(0x8888, json_pw), b"", b"")),
        ):
            with self.subTest(meta_rule_parity=label):
                blob = _build_meta_zip([entry])
                def setup_mrp(raw: pathlib.Path, target: pathlib.Path, b=blob):
                    (raw / "mrp.docx").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_mrp:
                    self._run_case(setup_mrp)
                self.assertEqual(ctx_mrp.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_mrp.exception))
                self.assertNotIn(synth_pw, str(ctx_mrp.exception))

        # 8. Truncated/malformed Extra Field TLV -> CORRUPT_ZIP (both CD and LFH, payload overflow and <4B stub)
        trunc_payload_tlv = struct.pack("<HH", 0x9999, 20) + b"12345"
        trunc_hdr_tlv = b"\x99\x99"
        for label, lfh_ex, cd_ex in (
            ("cd_payload_overflow", b"", trunc_payload_tlv),
            ("lfh_payload_overflow", trunc_payload_tlv, b""),
            ("cd_short_header", b"", trunc_hdr_tlv),
            ("lfh_short_header", trunc_hdr_tlv, b""),
        ):
            with self.subTest(malformed_tlv=label):
                blob = _build_meta_zip([("word/document.xml", b"<t>safe</t>", lfh_ex, cd_ex, b"")])
                def setup_bad_tlv(raw: pathlib.Path, target: pathlib.Path, b=blob):
                    (raw / "bad_tlv.docx").write_bytes(b)
                with self.assertRaises(guardrails.GuardrailError) as ctx_bt:
                    self._run_case(setup_bad_tlv)
                self.assertEqual(ctx_bt.exception.error_code, "CORRUPT_ZIP")

        # 9. Benign unknown TLV 0x9999 + benign LFH extra 0x5455 timestamp + benign member comment -> clean pass
        benign_cd_extra = _tlv(0x9999, b"benign-meta-v1")
        benign_lfh_extra = _tlv(0x5455, struct.pack("<BI", 1, 1700000000))
        benign_comment = b"Author note: draft 1"
        for ext, xml_path in xml_by_ext:
            with self.subTest(benign_meta=ext):
                blob = _build_meta_zip(
                    [(xml_path, b"<t>safe</t>", benign_lfh_extra, benign_cd_extra, benign_comment)]
                )
                def setup_ok_meta(raw: pathlib.Path, target: pathlib.Path, e=ext, b=blob):
                    (raw / f"ok_meta{e}").write_bytes(b)
                self.assertEqual(self._run_case(setup_ok_meta).staged_count, 1)

    def test_zip_metadata_prebudget_and_streaming_z64_ext(self):
        from guardrails_lib import archives as ga
        from guardrails_lib import zip_preflight as zp

        def _tlv(hdr_id: int, payload: bytes) -> bytes:
            return struct.pack("<HH", hdr_id, len(payload)) + payload

        def _build_meta_zip(
            entries: list[tuple[str, bytes, bytes, bytes, bytes]],
            *,
            zip64: bool = False,
            z64_ext_data: bytes = b"",
        ) -> bytes:
            local_buf = bytearray()
            cd_buf = bytearray()
            for name, data, lfh_extra, cd_extra, cd_comment in entries:
                fn = name.encode("utf-8")
                crc = zlib.crc32(data) & 0xFFFFFFFF
                ver = 45 if zip64 else 20
                flags = 0x800
                rel_off = len(local_buf)
                local_buf += struct.pack(
                    "<IHHHHHIIIHH",
                    0x04034B50, ver, flags, 0, 0, 0, crc, len(data), len(data), len(fn), len(lfh_extra),
                ) + fn + lfh_extra + data
                cd_buf += struct.pack(
                    "<IHHHHHHIIIHHHHHII",
                    0x02014B50, ver, ver, flags, 0, 0, 0, crc, len(data), len(data),
                    len(fn), len(cd_extra), len(cd_comment), 0, 0, 0, rel_off,
                ) + fn + cd_extra + cd_comment
            cd_start = len(local_buf)
            cd_bytes = bytes(cd_buf)
            if zip64:
                eocd64_off = cd_start + len(cd_bytes)
                rec_size = 44 + len(z64_ext_data)
                eocd64 = struct.pack(
                    "<IQHHIIQQQQ",
                    0x06064B50, rec_size, 45, 45, 0, 0,
                    len(entries), len(entries), len(cd_bytes), cd_start,
                ) + z64_ext_data
                loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
                eocd = struct.pack(
                    "<IHHHHIIH",
                    0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0,
                )
                return bytes(local_buf) + cd_bytes + eocd64 + loc64 + eocd
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, len(entries), len(entries), len(cd_bytes), cd_start, 0,
            )
            return bytes(local_buf) + cd_bytes + eocd

        # 1. Single metadata chunk exceeding max_single_bytes fails before reading payload
        big_extra = _tlv(0x9999, b"A" * 300)
        blob_big = _build_meta_zip([("word/document.xml", b"<t>ok</t>", b"", big_extra, b"")])
        def setup_single(raw: pathlib.Path, target: pathlib.Path):
            (raw / "big_extra.docx").write_bytes(blob_big)
        orig_read_at = zp._read_at
        read_lengths: list[int] = []
        def spy_read_at(fh, offset: int, length: int) -> bytes:
            read_lengths.append(length)
            return orig_read_at(fh, offset, length)
        with mock.patch.object(zp, "_read_at", side_effect=spy_read_at):
            with self.assertRaises(guardrails.GuardrailError) as ctx_s:
                self._run_case(setup_single, max_single_bytes=120, max_unzip_total=10000)
        self.assertEqual(ctx_s.exception.error_code, "SIZE_CEILING_EXCEEDED")
        self.assertNotIn(len(big_extra), read_lengths)

        # 2. Direct _scan_metadata_bytes enforces max_single_bytes
        hits: list[str] = []
        budget = ga.ScanBudget(max_bytes=10000, max_entries=100)
        with self.assertRaises(guardrails.GuardrailError) as ctx_dir:
            ga._scan_metadata_bytes(
                b"X" * 64, "direct.docx", hits, depth=1, max_single_bytes=32, budget=budget
            )
        self.assertEqual(ctx_dir.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # 3. Cumulative metadata exceeding max_unzip_total aborts preflight before reading second entry
        mid_extra = _tlv(0x9999, b"B" * 120)
        blob_cum = _build_meta_zip([
            ("word/a.xml", b"<t>a</t>", b"", mid_extra, b""),
            ("word/b.xml", b"<t>b</t>", b"", mid_extra, b""),
        ])
        def setup_cum(raw: pathlib.Path, target: pathlib.Path):
            (raw / "cum.docx").write_bytes(blob_cum)
        with self.assertRaises(guardrails.GuardrailError) as ctx_c:
            self._run_case(setup_cum, max_single_bytes=500, max_unzip_total=200)
        self.assertEqual(ctx_c.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # 4. >1 MiB ZIP64 EOCD extensible data sector streaming: cross-chunk token caught, clean passes, cap enforced
        boundary = 1024 * 1024
        tok_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        ext_with_cross_tok = b"Z" * (boundary - 10) + tok_bytes + b"Z" * 4096
        z64_cross = _build_meta_zip(
            [("word/document.xml", b"<t>safe</t>", b"", b"", b"")],
            zip64=True,
            z64_ext_data=ext_with_cross_tok,
        )
        def setup_z64_cross(raw: pathlib.Path, target: pathlib.Path):
            (raw / "z64_cross.docx").write_bytes(z64_cross)
        with self.assertRaises(guardrails.GuardrailError) as ctx_zc:
            self._run_case(setup_z64_cross, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx_zc.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_zc.exception))

        z64_clean = _build_meta_zip(
            [("word/document.xml", b"<t>safe</t>", b"", b"", b"")],
            zip64=True,
            z64_ext_data=b"C" * (boundary + 2048),
        )
        def setup_z64_clean(raw: pathlib.Path, target: pathlib.Path):
            (raw / "z64_clean.docx").write_bytes(z64_clean)
        self.assertEqual(
            self._run_case(setup_z64_clean, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024).staged_count,
            1,
        )
        with self.assertRaises(guardrails.GuardrailError) as ctx_zcap:
            self._run_case(setup_z64_clean, max_single_bytes=512 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx_zcap.exception.error_code, "SIZE_CEILING_EXCEEDED")

    def test_large_zip64_ext_recursive_nested_containers(self):
        def _tlv_hi(hdr_id: int, payload: bytes) -> bytes:
            return struct.pack("<HI", hdr_id, len(payload)) + payload

        def _build_z64_docx(z64_ext_data: bytes) -> bytes:
            fn = b"word/document.xml"
            data = b"<t>safe</t>"
            crc = zlib.crc32(data) & 0xFFFFFFFF
            local_buf = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, 45, 0x800, 0, 0, 0, crc, len(data), len(data), len(fn), 0,
            ) + fn + data
            cd_bytes = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 45, 45, 0x800, 0, 0, 0, crc, len(data), len(data),
                len(fn), 0, 0, 0, 0, 0, 0,
            ) + fn
            cd_start = len(local_buf)
            eocd64_off = cd_start + len(cd_bytes)
            rec_size = 44 + len(z64_ext_data)
            eocd64 = struct.pack(
                "<IQHHIIQQQQ",
                0x06064B50, rec_size, 45, 45, 0, 0, 1, 1, len(cd_bytes), cd_start,
            ) + z64_ext_data
            loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0,
            )
            return local_buf + cd_bytes + eocd64 + loc64 + eocd

        def _zip_blob(name: str, payload: bytes) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(name, payload)
            return buf.getvalue()

        secret_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        pad_hi_big = _tlv_hi(0x9999, b"P" * (1050 * 1024))
        gz_secret = gzip.compress(secret_bytes)
        zip_secret = _zip_blob("leak.txt", secret_bytes)

        # 1. >1 MiB ZIP64 ext + <HI padding + <HI record holding gzip(secret) -> SECRET_DETECTED
        def setup_1(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_hi_gz.docx").write_bytes(_build_z64_docx(pad_hi_big + _tlv_hi(0x8888, gz_secret)))
        with self.assertRaises(guardrails.GuardrailError) as ctx1:
            self._run_case(setup_1, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx1.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx1.exception))

        # 2. >1 MiB ZIP64 ext + <HI padding + <HI record holding DEFLATE ZIP(secret) -> SECRET_DETECTED
        def setup_2(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_hi_zip.docx").write_bytes(_build_z64_docx(pad_hi_big + _tlv_hi(0x7777, zip_secret)))
        with self.assertRaises(guardrails.GuardrailError) as ctx2:
            self._run_case(setup_2, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx2.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx2.exception))

        # 3a. >1 MiB ZIP64 ext starting at offset 0 with >1 MiB gzip(deflated secret) -> SECRET_DETECTED
        import random as _rnd
        rand_pad = _rnd.Random(28).randbytes(1100 * 1024)
        gz_big_secret = gzip.compress(rand_pad, compresslevel=1) + gzip.compress(secret_bytes, compresslevel=6)
        self.assertGreater(len(gz_big_secret), 1024 * 1024)
        self.assertNotIn(FAKE_GH.encode("utf-8"), gz_big_secret)
        def setup_3a(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext0_gz.docx").write_bytes(_build_z64_docx(gz_big_secret))
        with self.assertRaises(guardrails.GuardrailError) as ctx3a:
            self._run_case(setup_3a, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx3a.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx3a.exception))

        # 3b. >1 MiB ZIP64 ext starting at offset 0 with >1 MiB ZIP(stored pad + deflated secret) -> SECRET_DETECTED
        zip_big_buf = io.BytesIO()
        with zipfile.ZipFile(zip_big_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("pad.bin", rand_pad, compress_type=zipfile.ZIP_STORED)
            zf.writestr("leak.txt", secret_bytes, compress_type=zipfile.ZIP_DEFLATED)
        zip_big_secret = zip_big_buf.getvalue()
        self.assertGreater(len(zip_big_secret), 1024 * 1024)
        self.assertNotIn(FAKE_GH.encode("utf-8"), zip_big_secret)
        def setup_3b(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext0_zip.docx").write_bytes(_build_z64_docx(zip_big_secret))
        with self.assertRaises(guardrails.GuardrailError) as ctx3b:
            self._run_case(setup_3b, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx3b.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx3b.exception))

        # 4. >1 MiB non-TLV arbitrary padding followed by gzip(secret) -> SECRET_DETECTED
        def setup_4(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_raw_gz.docx").write_bytes(_build_z64_docx(b"R" * (1050 * 1024) + gz_secret))
        with self.assertRaises(guardrails.GuardrailError) as ctx4:
            self._run_case(setup_4, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx4.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx4.exception))

        # 5. Benign >1 MiB ZIP64 ext with <HI gzip(clean) and <HI ZIP(clean) passes cleanly
        benign_ext = (
            pad_hi_big
            + _tlv_hi(0x8888, gzip.compress(b"clean notes"))
            + _tlv_hi(0x7777, _zip_blob("note.txt", b"harmless text"))
        )
        def setup_5(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_ok.docx").write_bytes(_build_z64_docx(benign_ext))
        self.assertEqual(
            self._run_case(setup_5, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024).staged_count,
            1,
        )

        # 6. >1 MiB ZIP64 ext nesting depth > MAX_CONTAINER_DEPTH (3): docx(1) -> a.gz(2) -> b.gz(3) -> c.gz(blocked)
        deep_gz = gzip.compress(gzip.compress(gzip.compress(b"deep clean")))
        def setup_6(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_deep.docx").write_bytes(_build_z64_docx(pad_hi_big + _tlv_hi(0x8888, deep_gz)))
        with self.assertRaises(guardrails.GuardrailError) as ctx6:
            self._run_case(setup_6, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx6.exception.error_code, "DISGUISED_ARCHIVE")

        # 7. >1 MiB ZIP64 ext embedded gzip expanding past shared ScanBudget (max_unzip_total) -> SIZE_CEILING_EXCEEDED
        gz_expand = gzip.compress(b"0" * (2 * 1024 * 1024))
        self.assertLess(len(gz_expand), 20 * 1024)
        def setup_7(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_budget.docx").write_bytes(_build_z64_docx(pad_hi_big + _tlv_hi(0x8888, gz_expand)))
        with self.assertRaises(guardrails.GuardrailError) as ctx7:
            self._run_case(setup_7, max_single_bytes=4 * 1024 * 1024, max_unzip_total=1500 * 1024)
        self.assertEqual(ctx7.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # 8. >1 MiB non-TLV padding + gzip(secret) + trailing garbage -> SECRET_DETECTED
        self.assertNotIn(FAKE_GH.encode("utf-8"), gz_secret)
        def setup_8(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_tail_gz.docx").write_bytes(
                _build_z64_docx(b"R" * (1050 * 1024) + gz_secret + b"TRAILING_GARBAGE_BYTES")
            )
        with self.assertRaises(guardrails.GuardrailError) as ctx8:
            self._run_case(setup_8, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx8.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx8.exception))

        # 9. >1 MiB <HI padding + <HI(b"hdr:" + gzip(secret) + b":end") + trailing <HI record -> SECRET_DETECTED
        wrapped_gz_hi = (
            pad_hi_big
            + _tlv_hi(0x8888, b"hdr:" + gz_secret + b":end")
            + _tlv_hi(0x7777, b"next_record_payload")
        )
        def setup_9(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_hi_wrapped_gz.docx").write_bytes(_build_z64_docx(wrapped_gz_hi))
        with self.assertRaises(guardrails.GuardrailError) as ctx9:
            self._run_case(setup_9, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx9.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx9.exception))

        # 10. >1 MiB non-TLV padding + gzip(zip_secret) + trailing garbage -> SECRET_DETECTED
        gz_zip_secret = gzip.compress(zip_secret)
        self.assertNotIn(FAKE_GH.encode("utf-8"), gz_zip_secret)
        def setup_10(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_tail_gzzip.docx").write_bytes(
                _build_z64_docx(b"R" * (1050 * 1024) + gz_zip_secret + b"TAIL")
            )
        with self.assertRaises(guardrails.GuardrailError) as ctx10:
            self._run_case(setup_10, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        self.assertEqual(ctx10.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx10.exception))

        # 11. Benign >1 MiB binary containing spurious gzip magic b"\x1f\x8b\x08\x00" passes cleanly
        fake_gz_noise = b"R" * (1050 * 1024) + b"\x1f\x8b\x08\x00" + _rnd.Random(29).randbytes(4096)
        def setup_11(raw: pathlib.Path, target: pathlib.Path):
            (raw / "ext_fake_gz_noise.docx").write_bytes(_build_z64_docx(fake_gz_noise))
        self.assertEqual(
            self._run_case(setup_11, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024).staged_count,
            1,
        )

    def test_embedded_gz_candidate_flood_fails_fast_and_benign_passes(self):
        import random as _rnd
        import time as _time

        from guardrails_lib import archives as ga

        def _build_z64_docx(z64_ext_data: bytes) -> bytes:
            fn = b"word/document.xml"
            data = b"<t>safe</t>"
            crc = zlib.crc32(data) & 0xFFFFFFFF
            local_buf = struct.pack(
                "<IHHHHHIIIHH",
                0x04034B50, 45, 0x800, 0, 0, 0, crc, len(data), len(data), len(fn), 0,
            ) + fn + data
            cd_bytes = struct.pack(
                "<IHHHHHHIIIHHHHHII",
                0x02014B50, 45, 45, 0x800, 0, 0, 0, crc, len(data), len(data),
                len(fn), 0, 0, 0, 0, 0, 0,
            ) + fn
            cd_start = len(local_buf)
            eocd64_off = cd_start + len(cd_bytes)
            rec_size = 44 + len(z64_ext_data)
            eocd64 = struct.pack(
                "<IQHHIIQQQQ",
                0x06064B50, rec_size, 45, 45, 0, 0, 1, 1, len(cd_bytes), cd_start,
            ) + z64_ext_data
            loc64 = struct.pack("<IIQI", 0x07064B50, 0, eocd64_off, 1)
            eocd = struct.pack(
                "<IHHHHIIH",
                0x06054B50, 0, 0, 0xFFFF, 0xFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0,
            )
            return local_buf + cd_bytes + eocd64 + loc64 + eocd

        # Bisect interval helper sanity check
        starts, ends = ga._merge_spans([(20, 30), (5, 15), (10, 22), (40, 50)])
        self.assertEqual((starts, ends), ([5, 40], [30, 50]))
        self.assertTrue(ga._pos_in_spans(5, starts, ends))
        self.assertTrue(ga._pos_in_spans(29, starts, ends))
        self.assertFalse(ga._pos_in_spans(30, starts, ends))
        self.assertFalse(ga._pos_in_spans(35, starts, ends))
        self.assertTrue(ga._pos_in_spans(45, starts, ends))

        # 65 fake gzip headers followed by a real gzip(secret) inside a >1 MiB ZIP64 ext
        # must fail closed quickly (no silent truncation bypass) with SIZE_CEILING_EXCEEDED.
        gz_secret = gzip.compress(("tok=" + FAKE_GH).encode("utf-8"))
        flood_ext = (
            b"A" * 16
            + (b"\x1f\x8b\x08\x00" + b"X" * 12) * 80
            + b"B" * (1050 * 1024)
            + gz_secret
        )
        def setup_flood(raw: pathlib.Path, target: pathlib.Path):
            (raw / "flood.docx").write_bytes(_build_z64_docx(flood_ext))
        t0 = _time.monotonic()
        with self.assertRaises(guardrails.GuardrailError) as ctx_flood:
            self._run_case(setup_flood, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024)
        elapsed = _time.monotonic() - t0
        self.assertEqual(ctx_flood.exception.error_code, "SIZE_CEILING_EXCEEDED")
        self.assertLess(elapsed, 2.0)

        # Benign 1 MiB file containing 5 spurious gzip magics passes cleanly.
        rng = _rnd.Random(31)
        benign_ext = b"P" * 16 + (b"\x1f\x8b\x08\x00" + rng.randbytes(4096)) * 5 + b"Q" * (1030 * 1024)
        def setup_benign(raw: pathlib.Path, target: pathlib.Path):
            (raw / "benign5.docx").write_bytes(_build_z64_docx(benign_ext))
        self.assertEqual(
            self._run_case(setup_benign, max_single_bytes=4 * 1024 * 1024, max_unzip_total=8 * 1024 * 1024).staged_count,
            1,
        )

    def test_bzip2_xz_recursive_scan_and_zstd_blocking(self):
        def _make_tar_bytes(member_name: str, payload: bytes, mode: str) -> bytes:
            bio = io.BytesIO()
            with tarfile.open(fileobj=bio, mode=mode) as tf:
                info = tarfile.TarInfo(name=member_name)
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            return bio.getvalue()

        secret_bytes = f"tok={FAKE_GH}\n".encode()

        # 1) leak.bz2, leak.xz, renamed tar.bz2/tar.xz, and nested in .docx/.zip -> SECRET_DETECTED (no echo)
        cases = {
            "leak.bz2": bz2.compress(secret_bytes),
            "leak.xz": lzma.compress(secret_bytes),
            "notes_bz2.md": _make_tar_bytes("inner/doc.txt", secret_bytes, "w:bz2"),
            "notes_xz.md": _make_tar_bytes("inner/doc.txt", secret_bytes, "w:xz"),
        }
        for fname, data in cases.items():
            with self.subTest(secret_archive=fname):
                def setup_leak(raw: pathlib.Path, target: pathlib.Path, fn: str = fname, d: bytes = data) -> None:
                    (raw / fn).write_bytes(d)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_leak)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx.exception))

        for outer_ext, inner_name, inner_data in (
            (".docx", "word/extra.bz2", bz2.compress(secret_bytes)),
            (".docx", "word/extra.xz", lzma.compress(secret_bytes)),
            (".zip", "extra.bz2", bz2.compress(secret_bytes)),
            (".zip", "extra.xz", lzma.compress(secret_bytes)),
        ):
            with self.subTest(outer=outer_ext, inner=inner_name):
                def setup_nested(raw: pathlib.Path, target: pathlib.Path, oe: str = outer_ext, inn: str = inner_name, d: bytes = inner_data) -> None:
                    with zipfile.ZipFile(raw / f"wrap{oe}", "w") as zf:
                        zf.writestr(inn, d)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_nested)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx.exception))

        # 2) Clean bz2 / xz / tar.bz2 / tar.xz pass cleanly
        def setup_clean(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "ok.bz2").write_bytes(bz2.compress(b"clean text\n"))
            (raw / "ok.xz").write_bytes(lzma.compress(b"clean text\n"))
            (raw / "ok.tar.bz2").write_bytes(_make_tar_bytes("ok.txt", b"clean\n", "w:bz2"))
            (raw / "ok.tar.xz").write_bytes(_make_tar_bytes("ok.txt", b"clean\n", "w:xz"))

        self.assertEqual(self._run_case(setup_clean).staged_count, 4)

        # 3) 4-layer nested bz2 & xz -> DISGUISED_ARCHIVE
        b4 = b"plain\n"
        x4 = b"plain\n"
        for _ in range(4):
            b4 = bz2.compress(b4)
            x4 = lzma.compress(x4)
        for fn, blob in (("deep.bz2", b4), ("deep.xz", x4)):
            with self.subTest(deep=fn):
                def setup_deep(raw: pathlib.Path, target: pathlib.Path, n: str = fn, d: bytes = blob) -> None:
                    (raw / n).write_bytes(d)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_deep)
                self.assertEqual(ctx.exception.error_code, "DISGUISED_ARCHIVE")

        # 4) bz2 / xz bomb exceeding ScanBudget -> SIZE_CEILING_EXCEEDED
        for fn, blob in (("bomb.bz2", bz2.compress(b"A" * (600 * 1024))), ("bomb.xz", lzma.compress(b"A" * (600 * 1024)))):
            with self.subTest(bomb=fn):
                def setup_bomb(raw: pathlib.Path, target: pathlib.Path, n: str = fn, d: bytes = blob) -> None:
                    (raw / n).write_bytes(d)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_bomb, max_single_bytes=1024 * 1024, max_unzip_total=256 * 1024)
                self.assertEqual(ctx.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # 5) Fake bz2 / xz magic + plaintext secret -> SECRET_DETECTED (not masked by CORRUPT_ZIP)
        for fn, blob in (
            ("fake.bz2", b"BZh9\x31\x41\x59\x26\x53\x59" + secret_bytes + b"garbage"),
            ("fake.xz", b"\xfd7zXZ\x00" + secret_bytes + b"garbage"),
        ):
            with self.subTest(fake_magic=fn):
                def setup_fake(raw: pathlib.Path, target: pathlib.Path, n: str = fn, d: bytes = blob) -> None:
                    (raw / n).write_bytes(d)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_fake)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx.exception))

        # 6) zstd archives (by suffix, offset-0 magic on .md, and inside .docx) -> UNSUPPORTED_ARCHIVE
        zstd_blob = b"\x28\xb5\x2f\xfd" + b"\x00\x58\x00\x00" + b"payload"
        for fn, blob in (("pack.zst", b"not-even-magic"), ("pack.tar.zst", b"x"), ("notes.md", zstd_blob)):
            with self.subTest(zstd=fn):
                def setup_zstd(raw: pathlib.Path, target: pathlib.Path, n: str = fn, d: bytes = blob) -> None:
                    (raw / n).write_bytes(d)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_zstd)
                self.assertEqual(ctx.exception.error_code, "UNSUPPORTED_ARCHIVE")

        def setup_docx_zstd(raw: pathlib.Path, target: pathlib.Path) -> None:
            with zipfile.ZipFile(raw / "inner_zstd.docx", "w") as zf:
                zf.writestr("word/blob.bin", zstd_blob)

        with self.assertRaises(guardrails.GuardrailError) as ctx_dz:
            self._run_case(setup_docx_zstd)
        self.assertEqual(ctx_dz.exception.error_code, "UNSUPPORTED_ARCHIVE")

    def test_tar_pax_oversized_header_blocked_by_budgeted_stream(self):
        # Build a .tar.gz (< 32 KiB compressed) carrying a 2 MiB PAX global header ('g').
        pax_val = b"A" * (2 * 1024 * 1024)
        pax_rec = b"comment=" + pax_val + b"\n"
        # Format PAX record: "<total_len> <record>"
        rec_len = len(pax_rec) + len(str(len(pax_rec))) + 1
        while True:
            prefix = f"{rec_len} ".encode("ascii")
            total = len(prefix) + len(pax_rec)
            if total == rec_len:
                break
            rec_len = total
        pax_payload = f"{rec_len} ".encode("ascii") + pax_rec

        tar_bio = io.BytesIO()
        with tarfile.open(fileobj=tar_bio, mode="w", format=tarfile.PAX_FORMAT) as tf:
            pax_info = tarfile.TarInfo(name="pax_global_header")
            pax_info.type = tarfile.XGLTYPE
            pax_info.size = len(pax_payload)
            tf.addfile(pax_info, io.BytesIO(pax_payload))
            data = b"tiny\n"
            f_info = tarfile.TarInfo(name="ok.txt")
            f_info.size = len(data)
            tf.addfile(f_info, io.BytesIO(data))
        tgz = gzip.compress(tar_bio.getvalue(), compresslevel=9)
        self.assertLess(len(tgz), 32 * 1024)

        def setup_pax(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "pax_bomb.tar.gz").write_bytes(tgz)

        t0 = time.monotonic()
        with self.assertRaises(guardrails.GuardrailError) as ctx:
            self._run_case(setup_pax, max_single_bytes=4 * 1024 * 1024, max_unzip_total=512 * 1024)
        elapsed = time.monotonic() - t0
        self.assertEqual(ctx.exception.error_code, "SIZE_CEILING_EXCEEDED")
        self.assertLess(elapsed, 2.0)

    def test_tar_pax_record_amplification_metadata_secret_and_dirtype_payload(self):
        def _build_pax_record(key: str, val: bytes) -> bytes:
            body = key.encode("utf-8") + b"=" + val + b"\n"
            rec_len = len(body) + len(str(len(body))) + 1
            while True:
                cand = f"{rec_len} ".encode("ascii") + body
                if len(cand) == rec_len:
                    return cand
                rec_len = len(cand)

        def _make_raw_tar_gz(headers: list[tuple[tarfile.TarInfo, bytes]]) -> bytes:
            bio = io.BytesIO()
            with tarfile.open(fileobj=bio, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for info, payload in headers:
                    buf = info.tobuf(format=tarfile.USTAR_FORMAT)
                    tf.fileobj.write(buf)
                    if payload:
                        tf.fileobj.write(payload)
                        pad = (-len(payload)) % 512
                        if pad:
                            tf.fileobj.write(b"\x00" * pad)
                tf.fileobj.write(b"\x00" * 1024)
            return gzip.compress(bio.getvalue(), compresslevel=9)

        # 1a. 1 MiB repeated '5 a=\n' PAX header -> SIZE_CEILING_EXCEEDED in < 1.0s
        rep_1m = b"5 a=\n" * ((1024 * 1024) // 5)
        pax_1m = tarfile.TarInfo("pax_global_header")
        pax_1m.type = tarfile.XGLTYPE
        pax_1m.size = len(rep_1m)
        ok_f = tarfile.TarInfo("ok.txt")
        ok_f.size = 4
        tgz_1m = _make_raw_tar_gz([(pax_1m, rep_1m), (ok_f, b"safe")])

        def setup_1m(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "pax_rep_1m.tar.gz").write_bytes(tgz_1m)

        t0 = time.monotonic()
        with self.assertRaises(guardrails.GuardrailError) as ctx_1m:
            self._run_case(setup_1m)
        self.assertEqual(ctx_1m.exception.error_code, "SIZE_CEILING_EXCEEDED")
        self.assertLess(time.monotonic() - t0, 1.0)

        # 1b. Under single-header byte cap (200 KiB) but > MAX_TAR_PAX_RECORDS (1024) -> SIZE_CEILING_EXCEEDED
        rep_rec = b"5 a=\n" * 1100
        pax_rec = tarfile.TarInfo("pax_header")
        pax_rec.type = tarfile.XHDTYPE
        pax_rec.size = len(rep_rec)
        tgz_rec = _make_raw_tar_gz([(pax_rec, rep_rec), (ok_f, b"safe")])

        def setup_rec(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "pax_many_rec.tar.gz").write_bytes(tgz_rec)

        with self.assertRaises(guardrails.GuardrailError) as ctx_rec:
            self._run_case(setup_rec)
        self.assertEqual(ctx_rec.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # 2. Clean regular file + secret in PAX comment header -> SECRET_DETECTED (no echo)
        sec_pax = _build_pax_record("comment", ("tok=" + FAKE_GH).encode("utf-8"))
        pax_sec_info = tarfile.TarInfo("PaxHeaders.0/ok.txt")
        pax_sec_info.type = tarfile.XHDTYPE
        pax_sec_info.size = len(sec_pax)
        tgz_sec = _make_raw_tar_gz([(pax_sec_info, sec_pax), (ok_f, b"safe")])

        def setup_pax_sec(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "pax_secret.tar.gz").write_bytes(tgz_sec)

        with self.assertRaises(guardrails.GuardrailError) as ctx_ps:
            self._run_case(setup_pax_sec)
        self.assertEqual(ctx_ps.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_ps.exception))

        # 3. DIRTYPE directory entry carrying a 33-byte payload -> CORRUPT_ZIP
        dir_payload = b"D" * 33
        dir_info = tarfile.TarInfo("fake_dir/")
        dir_info.type = tarfile.DIRTYPE
        dir_info.size = len(dir_payload)
        tgz_dir = _make_raw_tar_gz([(dir_info, dir_payload)])

        def setup_dir_data(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "dir_payload.tar.gz").write_bytes(tgz_dir)

        with self.assertRaises(guardrails.GuardrailError) as ctx_dir:
            self._run_case(setup_dir_data)
        self.assertEqual(ctx_dir.exception.error_code, "CORRUPT_ZIP")

        # 4. Normal small PAX header (Chinese long path + mtime) clean .tar.gz -> passes cleanly
        long_zh_name = "文档/" + ("中文长文件名测试_" * 10) + "笔记.md"
        clean_bio = io.BytesIO()
        with tarfile.open(fileobj=clean_bio, mode="w:gz", format=tarfile.PAX_FORMAT) as tf:
            data = b"# clean chinese pax\n"
            ti = tarfile.TarInfo(name=long_zh_name)
            ti.size = len(data)
            ti.mtime = 1700000000
            tf.addfile(ti, io.BytesIO(data))

        def setup_clean_pax(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "clean_pax.tar.gz").write_bytes(clean_bio.getvalue())

        self.assertEqual(self._run_case(setup_clean_pax).staged_count, 1)

    def test_rfc1952_gzip_fextra_fname_fcomment_fhcrc_detection(self):
        def _build_rfc1952_gz(
            payload: bytes,
            *,
            fextra: bytes | None = None,
            fname: bytes | None = None,
            fcomment: bytes | None = None,
            fhcrc: bool = False,
        ) -> bytes:
            flg = 0
            opt = bytearray()
            if fextra is not None:
                flg |= 0x04
                opt += struct.pack("<H", len(fextra)) + fextra
            if fname is not None:
                flg |= 0x08
                opt += fname + b"\x00"
            if fcomment is not None:
                flg |= 0x10
                opt += fcomment + b"\x00"
            if fhcrc:
                flg |= 0x02
            hdr = bytearray(struct.pack("<BBBBIbb", 0x1F, 0x8B, 8, flg, 0, 0, 3)) + opt
            if fhcrc:
                hdr += struct.pack("<H", zlib.crc32(hdr) & 0xFFFF)
            comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-zlib.MAX_WBITS)
            body = comp.compress(payload) + comp.flush()
            trailer = struct.pack("<II", zlib.crc32(payload) & 0xFFFFFFFF, len(payload) & 0xFFFFFFFF)
            return bytes(hdr) + body + trailer

        secret_bytes = ("tok=" + FAKE_GH).encode("utf-8")
        fextra_gz = _build_rfc1952_gz(secret_bytes, fextra=b"A" * 9000)

        # case.dat, case.md -> SECRET_DETECTED (no echo)
        for fn in ("case.dat", "case.md"):
            with self.subTest(fextra_file=fn):
                def setup_fx(raw: pathlib.Path, target: pathlib.Path, name: str = fn) -> None:
                    (raw / name).write_bytes(fextra_gz)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_fx)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx.exception))

        # Embedded inside .docx and .zip -> SECRET_DETECTED (no echo)
        for outer_ext, member in ((".docx", "word/blob.dat"), (".zip", "blob.dat")):
            with self.subTest(fextra_nested=outer_ext):
                def setup_nest(raw: pathlib.Path, target: pathlib.Path, oe: str = outer_ext, m: str = member) -> None:
                    with zipfile.ZipFile(raw / f"wrap{oe}", "w") as zf:
                        zf.writestr(m, fextra_gz)

                with self.assertRaises(guardrails.GuardrailError) as ctx_n:
                    self._run_case(setup_nest)
                self.assertEqual(ctx_n.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_n.exception))

        # ASCII FNAME, FCOMMENT, FHCRC renamed .dat carrying secret -> SECRET_DETECTED
        for label, blob in (
            ("fname", _build_rfc1952_gz(secret_bytes, fname=b"A" * 100)),
            ("fcomment", _build_rfc1952_gz(secret_bytes, fcomment=b"benign ascii comment " * 10)),
            ("fhcrc", _build_rfc1952_gz(secret_bytes, fhcrc=True, fextra=b"B" * 20)),
        ):
            with self.subTest(gz_opt=label):
                def setup_opt(raw: pathlib.Path, target: pathlib.Path, d: bytes = blob) -> None:
                    (raw / "case.dat").write_bytes(d)

                with self.assertRaises(guardrails.GuardrailError) as ctx_o:
                    self._run_case(setup_opt)
                self.assertEqual(ctx_o.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx_o.exception))

        # Same FEXTRA 9000 structure with clean payload -> passes cleanly
        clean_fextra_gz = _build_rfc1952_gz(b"completely harmless text\n", fextra=b"A" * 9000)

        def setup_clean_fx(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "clean.dat").write_bytes(clean_fextra_gz)

        self.assertEqual(self._run_case(setup_clean_fx).staged_count, 1)

    def test_office_zip_dir_entries_and_corrupt_lzma_member(self):
        def _build_zip(entries: list[tuple[str, int, int, bytes]]) -> bytes:
            local_buf = bytearray()
            cd_buf = bytearray()
            for name, flags, method, payload in entries:
                fn = name.encode("utf-8")
                crc = zlib.crc32(payload) & 0xFFFFFFFF
                rel_off = len(local_buf)
                local_buf += struct.pack(
                    "<IHHHHHIIIHH",
                    0x04034B50, 63 if method == 14 else 20, flags, method, 0, 0,
                    crc, len(payload), len(payload), len(fn), 0,
                ) + fn + payload
                cd_buf += struct.pack(
                    "<IHHHHHHIIIHHHHHII",
                    0x02014B50, 63 if method == 14 else 20, 63 if method == 14 else 20,
                    flags, method, 0, 0, crc, len(payload), len(payload),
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

        # enc_dir.docx (dir entry with flag_bits |= 0x1 and secret data) -> ENCRYPTED_ZIP
        enc_dir_docx = _build_zip([("a/", 0x800 | 0x1, 0, secret_bytes)])

        def setup_enc_dir(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "enc_dir.docx").write_bytes(enc_dir_docx)

        with self.assertRaises(guardrails.GuardrailError) as ctx_ed:
            self._run_case(setup_enc_dir)
        self.assertEqual(ctx_ed.exception.error_code, "ENCRYPTED_ZIP")

        # plain_dir_payload.docx (dir entry without encryption but file_size > 0) -> CORRUPT_ZIP
        plain_dir_docx = _build_zip([("a/", 0x800, 0, secret_bytes)])

        def setup_plain_dir(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "plain_dir_payload.docx").write_bytes(plain_dir_docx)

        with self.assertRaises(guardrails.GuardrailError) as ctx_pd:
            self._run_case(setup_plain_dir)
        self.assertEqual(ctx_pd.exception.error_code, "CORRUPT_ZIP")

        # Corrupt LZMA (method 14) .docx -> CORRUPT_ZIP (no uncaught lzma.LZMAError)
        corrupt_lzma_payload = b"\x09\x14\x05\x00\x5d\x00\x00\x80\x00" + b"\xff" * 16
        corrupt_lzma_docx = _build_zip([("word/document.xml", 0x800, 14, corrupt_lzma_payload)])

        def setup_lzma_docx(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "corrupt_lzma.docx").write_bytes(corrupt_lzma_docx)

        with self.assertRaises(guardrails.GuardrailError) as ctx_lz:
            self._run_case(setup_lzma_docx)
        self.assertEqual(ctx_lz.exception.error_code, "CORRUPT_ZIP")

    def test_xz_memlimit_bomb_and_concatenated_streams(self):
        # Craft a tiny valid XZ stream header + LZMA2 block header claiming a 4095 MiB dictionary.
        stream_flags = b"\x00\x01"
        hdr = b"\xfd7zXZ\x00" + stream_flags + struct.pack("<I", zlib.crc32(stream_flags) & 0xFFFFFFFF)
        # LZMA2 filter ID = 0x21, props len = 1, props byte = 39 (dict = 3 << 30? Wait: 40 -> 0xFFFFFFFF = 4095 MiB)
        # Block header size byte = 1 => header total size = (1 + 1) * 4 = 8 bytes.
        # Byte 0: size=1; Byte 1: flags=0x00 (1 filter, no comp/uncomp size); Byte 2: ID=0x21; Byte 3: prop_len=1;
        # Byte 4: prop=40 (4095 MiB dict); Bytes 5..7 wait -> total 8 bytes incl 4B CRC => 4 bytes body!
        # Use block header size byte = 2 => total 12 bytes (8 bytes body + 4 bytes CRC32).
        blk_body = bytes([0x02, 0x00, 0x21, 0x01, 40, 0x00, 0x00, 0x00])
        blk_hdr = blk_body + struct.pack("<I", zlib.crc32(blk_body) & 0xFFFFFFFF)
        # Append minimal bytes so decoder parses block header and checks memlimit immediately.
        xz_4g_bomb = hdr + blk_hdr + b"\x00" * 32

        def setup_xz_bomb(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "dict4g.xz").write_bytes(xz_4g_bomb)

        with self.assertRaises(guardrails.GuardrailError) as ctx_bomb:
            self._run_case(setup_xz_bomb)
        self.assertEqual(ctx_bomb.exception.error_code, "SIZE_CEILING_EXCEEDED")

        # Concatenated clean multi-stream .xz passes cleanly
        concat_clean = lzma.compress(b"first stream\n") + lzma.compress(b"second stream\n")

        def setup_concat_clean(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "concat_ok.xz").write_bytes(concat_clean)

        self.assertEqual(self._run_case(setup_concat_clean).staged_count, 1)

        # Concatenated .xz with secret ONLY in second stream -> SECRET_DETECTED (no echo)
        concat_sec = lzma.compress(b"first clean\n") + lzma.compress(f"tok={FAKE_GH}\n".encode())

        def setup_concat_sec(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "concat_sec.xz").write_bytes(concat_sec)

        with self.assertRaises(guardrails.GuardrailError) as ctx_cs:
            self._run_case(setup_concat_sec)
        self.assertEqual(ctx_cs.exception.error_code, "SECRET_DETECTED")
        self.assertNotIn(FAKE_GH, str(ctx_cs.exception))

    def test_tar_sparse_pax_and_gnu_blocked_and_total_pax_record_cap(self):
        def _build_pax_record(key: str, val: bytes) -> bytes:
            body = key.encode("utf-8") + b"=" + val + b"\n"
            rec_len = len(body) + len(str(len(body))) + 1
            while True:
                cand = f"{rec_len} ".encode("ascii") + body
                if len(cand) == rec_len:
                    return cand
                rec_len = len(cand)

        def _make_raw_tar_gz(headers: list[tuple[tarfile.TarInfo, bytes]]) -> bytes:
            bio = io.BytesIO()
            with tarfile.open(fileobj=bio, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for info, payload in headers:
                    buf = info.tobuf(format=tarfile.USTAR_FORMAT)
                    tf.fileobj.write(buf)
                    if payload:
                        tf.fileobj.write(payload)
                        pad = (-len(payload)) % 512
                        if pad:
                            tf.fileobj.write(b"\x00" * pad)
                tf.fileobj.write(b"\x00" * 1024)
            return gzip.compress(bio.getvalue(), compresslevel=9)

        # 1) ~50 KB-class gzip-compressed PAX GNU.sparse 1.0 (100,000-chunk map) -> <1.0s UNSUPPORTED_ARCHIVE
        sparse_pax = (
            _build_pax_record("GNU.sparse.major", b"1")
            + _build_pax_record("GNU.sparse.minor", b"0")
            + _build_pax_record("GNU.sparse.name", b"sparse.bin")
            + _build_pax_record("GNU.sparse.realsize", b"1000000000")
        )
        sparse_map = b"100000\n" + (b"0\n1\n" * 100000)
        pax_ti = tarfile.TarInfo("PaxHeaders.0/sparse.bin")
        pax_ti.type = tarfile.XHDTYPE
        pax_ti.size = len(sparse_pax)
        file_ti = tarfile.TarInfo("sparse.bin")
        file_ti.size = len(sparse_map)
        sparse_tgz = _make_raw_tar_gz([(pax_ti, sparse_pax), (file_ti, sparse_map)])

        def setup_sparse_bomb(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "sparse_bomb.tar.gz").write_bytes(sparse_tgz)

        t0 = time.monotonic()
        with self.assertRaises(guardrails.GuardrailError) as ctx_sb:
            res_sb = self._run_case(setup_sparse_bomb)
            self.fail(f"Expected UNSUPPORTED_ARCHIVE, got {res_sb}")
        elapsed_sb = time.monotonic() - t0
        self.assertEqual(ctx_sb.exception.error_code, "UNSUPPORTED_ARCHIVE")
        self.assertLess(elapsed_sb, 1.0)

        # 2) PAX sparse with malformed map ("notanumber\n") -> UNSUPPORTED_ARCHIVE (not INVALID_INPUT)
        malformed_map = b"notanumber\n"
        file_bad = tarfile.TarInfo("sparse.bin")
        file_bad.size = len(malformed_map)
        bad_sparse_tgz = _make_raw_tar_gz([(pax_ti, sparse_pax), (file_bad, malformed_map)])

        def setup_sparse_bad(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "sparse_bad.tar.gz").write_bytes(bad_sparse_tgz)

        with self.assertRaises(guardrails.GuardrailError) as ctx_sm:
            self._run_case(setup_sparse_bad)
        self.assertEqual(ctx_sm.exception.error_code, "UNSUPPORTED_ARCHIVE")

        # 3) Legacy GNU sparse (type 'S') -> UNSUPPORTED_ARCHIVE
        gnu_sparse_ti = tarfile.TarInfo("old_sparse.bin")
        gnu_sparse_ti.type = tarfile.GNUTYPE_SPARSE
        gnu_sparse_ti.size = 0
        gnu_sparse_tgz = _make_raw_tar_gz([(gnu_sparse_ti, b"")])

        def setup_gnu_sparse(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "old_sparse.tar.gz").write_bytes(gnu_sparse_tgz)

        with self.assertRaises(guardrails.GuardrailError) as ctx_gs:
            self._run_case(setup_gnu_sparse)
        self.assertEqual(ctx_gs.exception.error_code, "UNSUPPORTED_ARCHIVE")

        # 4) Multiple PAX headers totaling > MAX_TAR_TOTAL_PAX_RECORDS (4096) -> SIZE_CEILING_EXCEEDED
        chunk_1000 = b"5 a=\n" * 1000
        headers_many: list[tuple[tarfile.TarInfo, bytes]] = []
        for idx in range(5):
            pt = tarfile.TarInfo(f"PaxHeaders.0/f{idx}")
            pt.type = tarfile.XHDTYPE
            pt.size = len(chunk_1000)
            headers_many.append((pt, chunk_1000))
            ft = tarfile.TarInfo(f"f{idx}.txt")
            ft.size = 2
            headers_many.append((ft, b"ok"))
        many_pax_tgz = _make_raw_tar_gz(headers_many)

        def setup_many_pax(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "many_pax.tar.gz").write_bytes(many_pax_tgz)

        with self.assertRaises(guardrails.GuardrailError) as ctx_mp:
            self._run_case(setup_many_pax)
        self.assertEqual(ctx_mp.exception.error_code, "SIZE_CEILING_EXCEEDED")

    def test_xz_truncated_empty_and_truncated_concat_fail_closed(self):
        s1 = lzma.compress(b"first clean payload\n")
        s2 = lzma.compress(f"tok={FAKE_GH}\n".encode())

        # Truncated single stream, 0-byte .xz, truncated+secret concat, and trailing non-zero garbage -> CORRUPT_ZIP
        bad_cases = {
            "trunc_single.xz": s1[:-10],
            "empty.xz": b"",
            "trunc_concat.xz": s1[:-24] + s2,
            "trailing_garbage.xz": s1 + b"\x00\x00\x00\x00BAD!",
        }
        for fname, blob in bad_cases.items():
            with self.subTest(xz_case=fname):
                def setup_bad_xz(raw: pathlib.Path, target: pathlib.Path, fn: str = fname, d: bytes = blob) -> None:
                    (raw / fn).write_bytes(d)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_bad_xz)
                self.assertEqual(ctx.exception.error_code, "CORRUPT_ZIP")

        # Valid single stream and multi-stream concat with zero padding between streams pass cleanly
        padded_concat = lzma.compress(b"part one\n") + (b"\x00" * 8) + lzma.compress(b"part two\n")

        def setup_good_xz(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "single_ok.xz").write_bytes(s1)
            (raw / "concat_pad_ok.xz").write_bytes(padded_concat)

        self.assertEqual(self._run_case(setup_good_xz).staged_count, 2)

    def test_private_repo_nested_uncompressed_tar_inside_bz2_and_xz(self):
        def _make_tar(entries: dict[str, bytes], mode: str = "w") -> bytes:
            bio = io.BytesIO()
            with tarfile.open(fileobj=bio, mode=mode) as tf:
                for name, data in entries.items():
                    ti = tarfile.TarInfo(name=name)
                    ti.size = len(data)
                    tf.addfile(ti, io.BytesIO(data))
            return bio.getvalue()

        clean_inner_tar = _make_tar({"hello.txt": b"clean inner\n"})
        secret_inner_tar = _make_tar({"leak.txt": f"tok={FAKE_GH}\n".encode()})

        clean_cases = {
            "outer.tar.bz2": _make_tar({"nested/inner.tar": clean_inner_tar}, mode="w:bz2"),
            "outer.tar.xz": _make_tar({"nested/inner.tar": clean_inner_tar}, mode="w:xz"),
            "single.bz2": bz2.compress(clean_inner_tar),
            "single.xz": lzma.compress(clean_inner_tar),
        }
        secret_cases = {
            "outer.tar.bz2": _make_tar({"nested/inner.tar": secret_inner_tar}, mode="w:bz2"),
            "outer.tar.xz": _make_tar({"nested/inner.tar": secret_inner_tar}, mode="w:xz"),
            "single.bz2": bz2.compress(secret_inner_tar),
            "single.xz": lzma.compress(secret_inner_tar),
        }

        for flag_label, kwargs in (
            ("private", {"is_private_repo": True}),
            ("debug", {"debug_listing": True}),
        ):
            for fname, blob in clean_cases.items():
                with self.subTest(mode=flag_label, clean=fname):
                    def setup_c(raw: pathlib.Path, target: pathlib.Path, fn: str = fname, d: bytes = blob) -> None:
                        (raw / fn).write_bytes(d)

                    self.assertEqual(self._run_case(setup_c, **kwargs).staged_count, 1)

            for fname, blob in secret_cases.items():
                with self.subTest(mode=flag_label, secret=fname):
                    def setup_s(raw: pathlib.Path, target: pathlib.Path, fn: str = fname, d: bytes = blob) -> None:
                        (raw / fn).write_bytes(d)

                    with self.assertRaises(guardrails.GuardrailError) as ctx:
                        self._run_case(setup_s, **kwargs)
                    self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
                    self.assertNotIn(FAKE_GH, str(ctx.exception))

    def test_office_zip_corrupt_bzip2_member_and_direct_gzip_header_scan(self):
        from guardrails_lib.container_scan import _scan_tar_or_gzip_fileobj
        from guardrails_lib.zip_preflight import ScanBudget

        # Corrupt bzip2 (method 12) .docx -> CORRUPT_ZIP (not GUARDRAIL_BLOCKED)
        fn = b"word/document.xml"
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
        bad_docx = local_hdr + cd_hdr + eocd

        def setup_bad_bz2_docx(raw: pathlib.Path, target: pathlib.Path) -> None:
            (raw / "bad_bz2.docx").write_bytes(bad_docx)

        with self.assertRaises(guardrails.GuardrailError) as ctx_bz:
            self._run_case(setup_bad_bz2_docx)
        self.assertEqual(ctx_bz.exception.error_code, "CORRUPT_ZIP")

        # Direct _scan_tar_or_gzip_fileobj() call catches secrets in FNAME, FCOMMENT, and FEXTRA
        secret_bytes = ("tok=" + FAKE_GH).encode("utf-8")

        def _build_gz(
            *,
            fextra: bytes | None = None,
            fname: bytes | None = None,
            fcomment: bytes | None = None,
        ) -> bytes:
            flg = 0
            opt = bytearray()
            if fextra is not None:
                flg |= 0x04
                opt += struct.pack("<H", len(fextra)) + fextra
            if fname is not None:
                flg |= 0x08
                opt += fname + b"\x00"
            if fcomment is not None:
                flg |= 0x10
                opt += fcomment + b"\x00"
            hdr = struct.pack("<BBBBIbb", 0x1F, 0x8B, 8, flg, 0, 0, 3) + bytes(opt)
            comp = zlib.compressobj(level=6, method=zlib.DEFLATED, wbits=-zlib.MAX_WBITS)
            body = comp.compress(b"clean body\n") + comp.flush()
            trailer = struct.pack("<II", zlib.crc32(b"clean body\n") & 0xFFFFFFFF, len(b"clean body\n"))
            return hdr + body + trailer

        for field_name, gz_blob in (
            ("FNAME", _build_gz(fname=secret_bytes)),
            ("FCOMMENT", _build_gz(fcomment=secret_bytes)),
            ("FEXTRA", _build_gz(fextra=secret_bytes)),
        ):
            with self.subTest(direct_gz_header=field_name):
                budget = ScanBudget(max_bytes=1024 * 1024, max_entries=100, deadline=None)
                hits = _scan_tar_or_gzip_fileobj(
                    io.BytesIO(gz_blob),
                    "direct.gz",
                    is_tar=False,
                    compression="gz",
                    depth=1,
                    max_single_bytes=1024 * 1024,
                    budget=budget,
                )
                self.assertIn("GITHUB_TOKEN", hits)


if __name__ == "__main__":
    unittest.main()
