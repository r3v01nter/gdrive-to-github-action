#!/usr/bin/env python3
"""Split guardrail test suite: SecretsTestSuite."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

_TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _guardrails_test_base import (  # noqa: E402
    FAKE_AGE,
    FAKE_AWS,
    FAKE_AWS_TEMP,
    FAKE_AZURE_KEY,
    FAKE_BEARER,
    FAKE_CF_ORIGIN,
    FAKE_DB,
    FAKE_DO,
    FAKE_GH,
    FAKE_GHO,
    FAKE_GITLAB,
    FAKE_GOOGLE,
    FAKE_GOOGLE_OAUTH_SEC,
    FAKE_GOOGLE_OAUTH_TOK,
    FAKE_HF,
    FAKE_JWT,
    FAKE_LINEAR,
    FAKE_NPM,
    FAKE_PGP_PRIV,
    FAKE_PRIV,
    FAKE_PYPI,
    FAKE_SENDGRID,
    FAKE_SHOPIFY,
    FAKE_SK,
    FAKE_SLACK_APP,
    FAKE_SLACK_BOT,
    FAKE_SLACK_HOOK,
    FAKE_STRIPE_RK,
    FAKE_STRIPE_SK,
    FAKE_SUPABASE,
    FAKE_TELEGRAM,
    FAKE_TWILIO,
    FAKE_URL_AUTH,
    FAKE_VAULT,
    FAKE_VAULT_BATCH,
    GuardrailsTestBase,
    _make_jwt,
    guardrails,
)


class SecretsTestSuite(GuardrailsTestBase):
    def test_clean_placeholders_and_safe_doc_names(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "guide.md").write_text(
                "Example header: Authorization: Bearer <PAT>\n"
                "DB format: postgres://user:<password>@host/db\n"
                "Token prefix mention: ghp_\n",
                encoding="utf-8",
            )
            (raw / "token_budget.md").write_text("# Token budget notes", encoding="utf-8")
            (raw / "secret_chapter.md").write_text("# Chapter 1", encoding="utf-8")
            (raw / "credentials_guide.md").write_text("# How credentials work", encoding="utf-8")
            (raw / ".env.example").write_text("API_KEY=your_key_here", encoding="utf-8")
            with zipfile.ZipFile(raw / "ok.zip", "w") as zf:
                zf.writestr("sub/chapter1.md", "# Chapter 1")

        res = self._run_case(setup)
        self.assertEqual(res.staged_count, 6)
        self.assertEqual(res.unzipped_count, 1)

    def test_sensitive_credential_filenames(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            for name in (
                ".env",
                ".env.local",
                "credentials.json",
                "secrets.yaml",
                "token.json",
                "client_secret_123.json",
                "service-account-prod.json",
                ".npmrc",
                "id_ed25519",
                "rclone.conf",
                ".git-credentials",
                "_netrc",
                "terraform.tfstate",
                "terraform.tfstate.backup",
                "prod.tfvars",
                "AuthKey.p8",
                "deploy.ppk",
                "office.ovpn",
            ):
                (raw / name).write_text("placeholder", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SENSITIVE_NAME") as ctx:
            self._run_case(setup, is_private_repo=True)
        self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
        msg = str(ctx.exception)
        for expected in ("rclone.conf", ".git-credentials", "_netrc", "terraform.tfstate", "prod.tfvars", "AuthKey.p8", "deploy.ppk", "office.ovpn"):
            self.assertIn(expected, msg)

    def test_secret_content_rules_and_no_echo(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "a.txt").write_text(FAKE_PRIV, encoding="utf-8")
            (raw / "b.txt").write_text(FAKE_JWT, encoding="utf-8")
            (raw / "c.txt").write_text(FAKE_BEARER, encoding="utf-8")
            (raw / "d.txt").write_text(FAKE_DB, encoding="utf-8")
            (raw / "e.txt").write_text(FAKE_AWS, encoding="utf-8")
            (raw / "e2.txt").write_text(FAKE_AWS_TEMP, encoding="utf-8")
            (raw / "f.txt").write_text(FAKE_GOOGLE, encoding="utf-8")
            (raw / "f2.txt").write_text(FAKE_GOOGLE_OAUTH_SEC, encoding="utf-8")
            (raw / "f3.txt").write_text(FAKE_GOOGLE_OAUTH_TOK, encoding="utf-8")
            (raw / "g.txt").write_text(FAKE_SK, encoding="utf-8")
            (raw / "h.txt").write_text("oauth=" + FAKE_GHO, encoding="utf-8")
            (raw / "i.txt").write_text(
                '{"type": "service_account", "private_key": "' + "-----BEGIN " + 'PRIVATE KEY-----\\nMIIB"}',
                encoding="utf-8",
            )
            (raw / "j.txt").write_text(FAKE_PGP_PRIV, encoding="utf-8")
            (raw / "k.txt").write_text(FAKE_STRIPE_SK, encoding="utf-8")
            (raw / "k2.txt").write_text(FAKE_STRIPE_RK, encoding="utf-8")
            (raw / "l.txt").write_text(FAKE_SLACK_BOT, encoding="utf-8")
            (raw / "l2.txt").write_text(FAKE_SLACK_APP, encoding="utf-8")
            (raw / "l3.txt").write_text(FAKE_SLACK_HOOK, encoding="utf-8")
            (raw / "m.txt").write_text(FAKE_GITLAB, encoding="utf-8")
            (raw / "n.txt").write_text(FAKE_HF, encoding="utf-8")
            (raw / "o.txt").write_text(FAKE_NPM, encoding="utf-8")
            (raw / "o2.txt").write_text(FAKE_PYPI, encoding="utf-8")
            (raw / "p.txt").write_text(FAKE_SENDGRID, encoding="utf-8")
            (raw / "q.txt").write_text(FAKE_TELEGRAM, encoding="utf-8")

        with self.assertRaises(guardrails.GuardrailError) as ctx:
            self._run_case(setup)
        self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
        msg = str(ctx.exception)
        for marker in (
            "SUSPECTED_SECRET:PRIVATE_KEY",
            "SUSPECTED_SECRET:JWT",
            "SUSPECTED_SECRET:BEARER_TOKEN",
            "SUSPECTED_SECRET:DB_URL_PASSWORD",
            "SUSPECTED_SECRET:AWS_ACCESS_KEY",
            "SUSPECTED_SECRET:GOOGLE_API_KEY",
            "SUSPECTED_SECRET:GOOGLE_OAUTH_CLIENT_SECRET",
            "SUSPECTED_SECRET:GOOGLE_OAUTH_ACCESS_TOKEN",
            "SUSPECTED_SECRET:API_KEY_SK",
            "SUSPECTED_SECRET:GITHUB_TOKEN",
            "SUSPECTED_SECRET:GCP_SA_JSON",
            "SUSPECTED_SECRET:STRIPE_KEY",
            "SUSPECTED_SECRET:SLACK_TOKEN",
            "SUSPECTED_SECRET:SLACK_WEBHOOK",
            "SUSPECTED_SECRET:GITLAB_TOKEN",
            "SUSPECTED_SECRET:HUGGINGFACE_TOKEN",
            "SUSPECTED_SECRET:NPM_TOKEN",
            "SUSPECTED_SECRET:PYPI_TOKEN",
            "SUSPECTED_SECRET:SENDGRID_API_KEY",
            "SUSPECTED_SECRET:TELEGRAM_BOT_TOKEN",
        ):
            self.assertIn(marker, msg)
        for secret_val in (
            FAKE_JWT, FAKE_DB, FAKE_GHO, FAKE_AWS, FAKE_AWS_TEMP, FAKE_GOOGLE,
            FAKE_GOOGLE_OAUTH_SEC, FAKE_GOOGLE_OAUTH_TOK, FAKE_SK, "s3cr3tPass",
            FAKE_STRIPE_SK, FAKE_STRIPE_RK, FAKE_SLACK_BOT, FAKE_SLACK_APP,
            FAKE_SLACK_HOOK, FAKE_GITLAB, FAKE_HF, FAKE_NPM, FAKE_PYPI,
            FAKE_SENDGRID, FAKE_TELEGRAM,
        ):
            self.assertNotIn(secret_val, msg)

    def test_utf16_utf32_cross_chunk_and_single_nul_polyglot(self):
        for enc_name in ("utf-16-le", "utf-32-le", "utf-32-be"):
            with self.subTest(encoding=enc_name):
                def setup_enc(raw: pathlib.Path, target: pathlib.Path, enc=enc_name):
                    (raw / f"{enc}.txt").write_bytes(("token=" + FAKE_GH).encode(enc))

                with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
                    self._run_case(setup_enc)

        # BOM-less UTF-32 LE/BE detection must NOT be skipped as >10% NUL binary.
        raw_u32_le = ("token=" + FAKE_GH).encode("utf-32-le")[4:]
        raw_u32_be = ("token=" + FAKE_GH).encode("utf-32-be")[4:]
        self.assertEqual(guardrails.detect_text_encoding(raw_u32_le), "utf-32-le")
        self.assertEqual(guardrails.detect_text_encoding(raw_u32_be), "utf-32-be")

        # Odd-length BOM-less UTF-16 LE/BE (e.g. trailing 1 byte) MUST still be detected and scanned.
        odd_u16_le = ("token=" + FAKE_GH).encode("utf-16-le")[2:] + b"!"
        odd_u16_be = ("token=" + FAKE_GH).encode("utf-16-be")[2:] + b"!"
        self.assertEqual(len(odd_u16_le) % 2, 1)
        self.assertEqual(guardrails.detect_text_encoding(odd_u16_le), "utf-16-le")
        self.assertEqual(guardrails.detect_text_encoding(odd_u16_be), "utf-16-be")
        for label, payload in (("odd_u16_le", odd_u16_le), ("odd_u16_be", odd_u16_be)):
            with self.subTest(odd_utf16=label):
                def setup_odd(raw: pathlib.Path, target: pathlib.Path, b=payload):
                    (raw / "odd.txt").write_bytes(b)

                with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
                    self._run_case(setup_odd)

        def setup_cross_chunk(raw: pathlib.Path, target: pathlib.Path):
            padding = "p" * (1024 * 1024 - 9) + " "
            (raw / "chunk.txt").write_text(padding + FAKE_GH, encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_cross_chunk)

        def setup_single_nul(raw: pathlib.Path, target: pathlib.Path):
            (raw / "poly.txt").write_bytes(b"\x00header\ntoken=" + FAKE_GH.encode("utf-8"))

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_single_nul)

    def test_mz_plaintext_scanned_while_valid_pe_skipped(self):
        def setup_mz_text(raw: pathlib.Path, target: pathlib.Path):
            (raw / "mz_notes.txt").write_text("MZ\nGITHUB_TOKEN=" + FAKE_GH + "\n", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_mz_text)

        # Spoofed MZ + PE\x00\x00 header with pure plaintext secret after PE signature MUST be scanned.
        fake_pe = bytearray(0x44)
        fake_pe[0:2] = b"MZ"
        fake_pe[0x3C:0x40] = (0x40).to_bytes(4, "little")
        fake_pe[0x40:0x44] = b"PE\x00\x00"
        fake_pe_bytes = bytes(fake_pe) + ("GITHUB_TOKEN=" + FAKE_GH + "\n").encode("utf-8")
        self.assertFalse(guardrails.is_pe_executable(fake_pe_bytes))
        self.assertEqual(guardrails.detect_text_encoding(fake_pe_bytes), "utf-8")

        def setup_fake_pe(raw: pathlib.Path, target: pathlib.Path):
            (raw / "spoof.bin").write_bytes(fake_pe_bytes)

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_fake_pe)

        # Genuine minimal MZ + PE\x00\x00 header with binary payload after it MUST be skipped.
        pe_header = bytearray(128)
        pe_header[0:2] = b"MZ"
        pe_header[0x3C:0x40] = (0x40).to_bytes(4, "little")
        pe_header[0x40:0x44] = b"PE\x00\x00"
        self.assertTrue(guardrails.is_pe_executable(bytes(pe_header)))
        self.assertIsNone(guardrails.detect_text_encoding(bytes(pe_header)))
        self.assertFalse(guardrails.is_pe_executable(b"MZ plain text header"))
        self.assertEqual(guardrails.detect_text_encoding(b"MZ plain text header"), "utf-8")

        # Real binary with many 32-bit zero high bytes must be skipped BEFORE BOM-less UTF-32 heuristics.
        bin_with_u32_zeros = b"\x00\x00\x00\x18ftypmp42" + (b"a\x00\x00\x00" * 20)
        self.assertIsNone(guardrails.detect_text_encoding(bin_with_u32_zeros))

    def test_id3_plaintext_scanned_while_valid_id3v2_skipped(self):
        def setup_id3_text(raw: pathlib.Path, target: pathlib.Path):
            (raw / "id3_notes.txt").write_text("ID3_TOKEN=" + FAKE_GH + "\n", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_id3_text)

        # Valid ID3v2 header WITHOUT real binary evidence must still be scanned.
        fake_id3_utf8 = b"ID3\x03\x00\x00\x00\x00\x00\x21token=" + FAKE_GH.encode("utf-8")
        self.assertFalse(guardrails.is_id3v2_audio(fake_id3_utf8))
        self.assertEqual(guardrails.detect_text_encoding(fake_id3_utf8), "utf-8")

        valid_id3 = b"ID3\x03\x00\x00\x00\x00\x00\x21\xff\xfb\x90\x00\x00\x00"
        bad_version = b"ID3\x05\x00\x00\x00\x00\x00\x21\xff\xfb"
        bad_revision = b"ID3\x03\x01\x00\x00\x00\x00\x21\xff\xfb"
        bad_synchsafe = b"ID3\x03\x00\x00\x80\x00\x00\x00\xff\xfb"
        self.assertTrue(guardrails.is_id3v2_audio(valid_id3))
        self.assertIsNone(guardrails.detect_text_encoding(valid_id3))
        self.assertFalse(guardrails.is_id3v2_audio(b"ID3 plain text"))
        self.assertEqual(guardrails.detect_text_encoding(b"ID3 plain text"), "utf-8")
        self.assertFalse(guardrails.is_id3v2_audio(bad_version))
        self.assertFalse(guardrails.is_id3v2_audio(bad_revision))
        self.assertFalse(guardrails.is_id3v2_audio(bad_synchsafe))

    def test_ascii_and_short_magic_polyglots_scanned_while_real_binaries_skipped(self):
        polyglots = {
            "gif.txt": b"GIF89a\n1234567890\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "gif_single_nul.txt": b"GIF89a\x001234567890\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "riff.txt": b"RIFF1234WAVEfmt \ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "ogg.txt": b"OggS0123456789012345678901234\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "pdf.txt": b"%PDF-1.7\n%comment\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "ftyp.txt": b"0000ftypisom\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "sqlite.txt": b"SQLite format 3\ntoken=" + FAKE_GH.encode("utf-8") + b"\n",
            "gzip_fake.txt": b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03token=" + FAKE_GH.encode("utf-8"),
            "jpeg_fake.txt": b"\xff\xd8\xff\x00token=" + FAKE_GH.encode("utf-8"),
        }
        for name, content in polyglots.items():
            with self.subTest(polyglot=name):
                def setup(raw: pathlib.Path, target: pathlib.Path, n=name, c=content):
                    (raw / n).write_bytes(c)

                with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
                    self._run_case(setup)

        real_headers = {
            "gif": b"GIF89a\x01\x00\x01\x00\x80\x00\x00\xff\xff\xff\x00\x00\x00",
            "wav": b"RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00",
            "ogg": b"OggS\x00\x02" + b"\x00" * 22 + b"\x01\x1e\x01vorbis\x00\x00\x00\x00",
            "pdf": b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj\n",
            "mp4": b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom",
            "sqlite": b"SQLite format 3\x00\x10\x00\x01\x01",
            "gzip": b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\xed\xc1\x01\x0d\x00\x00\x00\xc2\xa0",
            "jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00\xff\xdb",
        }
        for kind, hdr in real_headers.items():
            with self.subTest(real_binary=kind):
                self.assertIsNone(guardrails.detect_text_encoding(hdr))

    def test_exempt_sha256_exact_match_and_streaming_hash(self):
        fixture_bytes = ("synthetic_fixture=" + FAKE_GH).encode("utf-8")
        fixture_sha = hashlib.sha256(fixture_bytes).hexdigest()

        def setup_exact(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fixture.py").write_bytes(fixture_bytes)

        def setup_tampered(raw: pathlib.Path, target: pathlib.Path):
            (raw / "fixture.py").write_bytes(fixture_bytes + b" ")

        buf = io.StringIO()
        with mock.patch.object(
            pathlib.Path,
            "read_bytes",
            side_effect=AssertionError("read_bytes must not be used for SHA-256 hashing"),
        ), contextlib.redirect_stdout(buf):
            res = self._run_case(setup_exact, exempt_gh_sha256={fixture_sha})
        self.assertEqual(res.staged_count, 1)
        self.assertIn("::warning::Allowlist exemption applied", buf.getvalue())
        self.assertIn("exempt_github_token_sha256 exact SHA256 match", buf.getvalue())

        with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:GITHUB_TOKEN"):
            self._run_case(setup_tampered, exempt_gh_sha256={fixture_sha})

    def test_f01_binary_magic_and_nul_padded_secrets_blocked(self):
        # Genuine binary headers stay classified as None by detect_text_encoding,
        # yet scan_file_for_secrets extracts printable ASCII & UTF-16LE/BE runs and blocks embedded tokens.
        cases = {
            "png_ascii.bin": b"\x89PNG\r\n\x1a\n" + b"\x00\x01\x02\x03" + ("token=" + FAKE_GH).encode("ascii"),
            "elf_ascii.bin": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 16 + ("AWS=" + FAKE_AWS).encode("ascii"),
            "nul_1000_ascii.bin": (b"\x00" * 1000) + ("token=" + FAKE_GH).encode("ascii"),
            "header_8192_utf16le.txt": (b"A" * 8192) + ("token=" + FAKE_GH).encode("utf-16-le"),
            "png_utf16be.bin": b"\x89PNG\r\n\x1a\n" + b"\x00" * 12 + ("token=" + FAKE_GH).encode("utf-16-be"),
        }
        for name, payload in cases.items():
            with self.subTest(case=name):
                def setup(raw: pathlib.Path, target: pathlib.Path, n=name, p=payload):
                    (raw / n).write_bytes(p)

                with self.assertRaisesRegex(guardrails.GuardrailError, "SUSPECTED_SECRET:") as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(FAKE_GH, str(ctx.exception))
                self.assertNotIn(FAKE_AWS, str(ctx.exception))

        # Clean real PNG/ELF bytes without secrets still pass cleanly.
        def setup_clean_bins(raw: pathlib.Path, target: pathlib.Path):
            (raw / "clean.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01")
            (raw / "clean.elf").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)

        res = self._run_case(setup_clean_bins)
        self.assertEqual(res.staged_count, 2)

    def test_m05_deep_utf32_glued_jwt_overlap_zerowidth_and_gcp_gap(self):
        # Build genuine non-eyJ JWTs starting with eyI and ewog
        jwt_eyi_hdr = base64.urlsafe_b64encode(b'{" alg":"HS256"}').rstrip(b"=").decode("ascii")
        jwt_eyi_pay = base64.urlsafe_b64encode(b'{"sub":"u123"}').rstrip(b"=").decode("ascii")
        jwt_eyi = f"{jwt_eyi_hdr}.{jwt_eyi_pay}." + "c" * 16
        self.assertTrue(jwt_eyi.startswith("eyI"), msg=jwt_eyi)
        jwt_ewog_hdr = base64.urlsafe_b64encode(b'{\n "alg":"HS256"}').rstrip(b"=").decode("ascii")
        jwt_ewog_pay = base64.urlsafe_b64encode(b'{"sub":"u456"}').rstrip(b"=").decode("ascii")
        jwt_ewog = f"{jwt_ewog_hdr}.{jwt_ewog_pay}." + "s" * 16
        self.assertTrue(jwt_ewog.startswith("ewog"), msg=jwt_ewog)

        # Long 2500-char JWT crossing the 1 MiB chunk boundary
        long_jwt = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"pad": "x" * 1800}, sig_char="z")
        self.assertGreater(len(long_jwt), 2400)

        # Zero-width obfuscated token & \uXXXX JSON escape
        zw_tok = FAKE_GH[:3] + "\u200b" + FAKE_GH[3:]
        u_esc_tok = "\\u0067" + FAKE_GH[1:]

        # Large-gap GCP SA JSON (> 600 chars between type and private_key)
        big_gap_sa = '{"type":"service_account","note":"' + ("a" * 2000) + '","private_key":"-----BEGIN ' + 'PRIVATE KEY-----\\nMIIB"}'

        cases = {
            "png_utf32le.bin": (b"\x89PNG\r\n\x1a\n" + b"\x00" * 12 + ("tok=" + FAKE_GH).encode("utf-32-le"), "GITHUB_TOKEN"),
            "hdr8192_utf32le.txt": (b"A" * 8192 + ("tok=" + FAKE_GH).encode("utf-32-le"), "GITHUB_TOKEN"),
            "utf16_ascii_tail.bin": (("header text\n" * 40).encode("utf-16-le") + ("tok=" + FAKE_GH).encode("ascii"), "GITHUB_TOKEN"),
            "elf_glued_ghp.bin": (b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"ELF" + FAKE_GH.encode("ascii"), "GITHUB_TOKEN"),
            "nul_aaaa_glued.bin": (b"\x00" * 1000 + b"AAAA" + FAKE_GH.encode("ascii"), "GITHUB_TOKEN"),
            "jwt_eyi.txt": (jwt_eyi.encode("utf-8"), "JWT"),
            "jwt_ewog.txt": (jwt_ewog.encode("utf-8"), "JWT"),
            "jwt_cross_chunk.txt": (("p" * (1024 * 1024 - 101) + " ").encode("utf-8") + long_jwt.encode("utf-8"), "JWT"),
            "zerowidth.txt": (zw_tok.encode("utf-8"), "GITHUB_TOKEN"),
            "json_uescape.txt": (u_esc_tok.encode("utf-8"), "GITHUB_TOKEN"),
            "gcp_large_gap.txt": (big_gap_sa.encode("utf-8"), "GCP_SA_JSON"),
        }
        for name, (payload, expected_rule) in cases.items():
            with self.subTest(case=name):
                def setup(raw: pathlib.Path, target: pathlib.Path, fn=name, p=payload):
                    (raw / fn).write_bytes(p)

                with self.assertRaisesRegex(guardrails.GuardrailError, f"SUSPECTED_SECRET:{expected_rule}") as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")

    def test_m06_path_sensitive_rules_and_generic_high_entropy(self):
        sensitive_paths = (
            ".aws/credentials",
            ".docker/config.json",
            ".kube/config",
            "gcp/application_default_credentials.json",
            ".ssh/config",
            ".ssh/authorized_keys",
            "gcloud/credentials.db",
        )
        for sp in sensitive_paths:
            with self.subTest(sensitive_path=sp):
                def setup(raw: pathlib.Path, target: pathlib.Path, p=sp):
                    fp = raw / p
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text("stub", encoding="utf-8")

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")

        # High-entropy generic password / api_key assignments blocked
        for label, line in (
            ("password", "password=" + "Tr0ub4dor&X9!mK2qZ8w"),
            ("api_key", 'api_key: "' + "aB3dE5fG7hJ9kL1mN3pQ" + '"'),
        ):
            with self.subTest(generic=label):
                def setup_gen(raw: pathlib.Path, target: pathlib.Path, ln=line):
                    (raw / "cfg.yaml").write_text(ln + "\n", encoding="utf-8")

                with self.assertRaises(guardrails.GuardrailError) as ctx_g:
                    self._run_case(setup_gen)
                self.assertEqual(ctx_g.exception.error_code, "SECRET_DETECTED")

        # Placeholders still allowed
        def setup_ph(raw: pathlib.Path, target: pathlib.Path):
            (raw / "docs.md").write_text(
                "password=<your_strong_password_here>\n"
                "api_key=example_placeholder_value_1234\n"
                "client_secret=synthetic_dummy_secret_value\n",
                encoding="utf-8",
            )

        self.assertEqual(self._run_case(setup_ph).staged_count, 1)

    def test_task21_p2_glued_text_binary_zw_json_keys_paths_and_ci_dirs(self):
        # Glued plaintext prefixes & binary zero-width obfuscation
        glued_cases = {
            "xbearer.txt": ("XBearer " + "x" * 28).encode("utf-8"),
            "xpostgres.txt": ("x" + FAKE_DB).encode("utf-8"),
            "wordghp.txt": ("word" + FAKE_GH).encode("utf-8"),
            "png_zw_utf8.bin": b"\x89PNG\r\n\x1a\n\x00\x00" + (FAKE_GH[:3] + "\u200b" + FAKE_GH[3:]).encode("utf-8"),
            "png_zw_u16.bin": b"\x89PNG\r\n\x1a\n\x00\x00" + (FAKE_GH[:4] + "\u200b" + FAKE_GH[4:]).encode("utf-16-le"),
        }
        for name, payload in glued_cases.items():
            with self.subTest(glued=name):
                def setup_glued(raw: pathlib.Path, target: pathlib.Path, fn=name, p=payload):
                    (raw / fn).write_bytes(p)

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_glued)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")

        # JSON quoted/hyphenated keys & AWS secret key assignment
        high_ent = "Tr0ub4dor&X9!mK2qZ8w"
        for label, body in (
            ("json_password", json.dumps({"password": high_ent})),
            ("json_api_key_dash", json.dumps({"api-key": high_ent})),
            ("aws_secret", f"aws_secret_access_key={high_ent}"),
        ):
            with self.subTest(key_case=label):
                def setup_jk(raw: pathlib.Path, target: pathlib.Path, b=body):
                    (raw / "cfg.json").write_text(b, encoding="utf-8")

                with self.assertRaises(guardrails.GuardrailError) as ctx_jk:
                    self._run_case(setup_jk)
                self.assertEqual(ctx_jk.exception.error_code, "SECRET_DETECTED")

        # Placeholder JSON token stays allowed
        def setup_tok_ph(raw: pathlib.Path, target: pathlib.Path):
            (raw / "example.json").write_text('{"token": "your_token_here_please"}', encoding="utf-8")
        self.assertEqual(self._run_case(setup_tok_ph).staged_count, 1)

        # Extended sensitive paths
        for sp in (".gnupg/secring.gpg", ".azure/accessTokens.json", ".composer/auth.json", ".m2/settings.xml"):
            with self.subTest(sens_path=sp):
                def setup_sp(raw: pathlib.Path, target: pathlib.Path, p=sp):
                    fp = raw / p
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text("stub", encoding="utf-8")

                with self.assertRaises(guardrails.GuardrailError) as ctx_sp:
                    self._run_case(setup_sp)
                self.assertEqual(ctx_sp.exception.error_code, "SECRET_DETECTED")

        # Extended CI permanent protection & build task scripts
        for cp in (".gitea/workflows/a.yml", ".forgejo/workflows/a.yml", ".buildkite/pipeline.yml"):
            with self.subTest(ci_dir=cp):
                def setup_ci(raw: pathlib.Path, target: pathlib.Path, p=cp):
                    with zipfile.ZipFile(raw / "ci.zip", "w") as zf:
                        zf.writestr(p, "steps: []")

                with self.assertRaises(guardrails.GuardrailError) as ctx_ci:
                    self._run_case(setup_ci, allow_build_config_files=True, allow_agent_config_files=True)
                self.assertEqual(ctx_ci.exception.error_code, "PROTECTED_PATH_BLOCKED")

        for bp in ("justfile", "Taskfile.yml"):
            with self.subTest(build_task=bp):
                def setup_bt(raw: pathlib.Path, target: pathlib.Path, p=bp):
                    with zipfile.ZipFile(raw / "bt.zip", "w") as zf:
                        zf.writestr(p, "default:\n\techo hi\n")

                with self.assertRaises(guardrails.GuardrailError) as ctx_bt:
                    self._run_case(setup_bt, allow_build_config_files=False)
                self.assertEqual(ctx_bt.exception.error_code, "BUILD_CONFIG_BLOCKED")

        def setup_jf(raw: pathlib.Path, target: pathlib.Path):
            (raw / "justfile").write_text("default:\n\techo ok\n", encoding="utf-8")
        self.assertEqual(self._run_case(setup_jf, allow_build_config_files=True).staged_count, 1)

    def test_expanded_gitleaks_high_signal_rules_positive_and_negative(self):
        positives = (
            ("AGE_SECRET_KEY", FAKE_AGE),
            ("HASHICORP_VAULT_TOKEN", FAKE_VAULT),
            ("HASHICORP_VAULT_TOKEN", FAKE_VAULT_BATCH),
            ("SHOPIFY_TOKEN", FAKE_SHOPIFY),
            ("DIGITALOCEAN_TOKEN", FAKE_DO),
            ("LINEAR_API_KEY", FAKE_LINEAR),
            ("SUPABASE_TOKEN", FAKE_SUPABASE),
            ("CLOUDFLARE_ORIGIN_CA", FAKE_CF_ORIGIN),
            ("TWILIO_API_KEY", f'TWILIO_API_KEY="{FAKE_TWILIO}"'),
            ("AZURE_STORAGE_KEY", f"DefaultEndpointsProtocol=https;AccountName=demo;{FAKE_AZURE_KEY};EndpointSuffix=core.windows.net"),
            ("URL_BASIC_AUTH", FAKE_URL_AUTH),
        )
        for rule, sample in positives:
            with self.subTest(positive=rule):
                hits: list[str] = []
                guardrails.scan_text_for_hits(sample, hits)
                self.assertIn(rule, hits)

                def setup_pos(raw: pathlib.Path, target: pathlib.Path, txt=sample):
                    (raw / "leak.txt").write_text(txt + "\n", encoding="utf-8")

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup_pos)
                self.assertEqual(ctx.exception.error_code, "SECRET_DETECTED")
                self.assertNotIn(sample, str(ctx.exception))

        # Low-signal / non-matching decoys must not false-positive
        negatives = (
            "AGE-SECRET-KEY-1TOOSHORT",
            "hvs.short",
            "shpat_nothex1234",
            "dop_v1_short",
            "lin_api_short",
            "sbp_short",
            "v1.0-short-decoy",
            "DISK" + ("1234abcd" * 4) + " unrelated disk identifier",
            "AccountKey=short",
            "https://docs.example.com/guide",
        )
        for decoy in negatives:
            with self.subTest(negative=decoy[:24]):
                hits = []
                guardrails.scan_text_for_hits(decoy, hits)
                self.assertEqual(hits, [])

    def test_tightened_placeholder_exemption_and_new_generic_keywords(self):
        # Real high-entropy secrets containing substrings "test" or "example" MUST still be blocked
        tricky_secrets = (
            ("pwd", "pwd=" + "Tr0ub4dor_test_X9!mK2qZ8"),
            ("passwd", "passwd=" + "example_K9mQ7zR2!pL8xW4v"),
            ("credential", 'credential: "' + "aB3dE5testF7hJ9kL1mN3pQ" + '"'),
            ("secret_key", "secret_key=" + "sample_Z8wX2qM9!kL4pR7vN"),
            ("access_token", "access_token=" + "dummy_Q9mK2zW7!xP4rL8vN"),
            ("auth_token", "auth_token=" + "K9mQ7exampleR2!pL8xW4vN"),
        )
        for label, line in tricky_secrets:
            with self.subTest(blocked_generic=label):
                hits: list[str] = []
                guardrails.scan_text_for_hits(line, hits)
                self.assertIn("GENERIC_SECRET_ASSIGNMENT", hits)

        # Whole-value placeholders remain allowed
        safe_docs = (
            "pwd=<your_password_here>\n"
            "passwd=${DB_PASSWORD}\n"
            "credential={{MY_CREDENTIAL}}\n"
            "secret_key=example_placeholder_value_1234\n"
            "access_token=synthetic_dummy_token_value\n"
            "auth_token=xxxxxxxxxxxxxxxxxxxx\n"
            "api_key=REPLACE_ME_WITH_REAL_KEY\n"
        )
        hits = []
        guardrails.scan_text_for_hits(safe_docs, hits)
        self.assertEqual(hits, [])

    def test_url_basic_auth_placeholder_and_real_variants(self):
        real_urls = (
            "https://admin:K9mQ7zR2pL8xW4vN@db.internal/service",
            "http://svc_user:Str0ngPass9988@api.internal:8080/v1",
            "https://deploy:Xy9Kp2Lm4Qn7Rs1T@registry.example.org/push",
        )
        for u in real_urls:
            with self.subTest(real_url=u[:28]):
                hits: list[str] = []
                guardrails.scan_text_for_hits(u, hits)
                self.assertIn("URL_BASIC_AUTH", hits)

        placeholder_urls = (
            "https://user:<password>@api.example.com/v1",
            "https://user:${API_TOKEN}@api.example.com/v1",
            "https://{{USER}}:{{PASSWORD_LONG}}@api.example.com/v1",
            "https://user:your_password_here@api.example.com/v1",
            "https://user:placeholder_secret@api.example.com/v1",
            "https://user:xxxxxxxxxxxx@api.example.com/v1",
        )
        for u in placeholder_urls:
            with self.subTest(placeholder_url=u[:28]):
                hits = []
                guardrails.scan_text_for_hits(u, hits)
                self.assertNotIn("URL_BASIC_AUTH", hits)

    def test_byte_prefilters_zero_width_and_stride2_wide_equivalence(self):
        # Clean ASCII bypasses zero-width stripping fast path cleanly
        ascii_only = b"plain clean ASCII text without any special bytes 1234567890"
        self.assertIs(guardrails.strip_zero_width_bytes(ascii_only), ascii_only)

        # UTF-8, UTF-16LE, UTF-16BE, UTF-32LE, UTF-32BE zero-width sequences still stripped
        for enc in ("utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
            tok = FAKE_GH[:10] + "\u200b" + FAKE_GH[10:]
            payload = b"\x89PNG\r\n\x1a\n\x00" + tok.encode(enc) + b"\x00"
            hits: list[str] = []
            guardrails.scan_binary_runs(payload, hits, include_ascii=True)
            self.assertIn("GITHUB_TOKEN", hits, f"missed ZW-split token in {enc}")

        # Even-aligned and odd-aligned UTF-16LE / UTF-32LE secrets both caught by tail-anchor fast path
        for pad_len in (0, 1, 2, 3):
            for enc in ("utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"):
                blob = b"\xff" * pad_len + ("k=" + FAKE_GH).encode(enc) + b"\xfe"
                hits = []
                guardrails.scan_binary_runs(blob, hits, include_ascii=False)
                self.assertIn("GITHUB_TOKEN", hits, f"missed {enc} at pad={pad_len}")

        # Dot-gated JWT check ignores words containing "ey"/"ew" without dots while catching real JWT
        no_dot_hits: list[str] = []
        guardrails.scan_text_for_hits("they knew every key view overview review", no_dot_hits)
        self.assertEqual(no_dot_hits, [])
        jwt_hits: list[str] = []
        guardrails.scan_text_for_hits(FAKE_JWT, jwt_hits)
        self.assertIn("JWT", jwt_hits)

    def test_gdrive_sync_ignore_allows_scoped_content_secret_with_warning(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            repo = td_p / "repo"
            target = repo / "inbox" / "gdrive"
            raw = td_p / "raw"
            stage = td_p / "stage"
            target.mkdir(parents=True)
            raw.mkdir()

            # 1) Specific rule + target_subdir-relative glob + repo-root-relative glob
            (repo / ".gdrive-sync-ignore").write_text(
                "\n".join([
                    "# allow synthetic fixtures only",
                    "secret:GENERIC_SECRET_ASSIGNMENT:docs/fixtures/*.md",
                    "secret:*:inbox/gdrive/tests/fixtures/synthetic.txt",
                    "",
                ]),
                encoding="utf-8",
            )
            (raw / "docs" / "fixtures").mkdir(parents=True)
            (raw / "docs" / "fixtures" / "nested").mkdir(parents=True)
            (raw / "tests" / "fixtures").mkdir(parents=True)
            generic_line = "api_" + "key" + " = " + '"' + "A9kLm2Qp7Zx4Wv8Tn3Ry6Bj1" + '"\n'
            (raw / "docs" / "fixtures" / "sample.md").write_text(generic_line, encoding="utf-8")
            (raw / "tests" / "fixtures" / "synthetic.txt").write_text(f"tok={FAKE_GH}\n", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                res = guardrails.run_guardrails(
                    raw, stage, target, repo_root=repo, debug_listing=True
                )
            self.assertEqual(res.staged_count, 2)
            out = buf.getvalue()
            self.assertIn(
                "::warning::Ignore rule applied (.gdrive-sync-ignore): GENERIC_SECRET_ASSIGNMENT on docs/fixtures/sample.md",
                out,
            )
            self.assertIn(
                "::warning::Ignore rule applied (.gdrive-sync-ignore): GITHUB_TOKEN on tests/fixtures/synthetic.txt",
                out,
            )

            # 2) Public repo redacts filenames in warning when debug_listing=False
            buf_pub = io.StringIO()
            with contextlib.redirect_stdout(buf_pub):
                guardrails.run_guardrails(
                    raw, stage, target, repo_root=repo, debug_listing=False, is_private_repo=False
                )
            self.assertIn("::warning::Ignore rule applied (.gdrive-sync-ignore): GITHUB_TOKEN on ", buf_pub.getvalue())
            self.assertNotIn("synthetic.txt", buf_pub.getvalue())

            # 3) '*' must NOT cross '/' (docs/fixtures/*.md does not match docs/fixtures/nested/x.md)
            (raw / "docs" / "fixtures" / "nested" / "x.md").write_text(generic_line, encoding="utf-8")
            with self.assertRaises(guardrails.GuardrailError) as ctx_nest:
                guardrails.run_guardrails(raw, stage, target, repo_root=repo, debug_listing=True)
            self.assertEqual(ctx_nest.exception.error_code, "SECRET_DETECTED")

    def test_gdrive_sync_ignore_cannot_exempt_protected_env_disguised_or_embedded_name(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            repo = td_p / "repo"
            target = repo / "inbox" / "gdrive"
            target.mkdir(parents=True)
            (repo / ".gdrive-sync-ignore").write_text(
                "\n".join([
                    "secret:*:.github/workflows/x.yml",
                    "secret:*:.env",
                    "secret:*:disguised.md",
                    "secret:*:bundle.docx",
                    "secret:SENSITIVE_EMBEDDED_NAME:bundle.docx",
                ]) + "\n",
                encoding="utf-8",
            )

            # a) Protected path
            raw_a = td_p / "raw_a"
            (raw_a / ".github" / "workflows").mkdir(parents=True)
            (raw_a / ".github" / "workflows" / "x.yml").write_text("name: x\n", encoding="utf-8")
            with self.assertRaises(guardrails.GuardrailError) as ctx_a:
                guardrails.run_guardrails(raw_a, td_p / "stage_a", target, repo_root=repo)
            self.assertEqual(ctx_a.exception.error_code, "PROTECTED_PATH_BLOCKED")

            # b) Sensitive credential filename (.env)
            raw_b = td_p / "raw_b"
            raw_b.mkdir()
            (raw_b / ".env").write_text("FOO=bar\n", encoding="utf-8")
            with self.assertRaises(guardrails.GuardrailError) as ctx_b:
                guardrails.run_guardrails(raw_b, td_p / "stage_b", target, repo_root=repo)
            self.assertEqual(ctx_b.exception.error_code, "SECRET_DETECTED")

            # c) Disguised ZIP (.md carrying ZIP structure)
            raw_c = td_p / "raw_c"
            raw_c.mkdir()
            with zipfile.ZipFile(raw_c / "disguised.md", "w") as zf:
                zf.writestr("a.txt", "hello\n")
            with self.assertRaises(guardrails.GuardrailError) as ctx_c:
                guardrails.run_guardrails(raw_c, td_p / "stage_c", target, repo_root=repo)
            self.assertEqual(ctx_c.exception.error_code, "DISGUISED_ARCHIVE")

            # d) Embedded sensitive filename inside Office ZIP (.docx containing .env)
            raw_d = td_p / "raw_d"
            raw_d.mkdir()
            with zipfile.ZipFile(raw_d / "bundle.docx", "w") as zf:
                zf.writestr(".env", "OK=1\n")
            with self.assertRaises(guardrails.GuardrailError) as ctx_d:
                guardrails.run_guardrails(raw_d, td_p / "stage_d", target, repo_root=repo)
            self.assertEqual(ctx_d.exception.error_code, "SECRET_DETECTED")

    def test_gdrive_sync_ignore_rejects_symlink_and_invalid_syntax(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            repo = td_p / "repo"
            target = repo / "inbox" / "gdrive"
            raw = td_p / "raw"
            target.mkdir(parents=True)
            raw.mkdir()
            (raw / "ok.md").write_text("hello\n", encoding="utf-8")

            # Invalid syntax -> INVALID_INPUT
            for bad in (
                "not-a-valid-line\n",
                "path:*:*.md\n",
                "secret:lowercase:*.md\n",
                "secret:*:/abs/path.md\n",
                "secret:*:../escape.md\n",
                "".join(f"secret:*:f{i}.md\n" for i in range(201)),
            ):
                (repo / ".gdrive-sync-ignore").write_text(bad, encoding="utf-8")
                with self.subTest(bad=bad[:24]):
                    with self.assertRaises(guardrails.GuardrailError) as ctx_bad:
                        guardrails.run_guardrails(raw, td_p / "stage_bad", target, repo_root=repo)
                    self.assertEqual(ctx_bad.exception.error_code, "INVALID_INPUT")

            # Symlink -> PROTECTED_PATH_BLOCKED
            (repo / ".gdrive-sync-ignore").unlink()
            real_ign = td_p / "real_ignore"
            real_ign.write_text("secret:*:*.md\n", encoding="utf-8")
            try:
                os.symlink(real_ign, repo / ".gdrive-sync-ignore")
            except (OSError, NotImplementedError):
                self.skipTest("Platform does not allow creating symlinks without privilege.")
            with self.assertRaises(guardrails.GuardrailError) as ctx_lnk:
                guardrails.run_guardrails(raw, td_p / "stage_lnk", target, repo_root=repo)
            self.assertEqual(ctx_lnk.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_template_wrapped_placeholders_vs_angle_bracket_real_secrets(self):
        from guardrails_lib.secrets import is_placeholder_value

        # Real secrets containing '<', '>', mid-value '${', or wrapped high-entropy values MUST be blocked.
        real_cases = (
            "password=" + "Tr0ub4dor<" + "X9!mK2qZ8w",
            "api_key=" + "K9mQ7>" + "zR2pL8xW4vN3",
            "password=" + "X9kLm2Qp7Zx4Wv8T${EF}" + "Gh3",
            "password=<" + "A9kLm2Qp7Zx4Wv8Tn3" + ">",
            "api_key=${" + "Tr0ub4dorX9mK2qZ8w" + "}",
            "https://admin:" + "K9mQ7>zR2pL8xW4v" + "@db.internal/service",
            "https://admin:" + "K9mQ7<zR2pL8xW4v" + "@db.internal/service",
            "https://admin:" + "Ab9Cd2${EF}Gh3Jk" + "@db.internal/service",
            "https://admin:<" + "K9mQ7zR2pL8xW4v" + ">@db.internal/v1",
        )
        for line in real_cases:
            with self.subTest(real=line[:24]):
                hits: list[str] = []
                guardrails.scan_text_for_hits(line, hits)
                self.assertTrue(hits, f"expected secret hit for {line!r}")

        # Direct placeholder helper rejects wrapped mixed-case high-entropy strings
        self.assertFalse(is_placeholder_value("<A9kLm2Qp7Zx4Wv8Tn3>"))
        self.assertFalse(is_placeholder_value("${Tr0ub4dorX9mK2qZ8w}"))
        self.assertFalse(is_placeholder_value("<K9mQ7zR2pL8xW4v>"))
        self.assertFalse(is_placeholder_value("<kqzjmwvpxlrtbnys>"))

        # Whole-value wrapped templates MUST continue to pass cleanly.
        safe_cases = (
            "password=<your_strong_password_here>",
            "api_key=<PAT>",
            "password=${DB_PASSWORD}",
            "secret_key={{MY_CREDENTIAL}}",
            "token=$(get_secret_token)",
            "https://user:<password>@api.example.com/v1",
            "https://user:${API_TOKEN}@api.example.com/v1",
            "https://{{USER}}:{{PASSWORD_LONG}}@api.example.com/v1",
        )
        for line in safe_cases:
            with self.subTest(safe=line[:28]):
                hits = []
                guardrails.scan_text_for_hits(line, hits)
                self.assertEqual(hits, [], f"unexpected false positive for {line!r}: {hits}")

    def test_ignore_glob_doublestar_folding_and_limit(self):
        from guardrails_lib.paths import load_ignore_rules

        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)
            # Consecutive '**/**' collapses safely to a single '**'
            (repo / ".gdrive-sync-ignore").write_text(
                "secret:GENERIC_SECRET_ASSIGNMENT:docs/**/**/**/**/**/fixtures/*.md\n",
                encoding="utf-8",
            )
            rules = load_ignore_rules(repo)
            self.assertEqual(len(rules), 1)
            self.assertTrue(rules[0][1].fullmatch("docs/a/b/fixtures/sample.md"))

            # >4 non-adjacent '**' segments fail closed with INVALID_INPUT
            (repo / ".gdrive-sync-ignore").write_text(
                "secret:GENERIC_SECRET_ASSIGNMENT:**/a/**/b/**/c/**/d/**/e.md\n",
                encoding="utf-8",
            )
            with self.assertRaises(guardrails.GuardrailError) as ctx:
                load_ignore_rules(repo)
            self.assertEqual(ctx.exception.error_code, "INVALID_INPUT")

    def test_uppercase_high_entropy_templates_blocked_and_env_names_allowed(self):
        from guardrails_lib.secrets import is_placeholder_value

        upper_secret = "Q7M2Z9K4P8X3R6W1N5V0B2H7C9D4F8J3L6T1Y5U"
        pure_upper_secret = "QWMZKPXRVNBHJTDFGLCYSA"
        blocked_cases = (
            f"api_key=<{upper_secret}>",
            f"api_key=${{{upper_secret}}}",
            f"password={{{{{upper_secret}}}}}",
            f"token=$({upper_secret})",
            f"https://service:<{upper_secret}>@example.invalid/",
            "api_key=${TOKEN_Q7M2Z9K4P8X3R6W1}",
            "api_key=${OAUTH2_CLIENT_SECRET}ExtraReal99!",
            f"api_key=<{pure_upper_secret}>",
            f"api_key=${{{pure_upper_secret}}}",
            f"password={{{{{pure_upper_secret}}}}}",
            f"token=$({pure_upper_secret})",
            f"api_key=${{TOKEN_{pure_upper_secret}}}",
            "api_key=<QWMZKPXRVNBHJTD>",
        )
        for line in blocked_cases:
            with self.subTest(blocked=line[:28]):
                hits: list[str] = []
                guardrails.scan_text_for_hits(line, hits)
                self.assertTrue(hits, f"expected secret hit for {line!r}")

        self.assertFalse(is_placeholder_value(f"<{pure_upper_secret}>"))
        self.assertFalse(is_placeholder_value(f"${{{pure_upper_secret}}}"))
        self.assertFalse(is_placeholder_value(f"${{TOKEN_{pure_upper_secret}}}"))
        self.assertFalse(is_placeholder_value("<QWMZKPXRVNBH>"))

        allowed_cases = (
            "api_key=<PAT>",
            "api_key=<YOUR_API_KEY_HERE>",
            "password=${DB_PASSWORD}",
            "secret_key={{MY_CREDENTIAL}}",
            "password={{PASSWORD_LONG}}",
            "client_secret=${OAUTH2_CLIENT_SECRET}",
            "token=$(get_secret_token)",
            "https://user:<password>@api.example.com/v1",
        )
        for line in allowed_cases:
            with self.subTest(allowed=line[:28]):
                hits = []
                guardrails.scan_text_for_hits(line, hits)
                self.assertEqual(hits, [], f"unexpected false positive for {line!r}: {hits}")

    def test_ignore_glob_linear_redos_length_and_char_class_validation(self):
        import time

        from guardrails_lib.paths import load_ignore_rules

        with tempfile.TemporaryDirectory() as td:
            repo = pathlib.Path(td)

            # 1) Malicious chained single-'*' glob completes in < 50 ms without backtracking
            evil_glob = "*a" * 14 + "b"
            (repo / ".gdrive-sync-ignore").write_text(
                f"secret:GENERIC_SECRET_ASSIGNMENT:{evil_glob}\n",
                encoding="utf-8",
            )
            rules = load_ignore_rules(repo)
            t0 = time.monotonic()
            matched = rules[0][1].fullmatch("a" * 56 + "c")
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            self.assertFalse(matched)
            self.assertLess(elapsed_ms, 50.0)

            # 2) > 256-char glob, reversed range [z-a], unclosed '[', and empty '[]' -> INVALID_INPUT
            for bad_glob in (
                "a" * 257,
                "docs/[z-a].md",
                "docs/[abc.md",
                "docs/[].md",
                "docs/[!].md",
            ):
                with self.subTest(bad_glob=bad_glob[:24]):
                    (repo / ".gdrive-sync-ignore").write_text(
                        f"secret:GENERIC_SECRET_ASSIGNMENT:{bad_glob}\n",
                        encoding="utf-8",
                    )
                    with self.assertRaises(guardrails.GuardrailError) as ctx_bad:
                        load_ignore_rules(repo)
                    self.assertEqual(ctx_bad.exception.error_code, "INVALID_INPUT")

            # 3) Positive/negative checks for '*', '**', '?', and '[!a-z]'
            (repo / ".gdrive-sync-ignore").write_text(
                "\n".join([
                    "secret:GENERIC_SECRET_ASSIGNMENT:docs/*.md",
                    "secret:GENERIC_SECRET_ASSIGNMENT:src/**/test_?.py",
                    "secret:GENERIC_SECRET_ASSIGNMENT:cfg/[!a-z].yml",
                ]) + "\n",
                encoding="utf-8",
            )
            rlist = load_ignore_rules(repo)
            self.assertTrue(rlist[0][1].fullmatch("docs/a.md"))
            self.assertFalse(rlist[0][1].fullmatch("docs/sub/a.md"))
            self.assertTrue(rlist[1][1].fullmatch("src/test_1.py"))
            self.assertTrue(rlist[1][1].fullmatch("src/a/b/test_x.py"))
            self.assertFalse(rlist[1][1].fullmatch("src/a/test_12.py"))
            self.assertTrue(rlist[2][1].fullmatch("cfg/1.yml"))
            self.assertFalse(rlist[2][1].fullmatch("cfg/a.yml"))


if __name__ == "__main__":
    unittest.main()
