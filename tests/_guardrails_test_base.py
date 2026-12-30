#!/usr/bin/env python3
"""Unit and integration tests importing and executing src/guardrails.py directly."""

from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import io
import json
import os
import pathlib
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile
import zlib
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
GUARDRAILS_PATH = SRC_DIR / "guardrails.py"

sys.path.insert(0, str(SRC_DIR))
import guardrails  # noqa: E402

def _make_jwt(header: dict, payload: dict, sig_char: str = "c") -> str:
    h = base64.urlsafe_b64encode(json.dumps(header, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
    p = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).rstrip(b"=").decode("ascii")
    return f"{h}.{p}.{sig_char * 16}"


# Construct synthetic tokens dynamically so CI secret hygiene never flags test source.
FAKE_PRIV = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIB"
FAKE_JWT = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1234567890", "role": "test"})
FAKE_BEARER = "Authorization: " + "Bearer " + "x" * 28
FAKE_DB = "postgres://" + "admin" + ":" + "s3cr3tPass" + "@db.local/app"
FAKE_GH = "ghp" + "_" + "Z" * 24
FAKE_GHO = "gho" + "_" + "W" * 24
FAKE_AWS = "AKIA" + "0123456789ABCDEF"
FAKE_AWS_TEMP = "ASIA" + "0123456789ABCDEF"
FAKE_GOOGLE = "AIza" + "A" * 24
FAKE_GOOGLE_OAUTH_SEC = "GOCSPX" + "-" + "J" * 24
FAKE_GOOGLE_OAUTH_TOK = "ya29" + "." + "K" * 28
FAKE_SK = "sk" + "-" + "B" * 24
FAKE_PGP_PRIV = "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG"
FAKE_STRIPE_SK = "sk" + "_live_" + "C" * 24
FAKE_STRIPE_RK = "rk" + "_live_" + "D" * 24
FAKE_SLACK_BOT = "xoxb" + "-" + "1234567890-1234567890-abcdefghijkl"
FAKE_SLACK_APP = "xapp" + "-1-" + "A0123456789-1234567890-abcdef"
FAKE_SLACK_HOOK = "https://hooks.slack.com/services/" + "T12345678/" + "B12345678/" + "L" * 24
FAKE_GITLAB = "glpat" + "-" + "E" * 22
FAKE_HF = "hf" + "_" + "F" * 24
FAKE_NPM = "npm" + "_" + "G" * 24
FAKE_PYPI = "pypi" + "-AgEI" + "M" * 44
FAKE_SENDGRID = "SG" + "." + "H" * 22 + "." + "I" * 43
FAKE_TELEGRAM = "123456789:" + "AA" + "N" * 33


FAKE_AGE = "AGE-SECRET-KEY-1" + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE"
FAKE_VAULT = "hvs" + "." + "AbCdEfGhIjKlMnOpQrStUvWxYz012345"
FAKE_VAULT_BATCH = "hvb" + "." + "ZzYyXxWwVvUuTtSsRrQqPpOoNnMmLlKk"
FAKE_SHOPIFY = "shpat" + "_" + ("a1b2c3d4" * 4)
FAKE_DO = "dop_v1" + "_" + ("0123456789abcdef" * 4)
FAKE_LINEAR = "lin_api" + "_" + ("Ab12Cd34Ef" * 4)
FAKE_SUPABASE = "sbp" + "_" + ("deadbeef01" * 4)
FAKE_CF_ORIGIN = "v1.0" + "-" + ("a" * 24) + "-" + ("b" * 146)
FAKE_TWILIO = "SK" + ("1234abcd" * 4)
FAKE_AZURE_KEY = "AccountKey=" + ("A" * 86) + "=="
FAKE_URL_AUTH = "https://" + "svcadmin" + ":" + "K9mQ7zR2pL8xW4vN" + "@internal.example.org:8443/api"


class GuardrailsTestBase(unittest.TestCase):
    def _run_case(
        self,
        setup_fn,
        *,
        unzip_archives: bool = True,
        debug_listing: bool = False,
        skip_nested_zips: bool = False,
        allow_agent_config_files: bool = False,
        is_private_repo: bool = False,
        exempt_gh_sha256: set[str] | None = None,
        max_raw_files: int = guardrails.DEFAULT_MAX_RAW_FILES,
        max_staged_files: int = guardrails.DEFAULT_MAX_STAGED_FILES,
        max_raw_bytes: int = guardrails.DEFAULT_MAX_RAW_BYTES,
        max_single_bytes: int = guardrails.DEFAULT_MAX_SINGLE_BYTES,
        max_unzip_total: int = guardrails.DEFAULT_MAX_UNZIP_TOTAL,
        allow_build_config_files: bool = False,
        max_zip_entries: int = guardrails.DEFAULT_MAX_ZIP_ENTRIES,
    ):
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            target_dir = td_path / "repo"
            raw_dir.mkdir()
            target_dir.mkdir()
            setup_fn(raw_dir, target_dir)
            result = guardrails.run_guardrails(
                raw_dir=raw_dir,
                stage_dir=stage_dir,
                target_root=target_dir,
                unzip_archives=unzip_archives,
                debug_listing=debug_listing,
                skip_nested_zips=skip_nested_zips,
                allow_agent_config_files=allow_agent_config_files,
                is_private_repo=is_private_repo,
                exempt_gh_sha256=exempt_gh_sha256,
                max_raw_files=max_raw_files,
                max_staged_files=max_staged_files,
                max_raw_bytes=max_raw_bytes,
                max_single_bytes=max_single_bytes,
                max_unzip_total=max_unzip_total,
                allow_build_config_files=allow_build_config_files,
                max_zip_entries=max_zip_entries,
            )
            return result
