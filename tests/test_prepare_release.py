#!/usr/bin/env python3
"""Unit tests for scripts/prepare_release.py (pure stdlib)."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import prepare_release  # noqa: E402

OLD_RT = "1" * 40
OLD_REL = "2" * 40
NEW_RT = "a" * 40
NEW_REL = "b" * 40


def _write_lf(path: pathlib.Path, content: str) -> None:
    path.write_text(content, encoding="utf-8", newline="\n")


def _seed_mini_repo(root: pathlib.Path) -> None:
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / ".github" / "ISSUE_TEMPLATE").mkdir(parents=True)
    (root / "examples").mkdir(parents=True)
    (root / "docs").mkdir(parents=True)

    _write_lf(
        root / ".github/workflows/sync-reusable.yml",
        "# Temporarily @main until v1.5.0 two-step immutable 40-char SHA release pin.\n"
        f"uses: {prepare_release.REPO_SLUG}@main\n"
        f"uses: {prepare_release.REPO_SLUG}@main\n"
        f"uses: {prepare_release.REPO_SLUG}@main\n",
    )
    _write_lf(
        root / "README.md",
        "# Demo\n"
        f"uses: {prepare_release.REPO_SLUG}@{OLD_RT} # v1.4.3\n"
        "See [guide](./docs/guide.md).\n",
    )
    _write_lf(root / "docs/guide.md", "# Guide\n")
    for rel in (
        "examples/caller-action.yml",
        "examples/caller-action-wif.yml",
        "examples/caller-multi-folder.yml",
    ):
        _write_lf(
            root / rel,
            f"# Pinned to the frozen v1.4.3 full 40-char commit SHA (immutable supply chain).\n"
            f"uses: {prepare_release.REPO_SLUG}@{OLD_RT} # v1.4.3\n",
        )
    for rel in (
        "examples/caller-reusable.yml",
        "examples/caller-mobile-auto.yml",
        "examples/caller-with-failure-alert.yml",
    ):
        _write_lf(
            root / rel,
            f"# Pinned to the published v1.4.3 release commit SHA (internally pins action.yml/src/ to frozen SHA {OLD_RT}).\n"
            f"uses: {prepare_release.REPO_SLUG}/.github/workflows/sync-reusable.yml@{OLD_REL} # v1.4.3\n",
        )
    _write_lf(
        root / "llms.txt",
        "# gdrive-to-github-action (`v1.4.3`)\n"
        "## Current Pinned References (`v1.4.3`)\n"
        "Always pin workflows to full 40-char commit SHAs (never mutable `@main`):\n"
        "- **Reusable workflow (`sync-reusable.yml`)**:\n"
        f"  `{prepare_release.REPO_SLUG}/.github/workflows/sync-reusable.yml@{OLD_REL} # v1.4.3`\n"
        "- **Composite Action (`action.yml`)**:\n"
        f"  `{prepare_release.REPO_SLUG}@{OLD_RT} # v1.4.3`\n",
    )
    _write_lf(
        root / ".github/ISSUE_TEMPLATE/bug_report.yml",
        f"      placeholder: e.g. {OLD_RT[:8]}... (# v1.4.3)\n",
    )
    _write_lf(
        root / "CHANGELOG.md",
        f"# Changelog\nHistorical SHA: {OLD_RT}\n",
    )


class PrepareReleaseTestSuite(unittest.TestCase):
    def test_pin_runtime_verify_and_pin_reusable(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _seed_mini_repo(root)

            # Before pinning, verifying v1.5.0 fails cleanly.
            self.assertTrue(prepare_release.verify_repo(root, "v1.5.0", NEW_RT))

            # Step 1: pin-runtime -> verify (pre-release reusable placeholders) passes.
            changed_rt = prepare_release.pin_runtime(root, "v1.5.0", NEW_RT)
            self.assertEqual(len(changed_rt), 10)
            self.assertEqual(prepare_release.verify_repo(root, "v1.5.0", NEW_RT), [])

            # Step 2: pin-reusable -> verify with release_sha passes.
            changed_re = prepare_release.pin_reusable(root, "v1.5.0", NEW_RT, NEW_REL)
            self.assertEqual(len(changed_re), 4)
            self.assertEqual(
                prepare_release.verify_repo(root, "v1.5.0", NEW_RT, release_sha=NEW_REL),
                [],
            )

    def test_verify_detects_stale_sha_mutable_main_and_broken_link(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _seed_mini_repo(root)
            prepare_release.pin_runtime(root, "v1.5.0", NEW_RT)
            prepare_release.pin_reusable(root, "v1.5.0", NEW_RT, NEW_REL)

            _write_lf(
                root / "extra.md",
                f"Bad ref {prepare_release.REPO_SLUG}@{OLD_RT}\n"
                f"Mutable {prepare_release.REPO_SLUG}@main\n"
                "Broken [x](./missing.md)\n",
            )
            errs = prepare_release.verify_repo(root, "v1.5.0", NEW_RT, release_sha=NEW_REL)
            joined = "\n".join(errs)
            self.assertIn("STALE_SHA extra.md", joined)
            self.assertIn("MUTABLE_MAIN extra.md", joined)
            self.assertIn("BROKEN_LINK extra.md", joined)

    def test_verify_skips_binary_crlf_and_tests_main_and_checks_ref_links(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            _seed_mini_repo(root)
            prepare_release.pin_runtime(root, "v1.5.0", NEW_RT)
            prepare_release.pin_reusable(root, "v1.5.0", NEW_RT, NEW_REL)

            # Non-UTF-8 binary containing CRLF bytes must not raise false-positive CRLF errors.
            (root / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\xff\xfe\r\n")
            # Test fixtures mentioning @main inside tests/ must not trigger MUTABLE_MAIN.
            (root / "tests").mkdir()
            _write_lf(root / "tests/fixture.py", f'REF = "{prepare_release.REPO_SLUG}@main"\n')
            self.assertEqual(
                prepare_release.verify_repo(root, "v1.5.0", NEW_RT, release_sha=NEW_REL),
                [],
            )

            # Reference-style broken relative link must be caught.
            _write_lf(root / "refs.md", "See [doc][ref]\n\n[ref]: ./missing-ref.md\n")
            errs = prepare_release.verify_repo(root, "v1.5.0", NEW_RT, release_sha=NEW_REL)
            self.assertTrue(any("BROKEN_LINK refs.md -> ./missing-ref.md" in e for e in errs))

    def test_print_tag_cmd_includes_local_ssh_signing(self):
        out = prepare_release.format_tag_commands("v1.5.0", NEW_REL, title="v1.5.0 — UX & AI Docs")
        self.assertIn("git tag -s v1.5.0", out)
        self.assertIn("git tag -v v1.5.0", out)
        self.assertIn("git push origin refs/tags/v1.5.0", out)
        self.assertIn(f"refs/tags/v1 -f sha={NEW_REL}", out)
        self.assertIn("--draft", out)

        # Metacharacters are single-quoted via shlex.quote; newlines/control chars rejected.
        quoted = prepare_release.format_tag_commands("v1.5.0", NEW_REL, title="v1.5.0 $(id) 'ok'")
        self.assertIn("-m 'v1.5.0 $(id) '\"'\"'ok'\"'\"''", quoted)
        self.assertIn("--title 'v1.5.0 $(id) '\"'\"'ok'\"'\"''", quoted)
        for bad_title in ("line1\nline2", "bad\rtitle", "nul\x00title"):
            with self.subTest(bad_title=bad_title):
                with self.assertRaises(ValueError):
                    prepare_release.format_tag_commands("v1.5.0", NEW_REL, title=bad_title)


if __name__ == "__main__":
    unittest.main()
