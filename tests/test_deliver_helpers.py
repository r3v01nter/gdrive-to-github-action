#!/usr/bin/env python3
"""Unit tests importing src/deliver_lib/helpers.py and src/filter_rules.py directly."""

from __future__ import annotations

import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
DELIVER_LIB_DIR = SRC_DIR / "deliver_lib"

sys.path.insert(0, str(SRC_DIR))
sys.path.insert(0, str(DELIVER_LIB_DIR))

import helpers  # noqa: E402

import filter_rules  # noqa: E402


class DeliverHelpersTestSuite(unittest.TestCase):
    def test_is_protected_deletion_normalizes_trailing_dots_and_spaces(self):
        for path in (
            ".git/config",
            ".github/workflows/ci.yml",
            ".github./workflows/ci.yml",
            ".git /HEAD",
            ".GITHUB .",
            "docs/.VSCODE./settings.json",
            "nested/.gitea /ci.yml",
            ".pip/pip.conf.",
            "proj/app.code-workspace ",
            ".gdrive-sync-ignore",
            ".gdrive-sync-ignore.",
        ):
            with self.subTest(protected=path):
                self.assertTrue(helpers.is_protected_deletion(path))

        for path in (
            "inbox/notes.md",
            "docs/readme.txt",
            "notes/.github-notes.md",
        ):
            with self.subTest(benign=path):
                self.assertFalse(helpers.is_protected_deletion(path))

    def test_compute_snapshot_blocks_trailing_dot_protected_deletion(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            target = td_p / "target"
            stage = td_p / "stage"
            target.mkdir()
            stage.mkdir()
            (stage / "keep.md").write_text("keep\n", encoding="utf-8")
            (target / "keep.md").write_text("keep\n", encoding="utf-8")
            dry = td_p / "dry.txt"
            dry.write_text("*deleting   .github./workflows/evil.yml\n", encoding="utf-8")
            del_list = td_p / "del.txt"

            with self.assertRaises(SystemExit) as ctx:
                helpers.compute_snapshot_meta(
                    "inbox/gdrive",
                    str(target),
                    str(stage),
                    str(dry),
                    str(del_list),
                    False,
                    False,
                    "a" * 40,
                    "main",
                    "direct",
                    "",
                )
            self.assertEqual(ctx.exception.code, 43)

    def test_compute_snapshot_binds_metadata_content_and_missing_path(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = pathlib.Path(td)
            target = td_p / "target"
            stage = td_p / "stage"
            target.mkdir()
            stage.mkdir()
            (stage / "keep.md").write_text("keep\n", encoding="utf-8")
            victim = target / "old.md"
            victim.write_text("v1\n", encoding="utf-8")
            dry = td_p / "dry.txt"
            dry.write_text("*deleting   old.md\n", encoding="utf-8")
            del_list = td_p / "del.txt"

            c1, h1 = helpers.compute_snapshot_meta(
                "inbox/gdrive", str(target), str(stage), str(dry), str(del_list),
                False, True, "a" * 40, "main", "direct", "",
            )
            self.assertEqual(c1, 1)
            self.assertEqual(len(h1), 64)

            # Changing base_head, push_mode, pr_branch, or target file content must alter the 64-hex hash.
            _, h_head = helpers.compute_snapshot_meta(
                "inbox/gdrive", str(target), str(stage), str(dry), str(del_list),
                False, True, "b" * 40, "main", "direct", "",
            )
            _, h_mode = helpers.compute_snapshot_meta(
                "inbox/gdrive", str(target), str(stage), str(dry), str(del_list),
                False, True, "a" * 40, "main", "pr", "sync/gdrive",
            )
            victim.write_text("v2\n", encoding="utf-8")
            _, h_content = helpers.compute_snapshot_meta(
                "inbox/gdrive", str(target), str(stage), str(dry), str(del_list),
                False, True, "a" * 40, "main", "direct", "",
            )
            self.assertNotEqual(h1, h_head)
            self.assertNotEqual(h1, h_mode)
            self.assertNotEqual(h1, h_content)

            # Unresolvable deletion path exits 42.
            dry.write_text("*deleting   ghost\\#012.md\n", encoding="utf-8")
            with self.assertRaises(SystemExit) as ctx:
                helpers.compute_snapshot_meta(
                    "inbox/gdrive", str(target), str(stage), str(dry), str(del_list),
                    False, False, "a" * 40, "main", "direct", "",
                )
            self.assertEqual(ctx.exception.code, 42)

    def test_count_stage_derive_branch_safe_log_and_parse_labels(self):
        with tempfile.TemporaryDirectory() as td:
            stage = pathlib.Path(td) / "stage"
            (stage / "sub").mkdir(parents=True)
            (stage / "a.md").write_text("a", encoding="utf-8")
            (stage / "sub" / "b.md").write_text("b", encoding="utf-8")
            self.assertEqual(helpers.count_stage(str(stage)), 2)

            (stage / ".github").mkdir()
            with self.assertRaises(SystemExit) as ctx:
                helpers.count_stage(str(stage))
            self.assertEqual(ctx.exception.code, 45)
            (stage / ".github").rmdir()

            (stage / ".gdrive-sync-ignore").write_text("secret:*:*.md\n", encoding="utf-8")
            with self.assertRaises(SystemExit) as ctx2:
                helpers.count_stage(str(stage))
            self.assertEqual(ctx2.exception.code, 45)

        self.assertEqual(helpers.derive_pr_branch(True, ""), "sync/gdrive-root")
        self.assertEqual(helpers.derive_pr_branch(False, "inbox/gdrive"), "sync/gdrive")
        self.assertTrue(helpers.derive_pr_branch(False, "docs/notes").startswith("sync/gdrive-"))
        self.assertEqual(helpers.safe_log_str("::bad%1\n2"), "\\::bad%251%0A2")
        self.assertEqual(helpers.parse_labels('["sync", " docs "]'), ["sync", "docs"])
        self.assertEqual(helpers.parse_labels("a, b ,"), ["a", "b"])
        with self.assertRaises(ValueError):
            helpers.parse_labels("ok,bad\x07lbl")

    def test_count_stage_blocks_trailing_dot_and_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            stage = pathlib.Path(td) / "stage"
            stage.mkdir()
            (stage / "bad.txt").write_text("x", encoding="utf-8")
            link = stage / "lnk.txt"
            try:
                os.symlink(stage / "bad.txt", link)
            except (OSError, NotImplementedError):
                self.skipTest("Platform does not allow creating symlinks without privilege.")
            with self.assertRaises(SystemExit) as ctx:
                helpers.count_stage(str(stage))
            self.assertEqual(ctx.exception.code, 44)

    def test_parse_assignees_and_reviewers(self):
        self.assertEqual(helpers.parse_assignees("octocat, @me, OctoCat"), ["octocat", "@me"])
        self.assertEqual(helpers.parse_assignees('["a", "user-1", "@me"]'), ["a", "user-1", "@me"])
        self.assertEqual(helpers.parse_assignees("  "), [])
        for bad in (
            "-leading-dash",
            "ok,-evil",
            "bad\x07user",
            "bad..user",
            "user-",
            '["ok", 123]',
            "[malformed",
            ",".join(f"u{i}" for i in range(11)),
        ):
            with self.subTest(bad_assignee=bad[:24]):
                with self.assertRaises(ValueError):
                    helpers.parse_assignees(bad)

        self.assertEqual(helpers.parse_reviewers("octocat, my-org/sec_team-1"), ["octocat", "my-org/sec_team-1"])
        self.assertEqual(helpers.parse_reviewers('["reviewer1", "org/team"]'), ["reviewer1", "org/team"])
        for bad in (
            "@me",
            "-bad",
            "org/",
            "/team",
            "bad\nuser",
            ",".join(f"r{i}" for i in range(11)),
        ):
            with self.subTest(bad_reviewer=bad[:24]):
                with self.assertRaises(ValueError):
                    helpers.parse_reviewers(bad)

    def test_parse_diff_status_z_and_build_pr_body_privacy_and_limits(self):
        raw_diff = (
            b"A\0inbox/new.md\0"
            b"C100\0inbox/a.md\0inbox/copy.md\0"
            b"M\0inbox/edited.md\0"
            b"R090\0inbox/old.md\0inbox/renamed.md\0"
            b"T\0inbox/typechg\0"
            b"D\0inbox/removed.md\0"
        )
        add_c, mod_c, del_c, entries = helpers.parse_diff_status_z(raw_diff)
        self.assertEqual((add_c, mod_c, del_c), (2, 3, 1))
        self.assertEqual(len(entries), 6)

        with tempfile.TemporaryDirectory() as td:
            diff_file = pathlib.Path(td) / "diff.z"
            # Build 60 files including one containing '~~~~' to verify dynamic tilde fence & 50-file truncation.
            many_parts = [b"A\0inbox/fence~~~~test.md\0"]
            for i in range(59):
                many_parts.append(f"A\0inbox/file_{i:02d}.md\0".encode())
            diff_file.write_bytes(b"".join(many_parts))

            base_env = {
                "PR_COMMIT": "abc1234",
                "PR_BASE": "main",
                "CLEAN_SUBDIR": "inbox/gdrive",
                "ADDED_COUNT": "60",
                "MODIFIED_COUNT": "0",
                "DELETED_COUNT": "0",
                "STAGED_COUNT": "60",
                "IGNORED_COUNT": "0",
                "UNZIPPED_COUNT": "1",
                "MIRROR_DELETE": "false",
                "PR_CHANGES_FILE": str(diff_file),
                "GITHUB_SERVER_URL": "https://github.com",
                "GITHUB_REPOSITORY": "owner/repo",
                "GITHUB_RUN_ID": "98765",
            }

            # Public repo with debug_listing=false redacts filenames and keeps stats + run link.
            pub_body = helpers.build_pr_body({**base_env, "IS_PRIVATE_REPO": "false", "DEBUG_LISTING": "false"})
            self.assertIn("[#98765](https://github.com/owner/repo/actions/runs/98765)", pub_body)
            self.assertIn("`+60 / ~0 / -0`", pub_body)
            self.assertIn("redacted on public repositories", pub_body)
            self.assertNotIn("file_00.md", pub_body)
            self.assertIn("Review before merging.", pub_body)

            # Private repo renders collapsible list truncated to 50 and widens tilde fence past ~~~~.
            priv_body = helpers.build_pr_body({**base_env, "IS_PRIVATE_REPO": "true", "DEBUG_LISTING": "false"})
            self.assertIn("<details><summary>Changed files (showing up to 50 of 60)</summary>", priv_body)
            self.assertIn("~~~~~text", priv_body)
            self.assertIn("fence~~~~test.md", priv_body)
            self.assertIn("... (truncated; showing first 50 of 60)", priv_body)
            self.assertNotIn("file_58.md", priv_body)
            self.assertLessEqual(len(priv_body.encode("utf-8")), helpers.MAX_PR_BODY_BYTES)

            # Public repo with debug_listing=true also reveals filenames.
            dbg_body = helpers.build_pr_body({**base_env, "IS_PRIVATE_REPO": "false", "DEBUG_LISTING": "true"})
            self.assertIn("file_00.md", dbg_body)

            # Oversized paths remain strictly capped at MAX_PR_BODY_BYTES (32 KiB).
            huge_file = pathlib.Path(td) / "huge.z"
            huge_parts = [f"A\0inbox/{'x' * 900}_{i}.md\0".encode() for i in range(50)]
            huge_file.write_bytes(b"".join(huge_parts))
            huge_body = helpers.build_pr_body({
                **base_env,
                "IS_PRIVATE_REPO": "true",
                "PR_CHANGES_FILE": str(huge_file),
            })
            self.assertLessEqual(len(huge_body.encode("utf-8")), helpers.MAX_PR_BODY_BYTES)
            self.assertIn("</details>", huge_body)
            self.assertTrue(huge_body.endswith("Review before merging.\n"))

            # Pipe & backtick characters in table metadata must not break GFM table cells.
            special_body = helpers.build_pr_body({
                **base_env,
                "CLEAN_SUBDIR": "release|prod/`v1`",
                "PR_BASE": "feat|a`b",
                "PR_COMMIT": "abc|123",
                "IS_PRIVATE_REPO": "false",
            })
            self.assertIn("| Target subdir | `` release\\|prod/`v1` `` |", special_body)
            self.assertIn("| Base branch | ``feat\\|a`b`` |", special_body)
            self.assertIn("| Commit SHA | `abc\\|123` |", special_body)

            # Oversized header metadata must be bounded so closing fence, </details>, and footer survive.
            huge_hdr_body = helpers.build_pr_body({
                **base_env,
                "CLEAN_SUBDIR": "s" * 20000,
                "PR_BASE": "b" * 20000,
                "PR_COMMIT": "c" * 10000,
                "IS_PRIVATE_REPO": "true",
                "PR_CHANGES_FILE": str(diff_file),
            })
            self.assertLessEqual(len(huge_hdr_body.encode("utf-8")), helpers.MAX_PR_BODY_BYTES)
            self.assertIn("~~~~~text\n", huge_hdr_body)
            self.assertIn("\n~~~~~\n</details>", huge_hdr_body)
            self.assertTrue(huge_hdr_body.endswith("Review before merging.\n"))


class FilterRulesTestSuite(unittest.TestCase):
    def test_rejects_empty_brace_branches_and_invalid_rules(self):
        bad_cases = (
            ("*.{}", 5),
            ("*.{md,}", 5),
            ("*.{,txt}", 5),
            ("*.{md,,txt}", 5),
            ("{a,{b,}}", 5),
            ("{a,b", 5),
            ("a,b}", 5),
            ("{a,{b,{c,{d}}}}", 5),
            ("[abc", 5),
            ("[]", 5),
            ("foo[].md", 5),
            ("bad\\", 5),
            ("# comment", 4),
            ("; comment", 4),
            ("+ keep.md", 4),
            ("- drop.md", 4),
            ("! invert.md", 4),
            ("bad\x07.md", 3),
            ("a" * 257, 2),
        )
        for pat, expected_code in bad_cases:
            with self.subTest(bad_pattern=pat[:32]):
                with self.assertRaises(filter_rules.FilterRuleError) as ctx:
                    filter_rules.parse_raw_patterns(pat, "include_patterns")
                self.assertEqual(ctx.exception.exit_code, expected_code)

        many = ",".join(f"f{i}.md" for i in range(101))
        with self.assertRaises(filter_rules.FilterRuleError) as ctx_many:
            filter_rules.parse_raw_patterns(many, "include_patterns")
        self.assertEqual(ctx_many.exception.exit_code, 2)

    def test_valid_rules_and_compile_output(self):
        raw_inc = "[a-z].md, *.{md,txt}, 中文/**/*.md, {a,{b,c}}.log"
        parsed = filter_rules.parse_raw_patterns(raw_inc, "include_patterns")
        self.assertEqual(
            parsed,
            ["[a-z].md", "*.{md,txt}", "中文/**/*.md", "{a,{b,c}}.log"],
        )
        inc_json = json.dumps(parsed, separators=(",", ":"))
        exc_json = json.dumps(["*.tmp", "drafts/**"], separators=(",", ":"))

        with tempfile.TemporaryDirectory() as td:
            flt_path = pathlib.Path(td) / "filter.txt"
            wrote = filter_rules.compile_filter_file(inc_json, exc_json, str(flt_path))
            self.assertTrue(wrote)
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(flt_path.stat().st_mode), 0o600)
            self.assertEqual(
                flt_path.read_text(encoding="utf-8"),
                "- *.tmp\n- drafts/**\n+ [a-z].md\n+ *.{md,txt}\n+ 中文/**/*.md\n+ {a,{b,c}}.log\n- **\n",
            )

            empty_path = pathlib.Path(td) / "empty.txt"
            self.assertFalse(filter_rules.compile_filter_file("", "  ", str(empty_path)))
            self.assertFalse(empty_path.exists())

            bracket_path = pathlib.Path(td) / "bracket.txt"
            self.assertTrue(filter_rules.compile_filter_file("[a-z].md", "", str(bracket_path)))
            self.assertEqual(bracket_path.read_text(encoding="utf-8"), "+ [a-z].md\n- **\n")

    def test_validate_cli_shares_load_patterns_with_json_arrays(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        with mock.patch.dict(os.environ, {"INCLUDE_PATTERNS": '["*.md","docs/**"]'}, clear=False):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = filter_rules.main(["validate", "include_patterns", "INCLUDE_PATTERNS"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out.getvalue().strip()), ["*.md", "docs/**"])

        for bad_val, expected_rc in (
            ('["[]"]', 5),
            ('["trail\\\\"]', 5),
            ("[123]", 2),
            ("foo\\", 5),
            ("[]", 5),
        ):
            with self.subTest(bad_val=bad_val):
                with mock.patch.dict(os.environ, {"INCLUDE_PATTERNS": bad_val}, clear=False):
                    err = io.StringIO()
                    with redirect_stderr(err):
                        rc = filter_rules.main(["validate", "include_patterns", "INCLUDE_PATTERNS"])
                    if bad_val == "[]":
                        # Standalone "[]" parses as an empty JSON array (0 rules) in load_patterns().
                        self.assertEqual(rc, 0)
                    else:
                        self.assertEqual(rc, expected_rc)

        # Escaped closing bracket inside character class remains valid.
        self.assertEqual(filter_rules.parse_raw_patterns(r"[\]].md", "include_patterns"), [r"[\]].md"])


if __name__ == "__main__":
    unittest.main()
