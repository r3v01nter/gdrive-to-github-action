#!/usr/bin/env python3
"""Split guardrail test suite: PathsTestSuite."""

from __future__ import annotations

import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest
import warnings
import zipfile

_TESTS_DIR = pathlib.Path(__file__).resolve().parent
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from _guardrails_test_base import GuardrailsTestBase, guardrails  # noqa: E402


class PathsTestSuite(GuardrailsTestBase):
    def test_zip_path_traversal_variants(self):
        for label, bad_name in (
            ("dotdot", "../escape.txt"),
            ("backslash", "..\\evil.txt"),
            ("absolute", "/etc/passwd"),
            ("drive-letter", "C:/Windows/System32/evil.txt"),
        ):
            with self.subTest(label=label):
                def setup(raw: pathlib.Path, target: pathlib.Path, name=bad_name):
                    with zipfile.ZipFile(raw / "evil.zip", "w") as zf:
                        zf.writestr(name, "boom")

                with self.assertRaisesRegex(guardrails.GuardrailError, "path traversal") as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_zip_protected_github_dir(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "wf.zip", "w") as zf:
                zf.writestr(".github/workflows/evil.yml", "name: x")

        with self.assertRaisesRegex(guardrails.GuardrailError, "protected directory") as ctx:
            self._run_case(setup)
        self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_permanent_protected_ide_and_git_paths_cannot_be_overridden(self):
        paths = (
            ".vscode/tasks.json",
            "nested/.devcontainer/devcontainer.json",
            ".idea/workspace.xml",
            ".husky/pre-commit",
            "pkg/.githooks/post-merge",
            ".gitmodules",
            "sub/.gitattributes",
            "sub/.gitignore",
            ".envrc",
            ".direnv/env",
        )
        for bad_path in paths:
            with self.subTest(path=bad_path):
                def setup(raw: pathlib.Path, target: pathlib.Path, bp=bad_path):
                    with zipfile.ZipFile(raw / "rce.zip", "w") as zf:
                        zf.writestr(bp, "malicious")

                with self.assertRaisesRegex(guardrails.GuardrailError, "protected directory/file") as ctx:
                    self._run_case(setup, allow_agent_config_files=True)
                self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_agent_config_files_blocked_by_default_and_opt_in_with_warning(self):
        agent_paths = (
            ".mcp.json",
            "nested/mcp.json",
            ".cursor/rules/evil.mdc",
            ".claude/settings.json",
            ".gemini/GEMINI.md",
            ".windsurf/rules.md",
            ".cline/config.json",
            ".roo/mode.json",
            ".codex/config.toml",
            ".continue/config.json",
            ".junie/guidelines.md",
            ".kiro/settings.json",
            ".amazonq/rules/a.md",
            ".opencode/config.json",
            ".agent/rules.md",
            ".agents/skills/a.md",
            "opencode.json",
            "sub/opencode.jsonc",
            "CLAUDE.md",
            "CLAUDE.local.md",
            "sub/AGENTS.md",
            "sub/AGENTS.override.md",
            "GEMINI.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules",
            ".roorules",
            ".aider.conf.yml",
        )
        for ap in agent_paths:
            with self.subTest(agent_path=ap):
                def setup(raw: pathlib.Path, target: pathlib.Path, p=ap):
                    with zipfile.ZipFile(raw / "agent.zip", "w") as zf:
                        zf.writestr(p, "# instructions")

                with self.assertRaisesRegex(guardrails.GuardrailError, "AGENT_CONFIG_BLOCKED") as ctx:
                    self._run_case(setup, allow_agent_config_files=False)
                self.assertEqual(ctx.exception.error_code, "AGENT_CONFIG_BLOCKED")

        def setup_single(raw: pathlib.Path, target: pathlib.Path):
            (raw / "AGENTS.md").write_text("# agents", encoding="utf-8")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = self._run_case(setup_single, allow_agent_config_files=True)
        self.assertEqual(res.staged_count, 1)
        self.assertIn("::warning::allow_agent_config_files=true", buf.getvalue())

    def test_windows_unsafe_filenames_blocked_in_zip(self):
        bad_names = (
            "sub/a:b.md",
            "query?.md",
            "star*.md",
            "lt<.md",
            "gt>.md",
            "pipe|.md",
            'quote".md',
            "trailing_space ",
            "trailing_dot.",
            "CON.txt",
            "nul",
            "dir/aux/file.md",
            "LPT1.md",
            "COM9",
        )
        for bn in bad_names:
            with self.subTest(bad_name=bn):
                def setup(raw: pathlib.Path, target: pathlib.Path, name=bn):
                    with zipfile.ZipFile(raw / "win.zip", "w") as zf:
                        zf.writestr(name, "payload")

                with self.assertRaisesRegex(guardrails.GuardrailError, "WINDOWS_UNSAFE_FILENAME") as ctx:
                    self._run_case(setup)
                self.assertEqual(ctx.exception.error_code, "WINDOWS_UNSAFE_FILENAME")

    def test_directory_case_collisions_staged_and_repo(self):
        def setup_staged_dir(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "dircase.zip", "w") as zf:
                zf.writestr("Docs/a.md", "a")
                zf.writestr("docs/b.md", "b")

        with self.assertRaisesRegex(guardrails.GuardrailError, "DIR_CASE_COLLISION") as ctx:
            self._run_case(setup_staged_dir)
        self.assertEqual(ctx.exception.error_code, "CASE_COLLISION")

        def setup_repo_dir(raw: pathlib.Path, target: pathlib.Path):
            (target / "Docs").mkdir()
            (target / "Docs" / "existing.md").write_text("old", encoding="utf-8")
            (raw / "docs").mkdir()
            (raw / "docs" / "new.md").write_text("new", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "DIR_CASE_COLLISION_WITH_REPO") as ctx2:
            self._run_case(setup_repo_dir)
        self.assertEqual(ctx2.exception.error_code, "CASE_COLLISION")

        # Ancestor directory case collision on target_subdir itself (e.g. repo has Docs/, target_subdir is docs/inbox).
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            repo_root = td_path / "repo"
            raw_dir.mkdir()
            (repo_root / "Docs").mkdir(parents=True)
            (raw_dir / "note.md").write_text("ok", encoding="utf-8")
            with self.assertRaisesRegex(guardrails.GuardrailError, "CASE_COLLISION_WITH_REPO") as ctx3:
                guardrails.run_guardrails(
                    raw_dir,
                    stage_dir,
                    repo_root / "docs" / "inbox",
                    repo_root=repo_root,
                )
            self.assertEqual(ctx3.exception.error_code, "CASE_COLLISION")

        # Regular file blocking target_subdir ancestor directory -> PATH_COLLISION.
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            repo_root = td_path / "repo"
            raw_dir.mkdir()
            repo_root.mkdir()
            (repo_root / "docs").write_text("i am a file", encoding="utf-8")
            (raw_dir / "note.md").write_text("ok", encoding="utf-8")
            with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION") as ctx4:
                guardrails.run_guardrails(
                    raw_dir,
                    stage_dir,
                    repo_root / "docs" / "inbox",
                    repo_root=repo_root,
                )
            self.assertEqual(ctx4.exception.error_code, "PATH_COLLISION")

    def test_zip_case_collision_and_repo_case_collision(self):
        def setup_internal(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "dup.zip", "w") as zf:
                zf.writestr("Note.md", "a")
                zf.writestr("note.md", "b")

        with self.assertRaisesRegex(guardrails.GuardrailError, "CASE_COLLISION"):
            self._run_case(setup_internal)

        def setup_repo(raw: pathlib.Path, target: pathlib.Path):
            (target / "README.md").write_text("existing", encoding="utf-8")
            (raw / "readme.md").write_text("incoming", encoding="utf-8")

        with self.assertRaisesRegex(guardrails.GuardrailError, "CASE_COLLISION_WITH_REPO"):
            self._run_case(setup_repo)

    def test_zip_collision_with_loose_file_and_duplicate_zip_entry(self):
        def setup_loose_vs_zip(raw: pathlib.Path, target: pathlib.Path):
            (raw / "chapter.md").write_text("loose version", encoding="utf-8")
            with zipfile.ZipFile(raw / "bundle.zip", "w") as zf:
                zf.writestr("chapter.md", "zip version")

        with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION"):
            self._run_case(setup_loose_vs_zip)

        def setup_two_zips(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "a.zip", "w") as zf:
                zf.writestr("shared/note.md", "from a")
            with zipfile.ZipFile(raw / "b.zip", "w") as zf:
                zf.writestr("shared/note.md", "from b")

        with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION"):
            self._run_case(setup_two_zips)

        def setup_dup_in_zip(raw: pathlib.Path, target: pathlib.Path):
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(raw / "dup_exact.zip", "w") as zf:
                    zf.writestr("same.md", "first")
                    zf.writestr("same.md", "second")

        with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION"):
            self._run_case(setup_dup_in_zip)

    def test_file_vs_dir_collision(self):
        def setup(raw: pathlib.Path, target: pathlib.Path):
            (raw / "sub").write_text("loose file", encoding="utf-8")
            with zipfile.ZipFile(raw / "bundle.zip", "w") as zf:
                zf.writestr("sub/inside.md", "nested file")

        with self.assertRaisesRegex(guardrails.GuardrailError, "PATH_COLLISION"):
            self._run_case(setup)

    def test_m01_symlink_ancestor_blocked_in_guardrails(self):
        if not hasattr(os, "symlink"):
            self.skipTest("symlinks unsupported on platform")
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            raw_dir = td_path / "raw"
            stage_dir = td_path / "stage"
            repo_root = td_path / "repo"
            raw_dir.mkdir()
            (repo_root / "real_docs").mkdir(parents=True)
            (raw_dir / "note.md").write_text("ok", encoding="utf-8")
            try:
                os.symlink(repo_root / "real_docs", repo_root / "alias_docs")
            except OSError as exc:
                self.skipTest(f"symlink creation unavailable: {exc}")
            with self.assertRaises(guardrails.GuardrailError) as ctx:
                guardrails.run_guardrails(
                    raw_dir,
                    stage_dir,
                    repo_root / "alias_docs" / "inbox",
                    repo_root=repo_root,
                )
            self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_m07_tiered_protection_and_allow_build_config_files(self):
        for p in (".gitconfig", "proj.code-workspace", ".pip/pip.conf", ".circleci/config.yml", ".zed/settings.json", "Jenkinsfile"):
            with self.subTest(permanent=p):
                def setup(raw: pathlib.Path, target: pathlib.Path, path=p):
                    with zipfile.ZipFile(raw / "perm.zip", "w") as zf:
                        zf.writestr(path, "x")

                with self.assertRaises(guardrails.GuardrailError) as ctx:
                    self._run_case(setup, allow_agent_config_files=True, allow_build_config_files=True)
                self.assertEqual(ctx.exception.error_code, "PROTECTED_PATH_BLOCKED")

        for ap in (".trae/rules.md", ".muserules", ".goosehints"):
            with self.subTest(agent=ap):
                def setup_a(raw: pathlib.Path, target: pathlib.Path, path=ap):
                    with zipfile.ZipFile(raw / "ag.zip", "w") as zf:
                        zf.writestr(path, "rules")

                with self.assertRaises(guardrails.GuardrailError) as ctx_a:
                    self._run_case(setup_a, allow_agent_config_files=False)
                self.assertEqual(ctx_a.exception.error_code, "AGENT_CONFIG_BLOCKED")

        for bp in ("Makefile", "pyproject.toml", "setup.py", "build.rs", ".cargo/config.toml", ".yarnrc.yml"):
            with self.subTest(build=bp):
                def setup_b(raw: pathlib.Path, target: pathlib.Path, path=bp):
                    with zipfile.ZipFile(raw / "bld.zip", "w") as zf:
                        zf.writestr(path, "all:\n\techo ok\n")

                with self.assertRaises(guardrails.GuardrailError) as ctx_b:
                    self._run_case(setup_b, allow_build_config_files=False)
                self.assertEqual(ctx_b.exception.error_code, "BUILD_CONFIG_BLOCKED")

        def setup_mk(raw: pathlib.Path, target: pathlib.Path):
            (raw / "Makefile").write_text("all:\n\techo ok\n", encoding="utf-8")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            res = self._run_case(setup_mk, allow_build_config_files=True)
        self.assertEqual(res.staged_count, 1)
        self.assertIn("::warning::allow_build_config_files=true", buf.getvalue())

    def test_m13_unicode_nfc_casefold_and_windows_bidi(self):
        def setup_nfc_nfd(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "u.zip", "w") as zf:
                zf.writestr("caf\u00e9.md", "nfc")
                zf.writestr("cafe\u0301.md", "nfd")

        with self.assertRaises(guardrails.GuardrailError) as ctx:
            self._run_case(setup_nfc_nfd)
        self.assertEqual(ctx.exception.error_code, "CASE_COLLISION")

        def setup_sharp_s(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "de.zip", "w") as zf:
                zf.writestr("STRASSE.txt", "a")
                zf.writestr("stra\u00dfe.txt", "b")

        with self.assertRaises(guardrails.GuardrailError) as ctx2:
            self._run_case(setup_sharp_s)
        self.assertEqual(ctx2.exception.error_code, "CASE_COLLISION")

        for bn in ("COM\u00b9.txt", "CONIN$", "bidi_\u202etxt.md"):
            with self.subTest(bad=bn):
                def setup_w(raw: pathlib.Path, target: pathlib.Path, name=bn):
                    with zipfile.ZipFile(raw / "wb.zip", "w") as zf:
                        zf.writestr(name, "x")

                with self.assertRaises(guardrails.GuardrailError) as ctx3:
                    self._run_case(setup_w)
                self.assertEqual(ctx3.exception.error_code, "WINDOWS_UNSAFE_FILENAME")

    def test_upstream_gdrive_sync_ignore_blocked_loose_and_in_zip(self):
        def setup_loose(raw: pathlib.Path, target: pathlib.Path):
            (raw / ".gdrive-sync-ignore").write_text("secret:*:*.md\n", encoding="utf-8")
            (raw / "note.md").write_text("ok\n", encoding="utf-8")

        with self.assertRaises(guardrails.GuardrailError) as ctx1:
            self._run_case(setup_loose)
        self.assertEqual(ctx1.exception.error_code, "PROTECTED_PATH_BLOCKED")

        def setup_zip(raw: pathlib.Path, target: pathlib.Path):
            with zipfile.ZipFile(raw / "bundle.zip", "w") as zf:
                zf.writestr("sub/.gdrive-sync-ignore", "secret:*:*.md\n")

        with self.assertRaises(guardrails.GuardrailError) as ctx2:
            self._run_case(setup_zip)
        self.assertEqual(ctx2.exception.error_code, "PROTECTED_PATH_BLOCKED")

    def test_windows_backslash_filenames_blocked(self):
        self.assertIsNotNone(guardrails.find_windows_unsafe_reason(["a\\b.md"]))
        self.assertIsNotNone(guardrails.find_windows_unsafe_reason(["notes\\..\\AGENTS.md"]))

        def setup_zip_bs(raw: pathlib.Path, target: pathlib.Path) -> None:
            with zipfile.ZipFile(raw / "bs.zip", "w") as zf:
                zf.writestr("notes\\..\\AGENTS.md", "# injected")

        with self.assertRaises(guardrails.GuardrailError) as ctx_z:
            self._run_case(setup_zip_bs)
        self.assertEqual(ctx_z.exception.error_code, "PROTECTED_PATH_BLOCKED")

        if os.name != "nt":
            def setup_loose_bs(raw: pathlib.Path, target: pathlib.Path) -> None:
                (raw / "a\\b.md").write_text("backslash name\n", encoding="utf-8")

            with self.assertRaises(guardrails.GuardrailError) as ctx_l:
                self._run_case(setup_loose_bs)
            self.assertEqual(ctx_l.exception.error_code, "WINDOWS_UNSAFE_FILENAME")


if __name__ == "__main__":
    unittest.main()
