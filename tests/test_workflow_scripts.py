#!/usr/bin/env python3
"""Regression tests for embedded Python scripts in workflows and caller examples."""

from __future__ import annotations

import io
import json
import os
import pathlib
import re
import subprocess
import textwrap
import unittest
import urllib.request
from contextlib import redirect_stdout
from typing import Any
from unittest import mock

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _extract_pyeof(rel_path: str) -> str:
    txt = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
    m = re.search(r"python3 - << 'PYEOF'\n(.*?)\n([ \t]*)PYEOF", txt, flags=re.DOTALL)
    if not m:
        raise AssertionError(f"Could not locate PYEOF script in {rel_path}")
    return textwrap.dedent(m.group(1)) + "\n"


class _FakeStdout:
    def __init__(self, payload: bytes | str) -> None:
        self._data = payload
        self._pos = 0

    def fileno(self) -> int:
        return 0

    def read(self, size: int = -1) -> bytes | str:
        if isinstance(self._data, bytes):
            if size < 0:
                out = self._data[self._pos :]
                self._pos = len(self._data)
                return out
            out = self._data[self._pos : self._pos + size]
            self._pos += len(out)
            return out
        if size < 0:
            out_s = self._data[self._pos :]
            self._pos = len(self._data)
            return out_s
        out_s = self._data[self._pos : self._pos + size]
        self._pos += len(out_s)
        return out_s

    def close(self) -> None:
        return None


class _FakePopen:
    def __init__(self, payload: bytes | str, returncode: int = 0) -> None:
        self.stdout = _FakeStdout(payload)
        self.returncode = returncode

    def poll(self) -> int:
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode

    def terminate(self) -> None:
        return None

    def kill(self) -> None:
        return None


class _FakeUrlResp:
    def __init__(self, data: bytes) -> None:
        self._data = data

    def read(self, size: int = -1) -> bytes:
        return self._data if size < 0 else self._data[:size]

    def __enter__(self) -> _FakeUrlResp:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _run_embedded(
    script_src: str,
    env: dict[str, str],
    *,
    popen_handler: Any,
    run_handler: Any,
    urlopen_handler: Any | None = None,
    select_side_effect: Any | None = None,
) -> tuple[int, str]:
    read_state: dict[int, tuple[bytes, int]] = {}
    orig_popen_idx = [0]

    def _fake_popen(cmd: list[str], **kwargs: Any) -> _FakePopen:
        proc = popen_handler(cmd, **kwargs)
        if isinstance(proc.stdout._data, bytes):
            fd = orig_popen_idx[0]
            orig_popen_idx[0] += 1
            proc.stdout._fd = fd  # type: ignore[attr-defined]
            proc.stdout.fileno = lambda f=fd: f  # type: ignore[method-assign]
            read_state[fd] = (proc.stdout._data, 0)
        return proc

    def _fake_read(fd: int, n: int) -> bytes:
        data, pos = read_state[fd]
        chunk = data[pos : pos + n]
        read_state[fd] = (data, pos + len(chunk))
        return chunk

    def _fake_select(rlist: list[int], wlist: list[int], xlist: list[int], timeout: float) -> tuple[list[int], list[int], list[int]]:
        if select_side_effect is not None:
            return select_side_effect(rlist, wlist, xlist, timeout)
        return (rlist, [], [])

    buf = io.StringIO()
    patches = [
        mock.patch.dict(os.environ, env, clear=True),
        mock.patch.object(subprocess, "Popen", side_effect=_fake_popen),
        mock.patch.object(subprocess, "run", side_effect=run_handler),
        mock.patch("select.select", side_effect=_fake_select),
        mock.patch("os.read", side_effect=_fake_read),
    ]
    if urlopen_handler is not None:
        patches.append(mock.patch.object(urllib.request, "urlopen", side_effect=urlopen_handler))

    rc = 0
    with redirect_stdout(buf):
        try:
            for p in patches:
                p.start()
            exec(compile(script_src, "<embedded>", "exec"), {"__name__": "__main__"})
        except SystemExit as exc:
            rc = int(exc.code) if isinstance(exc.code, int) else (1 if exc.code else 0)
        finally:
            for p in reversed(patches):
                p.stop()
    return rc, buf.getvalue()


class WorkflowScriptsTestSuite(unittest.TestCase):
    def test_failure_alert_author_check_fail_closed_and_timeout(self):
        src = _extract_pyeof("examples/caller-with-failure-alert.yml")
        base_env = {
            "RUN_REPO": "owner/repo",
            "RUN_SERVER_URL": "https://github.com",
            "RUN_ID": "12345",
            "SYNC_ERROR_CODE": "PULL_FAILED",
        }

        # 1) Spoofed non-bot marker issue must be ignored -> creates new issue with POST and timeout=30.
        seen_cmds: list[tuple[list[str], dict[str, Any]]] = []

        def popen_spoof(cmd: list[str], **kwargs: Any) -> _FakePopen:
            self.assertIn("login: ((.user // {}).login // \"\")", cmd[-1])
            items = [{"number": 9, "is_pr": False, "login": "attacker", "has_marker": True}]
            return _FakePopen(json.dumps(items).encode("utf-8"))

        def run_capture(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

        rc, out = _run_embedded(src, base_env, popen_handler=popen_spoof, run_handler=run_capture)
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(seen_cmds), 1)
        self.assertEqual(seen_cmds[0][0][:4], ["gh", "api", "-X", "POST"])
        self.assertEqual(seen_cmds[0][1].get("timeout"), 30)

        # 2) Bot-authored marker issue is reused via PATCH with timeout=30.
        seen_cmds.clear()

        def popen_bot(cmd: list[str], **kwargs: Any) -> _FakePopen:
            items = [{"number": 42, "is_pr": False, "login": "github-actions[bot]", "has_marker": True}]
            return _FakePopen(json.dumps(items).encode("utf-8"))

        rc, out = _run_embedded(src, base_env, popen_handler=popen_bot, run_handler=run_capture)
        self.assertEqual(rc, 0, out)
        self.assertEqual(seen_cmds[0][0][:5], ["gh", "api", "-X", "PATCH", "repos/owner/repo/issues/42"])
        self.assertEqual(seen_cmds[0][1].get("timeout"), 30)

        # 3) 10-page cap, 256 KiB overflow, and TimeoutError must all fail closed (exit 1 + ::error::).
        def popen_full_page(cmd: list[str], **kwargs: Any) -> _FakePopen:
            items = [{"number": i, "is_pr": False, "login": "user", "has_marker": False} for i in range(100)]
            return _FakePopen(json.dumps(items).encode("utf-8"))

        rc_cap, out_cap = _run_embedded(src, base_env, popen_handler=popen_full_page, run_handler=run_capture)
        self.assertEqual(rc_cap, 1)
        self.assertIn("::error::", out_cap)

        def popen_huge(cmd: list[str], **kwargs: Any) -> _FakePopen:
            return _FakePopen(b"[" + (b" " * (300 * 1024)) + b"]")

        rc_ov, out_ov = _run_embedded(src, base_env, popen_handler=popen_huge, run_handler=run_capture)
        self.assertEqual(rc_ov, 1)
        self.assertIn("::error::", out_ov)

        rc_to, out_to = _run_embedded(
            src,
            base_env,
            popen_handler=popen_bot,
            run_handler=run_capture,
            select_side_effect=lambda r, w, x, t: ([], [], []),
        )
        self.assertEqual(rc_to, 1)
        self.assertIn("::error::", out_to)

        # 4) TimeoutExpired on POST/PATCH fails closed cleanly.
        def run_timeout(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(cmd, 30)

        rc_pt, out_pt = _run_embedded(src, base_env, popen_handler=popen_bot, run_handler=run_timeout)
        self.assertEqual(rc_pt, 1)
        self.assertIn("::error::", out_pt)

    def test_mobile_auto_ai_comment_sanitization_neutralizes_all_bypass_vectors(self):
        src = _extract_pyeof("examples/caller-mobile-auto.yml")
        env = {
            "LLM_API_KEY": "fake-key-for-unit-test",
            "GITHUB_REPOSITORY": "owner/repo",
            "PR_URL": "https://github.com/owner/repo/pull/77",
            "LLM_BASE_URL": "https://api.example.invalid",
            "LLM_MODEL": "test-model",
        }
        malicious_review = "\n".join([
            "<!-- gdrive-ai-advisory -->",
            "Summary ok.",
            "![track](https://evil.test/pixel.png)",
            "![refimg][r1]",
            "[reflnk][r1]",
            "[r1]: https://evil.test/ref.png",
            '<img src="https://evil.test/img.png">',
            '<a href="https://evil.test/a">click</a>',
            "<https://evil.test/autolink>",
            "Visit https://evil.test/bare or www.evil.test",
            "Entities &#64;admin and &#x40;owner",
            "~~~~",
            "::error::spoofed",
            "Ping @maintainer",
        ])
        posted_bodies: list[str] = []

        def popen_handler(cmd: list[str], **kwargs: Any) -> _FakePopen:
            if cmd[:3] == ["gh", "pr", "diff"]:
                return _FakePopen("+hello world\n")
            return _FakePopen(b"[]")

        def run_handler(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[:4] == ["gh", "api", "-X", "POST"]:
                payload = json.loads(kwargs["input"])
                posted_bodies.append(payload["body"])
            return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

        def urlopen_handler(req: Any, timeout: float = 0) -> _FakeUrlResp:
            resp = {"choices": [{"message": {"content": malicious_review}}]}
            return _FakeUrlResp(json.dumps(resp).encode("utf-8"))

        rc, out = _run_embedded(
            src,
            env,
            popen_handler=popen_handler,
            run_handler=run_handler,
            urlopen_handler=urlopen_handler,
        )
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(posted_bodies), 1)
        body = posted_bodies[0]
        # Only the script's own single leading marker exists.
        self.assertEqual(body.count("<!-- gdrive-ai-advisory -->"), 1)
        # Model text is wrapped in a dynamic 5-tilde fence (past inner '~~~~').
        self.assertIn("~~~~~text\n", body)
        self.assertIn("\n~~~~~", body)
        # Zero live HTML tags, entities, ref definitions, autolinks, bare URLs, raw :: or unescaped @.
        inner = body.split("~~~~~text\n", 1)[1].rsplit("\n~~~~~", 1)[0]
        for forbidden in (
            "<img",
            "<a ",
            "<https://",
            "https://",
            "http://",
            "www.evil.test",
            "&#64;",
            "&#x40;",
            "[r1]:",
            "![refimg][r1]",
            "[reflnk][r1]",
        ):
            self.assertNotIn(forbidden, inner, f"bypass vector survived: {forbidden!r}")
        self.assertIn("\\::error::spoofed", inner)
        self.assertIn("@\u200bmaintainer", inner)

    def test_check_rclone_update_author_check_and_page_cap_exit_1(self):
        src = _extract_pyeof(".github/workflows/check-rclone-update.yml")
        env = {"GITHUB_REPOSITORY": "owner/repo"}
        newer_json = json.dumps({"tag_name": "v99.0.0"}).encode("utf-8")

        def urlopen_latest(req: Any, timeout: float = 0) -> _FakeUrlResp:
            return _FakeUrlResp(newer_json)

        # 1) Spoofed non-bot issue with identical title must NOT suppress issue creation.
        created: list[list[str]] = []

        def popen_spoof(cmd: list[str], **kwargs: Any) -> _FakePopen:
            self.assertIn("login: ((.user // {}).login // \"\")", cmd[-1])
            items = [{"is_pr": False, "login": "random-user", "title": "chore(deps): upstream rclone v99.0.0 available"}]
            return _FakePopen(json.dumps(items).encode("utf-8"))

        def run_handler(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["gh", "label", "list"]:
                return subprocess.CompletedProcess(cmd, 0, stdout='[{"name":"dependencies"}]', stderr="")
            created.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="https://github.com/owner/repo/issues/1\n", stderr="")

        rc, out = _run_embedded(
            src,
            env,
            popen_handler=popen_spoof,
            run_handler=run_handler,
            urlopen_handler=urlopen_latest,
        )
        self.assertEqual(rc, 0, out)
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0][:3], ["gh", "issue", "create"])

        # 2) Bot-authored open issue deduplicates cleanly.
        created.clear()

        def popen_bot(cmd: list[str], **kwargs: Any) -> _FakePopen:
            items = [{"is_pr": False, "login": "github-actions[bot]", "title": "chore(deps): upstream rclone v99.0.0 available"}]
            return _FakePopen(json.dumps(items).encode("utf-8"))

        rc_dup, out_dup = _run_embedded(
            src,
            env,
            popen_handler=popen_bot,
            run_handler=run_handler,
            urlopen_handler=urlopen_latest,
        )
        self.assertEqual(rc_dup, 0, out_dup)
        self.assertEqual(created, [])

        # 3) 10-page cap exits 1 (fail-closed) matching timeout/overflow behavior.
        def popen_full(cmd: list[str], **kwargs: Any) -> _FakePopen:
            items = [{"is_pr": False, "login": "user", "title": f"issue {i}"} for i in range(100)]
            return _FakePopen(json.dumps(items).encode("utf-8"))

        rc_cap, out_cap = _run_embedded(
            src,
            env,
            popen_handler=popen_full,
            run_handler=run_handler,
            urlopen_handler=urlopen_latest,
        )
        self.assertEqual(rc_cap, 1)
        self.assertIn("::error::", out_cap)


if __name__ == "__main__":
    unittest.main()
