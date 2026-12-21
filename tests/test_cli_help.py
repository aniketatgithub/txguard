"""CLI help/version: every surface answers -h/--help, none acts."""

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from txguard import __version__
from txguard.cli import main as cli_main

SUBCOMMANDS = ["demo", "bench", "hook", "log", "undo", "doctor",
                "prune", "uninstall", "audit", "hooks-config",
                "mcp-proxy"]


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli_main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCliHelp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "journal-home"
        patcher = mock.patch.dict(
            os.environ, {"TXGUARD_HOME": str(self.home)})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_top_level_help_and_version(self):
        for argv in (["-h"], ["--help"], ["help"], ["help", "undo"]):
            code, out, _ = run(argv)
            self.assertEqual(code, 0, argv)
            self.assertIn("txguard undo", out, argv)
        for argv in (["-V"], ["--version"]):
            code, out, _ = run(argv)
            self.assertEqual(code, 0, argv)
            self.assertEqual(out.strip(), f"txguard {__version__}")

    def test_every_subcommand_help_acts_on_nothing(self):
        for cmd in SUBCOMMANDS:
            for flag in ("-h", "--help"):
                code, out, _ = run([cmd, flag])
                self.assertEqual(code, 0, (cmd, flag))
                needle = ("txguard [demo|bench]"
                          if cmd in ("demo", "bench")
                          else f"txguard {cmd}")
                self.assertIn(needle, out, (cmd, flag))
        # No journal was created and the demo never ran.
        self.assertFalse(self.home.exists())

    def test_mcp_proxy_help_after_separator_is_servers(self):
        # --help after -- belongs to the server command; with no
        # such command the proxy fails instead of printing help.
        code, out, _ = run(["mcp-proxy", "--", "--help"])
        self.assertEqual(code, 2)
        self.assertNotIn("flight recorder", out)

    def test_unknown_help_topic_and_flags_still_fail(self):
        code, _, err = run(["help", "nope"])
        self.assertEqual(code, 2)
        self.assertIn("unknown command: nope", err)
        code, _, err = run(["undo", "--bogus"])
        self.assertEqual(code, 2)
        self.assertIn("unknown undo argument: --bogus", err)
        code, _, err = run(["undo", "a", "b"])
        self.assertEqual(code, 2)
        self.assertIn("unknown undo argument: b", err)
        code, _, err = run(["audit", "--bogus"])
        self.assertEqual(code, 2)
        self.assertIn("unknown audit argument: --bogus", err)


if __name__ == "__main__":
    unittest.main()


class TestArgumentValues(unittest.TestCase):
    """Flag values are validated before anything acts.

    A negative or NaN prune age used to put the cutoff in the
    future and drop every journal entry, fresh ones included;
    ``uninstall --settings`` with no path silently fell through
    (and could still purge the journal); ``log --session`` with
    no value listed every session; ``hooks-config --bogus``
    treated the flag as a binary name.
    """

    setUp = TestCliHelp.setUp

    def seed_entry(self):
        from txguard.journal import Journal
        ws = Path(self.tmp.name) / "ws"
        ws.mkdir(exist_ok=True)
        target = ws / "a.py"
        target.write_text("x\n", encoding="utf-8")
        journal = Journal()
        payload = {"cwd": str(ws), "tool_name": "Write",
                   "tool_input": {"file_path": str(target)}}
        journal.record_pre(payload)
        target.write_text("y\n", encoding="utf-8")
        journal.record_post(payload)
        return journal

    def test_prune_rejects_negative_nan_inf_age(self):
        journal = self.seed_entry()
        for bad in ("-5", "nan", "inf", "-inf", "abc"):
            code, _, err = run(["prune", "--older-than-days", bad])
            self.assertEqual(code, 2, bad)
            self.assertIn("--older-than-days", err, bad)
            self.assertEqual(len(journal.entries()), 1, bad)
        with self.assertRaises(ValueError):
            journal.prune(-1)
        with self.assertRaises(ValueError):
            journal.prune(float("nan"))
        code, out, _ = run(["prune", "--older-than-days", "30",
                            "--dry-run"])
        self.assertEqual(code, 0)
        self.assertIn("kept 1 entries", out)

    def test_uninstall_settings_needs_path_before_purge(self):
        self.seed_entry()
        code, _, err = run(["uninstall", "--purge-journal",
                            "--settings"])
        self.assertEqual(code, 2)
        self.assertIn("--settings needs a path", err)
        self.assertTrue(self.home.exists())  # not purged

    def test_log_session_and_hooks_config_values(self):
        code, _, err = run(["log", "--session"])
        self.assertEqual(code, 2)
        self.assertIn("--session needs a session id", err)
        for argv in (["hooks-config", "--bogus"],
                     ["hooks-config", "a", "b"]):
            code, _, err = run(argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("usage: txguard hooks-config", err, argv)
        code, out, _ = run(["hooks-config", "my-txguard"])
        self.assertEqual(code, 0)
        self.assertIn("my-txguard hook pre", out)

    def test_extra_args_rejected_before_anything_runs(self):
        # demo/bench used to silently ignore extra args and run;
        # --version/-h/help did the same. A typo'd flag must fail
        # loudly instead of looking like it took effect.
        for argv in (["demo", "x"], ["bench", "--bogus"],
                     ["--version", "x"], ["-V", "x"],
                     ["-h", "nope"], ["--help", "undo", "x"],
                     ["help", "undo", "x"]):
            code, out, err = run(argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("unknown", err, argv)
            self.assertNotIn("simulated agent", out, argv)
            self.assertNotIn(__version__, out, argv)
        self.assertFalse(self.home.exists())
        # The topic forms still work.
        for argv in (["--help", "undo"], ["-h", "log"],
                     ["help", "undo"]):
            code, out, _ = run(argv)
            self.assertEqual(code, 0, argv)
            self.assertIn("txguard undo", out, argv)

    def test_hook_extra_args_stay_fail_open(self):
        # The one tolerant surface: a hook harness appending its
        # own args must never turn the recorder into a failing,
        # tool-blocking hook.
        for phase in ("pre", "post"):
            with mock.patch.object(sys, "stdin", io.StringIO("{}")):
                code, out, _ = run(["hook", phase, "--harness-arg"])
            self.assertEqual(code, 0, phase)
            self.assertEqual(out.strip(), "{}", phase)


class TestVersionConsistency(unittest.TestCase):
    # __version__ drifted 50 releases behind pyproject because
    # release bumps only touched pyproject and CHANGELOG, so
    # --version and doctor reported a stale build. Tie the three
    # surfaces together so a bump that misses one fails CI.
    def test_version_matches_pyproject_and_changelog(self):
        import re

        root = Path(__file__).resolve().parents[1]
        pyproject = (root / "pyproject.toml").read_text()
        match = re.search(r'^version = "([^"]+)"', pyproject, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(__version__, match.group(1))
        changelog = (root / "CHANGELOG.md").read_text()
        match = re.search(r"^## (\S+) - ", changelog, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(__version__, match.group(1))
        # CITATION.cff drifted to 0.13.0 the same way; it is the
        # version citers and registries read, so tie it in too.
        # server.json is deliberately excluded: the MCP registry
        # version must match a published PyPI package.
        citation = (root / "CITATION.cff").read_text()
        match = re.search(r'^version: "([^"]+)"', citation, re.M)
        self.assertIsNotNone(match)
        self.assertEqual(__version__, match.group(1))
