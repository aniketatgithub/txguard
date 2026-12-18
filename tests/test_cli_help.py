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
