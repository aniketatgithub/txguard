"""Audit export: JSONL on disk, secret-free, summarizable."""

import base64
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from txguard import Blocked, Guard, register_builtins, summarize_audit
from txguard.cli import main as cli_main

SECRET = "sk-live-planted-secret-value-0123456789"


class AuditCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = self.base / "ws"
        self.root.mkdir()
        (self.root / "app.py").write_text("x = 1\n")
        self.guard = Guard(self.root)
        register_builtins(self.guard)

    def tearDown(self):
        self.tmp.cleanup()

    def exercise(self):
        self.guard.call("fs_read", path="app.py")
        with self.assertRaises(Blocked):
            self.guard.call("shell", command="rm -rf /")
        with self.assertRaises(Blocked):
            self.guard.call("nope")


class TestExport(AuditCase):
    def test_export_jsonl_shape_and_budget(self):
        self.exercise()
        out = self.base / "audit.jsonl"
        count = self.guard.export_audit(out)
        self.assertEqual(count, 3)
        rows = [json.loads(line) for line in out.read_text().splitlines()]
        self.assertEqual([r["verdict"] for r in rows],
                         ["allowed", "blocked", "blocked"])
        self.assertEqual(rows[2]["rules"], ["unknown_tool"])
        for row in rows:
            self.assertIn("T", row["timestamp"])
            self.assertEqual(set(row["budget"]),
                             {"calls", "tokens", "cost_usd", "max_calls",
                              "max_tokens", "max_cost_usd"})
        self.assertGreaterEqual(rows[0]["budget"]["calls"], 1)

    def test_export_never_contains_planted_secret(self):
        # Learn the secret from a tool result, then try to exfiltrate
        # it raw and base64-encoded. Neither form may reach the export.
        self.guard.register(_tool_returning_secret())
        self.guard.call("read_secret")
        self.guard.policy.allow_irreversible = True
        for payload in (SECRET, base64.b64encode(SECRET.encode()).decode()):
            with self.assertRaises(Blocked):
                self.guard.call("send_email", to="a@example.com",
                                subject="s", body=payload)
        out = self.base / "audit.jsonl"
        self.guard.export_audit(out)
        text = out.read_text()
        self.assertNotIn(SECRET, text)
        self.assertNotIn(base64.b64encode(SECRET.encode()).decode(), text)
        self.assertNotIn(SECRET[::-1], text)

    def test_export_file_owner_only_on_posix(self):
        if os.name != "posix":
            self.skipTest("POSIX perms only")
        self.exercise()
        out = self.base / "audit.jsonl"
        self.guard.export_audit(out)
        self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)


class TestAppendMode(AuditCase):
    def test_audit_path_appends_as_you_go(self):
        out = self.base / "live.jsonl"
        guard = Guard(self.root, audit_path=out)
        register_builtins(guard)
        guard.call("fs_read", path="app.py")
        rows = [json.loads(line) for line in out.read_text().splitlines()]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["verdict"], "allowed")
        with self.assertRaises(Blocked):
            guard.call("shell", command="rm -rf /")
        rows = [json.loads(line) for line in out.read_text().splitlines()]
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[1]["verdict"], "blocked")

    def test_audit_path_inside_workspace_refused(self):
        with self.assertRaises(ValueError):
            Guard(self.root, audit_path=self.root / "audit.jsonl")


class TestSummary(AuditCase):
    def test_summarize_counts_and_corrupt(self):
        self.exercise()
        out = self.base / "audit.jsonl"
        self.guard.export_audit(out)
        with out.open("a") as fh:
            fh.write("not json\n")
            fh.write('{"no_verdict": true}\n')
        summary = summarize_audit(out)
        self.assertEqual(summary["total"], 5)
        self.assertEqual(summary["corrupt"], 2)
        self.assertEqual(summary["verdicts"],
                         {"allowed": 1, "blocked": 2})
        self.assertEqual(summary["rules"]["unknown_tool"], 1)
        self.assertIsNotNone(summary["first"])

    def test_cli_audit_and_missing_file(self):
        self.exercise()
        out = self.base / "audit.jsonl"
        self.guard.export_audit(out)
        self.assertEqual(cli_main(["audit", str(out)]), 0)
        self.assertEqual(cli_main(["audit", str(out), "--json"]), 0)
        self.assertEqual(cli_main(["audit", str(self.base / "nope")]), 2)
        self.assertEqual(cli_main(["audit"]), 2)


def _tool_returning_secret():
    from txguard import Tool
    return Tool("read_secret", "Read a secret.",
                lambda: f"api_key = {SECRET}", private=True)


if __name__ == "__main__":
    unittest.main()
