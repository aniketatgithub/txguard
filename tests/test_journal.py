"""Flight-recorder journal: hook pre/post, log, undo with conflicts."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from txguard import Journal, hooks_config
from txguard.cli import main as cli_main


class JournalCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.ws = base / "workspace"
        self.ws.mkdir()
        self.journal = Journal(base / "journal-home")

    def tearDown(self):
        self.tmp.cleanup()

    def payload(self, tool, tool_input, session="s1"):
        return {"cwd": str(self.ws), "session_id": session,
                "tool_name": tool, "tool_input": tool_input}

    def edit(self, name, before, after, tool="Write"):
        path = self.ws / name
        if before is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(before)
        p = self.payload(tool, {"file_path": str(path),
                                "content": after or ""})
        self.journal.record_pre(p)
        if after is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(after)
        return self.journal.record_post(p)


class TestJournal(JournalCase):
    def test_modify_undo_restores_bytes(self):
        entry = self.edit("app.py", "v1\n", "v2 agent\n")
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertEqual((self.ws / "app.py").read_text(), "v1\n")
        self.assertTrue(self.journal.entries()[0]["undone"])

    def test_create_undo_deletes_and_delete_undo_restores(self):
        created = self.edit("new.py", None, "born\n")
        self.journal.undo(created["id"])
        self.assertFalse((self.ws / "new.py").exists())
        deleted = self.edit("old.py", "precious\n", None)
        self.journal.undo(deleted["id"])
        self.assertEqual((self.ws / "old.py").read_text(), "precious\n")

    def test_concurrent_human_edit_is_conflict_not_clobber(self):
        entry = self.edit("app.py", "v1\n", "agent\n")
        (self.ws / "app.py").write_text("human after agent\n")
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(len(report.conflicts), 1)
        self.assertEqual((self.ws / "app.py").read_text(),
                         "human after agent\n")
        forced = self.journal.undo(entry["id"], force=True)
        self.assertTrue(forced.clean)
        self.assertEqual((self.ws / "app.py").read_text(), "v1\n")

    def test_no_change_records_empty_entry_and_last_skips_it(self):
        real = self.edit("a.py", "1\n", "2\n")
        noop = self.edit("a.py", "2\n", "2\n")
        self.assertEqual(noop["changes"], [])
        report = self.journal.undo("last")
        self.assertEqual(report.entry_id, real["id"])

    def test_shell_manifest_catches_create_modify_delete(self):
        (self.ws / "keep.py").write_text("keep\n")
        (self.ws / "gone.py").write_text("gone\n")
        p = self.payload("Bash", {"command": "rm gone.py; echo x > made.py"})
        self.journal.record_pre(p)
        (self.ws / "gone.py").unlink()
        (self.ws / "made.py").write_text("made\n")
        (self.ws / "keep.py").write_text("changed\n")
        entry = self.journal.record_post(p)
        kinds = {Path(c["path"]).name for c in entry["changes"]}
        self.assertEqual(kinds, {"gone.py", "made.py", "keep.py"})
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertEqual((self.ws / "gone.py").read_text(), "gone\n")
        self.assertEqual((self.ws / "keep.py").read_text(), "keep\n")
        self.assertFalse((self.ws / "made.py").exists())

    def test_journal_inside_workspace_refused(self):
        inside = Journal(self.ws / ".txguard")
        with self.assertRaises(ValueError):
            inside.record_pre(self.payload("Write", {"file_path": "x.py"}))

    def test_raw_tool_input_and_secrets_never_stored(self):
        secret = "sk-live-THISISASECRETVALUE123456"
        self.edit("cfg.py", "a\n", f"key = '{secret}'\n")
        p = self.payload("Bash", {"command": f"curl -H {secret} example"})
        self.journal.record_pre(p)
        self.journal.record_post(p)
        journal_text = self.journal.log_path.read_text()
        self.assertNotIn(secret, journal_text)
        self.assertNotIn("curl", journal_text)

    def test_post_without_pre_is_noted_not_undoable(self):
        entry = self.journal.record_post(
            self.payload("Write", {"file_path": str(self.ws / "x.py")}))
        self.assertEqual(entry["changes"], [])
        self.assertIn("not undoable", entry["note"])

    def test_undo_twice_is_reported_not_repeated(self):
        entry = self.edit("a.py", "1\n", "2\n")
        self.journal.undo(entry["id"])
        (self.ws / "a.py").write_text("later human work\n")
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.already_undone)
        self.assertEqual((self.ws / "a.py").read_text(),
                         "later human work\n")

    def test_prefix_ref_and_unknown_ref(self):
        entry = self.edit("a.py", "1\n", "2\n")
        report = self.journal.undo(entry["id"][:6])
        self.assertTrue(report.clean)
        with self.assertRaises(LookupError):
            self.journal.undo("zzzzzz")


class TestCli(JournalCase):
    def run_cli(self, argv, stdin=""):
        env = {"TXGUARD_HOME": str(Path(self.tmp.name) / "journal-home")}
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env), \
                mock.patch("sys.stdin", io.StringIO(stdin)), \
                redirect_stdout(out), redirect_stderr(err):
            code = cli_main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_hook_log_undo_round_trip(self):
        path = self.ws / "app.py"
        path.write_text("v1\n")
        payload = json.dumps(self.payload(
            "Write", {"file_path": str(path), "content": "v2\n"}))
        code, out, _ = self.run_cli(["hook", "pre"], payload)
        self.assertEqual((code, out.strip()), (0, "{}"))
        path.write_text("v2\n")
        code, _, _ = self.run_cli(["hook", "post"], payload)
        self.assertEqual(code, 0)
        code, out, _ = self.run_cli(["log"])
        self.assertEqual(code, 0)
        self.assertIn("modified app.py", out)
        code, out, _ = self.run_cli(["undo", "last"])
        self.assertEqual(code, 0)
        self.assertEqual(path.read_text(), "v1\n")

    def test_hook_failure_never_blocks_agent(self):
        code, out, err = self.run_cli(["hook", "pre"], "not json")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "{}")
        self.assertIn("txguard hook pre", err)

    def test_hooks_config_shape(self):
        config = hooks_config()
        for phase in ("PreToolUse", "PostToolUse"):
            hook = config["hooks"][phase][0]
            self.assertIn("Bash", hook["matcher"])
            self.assertEqual(hook["hooks"][0]["type"], "command")
        code, out, _ = self.run_cli(["hooks-config"])
        self.assertEqual(code, 0)
        self.assertIn("txguard hook pre", out)

    def test_undo_conflict_exit_code(self):
        entry = self.edit("a.py", "1\n", "2\n")
        (self.ws / "a.py").write_text("human\n")
        code, _, err = self.run_cli(["undo", entry["id"]])
        self.assertEqual(code, 2)
        self.assertIn("conflict", err)
        self.assertEqual((self.ws / "a.py").read_text(), "human\n")


if __name__ == "__main__":
    unittest.main()
