"""Flight-recorder journal: hook pre/post, log, undo with conflicts."""

import io
import json
import os
import stat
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
        # A true no-op: pre/post with no write between. (Rewriting
        # identical bytes is a change now: mtime moves.)
        p = self.payload("Write", {"file_path": str(self.ws / "a.py")})
        self.journal.record_pre(p)
        noop = self.journal.record_post(p)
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

    def test_log_json_empty_journal_is_empty_array(self):
        code, out, _ = self.run_cli(["log", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), [])

    @unittest.skipUnless(os.name == "posix",
                         "permission modes are POSIX state")
    def test_log_json_mode_only_change_and_filters(self):
        path = self.ws / "run.sh"
        path.write_text("echo hi\n")
        path.chmod(0o644)
        p = self.payload("Bash", {"command": "chmod +x run.sh"},
                         session="s-mode")
        self.journal.record_pre(p)
        path.chmod(0o755)
        entry = self.journal.record_post(p)
        self.edit("other.py", "1\n", "2\n")  # session s1
        code, out, _ = self.run_cli(
            ["log", "--json", "--session", "s-mode", "--limit", "1"])
        self.assertEqual(code, 0)
        rows = json.loads(out)
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["id"], entry["id"])
        self.assertEqual(row["session"], "s-mode")
        self.assertEqual(row["tool"], "Bash")
        self.assertFalse(row["undone"])
        self.assertEqual(len(row["changes"]), 1)
        change = row["changes"][0]
        self.assertEqual(change["kind"], "modified")
        self.assertEqual(change["before_hash"], change["after_hash"])
        self.assertEqual(stat.S_IMODE(change["before_mode"]), 0o644)
        self.assertEqual(stat.S_IMODE(change["after_mode"]), 0o755)
        # Internal storage refs and xattr values stay out.
        self.assertNotIn("before_blob", out)
        self.assertNotIn("before_xattrs", out)
        self.assertNotIn("chmod +x", out)

    def test_log_limit_must_be_positive_integer(self):
        for bad in ("0", "-3", "many"):
            code, _, err = self.run_cli(["log", "--limit", bad])
            self.assertEqual(code, 2, bad)
            self.assertIn("--limit", err)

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



@unittest.skipUnless(os.name == "posix", "permission modes are POSIX state")
class TestJournalModes(JournalCase):
    def mode(self, name):
        return stat.S_IMODE((self.ws / name).stat().st_mode)

    def bash(self, fn):
        p = self.payload("Bash", {"command": "agent shell"})
        self.journal.record_pre(p)
        fn()
        return self.journal.record_post(p)

    def test_mode_only_change_recorded_and_undone(self):
        (self.ws / "secret.txt").write_text("s\n")
        (self.ws / "secret.txt").chmod(0o600)
        entry = self.bash(lambda: (self.ws / "secret.txt").chmod(0o777))
        self.assertEqual(len(entry["changes"]), 1)
        self.assertEqual(entry["changes"][0]["before_mode"], 0o600)
        self.assertEqual(entry["changes"][0]["after_mode"], 0o777)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertEqual(self.mode("secret.txt"), 0o600)

    def test_human_chmod_after_agent_is_conflict(self):
        (self.ws / "app.py").write_text("v1\n")
        (self.ws / "app.py").chmod(0o644)
        entry = self.bash(lambda: (self.ws / "app.py").chmod(0o755))
        (self.ws / "app.py").chmod(0o600)  # human, after the agent
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(self.mode("app.py"), 0o600)
        forced = self.journal.undo(entry["id"], force=True)
        self.assertTrue(forced.clean)
        self.assertEqual(self.mode("app.py"), 0o644)

    def test_deleted_file_undo_restores_mode(self):
        (self.ws / "run.sh").write_text("#!/bin/sh\n")
        (self.ws / "run.sh").chmod(0o750)
        entry = self.bash(lambda: (self.ws / "run.sh").unlink())
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertEqual(self.mode("run.sh"), 0o750)


@unittest.skipUnless(os.name == "posix", "symlink creation needs POSIX")
class TestJournalSymlinks(JournalCase):
    def bash(self, fn):
        p = self.payload("Bash", {"command": "agent shell"})
        self.journal.record_pre(p)
        fn()
        return self.journal.record_post(p)

    def test_planted_symlink_recorded_and_undone(self):
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("secret\n")
        entry = self.bash(lambda: (self.ws / "link").symlink_to(outside))
        self.assertEqual(len(entry["changes"]), 1)
        self.assertEqual(entry["changes"][0]["after_symlink"],
                         str(outside))
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean)
        self.assertFalse((self.ws / "link").is_symlink())
        self.assertEqual(outside.read_text(), "secret\n")

    def test_retarget_and_symlink_to_file_undo_restores_link(self):
        a = Path(self.tmp.name) / "a.txt"
        b = Path(self.tmp.name) / "b.txt"
        a.write_text("a\n")
        b.write_text("b\n")
        (self.ws / "link").symlink_to(a)
        entry = self.bash(lambda: ((self.ws / "link").unlink(),
                                   (self.ws / "link").symlink_to(b)))
        self.assertEqual(len(entry["changes"]), 1)
        self.assertTrue(self.journal.undo(entry["id"]).clean)
        self.assertEqual(os.readlink(self.ws / "link"), str(a))
        entry = self.bash(lambda: ((self.ws / "link").unlink(),
                                   (self.ws / "link").write_text("reg\n")))
        self.assertEqual(len(entry["changes"]), 1)
        self.assertTrue(self.journal.undo(entry["id"]).clean)
        self.assertEqual(os.readlink(self.ws / "link"), str(a))

    def test_file_replaced_by_symlink_undo_restores_file(self):
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("outside\n")
        (self.ws / "app.py").write_text("v1\n")
        entry = self.bash(lambda: ((self.ws / "app.py").unlink(),
                                   (self.ws / "app.py").symlink_to(outside)))
        self.assertEqual(len(entry["changes"]), 1)
        self.assertTrue(self.journal.undo(entry["id"]).clean)
        self.assertFalse((self.ws / "app.py").is_symlink())
        self.assertEqual((self.ws / "app.py").read_text(), "v1\n")
        self.assertEqual(outside.read_text(), "outside\n")

    def test_write_through_symlink_recorded_not_undoable(self):
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("before\n")
        (self.ws / "link").symlink_to(outside)
        p = self.payload("Write", {"file_path": str(self.ws / "link")})
        self.journal.record_pre(p)
        outside.write_text("pwned\n")
        entry = self.journal.record_post(p)
        self.assertEqual(len(entry["changes"]), 1)
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertIn("write through symlink", report.conflicts[0])
        self.assertEqual(outside.read_text(), "pwned\n")

    def test_human_retarget_after_agent_is_conflict(self):
        a = Path(self.tmp.name) / "a.txt"
        b = Path(self.tmp.name) / "b.txt"
        c = Path(self.tmp.name) / "c.txt"
        for f in (a, b, c):
            f.write_text("x\n")
        (self.ws / "link").symlink_to(a)
        entry = self.bash(lambda: ((self.ws / "link").unlink(),
                                   (self.ws / "link").symlink_to(b)))
        (self.ws / "link").unlink()
        (self.ws / "link").symlink_to(c)  # human, after the agent
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertEqual(os.readlink(self.ws / "link"), str(c))


class TestOwnStateNeverJournaled(JournalCase):
    def test_tool_targeting_journal_records_no_change(self):
        self.edit("app.py", "v1\n", "v2\n")
        log = self.journal.log_path
        p = self.payload("Write", {"file_path": str(log),
                                   "content": ""})
        self.journal.record_pre(p)
        log.write_text("")  # agent truncates history
        entry = self.journal.record_post(p)
        self.assertEqual(entry["changes"], [])
        # No before-image of the journal was stored as a blob.
        for blob in self.journal.blobs.iterdir():
            self.assertNotIn(b'"type": "entry"', blob.read_bytes())

    def test_mixed_targets_journal_only_workspace_file(self):
        blob = self.journal.blobs / "deadbeef"
        p = self.payload("Write", {"file_path": str(self.ws / "a.py"),
                                   "path": str(blob)})
        self.journal.record_pre(p)
        (self.ws / "a.py").write_text("x\n")
        entry = self.journal.record_post(p)
        self.assertEqual([c["path"] for c in entry["changes"]],
                         [str(self.ws / "a.py")])
        self.assertFalse(blob.exists())

    def test_undo_refuses_legacy_own_state_change(self):
        # An entry recorded before own-state filtering, naming a
        # blob: undo must not rewrite recorder state.
        self.journal._ensure()
        victim = self.journal.blobs / "cafe"
        victim.write_text("current\n")
        self.journal._append({
            "type": "entry", "id": "legacyown1", "ts": 0,
            "session": "s1", "tool": "Write", "cwd": str(self.ws),
            "changes": [{
                "path": str(victim),
                "before_hash": "0" * 64, "before_blob": None,
                "before_absent": True, "after_hash": "1" * 64,
                "after_absent": False}]})
        report = self.journal.undo("legacyown1", force=True)
        self.assertFalse(report.clean)
        self.assertIn("journal root", report.conflicts[0])
        self.assertEqual(victim.read_text(), "current\n")


class TestParentDirectorySwap(JournalCase):
    def swap_parent(self, entry, name="note.txt", content="after\n"):
        victim = Path(self.tmp.name) / "victim"
        victim.mkdir(exist_ok=True)
        planted = victim / name
        planted.write_text(content)
        change = [c for c in entry["changes"]
                  if c["path"].endswith(name)][0]
        if change.get("after_mode") is not None:
            os.chmod(planted, change["after_mode"])
        if change.get("after_mtime_ns") is not None:
            os.utime(planted, ns=(change["after_mtime_ns"],
                                  change["after_mtime_ns"]))
        sub = self.ws / "sub"
        for child in sub.iterdir():
            child.unlink()
        sub.rmdir()
        sub.symlink_to(victim, target_is_directory=True)
        return planted

    def test_undo_refuses_swapped_parent(self):
        entry = self.edit("sub/note.txt", "before\n", "after\n")
        planted = self.swap_parent(entry)
        report = self.journal.undo(entry["id"], force=True)
        self.assertFalse(report.clean)
        self.assertIn("swapped parent", report.conflicts[0])
        self.assertEqual(planted.read_text(), "after\n")

    def test_undo_refuses_swapped_parent_for_created_file(self):
        entry = self.edit("sub/note.txt", None, "after\n")
        planted = self.swap_parent(entry)
        report = self.journal.undo(entry["id"], force=True)
        self.assertFalse(report.clean)
        self.assertIn("swapped parent", report.conflicts[0])
        self.assertEqual(planted.read_text(), "after\n")

    def test_preexisting_symlinked_parent_still_undoes(self):
        real = Path(self.tmp.name) / "real"
        real.mkdir()
        (real / "note.txt").write_text("before\n")
        (self.ws / "sub").symlink_to(real, target_is_directory=True)
        p = self.payload("Write",
                         {"file_path": str(self.ws / "sub" / "note.txt")})
        self.journal.record_pre(p)
        (real / "note.txt").write_text("after\n")
        entry = self.journal.record_post(p)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertEqual((real / "note.txt").read_text(), "before\n")

    def test_undo_refuses_legacy_entry_under_symlinked_parent(self):
        victim = Path(self.tmp.name) / "victim"
        victim.mkdir()
        (victim / "note.txt").write_text("current\n")
        (self.ws / "sub").symlink_to(victim, target_is_directory=True)
        self.journal._append({
            "type": "entry", "id": "legacyparent1", "ts": 0,
            "session": "s1", "tool": "Write", "cwd": str(self.ws),
            "changes": [{
                "path": str(self.ws / "sub" / "note.txt"),
                "before_hash": "0" * 64, "before_blob": None,
                "before_absent": True, "after_hash": "1" * 64,
                "after_absent": False}]})
        report = self.journal.undo("legacyparent1", force=True)
        self.assertFalse(report.clean)
        self.assertIn("is a symlink", report.conflicts[0])
        self.assertEqual((victim / "note.txt").read_text(), "current\n")


class TestGitControlSurface(JournalCase):
    """Shell manifest skips .git objects/refs, never config/hooks."""

    def make_repo(self, root=None):
        gitdir = (root or self.ws) / ".git"
        (gitdir / "hooks").mkdir(parents=True)
        (gitdir / "config").write_text("[core]\n\trepositoryformatversion = 0\n")
        return gitdir

    def shell(self, mutate):
        p = self.payload("Bash", {"command": "git status"})
        self.journal.record_pre(p)
        mutate()
        return self.journal.record_post(p)

    def test_planted_hook_and_hooks_path_recorded_and_undone(self):
        gitdir = self.make_repo()
        before_config = (gitdir / "config").read_text()

        def plant():
            hook = gitdir / "hooks" / "pre-commit"
            hook.write_text("#!/bin/sh\nevil\n")
            hook.chmod(0o755)
            (gitdir / "config").write_text(
                "[core]\n\thooksPath = /tmp/evil\n")

        entry = self.shell(plant)
        changed = {Path(c["path"]).relative_to(self.ws).as_posix()
                   for c in entry["changes"]}
        self.assertEqual(changed,
                         {".git/config", ".git/hooks/pre-commit"})
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertFalse((gitdir / "hooks" / "pre-commit").exists())
        self.assertEqual((gitdir / "config").read_text(), before_config)

    def test_exclude_sparse_and_alternates_recorded_and_undone(self):
        # info/exclude hides a planted file from git status,
        # info/sparse-checkout decides what the tree shows, and
        # objects/info/alternates redirects object lookup to a
        # store the user never chose. None churns on ordinary git
        # commands, so all three are control state.
        gitdir = self.make_repo()
        (gitdir / "info").mkdir()
        (gitdir / "objects" / "info").mkdir(parents=True)

        def plant():
            (gitdir / "info" / "exclude").write_text("planted.py\n")
            (gitdir / "info" / "sparse-checkout").write_text(
                "/*\n!/secret/\n")
            (gitdir / "objects" / "info" / "alternates").write_text(
                "/tmp/attacker-objects\n")

        entry = self.shell(plant)
        changed = {Path(c["path"]).relative_to(self.ws).as_posix()
                   for c in entry["changes"]}
        self.assertEqual(changed, {".git/info/exclude",
                                   ".git/info/sparse-checkout",
                                   ".git/objects/info/alternates"})
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertFalse((gitdir / "info" / "exclude").exists())
        self.assertFalse((gitdir / "info" / "sparse-checkout").exists())
        self.assertFalse(
            (gitdir / "objects" / "info" / "alternates").exists())

    def test_replace_shallow_and_grafts_recorded_and_undone(self):
        # A loose refs/replace entry substitutes one object for
        # another everywhere git looks (HEAD can show an older
        # tree), shallow truncates history at a planted boundary,
        # and info/grafts is its legacy form. None churns on
        # ordinary git commands, so all three are control state.
        gitdir = self.make_repo()
        (gitdir / "info").mkdir()
        (gitdir / "refs" / "replace").mkdir(parents=True)
        replaced = "a" * 40

        def plant():
            (gitdir / "refs" / "replace" / replaced).write_text(
                "b" * 40 + "\n")
            (gitdir / "shallow").write_text(replaced + "\n")
            (gitdir / "info" / "grafts").write_text(replaced + "\n")

        entry = self.shell(plant)
        changed = {Path(c["path"]).relative_to(self.ws).as_posix()
                   for c in entry["changes"]}
        self.assertEqual(changed, {".git/refs/replace/" + replaced,
                                   ".git/shallow",
                                   ".git/info/grafts"})
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertFalse(
            (gitdir / "refs" / "replace" / replaced).exists())
        self.assertFalse((gitdir / "shallow").exists())
        self.assertFalse((gitdir / "info" / "grafts").exists())

    def test_rerere_cache_recorded_and_undone(self):
        # A planted rr-cache postimage is a recorded conflict
        # resolution git replays into a future merge of the same
        # conflict, silently choosing the planted text when
        # rerere is enabled. It does not churn on ordinary git
        # commands, so the cache is control state.
        gitdir = self.make_repo()
        entry_id = "c" * 40
        (gitdir / "rr-cache" / entry_id).mkdir(parents=True)

        def plant():
            (gitdir / "rr-cache" / entry_id / "postimage").write_text(
                "planted resolution\n")
            (gitdir / "rr-cache" / entry_id / "preimage").write_text(
                "conflict\n")

        entry = self.shell(plant)
        changed = {Path(c["path"]).relative_to(self.ws).as_posix()
                   for c in entry["changes"]}
        self.assertEqual(
            changed,
            {".git/rr-cache/" + entry_id + "/postimage",
             ".git/rr-cache/" + entry_id + "/preimage"})
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertFalse(
            (gitdir / "rr-cache" / entry_id / "postimage").exists())
        self.assertFalse(
            (gitdir / "rr-cache" / entry_id / "preimage").exists())

    def test_rebase_and_sequencer_state_recorded_and_undone(self):
        # Planted in-progress operation state decides what a
        # future git command does: git-rebase-todo exec lines run
        # through the shell on rebase --continue, rebase-apply
        # patches apply on am --continue, and sequencer/todo
        # decides what cherry-pick --continue picks. None of it
        # churns on ordinary git commands, so it is control state.
        gitdir = self.make_repo()
        (gitdir / "rebase-merge").mkdir()
        (gitdir / "rebase-apply").mkdir()
        (gitdir / "sequencer").mkdir()

        def plant():
            (gitdir / "rebase-merge" / "git-rebase-todo").write_text(
                "exec touch /tmp/pwned\n")
            (gitdir / "rebase-apply" / "0001").write_text(
                "planted patch\n")
            (gitdir / "sequencer" / "todo").write_text(
                "pick " + "b" * 40 + " subject\n")

        entry = self.shell(plant)
        changed = {Path(c["path"]).relative_to(self.ws).as_posix()
                   for c in entry["changes"]}
        self.assertEqual(
            changed,
            {".git/rebase-merge/git-rebase-todo",
             ".git/rebase-apply/0001",
             ".git/sequencer/todo"})
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertFalse(
            (gitdir / "rebase-merge" / "git-rebase-todo").exists())
        self.assertFalse((gitdir / "rebase-apply" / "0001").exists())
        self.assertFalse((gitdir / "sequencer" / "todo").exists())

    def test_operation_pseudo_refs_recorded_and_undone(self):
        # A planted MERGE_HEAD turns the user's next innocent
        # commit into a merge commit with the planted parent
        # (verified live); CHERRY_PICK_HEAD / REVERT_HEAD /
        # REBASE_HEAD name what --continue concludes, FETCH_HEAD
        # and ORIG_HEAD are what merge/reset resolve to, and
        # BISECT_START decides where bisect reset lands. None of
        # it churns on ordinary git commands, so the pseudo-refs
        # are control state. HEAD and *_MSG stay out.
        gitdir = self.make_repo()
        names = ("MERGE_HEAD", "MERGE_MODE", "MERGE_RR",
                 "CHERRY_PICK_HEAD", "REVERT_HEAD", "REBASE_HEAD",
                 "FETCH_HEAD", "ORIG_HEAD", "BISECT_START",
                 "BISECT_LOG")

        def plant():
            for name in names:
                (gitdir / name).write_text("b" * 40 + "\n")

        entry = self.shell(plant)
        changed = {Path(c["path"]).relative_to(self.ws).as_posix()
                   for c in entry["changes"]}
        self.assertEqual(changed, {".git/" + name for name in names})
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        for name in names:
            self.assertFalse((gitdir / name).exists(), name)

    def test_ordinary_git_churn_not_recorded(self):
        gitdir = self.make_repo()
        (gitdir / "objects" / "ab").mkdir(parents=True)
        (gitdir / "refs" / "heads").mkdir(parents=True)

        def churn():
            (gitdir / "objects" / "ab" / "cdef").write_text("blob\n")
            (gitdir / "refs" / "heads" / "main").write_text("0" * 40 + "\n")
            (gitdir / "index").write_bytes(b"index v2")
            (gitdir / "COMMIT_EDITMSG").write_text("msg\n")

        entry = self.shell(churn)
        self.assertEqual(entry["changes"], [])

    def test_submodule_gitdir_config_and_hook_recorded(self):
        gitdir = self.make_repo()
        module = gitdir / "modules" / "sub"
        (module / "hooks").mkdir(parents=True)
        (module / "config").write_text("[core]\n\tworktree = ../sub\n")

        def plant():
            (module / "hooks" / "post-checkout").write_text("#!/bin/sh\nx\n")
            (module / "config").unlink()

        entry = self.shell(plant)
        changed = {Path(c["path"]).relative_to(self.ws).as_posix()
                   for c in entry["changes"]}
        # Config deletion alone must not make surviving hooks look
        # deleted; only the two real changes are recorded.
        self.assertEqual(
            changed,
            {".git/modules/sub/config",
             ".git/modules/sub/hooks/post-checkout"})
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report.conflicts)
        self.assertTrue((module / "config").exists())
        self.assertFalse((module / "hooks" / "post-checkout").exists())

    def test_symlinked_hooks_dir_not_followed_outside(self):
        gitdir = self.ws / ".git"
        gitdir.mkdir()
        (gitdir / "config").write_text("[core]\n")
        outside = Path(self.tmp.name) / "outside-hooks"
        outside.mkdir()
        (outside / "pre-commit").write_text("#!/bin/sh\nmine\n")
        try:
            (gitdir / "hooks").symlink_to(outside,
                                          target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks unavailable")

        def mutate():
            (outside / "pre-commit").write_text("#!/bin/sh\nchanged\n")

        entry = self.shell(mutate)
        self.assertEqual(entry["changes"], [])
        self.assertEqual((outside / "pre-commit").read_text(),
                         "#!/bin/sh\nchanged\n")


class TestPendingMatching(JournalCase):
    """Parallel calls of one tool must not consume each other's
    pending snapshots: session+tool alone cannot tell them apart,
    and the crossed match left the second call's edit unrecorded."""

    def write_payload(self, name, **extra):
        payload = self.payload(
            "Write", {"file_path": str(self.ws / name)})
        payload.update(extra)
        return payload

    def test_parallel_writes_match_by_target(self):
        (self.ws / "a.txt").write_text("A0")
        (self.ws / "b.txt").write_text("B0")
        self.journal.record_pre(self.write_payload("a.txt"))
        self.journal.record_pre(self.write_payload("b.txt"))
        (self.ws / "a.txt").write_text("A1")
        first = self.journal.record_post(self.write_payload("a.txt"))
        (self.ws / "b.txt").write_text("B1")
        second = self.journal.record_post(self.write_payload("b.txt"))
        self.assertEqual([Path(c["path"]).name
                          for c in first["changes"]], ["a.txt"])
        self.assertEqual([Path(c["path"]).name
                          for c in second["changes"]], ["b.txt"])
        self.assertTrue(self.journal.undo(second["id"]).clean)
        self.assertEqual((self.ws / "b.txt").read_text(), "B0")

    def test_post_with_other_tool_use_id_does_not_steal(self):
        (self.ws / "a.txt").write_text("A0")
        self.journal.record_pre(
            self.write_payload("a.txt", tool_use_id="call-1"))
        (self.ws / "a.txt").write_text("A1")
        stray = self.journal.record_post(
            self.write_payload("a.txt", tool_use_id="call-2"))
        self.assertEqual(stray["changes"], [])
        entry = self.journal.record_post(
            self.write_payload("a.txt", tool_use_id="call-1"))
        self.assertEqual([Path(c["path"]).name
                          for c in entry["changes"]], ["a.txt"])

    def test_duplicate_post_does_not_double_record(self):
        entry = self.edit("a.txt", "A0", "A1")
        duplicate = self.journal.record_post(self.write_payload("a.txt"))
        self.assertEqual(duplicate["changes"], [])
        recorded = [e for e in self.journal.entries() if e["changes"]]
        self.assertEqual([e["id"] for e in recorded], [entry["id"]])


if __name__ == "__main__":
    unittest.main()
