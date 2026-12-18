"""Trust pack: journal perms, hash chain, prune, doctor, uninstall."""

import contextlib
import io
import multiprocessing
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path

from txguard import cli
from txguard.journal import Journal, hooks_config


def _append_worker(root, count):
    journal = Journal(root)
    for i in range(count):
        journal._append({
            "type": "entry", "id": f"{os.getpid()}-{i}", "ts": 0,
            "changes": [{"path": f"/ws/f{k}.py",
                         "before_hash": "x" * 64} for k in range(50)],
        })


def _prune_worker(root, rounds):
    journal = Journal(root)
    for _ in range(rounds):
        journal.prune(36500)  # keeps everything, still rewrites



class TrustPackCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.ws = base / "ws"
        self.ws.mkdir()
        self.root = base / "journal"
        self.journal = Journal(self.root)

    def record_edit(self, name="app.py", before="v1\n", after="v2\n"):
        path = self.ws / name
        path.write_text(before, encoding="utf-8")
        payload = {"cwd": str(self.ws), "session_id": "s1",
                   "tool_name": "Write",
                   "tool_input": {"file_path": str(path)}}
        self.journal.record_pre(payload)
        path.write_text(after, encoding="utf-8")
        return self.journal.record_post(payload)


@unittest.skipUnless(os.name == "posix", "POSIX modes only")
class TestPerms(TrustPackCase):
    def test_created_tree_is_owner_only(self):
        self.record_edit()
        for directory in (self.root, self.root / "blobs",
                          self.root / "pending"):
            mode = stat.S_IMODE(directory.stat().st_mode)
            self.assertEqual(mode, 0o700, directory)
        self.assertEqual(
            stat.S_IMODE(self.journal.log_path.stat().st_mode), 0o600)
        for blob in (self.root / "blobs").iterdir():
            self.assertEqual(stat.S_IMODE(blob.stat().st_mode), 0o600)

    def test_existing_tree_repaired_on_open(self):
        self.record_edit()
        self.root.chmod(0o755)
        self.journal.log_path.chmod(0o644)
        fresh = Journal(self.root)
        fresh.record_pre({"cwd": str(self.ws), "tool_name": "Bash",
                          "tool_input": {"command": "ls"}})
        self.assertEqual(stat.S_IMODE(self.root.stat().st_mode), 0o700)
        self.assertEqual(
            stat.S_IMODE(self.journal.log_path.stat().st_mode), 0o600)


class TestHashChain(TrustPackCase):
    def test_chain_verifies_and_tamper_names_line(self):
        self.record_edit("a.py")
        self.record_edit("b.py")
        result = self.journal.verify_chain()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["chained"], 2)
        lines = self.journal.log_path.read_text(
            encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["tool"] = "Edited"
        lines[0] = json.dumps(record, sort_keys=True)
        self.journal.log_path.write_text("\n".join(lines) + "\n",
                                         encoding="utf-8")
        result = self.journal.verify_chain()
        self.assertFalse(result["ok"])
        self.assertEqual(result["broken_line"], 2)

    def test_deleted_line_breaks_chain(self):
        self.record_edit("a.py")
        self.record_edit("b.py")
        self.record_edit("c.py")
        lines = self.journal.log_path.read_text(
            encoding="utf-8").splitlines()
        del lines[1]
        self.journal.log_path.write_text("\n".join(lines) + "\n",
                                         encoding="utf-8")
        result = self.journal.verify_chain()
        self.assertFalse(result["ok"])
        self.assertEqual(result["broken_line"], 2)

    def test_corrupt_line_is_a_finding_not_silence(self):
        self.record_edit()
        with self.journal.log_path.open("a", encoding="utf-8") as fh:
            fh.write("{not json\n")
        result = self.journal.verify_chain()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "corrupt JSON line")

    def test_legacy_journal_logs_undoes_and_chains_on(self):
        entry = self.record_edit()
        # Strip prev to simulate a pre-0.7.0 journal.
        lines = []
        for line in self.journal.log_path.read_text(
                encoding="utf-8").splitlines():
            record = json.loads(line)
            record.pop("prev", None)
            lines.append(json.dumps(record, sort_keys=True))
        self.journal.log_path.write_text("\n".join(lines) + "\n",
                                         encoding="utf-8")
        result = self.journal.verify_chain()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["legacy"], 1)
        report = self.journal.undo(entry["id"])
        self.assertTrue(report.clean, report)
        self.assertEqual((self.ws / "app.py").read_text(
            encoding="utf-8"), "v1\n")
        result = self.journal.verify_chain()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["chained"], 1)  # the undo record

    def _tamper_first_entry_to_victim(self):
        """Point entry 1 at an unrelated file; breaks the chain."""
        import hashlib
        entry = self.record_edit("a.py")
        self.record_edit("b.py")
        victim = Path(self.tmp.name) / "victim.txt"
        victim.write_text("important\n", encoding="utf-8")
        lines = self.journal.log_path.read_text(
            encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        change = record["changes"][0]
        for key in list(change):
            if key.startswith("after_") and key not in (
                    "after_absent", "after_hash"):
                change.pop(key)
        change.update(
            path=str(victim), before_absent=True, before_hash=None,
            before_blob=None, before_mode=None, before_symlink=None,
            before_dir=False, before_special=None,
            before_link_id=None, before_mtime_ns=None,
            before_xattrs_digest=None,
            before_target_mtime_ns=None, after_absent=False,
            after_hash=hashlib.sha256(
                b"important\n").hexdigest())
        lines[0] = json.dumps(record, sort_keys=True)
        self.journal.log_path.write_text("\n".join(lines) + "\n",
                                         encoding="utf-8")
        self.assertFalse(self.journal.verify_chain()["ok"])
        return entry, victim

    def test_undo_refuses_broken_chain_even_forced(self):
        entry, victim = self._tamper_first_entry_to_victim()
        for force in (False, True):
            with self.assertRaisesRegex(
                    ValueError, "hash chain broken at line 2"):
                self.journal.undo(entry["id"], force=force)
        self.assertTrue(victim.exists())
        self.assertEqual(
            (self.ws / "a.py").read_text(encoding="utf-8"), "v2\n")

    def test_prune_refuses_broken_chain_instead_of_rechaining(self):
        self._tamper_first_entry_to_victim()
        before = self.journal.log_path.read_bytes()
        with self.assertRaisesRegex(
                ValueError, "hash chain broken at line 2"):
            self.journal.prune(36500)
        self.assertEqual(self.journal.log_path.read_bytes(), before)
        self.assertFalse(self.journal.verify_chain()["ok"])

    def test_cli_undo_and_prune_exit_2_on_broken_chain(self):
        entry, victim = self._tamper_first_entry_to_victim()
        for args in (["undo", entry["id"]], ["undo", "--force"],
                     ["prune", "--older-than-days", "30"]):
            err = io.StringIO()
            old = os.environ.get("TXGUARD_HOME")
            os.environ["TXGUARD_HOME"] = str(self.root)
            try:
                with contextlib.redirect_stderr(err):
                    code = cli.main(args)
            finally:
                if old is None:
                    os.environ.pop("TXGUARD_HOME", None)
                else:
                    os.environ["TXGUARD_HOME"] = old
            self.assertEqual(code, 2, args)
            self.assertIn("hash chain broken at line 2",
                          err.getvalue())
        self.assertTrue(victim.exists())



class TestConcurrentWriters(TrustPackCase):
    """Parallel tool calls mean parallel hook processes appending."""

    def run_workers(self, specs):
        ctx = multiprocessing.get_context(
            "fork" if "fork" in multiprocessing.get_all_start_methods()
            else None)
        procs = [ctx.Process(target=fn, args=args) for fn, args in specs]
        for proc in procs:
            proc.start()
        for proc in procs:
            proc.join(120)
            self.assertEqual(proc.exitcode, 0)

    def test_parallel_appends_do_not_fork_the_chain(self):
        # Before the journal lock, 8 writers chained records to the
        # same last line and verify_chain reported tampering.
        self.run_workers(
            [(_append_worker, (str(self.root), 25))] * 8)
        result = self.journal.verify_chain()
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["chained"], 200)
        self.assertEqual(len(self.journal.records()), 200)

    def test_prune_rewrite_does_not_drop_concurrent_appends(self):
        self.run_workers(
            [(_append_worker, (str(self.root), 25))] * 4
            + [(_prune_worker, (str(self.root), 10))])
        result = self.journal.verify_chain()
        self.assertTrue(result["ok"], result)
        self.assertEqual(len(self.journal.records()), 100)

class TestPrune(TrustPackCase):
    def age_entries(self, days):
        lines = []
        for line in self.journal.log_path.read_text(
                encoding="utf-8").splitlines():
            record = json.loads(line)
            record["ts"] = time.time() - days * 86400
            lines.append(json.dumps(record, sort_keys=True))
        self.journal.log_path.write_text("\n".join(lines) + "\n",
                                         encoding="utf-8")

    def test_prune_drops_old_keeps_referenced_and_pending(self):
        self.record_edit("old.py", before="old\n", after="old2\n")
        self.age_entries(40)
        self.record_edit("new.py", before="new\n", after="new2\n")
        # A pending snapshot whose blob must survive pruning.
        pending_path = self.ws / "pending.py"
        pending_path.write_text("keep me\n", encoding="utf-8")
        self.journal.record_pre(
            {"cwd": str(self.ws), "tool_name": "Write",
             "tool_input": {"file_path": str(pending_path)}})
        blobs_before = {p.name for p in (self.root / "blobs").iterdir()}
        dry = self.journal.prune(30, dry_run=True)
        self.assertEqual(dry["entries_dropped"], 1)
        self.assertEqual(
            {p.name for p in (self.root / "blobs").iterdir()},
            blobs_before)
        report = self.journal.prune(30)
        self.assertEqual(report["entries_dropped"], 1)
        self.assertEqual(report["entries_kept"], 1)
        self.assertEqual(report["pending_kept"], 1)
        self.assertEqual(report["blobs_dropped"], 1)  # old.py before
        self.assertTrue(self.journal.verify_chain()["ok"])
        entries = self.journal.entries()
        self.assertEqual(len(entries), 1)
        undo = self.journal.undo(entries[0]["id"])
        self.assertTrue(undo.clean, undo)


class TestDoctorUninstall(TrustPackCase):
    def run_cli(self, argv):
        old = os.environ.get("TXGUARD_HOME")
        os.environ["TXGUARD_HOME"] = str(self.root)
        try:
            return cli.main(argv)
        finally:
            if old is None:
                os.environ.pop("TXGUARD_HOME", None)
            else:
                os.environ["TXGUARD_HOME"] = old

    def run_cli_json(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.run_cli(argv)
        return code, out.getvalue()

    def test_doctor_healthy_then_tampered(self):
        self.record_edit()
        self.assertEqual(self.run_cli(["doctor"]), 0)
        lines = self.journal.log_path.read_text(
            encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["tool"] = "Edited"
        lines[0] = json.dumps(record, sort_keys=True)
        # A second record makes the edit break the chain.
        self.record_edit("b.py")
        lines2 = self.journal.log_path.read_text(
            encoding="utf-8").splitlines()
        lines2[0] = lines[0]
        self.journal.log_path.write_text("\n".join(lines2) + "\n",
                                         encoding="utf-8")
        self.assertEqual(self.run_cli(["doctor"]), 2)

    @unittest.skipUnless(os.name == "posix", "POSIX modes only")
    def test_doctor_flags_loose_perms(self):
        self.record_edit()
        self.root.chmod(0o755)
        self.assertEqual(self.run_cli(["doctor"]), 2)

    def test_doctor_checks_settings_hooks(self):
        self.record_edit()
        settings = self.ws / "settings.json"
        settings.write_text(json.dumps({"hooks": {}}),
                            encoding="utf-8")
        self.assertEqual(
            self.run_cli(["doctor", "--settings", str(settings)]), 2)
        settings.write_text(json.dumps(hooks_config()),
                            encoding="utf-8")
        self.assertEqual(
            self.run_cli(["doctor", "--settings", str(settings)]), 0)

    def test_doctor_json_healthy(self):
        self.record_edit()
        code, out = self.run_cli_json(["doctor", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertTrue(report["healthy"])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["entries"], 1)
        by_name = {c["name"]: c for c in report["checks"]}
        for name in ("journal_location", "journal_exists",
                     "pending_age", "hash_chain"):
            self.assertEqual(by_name[name]["status"], "pass", name)
        if os.name == "posix":
            self.assertEqual(
                by_name["root_permissions"]["status"], "pass")
            self.assertEqual(
                by_name["log_permissions"]["status"], "pass")
        self.assertEqual(by_name["hook_wiring"]["status"], "skip")
        self.assertIsNone(by_name["hash_chain"]["broken_line"])

    def test_doctor_json_tampered_names_broken_line(self):
        self.record_edit()
        self.record_edit("b.py")
        lines = self.journal.log_path.read_text(
            encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["tool"] = "Edited"
        lines[0] = json.dumps(record, sort_keys=True)
        self.journal.log_path.write_text("\n".join(lines) + "\n",
                                         encoding="utf-8")
        code, out = self.run_cli_json(["doctor", "--json"])
        self.assertEqual(code, 2)
        report = json.loads(out)
        self.assertFalse(report["healthy"])
        chain = next(c for c in report["checks"]
                      if c["name"] == "hash_chain")
        self.assertEqual(chain["status"], "fail")
        self.assertEqual(chain["broken_line"], 2)
        self.assertIn("broken at line 2", report["findings"][0])

    def test_doctor_json_no_journal_yet_is_healthy(self):
        code, out = self.run_cli_json(["doctor", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertTrue(report["healthy"])
        by_name = {c["name"]: c for c in report["checks"]}
        self.assertEqual(by_name["hash_chain"]["status"], "skip")

    def test_doctor_json_bad_argument_emits_no_json(self):
        self.record_edit()
        code, out = self.run_cli_json(["doctor", "--json", "--nope"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        code, out = self.run_cli_json(["doctor", "--settings"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_uninstall_settings_backup_journal_kept(self):
        self.record_edit()
        settings = self.ws / "settings.json"
        data = hooks_config()
        data["hooks"]["PreToolUse"].append(
            {"matcher": "Read",
             "hooks": [{"type": "command", "command": "other-tool"}]})
        data["model"] = "keep-me"
        settings.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(
            self.run_cli(["uninstall", "--settings", str(settings)]),
            0)
        after = json.loads(settings.read_text(encoding="utf-8"))
        self.assertEqual(after["model"], "keep-me")
        commands = [h["command"]
                    for groups in after["hooks"].values()
                    for group in groups for h in group["hooks"]]
        self.assertEqual(commands, ["other-tool"])
        self.assertTrue(
            (self.ws / "settings.json.txguard-backup").exists())
        self.assertTrue(self.root.exists())  # kept by default
        self.assertEqual(self.run_cli(["uninstall", "--purge-journal"]),
                         0)
        self.assertFalse(self.root.exists())

    def test_purge_refuses_root_with_unrelated_files(self):
        # A TXGUARD_HOME typo aimed at a real directory that merely
        # contains journal-looking names must not rmtree the rest.
        self.root.mkdir(parents=True)
        (self.root / "journal.jsonl").write_text("{}\n",
                                                 encoding="utf-8")
        (self.root / "blobs").mkdir()
        keep = self.root / "keep.txt"
        keep.write_text("mine\n", encoding="utf-8")
        self.assertEqual(self.run_cli(["uninstall", "--purge-journal"]),
                         2)
        self.assertEqual(keep.read_text(encoding="utf-8"), "mine\n")
        # Even a real journal refuses once a stranger file is in it.
        keep.unlink()
        self.record_edit()
        stray = self.root / "notes.md"
        stray.write_text("mine\n", encoding="utf-8")
        self.assertEqual(self.run_cli(["uninstall", "--purge-journal"]),
                         2)
        self.assertTrue(stray.exists())
        stray.unlink()
        self.assertEqual(self.run_cli(["uninstall", "--purge-journal"]),
                         0)
        self.assertFalse(self.root.exists())

    def test_purge_refuses_lookalike_without_journal_structure(self):
        self.root.mkdir(parents=True)
        (self.root / "blobs").mkdir()  # alone, this proves nothing
        self.assertEqual(self.run_cli(["uninstall", "--purge-journal"]),
                         2)
        self.assertTrue((self.root / "blobs").exists())

    def test_prune_cli_dry_run(self):
        self.record_edit()
        self.assertEqual(
            self.run_cli(["prune", "--older-than-days", "30",
                          "--dry-run"]), 0)
        self.assertEqual(len(self.journal.entries()), 1)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(os.name == "posix", "symlink creation needs POSIX")
class TestJournalTreeLinks(TrustPackCase):
    """A symlink planted inside the journal tree is never followed.

    txguard creates journal.jsonl, blobs/, pending/, and the lock
    file itself, so a link in any of those slots is planted state.
    Following blobs/ into a victim directory chmodded it 0700,
    repaired every file inside to 0600, and wrote plaintext
    before-images there; a journal.jsonl link appended journal
    lines into the target file.
    """

    def payload(self):
        return {"cwd": str(self.ws), "session_id": "s1",
                "tool_name": "Write",
                "tool_input": {"file_path": str(self.ws / "app.py")}}

    def test_blobs_symlink_refused_victim_untouched(self):
        victim = Path(self.tmp.name) / "victim"
        victim.mkdir()
        shared = victim / "shared.txt"
        shared.write_text("shared\n", encoding="utf-8")
        victim.chmod(0o755)
        shared.chmod(0o644)
        self.root.mkdir(parents=True)
        (self.root / "blobs").symlink_to(victim,
                                         target_is_directory=True)
        (self.ws / "app.py").write_text("v1\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.journal.record_pre(self.payload())
        self.assertEqual(stat.S_IMODE(victim.stat().st_mode), 0o755)
        self.assertEqual(stat.S_IMODE(shared.stat().st_mode), 0o644)
        self.assertEqual([p.name for p in victim.iterdir()],
                         ["shared.txt"])

    def test_log_symlink_refused_target_untouched(self):
        target = Path(self.tmp.name) / "notes.txt"
        target.write_text("important\n", encoding="utf-8")
        target.chmod(0o644)
        self.root.mkdir(parents=True)
        (self.root / "journal.jsonl").symlink_to(target)
        (self.ws / "app.py").write_text("v1\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.journal.record_pre(self.payload())
        with self.assertRaises(ValueError):
            self.journal.undo("last")
        self.assertEqual(target.read_text(encoding="utf-8"),
                         "important\n")
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o644)
        self.assertEqual(self.journal.tree_links(), ["journal.jsonl"])
        stats = self.journal.stats()
        self.assertEqual(stats["tree_links"], ["journal.jsonl"])
        self.assertFalse(stats["chain"]["ok"])
        old = os.environ.get("TXGUARD_HOME")
        os.environ["TXGUARD_HOME"] = str(self.root)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["doctor"]), 2)
        finally:
            if old is None:
                os.environ.pop("TXGUARD_HOME", None)
            else:
                os.environ["TXGUARD_HOME"] = old

    def test_symlinked_blob_and_blob_path_refused_at_undo(self):
        entry = self.record_edit()
        change = entry["changes"][0]
        blob = self.root / "blobs" / change["before_blob"]
        outside = Path(self.tmp.name) / "outside.txt"
        outside.write_text("v1\n", encoding="utf-8")
        blob.unlink()
        blob.symlink_to(outside)
        report = self.journal.undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertIn("invalid blob reference", report.conflicts[0])
        self.assertEqual((self.ws / "app.py").read_text(
            encoding="utf-8"), "v2\n")
        # A path-shaped blob reference in a forged last record is
        # refused the same way, never read from outside the journal.
        blob.unlink()
        blob.write_text("v1\n", encoding="utf-8")
        lines = self.journal.log_path.read_text(
            encoding="utf-8").splitlines()
        record = json.loads(lines[-1])
        record["changes"][0]["before_blob"] = "../outside.txt"
        record["changes"][0]["before_hash"] = change["before_hash"]
        lines[-1] = json.dumps(record, sort_keys=True)
        self.journal.log_path.write_text("\n".join(lines) + "\n",
                                         encoding="utf-8")
        report = Journal(self.root).undo(entry["id"])
        self.assertFalse(report.clean)
        self.assertIn("invalid blob reference", report.conflicts[0])


class TestTrustInventory(unittest.TestCase):
    """docs/TRUST.md inventory is enforced, not aspirational.

    A new subprocess site, network import, dynamic import, or env read
    fails here until TRUST.md names it.
    """

    PKG = Path(__file__).resolve().parent.parent / "txguard"
    TRUST = Path(__file__).resolve().parent.parent / "docs" / "TRUST.md"

    def trees(self):
        import ast
        for path in sorted(self.PKG.glob("*.py")):
            yield path.name, ast.parse(path.read_text(encoding="utf-8"))

    def test_subprocess_sites_match_trust_doc(self):
        import ast
        sites = set()
        for name, tree in self.trees():
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "subprocess"):
                    sites.add((name, node.func.attr))
        self.assertEqual(sites, {
            ("core.py", "run"),          # built-in shell tool
            ("git_journal.py", "run"),   # git plumbing
            ("git_journal.py", "Popen"),  # git cat-file streaming
            ("mcp_proxy.py", "Popen"),   # downstream MCP server
        })
        trust = self.TRUST.read_text(encoding="utf-8")
        for name, _ in sites:
            self.assertIn(name, trust)

    def test_no_network_imports_or_stray_dynamic_imports(self):
        import ast
        banned = {"socket", "urllib.request", "http.client", "ftplib",
                  "smtplib", "requests", "httpx", "aiohttp"}
        for name, tree in self.trees():
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotIn(alias.name, banned, name)
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotIn(node.module, banned, name)
                elif (isinstance(node, ast.Call)
                      and isinstance(node.func, ast.Name)
                      and node.func.id == "__import__"):
                    # Only the user-configured Postgres driver.
                    self.assertEqual(name, "postgres_adapter.py")

    def test_env_reads_are_named(self):
        import ast
        reads = set()
        for name, tree in self.trees():
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call)
                        and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "get"
                        and isinstance(node.func.value, ast.Attribute)
                        and node.func.value.attr == "environ"
                        and node.args
                        and isinstance(node.args[0], ast.Constant)):
                    reads.add((name, node.args[0].value))
        self.assertEqual(reads, {
            ("journal.py", "TXGUARD_HOME"),
            ("mcp_proxy.py", "TXGUARD_HOME"),
        })
