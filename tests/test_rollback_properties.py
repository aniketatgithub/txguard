"""Rollback property tests: seeded random workloads, exact invariants.

Stdlib only, deterministic seeds (a failure reproduces from its seed).
The properties that matter for a flight recorder:

1. Undoing a random sequence of agent edits in reverse order restores
   the byte-identical tree before each step, and the initial tree at
   the end. Covers target-mode and manifest-mode (shell) entries,
   creates, modifies, deletes, binary and empty files, nested paths.
2. A concurrent human edit after the agent's edit is always a
   conflict, never a clobber: the human bytes survive undo, the other
   paths still restore, and the entry is not marked undone.
3. SQLite rollback after random inserts/deletes is hash-identical
   with the exact initial rows back.
"""

import random
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from txguard import Guard, Journal, SQLiteAdapter, register_builtins

PATHS = [
    "app.py",
    "sub/util.py",
    "sub/deep/config.txt",
    "data.bin",
    "empty.txt",
    "sp ace.py",
    "notes.md",
]


def tree_state(ws: Path) -> dict:
    return {
        p.relative_to(ws).as_posix(): p.read_bytes()
        for p in sorted(ws.rglob("*"))
        if p.is_file()
    }


def random_bytes(rng: random.Random) -> bytes:
    kind = rng.randrange(4)
    if kind == 0:
        return b""
    if kind == 1:
        return rng.randbytes(rng.randrange(1, 64))
    if kind == 2:
        return rng.randbytes(rng.randrange(64, 2048))
    return ("line %d\n" % rng.randrange(10**6)).encode() * rng.randrange(1, 20)


def mutate(rng: random.Random, ws: Path, rel: str) -> None:
    path = ws / rel
    if path.exists() and rng.random() < 0.3:
        path.unlink()
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(random_bytes(rng))


class JournalPropertyCase(unittest.TestCase):
    def make(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        ws = base / "workspace"
        ws.mkdir()
        return ws, Journal(base / "journal-home")

    def payload(self, ws, tool, tool_input):
        return {"cwd": str(ws), "session_id": "prop",
                "tool_name": tool, "tool_input": tool_input}


class TestUndoRestoresExactTree(JournalPropertyCase):
    def test_random_sequences_undo_in_reverse(self):
        for seed in range(60):
            with self.subTest(seed=seed):
                rng = random.Random(seed)
                ws, journal = self.make()
                for rel in rng.sample(PATHS, rng.randrange(1, len(PATHS))):
                    path = ws / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(random_bytes(rng))
                initial = tree_state(ws)

                snapshots, entries = [], []
                for _ in range(12):
                    snapshots.append(tree_state(ws))
                    chosen = rng.sample(PATHS, rng.randrange(1, 4))
                    if rng.random() < 0.5:
                        payload = self.payload(ws, "Write", {"edits": [
                            {"file_path": str(ws / rel)} for rel in chosen]})
                    else:
                        payload = self.payload(
                            ws, "Bash", {"command": "agent shell step"})
                    journal.record_pre(payload)
                    for rel in chosen:
                        mutate(rng, ws, rel)
                    entries.append(journal.record_post(payload))

                for entry, before in zip(reversed(entries),
                                         reversed(snapshots)):
                    report = journal.undo(entry["id"])
                    self.assertTrue(
                        report.clean,
                        f"seed {seed} entry {entry['id']}: "
                        f"{report.conflicts}")
                    self.assertEqual(tree_state(ws), before,
                                     f"seed {seed} entry {entry['id']}")
                self.assertEqual(tree_state(ws), initial)
                self.assertTrue(journal.verify_chain()["ok"])


class TestHumanEditNeverClobbered(JournalPropertyCase):
    def test_concurrent_human_change_always_conflicts(self):
        for seed in range(100):
            with self.subTest(seed=seed):
                rng = random.Random(10_000 + seed)
                ws, journal = self.make()
                chosen = rng.sample(PATHS, 3)
                initial = {}
                for rel in chosen:
                    data = random_bytes(rng) or b"seed\n"
                    path = ws / rel
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(data)
                    initial[rel] = data

                payload = self.payload(ws, "Write", {"edits": [
                    {"file_path": str(ws / rel)} for rel in chosen]})
                journal.record_pre(payload)
                for rel in chosen:
                    (ws / rel).write_bytes(b"agent " + random_bytes(rng))
                entry = journal.record_post(payload)
                self.assertEqual(len(entry["changes"]), 3)

                human_rel = rng.choice(chosen)
                human_path = ws / human_rel
                variant = seed % 3
                if variant == 0:
                    human_bytes = b"human work " + random_bytes(rng)
                    human_path.write_bytes(human_bytes)
                elif variant == 1:
                    human_bytes = None
                    human_path.unlink()
                else:
                    human_bytes = b""
                    human_path.write_bytes(human_bytes)

                report = journal.undo(entry["id"])
                self.assertFalse(report.clean, f"seed {seed}")
                self.assertEqual(len(report.conflicts), 1)
                self.assertIn(str(human_path), report.conflicts[0])
                if human_bytes is None:
                    self.assertFalse(human_path.exists())
                else:
                    self.assertEqual(human_path.read_bytes(), human_bytes)
                for rel in chosen:
                    if rel != human_rel:
                        self.assertEqual((ws / rel).read_bytes(),
                                         initial[rel])
                stored = [e for e in journal.entries()
                          if e["id"] == entry["id"]][0]
                self.assertFalse(stored["undone"])

                forced = journal.undo(entry["id"], force=True)
                self.assertTrue(forced.clean, f"seed {seed}: {forced}")
                self.assertEqual(tree_state(ws), initial)


class TestSqliteRollbackProperty(unittest.TestCase):
    def test_random_insert_delete_rollback_hash_identical(self):
        for seed in range(30):
            with self.subTest(seed=seed):
                rng = random.Random(20_000 + seed)
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    db_path = base / "app.db"
                    initial = [(i, f"name-{i}", rng.choice([None, 1.5, 9.25]))
                               for i in range(1, rng.randrange(2, 12))]
                    conn = sqlite3.connect(db_path)
                    conn.execute(
                        "CREATE TABLE users (id INTEGER PRIMARY KEY, "
                        "name TEXT, score REAL)")
                    conn.executemany("INSERT INTO users VALUES (?, ?, ?)",
                                     initial)
                    conn.commit()
                    conn.close()

                    db = SQLiteAdapter(db_path)
                    guard = Guard(base / "ws", db=db)
                    register_builtins(guard)
                    next_id = 1000
                    live_ids = [row[0] for row in initial]
                    with guard.transaction() as tx:
                        for _ in range(rng.randrange(1, 15)):
                            if live_ids and rng.random() < 0.4:
                                victim = rng.choice(live_ids)
                                live_ids.remove(victim)
                                tx.call("db_delete_rows", table="users",
                                        where_key="id", where_value=victim)
                            else:
                                next_id += 1
                                tx.call("db_insert", table="users", row={
                                    "id": next_id,
                                    "name": f"agent-{next_id}",
                                    "score": rng.choice([None, 0.0, 3.5])})
                    report = tx.rollback()
                    db.close()
                    self.assertTrue(report.clean,
                                    f"seed {seed}: {report.conflicts}")
                    self.assertTrue(report.hash_match, f"seed {seed}")
                    conn = sqlite3.connect(db_path)
                    rows = conn.execute(
                        "SELECT id, name, score FROM users ORDER BY id"
                    ).fetchall()
                    conn.close()
                    self.assertEqual(rows, sorted(initial))


if __name__ == "__main__":
    unittest.main()
