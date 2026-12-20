"""SQLiteAdapter: real file, real schema, same firewall + rollback."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

from txguard import Blocked, Guard, Policy, SQLiteAdapter, register_builtins


class SQLiteAdapterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.db_path = Path(self.tmp.name) / "app.db"
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, score REAL)"
        )
        conn.executemany(
            "INSERT INTO users VALUES (?, ?, ?)",
            [(1, "ada", 9.5), (2, "grace", None), (3, "linus", 7.0)],
        )
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
        conn.execute("INSERT INTO notes VALUES (1, 'keep me')")
        conn.commit()
        conn.close()
        self.db = SQLiteAdapter(self.db_path)
        self.guard = Guard(self.root, db=self.db)
        register_builtins(self.guard)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def raw(self, sql, params=()):
        conn = sqlite3.connect(self.db_path)
        try:
            return conn.execute(sql, params).fetchall()
        finally:
            conn.close()

    def test_insert_delete_drop_rollback_hash_identical(self):
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="users", row={"id": 4, "name": "mallory", "score": 0.0})
            tx.call("db_delete_rows", table="users", where_key="id", where_value=1)
            tx.call("db_drop_table", table="notes")
            self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(3,)])
            self.assertEqual(
                self.raw("SELECT name FROM sqlite_master WHERE name='notes'"), []
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertTrue(report.clean)
        self.assertEqual(
            self.raw("SELECT id, name, score FROM users ORDER BY id"),
            [(1, "ada", 9.5), (2, "grace", None), (3, "linus", 7.0)],
        )
        # Dropped table recreated from its exact schema, rows restored.
        self.assertEqual(
            self.raw("SELECT sql FROM sqlite_master WHERE name='notes'"),
            [("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)",)],
        )
        self.assertEqual(self.raw("SELECT * FROM notes"), [(1, "keep me")])

    def test_concurrent_human_row_preserved_agent_row_undone(self):
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="users", row={"id": 4, "name": "agent", "score": 1.0})
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO users VALUES (5, 'human', 2.0)")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any("users" in c for c in report.conflicts))
        self.assertEqual(
            self.raw("SELECT id, name FROM users ORDER BY id"),
            [(1, "ada"), (2, "grace"), (3, "linus"), (5, "human")],
        )

    def test_concurrent_edit_of_agent_row_wins(self):
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="users", row={"id": 4, "name": "agent", "score": 1.0})
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE users SET name='human edit' WHERE id=4")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertTrue(any("id=4" in c for c in report.conflicts))
        self.assertEqual(
            self.raw("SELECT name FROM users WHERE id=4"), [("human edit",)]
        )

    def test_insert_into_new_table_then_rollback_drops_it(self):
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="scratch", row={"id": 1, "v": "x"})
            self.assertEqual(self.raw("SELECT * FROM scratch"), [(1, "x")])
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw("SELECT name FROM sqlite_master WHERE name='scratch'"), []
        )

    def test_identifier_injection_rejected_values_parameterized(self):
        with self.assertRaises(ValueError):
            self.guard.call(
                "db_insert", table="users; DROP TABLE users", row={"id": 9}
            )
        with self.assertRaises(ValueError):
            self.db.delete_rows("users", "id=1; DROP TABLE users", 1)
        # A hostile value is stored literally, never executed.
        self.guard.call(
            "db_insert",
            table="users",
            row={"id": 9, "name": "x'); DROP TABLE users;--", "score": 0.0},
        )
        self.assertEqual(
            self.raw("SELECT name FROM users WHERE id=9"),
            [("x'); DROP TABLE users;--",)],
        )
        self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(4,)])

    def test_unknown_column_rejected_not_silently_dropped(self):
        with self.assertRaises(ValueError):
            self.guard.call(
                "db_insert", table="users", row={"id": 9, "is_admin": 1}
            )

    def test_freeze_and_blast_radius_apply_unchanged(self):
        frozen = Guard(self.root, db=self.db, policy=Policy(freeze=True))
        register_builtins(frozen)
        with self.assertRaises(Blocked) as ctx:
            frozen.call("db_drop_table", table="users")
        self.assertIn("code_freeze", ctx.exception.rules)

        capped = Guard(self.root, db=self.db, policy=Policy(max_delete_rows=2))
        register_builtins(capped)
        with self.assertRaises(Blocked) as ctx:
            capped.call("db_delete_rows", table="users")
        self.assertIn("blast_radius", ctx.exception.rules)
        self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(3,)])

    def test_db_file_inside_workspace_excluded_from_hash(self):
        inside = self.root / "app.db"
        db = SQLiteAdapter(inside)
        guard = Guard(self.root, db=db)
        register_builtins(guard)
        with guard.transaction() as tx:
            tx.call("db_insert", table="t", row={"id": 1, "v": "a"})
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        db.close()

    def test_types_round_trip(self):
        rows = self.db.get_table("users")
        self.assertEqual(rows[0], {"id": 1, "name": "ada", "score": 9.5})
        self.assertIsNone(rows[1]["score"])
        self.assertIsInstance(rows[0]["id"], int)
        self.assertIsInstance(rows[0]["score"], float)

    def test_human_drops_touched_table_rollback_preserves_drop(self):
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="notes", row={"id": 2, "body": "agent"})
        conn = sqlite3.connect(self.db_path)
        conn.execute("DROP TABLE notes")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any("dropped concurrently" in c for c in report.conflicts))
        self.assertEqual(
            self.raw("SELECT name FROM sqlite_master WHERE name='notes'"), []
        )
        # force=True is the explicit human override: exact schema + rows.
        with self.guard.transaction() as tx2:
            tx2.call("db_drop_table", table="users")
        report2 = tx2.rollback(force=True)
        self.assertEqual(
            self.raw("SELECT COUNT(*) FROM users"), [(3,)]
        )

    def test_drop_rollback_restores_indexes_and_triggers(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "CREATE UNIQUE INDEX idx_users_name ON users(name)"
        )
        conn.execute("CREATE TABLE audit_log (msg TEXT)")
        conn.execute(
            "CREATE TRIGGER trg_users AFTER INSERT ON users "
            "BEGIN INSERT INTO audit_log VALUES (NEW.name); END"
        )
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="users")
            self.assertEqual(
                self.raw(
                    "SELECT name FROM sqlite_master "
                    "WHERE name IN ('idx_users_name', 'trg_users')"
                ),
                [],
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            sorted(
                self.raw(
                    "SELECT type, name FROM sqlite_master "
                    "WHERE name IN ('idx_users_name', 'trg_users')"
                )
            ),
            [("index", "idx_users_name"), ("trigger", "trg_users")],
        )
        self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(3,)])
        # The restored trigger must not have fired on the restore itself.
        self.assertEqual(self.raw("SELECT COUNT(*) FROM audit_log"), [(0,)])
        # The restored unique index enforces again.
        conn = sqlite3.connect(self.db_path)
        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO users VALUES (9, 'ada', 1.0)")
        conn.close()

    def test_human_dropped_index_is_hash_mismatch_not_silent(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE INDEX idx_users_name ON users(name)")
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "mallory", "score": 0.0},
            )
        conn = sqlite3.connect(self.db_path)
        conn.execute("DROP INDEX idx_users_name")
        conn.commit()
        conn.close()
        report = tx.rollback()
        # Rows are undone, the human's index drop is not silently
        # reversed, and the state no longer claims hash-identical.
        self.assertFalse(report.hash_match)
        self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(3,)])
        self.assertEqual(
            self.raw(
                "SELECT name FROM sqlite_master WHERE name='idx_users_name'"
            ),
            [],
        )

    def test_human_dropped_view_is_hash_mismatch_not_silent(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE VIEW user_names AS SELECT id, name FROM users")
        conn.execute(
            "CREATE TRIGGER user_names_insert INSTEAD OF INSERT "
            "ON user_names BEGIN "
            "INSERT INTO users (id, name) VALUES (NEW.id, NEW.name); END"
        )
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "mallory", "score": 0.0},
            )
        conn = sqlite3.connect(self.db_path)
        conn.execute("DROP VIEW user_names")
        conn.commit()
        conn.close()
        report = tx.rollback()
        # Rows are undone, the human's view drop (and its INSTEAD OF
        # trigger) is not silently reversed, and the state no longer
        # claims hash-identical.
        self.assertFalse(report.hash_match)
        self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(3,)])
        self.assertEqual(
            self.raw(
                "SELECT name FROM sqlite_master WHERE name='user_names'"
            ),
            [],
        )

    def test_human_migration_bump_is_hash_mismatch_not_silent(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA user_version=3")
        conn.execute("PRAGMA application_id=1234")
        conn.commit()
        conn.close()
        # Unchanged header: an exact undo still reports hash-identical.
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "mallory", "score": 0.0},
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "mallory", "score": 0.0},
            )
        # A human runs a migration outside the adapter: user_version
        # is where migration tools record the schema version, and it
        # is not a table, so table hashing alone missed the bump.
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA user_version=4")
        conn.execute("PRAGMA application_id=9999")
        conn.commit()
        conn.close()
        report = tx.rollback()
        # Rows are undone, the migration bump is not silently
        # reversed, and the state no longer claims hash-identical.
        self.assertFalse(report.hash_match)
        self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(3,)])
        self.assertEqual(self.raw("PRAGMA user_version"), [(4,)])
        self.assertEqual(self.raw("PRAGMA application_id"), [(9999,)])

    def test_storage_settings_are_hash_mismatch_not_silent(self):
        # Unchanged storage settings: an exact undo still reports
        # hash-identical.
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "mallory", "score": 0.0},
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        # Encoding is hashed state too; it cannot be changed on an
        # existing database, so check the field is captured for
        # both encodings a database can be created with.
        self.assertIn('"encoding"', self.db.canonical())
        self.assertIn('"UTF-8"', self.db.canonical())
        u16_path = Path(self.tmp.name) / "u16.db"
        conn = sqlite3.connect(u16_path)
        conn.execute("PRAGMA encoding='UTF-16le'")
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY)")
        conn.commit()
        conn.close()
        u16 = SQLiteAdapter(u16_path)
        try:
            self.assertIn('"UTF-16le"', u16.canonical())
        finally:
            u16.close()
        # A human lands a new page size and auto-vacuum mode by
        # VACUUM outside the adapter. Neither is a table, so table
        # hashing alone absorbed both silently.
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "mallory", "score": 0.0},
            )
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA page_size=8192")
        conn.execute("PRAGMA auto_vacuum=INCREMENTAL")
        conn.execute("VACUUM")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(3,)])
        self.assertEqual(self.raw("PRAGMA page_size"), [(8192,)])
        self.assertEqual(self.raw("PRAGMA auto_vacuum"), [(2,)])
        # A flip to WAL changes the durability and concurrency
        # contract recorded in the file header. The adapter
        # connection caches journal mode, so this also pins the
        # refresh read that keeps the hash honest.
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "mallory", "score": 0.0},
            )
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(3,)])
        self.assertEqual(self.raw("PRAGMA journal_mode"), [("wal",)])

    def test_attached_storage_settings_are_hash_mismatch_not_silent(self):
        aux_path = Path(self.tmp.name) / "aux.db"
        conn = sqlite3.connect(self.db_path)
        conn.execute("ATTACH ? AS aux", (str(aux_path),))
        conn.execute(
            "CREATE TABLE aux.ledger (id INTEGER PRIMARY KEY, amt INTEGER)"
        )
        conn.execute("INSERT INTO aux.ledger VALUES (1, 100)")
        conn.commit()
        db = SQLiteAdapter(conn)
        guard = Guard(self.root, db=db)
        register_builtins(guard)
        try:
            with guard.transaction() as tx:
                tx.call(
                    "db_insert",
                    table="users",
                    row={"id": 4, "name": "mallory", "score": 0.0},
                )
            report = tx.rollback()
            self.assertTrue(report.hash_match, report.conflicts)
            with guard.transaction() as tx:
                tx.call(
                    "db_insert",
                    table="users",
                    row={"id": 4, "name": "mallory", "score": 0.0},
                )
            # The attached database is flipped to WAL outside the
            # adapter; its storage settings are hashed like main's.
            aux = sqlite3.connect(aux_path)
            aux.execute("PRAGMA journal_mode=WAL")
            aux.commit()
            aux.close()
            report = tx.rollback()
            self.assertFalse(report.hash_match)
            self.assertEqual(
                self.raw("SELECT COUNT(*) FROM users"), [(3,)]
            )
        finally:
            db.close()

    def test_attached_database_change_is_hash_mismatch_not_silent(self):
        aux_path = Path(self.tmp.name) / "aux.db"
        conn = sqlite3.connect(self.db_path)
        conn.execute("ATTACH ? AS aux", (str(aux_path),))
        conn.execute(
            "CREATE TABLE aux.ledger (id INTEGER PRIMARY KEY, amt INTEGER)"
        )
        conn.execute("INSERT INTO aux.ledger VALUES (1, 100)")
        conn.commit()
        db = SQLiteAdapter(conn)
        guard = Guard(self.root, db=db)
        register_builtins(guard)
        try:
            # Unchanged attached database: an exact undo still
            # reports hash-identical.
            with guard.transaction() as tx:
                tx.call(
                    "db_insert",
                    table="users",
                    row={"id": 4, "name": "mallory", "score": 0.0},
                )
            report = tx.rollback()
            self.assertTrue(report.hash_match, report.conflicts)
            with guard.transaction() as tx:
                tx.call(
                    "db_insert",
                    table="users",
                    row={"id": 4, "name": "mallory", "score": 0.0},
                )
            # A human edits the attached database outside the
            # adapter. sqlite_master only describes main, so table
            # hashing alone never saw aux.ledger at all.
            other = sqlite3.connect(aux_path)
            other.execute("UPDATE ledger SET amt=999 WHERE id=1")
            other.commit()
            other.close()
            report = tx.rollback()
            # Main rows are undone, the attached change is not
            # silently reversed, and the state no longer claims
            # hash-identical.
            self.assertFalse(report.hash_match)
            self.assertEqual(self.raw("SELECT COUNT(*) FROM users"), [(3,)])
            self.assertEqual(
                [tuple(r) for r in conn.execute("SELECT amt FROM aux.ledger")],
                [(999,)],
            )
        finally:
            db.close()

    def test_virtual_table_rollback_hash_identical_shadows_excluded(self):
        conn = sqlite3.connect(self.db_path)
        try:
            conn.execute("CREATE VIRTUAL TABLE ft USING fts5(content)")
        except sqlite3.OperationalError:
            self.skipTest("FTS5 not compiled into this SQLite")
        conn.execute(
            "INSERT INTO ft(content) VALUES ('hello world'), ('foo bar')"
        )
        conn.execute("CREATE TABLE ft_user (id INTEGER)")
        conn.commit()
        conn.close()
        # Shadow tables are storage, not user tables; a user table
        # sharing the prefix is still enumerated.
        self.assertIn("ft", self.db.table_names())
        self.assertIn("ft_user", self.db.table_names())
        self.assertNotIn("ft_data", self.db.table_names())
        with self.guard.transaction() as tx:
            tx.call("db_delete_rows", table="ft")
            self.assertEqual(self.raw("SELECT COUNT(*) FROM ft"), [(0,)])
        report = tx.rollback()
        # Rows restored through the virtual table itself; rebuilt
        # shadow bytes differing must not false-alarm the undo.
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw("SELECT content FROM ft WHERE ft MATCH 'hello'"),
            [("hello world",)],
        )
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="ft")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw("SELECT content FROM ft ORDER BY rowid"),
            [("hello world",), ("foo bar",)],
        )

    def fk_guard(self, on_delete):
        """A Guard on a connection with foreign_keys=ON: users ->
        notes -> tags, one row each."""
        path = Path(self.tmp.name) / "fk.db"
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT)")
        conn.execute(
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, "
            "user_id INTEGER REFERENCES users(id) "
            f"ON DELETE {on_delete}, body TEXT)"
        )
        conn.execute(
            "CREATE TABLE tags (id INTEGER PRIMARY KEY, "
            "note_id INTEGER REFERENCES notes(id) "
            "ON DELETE CASCADE, label TEXT)"
        )
        conn.execute("INSERT INTO users VALUES (1, 'ada')")
        conn.execute("INSERT INTO notes VALUES (1, 1, 'keep')")
        conn.execute("INSERT INTO tags VALUES (1, 1, 'x')")
        conn.commit()
        db = SQLiteAdapter(conn)
        guard = Guard(self.root, db=db)
        register_builtins(guard)
        return guard, db, path

    def test_fk_cascade_children_restored_on_rollback(self):
        guard, db, _path = self.fk_guard("CASCADE")
        # Dropping the parent cascades through notes into tags.
        with guard.transaction() as tx:
            tx.call("db_drop_table", table="users")
            self.assertEqual(db.get_table("notes"), [])
            self.assertEqual(db.get_table("tags"), [])
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(db.get_table("notes")[0]["body"], "keep")
        self.assertEqual(db.get_table("tags")[0]["label"], "x")
        # Deleting then re-inserting the parent row leaves the parent
        # at its prior state; the cascaded children still come back.
        with guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="users", where_key="id", where_value=1
            )
            tx.call(
                "db_insert", table="users", row={"id": 1, "name": "ada"}
            )
            self.assertEqual(db.get_table("notes"), [])
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(db.get_table("notes")[0]["user_id"], 1)
        self.assertEqual(db.get_table("tags")[0]["label"], "x")
        db.close()

    def test_fk_set_null_child_restored_in_place(self):
        guard, db, path = self.fk_guard("SET NULL")
        with guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="users", where_key="id", where_value=1
            )
            self.assertIsNone(db.get_table("notes")[0]["user_id"])
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(db.get_table("notes")[0]["user_id"], 1)
        # Restoring the rewritten note must not delete/reinsert it:
        # that would cascade into tags, which the original SET NULL
        # never touched.
        self.assertEqual(db.get_table("tags")[0]["label"], "x")
        # A concurrent human edit to the rewritten child wins.
        with guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="users", where_key="id", where_value=1
            )
        conn = sqlite3.connect(path)
        conn.execute("UPDATE notes SET body='human' WHERE id=1")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(db.get_table("notes")[0]["body"], "human")
        self.assertIsNone(db.get_table("notes")[0]["user_id"])
        db.close()

    def test_duplicate_rows_restore_by_count(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE dup (v TEXT)")
        conn.executemany("INSERT INTO dup VALUES ('same')", [(), (), ()])
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call("db_delete_rows", table="dup")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.raw("SELECT COUNT(*) FROM dup"), [(3,)])

    def test_deleted_middle_row_restores_its_rowid(self):
        # Rows read in rowid order: reinserting a deleted middle row
        # under a fresh rowid moved it to the end, so an exact
        # restore reported a hash mismatch with no conflict.
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE plain (a TEXT)")
        conn.executemany(
            "INSERT INTO plain VALUES (?)", [("x",), ("y",), ("z",)]
        )
        conn.execute("CREATE TABLE shadowed (rowid TEXT, a TEXT)")
        conn.executemany(
            "INSERT INTO shadowed VALUES (?, ?)",
            [("r1", "x"), ("r2", "y"), ("r3", "z")],
        )
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="plain", where_key="a", where_value="y"
            )
            tx.call(
                "db_delete_rows",
                table="shadowed",
                where_key="a",
                where_value="y",
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw("SELECT rowid, a FROM plain ORDER BY rowid"),
            [(1, "x"), (2, "y"), (3, "z")],
        )
        self.assertEqual(
            self.raw("SELECT _rowid_, rowid, a FROM shadowed ORDER BY _rowid_"),
            [(1, "r1", "x"), (2, "r2", "y"), (3, "r3", "z")],
        )

    def test_human_row_holding_the_rowid_is_never_displaced(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE plain (a TEXT)")
        conn.executemany(
            "INSERT INTO plain VALUES (?)", [("x",), ("y",), ("z",)]
        )
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="plain", where_key="a", where_value="z"
            )
        # The human insert reuses the freed max rowid.
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO plain VALUES ('human')")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.raw("SELECT rowid, a FROM plain ORDER BY rowid"),
            [(1, "x"), (2, "y"), (3, "human"), (4, "z")],
        )


    def test_blob_to_text_type_swap_reports_mismatch(self):
        # canonical encoding used json default=str, under which
        # BLOB b"abc" and TEXT "b'abc'" are the same string: a
        # concurrent edit that only changed the value's type
        # passed rollback as hash-identical.
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE loose (v)")  # no affinity
        conn.execute("INSERT INTO loose VALUES (?)", (b"abc",))
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="users", row={"id": 4, "name": "agent"}
            )
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE loose SET v = ?", ("b'abc'",))
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # The human type swap is preserved, the agent row undone.
        self.assertEqual(self.raw("SELECT v, typeof(v) FROM loose"),
                         [("b'abc'", "text")])
        self.assertEqual(
            self.raw("SELECT id FROM users ORDER BY id"), [(1,), (2,), (3,)]
        )

    def test_column_named_like_the_rowid_alias_is_hashed(self):
        # get_table read rows as SELECT rowid AS __txguard_rowid, *;
        # a real column of that name collided in dict(row) and
        # vanished from every snapshot and hash.
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "CREATE TABLE odd (__txguard_rowid TEXT, "
            "__txguard_rowid_ TEXT, v TEXT)"
        )
        conn.execute("INSERT INTO odd VALUES ('real', 'also real', 'x')")
        conn.commit()
        conn.close()
        self.assertEqual(
            self.db.get_table("odd"),
            [{"__txguard_rowid": "real",
              "__txguard_rowid_": "also real", "v": "x"}],
        )
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="users", row={"id": 4, "name": "agent"}
            )
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE odd SET __txguard_rowid = 'changed'")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.raw("SELECT __txguard_rowid FROM odd"), [("changed",)]
        )

    def test_preexisting_table_with_unusual_names(self):
        # A database the user already has may name a table
        # "order items" and a column weird"name. canonical()
        # crashed on the table name and restore crashed building
        # SQL around the column name, so the recorder could not
        # hash or undo anything in such a database.
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            'CREATE TABLE "order items" '
            '("unit price" REAL, "weird""name" TEXT)'
        )
        conn.executemany(
            'INSERT INTO "order items" VALUES (?, ?)',
            [(1.5, "x"), (2.5, "y")],
        )
        conn.commit()
        conn.close()
        self.assertIn("order items", self.db.table_names())
        self.assertTrue(self.db.canonical())
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows",
                table="order items",
                where_key='weird"name',
                where_value="x",
            )
            tx.call(
                "db_insert",
                table="order items",
                row={"unit price": 9.5, 'weird"name': "z"},
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw('SELECT * FROM "order items" ORDER BY rowid'),
            [(1.5, "x"), (2.5, "y")],
        )
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="order items")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw('SELECT * FROM "order items" ORDER BY rowid'),
            [(1.5, "x"), (2.5, "y")],
        )
        # Creating a table still follows the strict identifier
        # rule, and a where_key must name a real column.
        with self.assertRaises(ValueError):
            self.db.insert_row("new table", {"id": 1})
        with self.assertRaises(ValueError):
            self.db.delete_rows(
                "order items", "id=1; DROP TABLE users", 1
            )


    def test_collation_variant_insert_undo_deletes_agent_row_only(self):
        # Restore deleted excess rows with WHERE col = ?, which
        # obeys the column collation: undoing the agent's 'abc'
        # in a NOCASE column matched the original 'ABC' first and
        # deleted it, keeping the agent row. Excess rows are now
        # deleted by the rowid read with them.
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE names (a TEXT COLLATE NOCASE)")
        conn.execute("INSERT INTO names VALUES ('ABC')")
        conn.execute("CREATE TABLE tags (a TEXT COLLATE RTRIM)")
        conn.execute("INSERT INTO tags VALUES ('abc')")
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="names", row={"a": "abc"})
            tx.call("db_insert", table="tags", row={"a": "abc  "})
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw("SELECT rowid, a FROM names"), [(1, "ABC")]
        )
        self.assertEqual(self.raw("SELECT rowid, a FROM tags"), [(1, "abc")])
        # Same through the row-level merge: a concurrent human row
        # is preserved and reported, the original still survives.
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="names", row={"a": "abc"})
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO names VALUES ('human')")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.raw("SELECT rowid, a FROM names ORDER BY rowid"),
            [(1, "ABC"), (3, "human")],
        )

    def test_numeric_type_variant_insert_undo_deletes_agent_row_only(self):
        # 1 and 1.0 are equal in Python and in SQL, but distinct
        # stored values in a no-affinity column, and the hash
        # already told them apart. Rollback matching on Python
        # equality took the agent's 1.0 for the original 1 and
        # deleted the original; matching is type-faithful now.
        conn = sqlite3.connect(self.db_path)
        conn.execute("CREATE TABLE loose (v)")  # no affinity
        conn.execute("INSERT INTO loose VALUES (1)")
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="loose", row={"v": 1.0})
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw("SELECT rowid, v, typeof(v) FROM loose"),
            [(1, 1, "integer")],
        )
        # Reverse direction, plus a concurrent human row forcing
        # the merge path.
        conn = sqlite3.connect(self.db_path)
        conn.execute("UPDATE loose SET v = 1.0")
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="loose", row={"v": 1})
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO loose VALUES ('human')")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.raw(
                "SELECT rowid, v, typeof(v) FROM loose ORDER BY rowid"
            ),
            [(1, 1.0, "real"), (3, "human", "text")],
        )
        # -0.0 and 0.0 are distinct stored reals no SQL predicate
        # separates; the rowid delete still removes only the
        # agent's row.
        conn = sqlite3.connect(self.db_path)
        conn.execute("DELETE FROM loose")
        conn.execute("INSERT INTO loose VALUES (?)", (0.0,))
        conn.commit()
        conn.close()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="loose", row={"v": -0.0})
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        rows = self.raw("SELECT rowid, v FROM loose")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], 1)
        self.assertEqual(str(rows[0][1]), "0.0")

    def _autoincrement_table(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "CREATE TABLE events "
            "(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT)"
        )
        conn.executemany(
            "INSERT INTO events(v) VALUES (?)", [("a",), ("b",)]
        )
        # Counter ahead of the largest live id, as after deletes.
        conn.execute(
            "UPDATE sqlite_sequence SET seq = 100 WHERE name = 'events'"
        )
        conn.commit()
        conn.close()

    def test_autoincrement_sequence_rewound_by_rollback(self):
        self._autoincrement_table()
        # Agent consumes an id; rollback removes the row and must
        # rewind the counter, or the next id skips a value while
        # the report claims hash-identical.
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="events", row={"v": "agent"})
        self.assertEqual(
            self.raw("SELECT seq FROM sqlite_sequence WHERE name='events'"),
            [(101,)],
        )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw("SELECT seq FROM sqlite_sequence WHERE name='events'"),
            [(100,)],
        )
        # Agent inserts and deletes its own row: rows are already
        # at prior state, but the counter still moved.
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="events", row={"v": "agent"})
            tx.call(
                "db_delete_rows",
                table="events",
                where_key="v",
                where_value="agent",
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw("SELECT seq FROM sqlite_sequence WHERE name='events'"),
            [(100,)],
        )
        # Dropping the table destroys its counter row; recreating
        # the rows alone would leave the counter at the largest
        # restored id, not the prior 100.
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.raw("SELECT seq FROM sqlite_sequence WHERE name='events'"),
            [(100,)],
        )

    def test_autoincrement_sequence_tamper_and_concurrent_preserved(self):
        self._autoincrement_table()
        # Rewriting the counter directly is state: arming id reuse
        # or exhaustion must not hash-identical.
        before = self.db.canonical()
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "UPDATE sqlite_sequence SET seq = 999999 "
            "WHERE name = 'events'"
        )
        conn.commit()
        conn.close()
        self.assertNotEqual(before, self.db.canonical())
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "UPDATE sqlite_sequence SET seq = 100 WHERE name = 'events'"
        )
        conn.commit()
        conn.close()
        # A human insert after the agent's writes moves the counter
        # past the after-image: rollback preserves the human row
        # and the counter, and names the sequence conflict.
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="events", row={"v": "agent"})
        conn = sqlite3.connect(self.db_path)
        conn.execute("INSERT INTO events(v) VALUES ('human')")
        conn.commit()
        conn.close()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(
            any("sequence" in c for c in report.conflicts),
            report.conflicts,
        )
        self.assertEqual(
            self.raw("SELECT v FROM events ORDER BY id"),
            [("a",), ("b",), ("human",)],
        )
        self.assertEqual(
            self.raw("SELECT seq FROM sqlite_sequence WHERE name='events'"),
            [(102,)],
        )


if __name__ == "__main__":
    unittest.main()
