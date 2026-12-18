"""PostgresAdapter: same firewall + rollback, real Postgres semantics.

Two layers:
  - Shim tests (always run): a DB-API connection backed by sqlite3
    that answers information_schema queries from PRAGMA data and
    translates %s / ctid / schema prefixes. These exercise the
    adapter's own logic (snapshot, multiset diff, identifier checks,
    schema capture/recreate) without a server.
  - Live tests (TXGUARD_TEST_PG_DSN set, psycopg installed): the same
    scenarios against a real Postgres. CI runs these against a
    postgres service container; locally they skip.
"""

import os
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path

from txguard import Guard, PostgresAdapter, register_builtins


class _ShimCursor:
    def __init__(self, conn):
        self._conn = conn
        self._cur = conn._sqlite.cursor()
        self._rows = []
        self.rowcount = -1

    def execute(self, sql, params=()):
        params = tuple(params or ())
        if "information_schema.tables" in sql:
            self._cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
            self._rows = self._cur.fetchall()
        elif "information_schema.columns" in sql:
            table = params[1]
            self._cur.execute(f'PRAGMA table_info("{table}")')
            self._rows = [
                (
                    name,
                    (decl or "text").lower(),
                    None,
                    None,
                    None,
                    "NO" if notnull or pk else "YES",
                    default,
                )
                for _cid, name, decl, notnull, default, pk in self._cur.fetchall()
            ]
        elif "information_schema.table_constraints" in sql:
            table = params[1]
            self._cur.execute(f'PRAGMA table_info("{table}")')
            pk = sorted(
                (r[5], r[1]) for r in self._cur.fetchall() if r[5]
            )
            self._rows = [(name,) for _pos, name in pk]
        else:
            translated = sql.replace("%s", "?")
            translated = re.sub(r'"public"\.', "", translated)
            translated = translated.replace("ctid", "rowid")
            translated = translated.replace("DOUBLE PRECISION", "REAL")
            translated = translated.replace("BOOLEAN", "INTEGER")
            translated = translated.replace("BYTEA", "BLOB")
            translated = translated.replace("BIGINT", "INTEGER")
            self._cur.execute(translated, params)
            self._rows = (
                self._cur.fetchall() if self._cur.description else []
            )
        self.rowcount = self._cur.rowcount
        return self

    def fetchall(self):
        return self._rows

    def fetchone(self):
        return self._rows[0] if self._rows else None

    def close(self):
        self._cur.close()


class _ShimConnection:
    """DB-API-shaped connection over sqlite3 for adapter logic tests."""

    def __init__(self, path=":memory:"):
        self._sqlite = sqlite3.connect(path)

    def cursor(self):
        return _ShimCursor(self)

    def commit(self):
        self._sqlite.commit()

    def rollback(self):
        self._sqlite.rollback()

    def close(self):
        self._sqlite.close()


def _seed(conn_execute):
    conn_execute(
        "CREATE TABLE users (id BIGINT PRIMARY KEY, name TEXT, score DOUBLE PRECISION)"
    )
    conn_execute("INSERT INTO users VALUES (1, 'ada', 9.5)")
    conn_execute("INSERT INTO users VALUES (2, 'grace', NULL)")
    conn_execute("INSERT INTO users VALUES (3, 'linus', 7.0)")
    conn_execute("CREATE TABLE notes (id BIGINT PRIMARY KEY, body TEXT)")
    conn_execute("INSERT INTO notes VALUES (1, 'keep me')")


class PostgresAdapterShimTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.conn = _ShimConnection()
        cur = self.conn.cursor()
        _seed(cur.execute)
        self.conn.commit()
        self.db = PostgresAdapter(self.conn)
        self.guard = Guard(self.root, db=self.db)
        register_builtins(self.guard)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_insert_delete_drop_rollback_hash_identical(self):
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "mallory", "score": 0.0},
            )
            tx.call("db_delete_rows", table="users", where_key="id", where_value=1)
            tx.call("db_drop_table", table="notes")
            self.assertEqual(len(self.db.get_table("users")), 3)
            self.assertIsNone(self.db.get_table("notes"))
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertTrue(report.clean)
        self.assertEqual(
            self.db.get_table("users"),
            [
                {"id": 1, "name": "ada", "score": 9.5},
                {"id": 2, "name": "grace", "score": None},
                {"id": 3, "name": "linus", "score": 7.0},
            ],
        )
        # Dropped table recreated from captured columns + PK, rows back.
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])

    def test_concurrent_human_row_preserved_agent_row_undone(self):
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "agent", "score": 1.0},
            )
        cur = self.conn.cursor()
        cur.execute("INSERT INTO users VALUES (5, 'human', 2.0)")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(any("users" in c for c in report.conflicts))
        self.assertEqual(
            [r["id"] for r in self.db.get_table("users")], [1, 2, 3, 5]
        )

    def test_created_table_rollback_drops_it(self):
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="scratch", row={"id": 1, "note": "tmp"})
            self.assertEqual(
                self.db.get_table("scratch"), [{"id": 1, "note": "tmp"}]
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertIsNone(self.db.get_table("scratch"))

    def test_duplicate_rows_deleted_one_at_a_time(self):
        cur = self.conn.cursor()
        cur.execute("CREATE TABLE dupes (name TEXT, n BIGINT)")
        cur.execute("INSERT INTO dupes VALUES ('x', 1)")
        cur.execute("INSERT INTO dupes VALUES ('x', 1)")
        cur.execute("INSERT INTO dupes VALUES ('x', 1)")
        self.conn.commit()
        self.db.set_table("dupes", [{"name": "x", "n": 1}])
        self.assertEqual(self.db.get_table("dupes"), [{"name": "x", "n": 1}])

    def test_identifier_injection_rejected_before_sql(self):
        for bad in ('users"; DROP TABLE users; --', "users;delete", "1users", ""):
            with self.assertRaises(ValueError):
                self.db.get_table(bad)
            with self.assertRaises(ValueError):
                self.db.insert_row(bad, {"id": 9})
        with self.assertRaises(ValueError):
            self.db.insert_row("users", {'id" = 1; --': 9})
        with self.assertRaises(ValueError):
            PostgresAdapter(self.conn, schema='public"; DROP TABLE users; --')
        self.assertEqual(len(self.db.get_table("users")), 3)

    def test_unknown_column_rejected(self):
        with self.assertRaises(ValueError):
            self.db.insert_row("users", {"id": 9, "password": "hunter2"})

    def test_failed_statement_does_not_poison_connection(self):
        with self.assertRaises(Exception):
            self.db.insert_row("users", {"id": 1, "name": "dupe", "score": 0.0})
        # Next call still works (rollback cleared the aborted txn).
        self.db.insert_row("users", {"id": 9, "name": "ok", "score": 1.0})
        self.assertEqual(len(self.db.get_table("users")), 4)

    def test_dsn_without_driver_is_a_clear_error(self):
        try:
            import psycopg  # noqa: F401

            self.skipTest("psycopg installed; DSN path would connect")
        except ImportError:
            pass
        try:
            import psycopg2  # noqa: F401

            self.skipTest("psycopg2 installed; DSN path would connect")
        except ImportError:
            pass
        with self.assertRaises(ImportError) as ctx:
            PostgresAdapter("postgresql://localhost:1/nope")
        self.assertIn("psycopg", str(ctx.exception))


@unittest.skipUnless(
    os.environ.get("TXGUARD_TEST_PG_DSN"),
    "TXGUARD_TEST_PG_DSN not set (CI provides a postgres service)",
)
class PostgresAdapterLiveTests(unittest.TestCase):
    def setUp(self):
        import psycopg

        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "ws"
        self.raw = psycopg.connect(os.environ["TXGUARD_TEST_PG_DSN"])
        with self.raw.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS users, notes, scratch CASCADE")
            _seed(cur.execute)
        self.raw.commit()
        self.db = PostgresAdapter(os.environ["TXGUARD_TEST_PG_DSN"])
        self.guard = Guard(self.root, db=self.db)
        register_builtins(self.guard)

    def tearDown(self):
        self.db.close()
        with self.raw.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS users, notes, scratch CASCADE")
        self.raw.commit()
        self.raw.close()
        self.tmp.cleanup()

    def test_insert_delete_drop_rollback_hash_identical(self):
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "mallory", "score": 0.0},
            )
            tx.call("db_delete_rows", table="users", where_key="id", where_value=1)
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertTrue(report.clean)
        self.assertEqual(
            self.db.get_table("users"),
            [
                {"id": 1, "name": "ada", "score": 9.5},
                {"id": 2, "name": "grace", "score": None},
                {"id": 3, "name": "linus", "score": 7.0},
            ],
        )
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])

    def test_concurrent_human_row_preserved(self):
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "agent", "score": 1.0},
            )
        with self.raw.cursor() as cur:
            cur.execute("INSERT INTO users VALUES (5, 'human', 2.0)")
        self.raw.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            [r["id"] for r in self.db.get_table("users")], [1, 2, 3, 5]
        )


if __name__ == "__main__":
    unittest.main()
