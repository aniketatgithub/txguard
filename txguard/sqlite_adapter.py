"""Real SQLite adapter for txguard (stdlib sqlite3 only).

Same semantics as MockDB, on a real database file: tables snapshot as
row dicts on first touch inside a transaction, rollback restores them
with compensating row-level writes (delete only excess rows, insert
only missing rows), and a dropped table is recreated from its exact
captured CREATE TABLE statement before its rows are restored. Indexes
and triggers on the table die with a DROP TABLE, so their CREATE
statements are captured with the schema and recreated after the rows
are back (after, so a restored trigger does not fire on the restore
itself). Dependents are part of the canonical state, so losing one
can never report a hash-identical rollback.

Safety rules:
  - Table and column identifiers must match [A-Za-z_][A-Za-z0-9_]*.
    Anything else is rejected before SQL is built, so an agent cannot
    smuggle SQL through an identifier. Values are always bound
    parameters, never interpolated.
  - Internal sqlite_* tables (sqlite_sequence) are excluded from
    snapshots and hashing. An AUTOINCREMENT sequence is therefore not
    rewound by rollback: restored rows are hash-identical, but future
    auto-assigned ids may skip values the agent consumed.
  - Restore writes fire triggers and foreign-key actions on the rows
    they touch, exactly like any other write. Tables whose triggers
    have side effects outside the table are outside the undo contract.

Inserting into a table that does not exist creates it, with columns
and types inferred from the first row (int -> INTEGER, float -> REAL,
bool -> INTEGER, everything else TEXT; an int ``id`` becomes INTEGER
PRIMARY KEY). Rollback of a created table drops it. For anything
serious, create your schema yourself and let the adapter snapshot it.
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Optional

__all__ = ["SQLiteAdapter", "SQLiteDB"]

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _check_ident(name: Any, kind: str = "table") -> str:
    if not isinstance(name, str) or not _IDENT.match(name):
        raise ValueError(
            f"invalid {kind} identifier {name!r}: must match "
            "[A-Za-z_][A-Za-z0-9_]*"
        )
    if name.lower().startswith("sqlite_"):
        raise ValueError(f"invalid {kind} identifier {name!r}: sqlite_ is reserved")
    return name


def _infer_type(value: Any) -> str:
    if isinstance(value, bool) or isinstance(value, int):
        return "INTEGER"
    if isinstance(value, float):
        return "REAL"
    if isinstance(value, (bytes, bytearray)):
        return "BLOB"
    return "TEXT"


class SQLiteAdapter:
    """Drop-in replacement for MockDB backed by a real SQLite file.

    ``path`` may be a filesystem path or ``":memory:"``. An existing
    ``sqlite3.Connection`` may be passed instead; the adapter commits
    after every mutation so a second connection (the human, another
    process) sees agent writes immediately, which is what makes
    concurrent-edit detection at rollback time meaningful.
    """

    def __init__(self, path: str | Path | sqlite3.Connection = ":memory:"):
        if isinstance(path, sqlite3.Connection):
            self._conn = path
            self.path: Optional[Path] = None
        else:
            self.path = None if str(path) == ":memory:" else Path(path)
            if self.path is not None:
                self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(path))
        self._conn.row_factory = sqlite3.Row
        # Exact CREATE TABLE statements captured whenever a table is
        # seen, so rollback recreates the schema byte-for-byte after a
        # drop (by the agent or by a concurrent human), not an inference.
        self._dropped_schemas: dict[str, str] = {}
        # CREATE INDEX / CREATE TRIGGER statements for each seen table.
        # A DROP TABLE destroys them with the table; without capturing
        # them, drop-undo silently restored rows into a table missing
        # its unique indexes and triggers while reporting hash-identical.
        self._dropped_dependents: dict[str, list[str]] = {}

    # ------------------------------------------------ introspection

    def _dependent_sql(self, table: str) -> list[str]:
        # Autoindexes backing UNIQUE / PRIMARY KEY constraints have a
        # NULL sql and are recreated by the CREATE TABLE itself; only
        # explicit indexes and triggers need their own statements.
        rows = self._conn.execute(
            "SELECT sql FROM sqlite_master WHERE tbl_name=? "
            "AND type IN ('index', 'trigger') AND sql IS NOT NULL "
            "ORDER BY type, name",
            (table,),
        ).fetchall()
        return [r[0] for r in rows]

    def _schema_sql(self, table: str) -> Optional[str]:
        row = self._conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        ).fetchone()
        sql = row[0] if row and row[0] else None
        if sql is not None:
            self._dropped_schemas[table] = sql
            self._dropped_dependents[table] = self._dependent_sql(table)
        return sql

    def table_names(self) -> list[str]:
        rows = self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        return [r[0] for r in rows]

    def _columns(self, table: str) -> list[str]:
        return [r[1] for r in self._conn.execute(f'PRAGMA table_info("{table}")')]

    def get_table(self, table: str) -> Optional[list[dict]]:
        """Rows as dicts in rowid order, or None if no such table."""
        _check_ident(table)
        if self._schema_sql(table) is None:
            return None
        try:
            cur = self._conn.execute(f'SELECT * FROM "{table}" ORDER BY rowid')
        except sqlite3.OperationalError:
            # WITHOUT ROWID table: no rowid to order by.
            cur = self._conn.execute(f'SELECT * FROM "{table}"')
        return [dict(r) for r in cur.fetchall()]

    @property
    def tables(self) -> dict[str, list[dict]]:
        """MockDB-compatible view. Fresh dict; mutating it changes
        nothing in the database."""
        return {name: self.get_table(name) or [] for name in self.table_names()}

    def canonical(self) -> str:
        schemas = {name: self._schema_sql(name) for name in self.table_names()}
        dependents = {
            name: self._dependent_sql(name) for name in self.table_names()
        }
        return json.dumps(
            {"schemas": schemas, "dependents": dependents, "tables": self.tables},
            sort_keys=True,
            default=str,
        )

    # ------------------------------------------------ mutations

    def _create_table(self, table: str, row: dict) -> None:
        if not row:
            raise ValueError(f"cannot infer a schema for {table!r} from an empty row")
        cols = []
        for key, value in row.items():
            _check_ident(key, "column")
            if key == "id" and isinstance(value, int) and not isinstance(value, bool):
                cols.append('"id" INTEGER PRIMARY KEY')
            else:
                cols.append(f'"{key}" {_infer_type(value)}')
        self._conn.execute(f'CREATE TABLE "{table}" ({", ".join(cols)})')

    def insert_row(self, table: str, row: dict) -> None:
        _check_ident(table)
        if not isinstance(row, dict):
            raise ValueError("row must be a dict of column -> value")
        if self._schema_sql(table) is None:
            self._create_table(table, row)
            self._dropped_schemas.pop(table, None)
            self._dropped_dependents.pop(table, None)
        cols = [c for c in row if c in self._columns(table)]
        for col in cols:
            _check_ident(col, "column")
        unknown = [c for c in row if c not in cols]
        if unknown:
            raise ValueError(
                f"unknown column(s) {unknown} for table {table!r}; "
                f"columns are {self._columns(table)}"
            )
        if cols:
            sql = (
                f'INSERT INTO "{table}" ({", ".join(chr(34) + c + chr(34) for c in cols)}) '
                f'VALUES ({", ".join("?" for _ in cols)})'
            )
            self._conn.execute(sql, [row[c] for c in cols])
        else:
            self._conn.execute(f'INSERT INTO "{table}" DEFAULT VALUES')
        self._conn.commit()

    def delete_rows(
        self, table: str, where_key: Optional[str] = None, where_value: Any = None
    ) -> int:
        """Delete matching rows; returns how many were removed."""
        _check_ident(table)
        if self._schema_sql(table) is None:
            return 0
        if where_key is None:
            cur = self._conn.execute(f'DELETE FROM "{table}"')
        else:
            _check_ident(where_key, "column")
            if where_value is None:
                cur = self._conn.execute(
                    f'DELETE FROM "{table}" WHERE "{where_key}" IS NULL'
                )
            else:
                cur = self._conn.execute(
                    f'DELETE FROM "{table}" WHERE "{where_key}" = ?',
                    (where_value,),
                )
        self._conn.commit()
        return cur.rowcount

    def drop_table(self, table: str) -> int:
        """Drop a table, capturing its schema for rollback. Returns the
        row count destroyed (0 if the table did not exist)."""
        _check_ident(table)
        schema = self._schema_sql(table)
        if schema is None:
            return 0
        n = len(self.get_table(table) or [])
        self._dropped_schemas[table] = schema
        self._conn.execute(f'DROP TABLE "{table}"')
        self._conn.commit()
        return n

    def set_table(self, table: str, rows: list[dict]) -> None:
        """Compensating restore: make the table contain exactly ``rows``
        by deleting only excess rows and inserting only missing ones.
        Untouched rows keep their rowids; triggers fire only on rows
        that actually change."""
        _check_ident(table)
        dependents: list[str] = []
        if self._schema_sql(table) is None:
            schema = self._dropped_schemas.pop(table, None)
            if schema is not None:
                self._conn.execute(schema)
                dependents = self._dropped_dependents.pop(table, [])
            elif rows:
                self._create_table(table, rows[0])
            else:
                # Restoring an empty table that never had a captured
                # schema: nothing to recreate rows into.
                self._conn.execute(f'CREATE TABLE "{table}" ("id" INTEGER)')
        current = self.get_table(table) or []
        # Multiset diff: identical duplicate rows are handled by count.
        excess = list(current)
        missing: list[dict] = []
        for row in rows:
            if row in excess:
                excess.remove(row)
            else:
                missing.append(row)
        columns = self._columns(table)
        for row in excess:
            self._delete_one(table, columns, row)
        for row in missing:
            cols = [c for c in columns if c in row]
            sql = (
                f'INSERT INTO "{table}" ({", ".join(chr(34) + c + chr(34) for c in cols)}) '
                f'VALUES ({", ".join("?" for _ in cols)})'
            )
            self._conn.execute(sql, [row[c] for c in cols])
        # Recreate indexes and triggers last: a trigger restored before
        # the rows would fire on the restore itself, and a unique index
        # restored first would reject rows the merge is about to remove.
        # A dependent that still cannot be created (concurrent rows now
        # violate a unique index) is left absent; canonical() includes
        # dependents, so the rollback reports a hash mismatch instead
        # of claiming an exact restore.
        for statement in dependents:
            try:
                self._conn.execute(statement)
            except sqlite3.Error:
                pass
        self._conn.commit()

    def _delete_one(self, table: str, columns: list[str], row: dict) -> None:
        clauses = []
        params: list[Any] = []
        for col in columns:
            value = row.get(col)
            if value is None:
                clauses.append(f'"{col}" IS NULL')
            else:
                clauses.append(f'"{col}" = ?')
                params.append(value)
        where = " AND ".join(clauses) if clauses else "1=1"
        try:
            self._conn.execute(
                f'DELETE FROM "{table}" WHERE rowid IN '
                f'(SELECT rowid FROM "{table}" WHERE {where} LIMIT 1)',
                params,
            )
        except sqlite3.OperationalError:
            # WITHOUT ROWID: the primary key makes the full-row match
            # unique, so a plain delete removes at most one row.
            self._conn.execute(f'DELETE FROM "{table}" WHERE {where}', params)

    def close(self) -> None:
        self._conn.close()


# Alias matching the MockDB naming.
SQLiteDB = SQLiteAdapter
