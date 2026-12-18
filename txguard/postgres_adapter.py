"""Postgres adapter for txguard (bring your own DB-API driver).

Same semantics as MockDB / SQLiteAdapter, on a real Postgres database:
tables snapshot as row dicts on first touch inside a transaction,
rollback restores them with compensating row-level writes (delete only
excess rows, insert only missing rows), and a dropped table is
recreated from its captured column definitions before its rows are
restored.

txguard itself stays stdlib-only, so this adapter does not import a
Postgres driver at module load. Pass an open DB-API 2.0 connection
(psycopg 3 or psycopg2 both work), or pass a DSN string and the
adapter will try ``psycopg`` then ``psycopg2`` lazily:

    import psycopg
    guard = Guard(root, db=PostgresAdapter(psycopg.connect(dsn)))
    # or, with a driver installed:
    guard = Guard(root, db=PostgresAdapter(dsn))

Safety rules:
  - Schema, table, and column identifiers must match
    [A-Za-z_][A-Za-z0-9_]*. Anything else is rejected before SQL is
    built, so an agent cannot smuggle SQL through an identifier.
    Values are always bound parameters (%s), never interpolated.
  - The adapter commits after every mutation so a second connection
    (the human, another process) sees agent writes immediately, which
    is what makes concurrent-edit detection at rollback time
    meaningful. A failed statement rolls the connection back so one
    error does not poison every later call with an aborted
    transaction.
  - Restore writes fire triggers and foreign-key actions on the rows
    they touch, exactly like any other write.

Honest limits, wider than SQLite's:
  - A dropped table is recreated from captured column name/type/
    length/precision, NOT NULL, column defaults, and the primary key.
    Indexes, foreign keys, check constraints, triggers, row security,
    and grants are NOT restored. A ``nextval(...)`` default whose
    sequence was dropped with the table will fail to recreate; create
    your schema yourself and treat drop-undo as row recovery, not
    schema recovery.
  - Sequences are not rewound by rollback: restored rows are
    hash-identical, but future auto-assigned ids may skip values the
    agent consumed (and re-inserting a deleted row with an explicit
    id does not advance the sequence, so a later default insert can
    collide until the sequence catches up).
  - Row values come back as the driver returns them (datetime,
    Decimal, UUID, ...). Snapshot comparison uses those values
    directly; ``canonical()`` stringifies for hashing.

Inserting into a table that does not exist creates it, with columns
and types inferred from the first row (bool -> BOOLEAN, int -> BIGINT,
float -> DOUBLE PRECISION, bytes -> BYTEA, everything else TEXT; an
int ``id`` becomes BIGINT PRIMARY KEY). Rollback of a created table
drops it. For anything serious, create your schema yourself and let
the adapter snapshot it.
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Optional

__all__ = ["PostgresAdapter", "PostgresDB"]

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _check_ident(name: Any, kind: str = "table") -> str:
    if not isinstance(name, str) or not _IDENT.match(name):
        raise ValueError(
            f"invalid {kind} identifier {name!r}: must match "
            "[A-Za-z_][A-Za-z0-9_]*"
        )
    return name


def _infer_type(value: Any) -> str:
    if isinstance(value, bool):
        return "BOOLEAN"
    if isinstance(value, int):
        return "BIGINT"
    if isinstance(value, float):
        return "DOUBLE PRECISION"
    if isinstance(value, (bytes, bytearray)):
        return "BYTEA"
    return "TEXT"


def _connect(dsn: str) -> Any:
    errors = []
    for module in ("psycopg", "psycopg2"):
        try:
            driver = __import__(module)
        except ImportError as exc:  # pragma: no cover - driver absent
            errors.append(f"{module}: {exc}")
            continue
        return driver.connect(dsn)
    raise ImportError(
        "PostgresAdapter(dsn) needs a DB-API Postgres driver installed "
        "(pip install 'psycopg[binary]'), or pass an open connection "
        f"instead. Tried: {'; '.join(errors)}"
    )


class PostgresAdapter:
    """Drop-in replacement for MockDB backed by a real Postgres DB.

    ``conn`` is an open DB-API 2.0 connection (psycopg / psycopg2) or
    a DSN string. ``schema`` defaults to ``public``; every table the
    adapter touches lives in that one schema.
    """

    def __init__(
        self,
        conn: Any,
        schema: str = "public",
        connect: Optional[Callable[[str], Any]] = None,
    ):
        _check_ident(schema, "schema")
        self.schema = schema
        if isinstance(conn, str):
            self._conn = (connect or _connect)(conn)
        else:
            self._conn = conn
        # Column definitions captured whenever a table is seen, so
        # rollback can recreate it after a drop (by the agent or by a
        # concurrent human) instead of inferring from rows.
        self._dropped_schemas: dict[str, dict] = {}

    # ------------------------------------------------ plumbing

    def _q(self, table: str) -> str:
        return f'"{self.schema}"."{table}"'

    def _execute(self, sql: str, params: Any = ()) -> Any:
        cur = self._conn.cursor()
        try:
            cur.execute(sql, params)
        except Exception:
            # Postgres aborts the whole transaction on error; roll back
            # so the connection stays usable for the next call.
            try:
                self._conn.rollback()
            except Exception:
                pass
            raise
        return cur

    def _fetchall(self, sql: str, params: Any = ()) -> list:
        cur = self._execute(sql, params)
        try:
            return cur.fetchall()
        finally:
            cur.close()

    # ------------------------------------------------ introspection

    def table_names(self) -> list[str]:
        rows = self._fetchall(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = %s AND table_type = 'BASE TABLE' "
            "ORDER BY table_name",
            (self.schema,),
        )
        return [r[0] for r in rows]

    def _columns_meta(self, table: str) -> Optional[dict]:
        """Captured schema for a table, or None if it does not exist."""
        rows = self._fetchall(
            "SELECT column_name, data_type, character_maximum_length, "
            "numeric_precision, numeric_scale, is_nullable, column_default "
            "FROM information_schema.columns "
            "WHERE table_schema = %s AND table_name = %s "
            "ORDER BY ordinal_position",
            (self.schema, table),
        )
        if not rows:
            return None
        pk_rows = self._fetchall(
            "SELECT kcu.column_name "
            "FROM information_schema.table_constraints tc "
            "JOIN information_schema.key_column_usage kcu "
            "ON tc.constraint_name = kcu.constraint_name "
            "AND tc.table_schema = kcu.table_schema "
            "WHERE tc.table_schema = %s AND tc.table_name = %s "
            "AND tc.constraint_type = 'PRIMARY KEY' "
            "ORDER BY kcu.ordinal_position",
            (self.schema, table),
        )
        meta = {
            "columns": [
                {
                    "name": r[0],
                    "data_type": r[1],
                    "char_length": r[2],
                    "precision": r[3],
                    "scale": r[4],
                    "nullable": r[5] == "YES",
                    "default": r[6],
                }
                for r in rows
            ],
            "primary_key": [r[0] for r in pk_rows],
        }
        self._dropped_schemas[table] = meta
        return meta

    def _columns(self, table: str) -> list[str]:
        meta = self._columns_meta(table)
        return [c["name"] for c in meta["columns"]] if meta else []

    def get_table(self, table: str) -> Optional[list[dict]]:
        """Rows as dicts (primary-key order when a PK exists), or None
        if no such table."""
        _check_ident(table)
        meta = self._columns_meta(table)
        if meta is None:
            return None
        cols = [c["name"] for c in meta["columns"]]
        sql = (
            f'SELECT {", ".join(chr(34) + c + chr(34) for c in cols)} '
            f"FROM {self._q(table)}"
        )
        if meta["primary_key"]:
            sql += " ORDER BY " + ", ".join(
                f'"{c}"' for c in meta["primary_key"]
            )
        rows = self._fetchall(sql)
        return [dict(zip(cols, row)) for row in rows]

    @property
    def tables(self) -> dict[str, list[dict]]:
        """MockDB-compatible view. Fresh dict; mutating it changes
        nothing in the database."""
        return {name: self.get_table(name) or [] for name in self.table_names()}

    def canonical(self) -> str:
        schemas = {name: self._columns_meta(name) for name in self.table_names()}
        return json.dumps(
            {"schemas": schemas, "tables": self.tables},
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
                cols.append('"id" BIGINT PRIMARY KEY')
            else:
                cols.append(f'"{key}" {_infer_type(value)}')
        self._execute(f'CREATE TABLE {self._q(table)} ({", ".join(cols)})')

    def _recreate_table(self, table: str, meta: dict) -> None:
        defs = []
        for col in meta["columns"]:
            _check_ident(col["name"], "column")
            # data_type / lengths come from information_schema, never
            # from the agent; the default expression is the database's
            # own captured text.
            type_sql = col["data_type"]
            if col["char_length"]:
                type_sql += f'({col["char_length"]})'
            elif col["data_type"] == "numeric" and col["precision"]:
                type_sql += f'({col["precision"]},{col["scale"] or 0})'
            definition = f'"{col["name"]}" {type_sql}'
            if col["default"] is not None:
                definition += f' DEFAULT {col["default"]}'
            if not col["nullable"]:
                definition += " NOT NULL"
            defs.append(definition)
        if meta["primary_key"]:
            pk = ", ".join(f'"{c}"' for c in meta["primary_key"])
            defs.append(f"PRIMARY KEY ({pk})")
        self._execute(f'CREATE TABLE {self._q(table)} ({", ".join(defs)})')

    def insert_row(self, table: str, row: dict) -> None:
        _check_ident(table)
        if not isinstance(row, dict):
            raise ValueError("row must be a dict of column -> value")
        meta = self._columns_meta(table)
        if meta is None:
            self._create_table(table, row)
            self._dropped_schemas.pop(table, None)
            meta = self._columns_meta(table)
        columns = [c["name"] for c in meta["columns"]] if meta else []
        cols = [c for c in row if c in columns]
        for col in cols:
            _check_ident(col, "column")
        unknown = [c for c in row if c not in cols]
        if unknown:
            raise ValueError(
                f"unknown column(s) {unknown} for table {table!r}; "
                f"columns are {columns}"
            )
        if cols:
            sql = (
                f'INSERT INTO {self._q(table)} '
                f'({", ".join(chr(34) + c + chr(34) for c in cols)}) '
                f'VALUES ({", ".join("%s" for _ in cols)})'
            )
            self._execute(sql, [row[c] for c in cols])
        else:
            self._execute(f"INSERT INTO {self._q(table)} DEFAULT VALUES")
        self._conn.commit()

    def delete_rows(
        self, table: str, where_key: Optional[str] = None, where_value: Any = None
    ) -> int:
        """Delete matching rows; returns how many were removed."""
        _check_ident(table)
        if self._columns_meta(table) is None:
            return 0
        if where_key is None:
            cur = self._execute(f"DELETE FROM {self._q(table)}")
        else:
            _check_ident(where_key, "column")
            if where_value is None:
                cur = self._execute(
                    f'DELETE FROM {self._q(table)} WHERE "{where_key}" IS NULL'
                )
            else:
                cur = self._execute(
                    f'DELETE FROM {self._q(table)} WHERE "{where_key}" = %s',
                    (where_value,),
                )
        removed = cur.rowcount
        cur.close()
        self._conn.commit()
        return removed

    def drop_table(self, table: str) -> int:
        """Drop a table, capturing its schema for rollback. Returns the
        row count destroyed (0 if the table did not exist)."""
        _check_ident(table)
        meta = self._columns_meta(table)
        if meta is None:
            return 0
        n = len(self.get_table(table) or [])
        self._dropped_schemas[table] = meta
        self._execute(f"DROP TABLE {self._q(table)}")
        self._conn.commit()
        return n

    def set_table(self, table: str, rows: list[dict]) -> None:
        """Compensating restore: make the table contain exactly ``rows``
        by deleting only excess rows and inserting only missing ones.
        Untouched rows keep their identity; triggers fire only on rows
        that actually change."""
        _check_ident(table)
        meta = self._columns_meta(table)
        if meta is None:
            captured = self._dropped_schemas.pop(table, None)
            if captured is not None:
                self._recreate_table(table, captured)
            elif rows:
                self._create_table(table, rows[0])
            else:
                # Restoring an empty table that never had a captured
                # schema: nothing to recreate rows into.
                self._execute(f'CREATE TABLE {self._q(table)} ("id" BIGINT)')
            meta = self._columns_meta(table)
        columns = [c["name"] for c in meta["columns"]] if meta else []
        current = self.get_table(table) or []
        # Multiset diff: identical duplicate rows are handled by count.
        excess = list(current)
        missing: list[dict] = []
        for row in rows:
            if row in excess:
                excess.remove(row)
            else:
                missing.append(row)
        for row in excess:
            self._delete_one(table, columns, row)
        for row in missing:
            cols = [c for c in columns if c in row]
            sql = (
                f'INSERT INTO {self._q(table)} '
                f'({", ".join(chr(34) + c + chr(34) for c in cols)}) '
                f'VALUES ({", ".join("%s" for _ in cols)})'
            )
            self._execute(sql, [row[c] for c in cols])
        self._conn.commit()

    def _delete_one(self, table: str, columns: list[str], row: dict) -> None:
        clauses = []
        params: list[Any] = []
        for col in columns:
            value = row.get(col)
            if value is None:
                clauses.append(f'"{col}" IS NULL')
            else:
                clauses.append(f'"{col}" = %s')
                params.append(value)
        where = " AND ".join(clauses) if clauses else "TRUE"
        # ctid picks exactly one physical row, so duplicate rows are
        # removed one at a time.
        self._execute(
            f"DELETE FROM {self._q(table)} WHERE ctid IN "
            f"(SELECT ctid FROM {self._q(table)} WHERE {where} LIMIT 1)",
            params,
        )

    def close(self) -> None:
        self._conn.close()


# Alias matching the MockDB naming.
PostgresDB = PostgresAdapter
