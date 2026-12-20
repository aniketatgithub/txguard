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
can never report a hash-identical rollback. Views and their
INSTEAD OF triggers are canonical state too: the adapter has no
view mutation surface, so a view dropped or redefined outside it
is preserved and reported as a hash mismatch, never silently
reversed or silently ignored. Virtual tables (FTS5, rtree) are
snapshotted and restored through their own rows; their shadow
tables are implementation storage whose bytes legitimately differ
after an exact row restore, so shadows are excluded from table
enumeration and hashing rather than false-alarming every undo.
A restored row also gets its original rowid back when that rowid
is still free: rows are read in rowid order, so reinserting a
deleted middle row under a fresh rowid moved it to the end and
an exact restore reported a hash mismatch. Rowids the adapter
has seen are remembered per row content for this; a rowid a
concurrent human row now occupies is never taken, and the row
falls back to a fresh rowid (reported as a mismatch, like any
other concurrent change). The application-owned header fields
(``user_version``, the migration version most ORMs keep there,
and ``application_id``) are canonical state too: the adapter
has no surface to change them, so a migration bump outside it
is preserved and reported as a hash mismatch, never silently
ignored. The persistent storage settings are canonical state
too: journal mode (WAL is recorded in the file header and
changes the durability and concurrency contract every reader
gets), page size, text encoding, and auto-vacuum mode. An
outside flip to WAL, or a page-size or auto-vacuum change
landed by VACUUM, is preserved and reported as a hash
mismatch, never silently absorbed into a hash-identical
rollback. Per-connection pragmas (synchronous, cache size,
secure_delete) are session state, not file state, and stay
unhashed, as does freelist compaction from a bare VACUUM.
Databases ATTACHed to a connection
passed in are canonical state too (schema, dependents, views,
header fields, and rows, per attached schema): the adapter's
mutation surface only reaches the main database, so a change
in an attached database is preserved and reported as a hash
mismatch instead of passing silently because ``sqlite_master``
only describes main. Attaching or detaching a database between
snapshot and rollback likewise reports a mismatch. Temp objects
stay unhashed; they are connection-local scratch, not data.
Row identity during restore is exact, never the column's own
equality: a ``WHERE col = ?`` match obeys the column collation
(NOCASE equates 'ABC' with 'abc', RTRIM with trailing spaces) and
numeric equality (1 with 1.0), so deleting the agent's variant row
that way removed the original row it collided with and kept the
variant. Excess rows are therefore deleted by the rowid read with
them, row matching everywhere is type-faithful (the canonical
encoding, under which 1 and 1.0 differ), and the value-matching
fallback for tables with no usable rowid pins BINARY collation
and the stored type per column.

With ``PRAGMA foreign_keys=ON``, deleting or dropping a parent table
also cascades into child tables (ON DELETE CASCADE removes child
rows, SET NULL / SET DEFAULT rewrites them). Those child changes are
diffed around the mutation and undone when the parent is restored:
only rows still in their post-cascade state are touched, so a
concurrent human edit to a child row is preserved and surfaces as a
hash mismatch instead of being overwritten.

Safety rules:
  - Identifiers for tables the adapter creates must match
    [A-Za-z_][A-Za-z0-9_]*. A table that already exists in the
    database may carry any name SQLite allows (spaces, quotes,
    leading digits): it is matched against ``sqlite_master`` and
    quote-escaped before SQL is built, and its columns must match
    the existing schema exactly, so an agent still cannot smuggle
    SQL through an identifier. Values are always bound parameters,
    never interpolated. Hashing and rollback must cover the whole
    database the user actually has; refusing a pre-existing
    ``order items`` table crashed canonical() instead of recording
    it.
  - Internal sqlite_* tables are excluded from table snapshots,
    with one exception: sqlite_sequence, the AUTOINCREMENT counter
    table, is canonical state. Excluding it let an agent consume
    ids (or rewrite the counter directly, arming id reuse or
    exhaustion) and still report a hash-identical rollback. The
    Guard snapshots the counter for every touched table and
    rollback rewinds it, unless a concurrent change moved it
    after the agent's after-image, which is preserved and
    reported like any other concurrent edit. Counters in
    ATTACHed databases are hashed only, like the rest of their
    state. Other sqlite_* tables (sqlite_stat1 planner stats)
    stay excluded.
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

import re
import sqlite3
from pathlib import Path
from typing import Any, Optional

from ._canonical import canonical_json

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


def _quote(name: str) -> str:
    """Quote an identifier for SQL, escaping embedded quotes. Used
    for names read back from the schema, which may contain anything
    SQLite allows; a name that was never validated against the
    existing schema must not reach SQL through here alone."""
    return '"' + name.replace('"', '""') + '"'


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
        # Child-row changes a foreign-key cascade caused while deleting
        # or dropping each parent table, keyed by the parent: a list of
        # (child table, rows the cascade removed, rows it left behind).
        # Restoring the parent undoes them; without this, rollback
        # brought the parent back while its cascaded children stayed
        # deleted (or their foreign keys stayed nulled).
        self._cascade_undo: dict[str, list[tuple[str, list[dict], list[dict]]]] = {}
        # Rowids seen for each (table, row content), so a restored
        # row can reclaim its original rowid instead of landing at
        # the end under a fresh one. History, not last-seen state:
        # reads after the agent's delete no longer contain the row,
        # and its rowid must survive until rollback asks for it.
        self._seen_rowids: dict[str, dict[str, list[int]]] = {}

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

    def _exists(self, table: Any) -> bool:
        """True for a real user table in the database, whatever its
        name. Internal sqlite_* tables stay outside the adapter
        even though they exist."""
        return (
            isinstance(table, str)
            and not table.lower().startswith("sqlite_")
            and self._schema_sql(table) is not None
        )

    def _fk_child_tables(self, table: str) -> list[str]:
        """Tables that reference ``table`` through a foreign key,
        transitively (a cascade into a child can cascade further),
        parents before children. The table itself is excluded: a
        self-referencing cascade lands in the table the caller already
        snapshots."""
        children: dict[str, list[str]] = {}
        for name in self.table_names():
            for fk in self._conn.execute(f"PRAGMA foreign_key_list({_quote(name)})"):
                children.setdefault(fk[2], []).append(name)
        ordered: list[str] = []
        seen = {table}
        queue = [table]
        while queue:
            current = queue.pop(0)
            for child in children.get(current, []):
                if child not in seen:
                    seen.add(child)
                    ordered.append(child)
                    queue.append(child)
        return ordered

    def _cascade_before(self, table: str) -> dict[str, list[dict]]:
        return {
            child: self.get_table(child) or []
            for child in self._fk_child_tables(table)
        }

    def _cascade_after(self, table: str, before: dict[str, list[dict]]) -> None:
        for child, prior_rows in before.items():
            current = self.get_table(child)
            if current is None:
                continue
            removed = list(prior_rows)
            added: list[dict] = []
            for row in current:
                if self._remove_exact(removed, row):
                    pass
                else:
                    added.append(row)
            if removed or added:
                self._cascade_undo.setdefault(table, []).append(
                    (child, removed, added)
                )

    def has_cascade_undo(self, table: str) -> bool:
        """True while child-row cascade changes from ``table`` are
        still waiting to be undone. Rollback asks because the parent
        can already be back at its prior rows (the agent re-inserted
        what it deleted) while its cascaded children are still gone."""
        return bool(self._cascade_undo.get(table))

    def _pk_columns(self, table: str) -> list[str]:
        rows = self._conn.execute(f"PRAGMA table_info({_quote(table)})").fetchall()
        return [r[1] for r in sorted(rows, key=lambda r: r[5]) if r[5]]

    def _undo_cascade(self, table: str) -> None:
        """Undo child-row changes cascades from ``table`` caused.
        Added rows (the SET NULL / SET DEFAULT rewrites) are deleted
        only while still present exactly, and removed rows reinserted
        only while still missing, so concurrent human edits to child
        rows are preserved; anything that cannot be restored is left
        for canonical() to report as a hash mismatch."""
        pending = self._cascade_undo.pop(table, [])
        # A rewritten row (SET NULL / SET DEFAULT) is updated back in
        # place when its primary key identifies the original: deleting
        # it to reinsert the original would cascade into ITS children
        # and destroy rows the original cascade never touched. The
        # update only lands while the row still matches its
        # post-cascade state exactly.
        rewritten: list[tuple[str, list[dict], list[dict]]] = []
        for child, removed, added in pending:
            if self._schema_sql(child) is None:
                rewritten.append((child, removed, added))
                continue
            pk = self._pk_columns(child)
            columns = self._columns(child)
            still_removed = list(removed)
            still_added: list[dict] = []
            for row in added:
                original = None
                if pk and all(row.get(c) is not None for c in pk):
                    for candidate in still_removed:
                        if all(
                            canonical_json(candidate.get(c))
                            == canonical_json(row.get(c))
                            for c in pk
                        ):
                            original = candidate
                            break
                if original is None:
                    still_added.append(row)
                    continue
                self._remove_exact(still_removed, original)
                set_cols = [c for c in columns if c not in pk]
                clauses, params = self._exact_clauses(columns, row)
                try:
                    self._conn.execute(
                        f"UPDATE {_quote(child)} SET "
                        + ", ".join(f"{_quote(c)} = ?" for c in set_cols)
                        + f' WHERE {" AND ".join(clauses)}',
                        [original.get(c) for c in set_cols] + params,
                    )
                except sqlite3.Error:
                    pass
            rewritten.append((child, still_removed, still_added))
        pending = rewritten
        # Deletes first (a rewritten row holds the primary key its
        # original needs), then inserts parents before children.
        for child, _removed, added in pending:
            if self._schema_sql(child) is None:
                continue
            current = self._rows_with_rowids(child)
            for row in added:
                pair = self._take_exact_pair(current, row)
                if pair is not None:
                    try:
                        self._delete_exact(child, pair)
                    except sqlite3.Error:
                        pass
        for child, removed, _added in pending:
            if self._schema_sql(child) is None:
                continue
            current = self.get_table(child) or []
            columns = self._columns(child)
            for row in removed:
                if self._remove_exact(current, row):
                    continue
                try:
                    self._insert_restored(child, columns, row)
                except sqlite3.Error:
                    pass

    def _shadow_tables(self, schema: str = "main") -> set[str]:
        """Shadow tables backing virtual tables (ft_data, ft_idx,
        rt_node, ...). SQLite creates them with a quoted name in
        their CREATE TABLE statement and a ``<vtab>_<suffix>`` name;
        a user table that merely shares the prefix keeps its own
        unquoted statement and is not a shadow. Shadows are storage
        for the virtual table's rows, which are snapshotted and
        restored directly, so enumerating or hashing shadow bytes
        only false-alarms an exact restore (an FTS5 index rebuilt
        from the same rows is not byte-identical)."""
        quoted_schema = '"' + schema.replace('"', '""') + '"'
        rows = self._conn.execute(
            f"SELECT name, sql FROM {quoted_schema}.sqlite_master "
            "WHERE type='table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        vtabs = [
            name
            for name, sql in rows
            if sql and sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE")
        ]
        shadows: set[str] = set()
        for name, sql in rows:
            if not sql:
                continue
            for vtab in vtabs:
                if not name.startswith(vtab + "_"):
                    continue
                quoted = re.match(
                    r"(?is)CREATE TABLE\s+(['\"`])" + re.escape(name) + r"\1\s*\(",
                    sql.lstrip(),
                ) or re.match(
                    r"(?is)CREATE TABLE\s+\[" + re.escape(name) + r"\]\s*\(",
                    sql.lstrip(),
                )
                if quoted:
                    shadows.add(name)
                break
        return shadows

    def _views(self) -> dict[str, Optional[str]]:
        rows = self._conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='view' ORDER BY name"
        ).fetchall()
        return {r[0]: r[1] for r in rows}

    def _view_triggers(self) -> dict[str, Optional[str]]:
        # INSTEAD OF triggers live on views, not tables, so the
        # per-table dependent capture never sees them.
        rows = self._conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type='trigger' "
            "AND tbl_name IN (SELECT name FROM sqlite_master "
            "WHERE type='view') ORDER BY name"
        ).fetchall()
        return {r[0]: r[1] for r in rows}

    def table_names(self) -> list[str]:
        rows = self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        shadows = self._shadow_tables()
        return [r[0] for r in rows if r[0] not in shadows]

    def _columns(self, table: str) -> list[str]:
        return [r[1] for r in self._conn.execute(f"PRAGMA table_info({_quote(table)})")]

    @staticmethod
    def _row_key(row: dict) -> str:
        # Type-faithful: Python equality equates 1 with 1.0 (and
        # Decimal('1.0') with Decimal('1.00')), but the canonical
        # encoding the hash uses does not, so row matching must not
        # either or a variant row is taken for the original.
        return canonical_json(row)

    @classmethod
    def _remove_exact(cls, rows: list[dict], row: dict) -> bool:
        key = cls._row_key(row)
        for index, candidate in enumerate(rows):
            if cls._row_key(candidate) == key:
                del rows[index]
                return True
        return False

    @classmethod
    def _take_exact_pair(
        cls, pairs: list[tuple[Optional[int], dict]], row: dict
    ) -> Optional[tuple[Optional[int], dict]]:
        key = cls._row_key(row)
        for index, pair in enumerate(pairs):
            if cls._row_key(pair[1]) == key:
                return pairs.pop(index)
        return None

    @staticmethod
    def _exact_clauses(
        columns: list[str], row: dict
    ) -> tuple[list[str], list[Any]]:
        # Value matching that cannot equate distinct stored values:
        # BINARY collation overrides a NOCASE/RTRIM column, and
        # typeof() separates 1 from 1.0 from '1' from b'1', all of
        # which plain ``=`` (with column affinity) can equate.
        clauses: list[str] = []
        params: list[Any] = []
        for col in columns:
            value = row.get(col)
            if value is None:
                clauses.append(f"{_quote(col)} IS NULL")
            else:
                clauses.append(
                    f"{_quote(col)} COLLATE BINARY = ? "
                    f"AND typeof({_quote(col)}) = typeof(?)"
                )
                params.extend([value, value])
        return clauses, params

    @staticmethod
    def _rowid_alias(columns: list[str]) -> Optional[str]:
        # rowid, _rowid_, and oid are the same hidden column under
        # three names; a real column can shadow any of them, so use
        # the first name the table does not claim for itself.
        claimed = {c.lower() for c in columns}
        for alias in ("rowid", "_rowid_", "oid"):
            if alias not in claimed:
                return alias
        return None

    def _remember_rowids(self, table: str, rows: list[dict], rowids: list) -> None:
        seen = self._seen_rowids.setdefault(table, {})
        for row, rowid in zip(rows, rowids):
            if not isinstance(rowid, int):
                continue
            known = seen.setdefault(self._row_key(row), [])
            if rowid not in known:
                known.append(rowid)
        # Bound the history: oldest row contents are forgotten
        # first, and a forgotten rowid only costs the exact-order
        # restore, never correctness of the rows themselves.
        while len(seen) > 50000:
            seen.pop(next(iter(seen)))

    def _insert_restored(self, table: str, columns: list[str], row: dict) -> None:
        """Insert a row rollback is bringing back, reclaiming its
        original rowid when one is remembered and still free. A
        table with a real column shadowing rowid/_rowid_/oid, a
        WITHOUT ROWID table, and a rowid a concurrent row now
        holds all fall back to a plain insert under a fresh rowid;
        canonical() then reports the divergence instead of the
        restore crashing or stealing the rowid."""
        cols = [c for c in columns if c in row]
        alias = self._rowid_alias(columns)
        remembered = []
        if alias is not None:
            try:
                remembered = self._seen_rowids.get(table, {}).get(
                    self._row_key(row), []
                )
            except TypeError:
                remembered = []
        for rowid in remembered:
            try:
                taken = self._conn.execute(
                    f"SELECT 1 FROM {_quote(table)} WHERE {alias} = ?", (rowid,)
                ).fetchone()
            except sqlite3.Error:
                break
            if taken:
                continue
            try:
                self._conn.execute(
                    f"INSERT INTO {_quote(table)} ({alias}"
                    + "".join(f", {_quote(c)}" for c in cols)
                    + ") VALUES (?" + ", ?" * len(cols) + ")",
                    [rowid] + [row[c] for c in cols],
                )
                return
            except sqlite3.IntegrityError as exc:
                if "rowid" not in str(exc):
                    raise
                # A concurrent row took the rowid between the check
                # and the insert; try the next remembered one.
                continue
            except sqlite3.Error:
                break
        self._conn.execute(
            f"INSERT INTO {_quote(table)} "
            f'({", ".join(_quote(c) for c in cols)}) '
            f'VALUES ({", ".join("?" for _ in cols)})',
            [row[c] for c in cols],
        )

    def get_table(self, table: str) -> Optional[list[dict]]:
        """Rows as dicts in rowid order, or None if no such table.
        Any existing table is readable, whatever its name; a name
        that matches no table is simply absent, never SQL."""
        if not self._exists(table):
            return None
        return [row for _rowid, row in self._rows_with_rowids(table)]

    def _rows_with_rowids(
        self, table: str
    ) -> list[tuple[Optional[int], dict]]:
        """(rowid, row) pairs in rowid order; rowid is None for a
        WITHOUT ROWID table or one shadowing every rowid alias.
        Restore deletes excess rows by this rowid: it names the
        exact row instance, where a value match can equate a
        collation or numeric-type variant with the original."""
        columns = self._columns(table)
        alias = self._rowid_alias(columns)
        if alias is not None:
            # The result alias must not claim a real column's name:
            # dict(row) keeps only one value per name, so a table
            # with its own __txguard_rowid column lost that column
            # from every snapshot and hash.
            claimed = {c.lower() for c in columns}
            result_alias = "__txguard_rowid"
            while result_alias in claimed:
                result_alias += "_"
            try:
                cur = self._conn.execute(
                    f"SELECT {alias} AS {_quote(result_alias)}, * FROM {_quote(table)} "
                    f"ORDER BY {alias}"
                )
                fetched = [dict(r) for r in cur.fetchall()]
                rowids = [r.pop(result_alias) for r in fetched]
                self._remember_rowids(table, fetched, rowids)
                return list(zip(rowids, fetched))
            except sqlite3.OperationalError:
                # WITHOUT ROWID table: no rowid to order by or keep.
                pass
        cur = self._conn.execute(f"SELECT * FROM {_quote(table)}")
        return [(None, dict(r)) for r in cur.fetchall()]

    @property
    def tables(self) -> dict[str, list[dict]]:
        """MockDB-compatible view. Fresh dict; mutating it changes
        nothing in the database."""
        return {name: self.get_table(name) or [] for name in self.table_names()}

    def _header_state(self, schema: str = "main") -> dict[str, Any]:
        # user_version and application_id are the two header fields
        # SQLite reserves for the application; user_version is where
        # migration tools record the schema version. Neither is a
        # table, so table hashing alone let a concurrent migration
        # bump pass as a hash-identical rollback. The persistent
        # storage settings join them: journal mode (WAL lives in
        # the file header), page size, encoding, and auto-vacuum
        # mode. None is a table either, so an outside WAL flip or
        # a VACUUM that landed a new page size changed the file's
        # durability and layout contract under a hash-identical
        # report. Per-connection pragmas (synchronous, cache
        # size, secure_delete) are session state and stay out.
        quoted = '"' + schema.replace('"', '""') + '"'
        # The pager caches journal mode, page size, and
        # auto-vacuum per connection and only notices an outside
        # change once a read touches the database; a pragma read
        # on its own returns the stale cached value. Touch the
        # schema first so the values below are the file's, not
        # this connection's memory of them.
        self._conn.execute(
            f"SELECT count(*) FROM {quoted}.sqlite_master"
        ).fetchone()
        return {
            name: self._conn.execute(
                f"PRAGMA {quoted}.{name}"
            ).fetchone()[0]
            for name in (
                "user_version",
                "application_id",
                "journal_mode",
                "page_size",
                "encoding",
                "auto_vacuum",
            )
        }

    def _sequences(self, schema: str = "main") -> dict[str, list]:
        # sqlite_sequence holds one counter row per AUTOINCREMENT
        # table, created lazily on first insert. It has no unique
        # constraint, so a tampered database can carry duplicate
        # rows for one table; keep every value, in rowid order, so
        # the hash and the restore are exact rather than assumed.
        quoted = '"' + schema.replace('"', '""') + '"'
        exists = self._conn.execute(
            f"SELECT 1 FROM {quoted}.sqlite_master "
            "WHERE type='table' AND name='sqlite_sequence'"
        ).fetchone()
        if exists is None:
            return {}
        sequences: dict[str, list] = {}
        for name, seq in self._conn.execute(
            f"SELECT name, seq FROM {quoted}.sqlite_sequence "
            "ORDER BY rowid"
        ):
            sequences.setdefault(name, []).append(seq)
        return sequences

    def get_sequence(self, table: str) -> list:
        """AUTOINCREMENT counter values for ``table`` (usually zero
        or one). The Guard snapshots this beside the rows so
        rollback can rewind ids the agent consumed."""
        return self._sequences().get(table, [])

    def set_sequence(self, table: str, values: list) -> None:
        """Restore ``table``'s AUTOINCREMENT counter to exactly
        ``values``. Rewinding below the largest live id is safe:
        SQLite assigns max(counter, max rowid) + 1, so a preserved
        concurrent row can never be collided with."""
        if not self._sequences() and not values:
            return
        self._conn.execute(
            "DELETE FROM sqlite_sequence WHERE name = ?", (table,)
        )
        for value in values:
            self._conn.execute(
                "INSERT INTO sqlite_sequence (name, seq) VALUES (?, ?)",
                (table, value),
            )
        self._conn.commit()

    def _attached_state(self) -> dict[str, Any]:
        # sqlite_master only describes the main database, so tables
        # in an ATTACHed database were invisible to the hash: a
        # change there passed rollback as hash-identical. The
        # adapter cannot mutate attached schemas (its identifiers
        # name main tables only), so their full state is hashed and
        # an outside change is preserved and reported, like a
        # human-dropped view. Temp is connection-local scratch and
        # stays unhashed.
        state: dict[str, Any] = {}
        for _seq, schema, _file in self._conn.execute(
            "PRAGMA database_list"
        ).fetchall():
            if schema in ("main", "temp"):
                continue
            quoted = '"' + schema.replace('"', '""') + '"'
            master = self._conn.execute(
                f"SELECT type, name, tbl_name, sql FROM "
                f"{quoted}.sqlite_master ORDER BY type, name"
            ).fetchall()
            shadows = self._shadow_tables(schema)
            tables: dict[str, list[dict]] = {}
            for type_, name, _tbl, _sql in master:
                if (
                    type_ != "table"
                    or name.startswith("sqlite_")
                    or name in shadows
                ):
                    continue
                qualified = f'{quoted}."{name.replace(chr(34), chr(34) * 2)}"'
                try:
                    cur = self._conn.execute(
                        f"SELECT * FROM {qualified} ORDER BY rowid"
                    )
                except sqlite3.OperationalError:
                    # WITHOUT ROWID table: no rowid to order by.
                    cur = self._conn.execute(f"SELECT * FROM {qualified}")
                tables[name] = [dict(r) for r in cur.fetchall()]
            state[schema] = {
                "schemas": {
                    name: sql
                    for type_, name, _tbl, sql in master
                    if type_ == "table" and not name.startswith("sqlite_")
                },
                "dependents": {
                    name: [
                        sql
                        for type_, _n, tbl, sql in master
                        if type_ in ("index", "trigger")
                        and tbl == name
                        and sql is not None
                    ]
                    for name in tables
                },
                "views": {
                    name: sql
                    for type_, name, _tbl, sql in master
                    if type_ == "view"
                },
                "view_triggers": {
                    name: sql
                    for type_, name, tbl, sql in master
                    if type_ == "trigger"
                    and tbl
                    in {
                        n for t, n, _b, _s in master if t == "view"
                    }
                },
                "header": self._header_state(schema),
                "sequences": self._sequences(schema),
                "tables": tables,
            }
        return state

    def canonical(self) -> str:
        schemas = {name: self._schema_sql(name) for name in self.table_names()}
        dependents = {
            name: self._dependent_sql(name) for name in self.table_names()
        }
        return canonical_json(
            {
                "schemas": schemas,
                "dependents": dependents,
                "views": self._views(),
                "view_triggers": self._view_triggers(),
                "header": self._header_state(),
                "sequences": self._sequences(),
                "attached": self._attached_state(),
                "tables": self.tables,
            }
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
                cols.append(f"{_quote(key)} {_infer_type(value)}")
        self._conn.execute(f"CREATE TABLE {_quote(table)} ({', '.join(cols)})")

    def insert_row(self, table: str, row: dict) -> None:
        if not isinstance(row, dict):
            raise ValueError("row must be a dict of column -> value")
        if not self._exists(table):
            # Creating a table is where the strict identifier rule
            # applies; an existing table keeps whatever name and
            # column names the database already has.
            _check_ident(table)
            self._create_table(table, row)
            self._dropped_schemas.pop(table, None)
            self._dropped_dependents.pop(table, None)
        cols = [c for c in row if c in self._columns(table)]
        unknown = [c for c in row if c not in cols]
        if unknown:
            raise ValueError(
                f"unknown column(s) {unknown} for table {table!r}; "
                f"columns are {self._columns(table)}"
            )
        if cols:
            sql = (
                f"INSERT INTO {_quote(table)} ({', '.join(_quote(c) for c in cols)}) "
                f'VALUES ({", ".join("?" for _ in cols)})'
            )
            self._conn.execute(sql, [row[c] for c in cols])
        else:
            self._conn.execute(f"INSERT INTO {_quote(table)} DEFAULT VALUES")
        self._conn.commit()

    def delete_rows(
        self, table: str, where_key: Optional[str] = None, where_value: Any = None
    ) -> int:
        """Delete matching rows; returns how many were removed."""
        if not self._exists(table):
            _check_ident(table)
            return 0
        cascade_before = self._cascade_before(table)
        if where_key is None:
            cur = self._conn.execute(f"DELETE FROM {_quote(table)}")
        else:
            if where_key not in self._columns(table):
                raise ValueError(
                    f"unknown column {where_key!r} for table {table!r}; "
                    f"columns are {self._columns(table)}"
                )
            if where_value is None:
                cur = self._conn.execute(
                    f"DELETE FROM {_quote(table)} WHERE {_quote(where_key)} IS NULL"
                )
            else:
                cur = self._conn.execute(
                    f"DELETE FROM {_quote(table)} WHERE {_quote(where_key)} = ?",
                    (where_value,),
                )
        self._conn.commit()
        self._cascade_after(table, cascade_before)
        return cur.rowcount

    def drop_table(self, table: str) -> int:
        """Drop a table, capturing its schema for rollback. Returns the
        row count destroyed (0 if the table did not exist)."""
        if not self._exists(table):
            _check_ident(table)
            return 0
        schema = self._schema_sql(table)
        n = len(self.get_table(table) or [])
        self._dropped_schemas[table] = schema
        cascade_before = self._cascade_before(table)
        self._conn.execute(f"DROP TABLE {_quote(table)}")
        self._conn.commit()
        self._cascade_after(table, cascade_before)
        return n

    def set_table(self, table: str, rows: list[dict]) -> None:
        """Compensating restore: make the table contain exactly ``rows``
        by deleting only excess rows and inserting only missing ones.
        Untouched rows keep their rowids; triggers fire only on rows
        that actually change."""
        dependents: list[str] = []
        if not self._exists(table):
            schema = self._dropped_schemas.pop(table, None)
            if schema is not None:
                self._conn.execute(schema)
                dependents = self._dropped_dependents.pop(table, [])
            elif rows:
                _check_ident(table)
                self._create_table(table, rows[0])
            else:
                # Restoring an empty table that never had a captured
                # schema: nothing to recreate rows into.
                _check_ident(table)
                self._conn.execute(f"CREATE TABLE {_quote(table)} (\"id\" INTEGER)")
        current = self._rows_with_rowids(table)
        # Multiset diff by canonical key: identical duplicates are
        # handled by count, and a type variant (1.0 for 1) is a
        # different row, never a match for the original.
        wanted: dict[str, int] = {}
        for row in rows:
            key = self._row_key(row)
            wanted[key] = wanted.get(key, 0) + 1
        excess: list[tuple[Optional[int], dict]] = []
        present: dict[str, int] = {}
        for pair in current:
            key = self._row_key(pair[1])
            present[key] = present.get(key, 0) + 1
            if wanted.get(key, 0) > 0:
                wanted[key] -= 1
            else:
                excess.append(pair)
        missing: list[dict] = []
        for row in rows:
            key = self._row_key(row)
            if present.get(key, 0) > 0:
                present[key] -= 1
            else:
                missing.append(row)
        columns = self._columns(table)
        for pair in excess:
            self._delete_exact(table, pair, columns)
        for row in missing:
            self._insert_restored(table, columns, row)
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
        # Child rows a foreign-key cascade removed or rewrote when the
        # agent deleted/dropped this table come back with it, after the
        # parent rows they reference exist again.
        self._undo_cascade(table)
        self._conn.commit()

    def _delete_exact(
        self,
        table: str,
        pair: tuple[Optional[int], dict],
        columns: Optional[list[str]] = None,
    ) -> None:
        """Delete the exact row instance read as ``pair``. The
        rowid names it unambiguously (even -0.0 from 0.0, which no
        SQL predicate separates); without one, fall back to the
        exact value match. A rowid a trigger or cascade already
        removed deletes nothing, where a value match might have
        taken a surviving variant instead."""
        rowid, row = pair
        alias = self._rowid_alias(self._columns(table))
        if rowid is not None and alias is not None:
            try:
                self._conn.execute(
                    f"DELETE FROM {_quote(table)} WHERE {alias} = ?",
                    (rowid,),
                )
                return
            except sqlite3.OperationalError:
                pass
        self._delete_one(table, columns or self._columns(table), row)

    def _delete_one(self, table: str, columns: list[str], row: dict) -> None:
        clauses, params = self._exact_clauses(columns, row)
        where = " AND ".join(clauses) if clauses else "1=1"
        alias = self._rowid_alias(columns)
        try:
            if alias is None:
                raise sqlite3.OperationalError("rowid fully shadowed")
            self._conn.execute(
                f"DELETE FROM {_quote(table)} WHERE {alias} IN "
                f"(SELECT {alias} FROM {_quote(table)} WHERE {where} LIMIT 1)",
                params,
            )
        except sqlite3.OperationalError:
            # WITHOUT ROWID: the primary key makes the full-row match
            # unique, so a plain delete removes at most one row.
            self._conn.execute(f"DELETE FROM {_quote(table)} WHERE {where}", params)

    def close(self) -> None:
        self._conn.close()


# Alias matching the MockDB naming.
SQLiteDB = SQLiteAdapter
