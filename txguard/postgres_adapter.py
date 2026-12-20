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
  - Identifiers for tables the adapter creates (and the schema it
    is pointed at) must match [A-Za-z_][A-Za-z0-9_]*. A table that
    already exists in the database may carry any name Postgres
    allows (spaces, quotes, leading digits): it is matched against
    the catalog and quote-escaped before SQL is built, and its
    columns must match the existing schema exactly, so an agent
    still cannot smuggle SQL through an identifier. Values are
    always bound parameters (%s), never interpolated. Hashing and
    rollback must cover the whole database the user actually has;
    refusing a pre-existing ``order items`` table crashed
    canonical() instead of recording it.
  - The adapter commits after every mutation so a second connection
    (the human, another process) sees agent writes immediately, which
    is what makes concurrent-edit detection at rollback time
    meaningful. A failed statement rolls the connection back so one
    error does not poison every later call with an aborted
    transaction. Read-only queries outside a mutation commit their
    transaction too: a snapshot read left open holds ACCESS SHARE
    locks that block another connection's DROP TABLE / DROP
    SEQUENCE until the adapter happens to write again.
  - Restore writes fire triggers and foreign-key actions on the rows
    they touch, exactly like any other write.
  - Deleting a parent row cascades into child tables (ON DELETE
    CASCADE removes child rows, SET NULL / SET DEFAULT rewrites
    them). Those child changes are diffed around the delete and
    undone when the parent is restored: only rows still in their
    post-cascade state are touched, so a concurrent human edit to a
    child row is preserved and surfaces as a hash mismatch instead
    of being overwritten. (DROP TABLE of a referenced parent fails
    in Postgres without CASCADE, so there is no drop cascade to
    undo; the same diffing wraps it for symmetry.)

Honest limits, wider than SQLite's:
  - A dropped table is recreated from captured column names, exact
    deparsed types (arrays, enums, domains, and precision included,
    via pg_catalog's format_type) and non-default collations,
    NOT NULL, column defaults, and the primary key,
    and its indexes, foreign-key / check / unique / exclusion
    constraints, and triggers are recreated after its rows (so a
    trigger does not fire on the restore itself). A dependent that
    cannot be recreated (concurrent rows now violate a unique index,
    a referenced parent is still missing), or one a human dropped
    concurrently, is left absent and reported as a hash mismatch,
    never silently reversed. Row security (enabled / forced, and
    every policy) and table and column grants are captured and
    recreated the same way, after the rows, so a forced policy
    cannot filter the restore itself; the enabled / forced flags
    replay with ONLY, because without it they recurse to
    descendant tables and restoring a partitioned parent enabled
    on the parent alone flipped its partitions to enabled /
    forced as well (each partition's own flags replay with its
    dependents). The grantor of a grant is
    not preserved (recreated grants are granted by the adapter's
    connection), so a privilege granted by several grantors
    captures as the one effective privilege, grantable if any
    grantor made it so. The table's owner is captured too and handed
    back after the dependents, so owner-implicit privileges
    follow the original owner, not the adapter's role; handing
    ownership over needs membership in that role (or superuser),
    and where the adapter cannot, the table stays adapter-owned
    and the owner in the captured schema reports a hash mismatch
    instead of a silent claim. Table and column comments are
    captured and recreated the same way, so schema documentation
    survives a drop-undo and a concurrent human comment edit
    reports a hash mismatch instead of being silently reversed.
    Dependent-object comments (indexes, constraints including
    the primary key, triggers, rules, and policies) are
    captured the same way: they die with their objects on
    DROP, so a drop-undo recreated every dependent
    undocumented while rollback claimed hash-identical, and a
    human comment edit on a surviving dependent changed no
    rows, so canonical() called the schema identical. They
    replay last among the dependents, once every object they
    describe exists again; one whose object could not be
    recreated fails there and reports as a hash mismatch. The
    primary-key constraint itself joins the captured
    constraints for this, and its name is captured with it:
    CREATE TABLE spells the captured name, so a custom-named
    primary key (a renamed partition clone, one that predated
    the attach, or a clone pushed to a suffixed name by a
    local index occupying the auto-generated one) comes back
    under its own name instead of the auto-generated one,
    while a human rename on a surviving table reports a hash
    mismatch. A name a human took for another relation after
    the drop falls back to the unnamed form, which canonical()
    reports the same way.
    Physical table settings (unlogged persistence, tablespace,
    access method, and storage parameters such as fillfactor and
    autovacuum tuning) are captured and replayed first among the
    dependents, before indexes and triggers are recreated; a
    temporary table cannot be recreated that way and reports a
    hash mismatch instead. Every replayed ALTER that can recurse
    to descendant tables (unlogged, access method, storage
    parameters, replica identity, and column storage /
    compression / statistics, like the row-security flags) is
    spelled with ONLY, so restoring a parent tuned on its own
    does not flip its reattached partitions or inheritance
    children to the parent's settings; each descendant's own
    settings replay with its dependents. Tablespace and owner
    never recurse and keep the plain form. Inheritance and partitioning are
    captured too: a dropped partition or inheritance child is
    reattached to its parent (bound included), a dropped
    partitioned table is recreated with its partition key and
    its partitions reattached before its rows are restored (so
    they route), and a concurrent human attach / detach /
    inherit change reports a hash mismatch instead of being
    silently reversed. Publication membership is captured too:
    a table explicitly added to a logical-replication
    publication (row filter and column list included, on
    Postgres 15+) is re-added after a drop-undo, or the
    recreated table would silently stop replicating; implicit
    membership through FOR ALL TABLES or FOR TABLES IN SCHEMA
    rejoins on its own and is captured only so a concurrent
    human publication change reports a hash mismatch. Re-adding
    needs ownership of the publication as well as the table;
    where the adapter lacks it, the table stays unpublished and
    the mismatch is reported. A captured sequence's own
    publication membership (Postgres 19+, where sequences can
    join publications at all) is captured the same
    way: an owned sequence dies with its table and is re-added
    when recreated, a shared sequence that survived the drop
    keeps whatever a human did to its membership (reported as
    a mismatch, never silently reversed), and FOR ALL
    SEQUENCES membership rejoins on its own. A captured
    sequence's own ACL and comment are captured the same way:
    an owned sequence recreated plain leaves the app role that
    held USAGE unable to draw ids while rollback claimed
    hash-identical, so both replay for a sequence rollback
    recreates, and a human grant / revoke / comment edit on a
    surviving sequence is a hash mismatch. A captured
    sequence's owner is captured the same way. Only a
    non-owned (shared) sequence can carry an owner apart from
    the table owner (Postgres refuses to change a linked
    sequence's owner; it follows the table), and a shared
    sequence rollback recreates came back adapter-owned while
    rollback claimed hash-identical. The owner statement
    replays only for a non-owned sequence rollback recreates,
    after the advance (which needs the adapter's privileges
    on it); a human owner change on a surviving sequence is a
    hash mismatch, never silently reversed.
    Foreign tables
    are captured too: they used to be invisible to the adapter
    (information_schema reports them as FOREIGN, not BASE
    TABLE), so dropping one destroyed its definition while
    rollback claimed hash-identical. The server, table options,
    and column options join the captured schema and a drop-undo
    recreates the foreign table; the rows live on the remote
    side, so dropping the definition does not delete them and
    they read back the same. Rollback never writes foreign
    rows: a row the agent inserted or deleted through the
    wrapper is not undone, and because the rows are in
    canonical() that reports as a hash mismatch instead of a
    silent claim. A human option change on a surviving foreign
    table is likewise a mismatch, never silently reversed.
    Table rules (pg_rewrite, the _RETURN view rule excluded) are
    captured too: a DO INSTEAD rule rewrites or swallows writes
    outright, so a drop-undo that lost it while claiming
    hash-identical would silently change what every later write
    does, and a human adding or dropping a rule on a surviving
    table changed no rows, so canonical() called the schema
    identical. Rules replay with the dependents, after the rows,
    so a DO INSTEAD rule cannot swallow the restore itself.
    Trigger and rule firing state (tgenabled / ev_enabled) is
    captured too: the deparsed definitions carry none of it, so
    a disabled, replica-only, or always trigger or rule came
    back origin-enabled on drop-undo, and a human enable /
    disable on a surviving table was invisible to canonical().
    Non-origin states replay as ALTER TABLE ONLY ... TRIGGER /
    RULE right after the definition (without ONLY, the trigger
    form propagates to cloned partition triggers).
    Partitioned-index attachment is captured too:
    pg_get_indexdef spells a partitioned index ON ONLY and says
    nothing about which partition indexes are attached to it
    (that lives in pg_inherits), so a drop-undo recreated the
    parent index invalid and each partition index standalone,
    unattached, while rollback claimed hash-identical: a unique
    partitioned index silently stopped enforcing uniqueness
    across partitions. Captured attachments replay as ALTER
    INDEX ... ATTACH PARTITION after every dependent index
    exists (parent and partitions), before the owner handover,
    and canonical() covers them, so a human detach on a
    surviving table is a hash mismatch, never silently
    reversed. Constraint-backed indexes need none of this:
    re-adding the constraint on the parent recreates its
    partition indexes attached. Partition constraint clones
    (conparentid) are captured the same way: re-adding the
    parent constraint recreates each clone, so replaying a
    clone's own definition only collided with it, and a
    check / foreign-key clone validated on its partition
    alone under a NOT VALID parent came back NOT VALID while
    rollback reported a mismatch it could have restored
    exactly. A clone replays no ADD CONSTRAINT; a validated
    one replays VALIDATE CONSTRAINT instead, and the parent
    linkage joins canonical(), so a human validating a clone
    on a surviving table is a hash mismatch. A check
    constraint added on an inheritance child first and then
    on its parent merges instead of cloning: it stays local
    and keeps its own validation state under a NOT VALID
    parent, gaining only an inheritance count. Capture
    linked check clones only when conislocal was false, so a
    merged constraint looked purely local, and drop-undo
    re-inherited before replaying it: INHERIT refuses a child
    missing the parent's check constraint, so the re-inherit
    failed and the constraint came back purely local with no
    inheritance count, while rollback reported a mismatch it
    could have restored exactly. An inherited check
    constraint therefore
    replays its own definition before the table re-inherits
    (INHERIT refuses a child missing the parent's check
    constraints, and merges a matching local one), which
    restores a merged constraint exactly; a purely inherited
    clone comes back merged local and inherited instead,
    which canonical() reports as a mismatch rather than
    claiming exact. The linkage and counts join canonical(),
    so a human merge on a surviving table is a hash
    mismatch, never silently reversed. A partition's own
    foreign key stays unlinked (conparentid 0) even under
    the partitioned parent's constraint name when it is
    NOT VALID or differently defined: Postgres does not
    merge it, and the parent FK's clone takes an
    auto-generated name instead. Attaching the recreated
    partition (or re-adding the parent FK) before replaying
    that local FK created the clone under the parent name,
    so the local FK's ADD collided and was swallowed and it
    came back gone while rollback reported a mismatch it
    could have restored exactly. A partition's local
    foreign keys therefore replay before the reattach,
    spelled NOT VALID (a validated matching FK would merge
    into the clone on attach), and a captured-validated one
    validates with the dependents, after the clone exists.
    Unique and exclusion constraints replay before the
    reattach for the same naming reason: a partition's own
    unique or exclusion constraint named like the
    auto-generated name a parent unique clone would take
    pushes the clone to a suffixed name, so attaching first
    created the clone under the plain name and the local
    constraint's ADD collided and was swallowed, and a
    unique or validated foreign-key constraint that
    predated the attach merges into the parent's clone
    under its own custom name, which attaching first
    recreated under the auto-generated or parent name
    instead. A same-named differently defined unique or
    check constraint on a partition cannot exist under a
    partitioned parent at all (Postgres refuses the parent
    addition), and exclusion constraints are not supported
    on partitioned tables, so no clone of either needs
    handling. A partition's plain indexes replay before the
    reattach for the same naming reason: a local index named
    like the auto-generated name a partitioned parent index
    clone would take (<partition>_<columns>_idx) pushes the
    clone to a suffixed name, and a plain or unique index
    that predated the attach merges into the clone under
    its own custom name. Attaching first created the clone
    under the plain auto-generated name, so the local
    index's CREATE collided and was swallowed and the clone
    came back duplicated standalone, or a custom-named clone
    came back auto-named with the custom index standalone
    beside it. Replaying every plain partition index before
    the reattach lets the local index occupy its name and
    the clone merge back under its captured name; the
    captured attach statement then finds it already
    attached and is left for canonical() to confirm. A
    partitioned index on a subpartitioned partition is the
    same shape one level down (renamed clone, pre-attach
    merge, clone suffixed past a local partitioned index
    occupying the auto-generated name): it replays before
    the reattach too, with its own partition indexes
    attached first, because Postgres adopts a matching
    partitioned index on ATTACH only when it is already
    valid and an ON ONLY index is invalid until every
    partition index attaches; replaying it with the
    dependents left a fresh auto-named clone in its place
    and the captured index invalid and standalone.
    Index validity (indisvalid / indisready) is captured too,
    for every index including primary-key and constraint-backed
    ones: a failed CREATE INDEX CONCURRENTLY leaves an invalid
    index the planner ignores and that may enforce nothing, so
    replaying its definition on drop-undo either failed on the
    restored duplicates or silently came back valid and
    enforcing, while rollback claimed hash-identical, and a
    human REINDEX fixing one on a surviving table was invisible
    to canonical(). There is no supported way to recreate an
    index invalid, so an invalid regular index is left absent
    on drop-undo and reported as a hash mismatch. A partitioned
    index is the exception: it is invalid until every partition
    index attaches, so its definition replays and the attach
    replay settles its validity either way.
    Index storage parameters and tablespace are captured too:
    pg_get_indexdef spells a plain index's parameters but never
    its tablespace, and a constraint-backed index replays from
    the constraint definition, which spells neither, so a
    primary key tuned WITH (fillfactor=70) USING INDEX
    TABLESPACE came back at defaults and a plain index in its
    own tablespace came back in the default one while rollback
    claimed hash-identical. Both replay as ALTER INDEX with the
    dependents, and a human retune or move on a surviving table
    is a hash mismatch.
    Extended statistics objects (pg_statistic_ext) are captured
    too: they die with the table on DROP, so a drop-undo that
    lost one silently degraded every later plan the planner
    had tuned with it while rollback claimed hash-identical,
    and a human creating or dropping one on a surviving table
    changed no rows, so canonical() called the schema
    identical. The definition, statistics target, owner, and
    comment replay with the dependents; the built statistics
    themselves are not restored (the next ANALYZE rebuilds
    them, exactly as after a fresh CREATE STATISTICS). The
    schema's own state is hashed too: owner, comment, schema
    grants, and default privileges (schema-scoped and global,
    which decide what grants future objects are born with)
    touch no existing table, so a GRANT ON SCHEMA or an ALTER
    DEFAULT PRIVILEGES left canonical() unchanged while handing
    out access to everything in the schema and everything
    created in it next. That state is reported, never reversed:
    the adapter does not own schema DDL. The database's own
    state is hashed the same way: owner, comment, database
    grants, ALTER DATABASE ... SET settings (database-wide and
    per-role in this database), connection limit, and the
    allow-connections / template flags touch no table or
    schema, so a GRANT CONNECT, CREATE ON DATABASE or an
    ALTER DATABASE SET search_path left canonical() unchanged
    while handing out access to the whole database or
    retuning every future session in it. Reported, never
    reversed, like schema DDL. Views, materialized views, and
    routines (functions, procedures, aggregates) in the schema
    are hashed the same way: table_names() lists base and
    foreign tables only, so replacing a view's query, flipping
    a function to SECURITY DEFINER, or dropping either outright
    left canonical() unchanged. Definitions, owners, comments,
    and grants are captured; extension-member objects are
    excluded, and the extension itself is hashed instead, as
    are event-trigger bindings. The access paths out of and
    into the database are hashed the same way: foreign data
    wrappers, foreign servers, user mappings, publications
    (their definition, not only per-table membership), and
    subscriptions touch no table, so repointing a server at
    another host, handing a mapping a new remote identity,
    narrowing a publication's publish set, or repointing a
    subscription at another publisher left canonical()
    unchanged. Option lists and subscription connection
    strings join only as digests, since they can carry
    passwords. Reported, never reversed: the adapter does not
    own view, routine, or database-object DDL.
    With row security forced, the adapter's own reads are subject
    to the policies like any owner's: rows no policy lets the
    owner see are not in the snapshot.
  - Sequences a column defaults from are captured with the schema.
    Owned ones (serial / identity) die with the table on DROP and
    are recreated before it, or its ``nextval(...)`` default would
    fail to recreate at all; a sequence the column does not own
    (a shared or hand-rolled one) survives the drop, is recreated
    only if it is gone by rollback time, and is never claimed as
    owned, so a later DROP TABLE cannot destroy it for the other
    tables sharing it. An identity column recreates its own
    sequence, so its captured options (start, increment, bounds,
    cache, cycle) are spelled into the identity clause and a
    renamed or moved identity sequence is renamed / moved back;
    recreating it plain lost the tuning while canonical() hashed
    the captured definition. Rollback never rewinds a sequence (future
    auto-assigned ids may skip values the agent consumed), but it
    does advance one past the largest restored value in its
    column, so re-inserting a deleted row with an explicit id
    cannot leave the next default insert colliding with it.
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

import functools
import re
from typing import Any, Callable, Optional

from ._canonical import canonical_json

__all__ = ["PostgresAdapter", "PostgresDB"]

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _row_key(row: Any) -> str:
    """Type-faithful row identity, the same encoding canonical()
    hashes. Python equality equates Decimal("1.0") with
    Decimal("1.00") and -0.0 with 0.0, but Postgres stores those
    as distinct values in an unconstrained numeric / float column
    and the hash tells them apart; rollback matching on Python
    equality took the agent's variant for the original and could
    delete the original while keeping the variant."""
    return canonical_json(row)


def _pop_exact(rows: list, row: Any) -> bool:
    key = _row_key(row)
    for index, candidate in enumerate(rows):
        if _row_key(candidate) == key:
            del rows[index]
            return True
    return False


def _check_ident(name: Any, kind: str = "table") -> str:
    if not isinstance(name, str) or not _IDENT.match(name):
        raise ValueError(
            f"invalid {kind} identifier {name!r}: must match "
            "[A-Za-z_][A-Za-z0-9_]*"
        )
    return name


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _split_qualified(name: str) -> Optional[list[str]]:
    """Split a catalog-deparsed qualified name (``schema.table``,
    each half quoted only where it needs it, embedded quotes
    doubled) back into its parts, or None if it does not parse.
    The parts are catalog names, quote-escaped again wherever SQL
    is built from them."""
    parts: list[str] = []
    i = 0
    while i < len(name):
        if name[i] == '"':
            chars = []
            i += 1
            while i < len(name):
                if name[i] == '"':
                    if name[i + 1 : i + 2] == '"':
                        chars.append('"')
                        i += 2
                    else:
                        i += 1
                        break
                else:
                    chars.append(name[i])
                    i += 1
            else:
                return None
            parts.append("".join(chars))
        else:
            j = name.find(".", i)
            if j == -1:
                j = len(name)
            if j == i:
                return None
            parts.append(name[i:j])
            i = j
        if i < len(name):
            if name[i] != ".":
                return None
            i += 1
            if i == len(name):
                return None
    return parts or None


def _quote_literal(text: str) -> str:
    # COMMENT ON takes a string literal, not a bound parameter, in
    # the statement form the dependents replay uses. The text is
    # the database's own captured comment, never agent input;
    # doubling single quotes is the whole escape under
    # standard_conforming_strings (the default since Postgres 9.1).
    return "'" + text.replace("'", "''") + "'"


def _role_sql(name: Optional[str]) -> str:
    # PUBLIC is a keyword in GRANT / policy role lists, not a role
    # name; pg_policies spells it lowercase, aclexplode as grantee 0.
    if name is None or name.lower() == "public":
        return "PUBLIC"
    return _quote_ident(name)


def _options_sql(options: list) -> str:
    """OPTIONS clause from captured "keyword=value" strings.
    The strings are the catalog's own, never agent input; the
    keyword is still shape-checked and the value quoted as a
    literal. One that does not parse is left out, so canonical()
    reports the mismatch instead of the restore claiming it."""
    parts = []
    for option in options or []:
        keyword, sep, value = str(option).partition("=")
        if not sep or not _IDENT.match(keyword):
            continue
        parts.append(f"{keyword} {_quote_literal(value)}")
    return f" OPTIONS ({', '.join(parts)})" if parts else ""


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


def _mutation(fn):
    """Mark a public write method: reads it makes internally must
    not commit early (that would split the write), while reads
    outside any mutation commit to release their locks."""

    @functools.wraps(fn)
    def wrapper(self, *args, **kwargs):
        self._write_depth += 1
        try:
            return fn(self, *args, **kwargs)
        finally:
            self._write_depth -= 1

    return wrapper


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
        # Child-row changes a foreign-key cascade caused while
        # deleting each parent table, keyed by the parent: a list of
        # (child table, rows the cascade removed, rows it left
        # behind). Restoring the parent undoes them; without this,
        # rollback brought the parent back while its cascaded
        # children stayed deleted (or their foreign keys stayed
        # nulled).
        self._cascade_undo: dict[str, list[tuple[str, list[dict], list[dict]]]] = {}
        self._write_depth = 0
        self._version_num: Optional[int] = None

    # ------------------------------------------------ plumbing

    def _q(self, table: str) -> str:
        return f"{_quote_ident(self.schema)}.{_quote_ident(table)}"

    def _firing_state_sql(
        self, table: str, kind: str, name: str, enabled: str
    ) -> Optional[str]:
        # pg_get_triggerdef / pg_get_ruledef carry no firing
        # state, so a disabled / replica-only / always trigger or
        # rule recreated plain comes back origin-enabled. The
        # origin default recreates itself and needs no statement.
        # ONLY: without it, ENABLE / DISABLE TRIGGER propagates
        # to cloned partition triggers, flipping partitions tuned
        # on their own; each partition's own state replays with
        # its dependents.
        action = {
            "D": "DISABLE",
            "A": "ENABLE ALWAYS",
            "R": "ENABLE REPLICA",
        }.get(enabled)
        if action is None:
            return None
        return (
            f"ALTER TABLE ONLY {self._q(table)} {action} {kind} "
            f"{_quote_ident(name)}"
        )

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
            if self._write_depth == 0:
                # End the read transaction so its ACCESS SHARE locks
                # do not block another connection's DDL. Inside a
                # mutation the write's own commit ends it instead.
                self._conn.commit()

    def _server_version_num(self) -> int:
        # Cached: publication row filters / column lists and
        # FOR TABLES IN SCHEMA arrived in Postgres 15, and the
        # catalog columns for them do not exist before it.
        if self._version_num is None:
            rows = self._fetchall(
                "SELECT current_setting('server_version_num')"
            )
            self._version_num = int(rows[0][0]) if rows else 0
        return self._version_num

    # ------------------------------------------------ introspection

    def table_names(self) -> list[str]:
        rows = self._fetchall(
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = %s "
            "AND table_type IN ('BASE TABLE', 'FOREIGN') "
            "ORDER BY table_name",
            (self.schema,),
        )
        return [r[0] for r in rows]

    def _columns_meta(self, table: str) -> Optional[dict]:
        """Captured schema for a table, or None if it does not exist."""
        rows = self._fetchall(
            "SELECT column_name, data_type, character_maximum_length, "
            "numeric_precision, numeric_scale, is_nullable, column_default, "
            "is_identity, identity_generation, is_generated, "
            "generation_expression "
            "FROM information_schema.columns "
            "WHERE table_schema = %s AND table_name = %s "
            "ORDER BY ordinal_position",
            (self.schema, table),
        )
        if not rows:
            return None
        # The exact column type, deparsed by pg_catalog.
        # information_schema's data_type is not DDL: an array
        # column reports 'ARRAY' and an enum / domain / composite
        # column reports 'USER-DEFINED', so recreating from it
        # emitted CREATE TABLE ... (tags ARRAY, mood USER-DEFINED)
        # and drop-undo of any such table failed outright. It also
        # drops precision data_type never carries (timestamp(3),
        # interval fields, bit(n)). format_type preserves all of
        # it, arrays and user types included. A non-default
        # collation rides along: losing it silently changes
        # comparison semantics on the recreated table.
        # Table and column comments ride the same query: they die
        # with the table on DROP, and documentation a team wrote
        # into the schema (what a column means, why a table exists)
        # is exactly what a recreated table silently losing hurts,
        # while rollback claimed hash-identical. So do the column
        # storage / compression / statistics settings: a column
        # tuned to EXTERNAL storage, lz4 compression, or a raised
        # statistics target for the planner came back with type
        # defaults, invisible to canonical().
        type_rows = self._fetchall(
            "SELECT a.attname, format_type(a.atttypid, a.atttypmod), "
            "cn.nspname, c.collname, "
            "col_description(t.oid, a.attnum), obj_description(t.oid), "
            "a.attstorage, ty.typstorage, a.attcompression, "
            "a.attstattarget "
            "FROM pg_class t "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "JOIN pg_attribute a ON a.attrelid = t.oid "
            "AND a.attnum > 0 AND NOT a.attisdropped "
            "JOIN pg_type ty ON ty.oid = a.atttypid "
            "LEFT JOIN pg_collation c ON c.oid = a.attcollation "
            "AND a.attcollation <> ty.typcollation "
            "LEFT JOIN pg_namespace cn ON cn.oid = c.collnamespace "
            "WHERE n.nspname = %s AND t.relname = %s "
            "ORDER BY a.attnum",
            (self.schema, table),
        )
        # Only non-default settings are captured: storage equal to
        # the type's own default, the default compression method,
        # and a statistics target of -1 (use the server default)
        # recreate themselves, and spelling them out would make
        # canonical() churn on a distinction the catalog itself
        # does not keep.
        storage_words = {
            "p": "PLAIN",
            "m": "MAIN",
            "e": "EXTERNAL",
            "x": "EXTENDED",
        }
        compression_words = {"p": "pglz", "l": "lz4"}
        exact_types = {
            name: (
                type_sql,
                [coll_schema, coll_name] if coll_name else None,
                column_comment,
                storage_words.get(attstorage)
                if attstorage != typstorage
                else None,
                compression_words.get(attcompression),
                attstattarget
                if attstattarget is not None and attstattarget >= 0
                else None,
            )
            for (
                name,
                type_sql,
                coll_schema,
                coll_name,
                column_comment,
                _table_comment,
                attstorage,
                typstorage,
                attcompression,
                attstattarget,
            ) in type_rows
        }
        table_comment = type_rows[0][5] if type_rows else None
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
        # Dependent DDL a DROP TABLE destroys with the table: indexes
        # (excluding the ones backing the primary key and constraints,
        # which those recreate themselves), foreign-key / check /
        # unique / exclusion constraints, and triggers. Captured as
        # ready-to-run statements from pg_catalog's own deparsing,
        # never from agent input; canonical() includes them, so a
        # dependent drop-undo cannot recreate (or a human dropped
        # concurrently) reports a hash mismatch instead of claiming
        # an exact restore. Triggers last: recreated after the rows,
        # they do not fire on the restore itself.
        # Validity rides along for every index, primary-key and
        # constraint-backed included, even though only standalone
        # definitions replay below: a failed CREATE INDEX
        # CONCURRENTLY leaves an invalid, maybe not-ready index
        # that enforces nothing, and replaying its definition
        # either failed on the restored duplicates or silently
        # came back valid and enforcing while rollback claimed
        # hash-identical. There is no supported way to recreate
        # an index invalid, so an invalid regular index is left
        # absent on drop-undo for canonical() to report. A
        # partitioned index (relkind 'I') is invalid until every
        # partition index attaches, so its definition replays
        # and the attach replay settles validity either way.
        index_rows = self._fetchall(
            "SELECT ix.relname, pg_get_indexdef(idx.indexrelid), "
            "pn.nspname, pix.relname, idx.indisvalid, "
            "idx.indisready, ix.relkind, idx.indisprimary, "
            "EXISTS (SELECT 1 FROM pg_constraint c "
            "WHERE c.conindid = idx.indexrelid), "
            "obj_description(ix.oid), t.relispartition, "
            "ix.reloptions, its.spcname "
            "FROM pg_index idx "
            "JOIN pg_class t ON t.oid = idx.indrelid "
            "JOIN pg_class ix ON ix.oid = idx.indexrelid "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            # A partition index attached to a partitioned index
            # records the parent only in pg_inherits; the
            # deparsed definition alone recreates it standalone
            # and leaves the parent index invalid.
            "LEFT JOIN pg_inherits inh "
            "ON inh.inhrelid = idx.indexrelid "
            "LEFT JOIN pg_class pix ON pix.oid = inh.inhparent "
            "LEFT JOIN pg_namespace pn "
            "ON pn.oid = pix.relnamespace "
            "LEFT JOIN pg_tablespace its "
            "ON its.oid = ix.reltablespace "
            "WHERE n.nspname = %s AND t.relname = %s "
            "ORDER BY ix.relname",
            (self.schema, table),
        )
        indexes = [
            {
                "name": name,
                "definition": definition,
                "valid": bool(valid),
                "ready": bool(ready),
                "partitioned": relkind == "I",
                "primary": bool(primary),
                "constraint_backed": bool(constraint_backed),
                "comment": comment,
                "partition": bool(is_partition),
                # pg_get_indexdef spells a plain index's
                # storage parameters but never its tablespace,
                # and a constraint-backed index replays from
                # the constraint definition, which spells
                # neither: a primary key tuned with
                # WITH (fillfactor=70) USING INDEX TABLESPACE
                # came back at defaults in the default
                # tablespace, and a plain index in its own
                # tablespace came back in the default one
                # while rollback claimed hash-identical. Both
                # join canonical() here and replay as ALTER
                # INDEX below, once every index exists.
                "options": sorted(reloptions or []),
                "tablespace": index_tablespace,
            }
            for (
                name,
                definition,
                _parent_schema,
                _parent_index,
                valid,
                ready,
                relkind,
                primary,
                constraint_backed,
                comment,
                is_partition,
                reloptions,
                index_tablespace,
            ) in index_rows
        ]
        # A partition's plain indexes replay before the
        # reattach, with the local constraints below: replay
        # order decides clone naming. A local index named like
        # the auto-generated name a partitioned parent index
        # clone would take (<partition>_<columns>_idx) pushes
        # the clone to a suffixed name; attaching first
        # created the clone under the plain name, the local
        # index's CREATE then collided and was swallowed, and
        # the clone's own replay left a duplicate standalone
        # index beside it. The mirror image loses a name: a
        # plain or unique index that existed on the partition
        # before it attached merges into the parent index's
        # clone under its own custom name, but attaching first
        # recreated the clone under the auto-generated name
        # and the custom index came back standalone. Replaying
        # every plain partition index first lets the local
        # index occupy its name so the clone takes the
        # suffixed one again, and lets a clone merge back
        # under its captured name. A partitioned index on the
        # partition itself (a subpartitioned partition) needs
        # the same head start, one level down: its definition
        # deparses ON ONLY, so replaying it with the
        # dependents, after the reattach, left the clone the
        # attach created under the auto-generated name and
        # the captured index invalid and standalone beside it
        # (a renamed clone, one that predated the attach, and
        # a clone suffixed past a local partitioned index
        # occupying the auto-generated name all came back
        # that way, the local index losing its own partition
        # indexes to the fresh clone). It therefore replays
        # before the reattach too, and set_table attaches
        # its partition indexes before the reattach as well:
        # Postgres only adopts a matching partitioned index
        # on ATTACH when it is already valid, and an ON ONLY
        # index is invalid until every partition index
        # attaches.
        pre_inheritance_statements: list[str] = [
            entry["definition"]
            for entry in indexes
            if entry["partition"]
            and not entry["primary"]
            and not entry["constraint_backed"]
            and (
                entry["partitioned"]
                or (entry["valid"] and entry["ready"])
            )
        ]
        index_statements = [
            entry["definition"]
            for entry in indexes
            if not entry["primary"]
            and not entry["constraint_backed"]
            and (
                (entry["valid"] and entry["ready"])
                or entry["partitioned"]
            )
            and not (
                entry["partition"]
                and (
                    entry["partitioned"]
                    or (entry["valid"] and entry["ready"])
                )
            )
        ]
        # Dependent-object comments replay last among the
        # dependents (see below): a constraint-backed or
        # primary-key index only exists again once its
        # constraint or the table itself is recreated, and the
        # same holds for every other kind.
        dependent_comment_statements: list[str] = [
            f"COMMENT ON INDEX {_quote_ident(self.schema)}."
            f"{_quote_ident(entry['name'])} "
            f"IS {_quote_literal(entry['comment'])}"
            for entry in indexes
            if entry["comment"] is not None
        ]
        # Storage parameters and tablespace replay as ALTER
        # INDEX with the dependents, after plain indexes and
        # constraints have recreated every index (the primary
        # key's index arrives with CREATE TABLE). A plain
        # index's definition already spells its parameters,
        # so SET restates them; a constraint-backed index
        # only gets them here. Partitioned indexes have no
        # storage of their own and invalid ones are left
        # absent, so neither is altered. Only catalog-shaped
        # options replay, as with the table's own.
        index_option_statements: list[str] = []
        for entry in indexes:
            if entry["partitioned"] or not (
                entry["valid"] and entry["ready"]
            ):
                continue
            qualified = (
                f"{_quote_ident(self.schema)}."
                f"{_quote_ident(entry['name'])}"
            )
            replayable = [
                option
                for option in entry["options"]
                if re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_.]*=[A-Za-z0-9_.+\-]+",
                    option,
                )
            ]
            if replayable:
                index_option_statements.append(
                    f"ALTER INDEX {qualified} "
                    f"SET ({', '.join(replayable)})"
                )
            if entry["tablespace"]:
                index_option_statements.append(
                    f"ALTER INDEX {qualified} SET TABLESPACE "
                    f"{_quote_ident(entry['tablespace'])}"
                )
        index_attach_statements = [
            f"ALTER INDEX {_quote_ident(parent_schema)}."
            f"{_quote_ident(parent_index)} ATTACH PARTITION "
            f"{_quote_ident(self.schema)}.{_quote_ident(name)}"
            for (
                name,
                _definition,
                parent_schema,
                parent_index,
                _valid,
                _ready,
                _relkind,
                primary,
                constraint_backed,
                _comment,
                _is_partition,
                _reloptions,
                _index_tablespace,
            ) in index_rows
            if parent_index is not None
            and not primary
            and not constraint_backed
        ]
        # conparentid marks a partition clone; check clones
        # instead link through inheritance (coninhcount > 0,
        # inherited from the parent constraint of the same
        # name). Adding the constraint on the partitioned
        # parent (or attaching the partition) recreates the
        # clone, so replaying the clone's own ADD CONSTRAINT
        # collides with it and is swallowed. That loses the one
        # way a clone can differ from its parent: a check /
        # foreign-key clone validated on the partition alone
        # under a NOT VALID parent came back NOT VALID, and
        # rollback reported a mismatch it could have restored
        # exactly. Clones therefore replay no ADD; a validated
        # check / FK clone replays VALIDATE CONSTRAINT (a no-op
        # when the parent replay already validated it), and the
        # linkage itself joins canonical() below. The count,
        # not conislocal, is the link test: a check constraint
        # added on an inheritance child first and then on its
        # parent merges, staying local (conislocal true) with
        # coninhcount > 0 and its own validation state, where a
        # partition merge is never local. INHERIT does not
        # propagate check constraints either: it refuses a
        # child missing the parent's, and merges a matching
        # local one (keeping its validation state). An
        # inherited check constraint on a non-partition
        # therefore replays its own definition before the
        # re-inherit statement, in pre_inheritance_statements
        # below: a merged constraint comes back exact, and a
        # purely inherited clone comes back merged local and
        # inherited, which canonical() reports as a mismatch
        # (Postgres has no way to shed the local flag).
        constraint_rows = self._fetchall(
            "SELECT c.conname, pg_get_constraintdef(c.oid), "
            "c.contype, c.convalidated, "
            "COALESCE("
            "(SELECT pc.conname FROM pg_constraint pc "
            "WHERE pc.oid = c.conparentid), "
            "(SELECT pc.conname FROM pg_constraint pc "
            "JOIN pg_inherits inh "
            "ON inh.inhparent = pc.conrelid "
            "WHERE inh.inhrelid = t.oid "
            "AND pc.conname = c.conname "
            "AND c.contype = 'c' AND c.coninhcount > 0 "
            "LIMIT 1)), "
            "c.conislocal, c.coninhcount, "
            "obj_description(c.oid, 'pg_constraint'), "
            "t.relispartition "
            "FROM pg_constraint c "
            "JOIN pg_class t ON t.oid = c.conrelid "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "WHERE n.nspname = %s AND t.relname = %s "
            "AND c.contype IN ('f', 'c', 'u', 'x', 'p') "
            "ORDER BY c.conname",
            (self.schema, table),
        )
        constraints = [
            {
                "name": name,
                "definition": definition,
                "type": contype,
                "validated": bool(validated),
                "parent": parent_name,
                "local": bool(is_local),
                "inherited_count": inherited_count,
                "comment": comment,
                "partition": bool(is_partition),
            }
            for (
                name,
                definition,
                contype,
                validated,
                parent_name,
                is_local,
                inherited_count,
                comment,
                is_partition,
            ) in constraint_rows
        ]
        constraint_statements: list[str] = []
        for entry in constraints:
            quoted = '"' + entry["name"].replace(
                chr(34), chr(34) * 2
            ) + '"'
            # The primary key recreates in CREATE TABLE under
            # its captured name (see primary_key_name below);
            # capturing it above is for that name and its
            # comment in canonical(), not an ADD CONSTRAINT
            # that would collide with the recreated key.
            if entry["partition"] and (
                (
                    entry["parent"] is None
                    and entry["type"] in ("u", "x")
                )
                or (
                    entry["parent"] is not None
                    and (
                        entry["type"] == "u"
                        or (
                            entry["type"] == "f"
                            and entry["validated"]
                        )
                    )
                )
            ):
                # A unique / exclusion constraint's name is its
                # index's name, and replay order decides who
                # gets it. A partition's own unique or
                # exclusion constraint named like the
                # auto-generated name a parent unique clone
                # would take (<partition>_<columns>_key) pushes
                # the clone to a suffixed name; attaching first
                # created the clone under the plain name, the
                # local constraint's ADD then collided and was
                # swallowed, and it came back gone. The mirror
                # image loses a name instead: a unique or
                # validated foreign-key constraint that existed
                # on the partition before it attached merges
                # into the parent's clone under its own custom
                # name, but attaching first recreated the clone
                # under the auto-generated (unique) or parent
                # (foreign key) name. Both therefore replay
                # before the reattach: a local constraint
                # occupies its name so the clone takes the
                # suffixed one again, and a clone merges back
                # under its captured name when the partition
                # reattaches (or the parent constraint replays).
                # A NOT VALID foreign-key clone stays on the
                # validate-only path below: spelled NOT VALID
                # it would not merge on attach and would come
                # back as an extra local constraint.
                pre_inheritance_statements.append(
                    f"ALTER TABLE {self._q(table)} "
                    f"ADD CONSTRAINT {quoted} "
                    f"{entry['definition']}"
                )
                if entry["type"] == "f":
                    constraint_statements.append(
                        f"ALTER TABLE {self._q(table)} "
                        f"VALIDATE CONSTRAINT {quoted}"
                    )
            elif (
                entry["parent"] is None
                and entry["type"] == "f"
                and entry["partition"]
            ):
                # A partition's own foreign key is unlinked
                # (conparentid 0) even when it shares the
                # partitioned parent's constraint name: a
                # NOT VALID (or differently defined) local FK
                # does not merge with the parent's, so the
                # clone Postgres creates for the parent FK
                # takes an auto-generated name instead. Replay
                # order decides which name the clone gets.
                # Attaching first (or re-adding the parent FK
                # first) creates the clone under the parent
                # name, the local FK's own ADD then collides
                # and is swallowed, and the local FK is gone
                # while rollback reports a mismatch it could
                # have restored exactly. A local FK therefore
                # replays before the reattach, spelled NOT
                # VALID even when captured validated (a
                # validated matching FK would merge into the
                # clone on attach instead of staying local);
                # the validation replays with the dependents,
                # after the attach has created the clone.
                definition = entry["definition"]
                if entry["validated"]:
                    definition += " NOT VALID"
                pre_inheritance_statements.append(
                    f"ALTER TABLE {self._q(table)} "
                    f"ADD CONSTRAINT {quoted} {definition}"
                )
                if entry["validated"]:
                    constraint_statements.append(
                        f"ALTER TABLE {self._q(table)} "
                        f"VALIDATE CONSTRAINT {quoted}"
                    )
            elif entry["parent"] is None and entry["type"] != "p":
                constraint_statements.append(
                    f"ALTER TABLE {self._q(table)} "
                    f"ADD CONSTRAINT {quoted} "
                    f"{entry['definition']}"
                )
            elif entry["type"] == "c" and not entry["partition"]:
                # Inherited check constraint (see above): add
                # the captured definition before re-inheriting,
                # so INHERIT merges it instead of refusing the
                # child for missing the parent's constraint.
                pre_inheritance_statements.append(
                    f"ALTER TABLE {self._q(table)} "
                    f"ADD CONSTRAINT {quoted} "
                    f"{entry['definition']}"
                )
            elif entry["validated"] and entry["type"] in (
                "c",
                "f",
            ):
                constraint_statements.append(
                    f"ALTER TABLE {self._q(table)} "
                    f"VALIDATE CONSTRAINT {quoted}"
                )
        dependent_comment_statements += [
            f"COMMENT ON CONSTRAINT {_quote_ident(entry['name'])} "
            f"ON {self._q(table)} "
            f"IS {_quote_literal(entry['comment'])}"
            for entry in constraints
            if entry["comment"] is not None
        ]
        trigger_rows = self._fetchall(
            "SELECT tr.tgname, pg_get_triggerdef(tr.oid), "
            "tr.tgenabled, "
            "obj_description(tr.oid, 'pg_trigger') "
            "FROM pg_trigger tr "
            "JOIN pg_class t ON t.oid = tr.tgrelid "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "WHERE n.nspname = %s AND t.relname = %s "
            "AND NOT tr.tgisinternal "
            "ORDER BY tr.tgname",
            (self.schema, table),
        )
        # Rules die with the table too, and a DO INSTEAD rule is
        # write semantics, not decoration: it can swallow or
        # rewrite every INSERT / UPDATE / DELETE, so losing it on
        # drop-undo silently changes what later writes do while
        # rollback claimed hash-identical, and a human rule change
        # on a surviving table was invisible to canonical().
        # pg_get_ruledef is the catalog's own deparsing, never
        # agent input; the _RETURN rule is a view's SELECT, not a
        # table rule, and stays excluded. Recreated after the
        # rows, like triggers: a DO INSTEAD rule replayed first
        # would swallow the restore itself.
        rule_rows = self._fetchall(
            "SELECT r.rulename, pg_get_ruledef(r.oid), "
            "r.ev_enabled, "
            "obj_description(r.oid, 'pg_rewrite') "
            "FROM pg_rewrite r "
            "JOIN pg_class t ON t.oid = r.ev_class "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "WHERE n.nspname = %s AND t.relname = %s "
            "AND r.rulename <> '_RETURN' "
            "ORDER BY r.rulename",
            (self.schema, table),
        )
        # Firing state rides along for both: the deparsed
        # definitions recreate origin-enabled, so a disabled /
        # replica-only / always trigger or rule needs its ALTER
        # replayed right after its definition, and canonical()
        # covering the statement makes a human enable / disable
        # on a surviving table a hash mismatch instead of
        # silently reversing it.
        trigger_statements: list[str] = []
        for name, definition, enabled, comment in trigger_rows:
            trigger_statements.append(definition)
            if comment is not None:
                dependent_comment_statements.append(
                    f"COMMENT ON TRIGGER {_quote_ident(name)} "
                    f"ON {self._q(table)} "
                    f"IS {_quote_literal(comment)}"
                )
            state_sql = self._firing_state_sql(
                table, "TRIGGER", name, enabled
            )
            if state_sql is not None:
                trigger_statements.append(state_sql)
        rules: list[str] = []
        for name, definition, enabled, comment in rule_rows:
            rules.append(definition.rstrip().rstrip(";"))
            if comment is not None:
                dependent_comment_statements.append(
                    f"COMMENT ON RULE {_quote_ident(name)} "
                    f"ON {self._q(table)} "
                    f"IS {_quote_literal(comment)}"
                )
            state_sql = self._firing_state_sql(
                table, "RULE", name, enabled
            )
            if state_sql is not None:
                rules.append(state_sql)
        # Extended statistics die with the table too. The
        # definition comes from pg_get_statisticsobjdef, the
        # catalog's own deparsing, never agent input; it does
        # not carry the statistics target, owner, or comment,
        # so those ride along separately (a target of -1 is the
        # server default and recreates itself). All of it joins
        # dependents, so canonical() covers it and a human
        # create / drop / retune reports a hash mismatch instead
        # of being silently reversed. The built data is not
        # captured: ANALYZE rebuilds it.
        statistics_rows = self._fetchall(
            "SELECT s.stxname, sn.nspname, "
            "pg_get_statisticsobjdef(s.oid), s.stxstattarget, "
            "o.rolname, obj_description(s.oid, 'pg_statistic_ext') "
            "FROM pg_statistic_ext s "
            "JOIN pg_class t ON t.oid = s.stxrelid "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "JOIN pg_namespace sn ON sn.oid = s.stxnamespace "
            "JOIN pg_roles o ON o.oid = s.stxowner "
            "WHERE n.nspname = %s AND t.relname = %s "
            "ORDER BY s.stxname",
            (self.schema, table),
        )
        statistics_objects = []
        statistics_statements: list[str] = []
        for (
            stat_name,
            stat_schema,
            definition,
            stattarget,
            stat_owner,
            stat_comment,
        ) in statistics_rows:
            statistics_objects.append(
                {
                    "name": stat_name,
                    "schema": stat_schema,
                    "definition": definition.rstrip().rstrip(";"),
                    "stattarget": stattarget,
                    "owner": stat_owner,
                    "comment": stat_comment,
                }
            )
            qualified = (
                f"{_quote_ident(stat_schema)}.{_quote_ident(stat_name)}"
            )
            statistics_statements.append(
                definition.rstrip().rstrip(";")
            )
            if stattarget is not None and stattarget != -1:
                statistics_statements.append(
                    f"ALTER STATISTICS {qualified} "
                    f"SET STATISTICS {int(stattarget)}"
                )
            if stat_owner:
                statistics_statements.append(
                    f"ALTER STATISTICS {qualified} "
                    f"OWNER TO {_quote_ident(stat_owner)}"
                )
            if stat_comment is not None:
                statistics_statements.append(
                    f"COMMENT ON STATISTICS {qualified} "
                    f"IS {_quote_literal(stat_comment)}"
                )
        # Row security and grants die with the table too, and losing
        # them silently is worse than losing an index: the recreated
        # table would come back readable by everyone the policy kept
        # out, with rollback still claiming hash-identical. Policies
        # come from pg_policies (roles already resolved to names,
        # PUBLIC spelled out), the enabled / forced flags from
        # pg_class, and grants from aclexplode over the table and
        # column ACLs (grantee 0 is PUBLIC). All of it joins
        # dependents, so canonical() covers it and a human policy
        # drop / grant revoke / RLS disable reports a hash mismatch
        # instead of being silently reversed. Recreated after the
        # rows, like triggers: a forced policy must not filter the
        # restore itself.
        # Physical table settings ride the same pg_class row:
        # persistence (an unlogged table recreated logged silently
        # changes crash durability, and the reverse loses it),
        # tablespace, access method, and storage parameters
        # (fillfactor, autovacuum tuning) all die with the table
        # on DROP, and the recreated table came back with server
        # defaults while rollback claimed hash-identical. A
        # tablespace oid of 0 is the database default and joins
        # no pg_tablespace row, so it captures as None and
        # recreates itself. reloptions is NULL when no parameter
        # was ever set. Replica identity rides the same row: a
        # FULL / NOTHING / USING INDEX table recreated DEFAULT
        # silently changes what logical replication sends for
        # updates and deletes, and the index form needs the
        # replica index's name (pg_index.indisreplident), which
        # only exists once that index is recreated.
        rls_rows = self._fetchall(
            "SELECT t.relrowsecurity, t.relforcerowsecurity, o.rolname, "
            "t.relpersistence, ts.spcname, am.amname, t.reloptions, "
            "t.relreplident, ric.relname, toast.reloptions, "
            "tts.spcname "
            "FROM pg_class t "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "JOIN pg_roles o ON o.oid = t.relowner "
            "LEFT JOIN pg_tablespace ts ON ts.oid = t.reltablespace "
            "LEFT JOIN pg_am am ON am.oid = t.relam "
            "LEFT JOIN pg_class toast ON toast.oid = t.reltoastrelid "
            "LEFT JOIN pg_tablespace tts "
            "ON tts.oid = toast.reltablespace "
            "LEFT JOIN pg_index ri ON ri.indrelid = t.oid "
            "AND ri.indisreplident "
            "LEFT JOIN pg_class ric ON ric.oid = ri.indexrelid "
            "WHERE n.nspname = %s AND t.relname = %s",
            (self.schema, table),
        )
        policy_rows = self._fetchall(
            "SELECT p.policyname, p.permissive, p.roles, p.cmd, "
            "p.qual, p.with_check, "
            "obj_description(pol.oid, 'pg_policy') "
            "FROM pg_policies p "
            "JOIN pg_class t ON t.relname = p.tablename "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "AND n.nspname = p.schemaname "
            "JOIN pg_policy pol ON pol.polrelid = t.oid "
            "AND pol.polname = p.policyname "
            "WHERE p.schemaname = %s AND p.tablename = %s "
            "ORDER BY p.policyname",
            (self.schema, table),
        )
        grant_rows = self._fetchall(
            "SELECT NULL, g.rolname, ae.privilege_type, "
            "ae.is_grantable FROM pg_class t "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "CROSS JOIN LATERAL aclexplode(t.relacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE n.nspname = %s AND t.relname = %s "
            "UNION ALL "
            "SELECT a.attname, g.rolname, ae.privilege_type, "
            "ae.is_grantable FROM pg_class t "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "JOIN pg_attribute a ON a.attrelid = t.oid "
            "AND a.attnum > 0 AND NOT a.attisdropped "
            "CROSS JOIN LATERAL aclexplode(a.attacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE n.nspname = %s AND t.relname = %s "
            "ORDER BY 1 NULLS FIRST, 2 NULLS FIRST, 3",
            (self.schema, table, self.schema, table),
        )
        # Sequences a column defaults from: owned ones (serial /
        # identity, pg_depend deptype 'a' / 'i') are dropped with
        # the table, and the column default that references one
        # then cannot recreate; a non-owned one (deptype 'n', a
        # shared or hand-rolled sequence) survives the drop but can
        # be dropped itself once the table is gone, and restoring
        # an explicit id can leave it behind the data either way.
        # Capture definition and position for both with the schema.
        # The position is volatile (every default insert moves it),
        # so canonical() excludes it; the definition stays in, so a
        # sequence a human dropped or redefined concurrently is a
        # hash mismatch, not a silent reversal.
        # The pg_depend shape flips by kind: an owned sequence
        # depends on its column ('a' / 'i', sequence is objid,
        # column is refobjid/refobjsubid), while a shared sequence
        # is depended on by the column's default expression
        # ('n', the pg_attrdef row is objid, sequence is refobjid).
        # A serial column matches both shapes; the owned entry
        # wins when the rows are deduped below.
        sequence_rows = self._fetchall(
            "SELECT a.attname, sn.nspname, s.relname, ps.data_type, "
            "ps.start_value, ps.min_value, ps.max_value, "
            "ps.increment_by, ps.cycle, ps.cache_size, d.deptype, "
            "ps.sequenceowner "
            "FROM pg_class t "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "JOIN pg_attribute a ON a.attrelid = t.oid "
            "LEFT JOIN pg_attrdef ad ON ad.adrelid = t.oid "
            "AND ad.adnum = a.attnum "
            "JOIN pg_depend d "
            "ON d.refclassid = 'pg_class'::regclass "
            "AND ((d.classid = 'pg_class'::regclass "
            "AND d.refobjid = t.oid AND d.refobjsubid = a.attnum "
            "AND d.deptype IN ('a', 'i')) "
            "OR (d.classid = 'pg_attrdef'::regclass "
            "AND d.objid = ad.oid AND d.deptype = 'n')) "
            "JOIN pg_class s ON s.oid = CASE WHEN d.deptype = 'n' "
            "THEN d.refobjid ELSE d.objid END "
            "JOIN pg_namespace sn ON sn.oid = s.relnamespace "
            "JOIN pg_sequences ps ON ps.schemaname = sn.nspname "
            "AND ps.sequencename = s.relname "
            "WHERE n.nspname = %s AND t.relname = %s "
            "AND s.relkind = 'S' "
            "ORDER BY a.attname",
            (self.schema, table),
        )
        sequences = []
        for (
            column,
            seq_schema,
            seq_name,
            data_type,
            start,
            minimum,
            maximum,
            increment,
            cycle,
            cache,
            deptype,
            owner,
        ) in sequence_rows:
            position = self._fetchall(
                "SELECT last_value, is_called FROM "
                f"{_quote_ident(seq_schema)}.{_quote_ident(seq_name)}"
            )
            last_value, is_called = position[0] if position else (None, False)
            sequences.append(
                {
                    "column": column,
                    "schema": seq_schema,
                    "name": seq_name,
                    "data_type": data_type,
                    "start": start,
                    "min": minimum,
                    "max": maximum,
                    "increment": increment,
                    "cycle": bool(cycle),
                    "cache": cache,
                    "deptype": deptype,
                    "owner": owner,
                    "last_value": last_value,
                    "is_called": bool(is_called),
                }
            )
        # A serial column's default also depends on its sequence
        # ('n' via pg_attrdef) on top of the owned entry; keep one
        # row per column/sequence, owned first.
        deduped: dict[tuple, dict] = {}
        for seq in sequences:
            key = (seq["column"], seq["schema"], seq["name"])
            kept = deduped.get(key)
            if kept is None or (
                kept["deptype"] == "n" and seq["deptype"] != "n"
            ):
                deduped[key] = seq
        sequences = [deduped[key] for key in sorted(deduped)]
        # A sequence's own publication membership dies with the
        # sequence: an owned (serial / identity) sequence added
        # to a publication for logical replication of its values
        # came back unpublished on drop-undo while rollback
        # claimed hash-identical, and a human ADD / DROP SEQUENCE
        # on a publication changed no rows, so canonical() called
        # the schema identical. Explicit membership replays only
        # for a sequence rollback actually recreates (see
        # set_table): a shared sequence that survived the drop
        # keeps whatever a human did to its membership, reported
        # as a mismatch. FOR ALL SEQUENCES membership rejoins by
        # itself and captures for the hash only. Sequences join
        # publications only in Postgres 19 (FOR SEQUENCE / FOR
        # ALL SEQUENCES, pg_publication.puballsequences); before
        # it there is nothing to capture, and asking the catalog
        # for puballsequences on an older server errors out of
        # canonical() for every table with a sequence.
        if sequences and self._server_version_num() >= 190000:
            implicit_seq_rows = self._fetchall(
                "SELECT p.pubname FROM pg_publication p "
                "WHERE p.puballsequences ORDER BY p.pubname"
            )
            for seq in sequences:
                explicit_seq_rows = self._fetchall(
                    "SELECT p.pubname "
                    "FROM pg_publication_rel pr "
                    "JOIN pg_publication p ON p.oid = pr.prpubid "
                    "JOIN pg_class s ON s.oid = pr.prrelid "
                    "JOIN pg_namespace sn ON sn.oid = s.relnamespace "
                    "WHERE sn.nspname = %s AND s.relname = %s "
                    "AND s.relkind = 'S' "
                    "ORDER BY p.pubname",
                    (seq["schema"], seq["name"]),
                )
                entries = [
                    {"publication": name, "kind": "sequence"}
                    for (name,) in explicit_seq_rows
                ]
                seen_seq = {e["publication"] for e in entries}
                for (name,) in implicit_seq_rows:
                    if name in seen_seq:
                        continue
                    seen_seq.add(name)
                    entries.append(
                        {
                            "publication": name,
                            "kind": "all_sequences",
                        }
                    )
                entries.sort(key=lambda e: e["publication"])
                seq["publications"] = entries
        else:
            for seq in sequences:
                seq["publications"] = []
        # A sequence's own ACL and comment die with it too: an
        # owned sequence recreated plain leaves the app role that
        # held USAGE unable to draw ids while rollback claimed
        # hash-identical, and a human grant / revoke / comment
        # edit on a surviving sequence changed no rows, so
        # canonical() called the schema identical. Grants replay
        # only for a sequence rollback actually recreates (see
        # _sequence_dependent_statements): a shared sequence that
        # survived the drop keeps whatever a human did to its
        # ACL, reported as a mismatch. The LEFT JOIN keeps the
        # comment readable when the ACL is empty; grantee 0 is
        # PUBLIC, spelled by _role_sql on replay.
        for seq in sequences:
            acl_rows = self._fetchall(
                "SELECT g.rolname, ae.privilege_type, "
                "ae.is_grantable, obj_description(s.oid) "
                "FROM pg_class s "
                "JOIN pg_namespace sn ON sn.oid = s.relnamespace "
                "LEFT JOIN LATERAL aclexplode(s.relacl) ae ON true "
                "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
                "WHERE sn.nspname = %s AND s.relname = %s "
                "AND s.relkind = 'S' "
                "ORDER BY 1 NULLS FIRST, 2",
                (seq["schema"], seq["name"]),
            )
            # Effective privileges only, as with table grants
            # above: one entry per grantee/privilege however
            # many grantors granted it, grantable if any did.
            effective_seq: dict[tuple, bool] = {}
            for grantee, privilege, grantable, _comment in acl_rows:
                if privilege is None:
                    continue
                key = (grantee, privilege)
                effective_seq[key] = effective_seq.get(
                    key, False
                ) or bool(grantable)
            seq["grants"] = [
                {
                    "grantee": grantee,
                    "privilege": privilege,
                    "grantable": grantable,
                }
                for (grantee, privilege), grantable in sorted(
                    effective_seq.items(),
                    key=lambda item: (item[0][0] or "", item[0][1]),
                )
            ]
            seq["comment"] = acl_rows[0][3] if acl_rows else None
        # Inheritance and partitioning die with the table too. A
        # partition or inheritance child recreated plain keeps its
        # rows but leaves its parent: parent queries stop seeing
        # them, inserts into a partitioned parent stop routing to
        # it, and a human attach / detach of an empty partition
        # changed no rows at all, so canonical() called the schema
        # identical. Parents (with the partition bound deparsed by
        # pg_get_expr), the table's own partition key, and its
        # partition children all join the captured schema, so a
        # concurrent attach / detach / inherit change is a hash
        # mismatch, never silently reversed. The reattach
        # statements replay after the rows and before the indexes:
        # ATTACH validates the restored rows against the bound,
        # and attaching first lets it adopt (or create) the
        # partition indexes matching the parent instead of the
        # captured CREATE INDEX colliding with them.
        inheritance_rows = self._fetchall(
            "SELECT pn.nspname, p.relname, t.relispartition, "
            "pg_get_expr(t.relpartbound, t.oid), "
            "pg_get_partkeydef(t.oid), t.relkind "
            "FROM pg_class t "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "LEFT JOIN pg_inherits i ON i.inhrelid = t.oid "
            "LEFT JOIN pg_class p ON p.oid = i.inhparent "
            "LEFT JOIN pg_namespace pn ON pn.oid = p.relnamespace "
            "WHERE n.nspname = %s AND t.relname = %s "
            "ORDER BY pn.nspname, p.relname",
            (self.schema, table),
        )
        partition_child_rows = self._fetchall(
            "SELECT c.relname FROM pg_inherits i "
            "JOIN pg_class t ON t.oid = i.inhparent "
            "JOIN pg_class c ON c.oid = i.inhrelid "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "WHERE n.nspname = %s AND t.relname = %s "
            "AND c.relispartition ORDER BY c.relname",
            (self.schema, table),
        )
        partition_key = None
        parents = []
        for (
            parent_schema,
            parent_name,
            is_partition,
            bound,
            partkey,
            relkind,
        ) in inheritance_rows:
            if relkind == "p" and partkey:
                partition_key = partkey
            if parent_name is None:
                continue
            parents.append(
                {
                    "schema": parent_schema,
                    "name": parent_name,
                    "is_partition": bool(is_partition),
                    "bound": bound,
                }
            )
        inheritance = {
            "partition_key": partition_key,
            "parents": parents,
            "partitions": [r[0] for r in partition_child_rows],
        }
        inheritance_statements: list[str] = []
        for parent in parents:
            qualified_parent = (
                f"{_quote_ident(parent['schema'])}."
                f"{_quote_ident(parent['name'])}"
            )
            if parent["is_partition"]:
                # The bound is the catalog's own deparsing, never
                # agent input; still shape-check it before it is
                # spelled into DDL. One that does not match is
                # left unreplayed for canonical() to report.
                bound = parent["bound"]
                if bound == "DEFAULT" or (
                    bound and bound.startswith("FOR VALUES")
                ):
                    inheritance_statements.append(
                        f"ALTER TABLE {qualified_parent} "
                        f"ATTACH PARTITION {self._q(table)} {bound}"
                    )
            else:
                inheritance_statements.append(
                    f"ALTER TABLE {self._q(table)} "
                    f"INHERIT {qualified_parent}"
                )
        # Publication membership dies with the table too: a table
        # explicitly added to a logical-replication publication
        # recreated without re-adding it silently stops
        # replicating, while rollback claimed hash-identical, and
        # a human ADD / DROP TABLE on a publication changed no
        # rows, so canonical() called the schema identical. The
        # row filter and column list (Postgres 15+) ride along:
        # re-adding without them would widen what replicates.
        # Implicit membership (FOR ALL TABLES, FOR TABLES IN
        # SCHEMA) rejoins by itself when the table is recreated,
        # so it captures for the hash only, with no replay; a
        # human dropping such a publication concurrently is then
        # a hash mismatch, never silently reversed. Unlogged and
        # temporary tables cannot replicate, so implicit
        # membership does not claim them.
        if self._server_version_num() >= 150000:
            publication_rows = self._fetchall(
                "SELECT p.pubname, "
                "pg_get_expr(pr.prqual, pr.prrelid), "
                "(SELECT array_agg(a.attname ORDER BY a.attnum) "
                "FROM pg_attribute a "
                "WHERE a.attrelid = pr.prrelid "
                "AND pr.prattrs IS NOT NULL "
                "AND a.attnum = ANY ("
                "string_to_array(pr.prattrs::text, ' ')"
                "::smallint[])) "
                "FROM pg_publication_rel pr "
                "JOIN pg_publication p ON p.oid = pr.prpubid "
                "JOIN pg_class t ON t.oid = pr.prrelid "
                "JOIN pg_namespace n ON n.oid = t.relnamespace "
                "WHERE n.nspname = %s AND t.relname = %s "
                "ORDER BY p.pubname",
                (self.schema, table),
            )
            implicit_rows = self._fetchall(
                "SELECT p.pubname, CASE WHEN p.puballtables "
                "THEN 'all_tables' ELSE 'schema' END "
                "FROM pg_publication p "
                "LEFT JOIN pg_publication_namespace pn "
                "ON pn.pnpubid = p.oid "
                "LEFT JOIN pg_namespace n ON n.oid = pn.pnnspid "
                "JOIN pg_class t ON t.relname = %s "
                "JOIN pg_namespace tn ON tn.oid = t.relnamespace "
                "AND tn.nspname = %s "
                "WHERE (p.puballtables OR n.nspname = %s) "
                "AND t.relkind IN ('r', 'p') "
                "AND t.relpersistence = 'p' "
                "ORDER BY p.pubname",
                (table, self.schema, self.schema),
            )
        else:
            # Before 15 there are no row filters, column lists,
            # or schema publications to capture.
            publication_rows = [
                (row[0], None, None)
                for row in self._fetchall(
                    "SELECT p.pubname "
                    "FROM pg_publication_rel pr "
                    "JOIN pg_publication p ON p.oid = pr.prpubid "
                    "JOIN pg_class t ON t.oid = pr.prrelid "
                    "JOIN pg_namespace n ON n.oid = t.relnamespace "
                    "WHERE n.nspname = %s AND t.relname = %s "
                    "ORDER BY p.pubname",
                    (self.schema, table),
                )
            ]
            implicit_rows = self._fetchall(
                "SELECT p.pubname, 'all_tables' "
                "FROM pg_publication p "
                "JOIN pg_class t ON t.relname = %s "
                "JOIN pg_namespace tn ON tn.oid = t.relnamespace "
                "AND tn.nspname = %s "
                "WHERE p.puballtables "
                "AND t.relkind IN ('r', 'p') "
                "AND t.relpersistence = 'p' "
                "ORDER BY p.pubname",
                (table, self.schema),
            )
        publications = [
            {
                "publication": name,
                "kind": "table",
                "row_filter": row_filter,
                "columns": list(columns) if columns else None,
            }
            for name, row_filter, columns in publication_rows
        ]
        seen = {entry["publication"] for entry in publications}
        for name, kind in implicit_rows:
            if name in seen:
                continue
            seen.add(name)
            publications.append(
                {
                    "publication": name,
                    "kind": kind,
                    "row_filter": None,
                    "columns": None,
                }
            )
        publications.sort(key=lambda entry: entry["publication"])
        publication_statements: list[str] = []
        for entry in publications:
            if entry["kind"] != "table":
                continue
            statement = (
                f"ALTER PUBLICATION "
                f"{_quote_ident(entry['publication'])} "
                f"ADD TABLE {self._q(table)}"
            )
            if entry["columns"]:
                statement += " (" + ", ".join(
                    _quote_ident(column)
                    for column in entry["columns"]
                ) + ")"
            if entry["row_filter"]:
                # The catalog's own deparsing, never agent input,
                # like a policy's USING expression above.
                statement += f" WHERE ({entry['row_filter']})"
            publication_statements.append(statement)
        # A foreign table's definition lives in pg_foreign_table
        # (server + table options) and pg_attribute.attfdwoptions
        # (column options). Without capturing it, drop-undo
        # recreated a plain local table (or nothing, while the
        # table was invisible to table_names) and the remote
        # data's doorway was gone while rollback claimed
        # hash-identical.
        foreign_rows = self._fetchall(
            "SELECT s.srvname, ft.ftoptions "
            "FROM pg_foreign_table ft "
            "JOIN pg_class t ON t.oid = ft.ftrelid "
            "JOIN pg_namespace n ON n.oid = t.relnamespace "
            "JOIN pg_foreign_server s ON s.oid = ft.ftserver "
            "WHERE n.nspname = %s AND t.relname = %s",
            (self.schema, table),
        )
        foreign = None
        if foreign_rows:
            column_option_rows = self._fetchall(
                "SELECT a.attname, a.attfdwoptions "
                "FROM pg_class t "
                "JOIN pg_namespace n ON n.oid = t.relnamespace "
                "JOIN pg_attribute a ON a.attrelid = t.oid "
                "AND a.attnum > 0 AND NOT a.attisdropped "
                "WHERE n.nspname = %s AND t.relname = %s "
                "AND a.attfdwoptions IS NOT NULL "
                "ORDER BY a.attname",
                (self.schema, table),
            )
            foreign = {
                "server": foreign_rows[0][0],
                "options": sorted(foreign_rows[0][1] or []),
                "column_options": {
                    name: sorted(options or [])
                    for name, options in column_option_rows
                },
            }
        security: list[str] = []
        for (
            name,
            permissive,
            roles,
            cmd,
            qual,
            with_check,
            comment,
        ) in policy_rows:
            statement = (
                f"CREATE POLICY {_quote_ident(name)} "
                f"ON {self._q(table)}"
            )
            if permissive and permissive.upper() == "RESTRICTIVE":
                statement += " AS RESTRICTIVE"
            if cmd and cmd.upper() != "ALL":
                statement += f" FOR {cmd.upper()}"
            if roles:
                statement += " TO " + ", ".join(
                    _role_sql(role) for role in roles
                )
            if qual:
                statement += f" USING ({qual})"
            if with_check:
                statement += f" WITH CHECK ({with_check})"
            security.append(statement)
            if comment is not None:
                dependent_comment_statements.append(
                    f"COMMENT ON POLICY {_quote_ident(name)} "
                    f"ON {self._q(table)} "
                    f"IS {_quote_literal(comment)}"
                )
        owner = None
        physical = None
        physical_statements: list[str] = []
        replica_statements: list[str] = []
        if rls_rows:
            (
                enabled,
                forced,
                owner,
                persistence,
                tablespace,
                access_method,
                reloptions,
                replica_identity,
                replica_index,
                toast_reloptions,
                toast_tablespace,
            ) = rls_rows[0]
            # ONLY, always: without it these actions recurse to
            # descendant tables, so restoring a partitioned parent
            # whose row security was enabled on the parent alone
            # (ALTER TABLE ONLY) flipped its reattached partitions
            # to enabled / forced too, and rollback reported a
            # mismatch it could have restored exactly. Each
            # partition's own flags are captured and replayed with
            # its dependents, so nothing needs the recursion.
            if enabled:
                security.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    "ENABLE ROW LEVEL SECURITY"
                )
            if forced:
                security.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    "FORCE ROW LEVEL SECURITY"
                )
            # In canonical() below, so a human retune is a hash
            # mismatch, never silently reversed. Only non-default
            # settings replay: a logged heap table on the database
            # default tablespace with no storage parameters is
            # what CREATE TABLE already made. A temporary table
            # ('t') cannot be recreated by ALTER, so it captures
            # for the hash and a drop-undo of one reports the
            # mismatch instead of claiming the restore. Storage
            # parameter values come from the catalog, never agent
            # input, and are still shape-checked before they are
            # spelled into DDL; one that does not match the
            # key=value shape every table parameter has is left
            # unreplayed for canonical() to report.
            options = sorted(reloptions or [])
            # toast.* storage parameters do not ride the table's
            # own reloptions: Postgres stores them, prefix
            # stripped, on the toast relation, so reading only
            # t.reloptions missed them entirely and a drop-undo
            # silently reset toast autovacuum tuning while
            # rollback claimed hash-identical. The toast
            # tablespace captures for the hash too; SET TABLESPACE
            # on the table moves its toast along, so a toast
            # tablespace that differs from the table's (only
            # reachable by moving pg_toast directly) is left for
            # canonical() to report instead of being claimed.
            toast_options = sorted(toast_reloptions or [])
            physical = {
                "persistence": persistence,
                "tablespace": tablespace,
                "access_method": access_method,
                "reloptions": options,
                "replica_identity": replica_identity,
                "replica_index": replica_index,
                "toast_reloptions": toast_options,
                "toast_tablespace": toast_tablespace,
            }
            # DEFAULT ('d') is what CREATE TABLE already made.
            # USING INDEX replays after indexes and constraints
            # below, not with the other physical settings: the
            # named index (which may be constraint-backed) has to
            # exist again first. An 'i' with no index name cannot
            # replay and canonical() reports the mismatch.
            # ONLY on every replay below that can recurse, for
            # the same reason as the row-security flags above:
            # without it, SET UNLOGGED, SET ACCESS METHOD, SET
            # (storage parameters), REPLICA IDENTITY, and ALTER
            # COLUMN storage / compression / statistics alter
            # descendant tables too, so restoring a parent tuned
            # on its own (ALTER TABLE ONLY) flipped its
            # reattached partitions / inheritance children to
            # the parent's settings. Each descendant's own
            # settings are captured and replayed with its
            # dependents, so nothing needs the recursion.
            # TABLESPACE and OWNER never recurse, so they keep
            # the plain form.
            if replica_identity == "f":
                replica_statements.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    "REPLICA IDENTITY FULL"
                )
            elif replica_identity == "n":
                replica_statements.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    "REPLICA IDENTITY NOTHING"
                )
            elif replica_identity == "i" and replica_index:
                replica_statements.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    "REPLICA IDENTITY USING INDEX "
                    f"{_quote_ident(replica_index)}"
                )
            if persistence == "u":
                physical_statements.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    "SET UNLOGGED"
                )
            if tablespace:
                physical_statements.append(
                    f"ALTER TABLE {self._q(table)} "
                    f"SET TABLESPACE {_quote_ident(tablespace)}"
                )
            if access_method and access_method != "heap":
                physical_statements.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    f"SET ACCESS METHOD {_quote_ident(access_method)}"
                )
            replayable = [
                option
                for option in options
                if re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_.]*=[A-Za-z0-9_.+\-]+",
                    option,
                )
            ]
            if replayable:
                physical_statements.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    f"SET ({', '.join(replayable)})"
                )
            toast_replayable = [
                f"toast.{option}"
                for option in toast_options
                if re.fullmatch(
                    r"[A-Za-z_][A-Za-z0-9_.]*=[A-Za-z0-9_.+\-]+",
                    option,
                )
            ]
            if toast_replayable:
                physical_statements.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    f"SET ({', '.join(toast_replayable)})"
                )
        grant_statements: list[str] = []
        # The same privilege can reach a grantee from several
        # grantors (the owner and a delegate holding the grant
        # option), and aclexplode then returns it once per
        # grantor. The grantor is not preserved (see the module
        # docstring), so capture the effective privilege: one
        # entry per column/grantee/privilege, grantable if any
        # grantor made it so. Spelling every row produced
        # "GRANT SELECT, SELECT ..." and an exact drop-undo
        # reported a hash mismatch, because the recreated ACL
        # holds the privilege once, from the adapter.
        effective: dict[tuple, bool] = {}
        for column, grantee, privilege, grantable in grant_rows:
            key = (column, grantee, privilege)
            effective[key] = effective.get(key, False) or bool(grantable)
        grouped: dict[tuple, list[str]] = {}
        for (column, grantee, privilege), grantable in effective.items():
            grouped.setdefault((column, grantee, grantable), []).append(
                privilege
            )
        for (column, grantee, grantable), privileges in grouped.items():
            if column is None:
                priv_sql = ", ".join(sorted(privileges))
            else:
                priv_sql = ", ".join(
                    f"{privilege} ({_quote_ident(column)})"
                    for privilege in sorted(privileges)
                )
            statement = (
                f"GRANT {priv_sql} ON TABLE {self._q(table)} "
                f"TO {_role_sql(grantee)}"
            )
            if grantable:
                statement += " WITH GRANT OPTION"
            grant_statements.append(statement)
        # Physical settings first among the dependents: SET
        # UNLOGGED / TABLESPACE / ACCESS METHOD rewrite the table,
        # and doing that before indexes, policies, and triggers
        # are recreated keeps the rewrite off objects that do not
        # need it. They still run after the rows, like every
        # dependent.
        # A foreign table has no physical storage, replica
        # identity, row security, or policies to replay (those
        # ALTER forms are invalid on it); grants, check
        # constraints, triggers, and comments do apply.
        dependents = [] if foreign else physical_statements
        dependents += index_statements
        dependents += constraint_statements
        dependents += index_option_statements
        if not foreign:
            dependents += replica_statements
            dependents += security
        dependents += grant_statements
        dependents += trigger_statements
        dependents += rules
        dependents += statistics_statements
        # Publication re-add last among the structural
        # dependents, still before the owner handover in
        # set_table: ADD TABLE needs the adapter to own the
        # table (and the publication), and a failure is left
        # for canonical() to report.
        dependents += publication_statements
        # Comments replay with the dependents, after the rows:
        # nothing depends on them, and canonical() covers them
        # both here and in the captured schema below, so a human
        # comment edit is a hash mismatch, never silently
        # reversed, and a drop-undo that cannot put one back
        # cannot claim an exact restore.
        dependents += dependent_comment_statements
        if table_comment is not None:
            dependents.append(
                f"COMMENT ON TABLE {self._q(table)} "
                f"IS {_quote_literal(table_comment)}"
            )
        for name, (
            _type,
            _collation,
            column_comment,
            storage,
            compression,
            statistics,
        ) in sorted(exact_types.items()):
            # Storage / compression / statistics replay with the
            # dependents too: none of them rewrites or filters the
            # restored rows, and canonical() covers them here and
            # in the captured schema, so a human retune is a hash
            # mismatch, never silently reversed.
            if storage is not None and not foreign:
                dependents.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    f"ALTER COLUMN {_quote_ident(name)} "
                    f"SET STORAGE {storage}"
                )
            if compression is not None and not foreign:
                dependents.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    f"ALTER COLUMN {_quote_ident(name)} "
                    f"SET COMPRESSION {compression}"
                )
            if statistics is not None and not foreign:
                dependents.append(
                    f"ALTER TABLE ONLY {self._q(table)} "
                    f"ALTER COLUMN {_quote_ident(name)} "
                    f"SET STATISTICS {int(statistics)}"
                )
            if column_comment is not None:
                dependents.append(
                    f"COMMENT ON COLUMN {self._q(table)}."
                    f"{_quote_ident(name)} "
                    f"IS {_quote_literal(column_comment)}"
                )
        meta = {
            # In canonical(), so a human owner change (or a restore
            # that could not hand ownership back) is a hash
            # mismatch, never silently reversed or claimed.
            "owner": owner,
            "physical": physical,
            "comment": table_comment,
            "inheritance": inheritance,
            # In canonical(), so a human publication add / drop
            # (or a restore that could not re-add the table) is
            # a hash mismatch, never silently reversed or claimed.
            "publications": publications,
            # In canonical(), so a human server/option change
            # (or a restore that could not recreate the foreign
            # table) is a hash mismatch, never silently reversed
            # or claimed.
            "foreign": foreign,
            # In canonical(), so a human rule add / drop (or a
            # restore that could not recreate one) is a hash
            # mismatch, never silently reversed or claimed.
            "rules": rules,
            # In canonical(), so a human statistics create /
            # drop / retune (or a restore that could not
            # recreate one) is a hash mismatch, never silently
            # reversed or claimed.
            "statistics_objects": statistics_objects,
            # Replayed separately from dependents: a partitioned
            # parent's partitions must reattach before its rows
            # are restored (they route), while a dropped child's
            # own reattach runs after its rows and before its
            # indexes. See set_table.
            "inheritance_statements": inheritance_statements,
            # Replayed before inheritance_statements on a
            # recreated table: INHERIT merges a matching local
            # check constraint and refuses a child missing one,
            # and a partition's plain indexes and local
            # constraints must exist before the reattach or
            # clone naming and merges come back wrong (see the
            # index and constraint captures above). In
            # canonical() like the statements it precedes.
            "pre_inheritance_statements": (
                pre_inheritance_statements
            ),
            # In canonical(), so a human index detach (or a
            # restore that could not reattach) is a hash
            # mismatch. Replayed separately from dependents:
            # every partition index must exist before any of
            # them can attach to the parent index. See set_table.
            "index_attach_statements": index_attach_statements,
            # In canonical(), so a human REINDEX fixing an
            # invalid index (or a drop-undo that had to leave
            # one absent) is a hash mismatch, never silently
            # reversed or claimed restored.
            "indexes": indexes,
            # In canonical(), so a human validating a partition
            # clone (or a restore that could not) is a hash
            # mismatch, never silently reversed or claimed.
            "constraints": constraints,
            "dependents": dependents,
            "columns": [
                {
                    "name": r[0],
                    "data_type": r[1],
                    "char_length": r[2],
                    "precision": r[3],
                    "scale": r[4],
                    "nullable": r[5] == "YES",
                    "default": r[6],
                    "is_identity": r[7] == "YES",
                    "identity_generation": r[8],
                    # A generated column recreated as a plain one
                    # keeps its restored values but loses the
                    # derivation, and rollback still claimed
                    # hash-identical. The expression joins the
                    # captured schema, so canonical() covers it.
                    "is_generated": r[9] == "ALWAYS",
                    "generation_expression": r[10],
                    # Exact deparsed type + non-default collation
                    # (see the format_type query above); both join
                    # canonical(), so a human type or collation
                    # change is a hash mismatch, never silently
                    # reversed or claimed restored.
                    "type_sql": exact_types.get(r[0], (None,) * 6)[0],
                    "collation": exact_types.get(r[0], (None,) * 6)[1],
                    "comment": exact_types.get(r[0], (None,) * 6)[2],
                    # Non-default storage / compression /
                    # statistics (see the format_type query above);
                    # in canonical() like the type itself.
                    "storage": exact_types.get(r[0], (None,) * 6)[3],
                    "compression": exact_types.get(r[0], (None,) * 6)[4],
                    "statistics": exact_types.get(r[0], (None,) * 6)[5],
                }
                for r in rows
            ],
            "primary_key": [r[0] for r in pk_rows],
            # The primary key's constraint name, from the
            # captured constraints: CREATE TABLE spells it, or
            # a custom-named key (renamed partition clone,
            # pre-attach key, clone suffixed past a local index
            # occupying the auto-generated name) came back
            # under the auto-generated name while rollback
            # reported a mismatch it could have restored
            # exactly, and in the suffixed case the local index
            # then collided with the recreated key's index and
            # was lost. In canonical() like the constraints it
            # is read from, so a human rename is a mismatch.
            "primary_key_name": next(
                (
                    entry["name"]
                    for entry in constraints
                    if entry["type"] == "p"
                ),
                None,
            ),
            "sequences": sequences,
        }
        self._dropped_schemas[table] = meta
        return meta

    def _columns(self, table: str) -> list[str]:
        meta = self._columns_meta(table)
        return [c["name"] for c in meta["columns"]] if meta else []

    def _writable_columns(self, meta: Optional[dict]) -> list[str]:
        """Columns a restore may write: generated columns reject
        inserts and updates, and their values follow from the
        restored base columns anyway."""
        if not meta:
            return []
        return [
            c["name"] for c in meta["columns"] if not c.get("is_generated")
        ]

    def get_table(self, table: str) -> Optional[list[dict]]:
        """Rows as dicts (primary-key order when a PK exists), or None
        if no such table. Any existing table is readable, whatever
        its name; a name that matches no table is simply absent,
        never SQL (the catalog lookup binds it as a parameter)."""
        meta = self._columns_meta(table)
        if meta is None:
            return None
        cols = [c["name"] for c in meta["columns"]]
        sql = (
            f'SELECT {", ".join(_quote_ident(c) for c in cols)} '
            f"FROM {self._q(table)}"
        )
        if meta["primary_key"]:
            sql += " ORDER BY " + ", ".join(
                _quote_ident(c) for c in meta["primary_key"]
            )
        rows = self._fetchall(sql)
        return [dict(zip(cols, row)) for row in rows]

    def _get_table_physical(
        self, table: str
    ) -> list[tuple[dict, Any, Any]]:
        """Rows with their physical identity (tableoid, ctid).
        Restore deletes excess rows by that identity, never by
        value equality: ``WHERE v = 1.0`` obeys the column's own
        equality, so undoing an inserted Decimal("1.0") beside an
        original Decimal("1.00") matched the original first and
        deleted it. tableoid rides along because partitions and
        inheritance children share ctid values, so ctid alone
        could delete one row per partition. Foreign tables have
        no physical identity here; their rows are never written."""
        meta = self._columns_meta(table)
        if meta is None:
            return []
        if meta.get("foreign"):
            return [
                (row, None, None) for row in self.get_table(table) or []
            ]
        cols = [c["name"] for c in meta["columns"]]
        sql = (
            f'SELECT tableoid, ctid, '
            f'{", ".join(_quote_ident(c) for c in cols)} '
            f"FROM {self._q(table)}"
        )
        if meta["primary_key"]:
            sql += " ORDER BY " + ", ".join(
                _quote_ident(c) for c in meta["primary_key"]
            )
        return [
            (dict(zip(cols, row[2:])), row[0], row[1])
            for row in self._fetchall(sql)
        ]

    def _delete_physical(
        self, table: str, entry: tuple[dict, Any, Any], columns: list[str]
    ) -> None:
        row, tableoid, ctid = entry
        if tableoid is None or ctid is None:
            self._delete_one(table, columns, row)
            return
        self._execute(
            f"DELETE FROM {self._q(table)} "
            "WHERE tableoid = %s AND ctid = %s",
            (tableoid, ctid),
        )

    @property
    def tables(self) -> dict[str, list[dict]]:
        """MockDB-compatible view. Fresh dict; mutating it changes
        nothing in the database."""
        return {name: self.get_table(name) or [] for name in self.table_names()}

    def _schema_state(self) -> Optional[dict]:
        """State of the schema itself, not just its tables.

        A GRANT USAGE/CREATE ON SCHEMA hands every role named
        access to everything in it, and ALTER DEFAULT PRIVILEGES
        decides what grants every future table, sequence, and
        function is born with; neither touches an existing table,
        so canonical() over tables alone called the database
        identical with both left in place. Owner and comment join
        them, the same way table owner and comment are captured.
        Global default privileges (defaclnamespace 0) apply to
        objects created in this schema too, so they are captured
        alongside the schema-scoped ones. Grants collapse to the
        effective privilege per grantee, grantable if any grantor
        made it so, as table grants do. This state is hashed,
        never replayed or reversed: the adapter does not own
        schema DDL, so a concurrent schema grant reports as a
        hash mismatch instead of being silently undone.
        """
        rows = self._fetchall(
            "SELECT o.rolname, "
            "obj_description(n.oid, 'pg_namespace') "
            "FROM pg_namespace n "
            "JOIN pg_roles o ON o.oid = n.nspowner "
            "WHERE n.nspname = %s",
            (self.schema,),
        )
        if not rows:
            return None
        owner, comment = rows[0]
        grant_rows = self._fetchall(
            "SELECT 'grant', NULL, NULL, g.rolname, "
            "ae.privilege_type, ae.is_grantable "
            "FROM pg_namespace n "
            "CROSS JOIN LATERAL aclexplode(n.nspacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE n.nspname = %s "
            "UNION ALL "
            "SELECT CASE WHEN d.defaclnamespace = 0 "
            "THEN 'default-global' ELSE 'default-schema' END, "
            "creator.rolname, d.defaclobjtype, g.rolname, "
            "ae.privilege_type, ae.is_grantable "
            "FROM pg_default_acl d "
            "JOIN pg_roles creator ON creator.oid = d.defaclrole "
            "LEFT JOIN pg_namespace n "
            "ON n.oid = d.defaclnamespace "
            "LEFT JOIN LATERAL aclexplode(d.defaclacl) ae ON true "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE d.defaclnamespace = 0 OR n.nspname = %s "
            "ORDER BY 1, 2 NULLS FIRST, 3 NULLS FIRST, "
            "4 NULLS FIRST, 5 NULLS FIRST",
            (self.schema, self.schema),
        )
        collapsed: dict[tuple, bool] = {}
        for scope, creator, objtype, grantee, privilege, grantable in (
            grant_rows
        ):
            key = (scope, creator, objtype, grantee, privilege)
            collapsed[key] = collapsed.get(key, False) or bool(
                grantable
            )
        return {
            "owner": owner,
            "comment": comment,
            "grants": [
                [*key, grantable]
                for key, grantable in sorted(
                    collapsed.items(),
                    key=lambda item: [
                        "" if part is None else part
                        for part in item[0]
                    ],
                )
            ],
        }

    def _database_state(self) -> Optional[dict]:
        """State of the database itself, not just its schema.

        A GRANT CONNECT, CREATE ON DATABASE hands every role
        named access to the whole database, and ALTER DATABASE
        ... SET decides the configuration every future session
        in it starts with; neither touches a table or the
        schema, so canonical() over those alone called the
        database identical with both left in place. Owner,
        comment, connection limit, and the allow-connections /
        template flags join them, the same way schema owner and
        comment are captured. Per-role settings scoped to this
        database (ALTER ROLE ... IN DATABASE ... SET) are
        captured alongside the database-wide ones; settings for
        other databases and cluster-wide role settings are not
        this database's state. Grants collapse to the effective
        privilege per grantee, grantable if any grantor made it
        so, as schema grants do. This state is hashed, never
        replayed or reversed: the adapter does not own database
        DDL, so a concurrent database grant reports as a hash
        mismatch instead of being silently undone.
        """
        # pg_database is a shared catalog: its comments live in
        # pg_shdescription, where obj_description reads NULL and
        # shobj_description reads the comment.
        rows = self._fetchall(
            "SELECT d.datname, o.rolname, "
            "shobj_description(d.oid, 'pg_database'), "
            "d.datallowconn, d.datconnlimit, d.datistemplate "
            "FROM pg_database d "
            "JOIN pg_roles o ON o.oid = d.datdba "
            "WHERE d.datname = current_database()",
        )
        if not rows:
            return None
        name, owner, comment, allowconn, connlimit, istemplate = (
            rows[0]
        )
        grant_rows = self._fetchall(
            "SELECT g.rolname, ae.privilege_type, ae.is_grantable "
            "FROM pg_database d "
            "CROSS JOIN LATERAL aclexplode(d.datacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE d.datname = current_database()",
        )
        collapsed: dict[tuple, bool] = {}
        for grantee, privilege, grantable in grant_rows:
            key = (grantee, privilege)
            collapsed[key] = collapsed.get(key, False) or bool(
                grantable
            )
        setting_rows = self._fetchall(
            "SELECT r.rolname, cfg "
            "FROM pg_db_role_setting s "
            "JOIN pg_database d ON d.oid = s.setdatabase "
            "LEFT JOIN pg_roles r ON r.oid = s.setrole "
            "CROSS JOIN LATERAL unnest(s.setconfig) cfg "
            "WHERE d.datname = current_database()",
        )
        return {
            "name": name,
            "owner": owner,
            "comment": comment,
            "allowconn": allowconn,
            "connlimit": connlimit,
            "istemplate": istemplate,
            "grants": [
                [*key, grantable]
                for key, grantable in sorted(
                    collapsed.items(),
                    key=lambda item: [
                        "" if part is None else part
                        for part in item[0]
                    ],
                )
            ],
            "settings": sorted(
                ([role, cfg] for role, cfg in setting_rows),
                key=lambda item: ["" if item[0] is None else item[0], item[1]],
            ),
        }


    def _schema_objects(self) -> dict:
        """Non-table objects in the schema: views, routines,
        sequences, types, collations, operators, operator
        families and classes, text search objects, and
        conversions.

        table_names() lists base and foreign tables only, so a
        view or function is invisible to canonical() over tables:
        CREATE OR REPLACE VIEW swapping the query, CREATE OR
        REPLACE FUNCTION flipping a body or adding SECURITY
        DEFINER, and DROP VIEW / DROP FUNCTION outright all left
        the hash unchanged while rollback claimed identical.
        The same held for a standalone sequence (only sequences
        tied to a table column were captured, in that table's
        metadata), an enum gaining a value, a domain gaining a
        default or constraint, a composite/range/base type, and
        a collation: creating, altering, granting on, or
        dropping any of them touched no table row. The same
        held for the objects that define how values compare,
        search, and convert: an operator (its function,
        commutator, and negator), an operator family or class
        and their member operators and support functions (the
        definition of an index's ordering), a text search
        dictionary, configuration and its token mappings,
        parser, or template, and an encoding conversion.
        Definitions,
        owners, comments, and grants are captured; a sequence's
        position is not, as with owned sequences, since it moves
        on every draw including the agent's own. Table, view,
        and sequence rowtypes and auto-created array types are
        excluded (their owners are captured), as are
        extension-member objects: they arrive and leave with
        their extension (hashed itself, in _database_objects),
        and hashing a large extension's hundreds of routines on
        every canonical() would tax every transaction for state
        the adapter does not own either way. Grants collapse to
        the effective privilege
        per grantee, as table grants do. Hashed, never replayed
        or reversed: the adapter does not own this DDL, so a
        concurrent change reports as a hash mismatch instead of
        being silently undone.
        """
        view_rows = self._fetchall(
            "SELECT c.relname, c.relkind, o.rolname, "
            "obj_description(c.oid, 'pg_class'), "
            "pg_get_viewdef(c.oid, true), c.reloptions, "
            "ts.spcname, "
            "(SELECT array_agg(a.attname ORDER BY a.attnum) "
            "FROM pg_attribute a WHERE a.attrelid = c.oid "
            "AND a.attnum > 0 AND NOT a.attisdropped) "
            "FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "JOIN pg_roles o ON o.oid = c.relowner "
            "LEFT JOIN pg_tablespace ts ON ts.oid = c.reltablespace "
            "WHERE n.nspname = %s AND c.relkind IN ('v', 'm') "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_class'::regclass "
            "AND d.objid = c.oid AND d.deptype = 'e') "
            "ORDER BY 1",
            (self.schema,),
        )
        routine_rows = self._fetchall(
            "SELECT p.proname, "
            "pg_get_function_arguments(p.oid), p.prokind, "
            "o.rolname, obj_description(p.oid, 'pg_proc'), "
            "l.lanname, pg_get_function_result(p.oid), "
            "p.provolatile, p.prosecdef, p.proisstrict, "
            "p.proretset, p.proparallel, p.proleakproof, "
            "p.procost, p.prorows, p.proconfig, p.prosrc, "
            "p.probin, p.prosupport::regproc::text "
            "FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "JOIN pg_roles o ON o.oid = p.proowner "
            "JOIN pg_language l ON l.oid = p.prolang "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_proc'::regclass "
            "AND d.objid = p.oid AND d.deptype = 'e') "
            "ORDER BY 1, 2",
            (self.schema,),
        )
        sequence_rows = self._fetchall(
            "SELECT c.relname, o.rolname, "
            "obj_description(c.oid, 'pg_class'), "
            "s.seqtypid::regtype::text, s.seqstart, "
            "s.seqincrement, s.seqmax, s.seqmin, s.seqcache, "
            "s.seqcycle "
            "FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "JOIN pg_roles o ON o.oid = c.relowner "
            "JOIN pg_sequence s ON s.seqrelid = c.oid "
            "WHERE n.nspname = %s AND c.relkind = 'S' "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_class'::regclass "
            "AND d.objid = c.oid AND d.deptype = 'e') "
            "ORDER BY 1",
            (self.schema,),
        )
        type_rows = self._fetchall(
            "SELECT t.typname, t.typtype, o.rolname, "
            "obj_description(t.oid, 'pg_type'), "
            "t.typbasetype::regtype::text, t.typtypmod, "
            "t.typndims, t.typnotnull, t.typdefault, "
            "tc.collname, t.typlen, t.typbyval, t.typalign, "
            "t.typstorage, t.typcategory, t.typispreferred, "
            "t.typinput::regproc::text, "
            "t.typoutput::regproc::text, "
            "t.typreceive::regproc::text, "
            "t.typsend::regproc::text, "
            "t.typmodin::regproc::text, "
            "t.typmodout::regproc::text, "
            "t.typanalyze::regproc::text, "
            "t.typsubscript::regproc::text, "
            "r.rngsubtype::regtype::text, rc.collname, "
            "opc.opcname, r.rngcanonical::regproc::text, "
            "r.rngsubdiff::regproc::text, "
            "(SELECT array_agg(e.enumlabel "
            "ORDER BY e.enumsortorder) FROM pg_enum e "
            "WHERE e.enumtypid = t.oid), "
            "(SELECT array_agg(a.attname || ' ' || "
            "a.atttypid::regtype::text || ' ' || "
            "a.atttypmod || ' ' || "
            "coalesce(ac.collname, '-') ORDER BY a.attnum) "
            "FROM pg_attribute a "
            "LEFT JOIN pg_collation ac "
            "ON ac.oid = a.attcollation "
            "WHERE a.attrelid = t.typrelid "
            "AND a.attnum > 0 AND NOT a.attisdropped), "
            "(SELECT array_agg(con.conname || ' ' || "
            "pg_get_constraintdef(con.oid) || ' ' || "
            "con.convalidated || ' ' || "
            "coalesce(obj_description(con.oid, "
            "'pg_constraint'), '-') ORDER BY con.conname) "
            "FROM pg_constraint con "
            "WHERE con.contypid = t.oid) "
            "FROM pg_type t "
            "JOIN pg_namespace n ON n.oid = t.typnamespace "
            "JOIN pg_roles o ON o.oid = t.typowner "
            "LEFT JOIN pg_collation tc "
            "ON tc.oid = t.typcollation "
            "LEFT JOIN pg_range r "
            "ON r.rngtypid = t.oid OR r.rngmultitypid = t.oid "
            "LEFT JOIN pg_collation rc "
            "ON rc.oid = r.rngcollation "
            "LEFT JOIN pg_opclass opc "
            "ON opc.oid = r.rngsubopc "
            "WHERE n.nspname = %s AND t.typelem = 0 "
            "AND t.typtype IN ('b', 'c', 'd', 'e', 'r', 'm') "
            "AND (t.typrelid = 0 OR EXISTS "
            "(SELECT 1 FROM pg_class c WHERE c.oid = t.typrelid "
            "AND c.relkind = 'c')) "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_type'::regclass "
            "AND d.objid = t.oid AND d.deptype = 'e') "
            "ORDER BY 1",
            (self.schema,),
        )
        # The ICU locale column was renamed colliculocale ->
        # colllocale in Postgres 17 when it generalized beyond
        # ICU; asking for the wrong spelling errors out of
        # canonical() on every database.
        locale_column = (
            "c.colllocale" if self._server_version_num() >= 170000
            else "c.colliculocale"
        )
        collation_rows = self._fetchall(
            "SELECT c.collname, o.rolname, "
            "obj_description(c.oid, 'pg_collation'), "
            "c.collprovider, c.collisdeterministic, "
            f"c.collencoding, c.collcollate, c.collctype, "
            f"{locale_column}, c.collversion "
            "FROM pg_collation c "
            "JOIN pg_namespace n ON n.oid = c.collnamespace "
            "JOIN pg_roles o ON o.oid = c.collowner "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_collation'::regclass "
            "AND d.objid = c.oid AND d.deptype = 'e') "
            "ORDER BY 1",
            (self.schema,),
        )
        operator_rows = self._fetchall(
            "SELECT o.oprname, "
            "CASE WHEN o.oprleft = 0 THEN NULL "
            "ELSE o.oprleft::regtype::text END, "
            "CASE WHEN o.oprright = 0 THEN NULL "
            "ELSE o.oprright::regtype::text END, "
            "o.oprresult::regtype::text, ow.rolname, "
            "obj_description(o.oid, 'pg_operator'), "
            "fn.nspname, f.proname, "
            "pg_get_function_identity_arguments(f.oid), "
            "com.oprname, "
            "CASE WHEN com.oprleft = 0 THEN NULL "
            "ELSE com.oprleft::regtype::text END, "
            "CASE WHEN com.oprright = 0 THEN NULL "
            "ELSE com.oprright::regtype::text END, "
            "neg.oprname, "
            "CASE WHEN neg.oprleft = 0 THEN NULL "
            "ELSE neg.oprleft::regtype::text END, "
            "CASE WHEN neg.oprright = 0 THEN NULL "
            "ELSE neg.oprright::regtype::text END, "
            "o.oprcanmerge, o.oprcanhash, "
            "o.oprrest::regproc::text, "
            "o.oprjoin::regproc::text "
            "FROM pg_operator o "
            "JOIN pg_namespace n ON n.oid = o.oprnamespace "
            "JOIN pg_roles ow ON ow.oid = o.oprowner "
            "JOIN pg_proc f ON f.oid = o.oprcode "
            "JOIN pg_namespace fn ON fn.oid = f.pronamespace "
            "LEFT JOIN pg_operator com ON com.oid = o.oprcom "
            "LEFT JOIN pg_operator neg ON neg.oid = o.oprnegate "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_operator'::regclass "
            "AND d.objid = o.oid AND d.deptype = 'e') "
            "ORDER BY 1, 2 NULLS FIRST, 3 NULLS FIRST",
            (self.schema,),
        )
        family_rows = self._fetchall(
            "SELECT f.opfname, am.amname, ow.rolname, "
            "obj_description(f.oid, 'pg_opfamily'), "
            "(SELECT array_agg(m.amopstrategy || ' ' || "
            "m.amoplefttype::regtype::text || ' ' || "
            "m.amoprighttype::regtype::text || ' ' || "
            "on2.nspname || '.' || op.oprname || '(' || "
            "coalesce(op.oprleft::regtype::text, '-') || ',' || "
            "coalesce(op.oprright::regtype::text, '-') || ') ' || "
            "m.amoppurpose::text || ' ' || "
            "coalesce(sf.opfname, '-') "
            "ORDER BY m.amopstrategy, "
            "m.amoplefttype::regtype::text, "
            "m.amoprighttype::regtype::text) "
            "FROM pg_amop m "
            "JOIN pg_operator op ON op.oid = m.amopopr "
            "JOIN pg_namespace on2 ON on2.oid = op.oprnamespace "
            "LEFT JOIN pg_opfamily sf "
            "ON sf.oid = m.amopsortfamily "
            "WHERE m.amopfamily = f.oid), "
            "(SELECT array_agg(p.amprocnum || ' ' || "
            "p.amproclefttype::regtype::text || ' ' || "
            "p.amprocrighttype::regtype::text || ' ' || "
            "pn.nspname || '.' || pr.proname || '(' || "
            "pg_get_function_identity_arguments(pr.oid) || ')' "
            "ORDER BY p.amprocnum, "
            "p.amproclefttype::regtype::text, "
            "p.amprocrighttype::regtype::text) "
            "FROM pg_amproc p "
            "JOIN pg_proc pr ON pr.oid = p.amproc "
            "JOIN pg_namespace pn ON pn.oid = pr.pronamespace "
            "WHERE p.amprocfamily = f.oid) "
            "FROM pg_opfamily f "
            "JOIN pg_namespace n ON n.oid = f.opfnamespace "
            "JOIN pg_am am ON am.oid = f.opfmethod "
            "JOIN pg_roles ow ON ow.oid = f.opfowner "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_opfamily'::regclass "
            "AND d.objid = f.oid AND d.deptype = 'e') "
            "ORDER BY 1, 2",
            (self.schema,),
        )
        class_rows = self._fetchall(
            "SELECT c.opcname, am.amname, "
            "c.opcintype::regtype::text, "
            "CASE WHEN c.opckeytype = 0 THEN NULL "
            "ELSE c.opckeytype::regtype::text END, "
            "c.opcdefault, ow.rolname, "
            "obj_description(c.oid, 'pg_opclass'), "
            "fn.nspname, fam.opfname "
            "FROM pg_opclass c "
            "JOIN pg_namespace n ON n.oid = c.opcnamespace "
            "JOIN pg_am am ON am.oid = c.opcmethod "
            "JOIN pg_roles ow ON ow.oid = c.opcowner "
            "JOIN pg_opfamily fam ON fam.oid = c.opcfamily "
            "JOIN pg_namespace fn ON fn.oid = fam.opfnamespace "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_opclass'::regclass "
            "AND d.objid = c.oid AND d.deptype = 'e') "
            "ORDER BY 1, 2",
            (self.schema,),
        )
        dictionary_rows = self._fetchall(
            "SELECT d.dictname, tn.nspname, tmpl.tmplname, "
            "d.dictinitoption, ow.rolname, "
            "obj_description(d.oid, 'pg_ts_dict') "
            "FROM pg_ts_dict d "
            "JOIN pg_namespace n ON n.oid = d.dictnamespace "
            "JOIN pg_ts_template tmpl "
            "ON tmpl.oid = d.dicttemplate "
            "JOIN pg_namespace tn ON tn.oid = tmpl.tmplnamespace "
            "JOIN pg_roles ow ON ow.oid = d.dictowner "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_ts_dict'::regclass "
            "AND dep.objid = d.oid AND dep.deptype = 'e') "
            "ORDER BY 1",
            (self.schema,),
        )
        config_rows = self._fetchall(
            "SELECT c.cfgname, pn.nspname, par.prsname, "
            "ow.rolname, "
            "obj_description(c.oid, 'pg_ts_config'), "
            "(SELECT array_agg(coalesce((SELECT tt.alias "
            "FROM ts_token_type(c.cfgparser) tt "
            "WHERE tt.tokid = m.maptokentype), "
            "m.maptokentype::text) || ' ' || m.mapseqno || ' ' || "
            "dn.nspname || '.' || dict.dictname "
            "ORDER BY m.maptokentype, m.mapseqno) "
            "FROM pg_ts_config_map m "
            "JOIN pg_ts_dict dict ON dict.oid = m.mapdict "
            "JOIN pg_namespace dn "
            "ON dn.oid = dict.dictnamespace "
            "WHERE m.mapcfg = c.oid) "
            "FROM pg_ts_config c "
            "JOIN pg_namespace n ON n.oid = c.cfgnamespace "
            "JOIN pg_ts_parser par ON par.oid = c.cfgparser "
            "JOIN pg_namespace pn ON pn.oid = par.prsnamespace "
            "JOIN pg_roles ow ON ow.oid = c.cfgowner "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_ts_config'::regclass "
            "AND dep.objid = c.oid AND dep.deptype = 'e') "
            "ORDER BY 1",
            (self.schema,),
        )
        parser_rows = self._fetchall(
            "SELECT p.prsname, "
            "obj_description(p.oid, 'pg_ts_parser'), "
            "p.prsstart::regproc::text, "
            "p.prstoken::regproc::text, "
            "p.prsend::regproc::text, "
            "p.prsheadline::regproc::text, "
            "p.prslextype::regproc::text "
            "FROM pg_ts_parser p "
            "JOIN pg_namespace n ON n.oid = p.prsnamespace "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_ts_parser'::regclass "
            "AND dep.objid = p.oid AND dep.deptype = 'e') "
            "ORDER BY 1",
            (self.schema,),
        )
        template_rows = self._fetchall(
            "SELECT t.tmplname, "
            "obj_description(t.oid, 'pg_ts_template'), "
            "t.tmplinit::regproc::text, "
            "t.tmpllexize::regproc::text "
            "FROM pg_ts_template t "
            "JOIN pg_namespace n ON n.oid = t.tmplnamespace "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_ts_template'::regclass "
            "AND dep.objid = t.oid AND dep.deptype = 'e') "
            "ORDER BY 1",
            (self.schema,),
        )
        conversion_rows = self._fetchall(
            "SELECT c.conname, ow.rolname, "
            "pg_encoding_to_char(c.conforencoding), "
            "pg_encoding_to_char(c.contoencoding), "
            "fn.nspname, f.proname, "
            "pg_get_function_identity_arguments(f.oid), "
            "c.condefault, "
            "obj_description(c.oid, 'pg_conversion') "
            "FROM pg_conversion c "
            "JOIN pg_namespace n ON n.oid = c.connamespace "
            "JOIN pg_roles ow ON ow.oid = c.conowner "
            "JOIN pg_proc f ON f.oid = c.conproc "
            "JOIN pg_namespace fn ON fn.oid = f.pronamespace "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_conversion'::regclass "
            "AND dep.objid = c.oid AND dep.deptype = 'e') "
            "ORDER BY 1",
            (self.schema,),
        )
        grant_rows = self._fetchall(
            "SELECT 'view', c.relname, NULL, g.rolname, "
            "ae.privilege_type, ae.is_grantable "
            "FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "CROSS JOIN LATERAL aclexplode(c.relacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE n.nspname = %s AND c.relkind IN ('v', 'm') "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_class'::regclass "
            "AND d.objid = c.oid AND d.deptype = 'e') "
            "UNION ALL "
            "SELECT 'routine', p.proname, "
            "pg_get_function_identity_arguments(p.oid), "
            "g.rolname, ae.privilege_type, ae.is_grantable "
            "FROM pg_proc p "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "CROSS JOIN LATERAL aclexplode(p.proacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE n.nspname = %s "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_proc'::regclass "
            "AND d.objid = p.oid AND d.deptype = 'e') "
            "UNION ALL "
            "SELECT 'sequence', c.relname, NULL, g.rolname, "
            "ae.privilege_type, ae.is_grantable "
            "FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "CROSS JOIN LATERAL aclexplode(c.relacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE n.nspname = %s AND c.relkind = 'S' "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_class'::regclass "
            "AND d.objid = c.oid AND d.deptype = 'e') "
            "UNION ALL "
            "SELECT 'type', t.typname, NULL, g.rolname, "
            "ae.privilege_type, ae.is_grantable "
            "FROM pg_type t "
            "JOIN pg_namespace n ON n.oid = t.typnamespace "
            "CROSS JOIN LATERAL aclexplode(t.typacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE n.nspname = %s AND t.typelem = 0 "
            "AND t.typtype IN ('b', 'c', 'd', 'e', 'r', 'm') "
            "AND (t.typrelid = 0 OR EXISTS "
            "(SELECT 1 FROM pg_class c WHERE c.oid = t.typrelid "
            "AND c.relkind = 'c')) "
            "AND NOT EXISTS (SELECT 1 FROM pg_depend d "
            "WHERE d.classid = 'pg_type'::regclass "
            "AND d.objid = t.oid AND d.deptype = 'e') "
            "ORDER BY 1, 2, 3 NULLS FIRST, 4 NULLS FIRST, 5",
            (self.schema, self.schema, self.schema, self.schema),
        )
        collapsed: dict[tuple, bool] = {}
        for kind, name, identity, grantee, privilege, grantable in (
            grant_rows
        ):
            key = (kind, name, identity, grantee, privilege)
            collapsed[key] = collapsed.get(key, False) or bool(
                grantable
            )
        return {
            "views": [
                [
                    name,
                    kind,
                    owner,
                    comment,
                    definition,
                    sorted(options or []),
                    tablespace,
                    list(columns or []),
                ]
                for (
                    name,
                    kind,
                    owner,
                    comment,
                    definition,
                    options,
                    tablespace,
                    columns,
                ) in view_rows
            ],
            "routines": [
                [
                    name,
                    arguments,
                    kind,
                    owner,
                    comment,
                    language,
                    result,
                    volatile,
                    secdef,
                    strict,
                    retset,
                    parallel,
                    leakproof,
                    cost,
                    rows,
                    sorted(config or []),
                    src,
                    bin_,
                    support,
                ]
                for (
                    name,
                    arguments,
                    kind,
                    owner,
                    comment,
                    language,
                    result,
                    volatile,
                    secdef,
                    strict,
                    retset,
                    parallel,
                    leakproof,
                    cost,
                    rows,
                    config,
                    src,
                    bin_,
                    support,
                ) in routine_rows
            ],
            "sequences": [list(row) for row in sequence_rows],
            "types": [
                [
                    *row[:29],
                    list(row[29] or []),
                    list(row[30] or []),
                    list(row[31] or []),
                ]
                for row in type_rows
            ],
            "collations": [list(row) for row in collation_rows],
            "operators": [list(row) for row in operator_rows],
            "operator_families": [
                [*row[:4], list(row[4] or []), list(row[5] or [])]
                for row in family_rows
            ],
            "operator_classes": [
                list(row) for row in class_rows
            ],
            "text_search_dictionaries": [
                list(row) for row in dictionary_rows
            ],
            "text_search_configurations": [
                [*row[:5], list(row[5] or [])]
                for row in config_rows
            ],
            "text_search_parsers": [
                list(row) for row in parser_rows
            ],
            "text_search_templates": [
                list(row) for row in template_rows
            ],
            "conversions": [list(row) for row in conversion_rows],
            "grants": [
                [*key, grantable]
                for key, grantable in sorted(
                    collapsed.items(),
                    key=lambda item: [
                        "" if part is None else part
                        for part in item[0]
                    ],
                )
            ],
        }

    def _database_objects(self) -> dict:
        """Database-level objects: extensions, event triggers,
        foreign data wrappers, foreign servers, user mappings,
        publications, subscriptions, casts, transforms,
        procedural languages, access methods, and large
        objects.

        Extension-member objects are excluded from
        _schema_objects, so until the extension itself was
        hashed, CREATE EXTENSION, ALTER EXTENSION ... UPDATE /
        SET SCHEMA, and DROP EXTENSION all left canonical()
        byte-identical while installing or removing whole
        function and type families. An event trigger's function
        is a routine and is hashed as one, but the binding was
        not: creating a trigger that runs on every DDL command,
        disabling one, or dropping it outright touched no table
        and no routine. The same held for the access paths out
        of and into the database: a foreign server repointed at
        another host, a user mapping handed a new remote
        identity, a GRANT USAGE ON FOREIGN SERVER, an empty
        publication created or its publish set narrowed, and a
        subscription created, disabled, or repointed at another
        publisher all left canonical() byte-identical (only a
        publication's table membership was captured, per table).
        Casts and transforms have no namespace of their own, and
        neither do procedural languages or access methods: an
        implicit cast redefining how a value converts, a
        transform redefining how a type crosses into a language,
        a trusted language handed to a role, and an access
        method naming a new index handler all left canonical()
        byte-identical. Extension-member casts, transforms,
        languages, and access methods are excluded, as in the
        schema: they arrive and leave with their extension.
        Large objects hold data, not just definitions, and
        live in no schema at all: creating one, rewriting its
        bytes with lo_put, commenting on it, granting SELECT
        on it, or unlinking it touched no table and left
        canonical() byte-identical, so a rollback could
        report hash-identical with the payload tampered or
        gone. Identity is the oid other rows reference, so a
        same-bytes replacement under a fresh oid is a
        mismatch, as it should be. Content joins as a digest
        and length, never the bytes; direct pg_largeobject
        reads are superuser-only and lo_get enforces the
        object's own ACL, so the digest is taken only when
        the connecting role may read the object (superuser,
        owner membership, or a SELECT grant) and is NULL
        otherwise, the same masking the server applies to
        password options: an unreadable object's owner,
        comment, and grants still hash, and its content
        change becomes visible to a reader who can read it.
        Name, version, relocatability, target schema, owner,
        comment, and config tables are captured for extensions;
        event, function identity, enabled state, tags, owner,
        and comment for event triggers; handler/validator
        identity and owner for wrappers; wrapper, type, version,
        and owner for servers; the mapped role for user mappings;
        the all-tables/all-sequences flags and publish set for
        publications; enabled state, publication list, slot, and
        replication options for subscriptions; oid, owner,
        comment, and content digest/length for large objects;
        grants on wrappers, servers, languages, and large
        objects collapse to the effective privilege per
        grantee. Option lists and subscription connection
        strings can carry passwords, so only a digest of each
        joins the hash, never the text (and the server itself
        masks password options from roles that may not see them,
        so a masked rotation is invisible until an unmasked
        reader hashes it). Hashed, never replayed or reversed:
        the adapter does not own this DDL, so a concurrent
        change reports as a hash mismatch instead of being
        silently undone.
        """
        extension_rows = self._fetchall(
            "SELECT e.extname, e.extversion, e.extrelocatable, "
            "n.nspname, o.rolname, "
            "obj_description(e.oid, 'pg_extension'), "
            "e.extconfig::text[], e.extcondition "
            "FROM pg_extension e "
            "JOIN pg_namespace n ON n.oid = e.extnamespace "
            "JOIN pg_roles o ON o.oid = e.extowner "
            "ORDER BY 1",
        )
        trigger_rows = self._fetchall(
            "SELECT t.evtname, t.evtevent, o.rolname, "
            "obj_description(t.oid, 'pg_event_trigger'), "
            "n.nspname, p.proname, "
            "pg_get_function_identity_arguments(p.oid), "
            "t.evtenabled, t.evttags "
            "FROM pg_event_trigger t "
            "JOIN pg_roles o ON o.oid = t.evtowner "
            "JOIN pg_proc p ON p.oid = t.evtfoid "
            "JOIN pg_namespace n ON n.oid = p.pronamespace "
            "ORDER BY 1",
        )

        def options_digest(column: str) -> str:
            # Sorted, so an option list rewritten in another
            # order hashes the same; digested, so a password
            # option never enters the canonical string.
            return (
                "(SELECT md5(string_agg(x, chr(1) ORDER BY x)) "
                f"FROM unnest({column}) AS x)"
            )

        wrapper_rows = self._fetchall(
            "SELECT f.fdwname, o.rolname, "
            "hn.nspname, h.proname, "
            "pg_get_function_identity_arguments(h.oid), "
            "vn.nspname, v.proname, "
            "pg_get_function_identity_arguments(v.oid), "
            f"{options_digest('f.fdwoptions')}, "
            "obj_description(f.oid, 'pg_foreign_data_wrapper') "
            "FROM pg_foreign_data_wrapper f "
            "JOIN pg_roles o ON o.oid = f.fdwowner "
            "LEFT JOIN pg_proc h ON h.oid = f.fdwhandler "
            "LEFT JOIN pg_namespace hn "
            "ON hn.oid = h.pronamespace "
            "LEFT JOIN pg_proc v ON v.oid = f.fdwvalidator "
            "LEFT JOIN pg_namespace vn "
            "ON vn.oid = v.pronamespace "
            "ORDER BY 1",
        )
        server_rows = self._fetchall(
            "SELECT s.srvname, f.fdwname, s.srvtype, "
            "s.srvversion, o.rolname, "
            f"{options_digest('s.srvoptions')}, "
            "obj_description(s.oid, 'pg_foreign_server') "
            "FROM pg_foreign_server s "
            "JOIN pg_foreign_data_wrapper f "
            "ON f.oid = s.srvfdw "
            "JOIN pg_roles o ON o.oid = s.srvowner "
            "ORDER BY 1",
        )
        mapping_rows = self._fetchall(
            "SELECT s.srvname, "
            "CASE WHEN m.umuser = 0 THEN 'PUBLIC' "
            "ELSE u.rolname END, "
            f"{options_digest('m.umoptions')} "
            "FROM pg_user_mapping m "
            "JOIN pg_foreign_server s ON s.oid = m.umserver "
            "LEFT JOIN pg_roles u ON u.oid = m.umuser "
            "ORDER BY 1, 2",
        )
        version = self._server_version_num()
        all_sequences = (
            "p.puballsequences" if version >= 190000 else "false"
        )
        generated_columns = (
            "p.pubgencols" if version >= 180000 else "NULL"
        )
        publication_rows = self._fetchall(
            "SELECT p.pubname, o.rolname, p.puballtables, "
            f"{all_sequences}, p.pubinsert, p.pubupdate, "
            "p.pubdelete, p.pubtruncate, p.pubviaroot, "
            f"{generated_columns}, "
            "obj_description(p.oid, 'pg_publication') "
            "FROM pg_publication p "
            "JOIN pg_roles o ON o.oid = p.pubowner "
            "ORDER BY 1",
        )
        password_required = (
            "s.subpasswordrequired"
            if version >= 150000
            else "NULL"
        )
        run_as_owner = (
            "s.subrunasowner" if version >= 150000 else "NULL"
        )
        origin = "s.suborigin" if version >= 160000 else "NULL"
        failover = (
            "s.subfailover" if version >= 170000 else "NULL"
        )
        retain_dead = (
            "s.subretaindeadtuples"
            if version >= 180000
            else "NULL"
        )
        subscription_rows = self._fetchall(
            "SELECT s.subname, o.rolname, s.subenabled, "
            "s.subpublications, s.subslotname, "
            "s.subsynccommit, s.subbinary, s.substream, "
            "s.subtwophasestate, s.subdisableonerr, "
            f"{password_required}, {run_as_owner}, {origin}, "
            f"{failover}, {retain_dead}, md5(s.subconninfo), "
            "obj_description(s.oid, 'pg_subscription') "
            "FROM pg_subscription s "
            "JOIN pg_roles o ON o.oid = s.subowner "
            "WHERE s.subdbid = (SELECT oid FROM pg_database "
            "WHERE datname = current_database()) "
            "ORDER BY 1",
        )
        cast_rows = self._fetchall(
            "SELECT c.castsource::regtype::text, "
            "c.casttarget::regtype::text, "
            "fn.nspname, f.proname, "
            "CASE WHEN f.oid IS NULL THEN NULL "
            "ELSE pg_get_function_identity_arguments(f.oid) END, "
            "c.castcontext, c.castmethod, "
            "obj_description(c.oid, 'pg_cast') "
            "FROM pg_cast c "
            "LEFT JOIN pg_proc f ON f.oid = c.castfunc "
            "LEFT JOIN pg_namespace fn ON fn.oid = f.pronamespace "
            "WHERE NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_cast'::regclass "
            "AND dep.objid = c.oid AND dep.deptype = 'e') "
            "ORDER BY 1, 2",
        )
        transform_rows = self._fetchall(
            "SELECT t.trftype::regtype::text, l.lanname, "
            "ffn.nspname, ff.proname, "
            "CASE WHEN ff.oid IS NULL THEN NULL "
            "ELSE pg_get_function_identity_arguments(ff.oid) END, "
            "tfn.nspname, tf.proname, "
            "CASE WHEN tf.oid IS NULL THEN NULL "
            "ELSE pg_get_function_identity_arguments(tf.oid) END, "
            "obj_description(t.oid, 'pg_transform') "
            "FROM pg_transform t "
            "JOIN pg_language l ON l.oid = t.trflang "
            "LEFT JOIN pg_proc ff ON ff.oid = t.trffromsql "
            "LEFT JOIN pg_namespace ffn "
            "ON ffn.oid = ff.pronamespace "
            "LEFT JOIN pg_proc tf ON tf.oid = t.trftosql "
            "LEFT JOIN pg_namespace tfn "
            "ON tfn.oid = tf.pronamespace "
            "WHERE NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_transform'::regclass "
            "AND dep.objid = t.oid AND dep.deptype = 'e') "
            "ORDER BY 1, 2",
        )
        language_rows = self._fetchall(
            "SELECT l.lanname, ow.rolname, l.lanpltrusted, "
            "hn.nspname, h.proname, "
            "CASE WHEN h.oid IS NULL THEN NULL "
            "ELSE pg_get_function_identity_arguments(h.oid) END, "
            "iln.nspname, il.proname, "
            "CASE WHEN il.oid IS NULL THEN NULL "
            "ELSE pg_get_function_identity_arguments(il.oid) END, "
            "vn.nspname, v.proname, "
            "CASE WHEN v.oid IS NULL THEN NULL "
            "ELSE pg_get_function_identity_arguments(v.oid) END, "
            "obj_description(l.oid, 'pg_language') "
            "FROM pg_language l "
            "JOIN pg_roles ow ON ow.oid = l.lanowner "
            "LEFT JOIN pg_proc h ON h.oid = l.lanplcallfoid "
            "LEFT JOIN pg_namespace hn ON hn.oid = h.pronamespace "
            "LEFT JOIN pg_proc il ON il.oid = l.laninline "
            "LEFT JOIN pg_namespace iln "
            "ON iln.oid = il.pronamespace "
            "LEFT JOIN pg_proc v ON v.oid = l.lanvalidator "
            "LEFT JOIN pg_namespace vn ON vn.oid = v.pronamespace "
            "WHERE NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_language'::regclass "
            "AND dep.objid = l.oid AND dep.deptype = 'e') "
            "ORDER BY 1",
        )
        access_method_rows = self._fetchall(
            "SELECT am.amname, am.amtype, "
            "hn.nspname, h.proname, "
            "pg_get_function_identity_arguments(h.oid), "
            "obj_description(am.oid, 'pg_am') "
            "FROM pg_am am "
            "JOIN pg_proc h ON h.oid = am.amhandler "
            "JOIN pg_namespace hn ON hn.oid = h.pronamespace "
            "WHERE NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_am'::regclass "
            "AND dep.objid = am.oid AND dep.deptype = 'e') "
            "ORDER BY 1",
        )
        readable = (
            "((SELECT rolsuper FROM pg_roles "
            "WHERE rolname = current_user) "
            "OR pg_has_role(current_user, m.lomowner, 'member') "
            "OR EXISTS (SELECT 1 FROM aclexplode(m.lomacl) ae "
            "WHERE ae.privilege_type = 'SELECT' "
            "AND (ae.grantee = 0 "
            "OR pg_has_role(current_user, ae.grantee, "
            "'member'))))"
        )
        large_object_rows = self._fetchall(
            "SELECT m.oid, o.rolname, "
            "obj_description(m.oid, 'pg_largeobject'), "
            f"CASE WHEN {readable} "
            "THEN md5(lo_get(m.oid)) END, "
            f"CASE WHEN {readable} "
            "THEN octet_length(lo_get(m.oid)) END "
            "FROM pg_largeobject_metadata m "
            "JOIN pg_roles o ON o.oid = m.lomowner "
            "ORDER BY 1",
        )
        grant_rows = self._fetchall(
            "SELECT 'foreign_data_wrapper', f.fdwname, "
            "g.rolname, ae.privilege_type, ae.is_grantable "
            "FROM pg_foreign_data_wrapper f "
            "CROSS JOIN LATERAL aclexplode(f.fdwacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "UNION ALL "
            "SELECT 'foreign_server', s.srvname, "
            "g.rolname, ae.privilege_type, ae.is_grantable "
            "FROM pg_foreign_server s "
            "CROSS JOIN LATERAL aclexplode(s.srvacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "UNION ALL "
            "SELECT 'language', l.lanname, "
            "g.rolname, ae.privilege_type, ae.is_grantable "
            "FROM pg_language l "
            "CROSS JOIN LATERAL aclexplode(l.lanacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "WHERE NOT EXISTS (SELECT 1 FROM pg_depend dep "
            "WHERE dep.classid = 'pg_language'::regclass "
            "AND dep.objid = l.oid AND dep.deptype = 'e') "
            "UNION ALL "
            "SELECT 'large_object', m.oid::text, "
            "g.rolname, ae.privilege_type, ae.is_grantable "
            "FROM pg_largeobject_metadata m "
            "CROSS JOIN LATERAL aclexplode(m.lomacl) ae "
            "LEFT JOIN pg_roles g ON g.oid = ae.grantee "
            "ORDER BY 1, 2, 3 NULLS FIRST, 4",
        )
        collapsed: dict[tuple, bool] = {}
        for kind, name, grantee, privilege, grantable in (
            grant_rows
        ):
            key = (kind, name, grantee, privilege)
            collapsed[key] = collapsed.get(key, False) or bool(
                grantable
            )
        return {
            "extensions": [
                [
                    name,
                    version,
                    relocatable,
                    namespace,
                    owner,
                    comment,
                    list(config or []),
                    list(condition or []),
                ]
                for (
                    name,
                    version,
                    relocatable,
                    namespace,
                    owner,
                    comment,
                    config,
                    condition,
                ) in extension_rows
            ],
            "event_triggers": [
                [
                    name,
                    event,
                    owner,
                    comment,
                    namespace,
                    function,
                    arguments,
                    enabled,
                    sorted(tags or []),
                ]
                for (
                    name,
                    event,
                    owner,
                    comment,
                    namespace,
                    function,
                    arguments,
                    enabled,
                    tags,
                ) in trigger_rows
            ],
            "foreign_data_wrappers": [
                list(row) for row in wrapper_rows
            ],
            "foreign_servers": [
                list(row) for row in server_rows
            ],
            "user_mappings": [
                list(row) for row in mapping_rows
            ],
            "publications": [
                list(row) for row in publication_rows
            ],
            "subscriptions": [
                [
                    *row[:3],
                    sorted(row[3] or []),
                    *row[4:],
                ]
                for row in subscription_rows
            ],
            "casts": [list(row) for row in cast_rows],
            "transforms": [list(row) for row in transform_rows],
            "languages": [list(row) for row in language_rows],
            "access_methods": [
                list(row) for row in access_method_rows
            ],
            "large_objects": [
                list(row) for row in large_object_rows
            ],
            "grants": [
                [*key, grantable]
                for key, grantable in sorted(
                    collapsed.items(),
                    key=lambda item: [
                        "" if part is None else part
                        for part in item[0]
                    ],
                )
            ],
        }

    def canonical(self) -> str:
        schemas = {}
        for name in self.table_names():
            meta = self._columns_meta(name)
            if meta is not None:
                # A sequence position moves on every default insert,
                # including the agent's own; hashing it would report
                # a mismatch after a perfect rollback. The sequence
                # definition is hashed, the position is not.
                meta = {
                    **meta,
                    "sequences": [
                        {
                            key: value
                            for key, value in seq.items()
                            if key not in ("last_value", "is_called")
                        }
                        for seq in meta.get("sequences", [])
                    ],
                }
            schemas[name] = meta
        # Rows hash as a multiset, not in physical order: a Postgres
        # table has no row order (get_table can only ORDER BY a
        # primary key), and a cascade restore reinserts child rows
        # at the physical end. Hashing the read order reported that
        # exact restore as a mismatch with no conflicts. Sorting by
        # the canonical encoding keeps duplicates counted.
        tables = {
            name: sorted(rows, key=canonical_json)
            for name, rows in self.tables.items()
        }
        return canonical_json(
            {
                "database_state": self._database_state(),
                "database_objects": self._database_objects(),
                "schema_state": self._schema_state(),
                "schema_objects": self._schema_objects(),
                "schemas": schemas,
                "tables": tables,
            }
        )

    # ------------------------------------------------ cascade undo

    def _fk_child_tables(self, table: str) -> list[str]:
        """Tables that reference ``table`` through a foreign key,
        transitively (a cascade into a child can cascade further),
        parents before children. The table itself is excluded: a
        self-referencing cascade lands in the table the caller
        already snapshots. Child names come from the catalog, so a
        pre-existing child with an unusual name is followed like
        any other instead of being skipped."""
        # pg_catalog, not information_schema: joining
        # table_constraints to constraint_column_usage on
        # constraint name alone cross-matches every foreign key
        # that shares a name, and names like fk_user_id repeat
        # across tables in real schemas. Each parent then
        # claimed the other parents' children, so a delete
        # snapshotted unrelated tables and rollback reverted
        # concurrent human writes to them as if a cascade had
        # caused them. confrelid names the referenced table
        # exactly.
        rows = self._fetchall(
            "SELECT child.relname, parent.relname "
            "FROM pg_constraint c "
            "JOIN pg_class child ON child.oid = c.conrelid "
            "JOIN pg_namespace cn ON cn.oid = child.relnamespace "
            "JOIN pg_class parent ON parent.oid = c.confrelid "
            "JOIN pg_namespace pn ON pn.oid = parent.relnamespace "
            "WHERE c.contype = 'f' "
            "AND cn.nspname = %s AND pn.nspname = %s",
            (self.schema, self.schema),
        )
        children: dict[str, list[str]] = {}
        for child, parent in rows:
            siblings = children.setdefault(parent, [])
            if child not in siblings:
                siblings.append(child)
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
                if not _pop_exact(removed, row):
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

    def _try_execute(self, sql: str, params: Any = ()) -> bool:
        """Best-effort write under a savepoint. A failed statement
        aborts a Postgres transaction, and the adapter's usual
        rollback-on-error would take the already-restored parent
        rows with it; rolling back to the savepoint confines the
        failure to this one child row, leaving canonical() to
        report the loss as a hash mismatch."""
        cur = self._conn.cursor()
        try:
            cur.execute("SAVEPOINT txguard_undo")
            try:
                cur.execute(sql, params)
            except Exception:
                cur.execute("ROLLBACK TO SAVEPOINT txguard_undo")
                cur.execute("RELEASE SAVEPOINT txguard_undo")
                return False
            cur.execute("RELEASE SAVEPOINT txguard_undo")
            return True
        finally:
            cur.close()

    def _undo_cascade(self, table: str) -> None:
        """Undo child-row changes cascades from ``table`` caused.
        Added rows (the SET NULL / SET DEFAULT rewrites) are deleted
        only while still present exactly, and removed rows
        reinserted only while still missing, so concurrent human
        edits to child rows are preserved; anything that cannot be
        restored is left for canonical() to report as a hash
        mismatch."""
        pending = self._cascade_undo.pop(table, [])
        # A rewritten row (SET NULL / SET DEFAULT) is updated back in
        # place when its primary key identifies the original:
        # deleting it to reinsert the original would cascade into
        # ITS children and destroy rows the original cascade never
        # touched. The update only lands while the row still matches
        # its post-cascade state exactly.
        rewritten: list[tuple[str, list[dict], list[dict]]] = []
        for child, removed, added in pending:
            meta = self._columns_meta(child)
            if meta is None:
                rewritten.append((child, removed, added))
                continue
            pk = meta["primary_key"]
            columns = [c["name"] for c in meta["columns"]]
            still_removed = list(removed)
            still_added: list[dict] = []
            physical = self._get_table_physical(child)
            for row in added:
                original = None
                if pk and all(row.get(c) is not None for c in pk):
                    for candidate in still_removed:
                        if all(
                            _row_key(candidate.get(c))
                            == _row_key(row.get(c))
                            for c in pk
                        ):
                            original = candidate
                            break
                if original is None:
                    still_added.append(row)
                    continue
                # The update lands only while the exact post-cascade
                # row is still there, addressed by physical identity:
                # a value-equality WHERE could rewrite a concurrent
                # scale / sign variant of the row instead.
                entry = None
                for index, candidate in enumerate(physical):
                    if _row_key(candidate[0]) == _row_key(row):
                        entry = physical.pop(index)
                        break
                if entry is None:
                    still_added.append(row)
                    continue
                _pop_exact(still_removed, original)
                writable = set(self._writable_columns(meta))
                set_cols = [
                    c for c in columns if c not in pk and c in writable
                ]
                if entry[1] is not None and entry[2] is not None:
                    where = "tableoid = %s AND ctid = %s"
                    params: list[Any] = [entry[1], entry[2]]
                else:
                    clauses = []
                    params = []
                    for col in columns:
                        if row.get(col) is None:
                            clauses.append(
                                f"{_quote_ident(col)} IS NULL"
                            )
                        else:
                            clauses.append(f"{_quote_ident(col)} = %s")
                            params.append(row[col])
                    where = " AND ".join(clauses) if clauses else "TRUE"
                self._try_execute(
                    f'UPDATE {self._q(child)} SET '
                    + ", ".join(
                        f"{_quote_ident(c)} = %s" for c in set_cols
                    )
                    + f" WHERE {where}",
                    [original.get(c) for c in set_cols] + params,
                )
            rewritten.append((child, still_removed, still_added))
        pending = rewritten
        # Deletes first (a rewritten row holds the primary key its
        # original needs), then inserts parents before children.
        for child, _removed, added in pending:
            meta = self._columns_meta(child)
            if meta is None:
                continue
            columns = [c["name"] for c in meta["columns"]]
            physical = self._get_table_physical(child)
            for row in added:
                for index, entry in enumerate(physical):
                    if _row_key(entry[0]) == _row_key(row):
                        physical.pop(index)
                        if entry[1] is not None and entry[2] is not None:
                            self._try_execute(
                                f"DELETE FROM {self._q(child)} "
                                "WHERE tableoid = %s AND ctid = %s",
                                (entry[1], entry[2]),
                            )
                        else:
                            clauses = []
                            params = []
                            for col in columns:
                                if row.get(col) is None:
                                    clauses.append(
                                        f"{_quote_ident(col)} IS NULL"
                                    )
                                else:
                                    clauses.append(
                                        f"{_quote_ident(col)} = %s"
                                    )
                                    params.append(row[col])
                            where = (
                                " AND ".join(clauses)
                                if clauses
                                else "TRUE"
                            )
                            self._try_execute(
                                f"DELETE FROM {self._q(child)} "
                                "WHERE ctid IN "
                                f"(SELECT ctid FROM {self._q(child)} "
                                f"WHERE {where} LIMIT 1)",
                                params,
                            )
                        break
        for child, removed, _added in pending:
            meta = self._columns_meta(child)
            if meta is None:
                continue
            columns = [c["name"] for c in meta["columns"]]
            current = self.get_table(child) or []
            for row in removed:
                if _pop_exact(current, row):
                    continue
                writable = set(self._writable_columns(meta))
                cols = [c for c in columns if c in row and c in writable]
                sql = (
                    f'INSERT INTO {self._q(child)} '
                    f'({", ".join(_quote_ident(c) for c in cols)}) '
                    f'VALUES ({", ".join("%s" for _ in cols)})'
                )
                self._try_execute(sql, [row[c] for c in cols])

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
                cols.append(f"{_quote_ident(key)} {_infer_type(value)}")
        self._execute(f'CREATE TABLE {self._q(table)} ({", ".join(cols)})')

    def _recreate_sequences(
        self, sequences: list[dict]
    ) -> set[tuple[str, str]]:
        """Recreate sequences that are gone, before the table whose
        column default references them: owned ones a DROP TABLE
        destroyed, and non-owned ones dropped after the table was.
        IF NOT EXISTS leaves a surviving shared sequence (and its
        position) untouched. Best-effort under savepoints: one that
        cannot be created leaves the table recreate to fail loudly
        rather than silently. Returns the (schema, name) pairs that
        were gone, identity sequences included (the column
        recreates those): only a recreated sequence lost its
        publication membership with it, so only those are
        re-added; a surviving shared sequence keeps whatever a
        human did to its membership meanwhile."""
        gone: set[tuple[str, str]] = set()
        for seq in sequences:
            try:
                present = self._fetchall(
                    "SELECT 1 FROM pg_class s "
                    "JOIN pg_namespace sn ON sn.oid = s.relnamespace "
                    "WHERE sn.nspname = %s AND s.relname = %s "
                    "AND s.relkind = 'S'",
                    (seq["schema"], seq["name"]),
                )
            except Exception:
                present = [(1,)]
            if not present:
                gone.add((seq["schema"], seq["name"]))
            if seq.get("deptype") == "i":
                # An identity column recreates its own sequence.
                continue
            statement = (
                "CREATE SEQUENCE IF NOT EXISTS "
                f"{_quote_ident(seq['schema'])}.{_quote_ident(seq['name'])} "
                f"AS {seq['data_type']} START WITH {int(seq['start'])} "
                f"INCREMENT BY {int(seq['increment'])} "
                f"MINVALUE {int(seq['min'])} MAXVALUE {int(seq['max'])} "
                f"CACHE {int(seq['cache'])}"
            )
            if seq["cycle"]:
                statement += " CYCLE"
            self._try_execute(statement)
        return gone

    def _sequence_dependent_statements(
        self,
        sequences: list[dict],
        gone: set[tuple[str, str]],
    ) -> list[str]:
        """Statements restoring what a recreated sequence lost
        with itself: explicit publication membership, its ACL,
        and its comment. Runs with the dependents, before the
        owner handover: adding to a publication and granting
        need ownership of the sequence, and a failure is left
        for canonical() to report. A sequence that survived the
        drop is not in ``gone`` and keeps whatever a human did
        to it meanwhile."""
        statements: list[str] = []
        for seq in sequences:
            if (seq["schema"], seq["name"]) not in gone:
                continue
            qualified = (
                f"{_quote_ident(seq['schema'])}."
                f"{_quote_ident(seq['name'])}"
            )
            for entry in seq.get("publications", []):
                if entry["kind"] != "sequence":
                    continue
                statements.append(
                    "ALTER PUBLICATION "
                    f"{_quote_ident(entry['publication'])} "
                    f"ADD SEQUENCE {qualified}"
                )
            grouped: dict[tuple, list[str]] = {}
            for grant in seq.get("grants", []):
                # Only the three sequence privileges replay; a
                # catalog value outside them is left for
                # canonical() to report, never spelled into DDL.
                if grant["privilege"] not in (
                    "SELECT",
                    "UPDATE",
                    "USAGE",
                ):
                    continue
                grouped.setdefault(
                    (grant["grantee"], bool(grant["grantable"])),
                    [],
                ).append(grant["privilege"])
            for (grantee, grantable), privileges in grouped.items():
                statement = (
                    f"GRANT {', '.join(sorted(set(privileges)))} "
                    f"ON SEQUENCE {qualified} "
                    f"TO {_role_sql(grantee)}"
                )
                if grantable:
                    statement += " WITH GRANT OPTION"
                statements.append(statement)
            if seq.get("comment") is not None:
                statements.append(
                    f"COMMENT ON SEQUENCE {qualified} "
                    f"IS {_quote_literal(seq['comment'])}"
                )
        return statements

    def _sequence_owner_statements(
        self,
        sequences: list[dict],
        gone: set[tuple[str, str]],
    ) -> list[str]:
        """Owner handovers for sequences rollback recreated. Only
        a non-owned (shared) sequence can carry an owner apart
        from the table owner: Postgres refuses to change a
        linked (serial / identity) sequence's owner, which
        follows the table owner handover instead, and spelling
        the statement for one would only error. These run after
        the sequence advance, not with the other sequence
        dependents: the advance needs the adapter's privileges
        on the sequence. A sequence that survived the drop is
        not in ``gone`` and keeps whatever owner a human gave
        it meanwhile, reported as a mismatch. Without
        membership in the owner role the handover fails under
        its savepoint and canonical() reports the mismatch."""
        statements: list[str] = []
        for seq in sequences:
            if (seq["schema"], seq["name"]) not in gone:
                continue
            if seq.get("deptype") != "n" or not seq.get("owner"):
                continue
            statements.append(
                "ALTER SEQUENCE "
                f"{_quote_ident(seq['schema'])}."
                f"{_quote_ident(seq['name'])} "
                f"OWNER TO {_quote_ident(seq['owner'])}"
            )
        return statements

    def _own_sequences(self, table: str, sequences: list[dict]) -> None:
        """Relink recreated serial sequences to their column, so a
        later DROP TABLE takes them with it again and canonical()
        sees the same owned sequence it captured. Only sequences
        that were owned ('a') are relinked: claiming a shared
        sequence ('n') would let a later DROP TABLE destroy it
        for every other table defaulting from it. Identity
        sequences ('i') are recreated by the column itself, but
        under the auto-derived name in the table's schema: one
        that had been renamed (or moved) comes back under the
        wrong name while canonical() hashes the captured one, so
        rename / move it back. Best-effort like the relink: a
        failure is left for canonical() to report."""
        for seq in sequences:
            if seq.get("deptype") == "a":
                self._try_execute(
                    "ALTER SEQUENCE "
                    f"{_quote_ident(seq['schema'])}."
                    f"{_quote_ident(seq['name'])} "
                    f"OWNED BY {self._q(table)}."
                    f"{_quote_ident(seq['column'])}"
                )
            elif seq.get("deptype") == "i":
                try:
                    rows = self._fetchall(
                        "SELECT pg_get_serial_sequence(%s, %s)",
                        (self._q(table), seq["column"]),
                    )
                except Exception:
                    continue
                current = rows[0][0] if rows else None
                if not current:
                    continue
                # pg_get_serial_sequence returns a qualified name,
                # quoted only where the identifiers need it; parse
                # it back (a pre-existing table, column, or
                # sequence may need quotes) and quote-escape the
                # parts wherever SQL is built from them.
                parts = _split_qualified(str(current))
                if parts is None or len(parts) != 2:
                    continue
                cur_schema, cur_name = parts
                if cur_name != seq["name"]:
                    if not self._try_execute(
                        "ALTER SEQUENCE "
                        f"{_quote_ident(cur_schema)}."
                        f"{_quote_ident(cur_name)} "
                        f"RENAME TO {_quote_ident(seq['name'])}"
                    ):
                        continue
                    cur_name = seq["name"]
                if cur_schema != seq["schema"]:
                    self._try_execute(
                        "ALTER SEQUENCE "
                        f"{_quote_ident(cur_schema)}."
                        f"{_quote_ident(cur_name)} "
                        f"SET SCHEMA {_quote_ident(seq['schema'])}"
                    )

    def _advance_sequences(
        self, sequences: list[dict], rows: list[dict]
    ) -> None:
        """Move each captured sequence past the restored rows, never
        backwards. Restoring a deleted row with an explicit id does
        not move its sequence, so without this the next default
        insert can collide with the row rollback just brought back.
        A sequence already ahead (values the agent consumed, rows a
        human inserted meanwhile) is left alone: gaps are harmless,
        rewinding could hand out an id that is already in use."""
        for seq in sequences:
            if int(seq["increment"]) <= 0:
                continue
            candidates = [
                row[seq["column"]]
                for row in rows
                if isinstance(row.get(seq["column"]), int)
                and not isinstance(row.get(seq["column"]), bool)
            ]
            if seq.get("is_called") and seq.get("last_value") is not None:
                candidates.append(int(seq["last_value"]))
            if not candidates:
                continue
            target = max(candidates)
            qualified = (
                f"{_quote_ident(seq['schema'])}.{_quote_ident(seq['name'])}"
            )
            try:
                current = self._fetchall(
                    f"SELECT last_value, is_called FROM {qualified}"
                )
            except Exception:
                continue
            if current and current[0][1] and int(current[0][0]) >= target:
                continue
            self._try_execute(
                "SELECT setval(%s::regclass, %s, true)",
                (qualified, target),
            )

    def _recreate_table(self, table: str, meta: dict) -> None:
        defs = []
        for col in meta["columns"]:
            # The exact type comes from pg_catalog's format_type,
            # never from the agent; the default expression is the
            # database's own captured text. The information_schema
            # fallback only covers a column format_type somehow
            # missed, and cannot spell arrays or user types.
            type_sql = col.get("type_sql")
            if not type_sql:
                type_sql = col["data_type"]
                if col["char_length"]:
                    type_sql += f'({col["char_length"]})'
                elif col["data_type"] == "numeric" and col["precision"]:
                    type_sql += f'({col["precision"]},{col["scale"] or 0})'
            definition = f'{_quote_ident(col["name"])} {type_sql}'
            if col.get("collation"):
                coll_schema, coll_name = col["collation"]
                definition += (
                    f" COLLATE {_quote_ident(coll_schema)}."
                    f"{_quote_ident(coll_name)}"
                )
            foreign = meta.get("foreign")
            if foreign:
                # Column OPTIONS precede any default / NOT NULL
                # in CREATE FOREIGN TABLE syntax. No generated,
                # identity, or primary-key form exists there.
                definition += _options_sql(
                    (foreign.get("column_options") or {}).get(
                        col["name"], []
                    )
                )
                if col["default"] is not None:
                    definition += f' DEFAULT {col["default"]}'
            elif col.get("is_generated") and col.get("generation_expression"):
                definition += (
                    " GENERATED ALWAYS AS "
                    f"({col['generation_expression']}) STORED"
                )
            elif col.get("is_identity"):
                generation = col.get("identity_generation") or "BY DEFAULT"
                if generation not in ("ALWAYS", "BY DEFAULT"):
                    generation = "BY DEFAULT"
                definition += f" GENERATED {generation} AS IDENTITY"
                # The column recreates its own sequence, but with
                # default options unless they are spelled here: a
                # tuned identity (START / INCREMENT / bounds /
                # CACHE / CYCLE) came back plain while canonical()
                # hashes the captured definition, so rollback
                # reported a mismatch it could have restored, and
                # the next default insert stepped by 1 from 1
                # instead of the captured stride. The options are
                # the captured sequence's own numbers.
                seq = next(
                    (
                        s
                        for s in meta.get("sequences", [])
                        if s.get("column") == col["name"]
                        and s.get("deptype") == "i"
                    ),
                    None,
                )
                if seq is not None:
                    definition += (
                        f" (START WITH {int(seq['start'])} "
                        f"INCREMENT BY {int(seq['increment'])} "
                        f"MINVALUE {int(seq['min'])} "
                        f"MAXVALUE {int(seq['max'])} "
                        f"CACHE {int(seq['cache'])} "
                        f"{'CYCLE' if seq['cycle'] else 'NO CYCLE'})"
                    )
            elif col["default"] is not None:
                definition += f' DEFAULT {col["default"]}'
            if not col["nullable"]:
                definition += " NOT NULL"
            defs.append(definition)
        foreign = meta.get("foreign")
        pk_clause = None
        pk_clause_unnamed = None
        if meta["primary_key"] and not foreign:
            pk = ", ".join(
                _quote_ident(c) for c in meta["primary_key"]
            )
            pk_clause_unnamed = f"PRIMARY KEY ({pk})"
            pk_name = meta.get("primary_key_name")
            # Spell the captured name (see primary_key_name):
            # unnamed, a custom-named key came back renamed to
            # the auto-generated name, a partition clone no
            # longer merged under its captured name on the
            # reattach, and a clone suffixed past a local index
            # occupying the auto-generated name recreated its
            # index under that name, so the local index's
            # replay collided and it was lost.
            pk_clause = (
                f"CONSTRAINT {_quote_ident(pk_name)} "
                f"PRIMARY KEY ({pk})"
                if pk_name
                else pk_clause_unnamed
            )
        if foreign:
            statement = (
                f"CREATE FOREIGN TABLE {self._q(table)} "
                f'({", ".join(defs)}) '
                f"SERVER {_quote_ident(foreign['server'])}"
                f"{_options_sql(foreign.get('options', []))}"
            )
            self._execute(statement)
            return

        def create_statement(clause):
            parts = defs + ([clause] if clause else [])
            statement = (
                f'CREATE TABLE {self._q(table)} '
                f'({", ".join(parts)})'
            )
            # A partitioned table recreated plain accepts the
            # restored rows but routes nothing and its
            # partitions have nowhere to reattach. The key is
            # pg_catalog's own deparsing, shape-checked before
            # it is spelled into DDL; one that does not match
            # recreates plain and canonical() reports the
            # mismatch.
            partition_key = (meta.get("inheritance") or {}).get(
                "partition_key"
            )
            if partition_key and re.fullmatch(
                r"(RANGE|LIST|HASH) \(.+\)", partition_key
            ):
                statement += f" PARTITION BY {partition_key}"
            return statement

        if pk_clause is not None and pk_clause != pk_clause_unnamed:
            # A human may have taken the captured name for
            # another relation after the drop (index names are
            # schema-wide, and the key's index carries the
            # constraint's name): the named form then fails, so
            # fall back to unnamed under a savepoint and let
            # canonical() report the rename as a mismatch
            # instead of the restore crashing. Any other
            # failure retries unnamed and raises there, as the
            # unnamed form always did.
            if not self._try_execute(create_statement(pk_clause)):
                self._execute(create_statement(pk_clause_unnamed))
        else:
            self._execute(create_statement(pk_clause))

    @_mutation
    def insert_row(self, table: str, row: dict) -> None:
        if not isinstance(row, dict):
            raise ValueError("row must be a dict of column -> value")
        meta = self._columns_meta(table)
        if meta is None:
            # Creating a table is where the strict identifier rule
            # applies; an existing table keeps whatever name and
            # column names the database already has.
            _check_ident(table)
            self._create_table(table, row)
            self._dropped_schemas.pop(table, None)
            meta = self._columns_meta(table)
        columns = [c["name"] for c in meta["columns"]] if meta else []
        cols = [c for c in row if c in columns]
        unknown = [c for c in row if c not in cols]
        if unknown:
            raise ValueError(
                f"unknown column(s) {unknown} for table {table!r}; "
                f"columns are {columns}"
            )
        if cols:
            sql = (
                f'INSERT INTO {self._q(table)} '
                f'({", ".join(_quote_ident(c) for c in cols)}) '
                f'VALUES ({", ".join("%s" for _ in cols)})'
            )
            self._execute(sql, [row[c] for c in cols])
        else:
            self._execute(f"INSERT INTO {self._q(table)} DEFAULT VALUES")
        self._conn.commit()

    @_mutation
    def delete_rows(
        self, table: str, where_key: Optional[str] = None, where_value: Any = None
    ) -> int:
        """Delete matching rows; returns how many were removed."""
        meta = self._columns_meta(table)
        if meta is None:
            return 0
        cascade_before = self._cascade_before(table)
        if where_key is None:
            cur = self._execute(f"DELETE FROM {self._q(table)}")
        else:
            # A where_key must name a real column of the existing
            # table; anything else is rejected before SQL is built.
            columns = [c["name"] for c in meta["columns"]]
            if where_key not in columns:
                raise ValueError(
                    f"unknown column {where_key!r} for table "
                    f"{table!r}; columns are {columns}"
                )
            if where_value is None:
                cur = self._execute(
                    f"DELETE FROM {self._q(table)} "
                    f"WHERE {_quote_ident(where_key)} IS NULL"
                )
            else:
                cur = self._execute(
                    f"DELETE FROM {self._q(table)} "
                    f"WHERE {_quote_ident(where_key)} = %s",
                    (where_value,),
                )
        removed = cur.rowcount
        cur.close()
        self._conn.commit()
        self._cascade_after(table, cascade_before)
        return removed

    @_mutation
    def _capture_partitions(self, meta: dict) -> None:
        """Capture partition schemas (recursively, for
        subpartitioned partitions) before a DROP TABLE takes them
        with their parent. Each _columns_meta call stores the
        schema in _dropped_schemas for set_table."""
        for child in (meta.get("inheritance") or {}).get(
            "partitions", []
        ):
            child_meta = self._columns_meta(child)
            if child_meta is not None:
                self._capture_partitions(child_meta)

    def _recreate_partitions(
        self, table: str, meta: dict, queue: list
    ) -> None:
        """Recreate and reattach partitions a DROP TABLE destroyed
        with ``table``, before its rows are restored so they route
        into the partitions they came from. A partition that
        still exists (or whose schema was never captured) is left
        alone; canonical() reports whatever is missing. Each
        recreated partition's dependents, sequences, and owner are
        queued for after the parent's rows, like the parent's own
        dependents."""
        for child in (meta.get("inheritance") or {}).get(
            "partitions", []
        ):
            if self._columns_meta(child) is not None:
                continue
            captured = self._dropped_schemas.pop(child, None)
            if captured is None:
                continue
            sequences = captured.get("sequences", [])
            gone = self._recreate_sequences(sequences)
            self._recreate_table(child, captured)
            self._own_sequences(child, sequences)
            self._recreate_partitions(child, captured, queue)
            # Before the reattach, like set_table: a partition's
            # own foreign key must already exist (NOT VALID) or
            # the attach / the parent's FK replay creates the
            # clone under the parent name and the local FK's
            # ADD collides with it, and its plain indexes must
            # already exist or clone naming and custom-name
            # merges come back wrong (see the index and
            # constraint captures).
            for statement in captured.get(
                "pre_inheritance_statements", []
            ):
                self._try_execute(statement)
            for statement in captured.get(
                "inheritance_statements", []
            ):
                self._try_execute(statement)
            queue.append(
                (
                    child,
                    captured.get("dependents", [])
                    + self._sequence_dependent_statements(
                        sequences, gone
                    ),
                    sequences,
                    captured.get("owner"),
                    bool(captured.get("foreign")),
                    captured.get("index_attach_statements", []),
                    self._sequence_owner_statements(sequences, gone),
                )
            )

    def drop_table(self, table: str) -> int:
        """Drop a table, capturing its schema for rollback. Returns the
        row count destroyed (0 if the table did not exist)."""
        meta = self._columns_meta(table)
        if meta is None:
            return 0
        n = len(self.get_table(table) or [])
        self._dropped_schemas[table] = meta
        # Dropping a partitioned table drops its partitions with
        # it, and rollback only restores the table the agent
        # touched. Capture each partition's schema now (the call
        # stores it in _dropped_schemas) so set_table can recreate
        # and reattach them before the parent's rows route.
        self._capture_partitions(meta)
        cascade_before = self._cascade_before(table)
        # DROP TABLE does not drop a foreign table; the remote
        # rows survive either way, only the definition goes.
        kind = "FOREIGN TABLE" if meta.get("foreign") else "TABLE"
        self._execute(f"DROP {kind} {self._q(table)}")
        self._conn.commit()
        self._cascade_after(table, cascade_before)
        return n

    @_mutation
    def set_table(self, table: str, rows: list[dict]) -> None:
        """Compensating restore: make the table contain exactly ``rows``
        by deleting only excess rows and inserting only missing ones.
        Untouched rows keep their identity; triggers fire only on rows
        that actually change."""
        dependents: list[str] = []
        index_attach_statements: list[str] = []
        sequence_dependent_statements: list[str] = []
        sequence_owner_statements: list[str] = []
        inheritance_statements: list[str] = []
        pre_inheritance_statements: list[str] = []
        partition_queue: list = []
        sequences: list[dict] = []
        owner: Optional[str] = None
        is_foreign = False
        meta = self._columns_meta(table)
        if meta is not None:
            sequences = meta.get("sequences", [])
            is_foreign = bool(meta.get("foreign"))
        if meta is None:
            captured = self._dropped_schemas.pop(table, None)
            if captured is not None:
                sequences = captured.get("sequences", [])
                owner = captured.get("owner")
                is_foreign = bool(captured.get("foreign"))
                gone = self._recreate_sequences(sequences)
                sequence_dependent_statements = (
                    self._sequence_dependent_statements(
                        sequences, gone
                    )
                )
                sequence_owner_statements = (
                    self._sequence_owner_statements(sequences, gone)
                )
                self._recreate_table(table, captured)
                self._own_sequences(table, sequences)
                # Partitions reattach before the rows below: a
                # partitioned table with no partitions rejects
                # every restored row, and with them the rows route
                # back where they came from.
                self._recreate_partitions(
                    table, captured, partition_queue
                )
                inheritance_statements = captured.get(
                    "inheritance_statements", []
                )
                pre_inheritance_statements = captured.get(
                    "pre_inheritance_statements", []
                )
                dependents = captured.get("dependents", [])
                index_attach_statements = captured.get(
                    "index_attach_statements", []
                )
            elif rows:
                # No existing table and no captured schema: this
                # creates one, so the strict identifier rule applies.
                _check_ident(table)
                self._create_table(table, rows[0])
            else:
                # Restoring an empty table that never had a captured
                # schema: nothing to recreate rows into.
                _check_ident(table)
                self._execute(f'CREATE TABLE {self._q(table)} ("id" BIGINT)')
            meta = self._columns_meta(table)
        columns = [c["name"] for c in meta["columns"]] if meta else []
        # Foreign rows live on the remote side: rollback never
        # writes them. A dropped definition recreated above
        # reads the same rows back; a row the agent inserted or
        # deleted through the wrapper stays that way and
        # canonical() reports the mismatch.
        physical = [] if is_foreign else self._get_table_physical(table)
        if is_foreign:
            rows = []
        # Multiset diff on exact row identity: identical duplicate
        # rows are handled by count, and a scale / sign variant of
        # a prior row is excess, not the prior row itself.
        excess = list(physical)
        missing: list[dict] = []
        for row in rows:
            for index, entry in enumerate(excess):
                if _row_key(entry[0]) == _row_key(row):
                    excess.pop(index)
                    break
            else:
                missing.append(row)
        for entry in excess:
            self._delete_physical(table, entry, columns)
        writable = set(self._writable_columns(meta))
        for row in missing:
            cols = [c for c in columns if c in row and c in writable]
            sql = (
                f'INSERT INTO {self._q(table)} '
                f'({", ".join(_quote_ident(c) for c in cols)}) '
                f'VALUES ({", ".join("%s" for _ in cols)})'
            )
            self._execute(sql, [row[c] for c in cols])
        # Recreate indexes, constraints, row security, grants, and
        # triggers last: a trigger
        # restored before the rows would fire on the restore itself,
        # and a unique index or check constraint restored first could
        # reject rows the merge is about to remove. Each runs under a
        # savepoint, so one that still cannot be created (concurrent
        # rows violate it, a referenced parent is still missing) is
        # left absent for canonical() to report as a hash mismatch,
        # without rolling back the restored rows.
        # The partition's plain indexes and local constraints
        # replay before the reattach (pre_inheritance_statements
        # above): ATTACH adopts a matching partition index as
        # the parent index's clone under its captured name and
        # numbers a fresh clone past a local index occupying
        # the auto-generated name, so attaching first lost the
        # local index to a collision or renamed the clone.
        # Only on a recreated table: a table that was never
        # dropped keeps whatever a human did to its attachment,
        # and canonical() reports the difference.
        for statement in pre_inheritance_statements:
            self._try_execute(statement)
        # A subpartitioned partition's partitioned indexes
        # replayed above are ON ONLY and invalid until their
        # own partition indexes attach, and ATTACH adopts a
        # matching partitioned index as the parent index's
        # clone only when it is already valid; attaching the
        # recreated partitions' indexes first is what lets
        # the clone merge back under its captured name
        # instead of a fresh auto-named clone adopting the
        # leaf indexes and leaving the captured index invalid
        # beside it. The same statements run again with the
        # dependents below, where the ones that could not
        # attach yet (their parent index is a dependent of
        # the dropped table itself) settle; one that already
        # attached fails there and is left for canonical().
        for entry in partition_queue:
            for statement in entry[5]:
                self._try_execute(statement)
        for statement in inheritance_statements:
            self._try_execute(statement)
        for statement in dependents:
            self._try_execute(statement)
        # Restore recreated sequences' publications, ACL, and
        # comment with the dependents, before the owner
        # handover below (granting needs ownership).
        for statement in sequence_dependent_statements:
            self._try_execute(statement)
        for (
            _child,
            child_dependents,
            _child_sequences,
            _child_owner,
            _child_foreign,
            child_attach,
            _child_seq_owner,
        ) in partition_queue:
            for statement in child_dependents:
                self._try_execute(statement)
            index_attach_statements += child_attach
        # Attach partition indexes only now: the parent index
        # (recreated ON ONLY, invalid) and every partition index
        # must all exist first, subpartitions included, and the
        # adapter must still own them, so this runs before the
        # owner handovers below. One that cannot attach (the
        # partition reattach already adopted a matching index,
        # a human changed the shape) is left for canonical() to
        # report.
        for statement in index_attach_statements:
            self._try_execute(statement)
        for (
            child,
            _child_dependents,
            child_sequences,
            child_owner,
            child_foreign,
            _child_attach,
            child_seq_owner,
        ) in partition_queue:
            self._advance_sequences(child_sequences, rows)
            if child_owner:
                kind = "FOREIGN TABLE" if child_foreign else "TABLE"
                self._try_execute(
                    f"ALTER {kind} {self._q(child)} "
                    f"OWNER TO {_quote_ident(child_owner)}"
                )
            # After the advance, which needs the adapter's
            # privileges on the sequence (see
            # _sequence_owner_statements).
            for statement in child_seq_owner:
                self._try_execute(statement)
        self._advance_sequences(sequences, rows)
        if owner:
            # Hand ownership back last: the dependents above need
            # the adapter to still own the table, and advancing a
            # sequence needs its privileges before an owned
            # sequence follows the table to the original owner.
            # Best-effort under a savepoint like the dependents:
            # without membership in the owner role the handover
            # fails and canonical() reports the owner mismatch.
            kind = "FOREIGN TABLE" if is_foreign else "TABLE"
            self._try_execute(
                f"ALTER {kind} {self._q(table)} "
                f"OWNER TO {_quote_ident(owner)}"
            )
        # Sequence owners last of all, after the advance that
        # needs the adapter's privileges on them (see
        # _sequence_owner_statements).
        for statement in sequence_owner_statements:
            self._try_execute(statement)
        # Commit the parent restore before undoing cascades: a child
        # write that fails must not roll the parent rows back with
        # it (savepoints in _try_execute confine each failure).
        self._conn.commit()
        # Child rows a foreign-key cascade removed or rewrote when
        # the agent deleted this table's rows come back with it,
        # after the parent rows they reference exist again.
        self._undo_cascade(table)
        self._conn.commit()

    def _delete_one(self, table: str, columns: list[str], row: dict) -> None:
        clauses = []
        params: list[Any] = []
        for col in columns:
            value = row.get(col)
            if value is None:
                clauses.append(f"{_quote_ident(col)} IS NULL")
            else:
                clauses.append(f"{_quote_ident(col)} = %s")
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
