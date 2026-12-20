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
from decimal import Decimal
from pathlib import Path

from txguard import Guard, PostgresAdapter, register_builtins

# Types information_schema reports under their own name; anything
# else is a user type and reports USER-DEFINED.
_PG_BUILTIN_TYPES = {
    "bigint",
    "integer",
    "smallint",
    "text",
    "boolean",
    "real",
    "double precision",
    "numeric",
    "character varying",
    "character",
    "date",
    "timestamp without time zone",
    "timestamp with time zone",
    "time without time zone",
    "time with time zone",
    "interval",
    "bytea",
    "uuid",
    "json",
    "jsonb",
}


def _alter_targets(conn, table, only):
    """Tables an ALTER TABLE action lands on: just the named table
    with ONLY, else the table and all its descendants (partitions
    and inheritance children), which is Postgres' default for the
    actions modeled here. OWNER and TABLESPACE never recurse and
    do not come through here."""
    targets = [table]
    if only:
        return targets
    queue = [table]
    while queue:
        current = queue.pop()
        for child, state in conn._inheritance.items():
            if child in targets:
                continue
            if any(
                p["name"] == current for p in state.get("parents", [])
            ):
                targets.append(child)
                queue.append(child)
    return targets


def _security_state(conn, table):
    return conn._security.setdefault(
        table,
        {
            "enabled": False,
            "forced": False,
            "policies": [],
            "grants": [],
            "owner": "postgres",
        },
    )


def _parse_security(conn, sql):
    """Intercept the row-security / grant DDL sqlite cannot run,
    keeping it in Python state the catalog queries below answer
    from. Returns True when the statement was handled here."""
    text = " ".join(sql.split())
    m = re.match(
        r'CREATE POLICY "?([A-Za-z_][A-Za-z0-9_]*)"? ON '
        r'(?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?(.*)$',
        text,
    )
    if m:
        name, table, rest = m.groups()
        permissive = "RESTRICTIVE" if " AS RESTRICTIVE" in rest else "PERMISSIVE"
        cmd_m = re.search(r" FOR (ALL|SELECT|INSERT|UPDATE|DELETE)", rest)
        cmd = cmd_m.group(1) if cmd_m else "ALL"
        roles = ["public"]
        to_m = re.search(r" TO (.+?)( USING | WITH CHECK |$)", rest)
        if to_m:
            roles = [
                r.strip().strip('"').lower()
                if r.strip().strip('"').lower() == "public"
                else r.strip().strip('"')
                for r in to_m.group(1).split(",")
            ]
        using_m = re.search(r" USING \((.*)\)( WITH CHECK |$)", rest)
        check_m = re.search(r" WITH CHECK \((.*)\)$", rest)
        state = _security_state(conn, table)
        state["policies"] = [p for p in state["policies"] if p[0] != name]
        state["policies"].append(
            (
                name,
                permissive,
                roles,
                cmd,
                using_m.group(1) if using_m else None,
                check_m.group(1) if check_m else None,
            )
        )
        state["policies"].sort()
        return True
    m = re.match(
        r'DROP POLICY "?([A-Za-z_][A-Za-z0-9_]*)"? ON '
        r'(?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        state = _security_state(conn, m.group(2))
        state["policies"] = [p for p in state["policies"] if p[0] != m.group(1)]
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(ENABLE|DISABLE|FORCE|NO FORCE) ROW LEVEL SECURITY$",
        text,
    )
    if m:
        # Postgres recurses to descendant tables (partitions and
        # inheritance children) unless ONLY is spelled out; row
        # security is not one of the non-recursing actions.
        only, table, action = m.groups()
        for target in _alter_targets(conn, table, only):
            state = _security_state(conn, target)
            if action == "ENABLE":
                state["enabled"] = True
            elif action == "DISABLE":
                state["enabled"] = False
            elif action == "FORCE":
                state["forced"] = True
            else:
                state["forced"] = False
        return True
    m = re.match(
        r'ALTER TABLE (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'OWNER TO "?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        _security_state(conn, m.group(1))["owner"] = m.group(2)
        # Postgres moves owned (serial / identity) sequences with
        # the table owner; a sequence owner set apart from the
        # table owner is lost unless replayed after this.
        for state in conn._sequences.values():
            if state["table"] == m.group(1) and state["deptype"] in (
                "a",
                "i",
            ):
                state["owner"] = m.group(2)
        return True
    m = re.match(
        r"(GRANT|REVOKE) (.+?) ON TABLE "
        r'(?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(?:TO|FROM) (.+?)( WITH GRANT OPTION)?$",
        text,
    )
    if m:
        verb, privs, table, grantee, grant_option = m.groups()
        grantee = grantee.strip().strip('"')
        grantee = None if grantee.upper() == "PUBLIC" else grantee
        state = _security_state(conn, table)
        for item in privs.split(","):
            item = item.strip()
            col_m = re.match(r'([A-Z]+) \("?([A-Za-z_][A-Za-z0-9_]*)"?\)$', item)
            if col_m:
                privilege, column = col_m.groups()
            else:
                privilege, column = item, None
            row = (column, grantee, privilege, bool(grant_option))
            if verb == "GRANT":
                if row not in state["grants"]:
                    state["grants"].append(row)
            else:
                state["grants"] = [
                    g
                    for g in state["grants"]
                    if not (g[0] == column and g[1] == grantee and g[2] == privilege)
                ]
        state["grants"].sort(key=lambda g: (g[0] or "", g[1] or "", g[2]))
        return True
    return False


def _parse_rule(conn, sql):
    """Intercept CREATE / DROP RULE, which sqlite cannot run,
    keeping definitions in Python state the pg_rewrite query
    answers from, normalized the way pg_get_ruledef spells them
    (schema-qualified table, trailing semicolon). Returns True
    when handled."""
    text = " ".join(sql.split())
    m = re.match(
        r'CREATE RULE "?([A-Za-z_][A-Za-z0-9_]*)"? AS ON '
        r"(SELECT|INSERT|UPDATE|DELETE) TO "
        r'(?:public\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? (.+?);?$',
        text,
    )
    if m:
        name, event, table, rest = m.groups()
        definition = (
            f"CREATE RULE {name} AS ON {event} "
            f"TO public.{table} {rest};"
        )
        state = conn._rules.setdefault(table, [])
        conn._rules[table] = [
            r for r in state if r[0] != name
        ] + [(name, definition, "O")]
        conn._rules[table].sort()
        return True
    m = re.match(
        r'DROP RULE "?([A-Za-z_][A-Za-z0-9_]*)"? ON '
        r'(?:public\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        name, table = m.groups()
        conn._rules[table] = [
            r for r in conn._rules.get(table, []) if r[0] != name
        ]
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"?public"?\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(ENABLE|DISABLE)( ALWAYS| REPLICA)? RULE "
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        _only, table, verb, mode, name = m.groups()
        enabled = (
            "D"
            if verb == "DISABLE"
            else {" ALWAYS": "A", " REPLICA": "R"}.get(mode, "O")
        )
        conn._rules[table] = [
            (r[0], r[1], enabled if r[0] == name else r[2])
            for r in conn._rules.get(table, [])
        ]
        return True
    return False


def _parse_trigger(conn, sql):
    """Track trigger firing state (pg_trigger.tgenabled), which
    sqlite has no notion of: CREATE TRIGGER registers the origin
    default and falls through to sqlite, ALTER TABLE ... TRIGGER
    updates the state the pg_get_triggerdef query answers from,
    DROP TRIGGER ... ON removes both. Returns True when handled."""
    text = " ".join(sql.split())
    m = re.match(
        r'CREATE (?:CONSTRAINT )?TRIGGER '
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? .*? ON '
        r'(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? ',
        text,
    )
    if m:
        name, table = m.groups()
        conn._trigger_enabled.setdefault(table, {})[name] = "O"
        return False
    m = re.match(
        r'DROP TRIGGER (?:IF EXISTS )?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'ON (?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        name, table = m.groups()
        conn._trigger_enabled.get(table, {}).pop(name, None)
        conn._sqlite.execute(f'DROP TRIGGER IF EXISTS "{name}"')
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"?public"?\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(ENABLE|DISABLE)( ALWAYS| REPLICA)? TRIGGER "
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        only, table, verb, mode, name = m.groups()
        enabled = (
            "D"
            if verb == "DISABLE"
            else {" ALWAYS": "A", " REPLICA": "R"}.get(mode, "O")
        )
        # Without ONLY, Postgres propagates to cloned partition
        # triggers; the shim has no clones, so propagate to any
        # descendant carrying a trigger of the same name.
        for target in _alter_targets(conn, table, only):
            state = conn._trigger_enabled.setdefault(target, {})
            if target == table or name in state:
                state[name] = enabled
        return True
    return False


def _constraint_entry(name, definition, parent=None):
    validated = not definition.rstrip().endswith("NOT VALID")
    base = re.sub(r"\s+NOT VALID$", "", definition.rstrip())
    contype = {
        "CHECK": "c",
        "FOREIGN": "f",
        "UNIQUE": "u",
        "EXCLUDE": "x",
        "PRIMARY": "p",
    }.get(base.split(" ", 1)[0].upper(), "c")
    return {
        "name": name,
        "definition": base,
        "contype": contype,
        "validated": validated,
        "parent": parent,
        # pg_constraint conislocal / coninhcount: a constraint
        # added on this table is local with no inheritance
        # parents; merging with a parent constraint (below)
        # moves the count, and on an inheritance child the
        # local flag survives the merge.
        "local": True,
        "inhcount": 0,
        "inherited_from": set(),
    }


def _occupied_relation_names(conn):
    """Schema-wide relation names a primary key's index cannot
    reuse: tables, explicit indexes, and modeled constraints
    (unique / primary-key constraint names are their indexes'
    names in Postgres)."""
    names = {
        row[0]
        for row in conn._sqlite.execute(
            "SELECT name FROM sqlite_master "
            "WHERE name NOT LIKE 'sqlite_%'"
        )
    }
    names |= {name for _table, name in conn._index_definitions}
    names |= {
        entry["name"]
        for entries in conn._constraints.values()
        for entry in entries
    }
    return names


def _auto_pk_name(conn, table):
    """Postgres' auto-generated primary-key name for a table,
    numbered past a relation already occupying it."""
    base = f"{table}_pkey"
    name, suffix = base, 1
    occupied = _occupied_relation_names(conn)
    while name in occupied:
        name = f"{base}{suffix}"
        suffix += 1
    return name


def _inline_pk_entry(conn, table, sql):
    """The primary-key constraint a CREATE TABLE spells inline
    (table-level named or unnamed, or column-level), as a
    constraint entry, or None. An explicit name another
    relation already occupies raises, as Postgres refuses the
    duplicate index name; an unnamed key takes the
    auto-generated name, numbered past an occupant."""
    text = " ".join(sql.split())
    m = re.search(
        r'CONSTRAINT "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"PRIMARY KEY \(([^)]*)\)",
        text,
    )
    if m:
        name, columns = m.groups()
    else:
        m = re.search(r"(?<!\w)PRIMARY KEY \(([^)]*)\)", text)
        if m:
            name, columns = None, m.group(1)
        else:
            m = re.search(
                r'"?([A-Za-z_][A-Za-z0-9_]*)"?\s+'
                r"(?:BIGINT|BIGSERIAL|INTEGER|SERIAL|TEXT|UUID)"
                r"(?:\s+GENERATED (?:ALWAYS|BY DEFAULT) "
                r"AS IDENTITY(?:\s*\([^)]*\))?)?"
                r'\s+(?:CONSTRAINT "?([A-Za-z_][A-Za-z0-9_]*)"?'
                r"\s+)?PRIMARY KEY\b",
                text,
            )
            if not m:
                return None
            columns, name = m.group(1), m.group(2)
    cols = ", ".join(
        c.strip().strip('"') for c in columns.split(",")
    )
    if name is None:
        name = _auto_pk_name(conn, table)
    elif name in _occupied_relation_names(conn):
        raise Exception(f'relation "{name}" already exists')
    return _constraint_entry(name, f"PRIMARY KEY ({cols})")


def _is_partition(conn, table):
    return any(
        p["is_partition"]
        for p in _inheritance_state(conn, table)["parents"]
    )


def _clone_constraints(conn, parent_table, only_child=None):
    """Propagate a table's constraints to its descendants, as
    Postgres does on ADD CONSTRAINT and ATTACH PARTITION
    (INHERIT does not propagate; see
    _inherit_check_constraints): every constraint clones onto partitions (same name
    and definition, conparentid linkage, validation state
    copied), while only check constraints propagate to
    inheritance children. A descendant that already carries a
    same-named, same-definition check constraint merges with
    it instead of colliding: coninhcount increments and the
    existing validation state stands (a validated local
    constraint stays validated under a NOT VALID parent, and a
    NOT VALID one refuses to merge under a validated parent).
    The merge keeps conislocal on an inheritance child, so the
    constraint is both local and inherited; on a partition the
    merged constraint is never local. Foreign keys merge only
    when the partition's FK is validated and identically
    defined, whatever its name (a constraint that predated
    the attach keeps its custom name as the clone); a NOT
    VALID or differently defined same-named local FK stays
    unlinked and the clone takes an auto-generated
    <child>_<column>_fkey name instead. Unique constraints
    merge the same way on an identical definition under any
    name; otherwise the clone takes the auto-generated
    <child>_<columns>_key name, numbered when a local unique
    or exclusion constraint already occupies it. Primary keys
    merge the same way; otherwise the clone takes
    <child>_pkey, numbered when a local index already
    occupies it, and a partition carrying a differently
    defined primary key refuses the parent's."""
    for child, state in list(conn._inheritance.items()):
        links = [
            p for p in state["parents"] if p["name"] == parent_table
        ]
        if not links or (only_child and child != only_child):
            continue
        is_partition = links[0]["is_partition"]
        entries = conn._constraints.setdefault(child, [])
        for entry in conn._constraints.get(parent_table, []):
            if not is_partition and entry["contype"] != "c":
                continue
            existing = next(
                (e for e in entries if e["name"] == entry["name"]),
                None,
            )
            identical = next(
                (
                    e
                    for e in entries
                    if e["definition"] == entry["definition"]
                    and e["contype"] == entry["contype"]
                    and (
                        entry["contype"] in ("u", "p")
                        or (
                            entry["contype"] == "f"
                            and e["validated"]
                        )
                    )
                ),
                None,
            )
            if is_partition and identical is not None:
                # Identical unique / primary-key / validated FK
                # already on the partition merges into the
                # clone under its own name (see docstring).
                identical["parent"] = entry["name"]
                identical["local"] = False
                identical["inhcount"] = 1
                identical["inherited_from"] = {parent_table}
            elif (
                entry["contype"] == "u"
                and is_partition
            ):
                columns = re.search(
                    r"UNIQUE \(([^)]*)\)", entry["definition"]
                )
                cols = (
                    "_".join(
                        c.strip().strip('"')
                        for c in columns.group(1).split(",")
                    )
                    if columns
                    else "key"
                )
                base = f"{child}_{cols}_key"
                name, suffix = base, 1
                while any(e["name"] == name for e in entries):
                    name = f"{base}{suffix}"
                    suffix += 1
                entries.append(
                    {
                        **entry,
                        "name": name,
                        "parent": entry["name"],
                        "local": False,
                        "inhcount": 1,
                        "inherited_from": {parent_table},
                    }
                )
            elif entry["contype"] == "p" and is_partition:
                if any(e["contype"] == "p" for e in entries):
                    raise Exception(
                        "multiple primary keys for table "
                        f'"{child}" are not allowed'
                    )
                entries.append(
                    {
                        **entry,
                        "name": _auto_pk_name(conn, child),
                        "parent": entry["name"],
                        "local": False,
                        "inhcount": 1,
                        "inherited_from": {parent_table},
                    }
                )
            elif (
                entry["contype"] == "f"
                and is_partition
                and existing is not None
                and not (
                    existing["definition"] == entry["definition"]
                    and existing["validated"]
                )
            ):
                # No merge (see docstring): the clone is a
                # separate constraint under an auto-generated
                # name, numbered when that name is taken too.
                column = re.search(
                    r"FOREIGN KEY \(([A-Za-z_][A-Za-z0-9_]*)",
                    entry["definition"],
                )
                base = (
                    f"{child}_{column.group(1)}_fkey"
                    if column
                    else f"{child}_fkey"
                )
                name, suffix = base, 1
                while any(e["name"] == name for e in entries):
                    name = f"{base}{suffix}"
                    suffix += 1
                entries.append(
                    {
                        **entry,
                        "name": name,
                        "parent": entry["name"],
                        "local": False,
                        "inhcount": 1,
                        "inherited_from": {parent_table},
                    }
                )
            elif existing is None:
                entries.append(
                    {
                        **entry,
                        "parent": entry["name"],
                        "local": False,
                        "inhcount": 1,
                        "inherited_from": {parent_table},
                    }
                )
            elif existing["definition"] != entry["definition"]:
                raise Exception(
                    f'constraint "{entry["name"]}" for relation '
                    f'"{child}" already exists'
                )
            else:
                if entry["validated"] and not existing["validated"]:
                    raise Exception(
                        f'constraint "{entry["name"]}" conflicts '
                        f'with NOT VALID constraint on relation '
                        f'"{child}"'
                    )
                existing["parent"] = entry["name"]
                if is_partition:
                    existing["local"] = False
                    existing["inhcount"] = 1
                    existing["inherited_from"] = {parent_table}
                elif parent_table not in existing["inherited_from"]:
                    existing["inherited_from"].add(parent_table)
                    existing["inhcount"] = len(
                        existing["inherited_from"]
                    )
        entries.sort(key=lambda e: e["name"])
        _clone_constraints(conn, child)


def _inherit_check_constraints(conn, parent_table, child):
    """Merge a parent's check constraints into a child taking
    it as an inheritance parent. INHERIT does not clone: the
    child must already carry a same-named, same-definition
    check constraint for each of the parent's, or Postgres
    refuses it as missing that constraint. A matching local
    constraint merges, keeping conislocal and its validation
    state and gaining an inheritance count; a NOT VALID one
    refuses to merge under a validated parent constraint."""
    entries = conn._constraints.setdefault(child, [])
    for entry in conn._constraints.get(parent_table, []):
        if entry["contype"] != "c":
            continue
        existing = next(
            (e for e in entries if e["name"] == entry["name"]),
            None,
        )
        if (
            existing is None
            or existing["definition"] != entry["definition"]
        ):
            raise Exception(
                f'child table is missing constraint '
                f'"{entry["name"]}"'
            )
        if entry["validated"] and not existing["validated"]:
            raise Exception(
                f'constraint "{entry["name"]}" conflicts with '
                f'NOT VALID constraint on relation "{child}"'
            )
        existing["parent"] = entry["name"]
        if parent_table not in existing["inherited_from"]:
            existing["inherited_from"].add(parent_table)
            existing["inhcount"] = len(existing["inherited_from"])


def _parse_constraint(conn, sql):
    """Track constraints added with ALTER TABLE, which sqlite
    cannot run: name, deparsed definition, convalidated,
    conparentid linkage for partition clones, and conislocal /
    coninhcount for check constraints. Adding one to a
    partitioned table clones it onto every partition, and a
    check constraint recurses to inheritance children too,
    merging with a same-named local one there. Adding a check
    constraint on an inheritance child that already carries it
    purely inherited merges the other way, marking it local;
    on a partition that addition collides, because a
    partition's inherited constraint is never local. A
    validated addition refuses to merge into a NOT VALID
    existing constraint either way. VALIDATE CONSTRAINT on a
    partition validates only that clone, on the parent it
    recurses. Returns True when handled."""
    text = " ".join(sql.split())
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"?public"?\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? ADD CONSTRAINT '
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? (.+)$',
        text,
    )
    if m:
        only, table, name, definition = m.groups()
        entries = conn._constraints.setdefault(table, [])
        new = _constraint_entry(name, definition)
        existing = next(
            (e for e in entries if e["name"] == name), None
        )
        if existing is not None:
            if (
                existing["definition"] != new["definition"]
                or existing["local"]
                or _is_partition(conn, table)
                or new["contype"] != "c"
            ):
                raise Exception(
                    f'constraint "{name}" for relation "{table}" '
                    "already exists"
                )
            if new["validated"] and not existing["validated"]:
                raise Exception(
                    f'constraint "{name}" conflicts with NOT '
                    f'VALID constraint on relation "{table}"'
                )
            # Purely inherited, now local as well: the merge
            # keeps coninhcount and the validation state.
            existing["local"] = True
        else:
            entries.append(new)
            entries.sort(key=lambda e: e["name"])
        if not only and (
            new["contype"] == "c"
            or _inheritance_state(conn, table)["partition_key"]
        ):
            _clone_constraints(conn, table)
        return True
    m = re.match(
        r'ALTER TABLE (?:"?public"?\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? ADD PRIMARY KEY '
        r"\(([^)]*)\)$",
        text,
    )
    if m:
        table, columns = m.groups()
        cols = ", ".join(
            c.strip().strip('"') for c in columns.split(",")
        )
        entries = conn._constraints.setdefault(table, [])
        entries.append(
            _constraint_entry(
                _auto_pk_name(conn, table),
                f"PRIMARY KEY ({cols})",
            )
        )
        entries.sort(key=lambda e: e["name"])
        if _inheritance_state(conn, table)["partition_key"]:
            _clone_constraints(conn, table)
        return True
    m = re.match(
        r'ALTER TABLE (?:"?public"?\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? RENAME CONSTRAINT '
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? TO '
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        table, old, new = m.groups()
        for entry in conn._constraints.get(table, []):
            if entry["name"] == old:
                entry["name"] = new
        # A clone's parent linkage follows the parent
        # constraint's rename; renaming a clone touches only
        # the clone, whose entry above already moved.
        for entries in conn._constraints.values():
            for entry in entries:
                if entry["parent"] == old:
                    entry["parent"] = new
        for entries in conn._constraints.values():
            entries.sort(key=lambda e: e["name"])
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"?public"?\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? VALIDATE CONSTRAINT '
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        _only, table, name = m.groups()
        # Validating the partitioned parent recurses into the
        # clones; validating a partition touches only its own.
        for target in _alter_targets(conn, table, _only):
            for entry in conn._constraints.get(target, []):
                if entry["name"] == name:
                    entry["validated"] = True
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"?public"?\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? DROP CONSTRAINT '
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        only, table, name = m.groups()
        entry = next(
            (
                e
                for e in conn._constraints.get(table, [])
                if e["name"] == name
            ),
            None,
        )
        if entry is not None and entry["inhcount"]:
            # Inherited, merged local or not: Postgres refuses
            # to drop it on this table at all.
            raise Exception(
                f'cannot drop inherited constraint "{name}" '
                f'of relation "{table}"'
            )
        # A plain local drop recurses: each descendant loses
        # one inheritance parent, a merged descendant keeps its
        # local definition, and a purely inherited one goes.
        dropped_from = {table}
        for target in _alter_targets(conn, table, only):
            kept = []
            for e in conn._constraints.get(target, []):
                if e["name"] != name:
                    kept.append(e)
                elif target == table:
                    continue
                else:
                    e["inherited_from"] -= dropped_from
                    e["inhcount"] = len(e["inherited_from"])
                    if e["inhcount"] == 0:
                        e["parent"] = None
                    if e["local"] or e["inhcount"]:
                        kept.append(e)
                    else:
                        dropped_from.add(target)
            conn._constraints[target] = kept
        return True
    return False


def _index_entries(conn, table):
    """Explicit indexes on a table as (name, unique, columns),
    parsed from the deparsed definition the catalog query
    answers with."""
    rows = conn._sqlite.execute(
        "SELECT name, sql FROM sqlite_master "
        "WHERE tbl_name = ? AND type = 'index' "
        "AND sql IS NOT NULL ORDER BY name",
        (table,),
    ).fetchall()
    entries = []
    for name, sql in rows:
        definition = conn._index_definitions.get((table, name), sql)
        m = re.match(
            r"CREATE (UNIQUE )?INDEX \S+ ON (?:ONLY )?"
            r"(?:public\.)?\S+ (?:USING \S+ )?\((.+)\)$",
            " ".join(definition.split()),
        )
        if m:
            entries.append(
                (name, bool(m.group(1)), m.group(2))
            )
    return entries


def _create_index(conn, name, table, unique, columns):
    conn._sqlite.execute(
        f'CREATE {"UNIQUE " if unique else ""}INDEX '
        f'"{name}" ON "{table}" ({columns})'
    )
    # pg_get_indexdef spells a partitioned index ON ONLY and a
    # plain one schema-qualified, whatever form created it.
    only = (
        "ONLY "
        if _inheritance_state(conn, table)["partition_key"]
        else ""
    )
    conn._index_definitions[(table, name)] = (
        f"CREATE {'UNIQUE ' if unique else ''}INDEX {name} "
        f"ON {only}public.{table} USING btree ({columns})"
    )


def _index_valid(conn, table, name):
    """indisvalid as Postgres reports it: a plain index is
    valid unless a failed concurrent build left it invalid,
    and a partitioned index is invalid until every partition
    has an index attached to it (an ON ONLY index starts
    that way, and detaching a partition index returns it
    there)."""
    if not conn._index_validity.get((table, name), (True, True))[0]:
        return False
    if not _inheritance_state(conn, table)["partition_key"]:
        return True
    children = [
        child
        for child, state in conn._inheritance.items()
        for p in state["parents"]
        if p["name"] == table and p["is_partition"]
    ]
    return all(
        any(
            key[0] == child and value[1] == name
            for key, value in conn._index_attachments.items()
        )
        for child in children
    )


def _clone_indexes(conn, parent_table, only_child=None,
                   only_index=None):
    """Propagate a partitioned table's indexes to its
    partitions, as Postgres does on CREATE INDEX and ATTACH
    PARTITION: a partition index already matching the parent
    index (same uniqueness and columns) attaches under its
    own name, custom names included, but only when it is
    valid; an invalid matching partitioned index (ON ONLY,
    its own partition indexes not yet attached) is passed
    over and a fresh clone takes the auto-generated name,
    adopting the leaf indexes instead. Otherwise the clone
    takes the auto-generated <child>_<columns>_idx name,
    numbered when a local index already occupies it. The
    clone recurses into subpartitions."""
    for child, state in list(conn._inheritance.items()):
        links = [
            p for p in state["parents"]
            if p["name"] == parent_table and p["is_partition"]
        ]
        if not links or (only_child and child != only_child):
            continue
        for name, unique, columns in _index_entries(
            conn, parent_table
        ):
            if only_index and name != only_index:
                continue
            if any(
                key[0] == child and value[1] == name
                for key, value in conn._index_attachments.items()
            ):
                continue
            matching = next(
                (
                    entry_name
                    for entry_name, entry_unique, entry_columns
                    in _index_entries(conn, child)
                    if entry_unique == unique
                    and entry_columns == columns
                    and (child, entry_name)
                    not in conn._index_attachments
                    and _index_valid(conn, child, entry_name)
                ),
                None,
            )
            if matching is not None:
                conn._index_attachments[(child, matching)] = (
                    "public",
                    name,
                )
                _clone_indexes(conn, child, only_index=matching)
                continue
            cols = "_".join(
                c.strip().strip('"').split()[0]
                for c in columns.split(",")
            )
            base = f"{child}_{cols}_idx"
            clone, suffix = base, 1
            taken = {
                row[0]
                for row in conn._sqlite.execute(
                    "SELECT name FROM sqlite_master"
                ).fetchall()
            }
            while clone in taken:
                clone = f"{base}{suffix}"
                suffix += 1
            _create_index(conn, clone, child, unique, columns)
            conn._index_attachments[(child, clone)] = (
                "public",
                name,
            )
            _clone_indexes(conn, child, only_index=clone)


def _parse_index(conn, sql):
    """Track index state sqlite has no notion of: partitioned-
    index attachment (pg_inherits) and validity
    (indisvalid / indisready). CREATE INDEX on a partitioned
    table clones onto its partitions (a matching partition
    index attaches under its own name, otherwise the clone
    takes an auto-generated name, numbered past a local index
    occupying it); ON ONLY creates the partitioned index
    alone, as pg_get_indexdef spells it. CREATE INDEX
    CONCURRENTLY models a failed or cancelled concurrent
    build, which Postgres leaves behind invalid and not
    ready, enforcing nothing; REINDEX makes it valid and
    ready again. Returns True when handled."""
    text = " ".join(sql.split())
    m = re.match(
        r"CREATE (UNIQUE )?INDEX CONCURRENTLY "
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? ON '
        r'(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"\((.+)\)$",
        text,
    )
    if m:
        unique, name, table, columns = m.groups()
        # The backing sqlite index is never unique: the failed
        # build enforced nothing, duplicates included. The
        # deparsed definition keeps UNIQUE, as pg_get_indexdef
        # spells it.
        conn._sqlite.execute(
            f'CREATE INDEX "{name}" ON "{table}" ({columns})'
        )
        conn._index_definitions[(table, name)] = (
            f"CREATE {'UNIQUE ' if unique else ''}INDEX {name} "
            f"ON public.{table} USING btree ({columns})"
        )
        conn._index_validity[(table, name)] = (False, False)
        return True
    m = re.match(
        r'ALTER INDEX (?:(?:"public"|public)\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(?:SET \((?P<options>.+)\)|"
        r"SET TABLESPACE \"?(?P<tablespace>"
        r"[A-Za-z_][A-Za-z0-9_]*)\"?)$",
        text,
    )
    if m:
        row = conn._sqlite.execute(
            "SELECT tbl_name FROM sqlite_master "
            "WHERE type = 'index' AND name = ?",
            (m.group(1),),
        ).fetchone()
        if row is None:
            raise Exception(
                f'index "{m.group(1)}" does not exist'
            )
        options, tablespace = conn._index_options.get(
            (row[0], m.group(1)), (None, None)
        )
        if m.group("options"):
            options = [
                option.strip().replace("'", "")
                for option in m.group("options").split(",")
            ]
        else:
            tablespace = m.group("tablespace")
        conn._index_options[(row[0], m.group(1))] = (
            options,
            tablespace,
        )
        return True
    m = re.match(
        r"CREATE (UNIQUE )?INDEX "
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? ON (ONLY )?'
        r'(?:"?public"?\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(?:USING \S+ )?\((.+?)\)"
        r"(?: WITH \(([^)]+)\))?"
        r'(?: TABLESPACE "?([A-Za-z_][A-Za-z0-9_]*)"?)?$',
        text,
    )
    if m:
        (
            unique,
            name,
            only,
            table,
            columns,
            with_options,
            tablespace,
        ) = m.groups()
        _create_index(conn, name, table, bool(unique), columns)
        if with_options or tablespace:
            options = (
                [
                    option.strip().replace("'", "")
                    for option in with_options.split(",")
                ]
                if with_options
                else None
            )
            conn._index_options[(table, name)] = (
                options,
                tablespace,
            )
            if with_options:
                # pg_get_indexdef spells the parameters,
                # quoting numeric values, and never spells
                # the tablespace.
                spelled = ", ".join(
                    re.sub(
                        r"=(\d+)$", r"='\1'", option
                    )
                    for option in options
                )
                conn._index_definitions[(table, name)] += (
                    f" WITH ({spelled})"
                )
        if not only and _inheritance_state(conn, table)[
            "partition_key"
        ]:
            _clone_indexes(conn, table, only_index=name)
        return True
    m = re.match(
        r"REINDEX (?:INDEX )?(?:CONCURRENTLY )?"
        r'(?:(?:"public"|public)\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        for key in list(conn._index_validity):
            if key[1] == m.group(1):
                conn._index_validity[key] = (True, True)
        return True
    m = re.match(
        r'DROP INDEX (?:IF EXISTS )?(?:(?:"public"|public)\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        name = m.group(1)
        conn._sqlite.execute(f'DROP INDEX IF EXISTS "{name}"')
        for state in (
            conn._index_validity,
            conn._index_definitions,
            conn._index_attachments,
            conn._index_options,
        ):
            for key in [k for k in state if k[1] == name]:
                state.pop(key, None)
        return True
    m = re.match(
        r'ALTER INDEX (?:(?:"public"|public)\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(ATTACH|DETACH) PARTITION "
        r'(?:(?:"public"|public)\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        parent_index, verb, child_index = m.groups()
        row = conn._sqlite.execute(
            "SELECT tbl_name FROM sqlite_master "
            "WHERE type = 'index' AND name = ?",
            (child_index,),
        ).fetchone()
        if row is None:
            raise Exception(
                f'index "{child_index}" does not exist'
            )
        if verb == "ATTACH":
            # Postgres refuses when the parent index does not
            # exist, the child index is already attached, or
            # the parent already has a partition index for
            # that table.
            parent = conn._sqlite.execute(
                "SELECT tbl_name FROM sqlite_master "
                "WHERE type = 'index' AND name = ?",
                (parent_index,),
            ).fetchone()
            if parent is None:
                raise Exception(
                    f'index "{parent_index}" does not exist'
                )
            if (row[0], child_index) in conn._index_attachments:
                raise Exception(
                    f'cannot attach index "{child_index}" as a '
                    f'partition of index "{parent_index}"'
                )
            if any(
                key[0] == row[0] and value[1] == parent_index
                for key, value in conn._index_attachments.items()
            ):
                raise Exception(
                    f'cannot attach index "{child_index}" as a '
                    f'partition of index "{parent_index}"'
                )
            conn._index_attachments[(row[0], child_index)] = (
                "public",
                parent_index,
            )
        else:
            conn._index_attachments.pop(
                (row[0], child_index), None
            )
        return True
    m = re.match(
        r'ALTER INDEX (?:(?:\"public\"|public)\\.)?'
        r'\"?([A-Za-z_][A-Za-z0-9_]*)\"? '
        r'RENAME TO \"?([A-Za-z_][A-Za-z0-9_]*)\"?$',
        text,
    )
    if not m:
        return False
    old, new = m.groups()
    row = conn._sqlite.execute(
        "SELECT tbl_name, sql FROM sqlite_master "
        "WHERE type = 'index' AND name = ?",
        (old,),
    ).fetchone()
    if row is None:
        raise Exception(f'index "{old}" does not exist')
    table, sql = row
    entries = dict(
        (name, (unique, columns))
        for name, unique, columns in _index_entries(conn, table)
    )
    unique, columns = entries[old]
    conn._sqlite.execute(f'DROP INDEX "{old}"')
    _create_index(conn, new, table, unique, columns)
    for state in (conn._index_validity, conn._index_options):
        if (table, old) in state:
            state[(table, new)] = state.pop((table, old))
    if (table, old) in conn._index_attachments:
        conn._index_attachments[(table, new)] = (
            conn._index_attachments.pop((table, old))
        )
    # Attachments pointing at the renamed index follow it.
    for key, value in list(conn._index_attachments.items()):
        if value[1] == old:
            conn._index_attachments[key] = ("public", new)
    return True


def _parse_statistics(conn, sql):
    """Intercept CREATE / ALTER / DROP STATISTICS and COMMENT ON
    STATISTICS, which sqlite cannot run, keeping definitions in
    Python state the pg_statistic_ext query answers from,
    normalized the way pg_get_statisticsobjdef spells them
    (schema-qualified names). Returns True when handled."""
    text = " ".join(sql.split())
    m = re.match(
        r'CREATE STATISTICS (?:public\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(\(.+?\) )?ON (.+?) FROM "
        r'(?:public\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?;?$',
        text,
    )
    if m:
        name, kinds, columns, table = m.groups()
        definition = (
            f"CREATE STATISTICS public.{name} "
            f"{kinds or ''}ON {columns} FROM public.{table}"
        )
        state = conn._statistics.setdefault(table, [])
        conn._statistics[table] = [
            s for s in state if s["name"] != name
        ] + [
            {
                "name": name,
                "schema": "public",
                "definition": definition,
                "stattarget": -1,
                "owner": "postgres",
                "comment": None,
            }
        ]
        conn._statistics[table].sort(key=lambda s: s["name"])
        return True
    m = re.match(
        r'ALTER STATISTICS (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"SET STATISTICS (-?\d+)$",
        text,
    )
    if m:
        for state in conn._statistics.values():
            for entry in state:
                if entry["name"] == m.group(1):
                    entry["stattarget"] = int(m.group(2))
        return True
    m = re.match(
        r'ALTER STATISTICS (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'OWNER TO "?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        for state in conn._statistics.values():
            for entry in state:
                if entry["name"] == m.group(1):
                    entry["owner"] = m.group(2)
        return True
    m = re.match(
        r'COMMENT ON STATISTICS (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"IS (NULL|'(?:[^']|'')*')$",
        text,
    )
    if m:
        value = (
            None
            if m.group(2) == "NULL"
            else m.group(2)[1:-1].replace("''", "'")
        )
        for state in conn._statistics.values():
            for entry in state:
                if entry["name"] == m.group(1):
                    entry["comment"] = value
        return True
    m = re.match(
        r'DROP STATISTICS (?:public\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        for table in conn._statistics:
            conn._statistics[table] = [
                s
                for s in conn._statistics[table]
                if s["name"] != m.group(1)
            ]
        return True
    return False


def _comment_state(conn, table):
    return conn._comments.setdefault(
        table, {"table": None, "columns": {}, "dependents": {}}
    )


def _parse_comment(conn, sql):
    """Intercept COMMENT ON, which sqlite cannot run, keeping the
    text in Python state the catalog query answers from. Returns
    True when handled."""
    text = " ".join(sql.split())
    m = re.match(
        r'COMMENT ON (TABLE|COLUMN) (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?'
        r'(?:\."?([A-Za-z_][A-Za-z0-9_]*)"?)? '
        r"IS (NULL|'(?:[^']|'')*')$",
        text,
    )
    if not m:
        return False
    kind, table, column, literal = m.groups()
    value = None if literal == "NULL" else literal[1:-1].replace("''", "'")
    state = _comment_state(conn, table)
    if kind == "TABLE":
        state["table"] = value
    elif value is None:
        state["columns"].pop(column, None)
    else:
        state["columns"][column] = value
    return True


def _parse_dependent_comment(conn, sql):
    """Intercept COMMENT ON INDEX / CONSTRAINT / TRIGGER / RULE /
    POLICY, keeping the text in the table's comment state the
    catalog queries answer from. Commenting on an object that
    does not exist raises, as Postgres does, so a replay against
    a dependent that could not be recreated fails instead of
    silently landing. Returns True when handled."""
    text = " ".join(sql.split())
    literal = r"(NULL|'(?:[^']|'')*')"
    m = re.match(
        r'COMMENT ON INDEX (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? IS ' + literal + "$",
        text,
    )
    if m:
        name, raw = m.groups()
        row = conn._sqlite.execute(
            "SELECT tbl_name FROM sqlite_master "
            "WHERE type = 'index' AND name = ?",
            (name,),
        ).fetchone()
        if row is None:
            raise Exception(f'index "{name}" does not exist')
        table, kind = row[0], "index"
    else:
        m = re.match(
            r"COMMENT ON (CONSTRAINT|TRIGGER|RULE|POLICY) "
            r'"?([A-Za-z_][A-Za-z0-9_]*)"? ON (?:"public"\.)?'
            r'"?([A-Za-z_][A-Za-z0-9_]*)"? IS ' + literal + "$",
            text,
        )
        if not m:
            return False
        kind, name, table, raw = m.groups()
        kind = kind.lower()
        exists = {
            "constraint": any(
                e["name"] == name
                for e in conn._constraints.get(table, [])
            ),
            "trigger": conn._sqlite.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'trigger' "
                "AND tbl_name = ? AND name = ?",
                (table, name),
            ).fetchone()
            is not None,
            "rule": any(
                r[0] == name for r in conn._rules.get(table, [])
            ),
            "policy": any(
                p[0] == name
                for p in _security_state(conn, table)["policies"]
            ),
        }[kind]
        if not exists:
            raise Exception(f'{kind} "{name}" does not exist')
    value = None if raw == "NULL" else raw[1:-1].replace("''", "'")
    dependents = _comment_state(conn, table)["dependents"]
    if value is None:
        dependents.pop((kind, name), None)
    else:
        dependents[(kind, name)] = value
    return True


def _column_settings_state(conn, table, column):
    return conn._column_settings.setdefault(
        (table, column),
        {"storage": None, "compression": None, "statistics": None},
    )


def _parse_column_settings(conn, sql):
    """Intercept ALTER COLUMN storage / compression / statistics,
    which sqlite cannot run, keeping the catalog codes in Python
    state the format_type query answers from. Returns True when
    handled."""
    text = " ".join(sql.split())
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'ALTER COLUMN "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"SET (STORAGE|COMPRESSION|STATISTICS) (\S+)$",
        text,
    )
    if not m:
        return False
    # Column storage / statistics propagate to partitions and
    # inheritance children unless ONLY is spelled out.
    only, table, column, kind, value = m.groups()
    for target in _alter_targets(conn, table, only):
        state = _column_settings_state(conn, target, column)
        if kind == "STORAGE":
            state["storage"] = {
                "PLAIN": "p",
                "MAIN": "m",
                "EXTERNAL": "e",
                "EXTENDED": "x",
            }[value]
        elif kind == "COMPRESSION":
            state["compression"] = {"pglz": "p", "lz4": "l"}.get(
                value
            )
        else:
            state["statistics"] = (
                None if value.upper() == "DEFAULT" else int(value)
            )
    return True


def _table_settings_state(conn, table):
    return conn._table_settings.setdefault(
        table,
        {
            "persistence": "p",
            "tablespace": None,
            "access_method": "heap",
            "reloptions": [],
            "replica_identity": "d",
            "replica_index": None,
            "toast_reloptions": [],
            "toast_tablespace": None,
        },
    )


def _parse_table_settings(conn, sql):
    """Intercept ALTER TABLE physical settings (persistence,
    tablespace, access method, storage parameters), which sqlite
    cannot run, keeping them in Python state the catalog query
    answers from. Returns True when handled. Without ONLY these
    actions recurse to descendant tables, except TABLESPACE,
    which never does."""
    text = " ".join(sql.split())
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"SET (UNLOGGED|LOGGED)$",
        text,
    )
    if m:
        only, table, persistence = m.groups()
        for target in _alter_targets(conn, table, only):
            _table_settings_state(conn, target)["persistence"] = (
                "u" if persistence == "UNLOGGED" else "p"
            )
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'SET TABLESPACE "?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        # TABLESPACE never recurses, ONLY or not. The toast
        # table moves along with its table.
        state = _table_settings_state(conn, m.group(2))
        state["tablespace"] = m.group(3)
        state["toast_tablespace"] = m.group(3)
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'SET ACCESS METHOD "?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        only, table, method = m.groups()
        for target in _alter_targets(conn, table, only):
            _table_settings_state(conn, target)["access_method"] = (
                method
            )
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"SET \((.+)\)$",
        text,
    )
    if m:
        only, table, body = m.groups()
        for target in _alter_targets(conn, table, only):
            state = _table_settings_state(conn, target)
            # toast.* parameters live on the toast relation,
            # prefix stripped, not in the table's reloptions.
            for field, prefix in (
                ("reloptions", ""),
                ("toast_reloptions", "toast."),
            ):
                options = dict(
                    option.split("=", 1)
                    for option in state[field]
                    if "=" in option
                )
                for item in body.split(","):
                    key, _, value = item.strip().partition("=")
                    if prefix:
                        if not key.startswith(prefix):
                            continue
                        key = key[len(prefix) :]
                    elif key.startswith("toast."):
                        continue
                    options[key] = value
                state[field] = sorted(
                    f"{key}={value}"
                    for key, value in options.items()
                )
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"REPLICA IDENTITY (DEFAULT|FULL|NOTHING)$",
        text,
    )
    if m:
        only, table, identity = m.groups()
        for target in _alter_targets(conn, table, only):
            state = _table_settings_state(conn, target)
            state["replica_identity"] = {
                "DEFAULT": "d",
                "FULL": "f",
                "NOTHING": "n",
            }[identity]
            state["replica_index"] = None
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'REPLICA IDENTITY USING INDEX "?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        only, table, index = m.groups()
        for target in _alter_targets(conn, table, only):
            state = _table_settings_state(conn, target)
            state["replica_identity"] = "i"
            state["replica_index"] = index
        return True
    m = re.match(
        r'ALTER TABLE (ONLY )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"RESET \((.+)\)$",
        text,
    )
    if m:
        only, table, body = m.groups()
        gone = {item.strip() for item in body.split(",")}
        for target in _alter_targets(conn, table, only):
            state = _table_settings_state(conn, target)
            state["reloptions"] = [
                option
                for option in state["reloptions"]
                if option.split("=", 1)[0] not in gone
            ]
            toast_gone = {
                item[len("toast.") :]
                for item in gone
                if item.startswith("toast.")
            }
            state["toast_reloptions"] = [
                option
                for option in state["toast_reloptions"]
                if option.split("=", 1)[0] not in toast_gone
            ]
        return True
    return False

def _inheritance_state(conn, table):
    return conn._inheritance.setdefault(
        table, {"partition_key": None, "parents": []}
    )


def _parse_inheritance(conn, sql):
    """Intercept ATTACH / DETACH / INHERIT / NO INHERIT, which
    sqlite cannot run, keeping parents and bounds in Python state
    the catalog queries answer from. Returns True when handled."""
    text = " ".join(sql.split())
    m = re.match(
        r'ALTER TABLE (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'ATTACH PARTITION (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(.+)$",
        text,
    )
    if m:
        parent, child, bound = m.groups()
        state = _inheritance_state(conn, child)
        state["parents"] = [
            p for p in state["parents"] if p["name"] != parent
        ] + [
            {
                "schema": "public",
                "name": parent,
                "is_partition": True,
                "bound": bound,
            }
        ]
        # Attaching clones the parent's constraints onto the
        # new partition, validation state included; a local
        # check constraint already there merges and stops
        # being local. The parent's partitioned indexes clone
        # the same way: a matching local index attaches under
        # its own name, otherwise the clone takes an
        # auto-generated name, numbered past a local index
        # occupying it.
        _clone_constraints(conn, parent, only_child=child)
        _clone_indexes(conn, parent, only_child=child)
        return True
    m = re.match(
        r'ALTER TABLE (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'DETACH PARTITION (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        parent, child = m.groups()
        state = _inheritance_state(conn, child)
        state["parents"] = [
            p for p in state["parents"] if p["name"] != parent
        ]
        # Detached index clones become local indexes.
        conn._index_attachments = {
            key: value
            for key, value in conn._index_attachments.items()
            if key[0] != child
        }
        # Detached clones become local constraints.
        for entry in conn._constraints.get(child, []):
            entry["parent"] = None
            entry["local"] = True
            entry["inhcount"] = 0
            entry["inherited_from"] = set()
        return True
    m = re.match(
        r'ALTER TABLE (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'INHERIT (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        child, parent = m.groups()
        state = _inheritance_state(conn, child)
        state["parents"] = [
            p for p in state["parents"] if p["name"] != parent
        ] + [
            {
                "schema": "public",
                "name": parent,
                "is_partition": False,
                "bound": None,
            }
        ]
        # Inheriting merges the parent's check constraints
        # into matching local ones on the child, and refuses
        # a child missing one.
        _inherit_check_constraints(conn, parent, child)
        return True
    m = re.match(
        r'ALTER TABLE (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'NO INHERIT (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        child, parent = m.groups()
        state = _inheritance_state(conn, child)
        state["parents"] = [
            p for p in state["parents"] if p["name"] != parent
        ]
        # Leaving a parent drops one inheritance count from
        # each constraint it propagated; a merged constraint
        # keeps its local definition, a purely inherited one
        # goes with the link.
        kept = []
        for entry in conn._constraints.get(child, []):
            if parent in entry["inherited_from"]:
                entry["inherited_from"].discard(parent)
                entry["inhcount"] = len(entry["inherited_from"])
                if entry["inhcount"] == 0:
                    entry["parent"] = None
                if not entry["local"] and entry["inhcount"] == 0:
                    continue
            kept.append(entry)
        conn._constraints[child] = kept
        return True
    return False


def _split_top_level(text):
    parts, depth, quote, current = [], 0, False, ""
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            current += ch
            if ch == "'":
                if text[i + 1 : i + 2] == "'":
                    current += "'"
                    i += 1
                else:
                    quote = False
        elif ch == "'":
            quote = True
            current += ch
        elif ch == "(":
            depth += 1
            current += ch
        elif ch == ")":
            depth -= 1
            current += ch
        elif ch == "," and depth == 0:
            parts.append(current.strip())
            current = ""
        else:
            current += ch
        i += 1
    if current.strip():
        parts.append(current.strip())
    return parts


def _parse_options_clause(text):
    """keyword 'value' pairs -> ["keyword=value", ...]."""
    options = []
    for part in _split_top_level(text):
        m = re.match(
            r"([A-Za-z_][A-Za-z0-9_]*)\s+'((?:[^']|'')*)'$", part
        )
        if m:
            options.append(
                f"{m.group(1)}={m.group(2).replace(chr(39) * 2, chr(39))}"
            )
    return options


def _parse_foreign(conn, sql):
    """Intercept CREATE / DROP / ALTER FOREIGN TABLE, which sqlite
    cannot run. The backing sqlite table stands in for the remote
    rows: dropping the definition renames it aside (remote data
    survives), recreating renames it back. Server and options
    live in Python state the catalog queries answer from."""
    text = " ".join(sql.split())
    m = re.match(
        r'CREATE FOREIGN TABLE (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? \((.+)\) '
        r'SERVER "?([A-Za-z_][A-Za-z0-9_]*)"?'
        r"(?: OPTIONS \((.+)\))?$",
        text,
    )
    if m:
        table, defs, server, options = m.groups()
        column_options = {}
        clean_defs = []
        for definition in _split_top_level(defs):
            col_m = re.match(
                r'"?([A-Za-z_][A-Za-z0-9_]*)"?\s+(.+)$', definition
            )
            opt_m = re.search(r" OPTIONS \((.+)\)(?= |$)", definition)
            if col_m and opt_m:
                # Options clause may sit before DEFAULT / NOT
                # NULL; the greedy match can overrun into them,
                # so trim at the closing paren balance.
                clause = opt_m.group(1)
                depth = 1
                for i, ch in enumerate(clause):
                    depth += (ch == "(") - (ch == ")")
                    if depth == 0:
                        clause = clause[:i]
                        break
                column_options[col_m.group(1)] = _parse_options_clause(
                    clause
                )
                definition = re.sub(
                    r" OPTIONS \(.+\)(?= (?:DEFAULT|NOT NULL)|$)",
                    "",
                    definition,
                )
            clean_defs.append(definition)
        conn._foreign[table] = {
            "server": server,
            "options": _parse_options_clause(options or ""),
            "column_options": column_options,
        }
        existing = conn._sqlite.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name IN (?, ?)",
            (table, f"__remote_{table}"),
        ).fetchall()
        names = {r[0] for r in existing}
        if f"__remote_{table}" in names:
            conn._sqlite.execute(
                f'ALTER TABLE "__remote_{table}" RENAME TO "{table}"'
            )
        elif table not in names:
            translated = ", ".join(clean_defs)
            translated = translated.replace("BIGINT", "INTEGER")
            translated = translated.replace("DOUBLE PRECISION", "REAL")
            translated = translated.replace("BOOLEAN", "INTEGER")
            conn._sqlite.execute(
                f'CREATE TABLE "{table}" ({translated})'
            )
        return True
    m = re.match(
        r'DROP FOREIGN TABLE (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        table = m.group(1)
        conn._foreign.pop(table, None)
        conn._rules.pop(table, None)
        conn._trigger_enabled.pop(table, None)
        conn._statistics.pop(table, None)
        conn._security.pop(table, None)
        conn._comments.pop(table, None)
        conn._table_settings.pop(table, None)
        conn._inheritance.pop(table, None)
        conn._publications.pop(table, None)
        conn._sqlite.execute(
            f'ALTER TABLE "{table}" RENAME TO "__remote_{table}"'
        )
        return True
    m = re.match(
        r'ALTER FOREIGN TABLE (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? OPTIONS \((.+)\)$',
        text,
    )
    if m:
        table, clause = m.groups()
        state = conn._foreign.setdefault(
            table, {"server": "", "options": [], "column_options": {}}
        )
        for part in _split_top_level(clause):
            set_m = re.match(
                r"(?:SET|ADD) ([A-Za-z_][A-Za-z0-9_]*) "
                r"'((?:[^']|'')*)'$",
                part,
            )
            drop_m = re.match(r"DROP ([A-Za-z_][A-Za-z0-9_]*)$", part)
            if set_m:
                key = set_m.group(1)
                state["options"] = [
                    o for o in state["options"]
                    if not o.startswith(key + "=")
                ] + [f"{key}={set_m.group(2)}"]
            elif drop_m:
                key = drop_m.group(1)
                state["options"] = [
                    o for o in state["options"]
                    if not o.startswith(key + "=")
                ]
        return True
    m = re.match(
        r'ALTER FOREIGN TABLE (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? OWNER TO '
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        _security_state(conn, m.group(1))["owner"] = m.group(2)
        return True
    return False


def _publication_entry(name, kind, row_filter=None, columns=None):
    return {
        "publication": name,
        "kind": kind,
        "row_filter": row_filter,
        "columns": columns,
    }


def _parse_publication(conn, sql):
    """Intercept publication DDL sqlite cannot run, keeping
    membership in Python state the catalog queries answer from.
    Explicit membership is per table and dies with it; implicit
    (FOR ALL TABLES / FOR TABLES IN SCHEMA) is publication-level
    and rejoins on recreate. Returns True when handled."""
    text = " ".join(sql.split())
    table_m = (
        r'(?:TABLE )?(?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?'
        r'(?: \(([^)]*)\))?(?: WHERE \((.+)\))?$'
    )

    m = re.match(
        r'CREATE PUBLICATION "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"FOR ALL SEQUENCES$",
        text,
    )
    if m:
        conn._implicit_sequence_publications = [
            p
            for p in conn._implicit_sequence_publications
            if p["publication"] != m.group(1)
        ] + [_publication_entry(m.group(1), "all_sequences")]
        return True
    m = re.match(
        r'CREATE PUBLICATION "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'FOR SEQUENCE (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        state = conn._sequence_publications.setdefault(m.group(2), [])
        conn._sequence_publications[m.group(2)] = [
            p for p in state if p["publication"] != m.group(1)
        ] + [_publication_entry(m.group(1), "sequence")]
        return True
    m = re.match(
        r'ALTER PUBLICATION "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'ADD SEQUENCE (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        state = conn._sequence_publications.setdefault(m.group(2), [])
        conn._sequence_publications[m.group(2)] = [
            p for p in state if p["publication"] != m.group(1)
        ] + [_publication_entry(m.group(1), "sequence")]
        return True
    m = re.match(
        r'ALTER PUBLICATION "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'DROP SEQUENCE (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        state = conn._sequence_publications.get(m.group(2), [])
        conn._sequence_publications[m.group(2)] = [
            p for p in state if p["publication"] != m.group(1)
        ]
        return True
    m = re.match(
        r'CREATE PUBLICATION "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"FOR ALL TABLES$",
        text,
    )
    if m:
        conn._implicit_publications = [
            p
            for p in conn._implicit_publications
            if p["publication"] != m.group(1)
        ] + [_publication_entry(m.group(1), "all_tables")]
        return True
    m = re.match(
        r'CREATE PUBLICATION "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'FOR TABLES IN SCHEMA "?public"?$',
        text,
    )
    if m:
        conn._implicit_publications = [
            p
            for p in conn._implicit_publications
            if p["publication"] != m.group(1)
        ] + [_publication_entry(m.group(1), "schema")]
        return True
    m = re.match(
        r'CREATE PUBLICATION "?([A-Za-z_][A-Za-z0-9_]*)"? FOR '
        + table_m,
        text,
    )
    if m:
        name, table = m.group(1), m.group(2)
        columns = None
        if m.group(3):
            columns = [
                c.strip().strip('"') for c in m.group(3).split(",")
            ]
        state = conn._publications.setdefault(table, [])
        conn._publications[table] = [
            p for p in state if p["publication"] != name
        ] + [_publication_entry(name, "table", m.group(4), columns)]
        return True
    m = re.match(
        r'ALTER PUBLICATION "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"ADD " + table_m,
        text,
    )
    if m:
        name, table = m.group(1), m.group(2)
        columns = None
        if m.group(3):
            columns = [
                c.strip().strip('"') for c in m.group(3).split(",")
            ]
        state = conn._publications.setdefault(table, [])
        conn._publications[table] = [
            p for p in state if p["publication"] != name
        ] + [_publication_entry(name, "table", m.group(4), columns)]
        return True
    m = re.match(
        r'ALTER PUBLICATION "?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'DROP TABLE (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        state = conn._publications.get(m.group(2), [])
        conn._publications[m.group(2)] = [
            p for p in state if p["publication"] != m.group(1)
        ]
        return True
    m = re.match(
        r'DROP PUBLICATION (?:IF EXISTS )?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        conn._implicit_publications = [
            p
            for p in conn._implicit_publications
            if p["publication"] != m.group(1)
        ]
        conn._implicit_sequence_publications = [
            p
            for p in conn._implicit_sequence_publications
            if p["publication"] != m.group(1)
        ]
        for table, state in conn._publications.items():
            conn._publications[table] = [
                p for p in state if p["publication"] != m.group(1)
            ]
        for seq, state in conn._sequence_publications.items():
            conn._sequence_publications[seq] = [
                p for p in state if p["publication"] != m.group(1)
            ]
        return True
    return False


def _sequence_state(conn, name):
    return conn._sequences.setdefault(
        name,
        {
            "table": None,
            "column": None,
            "data_type": "bigint",
            "start": 1,
            "min": 1,
            "max": 9223372036854775807,
            "increment": 1,
            "cycle": False,
            "cache": 1,
            "deptype": "a",
            "last_value": 1,
            "is_called": False,
            "grants": [],
            "comment": None,
            "owner": "postgres",
        },
    )


def _parse_sequence(conn, sql, params):
    """Intercept sequence DDL sqlite cannot run. Returns rows when
    handled, else None."""
    text = " ".join(sql.split())
    m = re.match(
        r'CREATE SEQUENCE IF NOT EXISTS (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"AS (\w+) START WITH (-?\d+) INCREMENT BY (-?\d+) "
        r"MINVALUE (-?\d+) MAXVALUE (-?\d+) CACHE (\d+)( CYCLE)?$",
        text,
    )
    if m:
        name = m.group(1)
        if name not in conn._sequences:
            state = _sequence_state(conn, name)
            state.update(
                data_type=m.group(2),
                start=int(m.group(3)),
                increment=int(m.group(4)),
                min=int(m.group(5)),
                max=int(m.group(6)),
                cache=int(m.group(7)),
                cycle=bool(m.group(8)),
                last_value=int(m.group(3)),
                is_called=False,
            )
        return []
    m = re.match(
        r'ALTER SEQUENCE (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'OWNED BY (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?\.'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        state = _sequence_state(conn, m.group(1))
        state["table"], state["column"] = m.group(2), m.group(3)
        state["deptype"] = "a"
        return []
    m = re.match(
        r'SELECT last_value, is_called FROM (?:"public"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        state = conn._sequences.get(m.group(1))
        if state is None:
            raise Exception(f'relation "{m.group(1)}" does not exist')
        return [(state["last_value"], state["is_called"])]
    if "setval(" in text:
        name = params[0].split(".")[-1].strip('"')
        state = _sequence_state(conn, name)
        state["last_value"], state["is_called"] = int(params[1]), True
        return [(state["last_value"],)]
    if "pg_get_serial_sequence" in text:
        table = params[0].split(".")[-1].strip('"')
        for name, state in sorted(conn._sequences.items()):
            if state["table"] == table and state["column"] == params[1]:
                return [(f"public.{name}",)]
        return [(None,)]
    m = re.match(
        r'ALTER SEQUENCE (?:"[A-Za-z_][A-Za-z0-9_]*"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'RENAME TO "?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        state = conn._sequences.pop(m.group(1), None)
        if state is None:
            raise Exception(f'relation "{m.group(1)}" does not exist')
        conn._sequences[m.group(2)] = state
        pubs = conn._sequence_publications.pop(m.group(1), None)
        if pubs is not None:
            conn._sequence_publications[m.group(2)] = pubs
        return []
    m = re.match(
        r'ALTER SEQUENCE (?:"[A-Za-z_][A-Za-z0-9_]*"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'SET SCHEMA "?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        # The shim models one schema; the move itself is a no-op
        # here and the live test covers it.
        if m.group(1) not in conn._sequences:
            raise Exception(f'relation "{m.group(1)}" does not exist')
        return []
    m = re.match(
        r'ALTER SEQUENCE (?:\"[A-Za-z_][A-Za-z0-9_]*\"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r'OWNER TO "?([A-Za-z_][A-Za-z0-9_]*)"?$',
        text,
    )
    if m:
        if m.group(1) not in conn._sequences:
            raise Exception(f'relation "{m.group(1)}" does not exist')
        state = _sequence_state(conn, m.group(1))
        if state["deptype"] in ("a", "i"):
            # Postgres refuses: a linked sequence's owner follows
            # the table owner.
            raise Exception(
                f'cannot change owner of sequence "{m.group(1)}"'
            )
        state["owner"] = m.group(2)
        return []
    m = re.match(
        r"(GRANT|REVOKE) (.+?) ON SEQUENCE "
        r'(?:\"[A-Za-z_][A-Za-z0-9_]*\"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"(?:TO|FROM) (.+?)( WITH GRANT OPTION)?$",
        text,
    )
    if m:
        verb, privs, name, grantee, grant_option = m.groups()
        if name not in conn._sequences:
            raise Exception(f'relation "{name}" does not exist')
        grantee = grantee.strip().strip('"')
        grantee = None if grantee.upper() == "PUBLIC" else grantee
        state = _sequence_state(conn, name)
        grants = state.setdefault("grants", [])
        for item in privs.split(","):
            row = (grantee, item.strip(), bool(grant_option))
            if verb == "GRANT":
                if row not in grants:
                    grants.append(row)
            else:
                grants[:] = [
                    g
                    for g in grants
                    if not (g[0] == grantee and g[1] == item.strip())
                ]
        grants.sort(key=lambda g: (g[0] or "", g[1]))
        return []
    m = re.match(
        r'COMMENT ON SEQUENCE (?:\"[A-Za-z_][A-Za-z0-9_]*\"\.)?'
        r'"?([A-Za-z_][A-Za-z0-9_]*)"? '
        r"IS (NULL|'(?:[^']|'')*')$",
        text,
    )
    if m:
        name, literal = m.groups()
        if name not in conn._sequences:
            raise Exception(f'relation "{name}" does not exist')
        _sequence_state(conn, name)["comment"] = (
            None
            if literal == "NULL"
            else literal[1:-1].replace("''", "'")
        )
        return []
    return None


class _ShimCursor:
    def __init__(self, conn):
        self._conn = conn
        self._cur = conn._sqlite.cursor()
        self._rows = []
        self.rowcount = -1
        self._pending_pk = None

    def execute(self, sql, params=()):
        params = tuple(params or ())
        self._pending_pk = None
        if "information_schema.tables" in sql:
            self._cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' "
                "AND name NOT LIKE '__remote_%' ORDER BY name"
            )
            self._rows = self._cur.fetchall()
        elif "pg_foreign_table" in sql:
            state = self._conn._foreign.get(params[1])
            self._rows = (
                [(state["server"], list(state["options"]))]
                if state
                else []
            )
        elif "attfdwoptions" in sql:
            state = self._conn._foreign.get(params[1], {})
            self._rows = [
                (col, list(options))
                for col, options in sorted(
                    state.get("column_options", {}).items()
                )
            ]
        elif "information_schema.columns" in sql:
            table = params[1]
            # table_xinfo, not table_info: generated columns are
            # hidden from table_info (hidden 2/3) but Postgres
            # information_schema lists them. The generation
            # expression is parsed back out of the CREATE TABLE.
            self._cur.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' "
                "AND name = ?",
                (table,),
            )
            create_sql = (self._cur.fetchone() or [""])[0] or ""
            self._cur.execute(
                'PRAGMA table_xinfo("'
                + table.replace('"', '""')
                + '")'
            )
            # A modeled primary key (ALTER TABLE ADD, or a
            # partition clone) makes its columns NOT NULL in
            # Postgres even though sqlite's table never gained
            # the key.
            pk_entry = next(
                (
                    e
                    for e in self._conn._constraints.get(table, [])
                    if e["contype"] == "p"
                ),
                None,
            )
            modeled_pk = set()
            if pk_entry is not None:
                cols = re.search(
                    r"PRIMARY KEY \(([^)]*)\)",
                    pk_entry["definition"],
                )
                if cols:
                    modeled_pk = {
                        c.strip().strip('"')
                        for c in cols.group(1).split(",")
                    }
            self._rows = []
            for _cid, name, decl, notnull, default, pk, hidden in (
                self._cur.fetchall()
            ):
                if hidden not in (0, 2, 3):
                    continue
                generated = hidden in (2, 3)
                expr = None
                if generated:
                    m = re.search(
                        rf'"?{name}"?[^,]*?GENERATED ALWAYS AS '
                        r"\((.+?)\)\s*(?:STORED|VIRTUAL)?\s*(?:,|\))",
                        create_sql,
                    )
                    expr = m.group(1) if m else None
                # information_schema.data_type is not DDL: arrays
                # report ARRAY, user types (enum/domain) report
                # USER-DEFINED. Mirror that, or the shim hides the
                # exact recreate bug format_type exists to fix.
                decl_lower = (decl or "text").lower()
                base = re.sub(r"\(.*\)$", "", decl_lower).strip()
                if decl_lower.endswith("[]"):
                    data_type = "ARRAY"
                elif base in _PG_BUILTIN_TYPES:
                    data_type = base
                else:
                    data_type = "USER-DEFINED"
                identity = next(
                    (
                        state
                        for state in self._conn._sequences.values()
                        if state["table"] == table
                        and state["column"] == name
                        and state["deptype"] == "i"
                    ),
                    None,
                )
                self._rows.append(
                    (
                        name,
                        data_type,
                        None,
                        None,
                        None,
                        "NO"
                        if notnull or pk or name in modeled_pk
                        else "YES",
                        None if generated or identity else default,
                        "YES" if identity else "NO",
                        (
                            identity.get("identity_generation")
                            if identity
                            else None
                        ),
                        "ALWAYS" if generated else "NEVER",
                        expr,
                    )
                )
        elif "format_type" in sql:
            # Exact deparsed type per column; sqlite's declared
            # type is the closest stand-in (collation always
            # default in the shim).
            table = params[1]
            comments = _comment_state(self._conn, table)
            self._cur.execute(
                'PRAGMA table_xinfo("'
                + table.replace('"', '""')
                + '")'
            )
            self._rows = []
            for _cid, name, decl, _nn, _d, _pk, hidden in (
                self._cur.fetchall()
            ):
                if hidden not in (0, 2, 3):
                    continue
                # Type-default storage: toastable types default to
                # EXTENDED, the rest PLAIN, as pg_type.typstorage
                # would report. Settings state overrides, as
                # pg_attribute would after an ALTER COLUMN.
                base = re.sub(
                    r"\(.*\)$", "", (decl or "text").lower()
                ).strip()
                typstorage = (
                    "x"
                    if base
                    in ("text", "character varying", "bytea", "jsonb")
                    or base.endswith("[]")
                    else "p"
                )
                settings = _column_settings_state(
                    self._conn, table, name
                )
                self._rows.append(
                    (
                        name,
                        decl or "text",
                        None,
                        None,
                        comments["columns"].get(name),
                        comments["table"],
                        settings["storage"] or typstorage,
                        typstorage,
                        settings["compression"] or "\x00",
                        settings["statistics"]
                        if settings["statistics"] is not None
                        else -1,
                    )
                )
        elif "confrelid" in sql:
            self._cur.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%'"
            )
            tables = [r[0] for r in self._cur.fetchall()]
            self._rows = []
            for child in tables:
                self._cur.execute(
                    'PRAGMA foreign_key_list("'
                    + child.replace('"', '""')
                    + '")'
                )
                for fk in self._cur.fetchall():
                    self._rows.append((child, fk[2]))
        elif "pg_get_ruledef" in sql:
            comments = _comment_state(self._conn, params[1])[
                "dependents"
            ]
            self._rows = [
                (*row, comments.get(("rule", row[0])))
                for row in self._conn._rules.get(params[1], [])
            ]
        elif "pg_statistic_ext" in sql:
            self._rows = [
                (
                    entry["name"],
                    entry["schema"],
                    entry["definition"],
                    entry["stattarget"],
                    entry["owner"],
                    entry["comment"],
                )
                for entry in self._conn._statistics.get(params[1], [])
            ]
        elif "pg_get_indexdef" in sql:
            # Dependent DDL from sqlite_master; explicit indexes
            # only (autoindexes have NULL sql), matching the
            # adapter's exclusion of constraint-backed indexes.
            self._cur.execute(
                "SELECT name, sql FROM sqlite_master "
                "WHERE tbl_name = ? AND type = 'index' "
                "AND sql IS NOT NULL ORDER BY name",
                (params[1],),
            )
            partitioned = bool(
                _inheritance_state(self._conn, params[1])[
                    "partition_key"
                ]
            )
            self._rows = [
                (
                    name,
                    self._conn._index_definitions.get(
                        (params[1], name), definition
                    ),
                    *self._conn._index_attachments.get(
                        (params[1], name), (None, None)
                    ),
                    _index_valid(self._conn, params[1], name),
                    self._conn._index_validity.get(
                        (params[1], name), (True, True)
                    )[1],
                    "I" if partitioned else "i",
                    False,
                    False,
                    _comment_state(self._conn, params[1])[
                        "dependents"
                    ].get(("index", name)),
                    _is_partition(self._conn, params[1]),
                    self._conn._index_options.get(
                        (params[1], name), (None, None)
                    )[0],
                    self._conn._index_options.get(
                        (params[1], name), (None, None)
                    )[1],
                )
                for name, definition in self._cur.fetchall()
            ]
        elif "pg_get_triggerdef" in sql:
            self._cur.execute(
                "SELECT name, sql FROM sqlite_master "
                "WHERE tbl_name = ? AND type = 'trigger' "
                "AND sql IS NOT NULL ORDER BY name",
                (params[1],),
            )
            state = self._conn._trigger_enabled.get(params[1], {})
            comments = _comment_state(self._conn, params[1])[
                "dependents"
            ]
            self._rows = [
                (
                    name,
                    definition,
                    state.get(name, "O"),
                    comments.get(("trigger", name)),
                )
                for name, definition in self._cur.fetchall()
            ]
        elif "relrowsecurity" in sql:
            state = _security_state(self._conn, params[1])
            physical = _table_settings_state(self._conn, params[1])
            self._rows = [
                (
                    state["enabled"],
                    state["forced"],
                    state["owner"],
                    physical["persistence"],
                    physical["tablespace"],
                    physical["access_method"],
                    list(physical["reloptions"]) or None,
                    physical["replica_identity"],
                    physical["replica_index"],
                    list(physical["toast_reloptions"]) or None,
                    physical["toast_tablespace"],
                )
            ]
        elif "pg_get_partkeydef" in sql:
            state = _inheritance_state(self._conn, params[1])
            parents = sorted(
                state["parents"], key=lambda p: (p["schema"], p["name"])
            )
            if not parents:
                self._rows = [
                    (
                        None,
                        None,
                        False,
                        None,
                        state["partition_key"],
                        "p" if state["partition_key"] else "r",
                    )
                ]
            else:
                self._rows = [
                    (
                        p["schema"],
                        p["name"],
                        p["is_partition"],
                        p["bound"],
                        state["partition_key"],
                        "p" if state["partition_key"] else "r",
                    )
                    for p in parents
                ]
        elif "c.relispartition" in sql:
            self._rows = [
                (child,)
                for child, state in sorted(
                    self._conn._inheritance.items()
                )
                for p in state["parents"]
                if p["name"] == params[1] and p["is_partition"]
            ]
        elif "server_version_num" in sql:
            # The shim models Postgres 19 catalogs, where sequences
            # can join publications; the live job runs postgres:16
            # and skips that one test there.
            self._rows = [("190000",)]
        elif "fdwacl" in sql:
            self._rows = list(self._conn._database_objects["grants"])
        elif "pg_largeobject_metadata" in sql:
            self._rows = list(
                self._conn._database_objects["large_objects"]
            )
        elif "f.fdwhandler" in sql:
            self._rows = list(
                self._conn._database_objects[
                    "foreign_data_wrappers"
                ]
            )
        elif "pg_user_mapping" in sql:
            self._rows = list(
                self._conn._database_objects["user_mappings"]
            )
        elif "pg_foreign_server" in sql:
            self._rows = list(
                self._conn._database_objects["foreign_servers"]
            )
        elif "pubinsert" in sql:
            self._rows = list(
                self._conn._database_objects["publications"]
            )
        elif "pg_subscription" in sql:
            self._rows = list(
                self._conn._database_objects["subscriptions"]
            )
        elif "puballsequences" in sql:
            self._rows = [
                (p["publication"],)
                for p in sorted(
                    self._conn._implicit_sequence_publications,
                    key=lambda p: p["publication"],
                )
            ]
        elif "pg_publication_rel" in sql and "relkind = 'S'" in sql:
            self._rows = [
                (p["publication"],)
                for p in sorted(
                    self._conn._sequence_publications.get(params[1], []),
                    key=lambda p: p["publication"],
                )
            ]
        elif sql.startswith("SELECT 1 FROM pg_class"):
            self._rows = [(1,)] if params[1] in self._conn._sequences else []
        elif "pg_publication_rel" in sql:
            self._rows = [
                (p["publication"], p["row_filter"], p["columns"])
                for p in sorted(
                    self._conn._publications.get(params[1], []),
                    key=lambda p: p["publication"],
                )
            ]
        elif "pg_publication" in sql:
            self._rows = [
                (p["publication"], p["kind"])
                for p in sorted(
                    self._conn._implicit_publications,
                    key=lambda p: p["publication"],
                )
            ]
        elif "pg_policies" in sql:
            state = _security_state(self._conn, params[1])
            comments = _comment_state(self._conn, params[1])[
                "dependents"
            ]
            self._rows = [
                (*row, comments.get(("policy", row[0])))
                for row in state["policies"]
            ]
        elif "pg_sequences" in sql:
            # Honor the adapter's deptype filter, as pg_depend would:
            # a sequence type the query does not ask for is invisible.
            deptypes = set(re.findall(r"'([ainep])'", sql))
            self._rows = [
                (
                    state["column"],
                    "public",
                    name,
                    state["data_type"],
                    state["start"],
                    state["min"],
                    state["max"],
                    state["increment"],
                    state["cycle"],
                    state["cache"],
                    state["deptype"],
                    state.get("owner", "postgres"),
                )
                for name, state in sorted(self._conn._sequences.items())
                if state["table"] == params[1]
                and state["deptype"] in deptypes
            ]
        elif "nspowner" in sql:
            state = self._conn._schema_state
            self._rows = [(state["owner"], state["comment"])]
        elif "pg_default_acl" in sql:
            self._rows = list(self._conn._schema_state["grants"])
        elif "datdba" in sql:
            state = self._conn._database_state
            self._rows = [
                (
                    state["name"],
                    state["owner"],
                    state["comment"],
                    state["allowconn"],
                    state["connlimit"],
                    state["istemplate"],
                )
            ]
        elif "datacl" in sql:
            self._rows = list(self._conn._database_state["grants"])
        elif "pg_db_role_setting" in sql:
            self._rows = list(self._conn._database_state["settings"])
        elif "pg_get_viewdef" in sql:
            self._rows = list(self._conn._schema_objects["views"])
        elif "pg_get_function_arguments" in sql:
            self._rows = list(self._conn._schema_objects["routines"])
        elif "seqincrement" in sql:
            self._rows = list(self._conn._schema_objects["sequences"])
        elif "pg_enum" in sql:
            self._rows = list(self._conn._schema_objects["types"])
        elif "collprovider" in sql:
            self._rows = list(self._conn._schema_objects["collations"])
        elif "pg_extension" in sql:
            self._rows = list(self._conn._database_objects["extensions"])
        elif "pg_event_trigger" in sql:
            self._rows = list(
                self._conn._database_objects["event_triggers"]
            )
        elif "opfname" in sql and "pg_amop" in sql:
            self._rows = list(
                self._conn._schema_objects["operator_families"]
            )
        elif "oprname" in sql:
            self._rows = list(self._conn._schema_objects["operators"])
        elif "opcname" in sql:
            self._rows = list(
                self._conn._schema_objects["operator_classes"]
            )
        elif "dictinitoption" in sql:
            self._rows = list(
                self._conn._schema_objects[
                    "text_search_dictionaries"
                ]
            )
        elif "cfgname" in sql:
            self._rows = list(
                self._conn._schema_objects[
                    "text_search_configurations"
                ]
            )
        elif "prsstart" in sql:
            self._rows = list(
                self._conn._schema_objects["text_search_parsers"]
            )
        elif "tmpllexize" in sql:
            self._rows = list(
                self._conn._schema_objects["text_search_templates"]
            )
        elif "conforencoding" in sql:
            self._rows = list(
                self._conn._schema_objects["conversions"]
            )
        elif "castsource" in sql:
            self._rows = list(self._conn._database_objects["casts"])
        elif "trftype" in sql:
            self._rows = list(
                self._conn._database_objects["transforms"]
            )
        elif "lanpltrusted" in sql:
            self._rows = list(
                self._conn._database_objects["languages"]
            )
        elif "amhandler" in sql:
            self._rows = list(
                self._conn._database_objects["access_methods"]
            )
        elif "aclexplode(c.relacl)" in sql:
            self._rows = list(self._conn._schema_objects["grants"])
        elif "aclexplode(s.relacl)" in sql:
            state = self._conn._sequences.get(params[1])
            if state is None:
                self._rows = []
            else:
                grants = state.get("grants", [])
                comment = state.get("comment")
                self._rows = [
                    (grantee, privilege, grantable, comment)
                    for grantee, privilege, grantable in grants
                ] or [(None, None, None, comment)]
        elif "aclexplode" in sql:
            state = _security_state(self._conn, params[1])
            self._rows = list(state["grants"])
        elif "pg_get_constraintdef" in sql:
            # Constraints live in Python state: ALTER TABLE
            # additions and inline primary keys. Other inline
            # CREATE TABLE constraints stay unmodeled, as
            # before. pg_get_constraintdef spells
            # NOT VALID for an unvalidated check / FK.
            entries = self._conn._constraints.get(params[1], [])
            def render(entry):
                suffix = (
                    " NOT VALID"
                    if not entry["validated"]
                    and entry["contype"] in ("c", "f")
                    else ""
                )
                return entry["definition"] + suffix
            if "conparentid" in sql:
                self._rows = [
                    (
                        e["name"],
                        render(e),
                        e["contype"],
                        e["validated"],
                        e["parent"],
                        e["local"],
                        e["inhcount"],
                        _comment_state(self._conn, params[1])[
                            "dependents"
                        ].get(("constraint", e["name"])),
                        _is_partition(self._conn, params[1]),
                    )
                    for e in entries
                ]
            else:
                self._rows = [
                    (e["name"], render(e)) for e in entries
                ]
        elif "information_schema.table_constraints" in sql:
            table = params[1]
            self._cur.execute(
                'PRAGMA table_info("'
                + table.replace('"', '""')
                + '")'
            )
            pk = sorted(
                (r[5], r[1]) for r in self._cur.fetchall() if r[5]
            )
            if not pk:
                # A key added with ALTER TABLE (or cloned onto
                # a partition) lives only in modeled state;
                # sqlite's table never gained the columns.
                entry = next(
                    (
                        e
                        for e in self._conn._constraints.get(
                            table, []
                        )
                        if e["contype"] == "p"
                    ),
                    None,
                )
                if entry is not None:
                    cols = re.search(
                        r"PRIMARY KEY \(([^)]*)\)",
                        entry["definition"],
                    )
                    if cols:
                        pk = [
                            (i + 1, c.strip().strip('"'))
                            for i, c in enumerate(
                                cols.group(1).split(",")
                            )
                        ]
            self._rows = [(name,) for _pos, name in pk]
        elif (seq_rows := _parse_sequence(self._conn, sql, params)) is not None:
            self._rows = seq_rows
        elif (
            _parse_constraint(self._conn, sql)
            or _parse_index(self._conn, sql)
            or _parse_rule(self._conn, sql)
            or _parse_trigger(self._conn, sql)
            or _parse_statistics(self._conn, sql)
            or _parse_security(self._conn, sql)
            or _parse_publication(self._conn, sql)
            or _parse_comment(self._conn, sql)
            or _parse_dependent_comment(self._conn, sql)
            or _parse_column_settings(self._conn, sql)
            or _parse_table_settings(self._conn, sql)
            or _parse_inheritance(self._conn, sql)
            or _parse_foreign(self._conn, sql)
        ):
            self._rows = []
        else:
            drop_m = re.match(
                r'DROP TABLE (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?',
                " ".join(sql.split()),
            )
            create_m = re.match(
                r'CREATE TABLE (?:"public"\.)?"?([A-Za-z_][A-Za-z0-9_]*)"?',
                " ".join(sql.split()),
            )
            if drop_m or create_m:
                self._conn._security.pop((drop_m or create_m).group(1), None)
                # Comments die with the table, like row security.
                self._conn._comments.pop((drop_m or create_m).group(1), None)
                # So do column storage/compression/statistics.
                gone = (drop_m or create_m).group(1)
                self._conn._column_settings = {
                    key: value
                    for key, value in self._conn._column_settings.items()
                    if key[0] != gone
                }
                # So do physical table settings.
                self._conn._table_settings.pop(gone, None)
                # And inheritance / partition attachment.
                self._conn._inheritance.pop(gone, None)
                # Explicit publication membership dies with the
                # table; implicit membership is publication-level
                # and rejoins when the table is recreated.
                self._conn._publications.pop(gone, None)
                # Rules die with the table too.
                self._conn._rules.pop(gone, None)
                self._conn._trigger_enabled.pop(gone, None)
                self._conn._statistics.pop(gone, None)
                self._conn._constraints.pop(gone, None)
                self._conn._index_attachments = {
                    key: value
                    for key, value in (
                        self._conn._index_attachments.items()
                    )
                    if key[0] != gone
                }
                self._conn._index_validity = {
                    key: value
                    for key, value in (
                        self._conn._index_validity.items()
                    )
                    if key[0] != gone
                }
                self._conn._index_definitions = {
                    key: value
                    for key, value in (
                        self._conn._index_definitions.items()
                    )
                    if key[0] != gone
                }
                self._conn._index_options = {
                    key: value
                    for key, value in (
                        self._conn._index_options.items()
                    )
                    if key[0] != gone
                }
            if create_m:
                # An inline primary key is a modeled constraint
                # (its name is its index's name); registration
                # waits for the CREATE to succeed below, and an
                # explicit name another relation occupies
                # raises here, as Postgres refuses it.
                pk_entry = _inline_pk_entry(
                    self._conn, create_m.group(1), sql
                )
                if pk_entry is not None:
                    self._pending_pk = (
                        create_m.group(1),
                        pk_entry,
                    )
                # sqlite has no PARTITION BY; record the key in
                # state and strip the clause before translating.
                part_m = re.search(
                    r"\s+PARTITION BY ((?:RANGE|LIST|HASH) \(.+\))\s*$",
                    " ".join(sql.split()),
                )
                if part_m:
                    _inheritance_state(
                        self._conn, create_m.group(1)
                    )["partition_key"] = part_m.group(1)
                    sql = re.sub(
                        r"\s+PARTITION BY (?:RANGE|LIST|HASH) \(.+\)\s*$",
                        "",
                        " ".join(sql.split()),
                    )
                # A nextval default links its sequence to the column
                # with a normal ('n') dependency unless OWNED BY
                # later upgrades it to 'a'.
                for col_m in re.finditer(
                    r'"([A-Za-z_][A-Za-z0-9_]*)"[^,"]*?'
                    r"nextval\('([A-Za-z_][A-Za-z0-9_]*)'\)",
                    sql,
                ):
                    state = self._conn._sequences.get(col_m.group(2))
                    if state is not None:
                        if state["table"] is None:
                            state["deptype"] = "n"
                        state["table"] = create_m.group(1)
                        state["column"] = col_m.group(1)
                # sqlite has no identity columns; record the
                # auto-created sequence (auto-derived name, the
                # spelled options or defaults) and strip the
                # clause before translating.
                def _identity_repl(m):
                    column, generation, options = (
                        m.group(1),
                        m.group(2),
                        m.group(3) or "",
                    )
                    seq_name = f"{create_m.group(1)}_{column}_seq"
                    state = _sequence_state(self._conn, seq_name)
                    state.update(
                        table=create_m.group(1),
                        column=column,
                        deptype="i",
                        identity_generation=generation,
                    )
                    for key, pattern in (
                        ("start", r"START WITH (-?\d+)"),
                        ("increment", r"INCREMENT BY (-?\d+)"),
                        ("min", r"MINVALUE (-?\d+)"),
                        ("max", r"MAXVALUE (-?\d+)"),
                        ("cache", r"CACHE (\d+)"),
                    ):
                        opt_m = re.search(pattern, options)
                        if opt_m:
                            state[key] = int(opt_m.group(1))
                    if re.search(r"(?<!NO )CYCLE", options):
                        state["cycle"] = True
                    state["last_value"] = state["start"]
                    state["is_called"] = False
                    return m.group(0).split(" GENERATED")[0]

                sql = re.sub(
                    r'"?([A-Za-z_][A-Za-z0-9_]*)"?\s+'
                    r"[A-Za-z]+(?:\s+[A-Za-z]+)?\s+"
                    r"GENERATED (ALWAYS|BY DEFAULT) AS IDENTITY"
                    r"(?:\s*\(([^)]*)\))?",
                    _identity_repl,
                    sql,
                )
            if drop_m:
                # Dropping a partitioned table drops its partitions
                # with it, subpartitions included, as Postgres
                # does.
                children = []
                frontier = [drop_m.group(1)]
                while frontier:
                    parent = frontier.pop()
                    for child, state in list(
                        self._conn._inheritance.items()
                    ):
                        if child in children:
                            continue
                        if any(
                            p["name"] == parent
                            and p["is_partition"]
                            for p in state["parents"]
                        ):
                            children.append(child)
                            frontier.append(child)
                for child in children:
                    self._cur.execute(f'DROP TABLE IF EXISTS "{child}"')
                    self._conn._inheritance.pop(child, None)
                    self._conn._security.pop(child, None)
                    self._conn._comments.pop(child, None)
                    self._conn._table_settings.pop(child, None)
                    self._conn._rules.pop(child, None)
                    self._conn._trigger_enabled.pop(child, None)
                    self._conn._statistics.pop(child, None)
                    self._conn._constraints.pop(child, None)
                    self._conn._index_attachments = {
                        key: value
                        for key, value in (
                            self._conn._index_attachments.items()
                        )
                        if key[0] != child
                    }
                    self._conn._index_validity = {
                        key: value
                        for key, value in (
                            self._conn._index_validity.items()
                        )
                        if key[0] != child
                    }
                    self._conn._index_definitions = {
                        key: value
                        for key, value in (
                            self._conn._index_definitions.items()
                        )
                        if key[0] != child
                    }
                    self._conn._index_options = {
                        key: value
                        for key, value in (
                            self._conn._index_options.items()
                        )
                        if key[0] != child
                    }
                # Owned sequences die with their table; a sequence a
                # column merely defaults from survives the drop.
                for name, state in list(self._conn._sequences.items()):
                    if (
                        state["table"] == drop_m.group(1)
                        and state["deptype"] in ("a", "i")
                    ):
                        # Explicit publication membership dies
                        # with the sequence.
                        self._conn._sequence_publications.pop(name, None)
                self._conn._sequences = {
                    name: state
                    for name, state in self._conn._sequences.items()
                    if not (
                        state["table"] == drop_m.group(1)
                        and state["deptype"] in ("a", "i")
                    )
                }
            translated = sql.replace("%s", "?")
            translated = re.sub(r'"public"\.', "", translated)
            translated = re.sub(
                r'(?<!")\btableoid\b(?!")', "1", translated
            )
            translated = translated.replace("ctid", "rowid")
            translated = translated.replace("DOUBLE PRECISION", "REAL")
            translated = translated.replace("BOOLEAN", "INTEGER")
            translated = translated.replace("BYTEA", "BLOB")
            translated = translated.replace("BIGINT", "INTEGER")
            # sqlite wants expression defaults parenthesized.
            translated = re.sub(
                r"DEFAULT (nextval\('[^']*'\))", r"DEFAULT (\1)", translated
            )
            self._cur.execute(translated, params)
            if self._pending_pk is not None:
                pk_table, pk_entry = self._pending_pk
                entries = self._conn._constraints.setdefault(
                    pk_table, []
                )
                entries.append(pk_entry)
                entries.sort(key=lambda e: e["name"])
                self._pending_pk = None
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
        # Postgres always enforces foreign keys; mirror that so
        # ON DELETE CASCADE / SET NULL behave as they would live.
        self._sqlite.execute("PRAGMA foreign_keys=ON")
        self._security = {}
        self._sequences = {}
        self._comments = {}
        self._column_settings = {}
        self._table_settings = {}
        self._inheritance = {}
        self._publications = {}
        self._implicit_publications = []
        self._sequence_publications = {}
        self._foreign = {}
        self._rules = {}
        self._trigger_enabled = {}
        self._statistics = {}
        self._index_attachments = {}
        self._index_validity = {}
        self._index_definitions = {}
        self._index_options = {}
        self._constraints = {}
        self._implicit_sequence_publications = []
        self._schema_state = {
            "owner": "postgres",
            "comment": None,
            "grants": [],
        }
        self._schema_objects = {
            "views": [],
            "routines": [],
            "sequences": [],
            "types": [],
            "collations": [],
            "operators": [],
            "operator_families": [],
            "operator_classes": [],
            "text_search_dictionaries": [],
            "text_search_configurations": [],
            "text_search_parsers": [],
            "text_search_templates": [],
            "conversions": [],
            "grants": [],
        }
        self._database_objects = {
            "extensions": [
                (
                    "plpgsql",
                    "1.0",
                    False,
                    "pg_catalog",
                    "postgres",
                    None,
                    None,
                    None,
                ),
            ],
            "event_triggers": [],
            "foreign_data_wrappers": [],
            "foreign_servers": [],
            "user_mappings": [],
            "publications": [],
            "subscriptions": [],
            "casts": [],
            "transforms": [],
            "languages": [],
            "access_methods": [],
            "large_objects": [],
            "grants": [],
        }
        self._database_state = {
            "name": "postgres",
            "owner": "postgres",
            "comment": None,
            "allowconn": True,
            "connlimit": -1,
            "istemplate": False,
            "grants": [],
            "settings": [],
        }
        self.commits = 0

    def cursor(self):
        return _ShimCursor(self)

    def commit(self):
        self.commits += 1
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

    def _seed_cascade(self):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE orders (id BIGINT PRIMARY KEY, "
            "user_id BIGINT REFERENCES users(id) ON DELETE CASCADE)"
        )
        cur.execute("INSERT INTO orders VALUES (10, 1)")
        cur.execute(
            "CREATE TABLE order_items (id BIGINT PRIMARY KEY, "
            "order_id BIGINT REFERENCES orders(id) ON DELETE CASCADE)"
        )
        cur.execute("INSERT INTO order_items VALUES (100, 10)")
        cur.execute(
            "CREATE TABLE profiles (id BIGINT PRIMARY KEY, "
            "user_id BIGINT REFERENCES users(id) ON DELETE SET NULL, "
            "label TEXT)"
        )
        cur.execute("INSERT INTO profiles VALUES (20, 1, 'ada profile')")
        cur.execute(
            "CREATE TABLE profile_notes (id BIGINT PRIMARY KEY, "
            "profile_id BIGINT REFERENCES profiles(id) ON DELETE CASCADE)"
        )
        cur.execute("INSERT INTO profile_notes VALUES (200, 20)")
        self.conn.commit()

    def test_delete_cascade_and_set_null_rollback_restores_children(self):
        self._seed_cascade()
        with self.guard.transaction() as tx:
            tx.call("db_delete_rows", table="users", where_key="id", where_value=1)
            self.assertEqual(self.db.get_table("orders"), [])
            self.assertEqual(self.db.get_table("order_items"), [])
            self.assertEqual(
                self.db.get_table("profiles"),
                [{"id": 20, "user_id": None, "label": "ada profile"}],
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertTrue(report.clean)
        self.assertEqual(self.db.get_table("orders"), [{"id": 10, "user_id": 1}])
        self.assertEqual(
            self.db.get_table("order_items"), [{"id": 100, "order_id": 10}]
        )
        self.assertEqual(
            self.db.get_table("profiles"),
            [{"id": 20, "user_id": 1, "label": "ada profile"}],
        )
        # The SET NULL rewrite is undone in place, so the profile's
        # own cascaded child was never destroyed by the restore.
        self.assertEqual(
            self.db.get_table("profile_notes"), [{"id": 200, "profile_id": 20}]
        )

    def test_agent_reinserted_parent_cascade_still_undone(self):
        self._seed_cascade()
        with self.guard.transaction() as tx:
            tx.call("db_delete_rows", table="users", where_key="id", where_value=1)
            tx.call(
                "db_insert",
                table="users",
                row={"id": 1, "name": "ada", "score": 9.5},
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("orders"), [{"id": 10, "user_id": 1}])
        self.assertEqual(
            self.db.get_table("profiles"),
            [{"id": 20, "user_id": 1, "label": "ada profile"}],
        )

    def test_human_edit_to_cascaded_child_preserved(self):
        self._seed_cascade()
        with self.guard.transaction() as tx:
            tx.call("db_delete_rows", table="users", where_key="id", where_value=1)
        cur = self.conn.cursor()
        cur.execute("UPDATE profiles SET label = 'human edit' WHERE id = 20")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Human edit kept, foreign key not forced back over it;
        # untouched cascaded rows still restored.
        self.assertEqual(
            self.db.get_table("profiles"),
            [{"id": 20, "user_id": None, "label": "human edit"}],
        )
        self.assertEqual(self.db.get_table("orders"), [{"id": 10, "user_id": 1}])

    def test_no_pk_cascade_restore_row_order_is_not_data(self):
        # A table without a primary key has no row order to restore:
        # Postgres rows are an unordered multiset, and a cascade
        # restore reinserts the child rows at the physical end.
        # Hashing physical order reported that exact restore as a
        # mismatch with no conflicts. Duplicates still count.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE tags (user_id BIGINT REFERENCES users(id) "
            "ON DELETE CASCADE, label TEXT)"
        )
        cur.execute("INSERT INTO tags VALUES (2, 'b')")
        cur.execute("INSERT INTO tags VALUES (1, 'a')")
        cur.execute("INSERT INTO tags VALUES (3, 'c')")
        cur.execute("INSERT INTO tags VALUES (1, 'a')")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="users", where_key="id", where_value=1
            )
            self.assertEqual(
                sorted(r["label"] for r in self.db.get_table("tags")),
                ["b", "c"],
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertTrue(report.clean)
        self.assertEqual(
            sorted(r["label"] for r in self.db.get_table("tags")),
            ["a", "a", "b", "c"],
        )
        # Same set of rows, one fewer duplicate: the hash must move.
        before = self.db.canonical()
        cur.execute("DELETE FROM tags WHERE user_id = 1")
        cur.execute("INSERT INTO tags VALUES (1, 'a')")
        self.conn.commit()
        self.assertNotEqual(self.db.canonical(), before)

    def _seed_dependents(self):
        cur = self.conn.cursor()
        cur.execute("CREATE UNIQUE INDEX notes_body_uq ON notes(body)")
        cur.execute("CREATE TABLE audit (id BIGINT PRIMARY KEY, note_id BIGINT)")
        cur.execute(
            "CREATE TRIGGER notes_audit AFTER INSERT ON notes "
            "BEGIN INSERT INTO audit VALUES (NEW.id, NEW.id); END"
        )
        self.conn.commit()

    def _dependents(self, table):
        cur = self.conn._sqlite.cursor()
        cur.execute(
            "SELECT type, name FROM sqlite_master WHERE tbl_name = ? "
            "AND type IN ('index', 'trigger') AND sql IS NOT NULL "
            "ORDER BY type, name",
            (table,),
        )
        return cur.fetchall()

    def test_drop_rollback_restores_index_and_trigger(self):
        self._seed_dependents()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
            self.assertIsNone(self.db.get_table("notes"))
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertEqual(
            self._dependents("notes"),
            [("index", "notes_body_uq"), ("trigger", "notes_audit")],
        )
        # The trigger was recreated after the rows, so the restore
        # itself did not fire it; enforcement is back on afterwards.
        self.assertEqual(self.db.get_table("audit"), [])
        with self.assertRaises(Exception):
            self.db.insert_row("notes", {"id": 2, "body": "keep me"})

    def test_human_dropped_index_is_hash_mismatch_not_reversed(self):
        self._seed_dependents()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        cur = self.conn.cursor()
        cur.execute("DROP INDEX notes_body_uq")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's index drop is not reversed.
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertEqual(self._dependents("notes"), [("trigger", "notes_audit")])

    def _seed_security(self):
        cur = self.conn.cursor()
        cur.execute("ALTER TABLE notes ENABLE ROW LEVEL SECURITY")
        cur.execute("ALTER TABLE notes FORCE ROW LEVEL SECURITY")
        cur.execute(
            "CREATE POLICY notes_read ON notes FOR SELECT "
            "TO app_reader USING (body <> 'secret')"
        )
        cur.execute(
            "CREATE POLICY notes_write ON notes AS RESTRICTIVE "
            "FOR INSERT TO app_writer, public WITH CHECK (body <> '')"
        )
        cur.execute(
            "GRANT SELECT, INSERT ON TABLE notes TO app_reader "
            "WITH GRANT OPTION"
        )
        cur.execute("GRANT UPDATE ON TABLE notes TO app_writer")
        cur.execute("GRANT SELECT (body) ON TABLE notes TO public")
        self.conn.commit()
        return _security_state(self.conn, "notes")

    def test_drop_rollback_restores_row_security_and_grants(self):
        before = {
            k: (list(v) if isinstance(v, list) else v)
            for k, v in self._seed_security().items()
        }
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
            self.assertIsNone(self.db.get_table("notes"))
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertEqual(_security_state(self.conn, "notes"), before)

    def test_multi_grantor_grants_capture_effective_privilege(self):
        # The same privilege from two grantors (owner with grant
        # option, delegate without) is two ACL entries but one
        # effective privilege. The grantor is not preserved, so
        # capture must collapse them: spelling every row gave
        # "GRANT SELECT, SELECT ..." and an exact drop-undo
        # reported a hash mismatch.
        state = self._seed_security()
        state["grants"] += [
            (None, "app_reader", "SELECT", False),
            (None, "app_writer", "UPDATE", False),
        ]
        state["grants"].sort(
            key=lambda g: (g[0] or "", g[1] or "", g[2], g[3])
        )
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        grants = _security_state(self.conn, "notes")["grants"]
        self.assertIn((None, "app_reader", "SELECT", True), grants)
        self.assertEqual(
            grants.count((None, "app_writer", "UPDATE", False)), 1
        )

    def test_human_security_change_is_hash_mismatch_not_reversed(self):
        self._seed_security()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        cur = self.conn.cursor()
        cur.execute("DROP POLICY notes_read ON notes")
        cur.execute("REVOKE UPDATE ON TABLE notes FROM app_writer")
        cur.execute("ALTER TABLE notes DISABLE ROW LEVEL SECURITY")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's security changes stand.
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        state = _security_state(self.conn, "notes")
        self.assertFalse(state["enabled"])
        self.assertEqual([p[0] for p in state["policies"]], ["notes_write"])
        self.assertNotIn((None, "app_writer", "UPDATE", False), state["grants"])

    def _seed_rules(self):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE RULE notes_no_delete AS ON DELETE TO notes "
            "DO INSTEAD NOTHING"
        )
        cur.execute(
            "CREATE RULE notes_archive AS ON UPDATE TO notes "
            "DO ALSO INSERT INTO notes VALUES (OLD.id, OLD.body)"
        )
        self.conn.commit()
        return list(self.conn._rules["notes"])

    def test_drop_rollback_restores_table_rules(self):
        # A DO INSTEAD rule is write semantics: losing it on
        # drop-undo silently changes what later writes do while
        # rollback claimed hash-identical.
        before = self._seed_rules()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
            self.assertIsNone(self.db.get_table("notes"))
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertEqual(self.conn._rules["notes"], before)

    def test_human_rule_drop_is_hash_mismatch_not_reversed(self):
        self._seed_rules()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        cur = self.conn.cursor()
        cur.execute("DROP RULE notes_no_delete ON notes")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's rule drop stands.
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertEqual(
            [name for name, *_ in self.conn._rules["notes"]],
            ["notes_archive"],
        )

    def test_drop_rollback_restores_trigger_and_rule_firing_state(self):
        # pg_get_triggerdef / pg_get_ruledef carry no firing state:
        # a disabled trigger and a replica-only rule came back
        # origin-enabled on drop-undo while rollback claimed
        # hash-identical, so writes the trigger was disabled for
        # started firing it again.
        self._seed_dependents()
        cur = self.conn.cursor()
        cur.execute("ALTER TABLE notes DISABLE TRIGGER notes_audit")
        cur.execute(
            "CREATE RULE notes_no_delete AS ON DELETE TO notes "
            "DO INSTEAD NOTHING"
        )
        cur.execute(
            "ALTER TABLE notes ENABLE REPLICA RULE notes_no_delete"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
            self.assertIsNone(self.db.get_table("notes"))
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertEqual(
            self.conn._trigger_enabled["notes"], {"notes_audit": "D"}
        )
        self.assertEqual(
            [(name, enabled) for name, _def, enabled in self.conn._rules["notes"]],
            [("notes_no_delete", "R")],
        )

    def test_human_trigger_disable_is_hash_mismatch_not_reversed(self):
        self._seed_dependents()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        cur = self.conn.cursor()
        cur.execute("ALTER TABLE notes DISABLE TRIGGER notes_audit")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's disable stands.
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertEqual(
            self.conn._trigger_enabled["notes"], {"notes_audit": "D"}
        )

    def _seed_statistics(self):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE STATISTICS notes_stats (dependencies, ndistinct) "
            "ON id, body FROM notes"
        )
        cur.execute("ALTER STATISTICS notes_stats SET STATISTICS 500")
        cur.execute(
            "COMMENT ON STATISTICS notes_stats IS 'planner tuning'"
        )
        self.conn.commit()
        return [dict(s) for s in self.conn._statistics["notes"]]

    def test_drop_rollback_restores_extended_statistics(self):
        # Extended statistics die with the table: losing one on
        # drop-undo silently degrades later plans while rollback
        # claimed hash-identical.
        before = self._seed_statistics()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
            self.assertIsNone(self.db.get_table("notes"))
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertEqual(self.conn._statistics["notes"], before)

    def test_human_statistics_drop_is_hash_mismatch_not_reversed(self):
        self._seed_statistics()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        cur = self.conn.cursor()
        cur.execute("DROP STATISTICS notes_stats")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's statistics drop stands.
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertEqual(self.conn._statistics["notes"], [])

    def test_schema_grant_and_default_privileges_are_hashed(self):
        # A GRANT ON SCHEMA and ALTER DEFAULT PRIVILEGES touch no
        # existing table, so canonical() over tables alone called
        # the database identical with access handed out to the
        # whole schema and to every future table in it.
        self.conn._schema_state["grants"] = [
            ("grant", None, None, "reader", "USAGE", True),
        ]
        granted = self.db.canonical()
        # The same privilege from a second grantor is the same
        # effective state, as with table grants.
        self.conn._schema_state["grants"].append(
            ("grant", None, None, "reader", "USAGE", False)
        )
        self.assertEqual(self.db.canonical(), granted)
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        self.conn._schema_state["grants"].append(
            (
                "default-schema",
                "postgres",
                "r",
                "reader",
                "SELECT",
                False,
            )
        )
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's default privilege stands,
        # reported rather than silently reversed.
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertIn(
            ("default-schema", "postgres", "r", "reader", "SELECT", False),
            self.conn._schema_state["grants"],
        )

    def test_database_grant_and_settings_are_hashed(self):
        # A GRANT ON DATABASE and ALTER DATABASE ... SET touch
        # no table or schema, so canonical() over those alone
        # called the database identical with access handed out
        # to the whole database and every future session in it
        # retuned.
        self.conn._database_state["grants"] = [
            ("reader", "CONNECT", True),
        ]
        granted = self.db.canonical()
        # The same privilege from a second grantor is the same
        # effective state, as with schema grants.
        self.conn._database_state["grants"].append(
            ("reader", "CONNECT", False)
        )
        self.assertEqual(self.db.canonical(), granted)
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        self.conn._database_state["settings"].append(
            (None, "search_path=public, pg_catalog")
        )
        self.conn._database_state["connlimit"] = 5
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's database setting and
        # connection limit stand, reported rather than silently
        # reversed.
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        self.assertIn(
            (None, "search_path=public, pg_catalog"),
            self.conn._database_state["settings"],
        )
        self.assertEqual(self.conn._database_state["connlimit"], 5)

    def test_view_and_routine_state_are_hashed(self):
        # Views and routines are not base tables, so canonical()
        # over tables alone called the database identical after a
        # view query swap or a SECURITY DEFINER function replace.
        self.conn._schema_objects["views"] = [
            (
                "note_view",
                "v",
                "postgres",
                None,
                " SELECT id FROM notes;",
                None,
                None,
                ["id"],
            ),
        ]
        self.conn._schema_objects["routines"] = [
            (
                "note_count",
                "",
                "f",
                "postgres",
                None,
                "sql",
                "bigint",
                "v",
                False,
                False,
                False,
                "s",
                False,
                100.0,
                0.0,
                None,
                "SELECT count(*) FROM notes",
                None,
                "-",
            ),
        ]
        self.conn._schema_objects["grants"] = [
            ("view", "note_view", None, "reader", "SELECT", True),
        ]
        granted = self.db.canonical()
        # The same privilege from a second grantor is the same
        # effective state, as with table grants.
        self.conn._schema_objects["grants"].append(
            ("view", "note_view", None, "reader", "SELECT", False)
        )
        self.assertEqual(self.db.canonical(), granted)
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        # A human replaces the view query mid-transaction.
        view = list(self.conn._schema_objects["views"][0])
        view[4] = " SELECT id, body FROM notes;"
        view[7] = ["id", "body"]
        self.conn._schema_objects["views"][0] = tuple(view)
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's view replace stands,
        # reported rather than silently reversed.
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(
            self.conn._schema_objects["views"][0][4],
            " SELECT id, body FROM notes;",
        )

    def test_sequence_type_and_collation_state_are_hashed(self):
        # A standalone sequence, an enum, and a collation are
        # not tied to any table column, so canonical() over
        # tables alone called the database identical after any
        # of them was created, altered, granted on, or dropped.
        self.conn._schema_objects["sequences"] = [
            (
                "order_ids",
                "postgres",
                None,
                "bigint",
                100,
                5,
                9223372036854775807,
                1,
                1,
                False,
            ),
        ]
        self.conn._schema_objects["types"] = [
            (
                "mood",
                "e",
                "postgres",
                None,
                "-",
                -1,
                0,
                False,
                None,
                None,
                4,
                True,
                "i",
                "p",
                "U",
                False,
                "enum_in",
                "enum_out",
                "enum_recv",
                "enum_send",
                "-",
                "-",
                "-",
                "-",
                "-",
                None,
                None,
                "-",
                "-",
                ["sad", "ok", "happy"],
                None,
                None,
            ),
        ]
        self.conn._schema_objects["collations"] = [
            (
                "ci",
                "postgres",
                None,
                "c",
                True,
                -1,
                "C",
                "C",
                None,
                None,
            ),
        ]
        self.conn._schema_objects["grants"] = [
            ("sequence", "order_ids", None, "reader", "USAGE", True),
            ("type", "mood", None, "reader", "USAGE", False),
        ]
        granted = self.db.canonical()
        # The same privilege from a second grantor is the same
        # effective state, as with table grants.
        self.conn._schema_objects["grants"].append(
            ("sequence", "order_ids", None, "reader", "USAGE", False)
        )
        self.assertEqual(self.db.canonical(), granted)
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        # A human adds an enum value mid-transaction.
        mood = list(self.conn._schema_objects["types"][0])
        mood[29] = ["sad", "ok", "happy", "ecstatic"]
        self.conn._schema_objects["types"][0] = tuple(mood)
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's enum value stands,
        # reported rather than silently reversed.
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(
            self.conn._schema_objects["types"][0][29],
            ["sad", "ok", "happy", "ecstatic"],
        )

    def test_extension_and_event_trigger_state_are_hashed(self):
        # Extension-member objects are excluded from the schema
        # hash and an event trigger's function hashes as a
        # routine, so canonical() over those alone called the
        # database identical after CREATE EXTENSION installed a
        # whole function family or an event trigger was bound
        # to every DDL command, disabled, or dropped.
        self.conn._database_objects["extensions"].append(
            (
                "pgcrypto",
                "1.3",
                True,
                "public",
                "postgres",
                None,
                None,
                None,
            )
        )
        self.conn._database_objects["event_triggers"] = [
            (
                "ddl_watch_trg",
                "ddl_command_end",
                "postgres",
                None,
                "public",
                "ddl_watch",
                "",
                "O",
                ["CREATE TABLE"],
            ),
        ]
        installed = self.db.canonical()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        # A human disables the event trigger mid-transaction.
        trigger = list(self.conn._database_objects["event_triggers"][0])
        trigger[7] = "D"
        self.conn._database_objects["event_triggers"][0] = tuple(trigger)
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's disabled trigger stands,
        # reported rather than silently reversed.
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(
            self.conn._database_objects["event_triggers"][0][7], "D"
        )
        # Dropping the extension is a different hash again.
        self.conn._database_objects["extensions"] = [
            row
            for row in self.conn._database_objects["extensions"]
            if row[0] != "pgcrypto"
        ]
        self.assertNotEqual(self.db.canonical(), installed)

    def test_foreign_and_replication_state_are_hashed(self):
        # Only a publication's table membership was captured, so
        # repointing a foreign server, handing a user mapping a
        # new remote identity, granting USAGE on the server,
        # narrowing an empty publication's publish set, and
        # repointing a subscription all left canonical()
        # byte-identical.
        objects = self.conn._database_objects
        objects["foreign_data_wrappers"] = [
            (
                "dummy_fdw",
                "postgres",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ),
        ]
        objects["foreign_servers"] = [
            (
                "remote1",
                "dummy_fdw",
                None,
                None,
                "postgres",
                "digest-host-a",
                None,
            ),
        ]
        objects["user_mappings"] = [
            ("remote1", "postgres", "digest-user-a"),
        ]
        objects["publications"] = [
            (
                "empty_pub",
                "postgres",
                False,
                False,
                True,
                True,
                True,
                True,
                False,
                None,
                None,
            ),
        ]
        objects["subscriptions"] = [
            (
                "sub1",
                "postgres",
                False,
                ["empty_pub"],
                None,
                "off",
                False,
                "off",
                "d",
                False,
                True,
                False,
                "any",
                None,
                None,
                "digest-conn-a",
                None,
            ),
        ]
        # Two grantors for one privilege collapse to the
        # effective grant, grantable if either made it so.
        objects["grants"] = [
            (
                "foreign_server",
                "remote1",
                "srv_reader",
                "USAGE",
                False,
            ),
            (
                "foreign_server",
                "remote1",
                "srv_reader",
                "USAGE",
                True,
            ),
        ]
        state = self.db._database_objects()
        self.assertEqual(
            state["grants"],
            [["foreign_server", "remote1", "srv_reader", "USAGE", True]],
        )
        installed = self.db.canonical()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        # A human repoints the server mid-transaction.
        server = list(objects["foreign_servers"][0])
        server[5] = "digest-host-b"
        objects["foreign_servers"][0] = tuple(server)
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's server stands, reported
        # rather than silently reversed.
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(objects["foreign_servers"][0][5], "digest-host-b")
        # Narrowing the publish set and repointing the
        # subscription are different hashes again.
        narrowed = self.db.canonical()
        publication = list(objects["publications"][0])
        publication[6] = False
        objects["publications"][0] = tuple(publication)
        self.assertNotEqual(self.db.canonical(), narrowed)
        repointed = self.db.canonical()
        subscription = list(objects["subscriptions"][0])
        subscription[15] = "digest-conn-b"
        objects["subscriptions"][0] = tuple(subscription)
        self.assertNotEqual(self.db.canonical(), repointed)
        self.assertNotEqual(self.db.canonical(), installed)

    def test_operator_search_and_conversion_state_are_hashed(self):
        # Operators, operator families/classes and their
        # members, text search objects, and conversions define
        # how values compare, search, and convert, and casts,
        # transforms, languages, and access methods have no
        # namespace at all: creating or redefining any of them
        # touched no table and left canonical() byte-identical.
        schema = self.conn._schema_objects
        schema["operators"] = [
            (
                "===",
                "integer",
                "integer",
                "boolean",
                "postgres",
                None,
                "public",
                "eq1",
                "integer, integer",
                "===",
                "integer",
                "integer",
                None,
                None,
                None,
                False,
                False,
                "-",
                "-",
            ),
        ]
        schema["operator_families"] = [
            (
                "myfam",
                "btree",
                "postgres",
                None,
                ["3 integer integer public.===(integer,integer) s -"],
                ["1 integer integer public.cmp1(integer, integer)"],
            ),
        ]
        schema["operator_classes"] = [
            (
                "myops",
                "hash",
                "integer",
                None,
                False,
                "postgres",
                None,
                "public",
                "myops",
            ),
        ]
        schema["text_search_dictionaries"] = [
            (
                "mydict",
                "pg_catalog",
                "simple",
                "stopwords = 'english'",
                "postgres",
                None,
            ),
        ]
        schema["text_search_configurations"] = [
            (
                "mycfg",
                "pg_catalog",
                "default",
                "postgres",
                None,
                ["asciiword 1 public.mydict"],
            ),
        ]
        schema["conversions"] = [
            (
                "myconv",
                "postgres",
                "UTF8",
                "LATIN1",
                "pg_catalog",
                "utf8_to_iso8859_1",
                "integer, integer, cstring, internal, "
                "integer, boolean",
                False,
                None,
            ),
        ]
        objects = self.conn._database_objects
        objects["casts"] = [
            ("d1", "text", None, None, None, "i", "i", None),
        ]
        objects["transforms"] = [
            (
                "integer",
                "mylang",
                "public",
                "tr_from",
                "internal",
                "public",
                "tr_to",
                "integer",
                None,
            ),
        ]
        objects["languages"] = [
            (
                "mylang",
                "postgres",
                True,
                "pg_catalog",
                "plpgsql_call_handler",
                "",
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            ),
        ]
        objects["access_methods"] = [
            ("myam", "i", "pg_catalog", "bthandler", "internal", None),
        ]
        # Two grantors for one language privilege collapse to
        # the effective grant, as wrapper/server grants do.
        objects["grants"] = [
            ("language", "mylang", "lang_reader", "USAGE", False),
            ("language", "mylang", "lang_reader", "USAGE", True),
        ]
        state = self.db._database_objects()
        self.assertEqual(
            state["grants"],
            [["language", "mylang", "lang_reader", "USAGE", True]],
        )
        installed = self.db.canonical()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        # A human redefines the operator's function
        # mid-transaction.
        operator = list(schema["operators"][0])
        operator[7] = "eq2"
        schema["operators"][0] = tuple(operator)
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's operator stands,
        # reported rather than silently reversed.
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(schema["operators"][0][7], "eq2")
        # Narrowing the configuration's mapping and flipping
        # the cast to explicit-only are different hashes again.
        remapped = self.db.canonical()
        config = list(schema["text_search_configurations"][0])
        config[5] = ["asciiword 1 pg_catalog.simple"]
        schema["text_search_configurations"][0] = tuple(config)
        self.assertNotEqual(self.db.canonical(), remapped)
        recast = self.db.canonical()
        cast = list(objects["casts"][0])
        cast[5] = "e"
        objects["casts"][0] = tuple(cast)
        self.assertNotEqual(self.db.canonical(), recast)
        self.assertNotEqual(self.db.canonical(), installed)

    def test_large_object_state_is_hashed(self):
        # Large objects hold data in no schema at all:
        # creating one, rewriting its bytes, commenting on it,
        # granting SELECT on it, or unlinking it touched no
        # table and left canonical() byte-identical, so a
        # rollback could report hash-identical with the
        # payload tampered or gone.
        objects = self.conn._database_objects
        objects["large_objects"] = [
            (16384, "postgres", None, "5ebe2294", 6),
        ]
        # Two grantors for one large-object privilege
        # collapse to the effective grant, as language
        # grants do.
        objects["grants"] = [
            ("large_object", "16384", "lo_reader", "SELECT", False),
            ("large_object", "16384", "lo_reader", "SELECT", True),
        ]
        state = self.db._database_objects()
        self.assertEqual(
            state["large_objects"],
            [[16384, "postgres", None, "5ebe2294", 6]],
        )
        self.assertEqual(
            state["grants"],
            [["large_object", "16384", "lo_reader", "SELECT", True]],
        )
        installed = self.db.canonical()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "agent note"}
            )
        # A human rewrites the payload mid-transaction.
        objects["large_objects"] = [
            (16384, "postgres", None, "9f86d081", 6),
        ]
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's payload stands,
        # reported rather than silently reversed.
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(objects["large_objects"][0][3], "9f86d081")
        # An unreadable object (digest masked to NULL) and a
        # same-bytes replacement under a fresh oid are
        # different hashes again.
        masked = self.db.canonical()
        objects["large_objects"] = [
            (16384, "postgres", None, None, None),
        ]
        self.assertNotEqual(self.db.canonical(), masked)
        replaced = self.db.canonical()
        objects["large_objects"] = [
            (16385, "postgres", None, None, None),
        ]
        self.assertNotEqual(self.db.canonical(), replaced)
        self.assertNotEqual(self.db.canonical(), installed)

    def _seed_serial(self, last_value=3):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE scratch (id INTEGER PRIMARY KEY "
            "DEFAULT (nextval('scratch_id_seq')), body TEXT)"
        )
        for i in (1, 2, 3):
            cur.execute(f"INSERT INTO scratch VALUES ({i}, 'row {i}')")
        self.conn.commit()
        state = _sequence_state(self.conn, "scratch_id_seq")
        state.update(
            table="scratch",
            column="id",
            last_value=last_value,
            is_called=True,
        )
        return state

    def test_drop_rollback_recreates_owned_sequence(self):
        self._seed_serial()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
            self.assertNotIn("scratch_id_seq", self.conn._sequences)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            [r["id"] for r in self.db.get_table("scratch")], [1, 2, 3]
        )
        state = self.conn._sequences["scratch_id_seq"]
        # Recreated, relinked to the column, and positioned past the
        # restored rows so the next default insert cannot collide.
        self.assertEqual((state["table"], state["column"]), ("scratch", "id"))
        self.assertEqual((state["last_value"], state["is_called"]), (3, True))

    def test_drop_rollback_restores_sequence_grants_and_comment(self):
        # An owned sequence dies with its table, ACL and comment
        # included: recreated plain, the app role that held USAGE
        # could no longer draw ids while rollback claimed
        # hash-identical.
        self._seed_serial()
        cur = self.conn.cursor()
        cur.execute(
            "GRANT USAGE, SELECT ON SEQUENCE scratch_id_seq "
            "TO app_writer WITH GRANT OPTION"
        )
        cur.execute("GRANT USAGE ON SEQUENCE scratch_id_seq TO PUBLIC")
        cur.execute(
            "COMMENT ON SEQUENCE scratch_id_seq IS 'scratch ids'"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
            self.assertNotIn("scratch_id_seq", self.conn._sequences)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        state = self.conn._sequences["scratch_id_seq"]
        self.assertEqual(
            state["grants"],
            [
                (None, "USAGE", False),
                ("app_writer", "SELECT", True),
                ("app_writer", "USAGE", True),
            ],
        )
        self.assertEqual(state["comment"], "scratch ids")

    def test_human_sequence_grant_change_is_hash_mismatch(self):
        self._seed_serial()
        cur = self.conn.cursor()
        cur.execute(
            "GRANT USAGE ON SEQUENCE scratch_id_seq TO app_writer"
        )
        self.conn.commit()
        before = self.db.canonical()
        cur.execute(
            "REVOKE USAGE ON SEQUENCE scratch_id_seq FROM app_writer"
        )
        cur.execute(
            "COMMENT ON SEQUENCE scratch_id_seq IS 'human note'"
        )
        self.conn.commit()
        self.assertNotEqual(self.db.canonical(), before)

    def test_drop_rollback_restores_sequence_owner(self):
        # Only a shared sequence can carry an owner apart from
        # the table owner (a linked sequence's owner follows the
        # table; Postgres refuses to change it). A shared
        # sequence rollback recreates came back adapter-owned
        # while rollback claimed hash-identical.
        self._seed_shared_sequence(last_value=3)
        cur = self.conn.cursor()
        cur.execute("ALTER SEQUENCE shared_seq OWNER TO seq_owner")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
            # Not owned: survives the drop, then nothing stops
            # dropping it too.
            del self.conn._sequences["shared_seq"]
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.conn._sequences["shared_seq"]["owner"], "seq_owner"
        )

    def test_human_sequence_owner_change_is_hash_mismatch(self):
        self._seed_shared_sequence(last_value=3)
        before = self.db.canonical()
        cur = self.conn.cursor()
        cur.execute("ALTER SEQUENCE shared_seq OWNER TO seq_owner")
        self.conn.commit()
        self.assertNotEqual(self.db.canonical(), before)

    def _seed_identity(self):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE audit (id BIGINT GENERATED BY DEFAULT "
            "AS IDENTITY (START WITH 100 INCREMENT BY 10 "
            "MINVALUE 100 MAXVALUE 100000 CACHE 5 CYCLE) "
            "PRIMARY KEY, note TEXT)"
        )
        cur.execute("INSERT INTO audit VALUES (100, 'x')")
        cur.execute("INSERT INTO audit VALUES (110, 'y')")
        self.conn.commit()
        # Renamed after creation, as a human would: the captured
        # name is not the auto-derived one a recreate produces.
        state = self.conn._sequences.pop("audit_id_seq")
        state.update(last_value=110, is_called=True)
        self.conn._sequences["audit_ids"] = state
        return state

    def test_drop_rollback_restores_identity_sequence_options(self):
        # The identity column recreates its own sequence, but
        # plain: tuned options and a renamed sequence came back
        # default while canonical() hashed the captured
        # definition, so rollback reported a mismatch instead of
        # restoring, and the next insert stepped by 1 from 1.
        self._seed_identity()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="audit")
            self.assertNotIn("audit_ids", self.conn._sequences)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            [r["id"] for r in self.db.get_table("audit")], [100, 110]
        )
        self.assertNotIn("audit_id_seq", self.conn._sequences)
        state = self.conn._sequences["audit_ids"]
        self.assertEqual(state["deptype"], "i")
        self.assertEqual(
            (
                state["start"],
                state["increment"],
                state["min"],
                state["max"],
                state["cache"],
                state["cycle"],
            ),
            (100, 10, 100, 100000, 5, True),
        )
        self.assertEqual((state["last_value"], state["is_called"]), (110, True))

    def test_human_identity_sequence_change_is_hash_mismatch(self):
        state = self._seed_identity()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="audit", row={"id": 120, "note": "agent"}
            )
        state["increment"] = 25
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        # Agent row undone; the human's retune stands.
        self.assertEqual(
            [r["id"] for r in self.db.get_table("audit")], [100, 110]
        )
        self.assertEqual(state["increment"], 25)

    def test_delete_rollback_advances_sequence_past_restored_id(self):
        # Sequence behind the data (explicit-id inserts): restoring
        # the deleted row must not leave the next default insert
        # colliding with it.
        state = self._seed_serial(last_value=1)
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="scratch", where_key="id", where_value=3
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(state["last_value"], 3)

    def _seed_shared_sequence(self, last_value=1):
        # A sequence the column defaults from but does not own
        # (deptype 'n'): shared sequences, hand-rolled serials.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE scratch (id INTEGER PRIMARY KEY "
            "DEFAULT (nextval('shared_seq')), body TEXT)"
        )
        for i in (1, 2, 3):
            cur.execute(f"INSERT INTO scratch VALUES ({i}, 'row {i}')")
        self.conn.commit()
        state = _sequence_state(self.conn, "shared_seq")
        state.update(
            table="scratch",
            column="id",
            deptype="n",
            last_value=last_value,
            is_called=True,
        )
        return state

    def test_delete_rollback_advances_non_owned_sequence(self):
        # Same collision as the owned case: the restored explicit id
        # must not be handed out again by the shared sequence.
        state = self._seed_shared_sequence(last_value=1)
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="scratch", where_key="id", where_value=3
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(state["last_value"], 3)

    def test_drop_rollback_keeps_non_owned_sequence_unowned(self):
        self._seed_shared_sequence(last_value=3)
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
            # Not owned: the sequence survives the table drop.
            self.assertIn("shared_seq", self.conn._sequences)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        state = self.conn._sequences["shared_seq"]
        # Rollback must not claim ownership of a shared sequence:
        # a later DROP TABLE would then destroy it for everyone.
        self.assertEqual(state["deptype"], "n")
        self.assertEqual((state["last_value"], state["is_called"]), (3, True))

    def test_drop_rollback_recreates_dropped_non_owned_sequence(self):
        self._seed_shared_sequence(last_value=3)
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
            # Once the table is gone nothing stops DROP SEQUENCE;
            # recreating the table then hits a missing default.
            del self.conn._sequences["shared_seq"]
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            [r["id"] for r in self.db.get_table("scratch")], [1, 2, 3]
        )
        state = self.conn._sequences["shared_seq"]
        self.assertEqual(state["deptype"], "n")
        self.assertEqual((state["last_value"], state["is_called"]), (3, True))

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
        # A name matching no existing table is simply absent,
        # never SQL: the catalog lookup binds it as a parameter.
        # Creating a table under such a name, or naming a
        # where_key that is not a real column, is rejected.
        for bad in ('users"; DROP TABLE users; --', "users;delete", "1users", ""):
            self.assertIsNone(self.db.get_table(bad))
            self.assertEqual(self.db.drop_table(bad), 0)
            with self.assertRaises(ValueError):
                self.db.insert_row(bad, {"id": 9})
        with self.assertRaises(ValueError):
            self.db.insert_row("users", {'id" = 1; --': 9})
        with self.assertRaises(ValueError):
            self.db.delete_rows("users", 'id" = 1; --', 1)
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

    def test_reads_release_locks_mutation_reads_do_not_commit_early(self):
        # A snapshot read left in an open transaction holds ACCESS
        # SHARE locks that block another connection's DROP TABLE /
        # DROP SEQUENCE (the live sequence test hung on exactly
        # that). Reads outside a mutation commit; reads inside one
        # must not split the write, so an insert commits once.
        before = self.conn.commits
        self.db.get_table("users")
        self.assertGreater(self.conn.commits, before)
        before = self.conn.commits
        self.db.insert_row("users", {"id": 9, "name": "ok", "score": 1.0})
        self.assertEqual(self.conn.commits, before + 1)

    def test_drop_rollback_restores_generated_column(self):
        # A generated column used to come back plain (or vanish
        # from the captured schema): restored values stayed, the
        # derivation was gone, rollback claimed hash-identical.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE priced (id BIGINT PRIMARY KEY, qty BIGINT, "
            "total BIGINT GENERATED ALWAYS AS (qty * 2) STORED)"
        )
        cur.execute("INSERT INTO priced (id, qty) VALUES (1, 21)")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="priced")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("priced"),
            [{"id": 1, "qty": 21, "total": 42}],
        )
        # The derivation is back, not just the restored value.
        cur.execute("INSERT INTO priced (id, qty) VALUES (2, 5)")
        self.conn.commit()
        self.assertEqual(self.db.get_table("priced")[1]["total"], 10)

    def test_delete_rollback_restores_row_with_generated_column(self):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE priced (id BIGINT PRIMARY KEY, qty BIGINT, "
            "total BIGINT GENERATED ALWAYS AS (qty * 2) STORED)"
        )
        cur.execute("INSERT INTO priced (id, qty) VALUES (1, 21)")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows",
                table="priced",
                where_key="id",
                where_value=1,
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("priced"),
            [{"id": 1, "qty": 21, "total": 42}],
        )

    def test_drop_rollback_restores_array_and_user_type_columns(self):
        # information_schema reports an array column as ARRAY and
        # an enum/domain column as USER-DEFINED, neither of which
        # is DDL: drop-undo used to emit CREATE TABLE ... (tags
        # ARRAY, mood USER-DEFINED) and fail outright on real
        # Postgres. The exact type is captured via format_type.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE items (id BIGINT PRIMARY KEY, "
            "tags TEXT[], mood mood, amount positive_int)"
        )
        cur.execute("INSERT INTO items VALUES (1, '{a,b}', 'happy', 3)")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="items")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("items"),
            [{"id": 1, "tags": "{a,b}", "mood": "happy", "amount": 3}],
        )
        # The declared types themselves came back, not ARRAY /
        # USER-DEFINED placeholders.
        decls = {
            r[1]: r[2]
            for r in cur.execute('PRAGMA table_info("items")').fetchall()
        }
        self.assertEqual(decls["tags"], "TEXT[]")
        self.assertEqual(decls["mood"], "mood")
        self.assertEqual(decls["amount"], "positive_int")

    def test_human_type_change_is_hash_mismatch(self):
        # The exact type joins the captured schema, so a human
        # retyping a column concurrently surfaces instead of
        # being silently reversed by rollback.
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="notes", row={"id": 2, "body": "tmp"})
        cur = self.conn.cursor()
        cur.execute("CREATE TABLE notes_new (id BIGINT PRIMARY KEY, body mood)")
        cur.execute("INSERT INTO notes_new SELECT * FROM notes")
        cur.execute("DROP TABLE notes")
        cur.execute("ALTER TABLE notes_new RENAME TO notes")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        decls = {
            r[1]: r[2]
            for r in cur.execute('PRAGMA table_info("notes")').fetchall()
        }
        self.assertEqual(decls["body"], "mood")

    def test_drop_rollback_restores_table_owner(self):
        # A recreated table used to come back owned by the adapter
        # connection's role, so owner-implicit privileges silently
        # moved to whoever ran txguard. The owner is captured with
        # the schema and handed back after the dependents.
        cur = self.conn.cursor()
        cur.execute("ALTER TABLE notes OWNER TO app_owner")
        cur.execute("GRANT SELECT ON TABLE notes TO reader_role")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        state = _security_state(self.conn, "notes")
        self.assertEqual(state["owner"], "app_owner")
        self.assertIn((None, "reader_role", "SELECT", False), state["grants"])

    def test_owner_change_by_human_is_hash_mismatch(self):
        # The owner is part of the captured schema, so a concurrent
        # human owner change surfaces instead of being silently
        # reversed by rollback.
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="notes", row={"id": 2, "body": "tmp"})
        cur = self.conn.cursor()
        cur.execute("ALTER TABLE notes OWNER TO app_owner")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(_security_state(self.conn, "notes")["owner"], "app_owner")

    def test_drop_rollback_restores_table_and_column_comments(self):
        # Comments die with the table on DROP; the recreated table
        # used to come back undocumented while rollback claimed
        # hash-identical. They are captured with the schema and
        # replayed with the dependents, quotes and all.
        cur = self.conn.cursor()
        cur.execute(
            "COMMENT ON TABLE notes IS 'scratch notes, do not drop'"
        )
        cur.execute(
            "COMMENT ON COLUMN notes.body IS 'the note''s text'"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        state = _comment_state(self.conn, "notes")
        self.assertEqual(state["table"], "scratch notes, do not drop")
        self.assertEqual(state["columns"], {"body": "the note's text"})
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )

    def test_human_comment_change_is_hash_mismatch(self):
        # A comment is part of the captured schema, so a concurrent
        # human edit to one surfaces instead of being silently
        # reversed by rollback.
        cur = self.conn.cursor()
        cur.execute("COMMENT ON TABLE notes IS 'original'")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="notes", row={"id": 2, "body": "tmp"})
        cur.execute("COMMENT ON TABLE notes IS 'human rewrote this'")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(
            _comment_state(self.conn, "notes")["table"],
            "human rewrote this",
        )

    def _seed_dependent_comments(self):
        self._seed_dependents()
        self._seed_security()
        self._seed_rules()
        cur = self.conn.cursor()
        cur.execute(
            "ALTER TABLE notes ADD CONSTRAINT notes_body_check "
            "CHECK (body <> '')"
        )
        for statement in (
            "COMMENT ON INDEX notes_body_uq IS 'one note per body'",
            "COMMENT ON CONSTRAINT notes_body_check ON notes "
            "IS 'body is never empty'",
            "COMMENT ON TRIGGER notes_audit ON notes "
            "IS 'audits every insert'",
            "COMMENT ON RULE notes_no_delete ON notes "
            "IS 'notes are append-only'",
            "COMMENT ON POLICY notes_read ON notes "
            "IS 'readers never see secrets'",
        ):
            cur.execute(statement)
        self.conn.commit()
        return dict(_comment_state(self.conn, "notes")["dependents"])

    def test_drop_rollback_restores_dependent_comments(self):
        # Index / constraint / trigger / rule / policy comments
        # die with their objects on DROP; drop-undo recreated
        # every dependent undocumented while rollback claimed
        # hash-identical.
        before = self._seed_dependent_comments()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            _comment_state(self.conn, "notes")["dependents"], before
        )
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )

    def test_human_dependent_comment_change_is_hash_mismatch(self):
        # A dependent comment is part of the captured schema, so
        # a concurrent human edit surfaces instead of being
        # silently reversed by rollback.
        self._seed_dependent_comments()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "tmp"}
            )
        cur = self.conn.cursor()
        cur.execute(
            "COMMENT ON INDEX notes_body_uq IS 'human rewrote this'"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            _comment_state(self.conn, "notes")["dependents"][
                ("index", "notes_body_uq")
            ],
            "human rewrote this",
        )

    def test_drop_rollback_restores_column_settings(self):
        # Storage / compression / statistics tuning dies with the
        # table on DROP; the recreated column used to come back
        # with type defaults while rollback claimed hash-identical.
        cur = self.conn.cursor()
        cur.execute(
            "ALTER TABLE notes ALTER COLUMN body SET STORAGE EXTERNAL"
        )
        cur.execute(
            "ALTER TABLE notes ALTER COLUMN body SET COMPRESSION lz4"
        )
        cur.execute(
            "ALTER TABLE notes ALTER COLUMN body SET STATISTICS 500"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        state = _column_settings_state(self.conn, "notes", "body")
        self.assertEqual(
            state,
            {"storage": "e", "compression": "l", "statistics": 500},
        )
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )

    def test_human_column_setting_change_is_hash_mismatch(self):
        # A column setting is part of the captured schema, so a
        # concurrent human retune surfaces instead of being
        # silently reversed by rollback.
        cur = self.conn.cursor()
        cur.execute(
            "ALTER TABLE notes ALTER COLUMN body SET STATISTICS 500"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="notes", row={"id": 2, "body": "tmp"})
        cur.execute(
            "ALTER TABLE notes ALTER COLUMN body SET STATISTICS 100"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(
            _column_settings_state(self.conn, "notes", "body")[
                "statistics"
            ],
            100,
        )

    def test_drop_rollback_restores_table_settings(self):
        # Physical table settings die with the table on DROP; the
        # recreated table used to come back logged, on the default
        # tablespace and access method, with default storage
        # parameters, while rollback claimed hash-identical. An
        # unlogged table coming back logged (or the reverse) also
        # changes crash durability, not just tuning.
        cur = self.conn.cursor()
        cur.execute("ALTER TABLE notes SET UNLOGGED")
        cur.execute("ALTER TABLE notes SET TABLESPACE fast_ssd")
        cur.execute("ALTER TABLE notes SET ACCESS METHOD heap2")
        cur.execute(
            "ALTER TABLE notes SET (fillfactor=70, "
            "autovacuum_enabled=false)"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            _table_settings_state(self.conn, "notes"),
            {
                "persistence": "u",
                "tablespace": "fast_ssd",
                "access_method": "heap2",
                "reloptions": [
                    "autovacuum_enabled=false",
                    "fillfactor=70",
                ],
                "replica_identity": "d",
                "replica_index": None,
                "toast_reloptions": [],
                "toast_tablespace": "fast_ssd",
            },
        )
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )

    def test_drop_rollback_restores_toast_settings(self):
        # toast.* storage parameters live on the toast relation,
        # not in the table's reloptions, so capture missed them:
        # a drop-undo reset toast autovacuum tuning to defaults
        # while rollback claimed hash-identical, and a human
        # toast retune was invisible to canonical().
        cur = self.conn.cursor()
        cur.execute(
            "ALTER TABLE notes SET (fillfactor=70, "
            "toast.autovacuum_enabled=false, "
            "toast.autovacuum_vacuum_scale_factor=0.01)"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        state = _table_settings_state(self.conn, "notes")
        self.assertEqual(state["reloptions"], ["fillfactor=70"])
        self.assertEqual(
            state["toast_reloptions"],
            [
                "autovacuum_enabled=false",
                "autovacuum_vacuum_scale_factor=0.01",
            ],
        )
        # A concurrent human toast retune is a hash mismatch,
        # never silently reversed.
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "tmp"}
            )
        cur.execute(
            "ALTER TABLE notes SET (toast.autovacuum_enabled=true)"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertIn(
            "autovacuum_enabled=true",
            _table_settings_state(self.conn, "notes")[
                "toast_reloptions"
            ],
        )

    def test_drop_rollback_restores_index_options_tablespace(self):
        # pg_get_indexdef spells a plain index's storage
        # parameters but never its tablespace, so capture missed
        # the tablespace: a drop-undo recreated the index in the
        # default tablespace while rollback claimed
        # hash-identical, and a human move was invisible.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE INDEX notes_body_idx ON notes (body) "
            "WITH (fillfactor=70) TABLESPACE fast_ts"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.conn._index_options[("notes", "notes_body_idx")],
            (["fillfactor=70"], "fast_ts"),
        )
        # A concurrent human move is a hash mismatch, never
        # silently reversed.
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="notes", row={"id": 2, "body": "tmp"}
            )
        cur.execute(
            "ALTER INDEX notes_body_idx SET TABLESPACE slow_ts"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.conn._index_options[("notes", "notes_body_idx")][1],
            "slow_ts",
        )

    def test_human_table_setting_change_is_hash_mismatch(self):
        # A physical table setting is part of the captured schema,
        # so a concurrent human retune surfaces instead of being
        # silently reversed by rollback.
        cur = self.conn.cursor()
        cur.execute("ALTER TABLE notes SET (fillfactor=70)")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="notes", row={"id": 2, "body": "tmp"})
        cur.execute("ALTER TABLE notes SET (fillfactor=90)")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(
            _table_settings_state(self.conn, "notes")["reloptions"],
            ["fillfactor=90"],
        )

    def test_drop_rollback_restores_replica_identity_index(self):
        # Replica identity dies with the table on DROP; a USING
        # INDEX table recreated DEFAULT silently changes what
        # logical replication sends for updates and deletes, while
        # rollback claimed hash-identical. The identity replays
        # after the index itself is recreated.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE UNIQUE INDEX notes_body_key ON notes (body)"
        )
        cur.execute(
            "ALTER TABLE notes REPLICA IDENTITY "
            "USING INDEX notes_body_key"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        state = _table_settings_state(self.conn, "notes")
        self.assertEqual(state["replica_identity"], "i")
        self.assertEqual(state["replica_index"], "notes_body_key")
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )

    def test_human_replica_identity_change_is_hash_mismatch(self):
        # Replica identity is part of the captured schema, so a
        # concurrent human change surfaces instead of being
        # silently reversed by rollback.
        cur = self.conn.cursor()
        cur.execute("ALTER TABLE notes REPLICA IDENTITY FULL")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="notes", row={"id": 2, "body": "tmp"})
        cur.execute("ALTER TABLE notes REPLICA IDENTITY NOTHING")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )
        self.assertEqual(
            _table_settings_state(self.conn, "notes")["replica_identity"],
            "n",
        )

    def test_drop_rollback_restores_publication_membership(self):
        # Explicit publication membership dies with the table on
        # DROP; recreated without re-adding it, the table
        # silently stops replicating while rollback claimed
        # hash-identical. The row filter and column list ride
        # along, or re-adding would widen what replicates.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE PUBLICATION notes_pub FOR TABLE notes "
            "(id, body) WHERE (id > 0)"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.conn._publications["notes"],
            [
                {
                    "publication": "notes_pub",
                    "kind": "table",
                    "row_filter": "id > 0",
                    "columns": ["id", "body"],
                }
            ],
        )
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )

    def test_human_publication_change_is_hash_mismatch(self):
        # Membership is part of the captured schema, so a
        # concurrent human DROP TABLE on the publication
        # surfaces instead of being silently reversed.
        cur = self.conn.cursor()
        cur.execute("CREATE PUBLICATION notes_pub FOR TABLE notes")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="notes", row={"id": 2, "body": "tmp"})
        cur.execute(
            "ALTER PUBLICATION notes_pub DROP TABLE notes"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(self.conn._publications["notes"], [])
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )

    def test_implicit_publication_rejoins_and_drop_mismatches(self):
        # FOR ALL TABLES membership rejoins by itself when a
        # dropped table is recreated, so drop-undo stays
        # hash-identical with no replay; but the membership is
        # captured, so a human dropping the publication
        # concurrently is a mismatch, not invisible.
        cur = self.conn.cursor()
        cur.execute("CREATE PUBLICATION all_pub FOR ALL TABLES")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="notes", row={"id": 2, "body": "tmp"})
        cur.execute("DROP PUBLICATION all_pub")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)

    def test_drop_rollback_restores_sequence_publication(self):
        # An owned sequence explicitly added to a publication
        # dies with its table; recreated without re-adding it,
        # its values silently stop replicating while rollback
        # claimed hash-identical.
        self._seed_serial()
        cur = self.conn.cursor()
        cur.execute(
            "CREATE PUBLICATION seq_pub FOR SEQUENCE scratch_id_seq"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
            self.assertNotIn(
                "scratch_id_seq", self.conn._sequence_publications
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.conn._sequence_publications["scratch_id_seq"],
            [{"publication": "seq_pub", "kind": "sequence",
              "row_filter": None, "columns": None}],
        )

    def test_shared_sequence_publication_human_change_kept(self):
        # A shared sequence survives the table drop, so its
        # membership is the human's to change meanwhile: a
        # concurrent DROP SEQUENCE on the publication surfaces
        # as a mismatch instead of being silently reversed by
        # the drop-undo re-adding it.
        self._seed_shared_sequence(last_value=3)
        cur = self.conn.cursor()
        cur.execute(
            "CREATE PUBLICATION seq_pub FOR SEQUENCE shared_seq"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        cur.execute(
            "ALTER PUBLICATION seq_pub DROP SEQUENCE shared_seq"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.conn._sequence_publications["shared_seq"], []
        )
        self.assertEqual(
            [r["id"] for r in self.db.get_table("scratch")], [1, 2, 3]
        )

    def test_implicit_sequence_publication_rejoins(self):
        # FOR ALL SEQUENCES membership rejoins by itself when a
        # dropped owned sequence is recreated, so drop-undo
        # stays hash-identical with no replay; but it is
        # captured, so a human dropping the publication
        # concurrently is a mismatch, not invisible.
        self._seed_serial()
        cur = self.conn.cursor()
        cur.execute(
            "CREATE PUBLICATION all_seq_pub FOR ALL SEQUENCES"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="scratch",
                row={"id": 4, "body": "tmp"},
            )
        cur.execute("DROP PUBLICATION all_seq_pub")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)

    def _seed_foreign(self):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE FOREIGN TABLE ext ("
            "id BIGINT OPTIONS (column_name 'ext_id'), name TEXT) "
            "SERVER remote_srv "
            "OPTIONS (filename '/tmp/ext.csv', format 'csv')"
        )
        cur.execute("INSERT INTO ext VALUES (1, 'ada')")
        cur.execute("INSERT INTO ext VALUES (2, 'grace')")
        self.conn.commit()
        return cur

    def test_drop_rollback_recreates_foreign_table(self):
        # A foreign table used to be invisible to the adapter
        # (information_schema reports FOREIGN, not BASE TABLE),
        # so dropping one destroyed its definition while
        # rollback claimed hash-identical. Server, table
        # options, and column options are captured now; the
        # remote rows survive the definition drop and read
        # back the same after recreation.
        self._seed_foreign()
        self.assertIn("ext", self.db.table_names())
        before = self.db.canonical()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="ext")
        self.assertNotIn("ext", self.db.table_names())
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.canonical(), before)
        self.assertEqual(
            self.db.get_table("ext"),
            [
                {"id": 1, "name": "ada"},
                {"id": 2, "name": "grace"},
            ],
        )

    def test_human_foreign_option_change_is_hash_mismatch(self):
        # A human retargeting a surviving foreign table at a
        # different file changed no local rows; canonical()
        # must see it, and rollback must not silently reverse
        # it.
        cur = self._seed_foreign()
        before = self.db.canonical()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="users",
                row={"id": 4, "name": "tmp", "score": 0.0},
            )
        cur.execute(
            "ALTER FOREIGN TABLE ext "
            "OPTIONS (SET filename '/tmp/other.csv')"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertNotEqual(self.db.canonical(), before)
        self.assertIn(
            "filename=/tmp/other.csv",
            self.conn._foreign["ext"]["options"],
        )

    def test_foreign_row_delete_is_not_silently_claimed(self):
        # Rollback never writes foreign rows (they live on the
        # remote side), so a row deleted through the wrapper
        # stays deleted and reports as a hash mismatch instead
        # of a silent exact-restore claim.
        self._seed_foreign()
        before = self.db.canonical()
        rows = self.db.get_table("ext")
        self.db.delete_rows("ext", where_key="id", where_value=1)
        self.db.set_table("ext", rows)
        self.assertEqual(
            self.db.get_table("ext"), [{"id": 2, "name": "grace"}]
        )
        self.assertNotEqual(self.db.canonical(), before)

    def _seed_partition(self):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE events (id BIGINT PRIMARY KEY, body TEXT) "
            "PARTITION BY RANGE (id)"
        )
        cur.execute(
            "CREATE TABLE events_a (id BIGINT PRIMARY KEY, body TEXT)"
        )
        cur.execute(
            "ALTER TABLE events ATTACH PARTITION events_a "
            "FOR VALUES FROM (0) TO (10)"
        )
        cur.execute("INSERT INTO events_a VALUES (1, 'keep me')")
        self.conn.commit()
        return cur

    def test_drop_rollback_reattaches_partition(self):
        # A dropped partition recreated plain keeps its rows but
        # leaves its parent: parent queries stop seeing them and
        # inserts stop routing. The bound is captured and the
        # partition reattaches after its rows.
        self._seed_partition()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events_a")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            _inheritance_state(self.conn, "events_a")["parents"],
            [
                {
                    "schema": "public",
                    "name": "events",
                    "is_partition": True,
                    "bound": "FOR VALUES FROM (0) TO (10)",
                }
            ],
        )
        self.assertEqual(
            self.db.get_table("events_a"),
            [{"id": 1, "body": "keep me"}],
        )

    def test_drop_rollback_recreates_partitioned_table(self):
        # Dropping a partitioned table drops its partitions with
        # it. Rollback recreates the parent with its partition
        # key and reattaches the partitions before its rows, or
        # the rows have nowhere to route.
        cur = self._seed_partition()
        # The shim does not route parent rows into partitions, so
        # keep the row on the parent; the live test covers routing.
        cur.execute("DELETE FROM events_a")
        cur.execute("INSERT INTO events VALUES (2, 'parent row')")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            _inheritance_state(self.conn, "events")["partition_key"],
            "RANGE (id)",
        )
        self.assertEqual(
            _inheritance_state(self.conn, "events_a")["parents"][0][
                "name"
            ],
            "events",
        )
        self.assertEqual(
            self.db.get_table("events"),
            [{"id": 2, "body": "parent row"}],
        )

    def test_human_detach_partition_is_hash_mismatch(self):
        # Attachment is part of the captured schema, so a
        # concurrent human detach surfaces instead of being
        # silently reversed by rollback.
        cur = self._seed_partition()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="events_a",
                row={"id": 2, "body": "tmp"},
            )
        cur.execute("ALTER TABLE events DETACH PARTITION events_a")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            _inheritance_state(self.conn, "events_a")["parents"], []
        )
        self.assertEqual(
            self.db.get_table("events_a"),
            [{"id": 1, "body": "keep me"}],
        )

    def _seed_partitioned_index(self):
        cur = self._seed_partition()
        cur.execute("DELETE FROM events_a")
        cur.execute("INSERT INTO events VALUES (2, 'parent row')")
        # Creating the partitioned index clones it onto the
        # partition as events_a_body_idx, attached.
        cur.execute(
            "CREATE INDEX events_body_idx ON events (body)"
        )
        self.conn.commit()
        return cur

    def test_drop_rollback_reattaches_partition_index(self):
        # pg_get_indexdef spells a partitioned index ON ONLY and
        # attachment lives in pg_inherits, so drop-undo used to
        # recreate the parent index invalid and the partition
        # index standalone while claiming hash-identical.
        self._seed_partitioned_index()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.conn._index_attachments,
            {("events_a", "events_a_body_idx"): (
                "public",
                "events_body_idx",
            )},
        )

    def test_human_detach_partition_index_is_hash_mismatch(self):
        # Attachment is part of the captured schema, so a
        # concurrent human detach surfaces instead of being
        # silently reversed by rollback.
        cur = self._seed_partitioned_index()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="events",
                row={"id": 3, "body": "tmp"},
            )
        cur.execute(
            "ALTER INDEX events_body_idx "
            "DETACH PARTITION events_a_body_idx"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(self.conn._index_attachments, {})

    def test_drop_rollback_invalid_index_not_claimed_restored(self):
        # A failed CREATE UNIQUE INDEX CONCURRENTLY leaves an
        # invalid, not-ready index that enforces nothing, so
        # duplicate bodies coexist with it. Drop-undo used to
        # replay its definition, watch the unique build fail on
        # the restored duplicates (or, with no duplicates left,
        # silently come back valid and enforcing), and still
        # claim hash-identical, because canonical() never
        # captured indisvalid / indisready. There is no
        # supported way to recreate an index invalid, so it is
        # left absent and the mismatch is reported.
        cur = self.conn.cursor()
        cur.execute("INSERT INTO notes VALUES (2, 'keep me')")
        cur.execute(
            "CREATE UNIQUE INDEX CONCURRENTLY notes_body_uq "
            "ON notes (body)"
        )
        self.conn.commit()
        self.assertEqual(
            self.conn._index_validity[("notes", "notes_body_uq")],
            (False, False),
        )
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.db.get_table("notes"),
            [
                {"id": 1, "body": "keep me"},
                {"id": 2, "body": "keep me"},
            ],
        )
        self.assertEqual(self._dependents("notes"), [])

    def test_human_reindex_invalid_index_is_hash_mismatch(self):
        # Validity is part of the captured schema, so a human
        # fixing an invalid index on a surviving table surfaces
        # instead of being invisible to canonical().
        cur = self.conn.cursor()
        cur.execute(
            "CREATE INDEX CONCURRENTLY notes_body_idx "
            "ON notes (body)"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="notes",
                row={"id": 2, "body": "agent note"},
            )
        cur.execute("REINDEX INDEX notes_body_idx")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.conn._index_validity[("notes", "notes_body_idx")],
            (True, True),
        )
        self.assertEqual(
            self.db.get_table("notes"), [{"id": 1, "body": "keep me"}]
        )

    def test_drop_rollback_parent_only_row_security(self):
        # Row security enabled / forced on the partitioned parent
        # alone (ALTER TABLE ONLY), with the partition deliberately
        # left disabled: replaying the parent's flags without ONLY
        # recurses into the reattached partition and flips it to
        # enabled / forced, so rollback reported a mismatch it
        # could have restored exactly (and direct partition access
        # silently went default-deny).
        cur = self._seed_partition()
        cur.execute("DELETE FROM events_a")
        cur.execute("INSERT INTO events VALUES (2, 'parent row')")
        cur.execute(
            "CREATE POLICY events_read ON events FOR SELECT "
            "USING (body <> 'secret')"
        )
        cur.execute(
            "CREATE POLICY events_read ON events_a FOR SELECT "
            "USING (body <> 'secret')"
        )
        cur.execute(
            "ALTER TABLE ONLY events ENABLE ROW LEVEL SECURITY"
        )
        cur.execute(
            "ALTER TABLE ONLY events FORCE ROW LEVEL SECURITY"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        parent = _security_state(self.conn, "events")
        child = _security_state(self.conn, "events_a")
        self.assertTrue(parent["enabled"])
        self.assertTrue(parent["forced"])
        self.assertFalse(child["enabled"])
        self.assertFalse(child["forced"])
        self.assertEqual(
            [p[0] for p in parent["policies"]], ["events_read"]
        )
        self.assertEqual(
            [p[0] for p in child["policies"]], ["events_read"]
        )

    def test_drop_rollback_recursive_row_security(self):
        # The common shape: plain ALTER TABLE on the parent
        # recursed, so parent and partition are both enabled /
        # forced. Replaying each table's flags with ONLY still
        # restores both, because the partition's own flags are
        # captured and replayed with its dependents.
        cur = self._seed_partition()
        cur.execute("DELETE FROM events_a")
        cur.execute("INSERT INTO events VALUES (2, 'parent row')")
        cur.execute(
            "CREATE POLICY events_read ON events FOR SELECT "
            "USING (body <> 'secret')"
        )
        cur.execute("ALTER TABLE events ENABLE ROW LEVEL SECURITY")
        cur.execute("ALTER TABLE events FORCE ROW LEVEL SECURITY")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        for table in ("events", "events_a"):
            state = _security_state(self.conn, table)
            self.assertTrue(state["enabled"], table)
            self.assertTrue(state["forced"], table)

    def test_drop_rollback_parent_only_table_settings(self):
        # Physical and column settings tuned on the parent alone
        # (ALTER TABLE ONLY): unlogged, access method, storage
        # parameters, replica identity, column storage /
        # compression / statistics. Without ONLY those actions
        # recurse to descendant tables, so replaying the parent's
        # settings plain flipped the reattached partition to the
        # parent's tuning and rollback reported a mismatch it
        # could have restored exactly.
        cur = self._seed_partition()
        cur.execute("DELETE FROM events_a")
        cur.execute("INSERT INTO events VALUES (2, 'parent row')")
        for statement in (
            "ALTER TABLE ONLY events SET UNLOGGED",
            "ALTER TABLE ONLY events SET ACCESS METHOD heap2",
            "ALTER TABLE ONLY events SET (fillfactor=70)",
            "ALTER TABLE ONLY events REPLICA IDENTITY FULL",
            "ALTER TABLE ONLY events ALTER COLUMN body "
            "SET STORAGE EXTERNAL",
            "ALTER TABLE ONLY events ALTER COLUMN body "
            "SET COMPRESSION lz4",
            "ALTER TABLE ONLY events ALTER COLUMN body "
            "SET STATISTICS 500",
        ):
            cur.execute(statement)
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        parent = _table_settings_state(self.conn, "events")
        child = _table_settings_state(self.conn, "events_a")
        self.assertEqual(parent["persistence"], "u")
        self.assertEqual(parent["access_method"], "heap2")
        self.assertEqual(parent["reloptions"], ["fillfactor=70"])
        self.assertEqual(parent["replica_identity"], "f")
        self.assertEqual(child["persistence"], "p")
        self.assertEqual(child["access_method"], "heap")
        self.assertEqual(child["reloptions"], [])
        self.assertEqual(child["replica_identity"], "d")
        parent_col = _column_settings_state(self.conn, "events", "body")
        child_col = _column_settings_state(
            self.conn, "events_a", "body"
        )
        self.assertEqual(parent_col["storage"], "e")
        self.assertEqual(parent_col["compression"], "l")
        self.assertEqual(parent_col["statistics"], 500)
        self.assertEqual(child_col["storage"], None)
        self.assertEqual(child_col["compression"], None)
        self.assertEqual(child_col["statistics"], None)

    def test_drop_rollback_recursive_table_settings(self):
        # The common shape: plain ALTER TABLE on the parent
        # recursed, so parent and partition share the tuning.
        # Replaying each table's settings with ONLY still
        # restores both, because the partition's own settings
        # are captured and replayed with its dependents.
        cur = self._seed_partition()
        cur.execute("DELETE FROM events_a")
        cur.execute("INSERT INTO events VALUES (2, 'parent row')")
        for statement in (
            "ALTER TABLE events SET UNLOGGED",
            "ALTER TABLE events SET (fillfactor=70)",
            "ALTER TABLE events REPLICA IDENTITY FULL",
            "ALTER TABLE events ALTER COLUMN body "
            "SET STORAGE EXTERNAL",
            "ALTER TABLE events ALTER COLUMN body "
            "SET STATISTICS 500",
        ):
            cur.execute(statement)
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        for table in ("events", "events_a"):
            state = _table_settings_state(self.conn, table)
            self.assertEqual(state["persistence"], "u", table)
            self.assertEqual(
                state["reloptions"], ["fillfactor=70"], table
            )
            self.assertEqual(state["replica_identity"], "f", table)
            column = _column_settings_state(self.conn, table, "body")
            self.assertEqual(column["storage"], "e", table)
            self.assertEqual(column["statistics"], 500, table)

    def _seed_validated_clone(self):
        # Check constraint added NOT VALID on the partitioned
        # parent, then validated on the partition alone: the
        # clone is validated, the parent constraint is not.
        cur = self._seed_partition()
        cur.execute("DELETE FROM events_a")
        cur.execute("INSERT INTO events VALUES (2, 'parent row')")
        cur.execute(
            "ALTER TABLE events ADD CONSTRAINT events_body_nonempty "
            "CHECK (body <> '') NOT VALID"
        )
        cur.execute(
            "ALTER TABLE events_a VALIDATE CONSTRAINT "
            "events_body_nonempty"
        )
        self.conn.commit()
        return cur

    def test_drop_rollback_restores_validated_partition_clone(self):
        # Replaying the parent's NOT VALID constraint recreates
        # the partition clone NOT VALID too, and replaying the
        # clone's own captured definition then collides with
        # it, so rollback reported a mismatch it could have
        # restored exactly: the validated clone came back
        # unvalidated. Clones are not re-added; a validated
        # clone replays VALIDATE CONSTRAINT instead.
        self._seed_validated_clone()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        parent = next(
            e
            for e in self.conn._constraints["events"]
            if e["name"] == "events_body_nonempty"
        )
        clone = next(
            e
            for e in self.conn._constraints["events_a"]
            if e["name"] == "events_body_nonempty"
        )
        self.assertFalse(parent["validated"])
        self.assertTrue(clone["validated"])
        self.assertEqual(clone["parent"], "events_body_nonempty")

    def test_human_validate_partition_clone_is_hash_mismatch(self):
        # Validation state is part of the captured schema, so
        # a human validating a clone on a surviving table
        # surfaces instead of being silently reversed.
        cur = self._seed_partition()
        cur.execute(
            "ALTER TABLE events ADD CONSTRAINT events_body_nonempty "
            "CHECK (body <> '') NOT VALID"
        )
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="events_a",
                row={"id": 2, "body": "tmp"},
            )
        cur.execute(
            "ALTER TABLE events_a VALIDATE CONSTRAINT "
            "events_body_nonempty"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertTrue(
            next(
                e
                for e in self.conn._constraints["events_a"]
                if e["name"] == "events_body_nonempty"
            )["validated"]
        )

    def _seed_merged_check(self, parent_constraint=True):
        # Check constraint added validated on the inheritance
        # child first, then the same-named, same-definition
        # constraint added NOT VALID on the parent: Postgres
        # merges them, so the child's constraint stays local
        # and validated and gains an inheritance count, while
        # the parent's stays NOT VALID.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE legacy (id BIGINT PRIMARY KEY, body TEXT)"
        )
        cur.execute(
            "CREATE TABLE legacy_child "
            "(id BIGINT PRIMARY KEY, body TEXT)"
        )
        cur.execute("ALTER TABLE legacy_child INHERIT legacy")
        cur.execute(
            "INSERT INTO legacy_child VALUES (1, 'keep me')"
        )
        cur.execute(
            "ALTER TABLE legacy_child ADD CONSTRAINT "
            "legacy_body_nonempty CHECK (body <> '')"
        )
        if parent_constraint:
            cur.execute(
                "ALTER TABLE legacy ADD CONSTRAINT "
                "legacy_body_nonempty CHECK (body <> '') NOT VALID"
            )
        self.conn.commit()
        return cur

    def test_drop_rollback_restores_merged_local_check(self):
        # Drop-undo recreates the child and re-inherits before
        # replaying dependents, and INHERIT refuses a child
        # missing the parent's check constraint, so the
        # re-inherit failed and the merged constraint came
        # back purely local with no inheritance count while
        # rollback reported a mismatch it could have restored
        # exactly. An inherited check constraint now replays
        # its definition before the re-inherit, which merges
        # it back into the parent's NOT VALID constraint.
        self._seed_merged_check()
        child = self.conn._constraints["legacy_child"][0]
        self.assertTrue(child["local"])
        self.assertEqual(child["inhcount"], 1)
        self.assertTrue(child["validated"])
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="legacy_child")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        parent = self.conn._constraints["legacy"][0]
        child = self.conn._constraints["legacy_child"][0]
        self.assertFalse(parent["validated"])
        self.assertTrue(child["local"])
        self.assertEqual(child["inhcount"], 1)
        self.assertTrue(child["validated"])
        self.assertEqual(child["parent"], "legacy_body_nonempty")

    def test_human_merge_local_check_is_hash_mismatch(self):
        # A human adding the parent constraint merges it into
        # the child's local one: coninhcount moves and nothing
        # else changes, so the linkage has to be part of the
        # captured schema or canonical() calls it identical and
        # rollback silently reverses the merge.
        cur = self._seed_merged_check(parent_constraint=False)
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert",
                table="legacy_child",
                row={"id": 2, "body": "tmp"},
            )
        cur.execute(
            "ALTER TABLE legacy ADD CONSTRAINT "
            "legacy_body_nonempty CHECK (body <> '') NOT VALID"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        child = self.conn._constraints["legacy_child"][0]
        self.assertTrue(child["local"])
        self.assertEqual(child["inhcount"], 1)
        self.assertTrue(child["validated"])

    def _seed_partition_local_fk(self):
        # Foreign key added NOT VALID on the partition first,
        # then the same-named FK on the partitioned parent:
        # Postgres does not merge a NOT VALID local FK, so the
        # parent FK's clone takes an auto-generated name and
        # the local FK stays unlinked (conparentid 0).
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE events (id BIGINT PRIMARY KEY, "
            "ref_id BIGINT) PARTITION BY RANGE (id)"
        )
        cur.execute(
            "CREATE TABLE events_a (id BIGINT PRIMARY KEY, "
            "ref_id BIGINT)"
        )
        cur.execute(
            "ALTER TABLE events ATTACH PARTITION events_a "
            "FOR VALUES FROM (0) TO (10)"
        )
        cur.execute("INSERT INTO events VALUES (1, 1)")
        cur.execute(
            "ALTER TABLE events_a ADD CONSTRAINT events_ref_fk "
            "FOREIGN KEY (ref_id) REFERENCES users(id) NOT VALID"
        )
        cur.execute(
            "ALTER TABLE events ADD CONSTRAINT events_ref_fk "
            "FOREIGN KEY (ref_id) REFERENCES users(id)"
        )
        self.conn.commit()
        return cur

    def _assert_partition_local_fk(self):
        entries = {
            e["name"]: e
            for e in self.conn._constraints["events_a"]
        }
        self.assertEqual(
            sorted(entries),
            [
                "events_a_pkey",
                "events_a_ref_id_fkey",
                "events_ref_fk",
            ],
        )
        clone = entries["events_a_ref_id_fkey"]
        self.assertEqual(clone["parent"], "events_ref_fk")
        self.assertTrue(clone["validated"])
        local = entries["events_ref_fk"]
        self.assertIsNone(local["parent"])
        self.assertFalse(local["validated"])

    def test_drop_partition_restores_local_not_valid_fk(self):
        # Drop-undo reattached the partition before replaying
        # dependents, so the attach created the parent FK's
        # clone under the parent name and the partition's own
        # NOT VALID FK then collided with it and was gone,
        # while rollback reported a mismatch it could have
        # restored exactly. The local FK now replays (NOT
        # VALID) before the reattach, so the clone takes its
        # auto-generated name again.
        self._seed_partition_local_fk()
        self._assert_partition_local_fk()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events_a")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self._assert_partition_local_fk()

    def test_drop_parent_restores_partition_local_fk(self):
        # Same hole through the partitioned parent: its FK
        # replayed before the partition's dependents, creating
        # the clone under the parent name. The partition's
        # local FK now replays before its reattach, ahead of
        # the parent's dependents.
        self._seed_partition_local_fk()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self._assert_partition_local_fk()

    def _seed_partition_constraint_names(
        self, local_statement, parent_statement
    ):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE events (id BIGINT, k BIGINT, "
            "email TEXT, ref_id BIGINT) PARTITION BY RANGE (k)"
        )
        cur.execute(
            "CREATE TABLE events_a (id BIGINT, k BIGINT, "
            "email TEXT, ref_id BIGINT)"
        )
        cur.execute(
            "ALTER TABLE events ATTACH PARTITION events_a "
            "FOR VALUES FROM (0) TO (10)"
        )
        cur.execute(
            "INSERT INTO events VALUES (1, 1, 'a@x', 1)"
        )
        cur.execute(local_statement)
        cur.execute(parent_statement)
        self.conn.commit()
        return {
            e["name"]: (e["parent"], e["contype"])
            for e in self.conn._constraints["events_a"]
        }

    def _assert_partition_constraint_names(
        self, local_statement, parent_statement, drop
    ):
        expected = self._seed_partition_constraint_names(
            local_statement, parent_statement
        )
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table=drop)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            {
                e["name"]: (e["parent"], e["contype"])
                for e in self.conn._constraints["events_a"]
            },
            expected,
        )
        return expected

    def test_drop_partition_restores_local_unique_auto_name(self):
        # A partition's own unique constraint named like the
        # auto-generated name the parent unique clone would
        # take pushes the clone to a suffixed name. Attaching
        # first created the clone under the plain name and the
        # local unique's ADD collided and was swallowed, so it
        # came back gone. It now replays before the reattach.
        expected = self._assert_partition_constraint_names(
            "ALTER TABLE events_a ADD CONSTRAINT "
            "events_a_id_k_key UNIQUE (email)",
            "ALTER TABLE events ADD CONSTRAINT events_uq "
            "UNIQUE (id, k)",
            "events_a",
        )
        self.assertEqual(
            expected,
            {
                "events_a_id_k_key": (None, "u"),
                "events_a_id_k_key1": ("events_uq", "u"),
            },
        )

    def test_drop_parent_restores_local_unique_auto_name(self):
        # Same hole through the partitioned parent: its unique
        # replay created the clone under the plain name before
        # the partition's dependents ran.
        self._assert_partition_constraint_names(
            "ALTER TABLE events_a ADD CONSTRAINT "
            "events_a_id_k_key UNIQUE (email)",
            "ALTER TABLE events ADD CONSTRAINT events_uq "
            "UNIQUE (id, k)",
            "events",
        )

    def test_drop_partition_restores_local_exclusion_auto_name(self):
        # Exclusion constraints are not supported on
        # partitioned tables, but a partition's own one can
        # still occupy the name a parent unique clone would
        # take, with the same collision on drop-undo.
        expected = self._assert_partition_constraint_names(
            "ALTER TABLE events_a ADD CONSTRAINT "
            "events_a_id_k_key EXCLUDE USING gist "
            "(int8range(id, id + 1) WITH &&)",
            "ALTER TABLE events ADD CONSTRAINT events_uq "
            "UNIQUE (id, k)",
            "events_a",
        )
        self.assertEqual(
            expected,
            {
                "events_a_id_k_key": (None, "x"),
                "events_a_id_k_key1": ("events_uq", "u"),
            },
        )

    def test_drop_partition_restores_clone_unique_custom_name(self):
        # A unique constraint that predated the attach merges
        # into the parent's clone under its own custom name.
        # Attaching first recreated the clone under the
        # auto-generated name, so rollback reported a mismatch
        # it could have restored exactly. The clone now
        # replays before the reattach and merges back.
        expected = self._assert_partition_constraint_names(
            "ALTER TABLE events_a ADD CONSTRAINT myuq "
            "UNIQUE (id, k)",
            "ALTER TABLE events ADD CONSTRAINT events_uq "
            "UNIQUE (id, k)",
            "events_a",
        )
        self.assertEqual(expected, {"myuq": ("events_uq", "u")})

    def test_drop_parent_restores_clone_unique_custom_name(self):
        self._assert_partition_constraint_names(
            "ALTER TABLE events_a ADD CONSTRAINT myuq "
            "UNIQUE (id, k)",
            "ALTER TABLE events ADD CONSTRAINT events_uq "
            "UNIQUE (id, k)",
            "events",
        )

    def test_drop_partition_restores_clone_fk_custom_name(self):
        # Same custom-name merge for a validated foreign key:
        # attaching first recreated the clone under the
        # parent constraint's name.
        expected = self._assert_partition_constraint_names(
            "ALTER TABLE events_a ADD CONSTRAINT myfk "
            "FOREIGN KEY (ref_id) REFERENCES users(id)",
            "ALTER TABLE events ADD CONSTRAINT events_fk "
            "FOREIGN KEY (ref_id) REFERENCES users(id)",
            "events_a",
        )
        self.assertEqual(expected, {"myfk": ("events_fk", "f")})

    def test_drop_parent_restores_clone_fk_custom_name(self):
        self._assert_partition_constraint_names(
            "ALTER TABLE events_a ADD CONSTRAINT myfk "
            "FOREIGN KEY (ref_id) REFERENCES users(id)",
            "ALTER TABLE events ADD CONSTRAINT events_fk "
            "FOREIGN KEY (ref_id) REFERENCES users(id)",
            "events",
        )

    def _seed_partition_index_names(
        self, local_statement, parent_statement
    ):
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE events (id BIGINT, k BIGINT, "
            "email TEXT, ref_id BIGINT) PARTITION BY RANGE (k)"
        )
        cur.execute(
            "CREATE TABLE events_a (id BIGINT, k BIGINT, "
            "email TEXT, ref_id BIGINT)"
        )
        cur.execute(
            "ALTER TABLE events ATTACH PARTITION events_a "
            "FOR VALUES FROM (0) TO (10)"
        )
        cur.execute(
            "INSERT INTO events VALUES (1, 1, 'a@x', 1)"
        )
        cur.execute(local_statement)
        cur.execute(parent_statement)
        self.conn.commit()
        return (
            {
                name: (unique, columns)
                for name, unique, columns in _index_entries(
                    self.conn, "events_a"
                )
            },
            dict(self.conn._index_attachments),
        )

    def _assert_partition_index_names(
        self, local_statement, parent_statement, drop
    ):
        expected = self._seed_partition_index_names(
            local_statement, parent_statement
        )
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table=drop)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            (
                {
                name: (unique, columns)
                for name, unique, columns in _index_entries(
                    self.conn, "events_a"
                )
            },
                dict(self.conn._index_attachments),
            ),
            expected,
        )
        return expected

    def test_drop_partition_restores_local_index_auto_name(self):
        # A partition's own plain index named like the
        # auto-generated name a partitioned parent index clone
        # would take pushes the clone to a suffixed name.
        # Attaching first created the clone under the plain
        # name and the local index's CREATE collided and was
        # swallowed, so it came back gone and the clone came
        # back duplicated standalone. It now replays before
        # the reattach.
        indexes, attachments = (
            self._assert_partition_index_names(
                "CREATE INDEX events_a_ref_id_idx "
                "ON events_a (email)",
                "CREATE INDEX events_ref_idx "
                "ON events (ref_id)",
                "events_a",
            )
        )
        self.assertEqual(
            indexes,
            {
                "events_a_ref_id_idx": (False, "email"),
                "events_a_ref_id_idx1": (False, "ref_id"),
            },
        )
        self.assertEqual(
            attachments,
            {
                ("events_a", "events_a_ref_id_idx1"): (
                    "public",
                    "events_ref_idx",
                )
            },
        )

    def test_drop_parent_restores_local_index_auto_name(self):
        self._assert_partition_index_names(
            "CREATE INDEX events_a_ref_id_idx "
            "ON events_a (email)",
            "CREATE INDEX events_ref_idx ON events (ref_id)",
            "events",
        )

    def test_drop_partition_restores_clone_index_custom_name(self):
        # A plain index that predated the attach merges into
        # the partitioned parent index's clone under its own
        # custom name. Attaching first recreated the clone
        # under the auto-generated name and the custom index
        # came back standalone, so rollback reported a
        # mismatch it could have restored exactly. The clone
        # now replays before the reattach and merges back.
        indexes, attachments = (
            self._assert_partition_index_names(
                "CREATE INDEX myidx ON events_a (ref_id)",
                "CREATE INDEX events_ref_idx "
                "ON events (ref_id)",
                "events_a",
            )
        )
        self.assertEqual(
            indexes, {"myidx": (False, "ref_id")}
        )
        self.assertEqual(
            attachments,
            {("events_a", "myidx"): ("public", "events_ref_idx")},
        )

    def test_drop_parent_restores_clone_index_custom_name(self):
        self._assert_partition_index_names(
            "CREATE INDEX myidx ON events_a (ref_id)",
            "CREATE INDEX events_ref_idx ON events (ref_id)",
            "events",
        )

    def test_drop_partition_restores_unique_clone_custom_name(self):
        # Same custom-name merge for a unique plain index: a
        # unique partitioned index silently stopped being the
        # partition's unique index when the clone came back
        # auto-named and the custom one standalone.
        indexes, attachments = (
            self._assert_partition_index_names(
                "CREATE UNIQUE INDEX myuq_idx "
                "ON events_a (id, k)",
                "CREATE UNIQUE INDEX events_uq_idx "
                "ON events (id, k)",
                "events_a",
            )
        )
        self.assertEqual(
            indexes, {"myuq_idx": (True, "id, k")}
        )
        self.assertEqual(
            attachments,
            {
                ("events_a", "myuq_idx"): (
                    "public",
                    "events_uq_idx",
                )
            },
        )

    def test_drop_parent_restores_unique_clone_custom_name(self):
        self._assert_partition_index_names(
            "CREATE UNIQUE INDEX myuq_idx ON events_a (id, k)",
            "CREATE UNIQUE INDEX events_uq_idx "
            "ON events (id, k)",
            "events",
        )

    # A subpartitioned partition carrying a partitioned
    # index: the clone on the middle partition is itself a
    # partitioned index, deparsed ON ONLY and invalid until
    # its leaf indexes attach. Replaying it with the
    # dependents, after the reattach, left the fresh
    # auto-named clone the attach created in place and the
    # captured index invalid and standalone beside it, so
    # rollback reported a mismatch it could have restored
    # exactly. It now replays before the reattach with its
    # leaf indexes attached first, the order Postgres needs
    # to adopt it as the clone under its captured name.
    _SUBPART_TABLES = [
        "CREATE TABLE events (id BIGINT, k BIGINT) "
        "PARTITION BY RANGE (k)",
        "CREATE TABLE events_a (id BIGINT, k BIGINT) "
        "PARTITION BY RANGE (id)",
        "CREATE TABLE events_a1 (id BIGINT, k BIGINT)",
        "CREATE TABLE events_a2 (id BIGINT, k BIGINT)",
        "ALTER TABLE events_a ATTACH PARTITION events_a1 "
        "FOR VALUES FROM (0) TO (100)",
        "ALTER TABLE events_a ATTACH PARTITION events_a2 "
        "FOR VALUES FROM (100) TO (200)",
    ]
    _SUBPART_ATTACHED = _SUBPART_TABLES + [
        "ALTER TABLE events ATTACH PARTITION events_a "
        "FOR VALUES FROM (0) TO (10)",
    ]
    _SUBPART_RENAMED_CLONE = _SUBPART_ATTACHED + [
        "CREATE INDEX events_id_idx ON events (id)",
        "ALTER INDEX events_a_id_idx RENAME TO my_mid_idx",
    ]
    _SUBPART_PRE_ATTACH = _SUBPART_TABLES + [
        "CREATE INDEX my_mid_idx ON events_a (id)",
        "CREATE INDEX events_id_idx ON events (id)",
        "ALTER TABLE events ATTACH PARTITION events_a "
        "FOR VALUES FROM (0) TO (10)",
    ]
    _SUBPART_LOCAL_OCCUPIES = _SUBPART_ATTACHED + [
        "CREATE INDEX events_a_id_idx ON events_a (k)",
        "CREATE INDEX events_id_idx ON events (id)",
    ]

    def _subpartitioned_indexes(self):
        return (
            {
                table: _index_entries(self.conn, table)
                for table in (
                    "events",
                    "events_a",
                    "events_a1",
                    "events_a2",
                )
            },
            dict(self.conn._index_attachments),
        )

    def _assert_subpartitioned_index_names(self, setup, drop):
        cur = self.conn.cursor()
        for statement in setup:
            cur.execute(statement)
        # The shim does not route rows into partitions, so
        # keep the row on the table being dropped.
        cur.execute(f"INSERT INTO {drop} VALUES (1, 1)")
        self.conn.commit()
        expected = self._subpartitioned_indexes()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table=drop)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self._subpartitioned_indexes(), expected
        )
        return expected

    def test_drop_subpartition_restores_renamed_clone_index(self):
        indexes, attachments = (
            self._assert_subpartitioned_index_names(
                self._SUBPART_RENAMED_CLONE, "events_a"
            )
        )
        self.assertEqual(
            indexes["events_a"], [("my_mid_idx", False, "id")]
        )
        self.assertEqual(
            attachments[("events_a", "my_mid_idx")],
            ("public", "events_id_idx"),
        )
        self.assertEqual(
            attachments[("events_a1", "events_a1_id_idx")],
            ("public", "my_mid_idx"),
        )

    def test_drop_parent_restores_renamed_subpartition_clone(self):
        self._assert_subpartitioned_index_names(
            self._SUBPART_RENAMED_CLONE, "events"
        )

    def test_drop_subpartition_restores_pre_attach_merge(self):
        self._assert_subpartitioned_index_names(
            self._SUBPART_PRE_ATTACH, "events_a"
        )

    def test_drop_parent_restores_pre_attach_subpartition(self):
        self._assert_subpartitioned_index_names(
            self._SUBPART_PRE_ATTACH, "events"
        )

    def test_drop_subpartition_restores_suffixed_clone_index(self):
        # A local partitioned index occupying the
        # auto-generated clone name pushes the clone to a
        # suffixed name; attaching first gave the plain name
        # to the fresh clone and the local index came back
        # invalid, its leaf indexes adopted by the clone.
        indexes, attachments = (
            self._assert_subpartitioned_index_names(
                self._SUBPART_LOCAL_OCCUPIES, "events_a"
            )
        )
        self.assertEqual(
            indexes["events_a"],
            [
                ("events_a_id_idx", False, "k"),
                ("events_a_id_idx1", False, "id"),
            ],
        )
        self.assertEqual(
            attachments[("events_a1", "events_a1_k_idx")],
            ("public", "events_a_id_idx"),
        )
        self.assertEqual(
            attachments[("events_a1", "events_a1_id_idx")],
            ("public", "events_a_id_idx1"),
        )

    def test_drop_parent_restores_suffixed_subpartition_clone(self):
        self._assert_subpartitioned_index_names(
            self._SUBPART_LOCAL_OCCUPIES, "events"
        )

    def test_drop_subpartition_restores_unique_renamed_clone(self):
        self._assert_subpartitioned_index_names(
            self._SUBPART_ATTACHED
            + [
                "CREATE UNIQUE INDEX events_uq_idx "
                "ON events (id, k)",
                "ALTER INDEX events_a_id_k_idx "
                "RENAME TO my_uq_idx",
            ],
            "events_a",
        )

    def test_drop_subpartition_restores_mid_only_index(self):
        # A partitioned index that exists only on the
        # subpartitioned partition, with no parent index to
        # merge into, restores the same way.
        self._assert_subpartitioned_index_names(
            self._SUBPART_ATTACHED
            + ["CREATE INDEX my_mid_idx ON events_a (id)"],
            "events_a",
        )

    def test_human_takes_subpartition_clone_name(self):
        # A name a human took for another relation after the
        # drop cannot be reclaimed: the clone comes back
        # auto-named, the rows still restore, and the
        # mismatch is reported instead of an exact claim.
        cur = self.conn.cursor()
        for statement in self._SUBPART_RENAMED_CLONE:
            cur.execute(statement)
        cur.execute("CREATE TABLE other (id BIGINT)")
        cur.execute("INSERT INTO events_a VALUES (1, 1)")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events_a")
        cur.execute("CREATE INDEX my_mid_idx ON other (id)")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.db.get_table("events_a"),
            [{"id": 1, "k": 1}],
        )
        self.assertIn(
            ("events_a_id_idx", False, "id"),
            _index_entries(self.conn, "events_a"),
        )

    def _pk_entries(self):
        return {
            table: {
                e["name"]: (e["parent"], e["contype"])
                for e in self.conn._constraints.get(table, [])
                if e["contype"] == "p"
            }
            for table in ("events", "events_a")
        }

    def _assert_partition_pk_names(self, setup, drop):
        cur = self.conn.cursor()
        for statement in setup:
            cur.execute(statement)
        self.conn.commit()
        expected = self._pk_entries()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table=drop)
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self._pk_entries(), expected)
        return expected

    _PK_PARENT = (
        "CREATE TABLE events (id BIGINT, k BIGINT, email TEXT, "
        "CONSTRAINT events_pk PRIMARY KEY (id, k)) "
        "PARTITION BY RANGE (k)"
    )
    _PK_CLONE_CUSTOM = [
        _PK_PARENT,
        "CREATE TABLE events_a (id BIGINT, k BIGINT, "
        "email TEXT, CONSTRAINT my_pk PRIMARY KEY (id, k))",
        "ALTER TABLE events ATTACH PARTITION events_a "
        "FOR VALUES FROM (0) TO (10)",
        "INSERT INTO events VALUES (1, 1, 'a@x')",
    ]
    _PK_CLONE_RENAMED = [
        _PK_PARENT,
        "CREATE TABLE events_a (id BIGINT, k BIGINT, "
        "email TEXT, PRIMARY KEY (id, k))",
        "ALTER TABLE events ATTACH PARTITION events_a "
        "FOR VALUES FROM (0) TO (10)",
        "ALTER TABLE events_a RENAME CONSTRAINT "
        "events_a_pkey TO my_pk",
        "INSERT INTO events VALUES (1, 1, 'a@x')",
    ]
    _PK_CLONE_SUFFIXED = [
        "CREATE TABLE events (id BIGINT, k BIGINT, "
        "email TEXT) PARTITION BY RANGE (k)",
        "CREATE TABLE events_a (id BIGINT, k BIGINT, "
        "email TEXT)",
        "ALTER TABLE events ATTACH PARTITION events_a "
        "FOR VALUES FROM (0) TO (10)",
        "CREATE INDEX events_a_pkey ON events_a (id)",
        "ALTER TABLE events ADD PRIMARY KEY (id, k)",
        "INSERT INTO events VALUES (1, 1, 'a@x')",
    ]

    def test_drop_partition_restores_clone_pk_custom_name(self):
        # A primary key that predated the attach merges into
        # the parent key's clone under its own custom name.
        # CREATE TABLE recreated the key unnamed, so the clone
        # came back under the auto-generated name and rollback
        # reported a mismatch it could have restored exactly.
        # The captured name is now spelled in CREATE TABLE.
        expected = self._assert_partition_pk_names(
            self._PK_CLONE_CUSTOM, "events_a"
        )
        self.assertEqual(
            expected,
            {
                "events": {"events_pk": (None, "p")},
                "events_a": {"my_pk": ("events_pk", "p")},
            },
        )

    def test_drop_parent_restores_clone_pk_custom_name(self):
        # Same through the partitioned parent, whose own
        # custom key name also came back auto-generated.
        self._assert_partition_pk_names(
            self._PK_CLONE_CUSTOM, "events"
        )

    def test_drop_partition_restores_renamed_clone_pk(self):
        # A clone renamed after the attach keeps its name the
        # same way; unnamed recreation renamed it back.
        self._assert_partition_pk_names(
            self._PK_CLONE_RENAMED, "events_a"
        )

    def test_drop_parent_restores_renamed_clone_pk(self):
        self._assert_partition_pk_names(
            self._PK_CLONE_RENAMED, "events"
        )

    def test_drop_partition_restores_suffixed_clone_pk(self):
        # A local index occupying the auto-generated clone
        # name pushes the clone to a suffixed name. Unnamed
        # recreation took the plain name for the key's index,
        # so the local index's replay collided and it was
        # lost. Spelling the suffixed name leaves the plain
        # name for the local index.
        expected = self._assert_partition_pk_names(
            self._PK_CLONE_SUFFIXED, "events_a"
        )
        self.assertEqual(
            expected["events_a"],
            {"events_a_pkey1": ("events_pkey", "p")},
        )
        self.assertIn(
            ("events_a_pkey", False, "id"),
            _index_entries(self.conn, "events_a"),
        )

    def test_drop_parent_restores_suffixed_clone_pk(self):
        self._assert_partition_pk_names(
            self._PK_CLONE_SUFFIXED, "events"
        )
        self.assertIn(
            ("events_a_pkey", False, "id"),
            _index_entries(self.conn, "events_a"),
        )

    def test_drop_rollback_restores_custom_pk_name(self):
        # The plain-table form: a custom-named primary key
        # came back under the auto-generated name.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE scratch (id BIGINT, "
            "CONSTRAINT my_pk PRIMARY KEY (id))"
        )
        cur.execute("INSERT INTO scratch VALUES (1)")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            [
                e["name"]
                for e in self.conn._constraints["scratch"]
                if e["contype"] == "p"
            ],
            ["my_pk"],
        )

    def test_human_pk_rename_is_hash_mismatch(self):
        # The name is in canonical(), so a human rename on a
        # surviving table surfaces instead of being reversed.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE scratch (id BIGINT, "
            "CONSTRAINT my_pk PRIMARY KEY (id))"
        )
        cur.execute("INSERT INTO scratch VALUES (1)")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call(
                "db_insert", table="scratch", row={"id": 2}
            )
        cur.execute(
            "ALTER TABLE scratch RENAME CONSTRAINT "
            "my_pk TO renamed_pk"
        )
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            [
                e["name"]
                for e in self.conn._constraints["scratch"]
                if e["contype"] == "p"
            ],
            ["renamed_pk"],
        )

    def test_drop_rollback_pk_name_taken_falls_back(self):
        # A human taking the captured name for another
        # relation after the drop (index names are
        # schema-wide) must not crash the restore: the key
        # recreates unnamed and canonical() reports the
        # rename as a mismatch, rows intact.
        cur = self.conn.cursor()
        cur.execute(
            "CREATE TABLE scratch (id BIGINT, "
            "CONSTRAINT my_pk PRIMARY KEY (id))"
        )
        cur.execute("CREATE TABLE other (id BIGINT)")
        cur.execute("INSERT INTO scratch VALUES (1)")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        cur.execute("CREATE INDEX my_pk ON other (id)")
        self.conn.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            [r["id"] for r in self.db.get_table("scratch")],
            [1],
        )
        self.assertEqual(
            [
                e["name"]
                for e in self.conn._constraints["scratch"]
                if e["contype"] == "p"
            ],
            ["scratch_pkey"],
        )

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


    def test_numeric_type_variant_rollback_deletes_agent_row_only(self):
        # Mirror of the live Decimal-scale test on the shim: 1 and
        # 1.0 compare equal in Python and SQL but are distinct
        # stored values in a no-affinity column, and the hash
        # tells them apart. Rollback matching on Python equality
        # deleted the original and kept the agent's variant.
        cur = self.conn.cursor()
        cur.execute("CREATE TABLE loose (v)")
        cur.execute("INSERT INTO loose VALUES (1)")
        self.conn.commit()
        with self.guard.transaction() as tx:
            tx.call("db_insert", table="loose", row={"v": 1.0})
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        rows = self.db.get_table("loose")
        self.assertEqual(len(rows), 1)
        self.assertIs(type(rows[0]["v"]), int)
        # Delete-and-replace with the variant restores the exact
        # original type too.
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="loose", where_key="v", where_value=1
            )
            tx.call("db_insert", table="loose", row={"v": 1.0})
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        rows = self.db.get_table("loose")
        self.assertEqual(len(rows), 1)
        self.assertIs(type(rows[0]["v"]), int)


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
            cur.execute(
                "DROP FOREIGN TABLE IF EXISTS ext; "
                "DROP SERVER IF EXISTS txguard_fs CASCADE; "
                "DROP TABLE IF EXISTS users, notes, scratch, orders, tags, "
                "profiles, audit, items, priced, events, events_a, "
                "legacy, legacy_child CASCADE"
            )
            cur.execute("DROP TYPE IF EXISTS mood CASCADE")
            cur.execute("DROP DOMAIN IF EXISTS positive_int CASCADE")
            cur.execute("DROP SEQUENCE IF EXISTS shared_seq")
            cur.execute("DROP FUNCTION IF EXISTS notes_audit_fn() CASCADE")
            cur.execute("DROP PUBLICATION IF EXISTS notes_pub")
            cur.execute("DROP ROLE IF EXISTS txguard_reader")
            cur.execute("DROP ROLE IF EXISTS txguard_owner")
            cur.execute("DROP ROLE IF EXISTS txguard_delegate")
            _seed(cur.execute)
        self.raw.commit()
        self.db = PostgresAdapter(os.environ["TXGUARD_TEST_PG_DSN"])
        self.guard = Guard(self.root, db=self.db)
        register_builtins(self.guard)

    def tearDown(self):
        self.db.close()
        with self.raw.cursor() as cur:
            cur.execute(
                "DROP FOREIGN TABLE IF EXISTS ext; "
                "DROP SERVER IF EXISTS txguard_fs CASCADE; "
                "DROP TABLE IF EXISTS users, notes, scratch, orders, tags, "
                "profiles, audit, items, priced, events, events_a, "
                "legacy, legacy_child CASCADE"
            )
            cur.execute("DROP TYPE IF EXISTS mood CASCADE")
            cur.execute("DROP DOMAIN IF EXISTS positive_int CASCADE")
            cur.execute("DROP SEQUENCE IF EXISTS shared_seq")
            cur.execute("DROP FUNCTION IF EXISTS notes_audit_fn() CASCADE")
            cur.execute("DROP PUBLICATION IF EXISTS notes_pub")
            cur.execute("DROP ROLE IF EXISTS txguard_reader")
            cur.execute("DROP ROLE IF EXISTS txguard_owner")
            cur.execute("DROP ROLE IF EXISTS txguard_delegate")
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

    def test_delete_cascade_and_set_null_rollback_restores_children(self):
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE orders (id BIGINT PRIMARY KEY, "
                "user_id BIGINT REFERENCES users(id) ON DELETE CASCADE)"
            )
            cur.execute("INSERT INTO orders VALUES (10, 1)")
            cur.execute(
                "CREATE TABLE profiles (id BIGINT PRIMARY KEY, "
                "user_id BIGINT REFERENCES users(id) ON DELETE SET NULL)"
            )
            cur.execute("INSERT INTO profiles VALUES (20, 1)")
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_delete_rows", table="users", where_key="id", where_value=1)
            self.assertEqual(self.db.get_table("orders"), [])
            self.assertEqual(
                self.db.get_table("profiles"), [{"id": 20, "user_id": None}]
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("orders"), [{"id": 10, "user_id": 1}])
        self.assertEqual(
            self.db.get_table("profiles"), [{"id": 20, "user_id": 1}]
        )

    def test_no_pk_cascade_restore_row_order_is_not_data(self):
        # Mirror of the shim test on a real server: no primary key,
        # duplicate child rows, cascade restore reinserts at the
        # physical end. Exact multiset back must hash identical,
        # and losing one duplicate must move the hash.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE tags (user_id BIGINT REFERENCES users(id) "
                "ON DELETE CASCADE, label TEXT)"
            )
            cur.execute("INSERT INTO tags VALUES (2, 'b')")
            cur.execute("INSERT INTO tags VALUES (1, 'a')")
            cur.execute("INSERT INTO tags VALUES (3, 'c')")
            cur.execute("INSERT INTO tags VALUES (1, 'a')")
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="users", where_key="id", where_value=1
            )
            self.assertEqual(
                sorted(r["label"] for r in self.db.get_table("tags")),
                ["b", "c"],
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertTrue(report.clean)
        self.assertEqual(
            sorted(r["label"] for r in self.db.get_table("tags")),
            ["a", "a", "b", "c"],
        )
        before = self.db.canonical()
        with self.raw.cursor() as cur:
            cur.execute("DELETE FROM tags WHERE user_id = 1")
            cur.execute("INSERT INTO tags VALUES (1, 'a')")
        self.raw.commit()
        self.assertNotEqual(self.db.canonical(), before)

    def test_same_named_foreign_keys_do_not_cross_match(self):
        # Foreign-key constraint names repeat across tables in
        # real schemas (fk_user_id everywhere). Child discovery
        # joined information_schema on the name alone, so each
        # parent claimed the other parents' children: deleting
        # from one parent snapshotted unrelated tables and
        # rollback reverted concurrent human writes to them as
        # if a cascade had caused them.
        with self.raw.cursor() as cur:
            cur.execute(
                "DROP TABLE IF EXISTS fk_child_a, fk_child_b, "
                "fk_parent_a, fk_parent_b CASCADE"
            )
            cur.execute("CREATE TABLE fk_parent_a (id BIGINT PRIMARY KEY)")
            cur.execute("CREATE TABLE fk_parent_b (id BIGINT PRIMARY KEY)")
            cur.execute(
                "CREATE TABLE fk_child_a (id BIGINT PRIMARY KEY, "
                "pid BIGINT, CONSTRAINT fk_pid FOREIGN KEY (pid) "
                "REFERENCES fk_parent_a(id) ON DELETE CASCADE)"
            )
            cur.execute(
                "CREATE TABLE fk_child_b (id BIGINT PRIMARY KEY, "
                "pid BIGINT, CONSTRAINT fk_pid FOREIGN KEY (pid) "
                "REFERENCES fk_parent_b(id) ON DELETE CASCADE)"
            )
            cur.execute("INSERT INTO fk_parent_a VALUES (1)")
            cur.execute("INSERT INTO fk_parent_b VALUES (1)")
            cur.execute("INSERT INTO fk_child_a VALUES (10, 1)")
            cur.execute("INSERT INTO fk_child_b VALUES (20, 1)")
        self.raw.commit()
        try:
            self.assertEqual(
                self.db._fk_child_tables("fk_parent_a"), ["fk_child_a"]
            )
            self.assertEqual(
                self.db._fk_child_tables("fk_parent_b"), ["fk_child_b"]
            )
            with self.guard.transaction() as tx:
                tx.call(
                    "db_delete_rows",
                    table="fk_parent_a",
                    where_key="id",
                    where_value=1,
                )
            with self.raw.cursor() as cur:
                cur.execute("INSERT INTO fk_child_b VALUES (21, 1)")
            self.raw.commit()
            report = tx.rollback()
            self.assertFalse(report.hash_match)
            self.assertEqual(
                [r["id"] for r in self.db.get_table("fk_child_a")], [10]
            )
            self.assertEqual(
                [r["id"] for r in self.db.get_table("fk_child_b")],
                [20, 21],
            )
        finally:
            with self.raw.cursor() as cur:
                cur.execute(
                    "DROP TABLE IF EXISTS fk_child_a, fk_child_b, "
                    "fk_parent_a, fk_parent_b CASCADE"
                )
            self.raw.commit()

    def test_drop_rollback_restores_dependents(self):
        with self.raw.cursor() as cur:
            cur.execute("ALTER TABLE notes ADD COLUMN user_id BIGINT")
            cur.execute("UPDATE notes SET user_id = 1")
            cur.execute(
                "ALTER TABLE notes ADD CONSTRAINT notes_user_fk "
                "FOREIGN KEY (user_id) REFERENCES users(id)"
            )
            cur.execute(
                "ALTER TABLE notes ADD CONSTRAINT notes_body_nonempty "
                "CHECK (body <> '')"
            )
            cur.execute(
                "ALTER TABLE notes ADD CONSTRAINT notes_body_uq UNIQUE (body)"
            )
            cur.execute("CREATE INDEX notes_user_idx ON notes(user_id)")
            cur.execute("CREATE TABLE audit (id BIGINT PRIMARY KEY, note_id BIGINT)")
            cur.execute(
                "CREATE FUNCTION notes_audit_fn() RETURNS trigger AS $$ "
                "BEGIN INSERT INTO audit VALUES (NEW.id, NEW.id); "
                "RETURN NEW; END; $$ LANGUAGE plpgsql"
            )
            cur.execute(
                "CREATE TRIGGER notes_audit AFTER INSERT ON notes "
                "FOR EACH ROW EXECUTE FUNCTION notes_audit_fn()"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("notes"),
            [{"id": 1, "body": "keep me", "user_id": 1}],
        )
        # Trigger recreated after the rows: restore did not fire it.
        self.assertEqual(self.db.get_table("audit"), [])
        # Unique constraint and check constraint enforce again.
        with self.assertRaises(Exception):
            self.db.insert_row("notes", {"id": 2, "body": "keep me", "user_id": 1})
        with self.assertRaises(Exception):
            self.db.insert_row("notes", {"id": 3, "body": "", "user_id": 1})

    def test_drop_rollback_restores_row_security_and_grants(self):
        with self.raw.cursor() as cur:
            cur.execute("CREATE ROLE txguard_reader NOLOGIN")
            cur.execute("ALTER TABLE notes ENABLE ROW LEVEL SECURITY")
            cur.execute(
                "CREATE POLICY notes_read ON notes FOR SELECT "
                "TO txguard_reader USING (body <> 'secret')"
            )
            cur.execute(
                "GRANT SELECT, INSERT ON TABLE notes TO txguard_reader "
                "WITH GRANT OPTION"
            )
            cur.execute("GRANT SELECT (body) ON TABLE notes TO public")
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT relrowsecurity FROM pg_class "
                "WHERE relname = 'notes'"
            )
            self.assertEqual(cur.fetchone()[0], True)
            cur.execute(
                "SELECT policyname, roles, cmd, qual FROM pg_policies "
                "WHERE tablename = 'notes'"
            )
            self.assertEqual(
                cur.fetchall(),
                [("notes_read", ["txguard_reader"], "SELECT",
                  "(body <> 'secret'::text)")],
            )
            cur.execute(
                "SELECT has_table_privilege('txguard_reader', 'notes', "
                "'SELECT'), has_table_privilege('txguard_reader', "
                "'notes', 'INSERT'), has_column_privilege('public', "
                "'notes', 'body', 'SELECT')"
            )
            self.assertEqual(cur.fetchone(), (True, True, True))

    def test_multi_grantor_grants_drop_rollback_hash_identical(self):
        # Live form of the shim test above: a delegate and the
        # owner both grant SELECT to the reader, so the ACL
        # holds it twice. Drop-undo restores the effective
        # privilege once and must hash identical.
        with self.raw.cursor() as cur:
            cur.execute("CREATE ROLE txguard_reader NOLOGIN")
            cur.execute("CREATE ROLE txguard_delegate NOLOGIN")
            cur.execute(
                "GRANT SELECT ON notes TO txguard_delegate "
                "WITH GRANT OPTION"
            )
            cur.execute("SET ROLE txguard_delegate")
            cur.execute("GRANT SELECT ON notes TO txguard_reader")
            cur.execute("RESET ROLE")
            cur.execute("GRANT SELECT ON notes TO txguard_reader")
            cur.execute(
                "GRANT UPDATE ON notes TO txguard_reader "
                "WITH GRANT OPTION"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT has_table_privilege('txguard_reader', "
                "'notes', 'SELECT'), has_table_privilege("
                "'txguard_reader', 'notes', 'UPDATE')"
            )
            self.assertEqual(cur.fetchone(), (True, True))

    def test_drop_rollback_restores_table_rules(self):
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE RULE notes_no_delete AS ON DELETE TO notes "
                "DO INSTEAD NOTHING"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT rulename FROM pg_rules WHERE tablename = 'notes'"
            )
            self.assertEqual(cur.fetchall(), [("notes_no_delete",)])
            # The rule enforces again: the delete is swallowed.
            cur.execute("DELETE FROM notes WHERE id = 1")
            cur.execute("SELECT id FROM notes")
            self.assertEqual(cur.fetchall(), [(1,)])
        self.raw.commit()

    def test_drop_rollback_restores_trigger_and_rule_firing_state(self):
        with self.raw.cursor() as cur:
            cur.execute("CREATE TABLE audit (id BIGINT PRIMARY KEY, note_id BIGINT)")
            cur.execute(
                "CREATE FUNCTION notes_audit_fn() RETURNS trigger AS $$ "
                "BEGIN INSERT INTO audit VALUES (NEW.id, NEW.id); "
                "RETURN NEW; END; $$ LANGUAGE plpgsql"
            )
            cur.execute(
                "CREATE TRIGGER notes_audit AFTER INSERT ON notes "
                "FOR EACH ROW EXECUTE FUNCTION notes_audit_fn()"
            )
            cur.execute("ALTER TABLE notes DISABLE TRIGGER notes_audit")
            cur.execute(
                "CREATE RULE notes_no_delete AS ON DELETE TO notes "
                "DO INSTEAD NOTHING"
            )
            cur.execute(
                "ALTER TABLE notes ENABLE REPLICA RULE notes_no_delete"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT tgenabled FROM pg_trigger "
                "WHERE tgname = 'notes_audit'"
            )
            self.assertEqual(cur.fetchone()[0], "D")
            cur.execute(
                "SELECT ev_enabled FROM pg_rewrite "
                "WHERE rulename = 'notes_no_delete'"
            )
            self.assertEqual(cur.fetchone()[0], "R")
            # The disabled trigger stays disabled: no audit row.
            cur.execute("INSERT INTO notes VALUES (2, 'after')")
            cur.execute("SELECT id FROM audit")
            self.assertEqual(cur.fetchall(), [])
        self.raw.commit()

    def test_drop_rollback_restores_extended_statistics(self):
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE STATISTICS notes_stats "
                "(dependencies, ndistinct) ON id, body FROM notes"
            )
            cur.execute(
                "ALTER STATISTICS notes_stats SET STATISTICS 500"
            )
            cur.execute(
                "COMMENT ON STATISTICS notes_stats "
                "IS 'planner tuning'"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT s.stxstattarget, "
                "obj_description(s.oid, 'pg_statistic_ext'), "
                "pg_get_statisticsobjdef(s.oid) "
                "FROM pg_statistic_ext s "
                "WHERE s.stxname = 'notes_stats'"
            )
            stattarget, comment, definition = cur.fetchone()
            self.assertEqual(stattarget, 500)
            self.assertEqual(comment, "planner tuning")
            self.assertIn("dependencies", definition)
            self.assertIn("ndistinct", definition)
        self.raw.commit()

    def test_schema_grant_and_default_privileges_are_hashed(self):
        # Live mirror of the shim test: schema grants and default
        # privileges touch no existing table, so they were
        # invisible to canonical() while handing out access to
        # the schema and to every future table in it.
        with self.raw.cursor() as cur:
            cur.execute("DROP SCHEMA IF EXISTS txguard_probe CASCADE")
            cur.execute("CREATE ROLE txguard_reader NOLOGIN")
            cur.execute("CREATE SCHEMA txguard_probe")
            cur.execute(
                "CREATE TABLE txguard_probe.notes "
                "(id int primary key, body text)"
            )
            cur.execute(
                "INSERT INTO txguard_probe.notes VALUES (1, 'keep me')"
            )
        self.raw.commit()
        db = PostgresAdapter(
            os.environ["TXGUARD_TEST_PG_DSN"], schema="txguard_probe"
        )
        try:
            before = db.canonical()
            with self.raw.cursor() as cur:
                cur.execute(
                    "GRANT USAGE, CREATE ON SCHEMA txguard_probe "
                    "TO txguard_reader"
                )
                cur.execute(
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA txguard_probe "
                    "GRANT SELECT ON TABLES TO txguard_reader"
                )
                cur.execute(
                    "COMMENT ON SCHEMA txguard_probe IS 'probe'"
                )
            self.raw.commit()
            self.assertNotEqual(db.canonical(), before)
            state = db._schema_state()
            self.assertIn(
                ["grant", None, None, "txguard_reader", "CREATE", False],
                state["grants"],
            )
            self.assertIn(
                [
                    "default-schema",
                    state["owner"],
                    "r",
                    "txguard_reader",
                    "SELECT",
                    False,
                ],
                state["grants"],
            )
            self.assertEqual(state["comment"], "probe")
        finally:
            db.close()
            with self.raw.cursor() as cur:
                cur.execute("DROP SCHEMA txguard_probe CASCADE")
            self.raw.commit()

    def test_database_grant_and_settings_are_hashed(self):
        # Live mirror of the shim test: database grants and
        # ALTER DATABASE ... SET touch no table or schema, so
        # they were invisible to canonical() while handing out
        # access to the whole database and retuning every
        # future session in it.
        with self.raw.cursor() as cur:
            cur.execute("SELECT current_database()")
            dbname = cur.fetchone()[0]
            cur.execute("CREATE ROLE txguard_reader NOLOGIN")
        self.raw.commit()
        quoted = '"' + dbname.replace('"', '""') + '"'
        try:
            before = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute(
                    f"GRANT CONNECT, CREATE ON DATABASE {quoted} "
                    "TO txguard_reader"
                )
                cur.execute(
                    f"ALTER DATABASE {quoted} "
                    "SET search_path = public, pg_catalog"
                )
                cur.execute(
                    "ALTER ROLE txguard_reader IN DATABASE "
                    f"{quoted} SET statement_timeout = '5s'"
                )
                cur.execute(
                    f"COMMENT ON DATABASE {quoted} IS 'probe'"
                )
                cur.execute(
                    f"ALTER DATABASE {quoted} CONNECTION LIMIT 5"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), before)
            state = self.db._database_state()
            self.assertIn(
                ["txguard_reader", "CREATE", False], state["grants"]
            )
            self.assertIn(
                [None, "search_path=public, pg_catalog"],
                state["settings"],
            )
            self.assertIn(
                ["txguard_reader", "statement_timeout=5s"],
                state["settings"],
            )
            self.assertEqual(state["comment"], "probe")
            self.assertEqual(state["connlimit"], 5)
        finally:
            with self.raw.cursor() as cur:
                cur.execute(
                    f"REVOKE CONNECT, CREATE ON DATABASE {quoted} "
                    "FROM txguard_reader"
                )
                cur.execute(
                    f"ALTER DATABASE {quoted} RESET search_path"
                )
                cur.execute(
                    "ALTER ROLE txguard_reader IN DATABASE "
                    f"{quoted} RESET statement_timeout"
                )
                cur.execute(
                    f"COMMENT ON DATABASE {quoted} IS NULL"
                )
                cur.execute(
                    f"ALTER DATABASE {quoted} CONNECTION LIMIT -1"
                )
            self.raw.commit()

    def test_view_and_routine_state_are_hashed(self):
        # Live mirror of the shim test: replacing a view query,
        # flipping a function to SECURITY DEFINER, creating a
        # materialized view, and dropping a view/function all
        # touch no base table, so they were invisible to
        # canonical() while changing what later readers see and
        # whose privileges a call runs with.
        with self.raw.cursor() as cur:
            cur.execute("CREATE ROLE txguard_reader NOLOGIN")
            cur.execute("CREATE VIEW note_view AS SELECT id FROM notes")
            cur.execute(
                "CREATE FUNCTION note_count() RETURNS bigint "
                "LANGUAGE sql AS 'SELECT count(*) FROM notes'"
            )
        self.raw.commit()
        try:
            before = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute(
                    "CREATE OR REPLACE VIEW note_view "
                    "AS SELECT id, body FROM notes"
                )
                cur.execute(
                    "CREATE OR REPLACE FUNCTION note_count() "
                    "RETURNS bigint LANGUAGE sql SECURITY DEFINER "
                    "AS 'SELECT 999'"
                )
                cur.execute(
                    "CREATE MATERIALIZED VIEW note_mv "
                    "AS SELECT id FROM notes"
                )
                cur.execute("GRANT SELECT ON note_view TO txguard_reader")
                cur.execute(
                    "GRANT EXECUTE ON FUNCTION note_count() "
                    "TO txguard_reader"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), before)
            state = self.db._schema_objects()
            views = {row[0]: row for row in state["views"]}
            self.assertEqual(views["note_view"][1], "v")
            self.assertEqual(views["note_view"][7], ["id", "body"])
            self.assertEqual(views["note_mv"][1], "m")
            routines = {row[0]: row for row in state["routines"]}
            self.assertTrue(routines["note_count"][8])  # prosecdef
            self.assertIn(
                ["view", "note_view", None, "txguard_reader", "SELECT", False],
                state["grants"],
            )
            self.assertIn(
                [
                    "routine",
                    "note_count",
                    "",
                    "txguard_reader",
                    "EXECUTE",
                    False,
                ],
                state["grants"],
            )
            replaced = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute("DROP VIEW note_view")
                cur.execute("DROP FUNCTION note_count()")
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), replaced)
        finally:
            with self.raw.cursor() as cur:
                cur.execute("DROP VIEW IF EXISTS note_view")
                cur.execute("DROP MATERIALIZED VIEW IF EXISTS note_mv")
                cur.execute("DROP FUNCTION IF EXISTS note_count()")
            self.raw.commit()

    def test_sequence_type_and_collation_state_are_hashed(self):
        # Live mirror of the shim test: a standalone sequence,
        # enum, domain, composite type, and collation touch no
        # table column, so creating, altering, granting on, or
        # dropping them was invisible to canonical().
        with self.raw.cursor() as cur:
            cur.execute("CREATE ROLE txguard_reader NOLOGIN")
        self.raw.commit()
        before = self.db.canonical()
        try:
            with self.raw.cursor() as cur:
                cur.execute(
                    "CREATE SEQUENCE order_ids START 100 INCREMENT 5"
                )
                cur.execute(
                    "CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy')"
                )
                cur.execute(
                    "CREATE DOMAIN positive_int AS int "
                    "CHECK (VALUE > 0)"
                )
                cur.execute(
                    "CREATE TYPE addr AS (street text, zip int)"
                )
                cur.execute('CREATE COLLATION ci FROM "C"')
                cur.execute(
                    "GRANT USAGE ON SEQUENCE order_ids "
                    "TO txguard_reader"
                )
                cur.execute(
                    "GRANT USAGE ON TYPE mood TO txguard_reader"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), before)
            state = self.db._schema_objects()
            sequences = {row[0]: row for row in state["sequences"]}
            self.assertEqual(sequences["order_ids"][5], 5)
            types = {row[0]: row for row in state["types"]}
            self.assertEqual(
                types["mood"][29], ["sad", "ok", "happy"]
            )
            self.assertIn("CHECK", types["positive_int"][31][0])
            self.assertEqual(
                [attr.split()[0] for attr in types["addr"][30]],
                ["street", "zip"],
            )
            collations = {row[0]: row for row in state["collations"]}
            self.assertIn("ci", collations)
            self.assertIn(
                [
                    "sequence",
                    "order_ids",
                    None,
                    "txguard_reader",
                    "USAGE",
                    False,
                ],
                state["grants"],
            )
            self.assertIn(
                ["type", "mood", None, "txguard_reader", "USAGE", False],
                state["grants"],
            )
            created = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute("ALTER SEQUENCE order_ids INCREMENT 10")
                cur.execute("ALTER TYPE mood ADD VALUE 'ecstatic'")
                cur.execute(
                    "ALTER DOMAIN positive_int SET DEFAULT 1"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), created)
            altered = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute("DROP SEQUENCE order_ids")
                cur.execute("DROP TYPE mood")
                cur.execute("DROP DOMAIN positive_int")
                cur.execute("DROP TYPE addr")
                cur.execute("DROP COLLATION ci")
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), altered)
            self.assertEqual(self.db.canonical(), before)
        finally:
            with self.raw.cursor() as cur:
                cur.execute("DROP SEQUENCE IF EXISTS order_ids")
                cur.execute("DROP TYPE IF EXISTS mood")
                cur.execute("DROP DOMAIN IF EXISTS positive_int")
                cur.execute("DROP TYPE IF EXISTS addr")
                cur.execute("DROP COLLATION IF EXISTS ci")
            self.raw.commit()

    def test_extension_and_event_trigger_state_are_hashed(self):
        # Live mirror of the shim test: extension members are
        # excluded from the schema hash and the event trigger's
        # function hashes as a routine, so CREATE EXTENSION and
        # the trigger binding, disable, and drop were invisible
        # to canonical().
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE FUNCTION ddl_watch() RETURNS event_trigger "
                "LANGUAGE plpgsql AS $$ BEGIN END $$"
            )
            cur.execute(
                "SELECT name FROM pg_available_extensions "
                "WHERE name IN ('pgcrypto', 'vector') "
                "AND installed_version IS NULL "
                "ORDER BY CASE name WHEN 'pgcrypto' THEN 0 ELSE 1 END "
                "LIMIT 1"
            )
            row = cur.fetchone()
            extension = row[0] if row else None
        self.raw.commit()
        before = self.db.canonical()
        try:
            if extension is not None:
                with self.raw.cursor() as cur:
                    cur.execute(f'CREATE EXTENSION "{extension}"')
                self.raw.commit()
                self.assertNotEqual(self.db.canonical(), before)
                state = self.db._database_objects()
                extensions = {row[0]: row for row in state["extensions"]}
                self.assertIn(extension, extensions)
                self.assertIn("plpgsql", extensions)
            installed = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute(
                    "CREATE EVENT TRIGGER ddl_watch_trg "
                    "ON ddl_command_end "
                    "WHEN TAG IN ('CREATE TABLE') "
                    "EXECUTE FUNCTION ddl_watch()"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), installed)
            state = self.db._database_objects()
            triggers = {row[0]: row for row in state["event_triggers"]}
            self.assertEqual(triggers["ddl_watch_trg"][1], "ddl_command_end")
            self.assertEqual(triggers["ddl_watch_trg"][5], "ddl_watch")
            self.assertEqual(triggers["ddl_watch_trg"][7], "O")
            self.assertEqual(
                triggers["ddl_watch_trg"][8], ["CREATE TABLE"]
            )
            bound = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute(
                    "ALTER EVENT TRIGGER ddl_watch_trg DISABLE"
                )
                cur.execute(
                    "COMMENT ON EVENT TRIGGER ddl_watch_trg "
                    "IS 'probe'"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), bound)
            disabled = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute("DROP EVENT TRIGGER ddl_watch_trg")
                if extension is not None:
                    cur.execute(f'DROP EXTENSION "{extension}"')
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), disabled)
            self.assertEqual(self.db.canonical(), before)
        finally:
            with self.raw.cursor() as cur:
                cur.execute(
                    "DROP EVENT TRIGGER IF EXISTS ddl_watch_trg"
                )
                if extension is not None:
                    cur.execute(
                        f'DROP EXTENSION IF EXISTS "{extension}"'
                    )
                cur.execute("DROP FUNCTION IF EXISTS ddl_watch()")
            self.raw.commit()

    def test_foreign_and_replication_state_are_hashed(self):
        # Live mirror of the shim test: foreign servers, user
        # mappings, publication definitions, and subscriptions
        # touch no table, so creating, repointing, granting on,
        # or dropping them was invisible to canonical().
        before = self.db.canonical()
        try:
            with self.raw.cursor() as cur:
                cur.execute("CREATE FOREIGN DATA WRAPPER dummy_fdw")
                cur.execute(
                    "CREATE SERVER remote1 FOREIGN DATA WRAPPER "
                    "dummy_fdw OPTIONS (host 'example.invalid', "
                    "dbname 'other')"
                )
                cur.execute(
                    "CREATE USER MAPPING FOR CURRENT_USER SERVER "
                    "remote1 OPTIONS (user 'remote_user', "
                    "password 'secret1')"
                )
                cur.execute("CREATE ROLE srv_reader NOLOGIN")
                cur.execute(
                    "GRANT USAGE ON FOREIGN SERVER remote1 "
                    "TO srv_reader"
                )
                cur.execute("CREATE PUBLICATION empty_pub")
                cur.execute(
                    "CREATE SUBSCRIPTION sub1 CONNECTION "
                    "'host=example.invalid dbname=other user=u "
                    "password=p1' PUBLICATION empty_pub WITH "
                    "(connect = false, enabled = false, "
                    "slot_name = NONE)"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), before)
            state = self.db._database_objects()
            servers = {
                row[0]: row for row in state["foreign_servers"]
            }
            self.assertEqual(servers["remote1"][1], "dummy_fdw")
            mappings = [
                row
                for row in state["user_mappings"]
                if row[0] == "remote1"
            ]
            self.assertEqual(len(mappings), 1)
            self.assertTrue(mappings[0][1])
            # Option text, passwords included, never enters the
            # canonical string; only digests do.
            self.assertNotIn("secret1", self.db.canonical())
            self.assertNotIn("password=p1", self.db.canonical())
            publications = {
                row[0]: row for row in state["publications"]
            }
            self.assertTrue(publications["empty_pub"][4])
            subscriptions = {
                row[0]: row for row in state["subscriptions"]
            }
            self.assertEqual(
                subscriptions["sub1"][3], ["empty_pub"]
            )
            self.assertIn(
                [
                    "foreign_server",
                    "remote1",
                    "srv_reader",
                    "USAGE",
                    False,
                ],
                state["grants"],
            )
            installed = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute(
                    "ALTER SERVER remote1 OPTIONS "
                    "(SET host 'elsewhere.invalid')"
                )
                cur.execute(
                    "ALTER USER MAPPING FOR CURRENT_USER SERVER "
                    "remote1 OPTIONS (SET password 'secret2')"
                )
                cur.execute(
                    "ALTER PUBLICATION empty_pub SET "
                    "(publish = 'insert, update')"
                )
                cur.execute(
                    "ALTER SUBSCRIPTION sub1 CONNECTION "
                    "'host=elsewhere.invalid dbname=other "
                    "user=u password=p2'"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), installed)
            altered = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute("DROP SUBSCRIPTION sub1")
                cur.execute("DROP PUBLICATION empty_pub")
                cur.execute("DROP SERVER remote1 CASCADE")
                cur.execute(
                    "DROP FOREIGN DATA WRAPPER dummy_fdw"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), altered)
            # The reader role itself is cluster state, not this
            # database's, so the hash returns to the start.
            self.assertEqual(self.db.canonical(), before)
        finally:
            with self.raw.cursor() as cur:
                cur.execute(
                    "DROP SUBSCRIPTION IF EXISTS sub1"
                )
                cur.execute(
                    "DROP PUBLICATION IF EXISTS empty_pub"
                )
                cur.execute("DROP SERVER IF EXISTS remote1 CASCADE")
                cur.execute(
                    "DROP FOREIGN DATA WRAPPER IF EXISTS dummy_fdw"
                )
                cur.execute("DROP ROLE IF EXISTS srv_reader")
            self.raw.commit()

    def test_operator_search_and_conversion_state_are_hashed(self):
        # Live mirror of the shim test: operators, operator
        # families/classes and their members, text search
        # objects, and conversions define how values compare,
        # search, and convert, and casts, languages, and
        # access methods have no namespace at all, so creating,
        # altering, granting on, or dropping them was invisible
        # to canonical(). A transform needs C functions to
        # create, so it is covered on the shim only.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE FUNCTION eq1(int, int) RETURNS bool "
                "LANGUAGE sql IMMUTABLE AS 'SELECT $1 = $2'"
            )
            cur.execute(
                "CREATE FUNCTION cmp1(int, int) RETURNS int "
                "LANGUAGE sql IMMUTABLE AS 'SELECT $1 - $2'"
            )
            cur.execute(
                "CREATE FUNCTION h1(int) RETURNS int "
                "LANGUAGE sql IMMUTABLE AS 'SELECT $1'"
            )
            cur.execute("CREATE DOMAIN d1 AS int")
        self.raw.commit()
        before = self.db.canonical()
        try:
            with self.raw.cursor() as cur:
                cur.execute(
                    "CREATE OPERATOR public.=== (LEFTARG = int, "
                    "RIGHTARG = int, FUNCTION = public.eq1, "
                    "COMMUTATOR = OPERATOR(public.===))"
                )
                cur.execute(
                    "CREATE OPERATOR FAMILY public.myfam "
                    "USING btree"
                )
                cur.execute(
                    "ALTER OPERATOR FAMILY public.myfam "
                    "USING btree ADD OPERATOR 3 "
                    "public.=== (int, int), "
                    "FUNCTION 1 public.cmp1(int, int)"
                )
                cur.execute(
                    "CREATE OPERATOR CLASS public.myops "
                    "FOR TYPE int USING hash AS "
                    "OPERATOR 1 public.=== (int, int), "
                    "FUNCTION 1 public.h1(int)"
                )
                cur.execute(
                    "CREATE CAST (public.d1 AS text) "
                    "WITH INOUT AS IMPLICIT"
                )
                cur.execute(
                    "CREATE TEXT SEARCH DICTIONARY public.mydict "
                    "(TEMPLATE = simple, StopWords = english)"
                )
                cur.execute(
                    "CREATE TEXT SEARCH CONFIGURATION "
                    "public.mycfg (PARSER = default)"
                )
                cur.execute(
                    "ALTER TEXT SEARCH CONFIGURATION public.mycfg "
                    "ADD MAPPING FOR asciiword WITH public.mydict"
                )
                cur.execute(
                    "CREATE CONVERSION public.myconv "
                    "FOR 'UTF8' TO 'LATIN1' "
                    "FROM pg_catalog.utf8_to_iso8859_1"
                )
                cur.execute(
                    "CREATE TRUSTED LANGUAGE mylang HANDLER "
                    "pg_catalog.plpgsql_call_handler"
                )
                cur.execute("CREATE ROLE lang_reader NOLOGIN")
                cur.execute(
                    "GRANT USAGE ON LANGUAGE mylang "
                    "TO lang_reader"
                )
                cur.execute(
                    "CREATE ACCESS METHOD myam TYPE INDEX "
                    "HANDLER pg_catalog.bthandler"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), before)
            schema = self.db._schema_objects()
            operators = {row[0]: row for row in schema["operators"]}
            self.assertEqual(operators["==="][7], "eq1")
            self.assertEqual(operators["==="][9], "===")
            families = {
                row[0]: row for row in schema["operator_families"]
            }
            self.assertIn(
                "3 integer integer public.===(integer,integer) s -",
                families["myfam"][4],
            )
            classes = {
                row[0]: row for row in schema["operator_classes"]
            }
            self.assertEqual(classes["myops"][1], "hash")
            configs = {
                row[0]: row
                for row in schema["text_search_configurations"]
            }
            self.assertEqual(
                configs["mycfg"][5], ["asciiword 1 public.mydict"]
            )
            objects = self.db._database_objects()
            casts = [
                row for row in objects["casts"] if row[0] == "d1"
            ]
            self.assertEqual(casts[0][5], "i")
            languages = {
                row[0]: row for row in objects["languages"]
            }
            self.assertTrue(languages["mylang"][2])
            self.assertIn(
                ["language", "mylang", "lang_reader", "USAGE", False],
                objects["grants"],
            )
            installed = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute(
                    "ALTER TEXT SEARCH DICTIONARY public.mydict "
                    "(StopWords = '')"
                )
                cur.execute(
                    "COMMENT ON OPERATOR public.=== (int, int) "
                    "IS 'probe'"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), installed)
            altered = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute("DROP ACCESS METHOD myam")
                cur.execute("DROP LANGUAGE mylang")
                cur.execute("DROP CONVERSION public.myconv")
                cur.execute(
                    "DROP TEXT SEARCH CONFIGURATION public.mycfg"
                )
                cur.execute(
                    "DROP TEXT SEARCH DICTIONARY public.mydict"
                )
                cur.execute("DROP CAST (public.d1 AS text)")
                cur.execute(
                    "DROP OPERATOR CLASS public.myops USING hash"
                )
                # Dropping the class leaves its empty family.
                cur.execute(
                    "DROP OPERATOR FAMILY public.myops USING hash"
                )
                cur.execute(
                    "DROP OPERATOR FAMILY public.myfam USING btree"
                )
                cur.execute("DROP OPERATOR public.=== (int, int)")
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), altered)
            # The reader role itself is cluster state, not this
            # database's, so the hash returns to the start.
            self.assertEqual(self.db.canonical(), before)
        finally:
            with self.raw.cursor() as cur:
                cur.execute("DROP ACCESS METHOD IF EXISTS myam")
                cur.execute("DROP LANGUAGE IF EXISTS mylang")
                cur.execute("DROP CONVERSION IF EXISTS public.myconv")
                cur.execute(
                    "DROP TEXT SEARCH CONFIGURATION "
                    "IF EXISTS public.mycfg"
                )
                cur.execute(
                    "DROP TEXT SEARCH DICTIONARY "
                    "IF EXISTS public.mydict"
                )
                cur.execute("DROP CAST IF EXISTS (public.d1 AS text)")
                cur.execute(
                    "DROP OPERATOR CLASS IF EXISTS public.myops "
                    "USING hash"
                )
                cur.execute(
                    "DROP OPERATOR FAMILY IF EXISTS public.myops "
                    "USING hash"
                )
                cur.execute(
                    "DROP OPERATOR FAMILY IF EXISTS public.myfam "
                    "USING btree"
                )
                cur.execute(
                    "DROP OPERATOR IF EXISTS public.=== (int, int)"
                )
                cur.execute("DROP DOMAIN IF EXISTS d1")
                cur.execute("DROP FUNCTION IF EXISTS eq1(int, int)")
                cur.execute("DROP FUNCTION IF EXISTS cmp1(int, int)")
                cur.execute("DROP FUNCTION IF EXISTS h1(int)")
                cur.execute("DROP ROLE IF EXISTS lang_reader")
            self.raw.commit()

    def test_large_object_state_is_hashed(self):
        # Live mirror of the shim test: a large object lives
        # in no schema, so creating one, rewriting its bytes
        # with lo_put, commenting on it, granting SELECT on
        # it, or unlinking it was invisible to canonical().
        before = self.db.canonical()
        oid = None
        try:
            with self.raw.cursor() as cur:
                cur.execute(
                    "SELECT lo_from_bytea(0, 'secret'::bytea)"
                )
                oid = cur.fetchone()[0]
                cur.execute("CREATE ROLE lo_reader NOLOGIN")
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), before)
            objects = self.db._database_objects()
            mine = [
                row
                for row in objects["large_objects"]
                if row[0] == oid
            ]
            self.assertEqual(len(mine), 1)
            self.assertEqual(mine[0][4], 6)
            self.assertIsNotNone(mine[0][3])
            installed = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute(
                    "SELECT lo_put(%s, 0, 'tamper'::bytea)",
                    (oid,),
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), installed)
            tampered = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute(
                    f"COMMENT ON LARGE OBJECT {oid} IS 'probe'"
                )
                cur.execute(
                    f"GRANT SELECT ON LARGE OBJECT {oid} "
                    "TO lo_reader"
                )
            self.raw.commit()
            self.assertNotEqual(self.db.canonical(), tampered)
            self.assertIn(
                ["large_object", str(oid), "lo_reader", "SELECT", False],
                self.db._database_objects()["grants"],
            )
            granted = self.db.canonical()
            with self.raw.cursor() as cur:
                cur.execute("SELECT lo_unlink(%s)", (oid,))
            self.raw.commit()
            oid = None
            self.assertNotEqual(self.db.canonical(), granted)
            # The reader role itself is cluster state, not
            # this database's, so the hash returns to the
            # start.
            self.assertEqual(self.db.canonical(), before)
        finally:
            with self.raw.cursor() as cur:
                if oid is not None:
                    cur.execute("SELECT lo_unlink(%s)", (oid,))
                cur.execute("DROP ROLE IF EXISTS lo_reader")
            self.raw.commit()

    def test_drop_rollback_restores_table_owner(self):
        with self.raw.cursor() as cur:
            cur.execute("CREATE ROLE txguard_owner NOLOGIN")
            cur.execute("CREATE ROLE txguard_reader NOLOGIN")
            cur.execute("ALTER TABLE notes OWNER TO txguard_owner")
            cur.execute("GRANT SELECT ON TABLE notes TO txguard_reader")
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(self.db.get_table("notes"), [{"id": 1, "body": "keep me"}])
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT o.rolname FROM pg_class t "
                "JOIN pg_roles o ON o.oid = t.relowner "
                "WHERE t.relname = 'notes'"
            )
            self.assertEqual(cur.fetchone()[0], "txguard_owner")
            cur.execute(
                "SELECT has_table_privilege('txguard_reader', 'notes', 'SELECT')"
            )
            self.assertEqual(cur.fetchone()[0], True)

    def test_drop_rollback_recreates_serial_and_identity(self):
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE scratch (id BIGSERIAL PRIMARY KEY, body TEXT)"
            )
            cur.execute("INSERT INTO scratch (body) VALUES ('a'), ('b')")
            cur.execute(
                "CREATE TABLE audit (id BIGINT GENERATED BY DEFAULT "
                "AS IDENTITY PRIMARY KEY, note TEXT)"
            )
            cur.execute("INSERT INTO audit (note) VALUES ('x')")
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
            tx.call("db_drop_table", table="audit")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("scratch"),
            [{"id": 1, "body": "a"}, {"id": 2, "body": "b"}],
        )
        # Both sequences came back positioned past the restored
        # rows: default inserts continue instead of colliding.
        with self.raw.cursor() as cur:
            cur.execute(
                "INSERT INTO scratch (body) VALUES ('c') RETURNING id"
            )
            self.assertEqual(cur.fetchone()[0], 3)
            cur.execute(
                "INSERT INTO audit (note) VALUES ('y') RETURNING id"
            )
            self.assertEqual(cur.fetchone()[0], 2)
        self.raw.commit()

    def test_drop_rollback_restores_sequence_grants_and_comment(self):
        # The owned sequence's ACL and comment die with the
        # table: recreated plain, the app role loses USAGE and
        # cannot draw ids while rollback claims hash-identical.
        with self.raw.cursor() as cur:
            cur.execute("CREATE ROLE txguard_reader NOLOGIN")
            cur.execute(
                "CREATE TABLE scratch (id BIGSERIAL PRIMARY KEY, "
                "body TEXT)"
            )
            cur.execute("INSERT INTO scratch (body) VALUES ('a')")
            cur.execute(
                "GRANT USAGE, SELECT ON SEQUENCE scratch_id_seq "
                "TO txguard_reader WITH GRANT OPTION"
            )
            cur.execute(
                "GRANT USAGE ON SEQUENCE scratch_id_seq TO PUBLIC"
            )
            cur.execute(
                "COMMENT ON SEQUENCE scratch_id_seq "
                "IS 'scratch ids'"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT has_sequence_privilege('txguard_reader', "
                "'scratch_id_seq', 'USAGE'), "
                "has_sequence_privilege('txguard_reader', "
                "'scratch_id_seq', 'SELECT'), "
                "has_sequence_privilege('public', "
                "'scratch_id_seq', 'USAGE'), "
                "obj_description('scratch_id_seq'::regclass)"
            )
            self.assertEqual(
                cur.fetchone(), (True, True, True, "scratch ids")
            )
        self.raw.commit()

    def test_drop_rollback_restores_sequence_owner(self):
        # Only a shared sequence can carry an owner apart from
        # the table owner (Postgres refuses to change a linked
        # sequence's owner). A shared sequence rollback recreates
        # came back adapter-owned while rollback claimed
        # hash-identical.
        with self.raw.cursor() as cur:
            cur.execute("CREATE ROLE txguard_seq_owner NOLOGIN")
            cur.execute("CREATE SEQUENCE shared_seq")
            cur.execute(
                "ALTER SEQUENCE shared_seq "
                "OWNER TO txguard_seq_owner"
            )
            cur.execute(
                "CREATE TABLE scratch (id BIGINT PRIMARY KEY "
                "DEFAULT nextval('shared_seq'), body TEXT)"
            )
            cur.execute(
                "INSERT INTO scratch VALUES (1, 'a'), (2, 'b'), "
                "(3, 'c')"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        # Not owned: survives the drop. Drop it from the second
        # connection only after the guard transaction commits,
        # or DROP SEQUENCE waits on the guard connection's lock.
        with self.raw.cursor() as cur:
            cur.execute("DROP SEQUENCE shared_seq")
        self.raw.commit()
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT sequenceowner FROM pg_sequences "
                "WHERE sequencename = 'shared_seq'"
            )
            self.assertEqual(cur.fetchone()[0], "txguard_seq_owner")
        self.raw.commit()

    def test_drop_rollback_restores_identity_sequence_options(self):
        # A tuned, renamed identity sequence came back plain and
        # auto-named on drop-undo: options lost, hash mismatch
        # reported instead of a restore.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE audit (id BIGINT GENERATED BY DEFAULT "
                "AS IDENTITY (START WITH 100 INCREMENT BY 10 "
                "MINVALUE 100 MAXVALUE 100000 CACHE 5 CYCLE) "
                "PRIMARY KEY, note TEXT)"
            )
            cur.execute("ALTER SEQUENCE audit_id_seq RENAME TO audit_ids")
            cur.execute("INSERT INTO audit (note) VALUES ('x'), ('y')")
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="audit")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            [r["id"] for r in self.db.get_table("audit")], [100, 110]
        )
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT pg_get_serial_sequence('audit', 'id')"
            )
            self.assertEqual(cur.fetchone()[0], "public.audit_ids")
            cur.execute(
                "SELECT start_value, increment_by, min_value, "
                "max_value, cache_size, cycle FROM pg_sequences "
                "WHERE sequencename = 'audit_ids'"
            )
            self.assertEqual(
                cur.fetchone(), (100, 10, 100, 100000, 5, True)
            )
            # Positioned past the restored rows, stepping by the
            # captured increment. CACHE 5 preallocates a block per
            # session, so the exact next value depends on cache
            # state; it must land past 110 on the stride.
            cur.execute(
                "INSERT INTO audit (note) VALUES ('z') RETURNING id"
            )
            next_id = cur.fetchone()[0]
            self.assertGreater(next_id, 110)
            self.assertEqual(next_id % 10, 0)
        self.raw.commit()

    def test_non_owned_sequence_advance_and_drop_rollback(self):
        with self.raw.cursor() as cur:
            cur.execute("CREATE SEQUENCE shared_seq")
            cur.execute(
                "CREATE TABLE scratch (id BIGINT PRIMARY KEY "
                "DEFAULT nextval('shared_seq'), body TEXT)"
            )
            # Explicit ids leave the sequence behind the data.
            cur.execute(
                "INSERT INTO scratch VALUES (1, 'a'), (2, 'b'), (3, 'c')"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call(
                "db_delete_rows", table="scratch", where_key="id", where_value=3
            )
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        # Drop the sequence from the second connection only after
        # the guard transaction commits: inside it, DROP SEQUENCE
        # waits on the guard connection's lock and the test hangs.
        # Not owned: the sequence survives the table drop, and
        # nothing then stops dropping it too.
        with self.raw.cursor() as cur:
            cur.execute("DROP SEQUENCE shared_seq")
        self.raw.commit()
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            [r["id"] for r in self.db.get_table("scratch")], [1, 2, 3]
        )
        with self.raw.cursor() as cur:
            # Recreated but still not owned by the column, and
            # positioned past the restored rows.
            cur.execute(
                "SELECT d.deptype FROM pg_depend d "
                "JOIN pg_class s ON s.oid = d.refobjid "
                "WHERE s.relname = 'shared_seq'"
            )
            self.assertEqual(cur.fetchall(), [("n",)])
            cur.execute(
                "INSERT INTO scratch (body) VALUES ('d') RETURNING id"
            )
            self.assertEqual(cur.fetchone()[0], 4)
        self.raw.commit()

    def test_drop_rollback_restores_generated_column(self):
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE priced (id BIGINT PRIMARY KEY, "
                "qty BIGINT, total BIGINT GENERATED ALWAYS AS "
                "(qty * 2) STORED)"
            )
            cur.execute("INSERT INTO priced (id, qty) VALUES (1, 21)")
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="priced")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("priced"),
            [{"id": 1, "qty": 21, "total": 42}],
        )
        with self.raw.cursor() as cur:
            cur.execute(
                "INSERT INTO priced (id, qty) VALUES (2, 5) "
                "RETURNING total"
            )
            self.assertEqual(cur.fetchone()[0], 10)
        self.raw.commit()

    def test_drop_rollback_restores_exact_column_types(self):
        # Array / enum / domain columns report ARRAY /
        # USER-DEFINED in information_schema, which is not DDL:
        # drop-undo used to fail outright. Exact types (and a
        # non-default collation) now come from format_type.
        with self.raw.cursor() as cur:
            cur.execute("CREATE TYPE mood AS ENUM ('happy', 'sad')")
            cur.execute(
                "CREATE DOMAIN positive_int AS integer "
                "CHECK (VALUE > 0)"
            )
            cur.execute(
                "CREATE TABLE items (id BIGINT PRIMARY KEY, "
                "tags TEXT[], state mood, amount positive_int, "
                "code VARCHAR(10), "
                "at TIMESTAMP(3) WITH TIME ZONE, "
                'name TEXT COLLATE "C")'
            )
            cur.execute(
                "INSERT INTO items VALUES (1, '{a,b}', 'happy', 3, "
                "'x', '2026-12-19 10:00:00+00', 'ada')"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="items")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        rows = self.db.get_table("items")
        self.assertEqual(rows[0]["tags"], ["a", "b"])
        self.assertEqual(rows[0]["state"], "happy")
        self.assertEqual(rows[0]["amount"], 3)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT a.attname, format_type(a.atttypid, a.atttypmod), "
                "c.collname FROM pg_attribute a "
                "JOIN pg_class t ON t.oid = a.attrelid "
                "LEFT JOIN pg_collation c ON c.oid = a.attcollation "
                "WHERE t.relname = 'items' AND a.attnum > 0 "
                "ORDER BY a.attnum"
            )
            types = {name: (typ, coll) for name, typ, coll in cur.fetchall()}
            # The domain check is enforced again, not just the name.
            with self.assertRaises(Exception):
                cur.execute(
                    "INSERT INTO items (id, amount) VALUES (2, -1)"
                )
        self.raw.rollback()
        self.assertEqual(types["tags"][0], "text[]")
        self.assertEqual(types["state"][0], "mood")
        self.assertEqual(types["amount"][0], "positive_int")
        self.assertEqual(types["code"][0], "character varying(10)")
        self.assertEqual(types["at"][0], "timestamp(3) with time zone")
        self.assertEqual(types["name"], ("text", "C"))

    def test_drop_rollback_restores_comments(self):
        # Table and column comments die with the table on DROP;
        # drop-undo recreates them with the dependents.
        with self.raw.cursor() as cur:
            cur.execute(
                "COMMENT ON TABLE notes IS 'scratch notes, do not drop'"
            )
            cur.execute(
                "COMMENT ON COLUMN notes.body IS 'the note''s text'"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT obj_description('notes'::regclass), "
                "col_description('notes'::regclass, 2)"
            )
            self.assertEqual(
                cur.fetchone(),
                ("scratch notes, do not drop", "the note's text"),
            )
        self.raw.commit()

    def test_drop_rollback_restores_dependent_comments(self):
        # Index / constraint (primary key included) / trigger /
        # rule / policy comments die with their objects on DROP;
        # drop-undo recreates them with the dependents.
        with self.raw.cursor() as cur:
            cur.execute("CREATE UNIQUE INDEX notes_body_uq ON notes(body)")
            cur.execute(
                "ALTER TABLE notes ADD CONSTRAINT notes_body_check "
                "CHECK (body <> '')"
            )
            cur.execute("CREATE TABLE audit (id BIGINT PRIMARY KEY, note_id BIGINT)")
            cur.execute(
                "CREATE FUNCTION notes_audit_fn() RETURNS trigger AS $$ "
                "BEGIN INSERT INTO audit VALUES (NEW.id, NEW.id); "
                "RETURN NEW; END; $$ LANGUAGE plpgsql"
            )
            cur.execute(
                "CREATE TRIGGER notes_audit AFTER INSERT ON notes "
                "FOR EACH ROW EXECUTE FUNCTION notes_audit_fn()"
            )
            cur.execute(
                "CREATE RULE notes_no_delete AS ON DELETE TO notes "
                "DO INSTEAD NOTHING"
            )
            cur.execute("ALTER TABLE notes ENABLE ROW LEVEL SECURITY")
            cur.execute(
                "CREATE POLICY notes_read ON notes FOR SELECT "
                "USING (body <> 'secret')"
            )
            for statement in (
                "COMMENT ON INDEX notes_body_uq IS 'one note per body'",
                "COMMENT ON CONSTRAINT notes_body_check ON notes "
                "IS 'body is never empty'",
                "COMMENT ON CONSTRAINT notes_pkey ON notes "
                "IS 'the note id'",
                "COMMENT ON TRIGGER notes_audit ON notes "
                "IS 'audits every insert'",
                "COMMENT ON RULE notes_no_delete ON notes "
                "IS 'notes are append-only'",
                "COMMENT ON POLICY notes_read ON notes "
                "IS 'readers never see secrets'",
            ):
                cur.execute(statement)
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT obj_description('notes_body_uq'::regclass), "
                "(SELECT obj_description(oid, 'pg_constraint') "
                "FROM pg_constraint WHERE conname = 'notes_body_check'), "
                "(SELECT obj_description(oid, 'pg_constraint') "
                "FROM pg_constraint WHERE conname = 'notes_pkey'), "
                "(SELECT obj_description(oid, 'pg_trigger') "
                "FROM pg_trigger WHERE tgname = 'notes_audit'), "
                "(SELECT obj_description(oid, 'pg_rewrite') "
                "FROM pg_rewrite WHERE rulename = 'notes_no_delete'), "
                "(SELECT obj_description(oid, 'pg_policy') "
                "FROM pg_policy WHERE polname = 'notes_read')"
            )
            self.assertEqual(
                cur.fetchone(),
                (
                    "one note per body",
                    "body is never empty",
                    "the note id",
                    "audits every insert",
                    "notes are append-only",
                    "readers never see secrets",
                ),
            )
        self.raw.commit()

    def test_drop_rollback_restores_column_settings(self):
        # Non-default storage / compression / statistics die with
        # the table on DROP; drop-undo replays them with the
        # dependents. pglz, not lz4: always compiled in.
        with self.raw.cursor() as cur:
            cur.execute(
                "ALTER TABLE notes ALTER COLUMN body "
                "SET STORAGE EXTERNAL"
            )
            cur.execute(
                "ALTER TABLE notes ALTER COLUMN body "
                "SET COMPRESSION pglz"
            )
            cur.execute(
                "ALTER TABLE notes ALTER COLUMN body "
                "SET STATISTICS 500"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT a.attstorage, a.attcompression, "
                "a.attstattarget FROM pg_attribute a "
                "JOIN pg_class t ON t.oid = a.attrelid "
                "WHERE t.relname = 'notes' AND a.attname = 'body'"
            )
            self.assertEqual(cur.fetchone(), ("e", "p", 500))
        self.raw.commit()

    def test_drop_rollback_restores_table_settings(self):
        # Persistence and storage parameters die with the table on
        # DROP; drop-undo replays them with the dependents. A
        # tablespace / access method needs server setup CI does not
        # have, so the shim tests cover those two.
        with self.raw.cursor() as cur:
            cur.execute("ALTER TABLE notes SET UNLOGGED")
            cur.execute(
                "ALTER TABLE notes SET (fillfactor=70, "
                "autovacuum_enabled=false)"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT relpersistence, reloptions FROM pg_class "
                "WHERE relname = 'notes'"
            )
            persistence, reloptions = cur.fetchone()
        self.raw.commit()
        self.assertEqual(persistence, "u")
        self.assertEqual(
            sorted(reloptions),
            ["autovacuum_enabled=false", "fillfactor=70"],
        )

    def test_drop_rollback_restores_toast_settings(self):
        # toast.* parameters are stored on the toast relation,
        # not the table, so capture used to miss them and a
        # drop-undo reset toast autovacuum tuning while claiming
        # hash-identical.
        with self.raw.cursor() as cur:
            cur.execute(
                "ALTER TABLE notes SET (fillfactor=70, "
                "toast.autovacuum_enabled=false, "
                "toast.autovacuum_vacuum_scale_factor=0.01)"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT toast.reloptions FROM pg_class t "
                "JOIN pg_class toast ON toast.oid = t.reltoastrelid "
                "WHERE t.relname = 'notes'"
            )
            (toast_reloptions,) = cur.fetchone()
        self.raw.commit()
        self.assertEqual(
            sorted(toast_reloptions),
            [
                "autovacuum_enabled=false",
                "autovacuum_vacuum_scale_factor=0.01",
            ],
        )

    def test_drop_rollback_restores_index_options_tablespace(self):
        # A constraint-backed index replays from the constraint
        # definition, which spells neither its storage
        # parameters nor its tablespace, and pg_get_indexdef
        # never spells a plain index's tablespace: both came
        # back at defaults while rollback claimed hash-identical
        # (the plain index) or reported a mismatch it could
        # have restored exactly (the key).
        with self.raw.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS tuned")
            cur.execute(
                "CREATE TABLE tuned (id int, body text, "
                "CONSTRAINT tuned_pk PRIMARY KEY (id) "
                "WITH (fillfactor=70) "
                "USING INDEX TABLESPACE pg_default, "
                "CONSTRAINT tuned_uq UNIQUE (body) "
                "WITH (fillfactor=80))"
            )
            cur.execute(
                "CREATE INDEX tuned_id_idx ON tuned (id) "
                "WITH (fillfactor=60) TABLESPACE pg_default"
            )
            cur.execute("INSERT INTO tuned VALUES (1, 'keep me')")
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="tuned")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT relname, reloptions, "
                "(SELECT spcname FROM pg_tablespace "
                "WHERE oid = reltablespace) FROM pg_class "
                "WHERE relname IN "
                "('tuned_pk', 'tuned_uq', 'tuned_id_idx') "
                "ORDER BY relname"
            )
            rows = cur.fetchall()
            cur.execute("DROP TABLE tuned")
        self.raw.commit()
        self.assertEqual(
            rows,
            [
                # Explicit pg_default normalizes to the
                # database default (reltablespace 0).
                ("tuned_id_idx", ["fillfactor=60"], None),
                ("tuned_pk", ["fillfactor=70"], None),
                ("tuned_uq", ["fillfactor=80"], None),
            ],
        )

    def test_drop_rollback_restores_replica_identity_index(self):
        # Replica identity dies with the table on DROP; drop-undo
        # replays USING INDEX after the index is recreated, or the
        # table comes back DEFAULT and logical replication quietly
        # sends less for updates and deletes.
        with self.raw.cursor() as cur:
            # A replica index column must be NOT NULL.
            cur.execute(
                "ALTER TABLE notes ALTER COLUMN body SET NOT NULL"
            )
            cur.execute(
                "CREATE UNIQUE INDEX notes_body_key ON notes (body)"
            )
            cur.execute(
                "ALTER TABLE notes REPLICA IDENTITY "
                "USING INDEX notes_body_key"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT t.relreplident, ric.relname FROM pg_class t "
                "LEFT JOIN pg_index ri ON ri.indrelid = t.oid "
                "AND ri.indisreplident "
                "LEFT JOIN pg_class ric ON ric.oid = ri.indexrelid "
                "WHERE t.relname = 'notes'"
            )
            self.assertEqual(cur.fetchone(), ("i", "notes_body_key"))
        self.raw.commit()

    def test_drop_rollback_restores_partitioning_and_inheritance(self):
        # A dropped partition recreated plain leaves its parent,
        # and dropping a partitioned table takes its partitions
        # with it. Both reattach with their bounds; an inheritance
        # child re-inherits, so parent queries see the rows again.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE events (id BIGINT PRIMARY KEY, "
                "body TEXT) PARTITION BY RANGE (id)"
            )
            cur.execute(
                "CREATE TABLE events_a PARTITION OF events "
                "FOR VALUES FROM (0) TO (10)"
            )
            cur.execute("INSERT INTO events VALUES (1, 'keep me')")
            cur.execute(
                "CREATE TABLE legacy (id BIGINT PRIMARY KEY, "
                "body TEXT)"
            )
            cur.execute(
                "CREATE TABLE legacy_child () INHERITS (legacy)"
            )
            cur.execute(
                "INSERT INTO legacy_child VALUES (1, 'child row')"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events_a")
            tx.call("db_drop_table", table="legacy_child")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("events"),
            [{"id": 1, "body": "keep me"}],
        )
        self.assertEqual(
            self.db.get_table("legacy"),
            [{"id": 1, "body": "child row"}],
        )
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("events"),
            [{"id": 1, "body": "keep me"}],
        )
        with self.raw.cursor() as cur:
            # Routing works again, into the reattached partition.
            cur.execute(
                "INSERT INTO events VALUES (2, 'routed') "
                "RETURNING tableoid::regclass::text"
            )
            self.assertEqual(cur.fetchone()[0], "events_a")
            cur.execute(
                "SELECT pg_get_partkeydef(oid) FROM pg_class "
                "WHERE relname = 'events'"
            )
            self.assertEqual(cur.fetchone()[0], "RANGE (id)")
        self.raw.commit()

    def test_drop_rollback_reattaches_partition_index(self):
        # A partitioned index deparses ON ONLY and its partition
        # indexes attach through pg_inherits. Drop-undo used to
        # recreate the parent index invalid and the partition
        # index standalone, unattached, while claiming
        # hash-identical; a unique one would stop enforcing
        # uniqueness across partitions.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE events (id BIGINT PRIMARY KEY, "
                "body TEXT) PARTITION BY RANGE (id)"
            )
            cur.execute(
                "CREATE TABLE events_a PARTITION OF events "
                "FOR VALUES FROM (0) TO (10)"
            )
            cur.execute("INSERT INTO events VALUES (1, 'keep me')")
            cur.execute(
                # Unique on a partitioned table must include
                # the partition key.
                "CREATE UNIQUE INDEX events_body_idx "
                "ON events (body, id)"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT pix.relname, ix.relname, idx.indisvalid "
                "FROM pg_inherits inh "
                "JOIN pg_class ix ON ix.oid = inh.inhrelid "
                "JOIN pg_class pix ON pix.oid = inh.inhparent "
                "JOIN pg_index idx ON idx.indexrelid = pix.oid "
                "WHERE pix.relname = 'events_body_idx'"
            )
            rows = cur.fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], "events_body_idx")
            self.assertTrue(rows[0][2])
        self.raw.commit()

    def test_drop_rollback_invalid_index_not_claimed_restored(self):
        # A failed CREATE UNIQUE INDEX CONCURRENTLY leaves an
        # invalid, not-ready index enforcing nothing, duplicates
        # included. Drop-undo used to replay its definition,
        # watch the unique build fail on the restored rows, and
        # still claim hash-identical. It is now left absent and
        # the mismatch is reported.
        with self.raw.cursor() as cur:
            cur.execute("INSERT INTO notes VALUES (2, 'keep me')")
        self.raw.commit()
        # CONCURRENTLY cannot run inside a transaction block;
        # on the transactional connection it errors before
        # building anything and leaves no invalid index behind.
        import psycopg

        with psycopg.connect(
            os.environ["TXGUARD_TEST_PG_DSN"], autocommit=True
        ) as auto:
            with auto.cursor() as cur:
                with self.assertRaises(Exception):
                    cur.execute(
                        "CREATE UNIQUE INDEX CONCURRENTLY "
                        "notes_body_uq ON notes (body)"
                    )
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT idx.indisvalid, idx.indisready "
                "FROM pg_index idx "
                "JOIN pg_class ix ON ix.oid = idx.indexrelid "
                "WHERE ix.relname = 'notes_body_uq'"
            )
            self.assertEqual(cur.fetchone(), (False, False))
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        self.assertEqual(
            self.db.get_table("notes"),
            [
                {"id": 1, "body": "keep me"},
                {"id": 2, "body": "keep me"},
            ],
        )
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM pg_class "
                "WHERE relname = 'notes_body_uq'"
            )
            self.assertIsNone(cur.fetchone())
        self.raw.commit()

    def test_drop_rollback_parent_only_row_security(self):
        # Row security enabled / forced on the partitioned parent
        # alone (ALTER TABLE ONLY), partition deliberately left
        # disabled. Replaying the parent's flags without ONLY
        # recurses into the reattached partition and flips it, so
        # rollback reported a mismatch it could have restored
        # exactly. Policies of the same name on parent and
        # partition are per-table and both come back.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE events (id BIGINT PRIMARY KEY, "
                "body TEXT) PARTITION BY RANGE (id)"
            )
            cur.execute(
                "CREATE TABLE events_a PARTITION OF events "
                "FOR VALUES FROM (0) TO (10)"
            )
            cur.execute("INSERT INTO events VALUES (1, 'keep me')")
            cur.execute(
                "CREATE POLICY events_read ON events FOR SELECT "
                "USING (body <> 'secret')"
            )
            cur.execute(
                "CREATE POLICY events_read ON events_a FOR SELECT "
                "USING (body <> 'secret')"
            )
            cur.execute(
                "ALTER TABLE ONLY events "
                "ENABLE ROW LEVEL SECURITY"
            )
            cur.execute(
                "ALTER TABLE ONLY events "
                "FORCE ROW LEVEL SECURITY"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("events"),
            [{"id": 1, "body": "keep me"}],
        )
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT relname, relrowsecurity, "
                "relforcerowsecurity FROM pg_class "
                "WHERE relname IN ('events', 'events_a') "
                "ORDER BY relname"
            )
            self.assertEqual(
                cur.fetchall(),
                [("events", True, True), ("events_a", False, False)],
            )
            cur.execute(
                "SELECT tablename, policyname FROM pg_policies "
                "WHERE tablename IN ('events', 'events_a') "
                "ORDER BY tablename"
            )
            self.assertEqual(
                cur.fetchall(),
                [
                    ("events", "events_read"),
                    ("events_a", "events_read"),
                ],
            )
        self.raw.commit()

    def test_drop_rollback_parent_only_table_settings(self):
        # Column storage / statistics tuned on the partitioned
        # parent alone (ALTER TABLE ONLY; without ONLY they
        # propagate to partitions), replica identity FULL on
        # the parent, partition left at defaults. Replaying
        # the parent's settings without ONLY flipped the
        # reattached partition to the parent's tuning, so
        # rollback reported a mismatch it could have restored
        # exactly.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE events (id BIGINT PRIMARY KEY, "
                "body TEXT) PARTITION BY RANGE (id)"
            )
            cur.execute(
                "CREATE TABLE events_a PARTITION OF events "
                "FOR VALUES FROM (0) TO (10)"
            )
            cur.execute("INSERT INTO events VALUES (1, 'keep me')")
            cur.execute(
                "ALTER TABLE ONLY events ALTER COLUMN body "
                "SET STORAGE EXTERNAL"
            )
            cur.execute(
                "ALTER TABLE ONLY events ALTER COLUMN body "
                "SET STATISTICS 500"
            )
            cur.execute(
                "ALTER TABLE events REPLICA IDENTITY FULL"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("events"),
            [{"id": 1, "body": "keep me"}],
        )
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT c.relname, a.attstorage, "
                "a.attstattarget, c.relreplident "
                "FROM pg_class c "
                "JOIN pg_attribute a ON a.attrelid = c.oid "
                "AND a.attname = 'body' "
                "WHERE c.relname IN ('events', 'events_a') "
                "ORDER BY c.relname"
            )
            self.assertEqual(
                cur.fetchall(),
                [
                    ("events", "e", 500, "f"),
                    ("events_a", "x", -1, "d"),
                ],
            )
        self.raw.commit()

    def test_drop_rollback_restores_publication_membership(self):
        # Explicit publication membership dies with the table;
        # drop-undo re-adds it with its row filter and column
        # list, or the recreated table silently stops
        # replicating (or replicates more than it did).
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE PUBLICATION notes_pub FOR TABLE notes "
                "(id, body) WHERE (id > 0)"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="notes")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT attnames, rowfilter "
                "FROM pg_publication_tables "
                "WHERE pubname = 'notes_pub' AND tablename = 'notes'"
            )
            attnames, rowfilter = cur.fetchone()
        self.raw.commit()
        self.assertEqual(sorted(attnames), ["body", "id"])
        self.assertIn("id > 0", rowfilter)

    def test_drop_rollback_restores_validated_partition_clone(self):
        # Check constraint NOT VALID on the partitioned parent,
        # validated on the partition alone. Replaying the
        # parent constraint recreates the clone NOT VALID, and
        # the clone's own captured definition then collides
        # with it, so the validated clone used to come back
        # unvalidated. Clones replay VALIDATE CONSTRAINT
        # instead of ADD CONSTRAINT.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE events (id BIGINT PRIMARY KEY, "
                "body TEXT) PARTITION BY RANGE (id)"
            )
            cur.execute(
                "CREATE TABLE events_a PARTITION OF events "
                "FOR VALUES FROM (0) TO (10)"
            )
            cur.execute("INSERT INTO events VALUES (1, 'keep me')")
            cur.execute(
                "ALTER TABLE events ADD CONSTRAINT "
                "events_body_nonempty CHECK (body <> '') NOT VALID"
            )
            cur.execute(
                "ALTER TABLE events_a VALIDATE CONSTRAINT "
                "events_body_nonempty"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT t.relname, c.convalidated, "
                "c.conislocal, c.coninhcount "
                "FROM pg_constraint c "
                "JOIN pg_class t ON t.oid = c.conrelid "
                "WHERE c.conname = 'events_body_nonempty' "
                "ORDER BY t.relname"
            )
            self.assertEqual(
                cur.fetchall(),
                [
                    ("events", False, True, 0),
                    ("events_a", True, False, 1),
                ],
            )
        self.raw.commit()

    def test_drop_rollback_restores_merged_local_check(self):
        # Check constraint added validated on the inheritance
        # child first, then NOT VALID on the parent: Postgres
        # merges them, so the child's constraint stays local
        # and validated with coninhcount 1. Drop-undo
        # re-inherited before replaying dependents, and
        # INHERIT refuses a child missing the parent's check
        # constraint, so the re-inherit failed and the merged
        # constraint came back purely local. Inherited check
        # constraints now replay their definition before the
        # re-inherit, which merges it back in.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE legacy "
                "(id BIGINT PRIMARY KEY, body TEXT)"
            )
            cur.execute(
                "CREATE TABLE legacy_child () INHERITS (legacy)"
            )
            cur.execute(
                "INSERT INTO legacy_child VALUES (1, 'keep me')"
            )
            cur.execute(
                "ALTER TABLE legacy_child ADD CONSTRAINT "
                "legacy_body_nonempty CHECK (body <> '')"
            )
            cur.execute(
                "ALTER TABLE legacy ADD CONSTRAINT "
                "legacy_body_nonempty CHECK (body <> '') NOT VALID"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="legacy_child")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT t.relname, c.convalidated, "
                "c.conislocal, c.coninhcount "
                "FROM pg_constraint c "
                "JOIN pg_class t ON t.oid = c.conrelid "
                "WHERE c.conname = 'legacy_body_nonempty' "
                "ORDER BY t.relname"
            )
            self.assertEqual(
                cur.fetchall(),
                [
                    ("legacy", False, True, 0),
                    ("legacy_child", True, True, 1),
                ],
            )
        self.raw.commit()

    def test_drop_rollback_restores_partition_local_fk(self):
        # Foreign key added NOT VALID on the partition first,
        # then the same-named FK on the partitioned parent:
        # Postgres does not merge a NOT VALID local FK, so the
        # clone takes an auto-generated name and the local FK
        # stays unlinked. Drop-undo attached first, creating
        # the clone under the parent name, and the local FK's
        # ADD then collided and was swallowed. It now replays
        # before the reattach.
        with self.raw.cursor() as cur:
            cur.execute(
                "CREATE TABLE events (id BIGINT, ref_id BIGINT) "
                "PARTITION BY RANGE (id)"
            )
            cur.execute(
                "CREATE TABLE events_a PARTITION OF events "
                "FOR VALUES FROM (0) TO (10)"
            )
            cur.execute("INSERT INTO events VALUES (1, 1)")
            cur.execute(
                "ALTER TABLE events_a ADD CONSTRAINT "
                "events_ref_fk FOREIGN KEY (ref_id) "
                "REFERENCES users(id) NOT VALID"
            )
            cur.execute(
                "ALTER TABLE events ADD CONSTRAINT "
                "events_ref_fk FOREIGN KEY (ref_id) "
                "REFERENCES users(id)"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="events")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT t.relname, c.conname, c.convalidated, "
                "c.conparentid <> 0 "
                "FROM pg_constraint c "
                "JOIN pg_class t ON t.oid = c.conrelid "
                "WHERE c.contype = 'f' "
                "ORDER BY t.relname, c.conname"
            )
            self.assertEqual(
                cur.fetchall(),
                [
                    ("events", "events_ref_fk", True, False),
                    (
                        "events_a",
                        "events_a_ref_id_fkey",
                        True,
                        True,
                    ),
                    ("events_a", "events_ref_fk", False, False),
                ],
            )
        self.raw.commit()

    def test_drop_rollback_restores_partition_constraint_names(self):
        # Constraint naming on a partition is replay-order
        # dependent: a local unique / exclusion constraint
        # named like the auto-generated name a parent unique
        # clone would take pushes the clone to a suffixed
        # name, and a unique / validated FK that predated the
        # attach merges into the clone under its custom name.
        # Attaching first lost the local constraint to a name
        # collision and recreated custom-named clones under
        # auto-generated or parent names. Both now replay
        # before the reattach.
        scenarios = [
            (
                "ALTER TABLE events_a ADD CONSTRAINT "
                "events_a_id_k_key UNIQUE (email)",
                "ALTER TABLE events ADD CONSTRAINT events_uq "
                "UNIQUE (id, k)",
                [
                    ("events_a_id_k_key", "u", False),
                    ("events_a_id_k_key1", "u", True),
                ],
            ),
            (
                "ALTER TABLE events_a ADD CONSTRAINT "
                "events_a_id_k_key EXCLUDE USING gist "
                "(int8range(id, id + 1) WITH &&)",
                "ALTER TABLE events ADD CONSTRAINT events_uq "
                "UNIQUE (id, k)",
                [
                    ("events_a_id_k_key", "x", False),
                    ("events_a_id_k_key1", "u", True),
                ],
            ),
            (
                "ALTER TABLE events_a ADD CONSTRAINT myuq "
                "UNIQUE (id, k)",
                "ALTER TABLE events ADD CONSTRAINT events_uq "
                "UNIQUE (id, k)",
                [("myuq", "u", True)],
            ),
            (
                "ALTER TABLE events_a ADD CONSTRAINT myfk "
                "FOREIGN KEY (ref_id) REFERENCES users(id)",
                "ALTER TABLE events ADD CONSTRAINT events_fk "
                "FOREIGN KEY (ref_id) REFERENCES users(id)",
                [("myfk", "f", True)],
            ),
        ]
        for local_statement, parent_statement, expected in scenarios:
            for drop in ("events_a", "events"):
                with self.subTest(
                    local=local_statement, drop=drop
                ):
                    with self.raw.cursor() as cur:
                        cur.execute(
                            "DROP TABLE IF EXISTS events CASCADE"
                        )
                        cur.execute(
                            "CREATE TABLE events (id BIGINT, "
                            "k BIGINT, email TEXT, "
                            "ref_id BIGINT) "
                            "PARTITION BY RANGE (k)"
                        )
                        cur.execute(
                            "CREATE TABLE events_a PARTITION OF "
                            "events FOR VALUES FROM (0) TO (10)"
                        )
                        cur.execute(
                            "INSERT INTO events VALUES "
                            "(1, 1, 'a@x', 1)"
                        )
                        cur.execute(local_statement)
                        cur.execute(parent_statement)
                    self.raw.commit()
                    with self.guard.transaction() as tx:
                        tx.call("db_drop_table", table=drop)
                    report = tx.rollback()
                    self.assertTrue(
                        report.hash_match, report.conflicts
                    )
                    with self.raw.cursor() as cur:
                        cur.execute(
                            "SELECT c.conname, c.contype, "
                            "c.conparentid <> 0 "
                            "FROM pg_constraint c "
                            "JOIN pg_class t "
                            "ON t.oid = c.conrelid "
                            "WHERE t.relname = 'events_a' "
                            "ORDER BY c.conname"
                        )
                        self.assertEqual(
                            cur.fetchall(), expected
                        )
                    self.raw.commit()

    def test_drop_rollback_restores_partition_index_names(self):
        # Plain-index naming on a partition is replay-order
        # dependent: a local index named like the
        # auto-generated name a partitioned parent index clone
        # would take pushes the clone to a suffixed name, and
        # a plain or unique index that predated the attach
        # merges into the clone under its custom name.
        # Attaching first lost the local index to a name
        # collision and left the clone duplicated standalone,
        # or recreated a custom-named clone auto-named with
        # the custom index standalone beside it. A partition's
        # plain indexes now replay before the reattach.
        scenarios = [
            (
                "CREATE INDEX events_a_ref_id_idx "
                "ON events_a (email)",
                "CREATE INDEX events_ref_idx "
                "ON events (ref_id)",
                [
                    ("events_a_ref_id_idx", None),
                    ("events_a_ref_id_idx1", "events_ref_idx"),
                ],
            ),
            (
                "CREATE INDEX myidx ON events_a (ref_id)",
                "CREATE INDEX events_ref_idx "
                "ON events (ref_id)",
                [("myidx", "events_ref_idx")],
            ),
            (
                "CREATE UNIQUE INDEX myuq_idx "
                "ON events_a (id, k)",
                "CREATE UNIQUE INDEX events_uq_idx "
                "ON events (id, k)",
                [("myuq_idx", "events_uq_idx")],
            ),
        ]
        for local_statement, parent_statement, expected in scenarios:
            for drop in ("events_a", "events"):
                with self.subTest(
                    local=local_statement, drop=drop
                ):
                    with self.raw.cursor() as cur:
                        cur.execute(
                            "DROP TABLE IF EXISTS events CASCADE"
                        )
                        cur.execute(
                            "CREATE TABLE events (id BIGINT, "
                            "k BIGINT, email TEXT, "
                            "ref_id BIGINT) "
                            "PARTITION BY RANGE (k)"
                        )
                        cur.execute(
                            "CREATE TABLE events_a PARTITION OF "
                            "events FOR VALUES FROM (0) TO (10)"
                        )
                        cur.execute(
                            "INSERT INTO events VALUES "
                            "(1, 1, 'a@x', 1)"
                        )
                        cur.execute(local_statement)
                        cur.execute(parent_statement)
                    self.raw.commit()
                    with self.guard.transaction() as tx:
                        tx.call("db_drop_table", table=drop)
                    report = tx.rollback()
                    self.assertTrue(
                        report.hash_match, report.conflicts
                    )
                    with self.raw.cursor() as cur:
                        cur.execute(
                            "SELECT ix.relname, pix.relname "
                            "FROM pg_index i "
                            "JOIN pg_class t "
                            "ON t.oid = i.indrelid "
                            "JOIN pg_class ix "
                            "ON ix.oid = i.indexrelid "
                            "LEFT JOIN pg_inherits inh "
                            "ON inh.inhrelid = ix.oid "
                            "LEFT JOIN pg_class pix "
                            "ON pix.oid = inh.inhparent "
                            "WHERE t.relname = 'events_a' "
                            "ORDER BY ix.relname"
                        )
                        self.assertEqual(
                            cur.fetchall(), expected
                        )
                    self.raw.commit()

    def test_drop_rollback_restores_pk_names(self):
        # CREATE TABLE recreated the primary key unnamed, so a
        # custom-named key (plain table, parent, a clone that
        # predated the attach or was renamed after it) came
        # back under the auto-generated name, and a clone
        # pushed to a suffixed name by a local index occupying
        # the auto-generated one recreated its index under the
        # plain name, so the local index's replay collided and
        # it was lost. The captured name is now spelled in
        # CREATE TABLE; a name a human took for another
        # relation after the drop falls back to unnamed and
        # reports a mismatch instead of crashing the restore.
        scenarios = [
            (
                [
                    "CREATE TABLE events (id BIGINT, k BIGINT, "
                    "CONSTRAINT events_pk PRIMARY KEY (id, k)) "
                    "PARTITION BY RANGE (k)",
                    "CREATE TABLE events_a (id BIGINT, "
                    "k BIGINT, CONSTRAINT my_pk "
                    "PRIMARY KEY (id, k))",
                    "ALTER TABLE events ATTACH PARTITION "
                    "events_a FOR VALUES FROM (0) TO (10)",
                ],
                [("events", "events_pk"), ("events_a", "my_pk")],
            ),
            (
                [
                    "CREATE TABLE events (id BIGINT, k BIGINT, "
                    "CONSTRAINT events_pk PRIMARY KEY (id, k)) "
                    "PARTITION BY RANGE (k)",
                    "CREATE TABLE events_a PARTITION OF events "
                    "FOR VALUES FROM (0) TO (10)",
                    "ALTER TABLE events_a RENAME CONSTRAINT "
                    "events_a_pkey TO my_pk",
                ],
                [("events", "events_pk"), ("events_a", "my_pk")],
            ),
            (
                [
                    "CREATE TABLE events (id BIGINT, k BIGINT) "
                    "PARTITION BY RANGE (k)",
                    "CREATE TABLE events_a PARTITION OF events "
                    "FOR VALUES FROM (0) TO (10)",
                    "CREATE INDEX events_a_pkey "
                    "ON events_a (id)",
                    "ALTER TABLE events ADD PRIMARY KEY (id, k)",
                ],
                [
                    ("events", "events_pkey"),
                    ("events_a", "events_a_pkey1"),
                ],
            ),
        ]
        for setup, expected in scenarios:
            for drop in ("events_a", "events"):
                with self.subTest(setup=setup, drop=drop):
                    with self.raw.cursor() as cur:
                        cur.execute(
                            "DROP TABLE IF EXISTS events CASCADE"
                        )
                        for statement in setup:
                            cur.execute(statement)
                        cur.execute(
                            "INSERT INTO events VALUES (1, 1)"
                        )
                    self.raw.commit()
                    with self.guard.transaction() as tx:
                        tx.call("db_drop_table", table=drop)
                    report = tx.rollback()
                    self.assertTrue(
                        report.hash_match, report.conflicts
                    )
                    with self.raw.cursor() as cur:
                        cur.execute(
                            "SELECT t.relname, c.conname "
                            "FROM pg_constraint c "
                            "JOIN pg_class t "
                            "ON t.oid = c.conrelid "
                            "WHERE c.contype = 'p' "
                            "AND t.relname LIKE 'events%' "
                            "ORDER BY t.relname"
                        )
                        self.assertEqual(
                            cur.fetchall(), expected
                        )
                        if expected[1][1] == "events_a_pkey1":
                            cur.execute(
                                "SELECT indexrelid::regclass::text "
                                "FROM pg_index "
                                "WHERE indrelid = "
                                "'events_a'::regclass "
                                "ORDER BY 1"
                            )
                            self.assertEqual(
                                [
                                    row[0]
                                    for row in cur.fetchall()
                                ],
                                [
                                    "events_a_pkey",
                                    "events_a_pkey1",
                                ],
                            )
                    self.raw.commit()
        # Plain custom name, and the human-taken-name fallback.
        with self.raw.cursor() as cur:
            cur.execute(
                "DROP TABLE IF EXISTS other, scratch CASCADE"
            )
            cur.execute(
                "CREATE TABLE scratch (id BIGINT, "
                "CONSTRAINT my_pk PRIMARY KEY (id))"
            )
            cur.execute("CREATE TABLE other (id BIGINT)")
            cur.execute("INSERT INTO scratch VALUES (1)")
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        with self.raw.cursor() as cur:
            cur.execute("CREATE INDEX my_pk ON other (id)")
        self.raw.commit()
        report = tx.rollback()
        self.assertFalse(report.hash_match)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT conname FROM pg_constraint "
                "WHERE conrelid = 'scratch'::regclass "
                "AND contype = 'p'"
            )
            self.assertEqual(
                cur.fetchall(), [("scratch_pkey",)]
            )
            cur.execute("SELECT id FROM scratch")
            self.assertEqual(cur.fetchall(), [(1,)])
            cur.execute("DROP TABLE other, scratch CASCADE")
        self.raw.commit()

    def test_drop_rollback_restores_subpartition_index_names(self):
        # A subpartitioned partition's partitioned index is
        # itself a clone of the parent index, deparsed ON
        # ONLY and invalid until its leaf indexes attach.
        # Replaying it with the dependents, after the
        # reattach, left the fresh auto-named clone the
        # attach created in place and the captured index
        # invalid and standalone beside it (renamed clone,
        # pre-attach merge, and clone suffixed past a local
        # partitioned index occupying the auto-generated
        # name, whose leaf indexes the fresh clone adopted).
        # It now replays before the reattach with its leaf
        # indexes attached first, which is the order
        # Postgres needs to adopt it under its captured
        # name. Dropping the parent already restored
        # exactly and still does.
        attached = [
            "CREATE TABLE events (id BIGINT, k BIGINT) "
            "PARTITION BY RANGE (k)",
            "CREATE TABLE events_a PARTITION OF events "
            "FOR VALUES FROM (0) TO (10) "
            "PARTITION BY RANGE (id)",
            "CREATE TABLE events_a1 PARTITION OF events_a "
            "FOR VALUES FROM (0) TO (100)",
            "CREATE TABLE events_a2 PARTITION OF events_a "
            "FOR VALUES FROM (100) TO (200)",
        ]
        scenarios = [
            attached
            + [
                "CREATE INDEX events_id_idx ON events (id)",
                "ALTER INDEX events_a_id_idx "
                "RENAME TO my_mid_idx",
            ],
            [
                "CREATE TABLE events (id BIGINT, k BIGINT) "
                "PARTITION BY RANGE (k)",
                "CREATE INDEX events_id_idx ON events (id)",
                "CREATE TABLE events_a (id BIGINT, "
                "k BIGINT) PARTITION BY RANGE (id)",
                "CREATE TABLE events_a1 PARTITION OF "
                "events_a FOR VALUES FROM (0) TO (100)",
                "CREATE TABLE events_a2 PARTITION OF "
                "events_a FOR VALUES FROM (100) TO (200)",
                "CREATE INDEX my_mid_idx ON events_a (id)",
                "ALTER TABLE events ATTACH PARTITION "
                "events_a FOR VALUES FROM (0) TO (10)",
            ],
            attached
            + [
                "CREATE INDEX events_a_id_idx "
                "ON events_a (k)",
                "CREATE INDEX events_id_idx ON events (id)",
            ],
            attached
            + [
                "CREATE UNIQUE INDEX events_uq_idx "
                "ON events (id, k)",
                "ALTER INDEX events_a_id_k_idx "
                "RENAME TO my_uq_idx",
            ],
        ]
        for setup in scenarios:
            for drop in ("events_a", "events"):
                with self.subTest(setup=setup, drop=drop):
                    with self.raw.cursor() as cur:
                        cur.execute(
                            "DROP TABLE IF EXISTS events CASCADE"
                        )
                        for statement in setup:
                            cur.execute(statement)
                        cur.execute(
                            "INSERT INTO events VALUES "
                            "(1, 1), (150, 2)"
                        )
                        cur.execute(
                            "SELECT t.relname, ix.relname, "
                            "ix.relkind, i.indisvalid, "
                            "pix.relname FROM pg_index i "
                            "JOIN pg_class t "
                            "ON t.oid = i.indrelid "
                            "JOIN pg_class ix "
                            "ON ix.oid = i.indexrelid "
                            "LEFT JOIN pg_inherits inh "
                            "ON inh.inhrelid = ix.oid "
                            "LEFT JOIN pg_class pix "
                            "ON pix.oid = inh.inhparent "
                            "WHERE t.relname LIKE 'events%' "
                            "ORDER BY t.relname, ix.relname"
                        )
                        expected = cur.fetchall()
                    self.raw.commit()
                    with self.guard.transaction() as tx:
                        tx.call("db_drop_table", table=drop)
                    report = tx.rollback()
                    self.assertTrue(
                        report.hash_match, report.conflicts
                    )
                    with self.raw.cursor() as cur:
                        cur.execute(
                            "SELECT t.relname, ix.relname, "
                            "ix.relkind, i.indisvalid, "
                            "pix.relname FROM pg_index i "
                            "JOIN pg_class t "
                            "ON t.oid = i.indrelid "
                            "JOIN pg_class ix "
                            "ON ix.oid = i.indexrelid "
                            "LEFT JOIN pg_inherits inh "
                            "ON inh.inhrelid = ix.oid "
                            "LEFT JOIN pg_class pix "
                            "ON pix.oid = inh.inhparent "
                            "WHERE t.relname LIKE 'events%' "
                            "ORDER BY t.relname, ix.relname"
                        )
                        self.assertEqual(
                            cur.fetchall(), expected
                        )
                        cur.execute(
                            "SELECT * FROM events ORDER BY id"
                        )
                        self.assertEqual(
                            cur.fetchall(),
                            [(1, 1), (150, 2)],
                        )
                    self.raw.commit()

    def test_drop_rollback_restores_sequence_publication(self):
        # An owned sequence explicitly added to a publication
        # dies with its table; drop-undo re-adds the recreated
        # sequence, or its values silently stop replicating.
        # Sequences join publications only in Postgres 19.
        with self.raw.cursor() as cur:
            cur.execute("SELECT current_setting('server_version_num')")
            if int(cur.fetchone()[0]) < 190000:
                self.skipTest("sequences in publications need Postgres 19")
            cur.execute(
                "CREATE TABLE scratch (id BIGSERIAL PRIMARY KEY, "
                "body TEXT)"
            )
            cur.execute("INSERT INTO scratch (body) VALUES ('keep me')")
            cur.execute(
                "CREATE PUBLICATION seq_pub "
                "FOR SEQUENCE scratch_id_seq"
            )
        self.raw.commit()
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="scratch")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        with self.raw.cursor() as cur:
            cur.execute(
                "SELECT sequencename FROM pg_publication_sequences "
                "WHERE pubname = 'seq_pub'"
            )
            self.assertEqual(
                [r[0] for r in cur.fetchall()], ["scratch_id_seq"]
            )
        self.raw.commit()

    def test_drop_rollback_recreates_foreign_table(self):
        # file_fdw over a program: the definition (server +
        # options) is captured, drop-undo recreates it, and
        # the rows read back from the remote side unchanged.
        with self.raw.cursor() as cur:
            cur.execute("CREATE EXTENSION IF NOT EXISTS file_fdw")
            cur.execute(
                "CREATE SERVER txguard_fs "
                "FOREIGN DATA WRAPPER file_fdw"
            )
            cur.execute(
                "CREATE FOREIGN TABLE ext (id BIGINT, name TEXT) "
                "SERVER txguard_fs OPTIONS ("
                "program 'printf \"1,ada\\n2,grace\\n\"', "
                "format 'csv')"
            )
        self.raw.commit()
        self.assertEqual(
            self.db.get_table("ext"),
            [
                {"id": 1, "name": "ada"},
                {"id": 2, "name": "grace"},
            ],
        )
        with self.guard.transaction() as tx:
            tx.call("db_drop_table", table="ext")
        report = tx.rollback()
        self.assertTrue(report.hash_match, report.conflicts)
        self.assertEqual(
            self.db.get_table("ext"),
            [
                {"id": 1, "name": "ada"},
                {"id": 2, "name": "grace"},
            ],
        )


    def test_preexisting_table_with_unusual_names(self):
        # A database the user already has may name a table
        # "order items" and a column weird"name. canonical()
        # crashed on the table name, so the recorder could not
        # hash or undo anything in such a database.
        with self.raw.cursor() as cur:
            cur.execute('DROP TABLE IF EXISTS "order items" CASCADE')
            cur.execute(
                'CREATE TABLE "order items" '
                '(id BIGINT PRIMARY KEY, "unit price" BIGINT, '
                '"weird""name" TEXT)'
            )
            cur.execute(
                'INSERT INTO "order items" VALUES '
                "(1, 10, 'x'), (2, 20, 'y')"
            )
        self.raw.commit()
        try:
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
                    row={
                        "id": 3,
                        "unit price": 30,
                        'weird"name': "z",
                    },
                )
            report = tx.rollback()
            self.assertTrue(report.hash_match, report.conflicts)
            self.assertEqual(
                self.db.get_table("order items"),
                [
                    {"id": 1, "unit price": 10, 'weird"name': "x"},
                    {"id": 2, "unit price": 20, 'weird"name': "y"},
                ],
            )
            with self.guard.transaction() as tx:
                tx.call("db_drop_table", table="order items")
            report = tx.rollback()
            self.assertTrue(report.hash_match, report.conflicts)
            self.assertEqual(
                [r["id"] for r in self.db.get_table("order items")],
                [1, 2],
            )
            # Creating a table still follows the strict
            # identifier rule, and a where_key must name a real
            # column.
            with self.assertRaises(ValueError):
                self.db.insert_row("new table", {"id": 1})
            with self.assertRaises(ValueError):
                self.db.delete_rows(
                    "order items", "id=1; DROP TABLE users", 1
                )
            self.assertIsNone(self.db.get_table("no such table"))
            self.assertEqual(self.db.drop_table("no such table"), 0)
        finally:
            with self.raw.cursor() as cur:
                cur.execute(
                    'DROP TABLE IF EXISTS "order items" CASCADE'
                )
            self.raw.commit()


    def test_decimal_scale_and_float_sign_variant_rollback_exact(self):
        # Restore matched rows on Python equality and deleted
        # excess rows with WHERE col = %s, which obeys the
        # column's own equality: undoing an inserted
        # Decimal("1.0") beside an original Decimal("1.00") in an
        # unconstrained numeric column deleted the original and
        # kept the agent row, and deleting the original then
        # inserting the variant left the variant in place. -0.0
        # against 0.0 in float8 did the same. Matching is exact
        # now and excess rows delete by tableoid + ctid.
        with self.raw.cursor() as cur:
            cur.execute("DROP TABLE IF EXISTS amt, fl CASCADE")
            cur.execute("CREATE TABLE amt (v numeric)")
            cur.execute("INSERT INTO amt VALUES (1.00)")
            cur.execute("CREATE TABLE fl (v float8)")
            cur.execute("INSERT INTO fl VALUES (0.0)")
        self.raw.commit()
        try:
            with self.guard.transaction() as tx:
                tx.call(
                    "db_insert", table="amt", row={"v": Decimal("1.0")}
                )
            report = tx.rollback()
            self.assertTrue(report.hash_match, report.conflicts)
            with self.raw.cursor() as cur:
                cur.execute("SELECT v::text FROM amt")
                self.assertEqual(cur.fetchall(), [("1.00",)])
            with self.guard.transaction() as tx:
                tx.call(
                    "db_delete_rows",
                    table="amt",
                    where_key="v",
                    where_value=Decimal("1.00"),
                )
                tx.call(
                    "db_insert", table="amt", row={"v": Decimal("1.0")}
                )
            report = tx.rollback()
            self.assertTrue(report.hash_match, report.conflicts)
            with self.guard.transaction() as tx:
                tx.call(
                    "db_delete_rows",
                    table="fl",
                    where_key="v",
                    where_value=0.0,
                )
                tx.call("db_insert", table="fl", row={"v": -0.0})
            report = tx.rollback()
            self.assertTrue(report.hash_match, report.conflicts)
            with self.raw.cursor() as cur:
                cur.execute("SELECT v::text FROM amt")
                self.assertEqual(cur.fetchall(), [("1.00",)])
                cur.execute("SELECT v::text FROM fl")
                self.assertEqual(cur.fetchall(), [("0",)])
            # Cascade undo is exact too: a concurrent human child
            # row at the other scale is preserved and reported,
            # and the cascaded original still comes back.
            with self.raw.cursor() as cur:
                cur.execute(
                    "CREATE TABLE amt_orders (id BIGINT PRIMARY KEY, "
                    "user_id BIGINT REFERENCES users(id) "
                    "ON DELETE CASCADE, amount numeric)"
                )
                cur.execute("INSERT INTO amt_orders VALUES (10, 1, 1.00)")
            self.raw.commit()
            with self.guard.transaction() as tx:
                tx.call(
                    "db_delete_rows",
                    table="users",
                    where_key="id",
                    where_value=1,
                )
            with self.raw.cursor() as cur:
                cur.execute(
                    "INSERT INTO amt_orders VALUES (11, 2, 1.0)"
                )
            self.raw.commit()
            report = tx.rollback()
            self.assertFalse(report.hash_match)
            with self.raw.cursor() as cur:
                cur.execute(
                    "SELECT id, amount::text FROM amt_orders ORDER BY id"
                )
                self.assertEqual(
                    cur.fetchall(), [(10, "1.00"), (11, "1.0")]
                )
        finally:
            with self.raw.cursor() as cur:
                cur.execute(
                    "DROP TABLE IF EXISTS amt, fl, amt_orders CASCADE"
                )
            self.raw.commit()


if __name__ == "__main__":
    unittest.main()
