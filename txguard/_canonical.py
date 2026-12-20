"""Type-faithful canonical encoding for hashed database state.

``json.dumps(..., default=str)`` is not a canonical form: a BLOB
``b"abc"`` and the TEXT value ``"b'abc'"`` encode to the same JSON
string, as do a Postgres ``Decimal("1.0")`` / ``date`` and the
strings that spell them. A concurrent edit that only changed a
value's type therefore passed rollback as hash-identical.

Every container is wrapped in a tagged list, so no user value can
spell a tag: a real list encodes under ``__txguard_list__`` and a
real dict under ``__txguard_dict__``, never under the bytes/other
tags. Primitives (None, bool, int, float, str) are already
unambiguous in JSON and pass through bare.
"""

from __future__ import annotations

import json
from typing import Any


def _encode(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, (bytes, bytearray, memoryview)):
        return ["__txguard_bytes__", bytes(value).hex()]
    if isinstance(value, dict):
        pairs = [[_encode(k), _encode(v)] for k, v in value.items()]
        pairs.sort(key=lambda pair: repr(pair[0]))
        return ["__txguard_dict__", pairs]
    if isinstance(value, (list, tuple)):
        tag = "__txguard_list__" if isinstance(value, list) else "__txguard_tuple__"
        return [tag, [_encode(v) for v in value]]
    if isinstance(value, (set, frozenset)):
        tag = "__txguard_set__" if isinstance(value, set) else "__txguard_frozenset__"
        return [tag, sorted((_encode(v) for v in value), key=repr)]
    # Decimal, date/datetime, UUID, and any other driver type: the
    # type name is part of the encoding, so a value never collides
    # with the string that spells it.
    cls = type(value)
    return ["__txguard_other__", f"{cls.__module__}.{cls.__qualname__}", str(value)]


def canonical_json(value: Any) -> str:
    return json.dumps(_encode(value), sort_keys=True)
