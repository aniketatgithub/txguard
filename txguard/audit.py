"""Audit-log reading: summarize a JSONL export for incident replay.

The export itself is written by Guard.export_audit / Guard(audit_path=...)
in core.py. This module only reads: counts by verdict and by rule, with
corrupt lines counted rather than silently skipped, so a truncated or
tampered export is visible in the summary instead of looking clean.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any


def summarize_audit(path: str | Path) -> dict[str, Any]:
    """Counts by verdict and rule for a JSONL audit export.

    Raises FileNotFoundError if the file does not exist. Lines that are
    not JSON objects with a verdict are counted under "corrupt".
    """
    verdicts: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    total = 0
    corrupt = 0
    first_ts = None
    last_ts = None
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            total += 1
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                corrupt += 1
                continue
            if not isinstance(entry, dict) or "verdict" not in entry:
                corrupt += 1
                continue
            verdicts[str(entry["verdict"])] += 1
            for rule in entry.get("rules") or []:
                rules[str(rule)] += 1
            ts = entry.get("timestamp")
            if isinstance(ts, str):
                if first_ts is None:
                    first_ts = ts
                last_ts = ts
    return {
        "total": total,
        "corrupt": corrupt,
        "verdicts": dict(sorted(verdicts.items())),
        "rules": dict(rules.most_common()),
        "first": first_ts,
        "last": last_ts,
    }
