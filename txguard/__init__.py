"""txguard: transactional containment for AI agents.

Deterministic tool firewall + dry-run diff + snapshot rollback +
per-task budget kill-switch. Stdlib only.
"""

from .core import (
    AuditEntry,
    Blocked,
    Budget,
    BudgetExceeded,
    Guard,
    MockDB,
    Policy,
    RollbackReport,
    Tool,
    Transaction,
    pin_hash,
    register_builtins,
    scan_secrets,
)
from .sqlite_adapter import SQLiteAdapter, SQLiteDB

__version__ = "0.3.0"

__all__ = [
    "AuditEntry",
    "Blocked",
    "Budget",
    "BudgetExceeded",
    "Guard",
    "MockDB",
    "Policy",
    "SQLiteAdapter",
    "SQLiteDB",
    "RollbackReport",
    "Tool",
    "Transaction",
    "__version__",
    "pin_hash",
    "register_builtins",
    "scan_secrets",
]
