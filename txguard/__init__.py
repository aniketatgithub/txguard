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
    shell_denylist_hits,
)
from .audit import summarize_audit
from .journal import Journal, UndoReport, hooks_config
from .mcp_proxy import McpProxy
from .sqlite_adapter import SQLiteAdapter, SQLiteDB

__version__ = "0.8.0"

__all__ = [
    "AuditEntry",
    "Blocked",
    "Budget",
    "BudgetExceeded",
    "Guard",
    "Journal",
    "McpProxy",
    "MockDB",
    "Policy",
    "SQLiteAdapter",
    "SQLiteDB",
    "RollbackReport",
    "Tool",
    "UndoReport",
    "Transaction",
    "__version__",
    "pin_hash",
    "register_builtins",
    "hooks_config",
    "scan_secrets",
    "shell_denylist_hits",
    "summarize_audit",
]
