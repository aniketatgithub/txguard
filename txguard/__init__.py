"""txguard: transactional containment for AI agents.

Deterministic tool firewall + dry-run diff + snapshot rollback +
per-task budget kill-switch. Stdlib only.
"""

from .core import (
    ApprovalRequest,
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
    console_approval,
    pin_hash,
    register_builtins,
    scan_secrets,
    shell_denylist_hits,
    shell_egress_channels,
)
from .audit import summarize_audit
from .git_journal import GitJournal, GitSnapshot
from .journal import Journal, UndoReport, hooks_config
from .mcp_proxy import McpProxy
from .postgres_adapter import PostgresAdapter, PostgresDB
from .sqlite_adapter import SQLiteAdapter, SQLiteDB

__version__ = "0.21.173"

__all__ = [
    "ApprovalRequest",
    "AuditEntry",
    "Blocked",
    "Budget",
    "BudgetExceeded",
    "GitJournal",
    "GitSnapshot",
    "Guard",
    "Journal",
    "McpProxy",
    "MockDB",
    "Policy",
    "PostgresAdapter",
    "PostgresDB",
    "SQLiteAdapter",
    "SQLiteDB",
    "RollbackReport",
    "Tool",
    "UndoReport",
    "Transaction",
    "__version__",
    "pin_hash",
    "register_builtins",
    "console_approval",
    "hooks_config",
    "scan_secrets",
    "shell_denylist_hits",
    "shell_egress_channels",
    "summarize_audit",
]
