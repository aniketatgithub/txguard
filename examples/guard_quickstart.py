"""Minimal Guard library quickstart: write inside a transaction, roll back.

Run from a clean clone, no install, network, or API keys needed:

    python3 examples/guard_quickstart.py
"""

import sys
import tempfile
from pathlib import Path

# Let a clean clone run this before `pip install` puts txguard on the path.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from txguard import Guard, register_builtins  # noqa: E402


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        workspace = Path(tmp) / "workspace"
        workspace.mkdir()
        app = workspace / "app.py"
        app.write_text("print('v1')\n", encoding="utf-8")

        guard = Guard(str(workspace))
        register_builtins(guard)  # fs, shell, mock DB, mock HTTP/email tools

        before = guard.state_hash()
        print(f"state hash before: {before}")

        # Mutations inside a transaction are journaled before they run.
        with guard.transaction() as tx:
            tx.call("fs_write", path="app.py", content="print('v2')\n")
            tx.call("fs_write", path="notes.txt", content="agent was here\n")
        print(f"app.py during transaction: {app.read_text(encoding='utf-8').strip()}")

        report = tx.rollback()  # one call undoes the whole transaction
        after = guard.state_hash()
        print(f"state hash after rollback: {after}")
        print(f"hash match: {report.hash_match and before == after}")
        print(f"app.py restored: {app.read_text(encoding='utf-8').strip()}")
        print(f"notes.txt removed: {not (workspace / 'notes.txt').exists()}")
        return 0 if report.hash_match and before == after else 1


if __name__ == "__main__":
    raise SystemExit(main())
