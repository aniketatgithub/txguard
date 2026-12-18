"""Examples must keep running from a clean clone, as the README promises."""

import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestGuardQuickstart(unittest.TestCase):
    def test_runs_end_to_end_without_install(self):
        example = ROOT / "examples" / "guard_quickstart.py"
        self.assertLess(len(example.read_text(encoding="utf-8").splitlines()), 60)
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        proc = subprocess.run(
            [sys.executable, "examples/guard_quickstart.py"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("hash match: True", proc.stdout)
        self.assertIn("app.py restored: print('v1')", proc.stdout)
        self.assertIn("notes.txt removed: True", proc.stdout)


if __name__ == "__main__":
    unittest.main()
