"""Replit-style replay with a simulated agent. Run: python examples/replit_replay.py"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from txguard.demo import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
