#!/usr/bin/env python3
"""Convenience entry point so you do not have to set PYTHONPATH.

    python run.py --file data/feed_batch.json
    python run.py --url http://127.0.0.1:8099/feed/batch
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from wfa.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
