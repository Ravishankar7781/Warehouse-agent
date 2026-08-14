"""Tamper-evident audit log.

The brief says the feed arrives once and cannot be re-queried. That makes the
log the only record of what arrived and why we did what we did, which makes
the log itself worth protecting.

Each entry stores the hash of the previous entry, so the file is a hash chain.
Editing or deleting any historical line breaks every hash after it, and
`verify()` reports exactly where. This does not stop an attacker with write
access from rewriting the whole file, but it makes *quiet* edits impossible,
which is the realistic threat.

Entries are written as JSON Lines, one decision per line, append-only.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

GENESIS = "0" * 64


def _canonical(obj: Any) -> str:
    """Deterministic JSON so the same entry always hashes the same."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _digest(payload: str) -> str:
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class AuditLog:
    path: Optional[str] = None
    _prev: str = GENESIS
    _entries: List[Dict[str, Any]] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        self._entries = []
        if self.path and os.path.exists(self.path):
            # Continue an existing chain rather than starting a fresh one.
            with open(self.path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        try:
                            self._prev = json.loads(line)["hash"]
                        except (ValueError, KeyError):
                            break

    def record(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        body = dict(entry)
        body["ts"] = datetime.now(timezone.utc).isoformat()
        body["prev_hash"] = self._prev
        body["hash"] = _digest(_canonical(body))
        self._prev = body["hash"]
        self._entries.append(body)
        if self.path:
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(_canonical(body) + "\n")
        return body

    @property
    def entries(self) -> List[Dict[str, Any]]:
        return list(self._entries)


def verify(path: str) -> Tuple[bool, str]:
    """Re-walk the chain. Returns (intact, human-readable explanation)."""
    prev = GENESIS
    count = 0
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            count += 1
            try:
                entry = json.loads(line)
            except ValueError:
                return False, f"line {lineno}: not valid JSON"
            claimed = entry.pop("hash", None)
            if entry.get("prev_hash") != prev:
                return False, f"line {lineno}: prev_hash does not match line {lineno - 1}"
            if _digest(_canonical(entry)) != claimed:
                return False, f"line {lineno}: contents were modified after writing"
            prev = claimed
    return True, f"chain intact across {count} entries"
