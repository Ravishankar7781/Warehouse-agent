"""Ingestion. Bytes in, plain dicts out. Nothing here can execute anything.

Three properties I would defend in review:

1. **Parsers are pure and boring.** `json.loads` and `csv.DictReader`. No
   `yaml.load`, no `pickle`, no `eval`, no `ast.literal_eval`, no templating.
   The most common way an ingestion layer gets owned is choosing a
   deserialiser that can construct objects; we choose ones that cannot.

2. **Content-Type selects a parser, never an executor.** A server claiming
   `application/x-python` gets the same treatment as anything else: unknown
   type, refuse. The remote end does not get to pick our code path beyond
   "which of these two pure functions".

3. **Limits before work.** Size and item-count caps are applied to the raw
   response before parsing, because "parse first, check later" is how you get
   a 4 GB JSON bomb.
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any, Dict, List

MAX_BATCH_BYTES = 1_000_000
MAX_ITEMS = 500
HTTP_TIMEOUT_SECONDS = 10


class IngestError(RuntimeError):
    pass


def _guard_size(data: bytes) -> None:
    if len(data) > MAX_BATCH_BYTES:
        raise IngestError(f"batch is {len(data)} bytes, limit is {MAX_BATCH_BYTES}")


def _guard_count(items: List[Any]) -> List[Any]:
    if len(items) > MAX_ITEMS:
        raise IngestError(f"batch has {len(items)} items, limit is {MAX_ITEMS}")
    return items


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------
def parse_json(text: str) -> List[Any]:
    """Accepts either a bare array or {"updates": [...]}. Nothing else."""
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise IngestError(f"not valid JSON: {exc}") from exc

    if isinstance(doc, list):
        return _guard_count(doc)
    if isinstance(doc, dict) and isinstance(doc.get("updates"), list):
        return _guard_count(doc["updates"])
    raise IngestError("expected a JSON array or an object with an 'updates' array")


def parse_jsonl(text: str) -> List[Any]:
    items: List[Any] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except ValueError:
            # One bad line must not lose the rest of an unrepeatable batch.
            # Pass it through as an unparseable marker; the agent REJECTs it
            # with a reason code, and the failure ends up in the audit log.
            items.append({"__unparseable_line__": lineno, "__raw__": line[:200]})
    return _guard_count(items)


_CSV_KIND_COLUMNS = {
    "inventory_adjust": ("sku", "warehouse", "delta", "reason"),
    "order_state": ("order_id", "from_state", "to_state", "note"),
    "free_text": ("order_id", "sku", "message"),
}


def parse_csv(text: str) -> List[Any]:
    """Flat CSV to enveloped dicts.

    Note what this function does *not* do: it does not coerce, guess, or
    repair. `delta` stays a string if it is not an integer, and the schema
    layer rejects it. Helpful coercion in an ingestion layer is how invalid
    data becomes valid data.
    """
    rows = list(csv.DictReader(io.StringIO(text)))
    items: List[Dict[str, Any]] = []
    for row in rows:
        row = {(k or "").strip(): v for k, v in row.items()}
        kind = (row.get("kind") or "").strip()
        payload: Dict[str, Any] = {}
        for col in _CSV_KIND_COLUMNS.get(kind, ()):
            value = row.get(col)
            if value is None or value == "":
                continue
            if col == "delta":
                try:
                    payload[col] = int(value)
                except ValueError:
                    payload[col] = value  # let the schema reject it
            else:
                payload[col] = value
        if kind not in _CSV_KIND_COLUMNS:
            # Unknown kind: keep the row, let the enum reject it, log the reason.
            payload = {k: v for k, v in row.items() if k not in
                       ("update_id", "seq", "emitted_at", "kind")}
        items.append(
            {
                "update_id": row.get("update_id", ""),
                "seq": _maybe_int(row.get("seq")),
                "emitted_at": row.get("emitted_at", ""),
                "kind": kind,
                "payload": payload,
            }
        )
    return _guard_count(items)


def _maybe_int(value: Any) -> Any:
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


_PARSERS = {
    "json": parse_json,
    "jsonl": parse_jsonl,
    "csv": parse_csv,
}


# --------------------------------------------------------------------------
# Sources
# --------------------------------------------------------------------------
def from_file(path: str, fmt: str = "auto") -> List[Any]:
    with open(path, "rb") as fh:
        data = fh.read()
    _guard_size(data)
    if fmt == "auto":
        fmt = _sniff_from_name(path)
    return _dispatch(fmt, data.decode("utf-8", errors="replace"))


def from_http(url: str, fmt: str = "auto") -> List[Any]:
    import httpx

    if not url.lower().startswith(("http://", "https://")):
        raise IngestError("only http(s) sources are allowed")

    with httpx.Client(timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=False) as client:
        resp = client.get(url, headers={"Accept": "application/json, text/csv"})
    resp.raise_for_status()
    data = resp.content
    _guard_size(data)

    if fmt == "auto":
        ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
        fmt = {
            "application/json": "json",
            "text/json": "json",
            "application/x-ndjson": "jsonl",
            "text/csv": "csv",
            "text/plain": "jsonl",
        }.get(ctype, "")
        if not fmt:
            raise IngestError(f"refusing unrecognised content-type {ctype!r}")

    return _dispatch(fmt, data.decode("utf-8", errors="replace"))


def _sniff_from_name(path: str) -> str:
    lowered = path.lower()
    if lowered.endswith(".csv"):
        return "csv"
    if lowered.endswith((".jsonl", ".ndjson", ".txt")):
        return "jsonl"
    return "json"


def _dispatch(fmt: str, text: str) -> List[Any]:
    parser = _PARSERS.get(fmt)
    if parser is None:
        raise IngestError(f"no parser for format {fmt!r}")
    return parser(text)
