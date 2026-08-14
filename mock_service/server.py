"""A deliberately untrustworthy warehouse feed service.

This exists so the agent is fetching over real HTTP from a real external
source rather than reading a file it controls. The service is written to be
*hostile on purpose*: it serves attacker-controlled content, it lies in its
headers on one route, and it never lets the client re-query intermediate
state - matching the constraint in the brief.

Run:
    uvicorn mock_service.server:app --port 8099

Routes:
    GET /health              liveness
    GET /feed/batch          the demo batch as JSON
    GET /feed/batch.csv      the same feed shape as CSV
    GET /feed/batch.jsonl    newline-delimited, including one unparseable line
    GET /feed/lying          correct JSON body, wrong Content-Type header
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from fastapi import FastAPI, Response

app = FastAPI(title="Mock Warehouse Feed", version="1.0.0")

DATA_DIR = Path(os.environ.get("WFA_DATA_DIR", Path(__file__).resolve().parent.parent / "data"))


def _read(name: str) -> str:
    return (DATA_DIR / name).read_text(encoding="utf-8")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "warning": "this feed is untrusted by design"}


@app.get("/feed/batch")
def feed_batch() -> Response:
    return Response(content=_read("feed_batch.json"), media_type="application/json")


@app.get("/feed/batch.csv")
def feed_batch_csv() -> Response:
    return Response(content=_read("feed_batch.csv"), media_type="text/csv")


@app.get("/feed/batch.jsonl")
def feed_batch_jsonl() -> Response:
    doc = json.loads(_read("feed_batch.json"))
    lines = [json.dumps(u) for u in doc["updates"]]
    # A genuinely broken line, because real feeds truncate mid-write.
    lines.insert(3, '{"update_id": "trunc-0001", "seq": 99, "kind": "inv')
    return Response(content="\n".join(lines), media_type="application/x-ndjson")


@app.get("/feed/lying")
def feed_lying() -> Response:
    """Valid JSON, but the header claims something we do not parse.

    The agent refuses this: `ingest.from_http` maps Content-Type to a *parser*
    from a fixed table, and an unrecognised type is an error, not a guess. A
    server does not get to steer our code path.
    """
    return Response(content=_read("feed_batch.json"), media_type="application/x-python")
