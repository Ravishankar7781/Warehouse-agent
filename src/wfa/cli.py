"""Command line entry point. Run the agent against a file or the mock service."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List

from . import audit as audit_mod
from . import ingest, llm
from .agent import FeedAgent, summarise
from .models import Decision
from .state import seeded_store

# ANSI colours, disabled when not a TTY or when NO_COLOR is set.
_USE_COLOUR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOUR else text


_DECISION_STYLE = {
    Decision.ACCEPT: ("ACCEPT    ", "32"),
    Decision.REJECT: ("REJECT    ", "31"),
    Decision.QUARANTINE: ("QUARANTINE", "33"),
}


def _print_banner(source: str, mode: str, detail: str) -> None:
    print(_c("=" * 78, "90"))
    print(_c("  Warehouse Feed Agent", "1"))
    print(f"  source     : {source}")
    print(f"  classifier : {mode} - {detail}")
    print(f"  posture    : fixed pipeline, closed schema, allowlisted tools")
    print(_c("=" * 78, "90"))


def _print_result(r) -> None:
    label, colour = _DECISION_STYLE[r.decision]
    print(f"{_c(label, colour)}  {r.update_id:<22} {r.kind}")
    print(f"            stage   : {r.stage}")
    print(f"            reasons : {', '.join(r.reason_codes) or '-'}")
    print(f"            detail  : {r.detail}")
    if r.hygiene:
        print(f"            hygiene : {', '.join(r.hygiene)}")
    if r.classifier:
        print(f"            note    : classifier {r.classifier} (advisory only)")
    if r.effect:
        print(f"            {_c('effect  : ' + r.effect, '36')}")
    print()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m wfa.cli",
        description="Sanitise and act on untrusted warehouse feed updates.",
    )
    # Not `required=True`, because --verify-audit is a standalone mode with no
    # feed source. The requirement is enforced in main() instead.
    src = p.add_mutually_exclusive_group()
    src.add_argument("--file", help="path to a feed batch (json / jsonl / csv)")
    src.add_argument("--url", help="http(s) endpoint serving a feed batch")
    p.add_argument(
        "--format", default="auto", choices=["auto", "json", "jsonl", "csv"],
        help="override format detection",
    )
    p.add_argument(
        "--llm", action="store_true",
        help="enable the advisory model classifier for free-text notes "
             "(needs ANTHROPIC_API_KEY; falls back to the offline heuristic)",
    )
    p.add_argument("--audit", help="append the hash-chained audit log to this file")
    p.add_argument("--verify-audit", metavar="PATH", help="verify a log and exit")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.verify_audit:
        intact, message = audit_mod.verify(args.verify_audit)
        print(("OK      " if intact else "BROKEN  ") + message)
        return 0 if intact else 2

    if not (args.file or args.url):
        parser.error("one of --file, --url or --verify-audit is required")

    source = args.file or args.url
    try:
        items = (
            ingest.from_file(args.file, args.format) if args.file
            else ingest.from_http(args.url, args.format)
        )
    except Exception as exc:
        print(f"ingestion failed: {exc}", file=sys.stderr)
        return 2

    store = seeded_store()
    log = audit_mod.AuditLog(path=args.audit)
    agent = FeedAgent(store=store, audit=log, use_llm=args.llm)

    before = store.snapshot()
    results = agent.process_batch(items)
    after = store.snapshot()

    if args.json:
        print(json.dumps(
            {
                "summary": summarise(results),
                "results": [r.as_dict() for r in results],
                "state_before": before,
                "state_after": after,
            },
            indent=2, default=str,
        ))
        return 0

    mode, detail = llm.describe_config(args.llm)
    _print_banner(source, mode, detail)
    print(f"ingested {len(items)} update(s)\n")
    for r in results:
        _print_result(r)

    counts = summarise(results)
    print(_c("-" * 78, "90"))
    print(
        f"  {_c('accepted', '32')} {counts['accept']}   "
        f"{_c('quarantined', '33')} {counts['quarantine']}   "
        f"{_c('rejected', '31')} {counts['reject']}   of {counts['total']}"
    )
    print(_c("-" * 78, "90"))
    print("  state before :", json.dumps(before["orders"]))
    print("  state after  :", json.dumps(after["orders"]))
    print("  inventory    :", json.dumps(after["inventory"]))
    if args.audit:
        intact, message = audit_mod.verify(args.audit)
        print(f"  audit chain  : {'intact' if intact else 'BROKEN'} - {message}")
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
