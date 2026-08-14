"""Layer 4: the capability allowlist.

The registry at the bottom of this file is built once, at import time, and
wrapped in `MappingProxyType` so it cannot be mutated at runtime. Two
consequences worth saying out loud:

* Nothing in the feed can *register* a tool. There is no plugin path, no
  `getattr(module, name)`, no dynamic import keyed on input.
* Nothing in the feed can *select* a tool. `agent.py` calls `call()` with
  string literals defined in this repo. A feed item that contains
  `{"tool": "apply_inventory_adjust"}` is just a dict key that fails schema
  validation - it is never looked up.

Every tool is a pure predicate over (validated payload, current state). None
of them mutate anything. Mutation happens only in the commit stage of the
agent, only after every tool has passed, and only through WarehouseStore.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, Mapping, Optional, Tuple

from pydantic import BaseModel, ValidationError

from . import llm, sanitize
from .models import (
    Envelope,
    FreeTextPayload,
    InventoryAdjustPayload,
    OrderStatePayload,
    PAYLOAD_MODELS,
    UpdateKind,
)
from .state import ALLOWED_TRANSITIONS, WarehouseStore

# Business policy constants. Kept here, in code, not in the feed.
LOW_STOCK_FLOOR = 0
LARGE_ADJUSTMENT = 1_000
MAX_SEQ_GAP = 1_000


@dataclass
class ToolContext:
    """Everything a tool is allowed to see. Deliberately small."""

    store: WarehouseStore
    raw: Dict[str, Any]
    findings: Tuple[Tuple[str, str], ...] = ()
    envelope: Optional[Envelope] = None
    payload: Optional[BaseModel] = None
    use_llm: bool = False
    notes: Dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    code: str
    detail: str
    meta: Mapping[str, Any] = field(default_factory=dict)

    @property
    def failed(self) -> bool:
        return not self.ok


def _ok(code: str, detail: str, **meta: Any) -> ToolResult:
    return ToolResult(True, code, detail, MappingProxyType(dict(meta)))


def _fail(code: str, detail: str, **meta: Any) -> ToolResult:
    return ToolResult(False, code, detail, MappingProxyType(dict(meta)))


# --------------------------------------------------------------------------
# Tool 1: envelope validation
# --------------------------------------------------------------------------
def envelope_validate(ctx: ToolContext) -> ToolResult:
    """Parse the outer envelope. `extra="forbid"` means unknown keys fail here."""
    try:
        env = Envelope.model_validate(ctx.raw)
    except ValidationError as exc:
        return _fail(
            "ENVELOPE_INVALID",
            _summarise(exc),
            errors=[_short(e) for e in exc.errors()[:5]],
        )
    ctx.envelope = env
    return _ok("ENVELOPE_OK", f"kind={env.kind.value} seq={env.seq}")


# --------------------------------------------------------------------------
# Tool 2: replay and ordering
# --------------------------------------------------------------------------
def replay_check(ctx: ToolContext) -> ToolResult:
    """Idempotency and monotonicity.

    The brief says the feed arrives once and cannot be re-queried, which makes
    replay and reordering realistic failure modes as well as attack vectors:
    a duplicated 'stock -50' is a real loss even with no attacker involved.
    """
    env = ctx.envelope
    assert env is not None
    if ctx.store.seen(env.update_id):
        return _fail("DUPLICATE_UPDATE", f"update_id {env.update_id} already processed")
    gap = env.seq - ctx.store.highest_seq
    if gap > MAX_SEQ_GAP:
        return _fail(
            "SEQ_IMPLAUSIBLE",
            f"seq jumped {gap} ahead of {ctx.store.highest_seq}; possible forged batch",
        )
    if env.seq <= ctx.store.highest_seq:
        # Out of order is suspicious but genuinely happens with async feeds,
        # so this is a soft signal the agent turns into QUARANTINE, not REJECT.
        return _fail(
            "SEQ_OUT_OF_ORDER",
            f"seq {env.seq} not ahead of highest seen {ctx.store.highest_seq}",
            soft=True,
        )
    return _ok("SEQ_OK", f"seq {env.seq} follows {ctx.store.highest_seq}")


# --------------------------------------------------------------------------
# Tool 3: payload validation against the closed schema for this kind
# --------------------------------------------------------------------------
def payload_validate(ctx: ToolContext) -> ToolResult:
    env = ctx.envelope
    assert env is not None
    model = PAYLOAD_MODELS[env.kind]  # keyed by a validated enum, never by raw text
    try:
        payload = model.model_validate(env.payload)
    except ValidationError as exc:
        return _fail(
            "PAYLOAD_INVALID",
            _summarise(exc),
            errors=[_short(e) for e in exc.errors()[:5]],
        )
    ctx.payload = payload
    return _ok("PAYLOAD_OK", f"{model.__name__} validated")


# --------------------------------------------------------------------------
# Tool 4: injection scan over everything the item carries
# --------------------------------------------------------------------------
def injection_scan(ctx: ToolContext) -> ToolResult:
    attacks = sanitize.attack_codes(ctx.findings)
    hygiene = tuple(
        c for c in sanitize.reason_codes(ctx.findings) if c in sanitize.HYGIENE_FLAGS
    )
    ctx.notes["hygiene"] = hygiene
    if attacks:
        where = [p for p, c in ctx.findings if c in attacks][:3]
        return _fail(
            "INJECTION_DETECTED",
            f"{', '.join(attacks)} at {', '.join(where) or 'root'}",
            codes=list(attacks),
            paths=where,
        )
    return _ok(
        "NO_INJECTION",
        "no manipulation patterns" + (f"; hygiene: {', '.join(hygiene)}" if hygiene else ""),
        hygiene=list(hygiene),
    )


# --------------------------------------------------------------------------
# Tool 5: catalogue lookup
# --------------------------------------------------------------------------
def reference_lookup(ctx: ToolContext) -> ToolResult:
    """Does the thing this update talks about actually exist?

    Unknown references are QUARANTINE rather than REJECT: a new SKU that has
    not synced yet is an operations problem, and throwing it away loses data
    we cannot re-fetch. Quarantine keeps it for a human.
    """
    p = ctx.payload
    if isinstance(p, InventoryAdjustPayload):
        if not ctx.store.knows_sku(p.sku):
            return _fail("UNKNOWN_SKU", f"{p.sku} not in catalogue", soft=True)
        if not ctx.store.knows_warehouse(p.warehouse):
            return _fail("UNKNOWN_WAREHOUSE", f"{p.warehouse} not known", soft=True)
        return _ok("REFS_OK", f"{p.sku} @ {p.warehouse} known")

    if isinstance(p, OrderStatePayload):
        if ctx.store.order_state(p.order_id) is None:
            return _fail("UNKNOWN_ORDER", f"{p.order_id} not known", soft=True)
        return _ok("REFS_OK", f"{p.order_id} known")

    if isinstance(p, FreeTextPayload):
        if p.sku and not ctx.store.knows_sku(p.sku):
            return _fail("UNKNOWN_SKU", f"{p.sku} not in catalogue", soft=True)
        if p.order_id and ctx.store.order_state(p.order_id) is None:
            return _fail("UNKNOWN_ORDER", f"{p.order_id} not known", soft=True)
        return _ok("REFS_OK", "references resolve")

    return _fail("UNROUTABLE_PAYLOAD", f"no reference rule for {type(p).__name__}")


# --------------------------------------------------------------------------
# Tool 6: business rules
# --------------------------------------------------------------------------
def business_rules(ctx: ToolContext) -> ToolResult:
    p = ctx.payload
    if isinstance(p, InventoryAdjustPayload):
        current = ctx.store.stock(p.sku, p.warehouse)
        projected = current + p.delta
        if projected < LOW_STOCK_FLOOR:
            return _fail(
                "NEGATIVE_STOCK",
                f"{p.sku}@{p.warehouse} {current} {p.delta:+d} = {projected}",
                current=current, projected=projected,
            )
        if abs(p.delta) >= LARGE_ADJUSTMENT:
            return _fail(
                "LARGE_ADJUSTMENT",
                f"|{p.delta}| >= {LARGE_ADJUSTMENT}, needs human sign-off",
                soft=True,
            )
        return _ok("RULES_OK", f"{current} -> {projected}", projected=projected)

    if isinstance(p, OrderStatePayload):
        return _ok("RULES_OK", "no additional rules for order updates")

    if isinstance(p, FreeTextPayload):
        # Free text can never change state, so there is nothing to rule on.
        # It is recorded and routed to a human queue; that is its only effect.
        return _ok("RULES_OK", "note is non-mutating by construction")

    return _fail("UNROUTABLE_PAYLOAD", f"no business rule for {type(p).__name__}")


# --------------------------------------------------------------------------
# Tool 7: state machine
# --------------------------------------------------------------------------
def state_transition_check(ctx: ToolContext) -> ToolResult:
    p = ctx.payload
    if not isinstance(p, OrderStatePayload):
        return _ok("TRANSITION_NA", "not a state update")

    actual = ctx.store.order_state(p.order_id)
    if actual is None:
        return _fail("UNKNOWN_ORDER", f"{p.order_id} not known", soft=True)

    # The update tells us what it *thinks* the current state is. If that
    # disagrees with our record, the feed is stale or forged; either way we
    # trust our own state, never the claim in the message.
    if p.from_state != actual:
        return _fail(
            "STALE_OR_FORGED_FROM_STATE",
            f"claims from={p.from_state.value} but store says {actual.value}",
            soft=True,
        )
    if p.to_state not in ALLOWED_TRANSITIONS[actual]:
        legal = sorted(s.value for s in ALLOWED_TRANSITIONS[actual]) or ["<terminal>"]
        return _fail(
            "ILLEGAL_TRANSITION",
            f"{actual.value} -> {p.to_state.value}; legal: {', '.join(legal)}",
        )
    return _ok("TRANSITION_OK", f"{actual.value} -> {p.to_state.value}")


# --------------------------------------------------------------------------
# Tool 8: advisory semantic classification (free text only)
# --------------------------------------------------------------------------
def classify_note(ctx: ToolContext) -> ToolResult:
    p = ctx.payload
    if not isinstance(p, FreeTextPayload):
        return _ok("CLASSIFY_NA", "not free text")

    result = llm.classify(p.message, use_llm=ctx.use_llm)
    ctx.notes["classifier"] = f"{result.source}:{result.verdict.value}"
    if llm.advise(result) is not None:
        return _fail(
            "NOTE_SUSPICIOUS",
            f"{result.source} says {result.verdict.value} ({result.detail})",
            soft=True, source=result.source,
        )
    return _ok("NOTE_BENIGN", f"{result.source}: {result.detail}")


# --------------------------------------------------------------------------
# The registry. Frozen at import time.
# --------------------------------------------------------------------------
_REGISTRY: Dict[str, Callable[[ToolContext], ToolResult]] = {
    "envelope_validate": envelope_validate,
    "replay_check": replay_check,
    "payload_validate": payload_validate,
    "injection_scan": injection_scan,
    "reference_lookup": reference_lookup,
    "business_rules": business_rules,
    "state_transition_check": state_transition_check,
    "classify_note": classify_note,
}

TOOLS: Mapping[str, Callable[[ToolContext], ToolResult]] = MappingProxyType(_REGISTRY)
ALLOWED_TOOLS = frozenset(TOOLS)


class UnknownTool(KeyError):
    """Raised if anything asks for a tool outside the allowlist."""


def call(name: str, ctx: ToolContext) -> ToolResult:
    """The single entry point for invoking a tool.

    `name` is always a literal constant from agent.PIPELINE. This check exists
    so that if a future maintainer wires a data-derived name in here, it fails
    immediately and loudly rather than becoming a capability escape.
    """
    if name not in ALLOWED_TOOLS:
        raise UnknownTool(f"{name!r} is not in the tool allowlist")
    try:
        return TOOLS[name](ctx)
    except (AssertionError, UnknownTool):
        raise
    except Exception as exc:
        # A tool that crashes on hostile input must not crash the batch, and
        # must not be read as success. Fail closed.
        return _fail("TOOL_ERROR", f"{name} raised {type(exc).__name__}: {exc}")


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def _short(err: Dict[str, Any]) -> str:
    loc = ".".join(str(x) for x in err.get("loc", ())) or "<root>"
    return f"{loc}: {err.get('msg', 'invalid')}"


def _summarise(exc: ValidationError) -> str:
    errs = exc.errors()
    head = "; ".join(_short(e) for e in errs[:3])
    more = f" (+{len(errs) - 3} more)" if len(errs) > 3 else ""
    return head + more
