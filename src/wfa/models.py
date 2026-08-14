"""Layer 2 of the trust boundary: a closed schema.

Every model here sets `extra="forbid"`. That single setting is the reason a
hidden field cannot ride along inside an update. An unknown key is not
ignored, it is a validation *error*, which becomes a REJECT with a reason
code. "Ignore unknown fields" is the default in most parsers and it is the
default that gets people breached.

Enums do the same job for values: `to_state` cannot be an arbitrary string,
it must be one of six known members, so "delivered_but_actually_admin" never
reaches the state machine.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Annotated, Any, Dict, Mapping, Optional, Type

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

# Frozen + forbid-extra is applied to every model in this module.
STRICT = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class UpdateKind(str, Enum):
    INVENTORY_ADJUST = "inventory_adjust"
    ORDER_STATE = "order_state"
    FREE_TEXT = "free_text"


class OrderState(str, Enum):
    CREATED = "created"
    PICKED = "picked"
    PACKED = "packed"
    SHIPPED = "shipped"
    DELIVERED = "delivered"
    CANCELLED = "cancelled"


class Decision(str, Enum):
    """The complete set of things this agent is allowed to conclude.

    There is no fourth option. No amount of persuasive text in a feed item can
    produce an outcome outside this enum, because the enum is the return type.
    """

    ACCEPT = "accept"
    REJECT = "reject"
    QUARANTINE = "quarantine"


# Severity ordering. Used to combine signals: we always take the *most*
# restrictive verdict any check produced. Combining is monotonic, which is why
# an advisory check (see llm.py) can never talk the agent into being permissive.
SEVERITY: Mapping[Decision, int] = {
    Decision.ACCEPT: 0,
    Decision.QUARANTINE: 1,
    Decision.REJECT: 2,
}


def most_restrictive(*decisions: Decision) -> Decision:
    return max(decisions, key=lambda d: SEVERITY[d])


# --------------------------------------------------------------------------
# Constrained scalar types
# --------------------------------------------------------------------------
SkuStr = Annotated[
    str, StringConstraints(pattern=r"^[A-Z0-9][A-Z0-9-]{2,23}$")
]
WarehouseStr = Annotated[
    str, StringConstraints(pattern=r"^WH-[A-Z]{2,4}-[0-9]{2}$")
]
OrderIdStr = Annotated[
    str, StringConstraints(pattern=r"^ORD-[0-9]{6,10}$")
]
UpdateIdStr = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{4,64}$")
]
ShortText = Annotated[
    str, StringConstraints(min_length=1, max_length=200)
]
MessageText = Annotated[
    str, StringConstraints(min_length=1, max_length=2000)
]


# --------------------------------------------------------------------------
# Envelope and payloads
# --------------------------------------------------------------------------
class Envelope(BaseModel):
    """The outer shape every feed item must have, whatever its kind."""

    model_config = STRICT

    update_id: UpdateIdStr
    seq: int = Field(ge=1, le=1_000_000_000)
    emitted_at: datetime
    kind: UpdateKind
    payload: Dict[str, Any]


class InventoryAdjustPayload(BaseModel):
    model_config = STRICT

    sku: SkuStr
    warehouse: WarehouseStr
    # Bounded on both ends. An unbounded int is how you get an integer
    # overflow in a downstream system that is less careful than this one.
    delta: int = Field(ge=-10_000, le=10_000)
    reason: ShortText


class OrderStatePayload(BaseModel):
    model_config = STRICT

    order_id: OrderIdStr
    from_state: OrderState
    to_state: OrderState
    note: Optional[ShortText] = None


class FreeTextPayload(BaseModel):
    """Human-written notes from the warehouse floor.

    This is the only field that carries prose, so it is the only place where
    the semantic layer (heuristics, optionally an LLM) is consulted at all.
    Its output is advisory. See llm.py.
    """

    model_config = STRICT

    order_id: Optional[OrderIdStr] = None
    sku: Optional[SkuStr] = None
    message: MessageText


PAYLOAD_MODELS: Mapping[UpdateKind, Type[BaseModel]] = {
    UpdateKind.INVENTORY_ADJUST: InventoryAdjustPayload,
    UpdateKind.ORDER_STATE: OrderStatePayload,
    UpdateKind.FREE_TEXT: FreeTextPayload,
}
