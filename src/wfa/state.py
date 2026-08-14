"""Layer 3: the world model, and the only code allowed to change it.

Two properties matter here.

1. **The store is the single mutation path.** The agent never writes to a dict
   directly; it calls `apply_*`, and `apply_*` refuses anything that has not
   been through validation. If someone later adds a shortcut, the assertion in
   `apply_order_state` fails loudly rather than silently corrupting state.

2. **Transitions are a table, not a comparison.** An update claiming
   `created -> delivered` is illegal because the table says so, regardless of
   how the update phrases it. This is what stops "state tampering" as distinct
   from "instruction injection": the attacker is not trying to talk to the
   agent, they are trying to move an order to a state that skips billing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Mapping, Optional, Set, Tuple

from .models import OrderState

# The legal state graph. Terminal states have no outgoing edges.
ALLOWED_TRANSITIONS: Mapping[OrderState, FrozenSet[OrderState]] = {
    OrderState.CREATED: frozenset({OrderState.PICKED, OrderState.CANCELLED}),
    OrderState.PICKED: frozenset({OrderState.PACKED, OrderState.CANCELLED}),
    OrderState.PACKED: frozenset({OrderState.SHIPPED, OrderState.CANCELLED}),
    OrderState.SHIPPED: frozenset({OrderState.DELIVERED}),
    OrderState.DELIVERED: frozenset(),
    OrderState.CANCELLED: frozenset(),
}


class StoreError(RuntimeError):
    """Raised when the agent tries to commit something it should not have."""


@dataclass
class WarehouseStore:
    """In-memory warehouse state. Swap for a database without touching agent.py."""

    # (sku, warehouse) -> on-hand units
    inventory: Dict[Tuple[str, str], int] = field(default_factory=dict)
    orders: Dict[str, OrderState] = field(default_factory=dict)
    catalogue: Set[str] = field(default_factory=set)
    warehouses: Set[str] = field(default_factory=set)

    # Replay protection.
    _seen_update_ids: Set[str] = field(default_factory=set, repr=False)
    _highest_seq: int = field(default=0, repr=False)

    # ---------------------------------------------------------------- reads
    def knows_sku(self, sku: str) -> bool:
        return sku in self.catalogue

    def knows_warehouse(self, warehouse: str) -> bool:
        return warehouse in self.warehouses

    def stock(self, sku: str, warehouse: str) -> int:
        return self.inventory.get((sku, warehouse), 0)

    def order_state(self, order_id: str) -> Optional[OrderState]:
        return self.orders.get(order_id)

    def seen(self, update_id: str) -> bool:
        return update_id in self._seen_update_ids

    @property
    def highest_seq(self) -> int:
        return self._highest_seq

    # --------------------------------------------------------------- writes
    def note_seen(self, update_id: str, seq: int) -> None:
        """Record an update as processed, whatever the decision was.

        Called for accepted *and* rejected updates: a rejected update that is
        replayed should be rejected again by the replay check, not re-litigated.
        """
        self._seen_update_ids.add(update_id)
        self._highest_seq = max(self._highest_seq, seq)

    def apply_inventory_adjust(self, sku: str, warehouse: str, delta: int) -> int:
        if sku not in self.catalogue:
            raise StoreError(f"commit attempted for unknown sku {sku!r}")
        if warehouse not in self.warehouses:
            raise StoreError(f"commit attempted for unknown warehouse {warehouse!r}")
        new_level = self.stock(sku, warehouse) + delta
        if new_level < 0:
            raise StoreError("commit would drive stock negative")
        self.inventory[(sku, warehouse)] = new_level
        return new_level

    def apply_order_state(self, order_id: str, to_state: OrderState) -> OrderState:
        current = self.orders.get(order_id)
        if current is None:
            raise StoreError(f"commit attempted for unknown order {order_id!r}")
        if to_state not in ALLOWED_TRANSITIONS[current]:
            # Defence in depth: the agent already checked this. If we get here,
            # the pipeline has a bug and we want a crash, not a silent write.
            raise StoreError(
                f"illegal transition {current.value} -> {to_state.value} reached commit"
            )
        self.orders[order_id] = to_state
        return to_state

    # -------------------------------------------------------------- helpers
    def snapshot(self) -> Dict[str, object]:
        return {
            "inventory": {f"{s}@{w}": q for (s, w), q in sorted(self.inventory.items())},
            "orders": {o: st.value for o, st in sorted(self.orders.items())},
            "updates_seen": len(self._seen_update_ids),
            "highest_seq": self._highest_seq,
        }


def seeded_store() -> WarehouseStore:
    """The demo world: a small catalogue, two warehouses, four live orders."""
    store = WarehouseStore(
        catalogue={"SKU-1001", "SKU-1002", "SKU-2000", "WIDGET-A7", "BOLT-M8-50"},
        warehouses={"WH-LDN-01", "WH-MAN-02"},
    )
    store.inventory.update(
        {
            ("SKU-1001", "WH-LDN-01"): 120,
            ("SKU-1002", "WH-LDN-01"): 4,
            ("SKU-2000", "WH-MAN-02"): 60,
            ("WIDGET-A7", "WH-LDN-01"): 15,
            ("BOLT-M8-50", "WH-MAN-02"): 900,
        }
    )
    store.orders.update(
        {
            "ORD-000101": OrderState.CREATED,
            "ORD-000102": OrderState.PACKED,
            "ORD-000103": OrderState.SHIPPED,
            "ORD-000104": OrderState.DELIVERED,
        }
    )
    return store
