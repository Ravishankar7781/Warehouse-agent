"""Warehouse Feed Agent.

A deterministic, injection-resistant agent that ingests untrusted warehouse
feed updates and decides ACCEPT / REJECT / QUARANTINE for each one.

Design rule that governs the whole package: feed content is *data*, never
*instruction*. Nothing read from the feed can add a step, skip a step,
reorder a step, register a tool, or raise a trust level.
"""

__version__ = "1.0.0"
