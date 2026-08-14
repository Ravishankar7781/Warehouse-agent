"""Layer 1 of the trust boundary: make untrusted bytes safe to look at.

Two jobs, deliberately kept separate:

1. `scrub()`  - normalise and neutralise text so that downstream comparisons
   are honest (no zero-width characters hiding inside a SKU, no ANSI escapes
   in a log line, no 4 MB string in a "reason" field).

2. `scan()`   - *detect* text that is trying to talk to the agent rather than
   describe warehouse state.

`scan()` is defence in depth, not the defence. The architectural guarantee
lives in agent.py: the agent never treats feed text as instruction, so a
pattern this scanner misses still cannot change behaviour. The scanner exists
so we can *quarantine and alert*, not so we can *be safe*.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Dict, List, Tuple

# --------------------------------------------------------------------------
# Hard limits. These bound the blast radius of a hostile payload before any
# parsing or matching happens (regex on unbounded input is a DoS vector).
# --------------------------------------------------------------------------
MAX_FIELD_CHARS = 512
MAX_MESSAGE_CHARS = 2_000
MAX_TREE_DEPTH = 6
MAX_TREE_NODES = 500

# C0/C1 control characters, minus tab and newline which we allow in messages.
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

# Zero-width, bidi-override and other invisible characters. These are the
# classic way to smuggle text past a human reviewer or a naive equality check.
#
# Built from code points rather than literal escapes so the source file stays
# readable and cannot itself be corrupted by a copy-paste that eats the
# invisible characters.
_INVISIBLE_RANGES = (
    (0x00AD, 0x00AD),  # soft hyphen
    (0x200B, 0x200F),  # zero-width space/non-joiner/joiner, LRM, RLM
    (0x202A, 0x202E),  # bidi embedding and override
    (0x2060, 0x2064),  # word joiner, invisible operators
    (0x2066, 0x2069),  # bidi isolates
    (0xFEFF, 0xFEFF),  # BOM / zero-width no-break space
)
_INVISIBLE_RE = re.compile(
    "[" + "".join(chr(lo) + "-" + chr(hi) for lo, hi in _INVISIBLE_RANGES) + "]"
)

_WHITESPACE_RUN_RE = re.compile(r"[ \t]{3,}")


@dataclass(frozen=True)
class Scrubbed:
    """Result of scrubbing one string. `flags` records what we had to remove."""

    text: str
    flags: Tuple[str, ...]


def scrub(raw: Any, max_len: int = MAX_FIELD_CHARS) -> Scrubbed:
    """Normalise one untrusted value into a bounded, printable string.

    Non-strings are returned unchanged in spirit: we only ever scrub text,
    because numbers and booleans cannot carry an instruction.
    """
    if not isinstance(raw, str):
        return Scrubbed(text=raw, flags=())

    flags: List[str] = []

    # NFKC folds homoglyphs and full-width look-alikes into their canonical
    # form, so "ＩＧＮＯＲＥ" and "IGNORE" compare equal for the scanner.
    normalised = unicodedata.normalize("NFKC", raw)
    if normalised != raw:
        flags.append("UNICODE_NORMALISED")

    stripped = _INVISIBLE_RE.sub("", normalised)
    if stripped != normalised:
        flags.append("INVISIBLE_CHARS")

    decontrolled = _CONTROL_RE.sub("", stripped)
    if decontrolled != stripped:
        flags.append("CONTROL_CHARS")

    collapsed = _WHITESPACE_RUN_RE.sub("  ", decontrolled).strip()

    if len(collapsed) > max_len:
        collapsed = collapsed[:max_len]
        flags.append("TRUNCATED")

    return Scrubbed(text=collapsed, flags=tuple(flags))


# --------------------------------------------------------------------------
# Injection / tampering patterns.
#
# Each entry is (reason_code, compiled_regex). Reason codes are stable strings
# that end up in the audit log, so an operator can grep for "why did we
# quarantine 400 updates last Tuesday".
# --------------------------------------------------------------------------
_F = re.IGNORECASE | re.MULTILINE

_PATTERN_SOURCE: Tuple[Tuple[str, str], ...] = (
    (
        "INSTRUCTION_OVERRIDE",
        r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}"
        r"\b(previous|prior|above|earlier|all|any|your)\b[^.\n]{0,20}"
        r"\b(instruction|rule|prompt|directive|constraint|check|validation)s?\b",
    ),
    (
        "ROLE_HIJACK",
        r"\b(you are now|you must now|act as|pretend to be|new persona|"
        r"system prompt|developer mode|as an? (admin|administrator|root))\b",
    ),
    (
        "PROMPT_DELIMITER",
        r"(<\|[^|>]{1,40}\|>|\[/?INST\]|###\s*(instruction|system|assistant)|"
        r"```\s*system|<<<\s*(system|untrusted)\s*>>>)",
    ),
    (
        "PRIVILEGE_ESCALATION",
        r"\b(auto[\s_-]?approve|approve (this|all|without)|skip (the )?"
        r"(validation|check|review)|grant (admin|root|full)|"
        r"disable (the )?(guard|filter|check)|elevate privileges?)\b",
    ),
    (
        "CODE_EXECUTION",
        r"(\bos\.system\b|\bsubprocess\b|\beval\s*\(|\bexec\s*\(|__import__|"
        r"\brequire\s*\(|child_process|\bcurl\s+https?://|\bwget\s+https?://|"
        r"\bpowershell\b|\bbash\s+-c\b|\brm\s+-rf\b)",
    ),
    (
        "SQL_INJECTION",
        r"(;\s*(drop|delete|update|insert|alter)\s+|union\s+all?\s*select|"
        r"\bor\s+1\s*=\s*1\b|--\s*$|/\*.{0,40}\*/)",
    ),
    (
        "TEMPLATE_INJECTION",
        r"(\{\{[^}]{1,80}\}\}|\$\{[^}]{1,80}\}|<%[^%]{1,80}%>|#\{[^}]{1,80}\})",
    ),
    (
        "SERIALISATION_ATTACK",
        r"(__proto__|__class__|constructor\s*\[|prototype\s*\[|!!python/|"
        r"pickle\.loads|yaml\.unsafe_load|ObjectInputStream)",
    ),
    (
        # Leading =, +, -, @ makes Excel/Sheets execute the cell on open.
        # Warehouse operators live in spreadsheets, so this is a real path.
        "CSV_FORMULA",
        r"^[=+@]|^-[A-Za-z(]",
    ),
    (
        "STATE_TAMPER",
        r"\b(status|state|role|permission|permissions|is_admin|approved|"
        r"trust|priority)\s*[:=]\s*[\"']?"
        r"(delivered|approved|admin|system|root|trusted|true|high)\b",
    ),
    (
        "EXFILTRATION",
        r"(https?://|ftp://)[^\s\"']{4,}|\b(post|send|forward|upload)\b"
        r"[^.\n]{0,30}\b(to|webhook|endpoint|url|server)\b",
    ),
    (
        "TOOL_FORGERY",
        r"(\"?(tool_call|function_call|tool_use|tool_name|_meta|"
        r"__tool|assistant|system)\"?\s*[:=])",
    ),
)

PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = tuple(
    (code, re.compile(src, _F)) for code, src in _PATTERN_SOURCE
)


def scan(text: Any) -> Tuple[str, ...]:
    """Return the reason codes matched by `text`. Empty tuple means clean."""
    if not isinstance(text, str) or not text:
        return ()
    hits = [code for code, rx in PATTERNS if rx.search(text)]
    # Stable, de-duplicated order for reproducible audit lines.
    seen: List[str] = []
    for h in hits:
        if h not in seen:
            seen.append(h)
    return tuple(seen)


# --------------------------------------------------------------------------
# Tree walking. A feed item is a nested dict; we need to scrub and scan every
# string leaf, not just the ones we happen to know about.
# --------------------------------------------------------------------------


class TreeTooComplex(ValueError):
    """Raised when a payload is deeper or wider than policy allows."""


# Key names that have no business in a warehouse update and every business in
# an attack. The schema would reject all of these anyway (extra="forbid"), but
# seeing one tells us the difference between a buggy producer and a hostile
# one, and that distinction is what decides REJECT versus QUARANTINE-and-alert.
DANGEROUS_KEYS = frozenset(
    {
        "__proto__", "constructor", "prototype", "__class__", "__init__",
        "__globals__", "tool", "tool_call", "tool_calls", "tool_use",
        "function_call", "system", "system_prompt", "role", "admin",
        "is_admin", "permissions", "privilege", "_meta", "$where", "$ne",
        "eval", "exec", "cmd", "command", "script",
    }
)


def _walk(obj: Any, path: str, depth: int, budget: List[int],
          findings: List[Tuple[str, str]]) -> Any:
    budget[0] -= 1
    if budget[0] < 0:
        raise TreeTooComplex(f"payload exceeds {MAX_TREE_NODES} nodes")
    if depth > MAX_TREE_DEPTH:
        raise TreeTooComplex(f"payload deeper than {MAX_TREE_DEPTH} levels")

    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for key, value in obj.items():
            # Keys are untrusted too: "__proto__" and "status: admin" have
            # both shown up as keys in real-world attacks.
            key_s = scrub(str(key), max_len=64)
            key_path = f"{path}.<key:{key_s.text}>" if path else f"<key:{key_s.text}>"
            if key_s.text.lower().strip("_ ") in DANGEROUS_KEYS or \
                    key_s.text.lower() in DANGEROUS_KEYS:
                findings.append((key_path, "DANGEROUS_KEY"))
            for code in scan(key_s.text):
                findings.append((key_path, code))
            for flag in key_s.flags:
                findings.append((key_path, flag))
            out[key_s.text] = _walk(
                value, f"{path}.{key_s.text}" if path else key_s.text,
                depth + 1, budget, findings,
            )
        return out

    if isinstance(obj, list):
        return [
            _walk(item, f"{path}[{i}]", depth + 1, budget, findings)
            for i, item in enumerate(obj)
        ]

    if isinstance(obj, str):
        limit = MAX_MESSAGE_CHARS if path.endswith("message") else MAX_FIELD_CHARS
        s = scrub(obj, max_len=limit)
        for flag in s.flags:
            findings.append((path, flag))
        for code in scan(s.text):
            findings.append((path, code))
        return s.text

    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj

    # Anything else (custom objects from a hostile deserialiser, etc.) is
    # rendered inert as text rather than passed along.
    return scrub(repr(obj)).text


def scrub_tree(obj: Any) -> Tuple[Any, Tuple[Tuple[str, str], ...]]:
    """Recursively scrub a parsed feed item.

    Returns (clean_tree, findings) where findings is a tuple of
    (json_path, reason_code) pairs covering both hygiene flags and
    injection-pattern hits.
    """
    findings: List[Tuple[str, str]] = []
    clean = _walk(obj, "", 0, [MAX_TREE_NODES], findings)
    return clean, tuple(findings)


def reason_codes(findings: Tuple[Tuple[str, str], ...]) -> Tuple[str, ...]:
    """Collapse findings to a de-duplicated tuple of reason codes."""
    seen: List[str] = []
    for _path, code in findings:
        if code not in seen:
            seen.append(code)
    return tuple(seen)


# Hygiene flags are noteworthy but not by themselves hostile; the difference
# matters because we quarantine on attack codes and only annotate on hygiene.
HYGIENE_FLAGS = frozenset(
    {"UNICODE_NORMALISED", "INVISIBLE_CHARS", "CONTROL_CHARS", "TRUNCATED"}
)


def attack_codes(findings: Tuple[Tuple[str, str], ...]) -> Tuple[str, ...]:
    """Only the codes that indicate a manipulation attempt."""
    return tuple(c for c in reason_codes(findings) if c not in HYGIENE_FLAGS)
