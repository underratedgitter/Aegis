"""Scrub text of personal data and credentials before it leaves for an LLM.

Logs, incident fields and runbooks can carry email addresses, client addresses and tokens.
Whatever Aegis sends to a model provider goes through `redact_text` first. It works on the
serialised text, so it needs no knowledge of where a value came from, and its replacements
contain no quotes or backslashes, so JSON that went in is still JSON when it comes out.
It is deliberately a blunt, pattern-based filter: it will miss a secret with no recognisable
shape, which is why the model is also never given more than the named tools return.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

_HEX = "[0-9A-Fa-f]{1,4}"
_VALUE = r"[A-Za-z0-9._~+/=-]"


def _replace(label: str) -> str:
    return f"[redacted:{label}]"


def _ipv6(match: re.Match[str]) -> str:
    # A bare "::" (a C++ scope operator, say) has no hex digit and is not an address.
    return _replace("ip") if re.search("[0-9A-Fa-f]", match.group(0)) else match.group(0)


# Order matters: a credential header is removed whole before the narrower patterns look at it.
_RULES: tuple[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    (
        re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?)(?:(?:bearer|basic|token)\s+)?[^\s\"',;]+"),
        r"\1" + _replace("credential"),
    ),
    # A bearer token has a digit or punctuation in it; the plain word after "bearer" does not.
    (re.compile(rf"(?i)\b(bearer\s+)(?={_VALUE}*[0-9._~+/=-]){_VALUE}{{8,}}"), r"\1" + _replace("token")),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), _replace("token")),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}"), _replace("token")),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), _replace("token")),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"), _replace("token")),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), _replace("token")),
    (
        re.compile(
            r"(?i)\b((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)s?[\"']?"
            r"\s*[:=]\s*[\"']?)[^\s\"'&,;}]{8,}"
        ),
        r"\1" + _replace("secret"),
    ),
    (re.compile(r"\b[0-9A-Fa-f]{32,}\b"), _replace("hex")),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b"), _replace("email")),
    (
        re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)"),
        _replace("ip"),
    ),
    (re.compile(rf"(?<![\w:])(?:{_HEX}:){{7}}{_HEX}(?![\w:])"), _replace("ip")),
    (
        re.compile(rf"(?<![\w:])(?:{_HEX}(?::{_HEX}){{0,6}})?::(?:{_HEX}(?::{_HEX}){{0,6}})?(?![\w:])"),
        _ipv6,
    ),
)


def redact_text(text: str) -> str:
    """Replace emails, IP addresses, tokens and credential headers with `[redacted:<kind>]`."""
    for pattern, replacement in _RULES:
        text = pattern.sub(replacement, text)
    return text
