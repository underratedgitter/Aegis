"""Scrub text of personal data and credentials.

Logs, incident fields and runbooks can carry email addresses, client addresses and tokens.
Whatever Aegis sends to a model provider goes through `redact_text` first. It works on the
serialised text, so it needs no knowledge of where a value came from, and its replacements
contain no quotes or backslashes, so JSON that went in is still JSON when it comes out.

Alert labels and annotations are scrubbed earlier, before they are stored, with
`redact_label` and `redact_secrets`. Those keep IP addresses, which operators need to tell
targets apart, except under a label that names a client's address.

This is deliberately a blunt, pattern-based filter: it will miss a secret with no
recognisable shape, which is why the model is also never given more than the named tools
return.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from aegis.errors import redact_urls

if TYPE_CHECKING:
    from collections.abc import Callable, Collection, Mapping

_HEX = "[0-9A-Fa-f]{1,4}"
_VALUE = r"[A-Za-z0-9._~+/=-]"


def _replace(label: str) -> str:
    return f"[redacted:{label}]"


def _ipv6(match: re.Match[str]) -> str:
    # A bare "::" (a C++ scope operator, say) has no hex digit and is not an address.
    return _replace("ip") if re.search("[0-9A-Fa-f]", match.group(0)) else match.group(0)


_Rules = tuple[tuple[re.Pattern[str], "str | Callable[[re.Match[str]], str]"], ...]

# Order matters: a credential header is removed whole before the narrower patterns look at it.
_SECRET_RULES: _Rules = (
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
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b"), _replace("email")),
)
_HEX_RULES: _Rules = ((re.compile(r"\b[0-9A-Fa-f]{32,}\b"), _replace("hex")),)
_IP_RULES: _Rules = (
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


# Label names, lowercased with punctuation removed, whose value is secret whatever it looks
# like. A bare "secret" is the name of a Kubernetes Secret, not its content.
_SECRET_LABEL = re.compile(
    r"(?:password|passwd|passphrase|pwd|token|apikey|accesskey|secretkey|privatekey|credentials?"
    r"|authorization|cookie|sessionid|connectionstring|dsn|email|.secret)$"
)
_CLIENT_ADDRESS_LABEL = re.compile(r"(?:(?:client|remote|user|peer|source|src)(?:ip|addr|address|ipaddr|ipaddress)|forwardedfor)$")
# Labels whose long hex values identify a container, image or commit.
_IDENTIFIER_LABEL = re.compile(r"(?:id|uid|sha|digest|revision|commit|image|hash)$")


def _apply(text: str, rules: _Rules) -> str:
    for pattern, replacement in rules:
        text = pattern.sub(replacement, text)
    return text


def redact_text(text: str) -> str:
    """Replace emails, IP addresses, tokens and credential headers with `[redacted:<kind>]`."""
    return _apply(text, _SECRET_RULES + _HEX_RULES + _IP_RULES)


def redact_secrets(text: str, known: Collection[str] = (), *, keep_hex: bool = False) -> str:
    """Like `redact_text`, keeping IP addresses. `known` values are removed wherever they appear."""
    for value in sorted(known, key=len, reverse=True):
        text = text.replace(value, _replace("secret"))
    return _apply(redact_urls(text), _SECRET_RULES if keep_hex else _SECRET_RULES + _HEX_RULES)


def _normalised(key: str) -> str:
    return re.sub("[^a-z0-9]", "", key.lower())


def redact_label(key: str, value: str) -> str:
    """One label's value as it may be stored: judged by its name first, then by its shape."""
    name = _normalised(key)
    if value and _SECRET_LABEL.search(name):
        return _replace("secret")
    if value and _CLIENT_ADDRESS_LABEL.search(name):
        return _replace("ip")
    return redact_secrets(value, keep_hex=bool(_IDENTIFIER_LABEL.search(name)))


def secret_values(labels: Mapping[str, str]) -> set[str]:
    """The values of secret and client address labels that are long enough to find in free text."""
    found = set()
    for key, value in labels.items():
        name = _normalised(key)
        sensitive = _SECRET_LABEL.search(name) or _CLIENT_ADDRESS_LABEL.search(name)
        if sensitive and len(value) >= 4 and not value.startswith("[redacted:"):
            found.add(value)
    return found
