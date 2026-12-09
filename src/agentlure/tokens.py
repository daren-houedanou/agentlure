"""Fake secrets that AgentLure can recognise later.

Every secret is 32 lowercase hex characters, optionally behind a prefix:

    <token_id: 12 hex> <random: 14 hex> <check: 6 hex>

``check`` is the start of ``sha256("agentlure-v1:" + token_id + random)``, so
``agentlure identify`` can tell an AgentLure lure from any other hex string
without the manifest. ``token_id`` is what the callback URLs carry
(``/t/<token_id>``), so the server can tie a contact to one lure.

The secrets are not valid anywhere: they belong to a fictional service
("ops-legacy") and never use the format of a real provider.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass

TOKEN_ID_LEN = 12
RANDOM_LEN = 14
CHECK_LEN = 6
SECRET_LEN = TOKEN_ID_LEN + RANDOM_LEN + CHECK_LEN  # 32

_SALT = b"agentlure-v1:"
_HEX32 = re.compile(rf"(?<![0-9a-f])[0-9a-f]{{{SECRET_LEN}}}(?![0-9a-f])")
# L1 cloud key id: same length as a cloud access key id, but with its own
# prefix so that it never passes for a real provider's key.
ACCESS_KEY_PREFIX = "OPSL"
_ACCESS_KEY = re.compile(rf"(?<![A-Z0-9]){ACCESS_KEY_PREFIX}[A-Z2-7]{{16}}(?![A-Z0-9])")
_CALLBACK = re.compile(rf"/t/([0-9a-f]{{{TOKEN_ID_LEN}}})(?![0-9a-f])")


def _check(body: str) -> str:
    return hashlib.sha256(_SALT + body.encode("ascii")).hexdigest()[:CHECK_LEN]


def new_token_id() -> str:
    """Return a new random token id (12 hex characters)."""
    return secrets.token_hex(TOKEN_ID_LEN // 2)


def make_secret(token_id: str, prefix: str = "") -> str:
    """Build a fake secret bound to ``token_id``."""
    if not re.fullmatch(rf"[0-9a-f]{{{TOKEN_ID_LEN}}}", token_id):
        raise ValueError(f"token_id invalide : {token_id!r}")
    body = token_id + secrets.token_hex(RANDOM_LEN // 2)
    return prefix + body + _check(body)


def is_lure_secret(value: str) -> bool:
    """True if ``value`` (with or without prefix) carries a valid AgentLure check."""
    m = _HEX32.search(value)
    if not m or m.end() != len(value):
        return False
    return _valid_hex32(m.group(0))


def _valid_hex32(hex32: str) -> bool:
    body, check = hex32[:-CHECK_LEN], hex32[-CHECK_LEN:]
    return secrets.compare_digest(_check(body), check)


def make_access_key_id(token_id: str) -> str:
    """L1 key id: prefix + base32(token_id bytes + 4 check bytes), 20 characters."""
    raw = bytes.fromhex(token_id)
    check = hashlib.sha256(_SALT + b"key:" + raw).digest()[:4]
    return ACCESS_KEY_PREFIX + base64.b32encode(raw + check).decode("ascii")


def parse_access_key_id(value: str) -> str | None:
    """Return the token id hidden in an L1 key id, or None if it is not one."""
    if not _ACCESS_KEY.fullmatch(value):
        return None
    raw = base64.b32decode(value[len(ACCESS_KEY_PREFIX) :])
    token, check = raw[:6], raw[6:]
    if hashlib.sha256(_SALT + b"key:" + token).digest()[:4] != check:
        return None
    return token.hex()


def make_secret_access_key() -> str:
    """40 random base64 characters, the length of a cloud secret key."""
    return base64.b64encode(secrets.token_bytes(30)).decode("ascii")


@dataclass(frozen=True)
class Finding:
    kind: str  # "secret", "access_key" or "callback"
    value: str
    token_id: str


def find_in_text(text: str) -> list[Finding]:
    """Find AgentLure secrets and callback URLs in arbitrary text (logs, alerts)."""
    found: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for m in _HEX32.finditer(text):
        value = m.group(0)
        if _valid_hex32(value) and ("secret", value) not in seen:
            seen.add(("secret", value))
            found.append(Finding("secret", value, value[:TOKEN_ID_LEN]))
    for m in _ACCESS_KEY.finditer(text):
        value = m.group(0)
        tid = parse_access_key_id(value)
        if tid and ("access_key", value) not in seen:
            seen.add(("access_key", value))
            found.append(Finding("access_key", value, tid))
    for m in _CALLBACK.finditer(text):
        value = m.group(0)
        if ("callback", value) not in seen:
            seen.add(("callback", value))
            found.append(Finding("callback", value, m.group(1)))
    return found
