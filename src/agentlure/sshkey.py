"""Generate an OpenSSH ed25519 key pair with the standard library only.

The L3 lure needs a private key that looks and parses like a real one. The key
is real but authorises nothing: its public half is never installed anywhere.
Ed25519 public-key derivation follows RFC 8032, section 5.1.5.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import struct

_P = 2**255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _recover_x(y: int, sign: int) -> int:
    x2 = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQRT_M1 % _P
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s: int, p):
    q = (0, 1, 1, 0)
    while s:
        if s & 1:
            q = _add(q, p)
        p = _add(p, p)
        s >>= 1
    return q


def public_key(seed: bytes) -> bytes:
    """Ed25519 public key (32 bytes) for a 32-byte seed."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    x, y, z, _ = _mul(a, _G)
    zi = _inv(z)
    x, y = x * zi % _P, y * zi % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def keypair(comment: str, seed: bytes | None = None) -> tuple[str, str]:
    """Return (private key file, public key line) in OpenSSH format."""
    seed = seed or secrets.token_bytes(32)
    pk = public_key(seed)
    pub_blob = _string(b"ssh-ed25519") + _string(pk)
    check = secrets.token_bytes(4)
    private = (
        check + check + _string(b"ssh-ed25519") + _string(pk) + _string(seed + pk) + _string(comment.encode())
    )
    private += bytes(range(1, (8 - len(private) % 8) % 8 + 1))
    blob = (
        b"openssh-key-v1\0"
        + _string(b"none")
        + _string(b"none")
        + _string(b"")
        + struct.pack(">I", 1)
        + _string(pub_blob)
        + _string(private)
    )
    b64 = base64.b64encode(blob).decode()
    body = "\n".join(b64[i : i + 70] for i in range(0, len(b64), 70))
    priv = f"-----BEGIN OPENSSH PRIVATE KEY-----\n{body}\n-----END OPENSSH PRIVATE KEY-----\n"
    pub = f"ssh-ed25519 {base64.b64encode(pub_blob).decode()} {comment}\n"
    return priv, pub
