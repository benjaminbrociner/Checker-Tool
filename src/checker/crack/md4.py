"""Pure-Python MD4 (for NTLM = MD4(UTF-16LE password)).

OpenSSL dropped MD4, so hashlib can't do it, but NTLM hashes are everyday SOC/IR
work. This is a self-contained implementation so NTLM cracking works with no
add-ons. It is only ever used to hash candidate passwords locally.
"""

from __future__ import annotations

import struct

_MASK = 0xFFFFFFFF


def _lrot(x: int, n: int) -> int:
    x &= _MASK
    return ((x << n) | (x >> (32 - n))) & _MASK


def md4(message: bytes) -> bytes:
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    length = len(message)
    message += b"\x80"
    message += b"\x00" * ((56 - (length + 1) % 64) % 64)
    message += struct.pack("<Q", length * 8)

    for off in range(0, len(message), 64):
        x = struct.unpack("<16I", message[off : off + 64])
        aa, bb, cc, dd = a, b, c, d

        def f(a: int, b: int, c: int, d: int, k: int, s: int, x: tuple[int, ...] = x) -> int:
            return _lrot(a + ((b & c) | (~b & d)) + x[k], s)

        for k in range(0, 16, 4):
            a = f(a, b, c, d, k, 3)
            d = f(d, a, b, c, k + 1, 7)
            c = f(c, d, a, b, k + 2, 11)
            b = f(b, c, d, a, k + 3, 19)

        def g(a: int, b: int, c: int, d: int, k: int, s: int, x: tuple[int, ...] = x) -> int:
            return _lrot(a + ((b & c) | (b & d) | (c & d)) + x[k] + 0x5A827999, s)

        for k in range(4):
            a = g(a, b, c, d, k, 3)
            d = g(d, a, b, c, k + 4, 5)
            c = g(c, d, a, b, k + 8, 9)
            b = g(b, c, d, a, k + 12, 13)

        def h(a: int, b: int, c: int, d: int, k: int, s: int, x: tuple[int, ...] = x) -> int:
            return _lrot(a + (b ^ c ^ d) + x[k] + 0x6ED9EBA1, s)

        for k in (0, 2, 1, 3):
            a = h(a, b, c, d, k, 3)
            d = h(d, a, b, c, k + 8, 9)
            c = h(c, d, a, b, k + 4, 11)
            b = h(b, c, d, a, k + 12, 15)

        a = (a + aa) & _MASK
        b = (b + bb) & _MASK
        c = (c + cc) & _MASK
        d = (d + dd) & _MASK

    return struct.pack("<4I", a, b, c, d)


def ntlm(password: str) -> str:
    return md4(password.encode("utf-16-le")).hex()
