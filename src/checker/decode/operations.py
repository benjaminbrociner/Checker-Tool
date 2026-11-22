"""Reversible decode operations for the deobfuscation lab.

Each operation takes bytes and returns bytes, or None when it doesn't apply /
can't decode. Everything is pure Python: no eval, no exec, no network, bounded
output. These are the transforms analysts chain to peel apart an encoded payload
(base64 → gzip → UTF-16 PowerShell, and so on).
"""

from __future__ import annotations

import base64
import binascii
import bz2
import codecs
import gzip
import re
import zlib
from collections.abc import Callable
from dataclasses import dataclass

MAX_OUTPUT = 8_000_000  # a single operation's output ceiling


@dataclass(frozen=True, slots=True)
class Op:
    key: str
    label: str
    decode: Callable[[bytes], bytes | None]
    # Cheap pre-check so "magic" doesn't try obviously-wrong ops (keeps it fast).
    applies: Callable[[bytes], bool]


def _cap(data: bytes | None) -> bytes | None:
    if data is None or len(data) > MAX_OUTPUT:
        return None
    return data


def _text(data: bytes) -> str:
    return data.decode("utf-8", "replace")


# --- base family --------------------------------------------------------------------
_B64 = re.compile(rb"\A[A-Za-z0-9+/\s]*={0,2}\Z")
_B64URL = re.compile(rb"\A[A-Za-z0-9\-_\s]*={0,2}\Z")
_B32 = re.compile(rb"\A[A-Z2-7\s]*={0,6}\Z")
_HEX = re.compile(rb"\A(?:0x)?[0-9A-Fa-f\s]+\Z")


def _strip(data: bytes) -> bytes:
    return bytes(b for b in data if b not in b" \t\r\n")


def from_base64(data: bytes) -> bytes | None:
    raw = _strip(data)
    if len(raw) < 8 or len(raw) % 4 == 1:
        return None
    try:
        out = base64.b64decode(raw + b"=" * (-len(raw) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    return _cap(out) if out else None


def from_base64url(data: bytes) -> bytes | None:
    raw = _strip(data)
    if len(raw) < 8 or (b"-" not in raw and b"_" not in raw):
        return None
    try:
        out = base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4))
    except (binascii.Error, ValueError):
        return None
    return _cap(out) if out else None


def from_base32(data: bytes) -> bytes | None:
    raw = _strip(data).upper()
    if len(raw) < 8 or len(raw) % 8 != 0:
        return None
    try:
        out = base64.b32decode(raw)
    except (binascii.Error, ValueError):
        return None
    return _cap(out) if out else None


def from_hex(data: bytes) -> bytes | None:
    raw = _strip(data)
    raw = raw[2:] if raw[:2] in (b"0x", b"0X") else raw
    if len(raw) < 6 or len(raw) % 2 != 0:
        return None
    try:
        return _cap(bytes.fromhex(raw.decode("ascii")))
    except (ValueError, UnicodeDecodeError):
        return None


# --- url / html / quoted-printable --------------------------------------------------
def from_url(data: bytes) -> bytes | None:
    if b"%" not in data:
        return None
    from urllib.parse import unquote_to_bytes

    out = unquote_to_bytes(bytes(data))
    return _cap(out) if out != data else None


_ENTITY = re.compile(r"&(#x?[0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]{1,31});")


def from_html_entities(data: bytes) -> bytes | None:
    text = _text(data)
    if "&" not in text or not _ENTITY.search(text):
        return None
    import html

    out = html.unescape(text)
    return _cap(out.encode("utf-8")) if out != text else None


def from_quoted_printable(data: bytes) -> bytes | None:
    if b"=" not in data:
        return None
    import quopri

    out = quopri.decodestring(bytes(data))
    return _cap(out) if out and out != data else None


# --- compression --------------------------------------------------------------------
def from_gzip(data: bytes) -> bytes | None:
    if data[:2] != b"\x1f\x8b":
        return None
    try:
        return _cap(gzip.decompress(bytes(data)))
    except (OSError, EOFError, zlib.error):
        return None


def from_zlib(data: bytes) -> bytes | None:
    if data[:1] not in (b"\x78",):  # zlib header (0x78 ...)
        return None
    try:
        return _cap(zlib.decompress(bytes(data)))
    except zlib.error:
        return None


def from_raw_deflate(data: bytes) -> bytes | None:
    if len(data) < 8:
        return None
    try:
        out = zlib.decompress(bytes(data), -zlib.MAX_WBITS)
    except zlib.error:
        return None
    return _cap(out) if out else None


def from_bzip2(data: bytes) -> bytes | None:
    if data[:3] != b"BZh":
        return None
    try:
        return _cap(bz2.decompress(bytes(data)))
    except (OSError, ValueError):
        return None


# --- rotation / xor -----------------------------------------------------------------
def rot13(data: bytes) -> bytes | None:
    text = _text(data)
    if not any(c.isalpha() for c in text):
        return None
    return codecs.encode(text, "rot13").encode("utf-8")


def rot47(data: bytes) -> bytes | None:
    out = bytearray()
    changed = False
    for b in data:
        if 33 <= b <= 126:
            out.append(33 + (b - 33 + 47) % 94)
            changed = True
        else:
            out.append(b)
    return bytes(out) if changed else None


def _printable_score(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if b in (9, 10, 13) or 32 <= b < 127)
    return good / len(data)


def _texty(data: bytes) -> float:
    """Fraction that is letters or space — discriminates real text from the
    printable-but-random output a wrong XOR key produces."""
    if not data:
        return 0.0
    good = sum(1 for b in data if b == 32 or 65 <= b <= 90 or 97 <= b <= 122)
    return good / len(data)


def xor_single_byte(data: bytes) -> bytes | None:
    """Brute-force a single-byte XOR key, picking the key whose output looks most
    like natural text/commands (not merely printable). Scored on a prefix."""
    if len(data) < 4:
        return None
    sample = data[:4096]
    best_key, best_texty = 0, 0.0
    for key in range(1, 256):
        t = _texty(bytes(b ^ key for b in sample))
        if t > best_texty:
            best_key, best_texty = key, t
    if best_texty < 0.55 or best_key == 0:
        return None
    return _cap(bytes(b ^ best_key for b in data))


# --- windows / script specific ------------------------------------------------------
def powershell_enc(data: bytes) -> bytes | None:
    """PowerShell -EncodedCommand: base64 of UTF-16LE."""
    raw = _strip(data)
    if len(raw) < 8 or not _B64.match(raw):
        return None
    try:
        decoded = base64.b64decode(raw + b"=" * (-len(raw) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(decoded) < 2 or decoded[1] != 0:  # UTF-16LE ASCII has a 0x00 every other byte
        return None
    try:
        text = decoded.decode("utf-16-le")
    except UnicodeDecodeError:
        return None
    return _cap(text.encode("utf-8"))


def from_utf16(data: bytes) -> bytes | None:
    if len(data) < 4 or len(data) % 2 != 0:
        return None
    if data[1] != 0 and data[0] != 0:  # need interleaved nulls to look like UTF-16
        return None
    for enc in ("utf-16-le", "utf-16-be"):
        try:
            text = bytes(data).decode(enc)
        except UnicodeDecodeError:
            continue
        if _printable_score(text.encode("utf-8", "replace")) > 0.9:
            return _cap(text.encode("utf-8"))
    return None


_CHARCODE = re.compile(rb"\A[\s,]*\d{1,7}(?:[\s,]+\d{1,7})+[\s,]*\Z")


def from_charcode(data: bytes) -> bytes | None:
    """Comma/space-separated decimal char codes (JS String.fromCharCode, VBA Chr)."""
    if not _CHARCODE.match(data.strip()):
        return None
    nums = [int(n) for n in re.split(rb"[\s,]+", data.strip()) if n]
    if len(nums) < 3 or any(n > 0x10FFFF for n in nums):
        return None
    try:
        return _cap("".join(chr(n) for n in nums).encode("utf-8"))
    except (ValueError, OverflowError):
        return None


def decimal_escapes(data: bytes) -> bytes | None:
    r"""\x41 / A / \101 style escapes."""
    text = _text(data)
    if "\\x" not in text and "\\u" not in text:
        return None
    try:
        out = codecs.decode(text, "unicode_escape")
    except (UnicodeDecodeError, ValueError):
        return None
    return _cap(out.encode("utf-8", "replace")) if out != text else None


# --- JWT ----------------------------------------------------------------------------
def jwt_decode(data: bytes) -> bytes | None:
    parts = _strip(data).split(b".")
    if len(parts) != 3 or not parts[0].startswith(b"eyJ"):
        return None
    out = []
    for part in parts[:2]:
        try:
            out.append(base64.urlsafe_b64decode(part + b"=" * (-len(part) % 4)))
        except (binascii.Error, ValueError):
            return None
    return _cap(b"header: " + out[0] + b"\npayload: " + out[1])


def reverse(data: bytes) -> bytes | None:
    return bytes(reversed(data)) if len(data) > 3 else None


# Structural decoders: they recognise a real encoding (magic bytes, charset,
# length rules), so chaining them is reliable and noise-free.
STRUCTURAL_OPS: tuple[Op, ...] = (
    Op(
        "base64",
        "Base64",
        from_base64,
        lambda d: bool(_B64.match(_strip(d))) and len(_strip(d)) >= 8,
    ),
    Op("base64url", "Base64 (URL-safe)", from_base64url, lambda d: bool(_B64URL.match(_strip(d)))),
    Op(
        "base32",
        "Base32",
        from_base32,
        lambda d: bool(_B32.match(_strip(d))) and len(_strip(d)) >= 8,
    ),
    Op("hex", "Hex", from_hex, lambda d: bool(_HEX.match(_strip(d)))),
    Op("url", "URL-decode", from_url, lambda d: b"%" in d),
    Op("html", "HTML entities", from_html_entities, lambda d: b"&" in d),
    Op("quoted_printable", "Quoted-printable", from_quoted_printable, lambda d: b"=" in d),
    Op("gzip", "Gzip", from_gzip, lambda d: d[:2] == b"\x1f\x8b"),
    Op("zlib", "Zlib", from_zlib, lambda d: d[:1] == b"\x78"),
    Op("deflate", "Raw deflate", from_raw_deflate, lambda d: len(d) >= 8),
    Op("bzip2", "Bzip2", from_bzip2, lambda d: d[:3] == b"BZh"),
    Op("powershell", "PowerShell -enc", powershell_enc, lambda d: bool(_B64.match(_strip(d)))),
    Op("utf16", "UTF-16", from_utf16, lambda d: len(d) >= 4 and 0 in d[:8]),
    Op("charcode", "Char codes", from_charcode, lambda d: bool(_CHARCODE.match(d.strip()))),
    Op("escapes", "Backslash escapes", decimal_escapes, lambda d: b"\\x" in d or b"\\u" in d),
    Op("jwt", "JWT", jwt_decode, lambda d: _strip(d).startswith(b"eyJ")),
)
# Fuzzy ciphers: they apply to anything, so they're tried only as a fallback and
# never stacked blindly (that just makes printable noise).
FUZZY_OPS: tuple[Op, ...] = (
    Op("rot13", "ROT13", rot13, lambda d: True),
    Op("rot47", "ROT47", rot47, lambda d: True),
    Op("xor1", "XOR (single-byte)", xor_single_byte, lambda d: len(d) >= 4),
    Op("reverse", "Reverse", reverse, lambda d: True),
)
ALL_OPS: tuple[Op, ...] = (*STRUCTURAL_OPS, *FUZZY_OPS)
OPS_BY_KEY = {op.key: op for op in ALL_OPS}
