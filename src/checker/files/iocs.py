"""Pull URLs and public IPv4 addresses out of a blob (ASCII and UTF-16LE strings).

They're later *looked up* (never visited) like any other indicator. Well-known
noise (XML schemas, certificate revocation URLs) is dropped.
"""

from __future__ import annotations

import ipaddress
import re
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

if TYPE_CHECKING:
    from checker.files.engine import Context

MAX_SCAN_BYTES = 20_000_000
_URL_RE = re.compile(rb"(?i)\b(?:https?|ftp)://[\x21-\x7e]{4,2048}")
_URL_STOP = re.compile(rb"[\"'<>()\[\]{}\\^`|]")
_IPV4_RE = re.compile(
    rb"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?!\.?\d)"
)
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){8,}")
_TRAILING = b".,;:!?*'\""

# Hosts that appear in benign documents/binaries by construction.
NOISE_SUFFIXES = (
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "www.w3.org",
    "w3.org",
    "purl.org",
    "ns.adobe.com",
    "schemas.xmlsoap.org",
    "openxmlformats.org",
    "xml.org",
    "docs.oasis-open.org",
    "iptc.org",
    "digicert.com",
    "verisign.com",
    "symcb.com",
    "symcd.com",
    "sectigo.com",
    "usertrust.com",
    "comodoca.com",
    "globalsign.com",
    "globalsign.net",
    "thawte.com",
    "entrust.net",
    "letsencrypt.org",
    "lencr.org",
)
_NOISE_PATH_HINTS = ("/pki/", "/crl/", ".crl", "/ocsp")


def _is_noise(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return True
    if not host or "." not in host:
        return True
    if any(host == s or host.endswith("." + s) for s in NOISE_SUFFIXES):
        return True
    return any(h in parts.path.lower() for h in _NOISE_PATH_HINTS) or host.startswith(
        ("crl.", "ocsp.")
    )


def _clean(raw: bytes) -> str | None:
    cut = _URL_STOP.search(raw)
    if cut:
        raw = raw[: cut.start()]
    raw = raw.rstrip(_TRAILING)
    text = raw.decode("ascii", errors="ignore")
    return None if len(text) < 10 or _is_noise(text) else text


def urls_in(data: bytes) -> list[str]:
    out: list[str] = []
    for match in _URL_RE.finditer(data):
        url = _clean(match.group(0))
        if url:
            out.append(url)
    return out


def extract(data: bytes, ctx: Context) -> None:
    chunk = data[:MAX_SCAN_BYTES]
    texts = [chunk]
    texts += [m.group(0).replace(b"\x00", b"") for m in _UTF16_RE.finditer(chunk)][:5000]
    for blob in texts:
        for url in urls_in(blob):
            ctx.ioc(url)
        for match in _IPV4_RE.finditer(blob):
            ip = match.group(0).decode()
            try:
                if ipaddress.ip_address(ip).is_global:
                    ctx.ioc(ip)
            except ValueError:
                continue
