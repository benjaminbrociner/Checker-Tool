"""Pull indicators out of free text (alert bodies, emails, threat reports, logs).

Used by bulk scanning. Defanged forms are refanged first ("hxxps://evil[.]com").
Domains are only accepted when their suffix is on the Public Suffix List, so
file names like "report.pdf" don't become domains (".zip"/".mov" are real TLDs
and are kept on purpose: they are used in phishing).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from checker.detect import psl
from checker.models import IndicatorType

MAX_TEXT = 1_000_000
DEFAULT_LIMIT = 100

_REFANG = (
    (re.compile(r"\bhxxp(s?)\b", re.IGNORECASE), r"http\1"),
    (re.compile(r"\bfxp\b", re.IGNORECASE), "ftp"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[@\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
)
_URL = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`{}|\\^\[\]]{3,2048}", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})+\b")
_IPV4 = re.compile(
    r"(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?!\.?\d)"
)
_HASH = re.compile(
    r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{64}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{32})(?![0-9A-Fa-f])"
)
_DOMAIN = re.compile(
    r"(?<![\w@.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![\w.-]*@)(?![\w-])"
)
_TRAILING = ".,;:!?)]}'\"*>"


@dataclass(frozen=True, slots=True)
class Found:
    value: str
    kind: IndicatorType


def refang_text(text: str) -> str:
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def _valid_domain(domain: str) -> bool:
    parts = psl()(domain)
    return bool(parts.suffix and parts.domain) and not domain.replace(".", "").isdigit()


def _url_key(url: str) -> str:
    """Dedup key: scheme and host are case-insensitive, the path is not."""
    scheme, sep, rest = url.partition("://")
    host, slash, path = rest.partition("/")
    return f"{scheme.lower()}{sep}{host.lower()}{slash}{path}"


class _Done(Exception):
    """The limit is reached: stop scanning."""


def extract_indicators(text: str, limit: int = DEFAULT_LIMIT) -> list[Found]:
    """Unique indicators: URLs, emails, IPs, hashes, then domains (each in order of
    appearance). Linear time: covered text is tracked in a byte mask, not a list."""
    text = refang_text(text[:MAX_TEXT])
    found: dict[str, Found] = {}
    covered = bytearray(len(text))  # 1 = part of an indicator already taken

    def add(value: str, kind: IndicatorType, span: tuple[int, int]) -> None:
        key = _url_key(value) if kind is IndicatorType.URL else value.lower()
        if key not in found:
            found[key] = Found(value, kind)
            if len(found) >= limit:
                raise _Done
        covered[span[0] : span[1]] = b"\x01" * (span[1] - span[0])

    def inside(span: tuple[int, int]) -> bool:
        # Entirely within text already taken (e.g. the host of a URL).
        return span[1] > span[0] and covered.find(0, span[0], span[1]) == -1

    try:
        for m in _URL.finditer(text):
            url = m.group(0).rstrip(_TRAILING)
            add(url, IndicatorType.URL, (m.start(), m.start() + len(url)))
        for m in _EMAIL.finditer(text):
            if not inside(m.span()):
                add(m.group(0), IndicatorType.EMAIL, m.span())
        for m in _IPV4.finditer(text):
            if inside(m.span()):
                continue
            try:
                ipaddress.ip_address(m.group(0))
            except ValueError:
                continue
            add(m.group(0), IndicatorType.IP, m.span())
        for m in _HASH.finditer(text):
            if not inside(m.span()):
                add(m.group(0).lower(), IndicatorType.HASH, m.span())
        for m in _DOMAIN.finditer(text):
            domain = m.group(0).rstrip(".")
            if not inside(m.span()) and _valid_domain(domain.lower()):
                add(domain.lower(), IndicatorType.DOMAIN, m.span())
    except _Done:
        pass
    return list(found.values())
