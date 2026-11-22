"""Indicator parsing: refang -> validate -> detect type -> normalize.

Everything here treats input as hostile: length-bounded, no control
characters, explicit allow-lists for schemes, and only linear-time regexes.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from collections.abc import Sequence
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit

import tldextract

from checker.models import HashType, Indicator, IndicatorType


class InvalidIndicatorError(ValueError):
    """Raised when input is not a valid, supported indicator."""


_HASH_LENGTHS = {32: HashType.MD5, 40: HashType.SHA1, 64: HashType.SHA256}
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]{0,15})://")
_ALLOWED_SCHEMES = frozenset({"http", "https", "ftp"})
# "javascript:alert(1)", "data:...", "mailto:..." - a scheme without "//".
# Excludes "host:8080" (digits after the colon) and dotted hosts.
_BARE_SCHEME_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+-]{1,31}):(?!\d|//)")
_LABEL_RE = re.compile(r"(?!-)[a-z0-9_-]{1,63}(?<!-)")
_TLD_RE = re.compile(r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})")
_EMAIL_LOCAL_RE = re.compile(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}")

# Common defanging styles analysts paste from tickets and threat reports.
_REFANG_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^hxxp", re.IGNORECASE), "http"),
    (re.compile(r"^fxp", re.IGNORECASE), "ftp"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[@\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
)


@lru_cache(maxsize=1)
def psl() -> tldextract.TLDExtract:
    # Bundled Public Suffix List snapshot only: no surprise network fetches
    # (which would also leak usage) and no writes to a cache directory.
    return tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def refang(text: str) -> str:
    out = text.strip().strip("\"'<>`")
    for pattern, replacement in _REFANG_RULES:
        out = pattern.sub(replacement, out)
    return out


def _reject_unsafe_chars(text: str) -> None:
    for ch in text:
        if ch.isspace():
            raise InvalidIndicatorError("Indicator must not contain whitespace.")
        if unicodedata.category(ch) in ("Cc", "Cf", "Cs"):
            raise InvalidIndicatorError("Indicator contains control or invisible characters.")


def _is_internal_host(host: str, suffixes: Sequence[str]) -> bool:
    for suffix in suffixes:
        bare = suffix.lower().lstrip(".")
        if host == bare or host.endswith("." + bare):
            return True
    return False


def _normalize_domain(text: str, internal: Sequence[str] = ()) -> str:
    candidate = text.strip().rstrip(".").lower()
    if not candidate or len(candidate) > 253:
        raise InvalidIndicatorError("Not a valid domain name.")
    try:
        # IDNA-encode so lookups use the punycode form registries know.
        ascii_name = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise InvalidIndicatorError("Not a valid domain name.") from exc
    labels = ascii_name.split(".")
    if len(labels) == 1 and _is_internal_host(ascii_name, internal):
        # e.g. "localhost": valid as an internal host, never sent anywhere.
        if not _LABEL_RE.fullmatch(ascii_name):
            raise InvalidIndicatorError("Not a valid host name.")
        return ascii_name
    if len(labels) < 2:
        raise InvalidIndicatorError("A domain needs at least two labels (e.g. example.com).")
    if not all(_LABEL_RE.fullmatch(label) for label in labels[:-1]):
        raise InvalidIndicatorError("Not a valid domain name.")
    if not _TLD_RE.fullmatch(labels[-1]):
        raise InvalidIndicatorError("Not a valid top-level domain.")
    return ascii_name


def _domain_indicator(
    raw: str, domain: str, kind: IndicatorType, value: str, internal: Sequence[str]
) -> Indicator:
    registered = psl()(domain).top_domain_under_public_suffix or None
    reason: str | None = None
    if _is_internal_host(domain, internal):
        reason = "internal domain suffix"
    elif registered is None:
        reason = "no public suffix (not a public internet domain)"
    return Indicator(
        raw=raw,
        value=value,
        type=kind,
        host=domain,
        registered_domain=registered,
        is_internal=reason is not None,
        internal_reason=reason,
    )


def _parse_hash(raw: str, text: str) -> Indicator | None:
    hash_type = _HASH_LENGTHS.get(len(text))
    if hash_type is None or not _HEX_RE.fullmatch(text):
        return None
    return Indicator(raw=raw, value=text.lower(), type=IndicatorType.HASH, hash_type=hash_type)


def _parse_ip(raw: str, text: str) -> Indicator | None:
    try:
        ip = ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return None
    internal = not ip.is_global
    return Indicator(
        raw=raw,
        value=str(ip),
        type=IndicatorType.IP,
        host_is_ip=True,
        is_internal=internal,
        internal_reason="non-public IP range (private, loopback, reserved...)"
        if internal
        else None,
    )


def _parse_email(raw: str, text: str, internal: Sequence[str]) -> Indicator | None:
    if text.count("@") != 1 or "://" in text:
        return None
    local, _, domain_part = text.partition("@")
    if not _EMAIL_LOCAL_RE.fullmatch(local):
        return None
    domain = _normalize_domain(domain_part, internal)
    return _domain_indicator(raw, domain, IndicatorType.EMAIL, f"{local}@{domain}", internal)


def _parse_url(raw: str, text: str, internal: Sequence[str]) -> Indicator:
    match = _SCHEME_RE.match(text)
    bare = _BARE_SCHEME_RE.match(text)
    if match is None and bare is not None and bare.group(1).lower() not in _ALLOWED_SCHEMES:
        raise InvalidIndicatorError("Only http, https and ftp URLs are supported.")
    if match is None:
        text = "http://" + text
    elif match.group(1).lower() not in _ALLOWED_SCHEMES:
        raise InvalidIndicatorError("Only http, https and ftp URLs are supported.")

    try:
        parts = urlsplit(text)
        port = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise InvalidIndicatorError("Malformed URL.") from exc
    hostname = parts.hostname
    if not hostname:
        raise InvalidIndicatorError("URL has no host.")

    ip_ind = _parse_ip(raw, hostname)
    if ip_ind is not None:
        host = ip_ind.value
        host_for_netloc = f"[{host}]" if ":" in host else host
    else:
        host = _normalize_domain(hostname, internal)
        host_for_netloc = host

    userinfo = parts.netloc.rpartition("@")[0] if "@" in parts.netloc else ""
    netloc = (f"{userinfo}@" if userinfo else "") + host_for_netloc
    if port is not None:
        netloc += f":{port}"
    value = urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment))

    if ip_ind is not None:
        return Indicator(
            raw=raw,
            value=value,
            type=IndicatorType.URL,
            host=host,
            host_is_ip=True,
            is_internal=ip_ind.is_internal,
            internal_reason=ip_ind.internal_reason,
        )
    return _domain_indicator(raw, host, IndicatorType.URL, value, internal)


def detect(
    raw: str,
    *,
    max_length: int = 2048,
    internal_suffixes: Sequence[str] = (),
    forced_type: IndicatorType | None = None,
) -> Indicator:
    """Parse user input into a normalized Indicator, or raise InvalidIndicatorError."""
    if len(raw) > max_length:
        raise InvalidIndicatorError(f"Input is longer than {max_length} characters.")
    text = refang(raw)
    if not text:
        raise InvalidIndicatorError("Input is empty.")
    _reject_unsafe_chars(text)
    # Keep only a bounded copy of the original for the report.
    raw = raw.strip()[:max_length]

    if forced_type is not None:
        return _parse_as(raw, text, forced_type, internal_suffixes)

    for parser in (_parse_hash, _parse_ip):
        found = parser(raw, text)
        if found is not None:
            return found
    if "@" in text and "://" not in text and "/" not in text:
        email = _parse_email(raw, text, internal_suffixes)
        if email is not None:
            return email
    if _SCHEME_RE.match(text) or any(c in text for c in "/?#@:"):
        return _parse_url(raw, text, internal_suffixes)
    domain = _normalize_domain(text, internal_suffixes)
    return _domain_indicator(raw, domain, IndicatorType.DOMAIN, domain, internal_suffixes)


def _parse_as(raw: str, text: str, kind: IndicatorType, internal: Sequence[str]) -> Indicator:
    result: Indicator | None
    if kind is IndicatorType.EML:
        raise InvalidIndicatorError("Email files (.eml) are analyzed with scan-eml / Open .eml.")
    if kind is IndicatorType.HASH:
        result = _parse_hash(raw, text)
    elif kind is IndicatorType.IP:
        result = _parse_ip(raw, text)
    elif kind is IndicatorType.EMAIL:
        result = _parse_email(raw, text, internal)
    elif kind is IndicatorType.URL:
        result = _parse_url(raw, text, internal)
    else:
        domain = _normalize_domain(text, internal)
        result = _domain_indicator(raw, domain, IndicatorType.DOMAIN, domain, internal)
    if result is None:
        raise InvalidIndicatorError(f"Input is not a valid {kind.value}.")
    return result
