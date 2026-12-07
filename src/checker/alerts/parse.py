"""Parse a raw SIEM / SOAR alert into labelled indicators + context.

Recognises the formats an analyst pastes from a dashboard — CEF, LEEF, JSON, and
plain syslog / free text — detects the format, pulls structured fields into roles
(source IP, destination, URL, file hash, sender…), and always sweeps the whole
blob for any indicator the structured parse missed. Pure parsing: nothing is
looked up here (the pipeline scans the indicators afterwards).
"""

from __future__ import annotations

import json
import re
from typing import Any

from checker.alerts.models import AlertIndicator, ParsedAlert
from checker.extract import extract_indicators
from checker.models import IndicatorType
from checker.sanitize import clean_text

MAX_INPUT = 1_000_000
MAX_INDICATORS = 100
MAX_FIELDS = 40

# Field/key name (lowercased) -> the role we give an indicator found there.
# Order matters: more specific keys first.
_ROLES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("srcip", "src_ip", "sourceip", "source_address", "src", "sourceaddress"), "source_ip"),
    (("dstip", "dst_ip", "destinationip", "dest_ip", "dst", "destinationaddress"), "dest_ip"),
    (("requesturl", "request", "url", "uri", "weburl", "http_url", "requesturlfilename"), "url"),
    (("referer", "referrer"), "url"),
    (("domain", "dnsquery", "query", "hostname", "dhost", "destinationhostname"), "domain"),
    (("sha256", "sha-256", "filehash", "hash", "sha1", "sha-1", "md5", "filehashsha256"), "hash"),
    (("sender", "from", "mailfrom", "envelope_from", "email_from"), "sender"),
    (("recipient", "to", "rcptto", "email_to"), "recipient"),
)
# Context fields worth surfacing but not scanning.
_CONTEXT: tuple[tuple[tuple[str, ...], str], ...] = (
    (("shost", "sourcehostname", "computername", "host", "hostname"), "host"),
    (("user", "username", "usrname", "account", "suser", "duser"), "user"),
    (("severity", "sev", "priority"), "severity"),
    (("rt", "devicereceipttime", "timestamp", "time", "@timestamp", "eventtime"), "time"),
    (("act", "action", "deviceaction"), "action"),
)
_INDICATOR_TYPES = {
    IndicatorType.IP: "ip",
    IndicatorType.URL: "url",
    IndicatorType.DOMAIN: "domain",
    IndicatorType.HASH: "hash",
    IndicatorType.EMAIL: "email",
}


def detect_format(text: str) -> str:
    head = text.lstrip()[:16]
    if head.startswith("CEF:"):
        return "cef"
    if head.startswith("LEEF:"):
        return "leef"
    if head[:1] in ("{", "["):
        return "json"
    # RFC5424 "<34>1 ..." or RFC3164 "<34>Mon dd" priority prefix.
    if re.match(r"\A<\d{1,3}>", text.lstrip()):
        return "syslog"
    return "text"


def parse_alert(text: str) -> ParsedAlert:
    text = text[:MAX_INPUT]
    fmt = detect_format(text)
    if fmt == "cef":
        alert = _parse_cef(text)
    elif fmt == "leef":
        alert = _parse_leef(text)
    elif fmt == "json":
        alert = _parse_json(text)
    else:
        alert = ParsedAlert(format=fmt)
        _sweep_kv(text, alert)  # syslog/logfmt: pick up inline key=value pairs
    _sweep_free_text(text, alert)
    _finalize(alert)
    return alert


_KV = re.compile(r"(\w[\w.\-]{0,40})=(\"[^\"]*\"|'[^']*'|\S+)")


def _sweep_kv(text: str, alert: ParsedAlert) -> None:
    for match in _KV.finditer(text[:MAX_INPUT]):
        _ingest_pair(alert, match.group(1), match.group(2).strip("\"'"))


# --- indicator helpers --------------------------------------------------------------
def _classify(value: str) -> tuple[str, str] | None:
    """(type, indicator) of the first indicator in a field value. The field may hold
    more than the indicator ("GET http://x/a HTTP/1.1", "203.0.113.9:4444"): only the
    extracted indicator is kept, so it can be scanned and keeps the field's role."""
    found = extract_indicators(value.strip(), limit=1)
    if not found:
        return None
    kind = _INDICATOR_TYPES.get(found[0].kind)
    return (kind, found[0].value) if kind else None


def _add_indicator(alert: ParsedAlert, value: str, role: str | None) -> None:
    value = value.strip().strip("\"'<>")
    if not value or len(alert.indicators) >= MAX_INDICATORS * 2:
        return
    classified = _classify(value)
    if classified is None:
        return
    kind, indicator = classified
    alert.indicators.append(AlertIndicator(value=clean_text(indicator, 2048), type=kind, role=role))


def _role_for(key: str) -> str | None:
    low = key.lower().strip().lstrip("_")
    for names, role in _ROLES:
        if low in names:
            return role
    return None


def _context_for(key: str) -> str | None:
    low = key.lower().strip().lstrip("_")
    for names, field in _CONTEXT:
        if low in names:
            return field
    return None


def _set_field(alert: ParsedAlert, key: str, value: str) -> None:
    value = clean_text(value.strip(), 300)
    if value and key not in alert.fields and len(alert.fields) < MAX_FIELDS:
        alert.fields[key] = value


def _ingest_pair(alert: ParsedAlert, key: str, value: str) -> None:
    if not value.strip():
        return
    role = _role_for(key)
    if role is not None:
        _add_indicator(alert, value, role)
        return
    context = _context_for(key)
    if context is not None:
        if context == "severity" and not alert.severity:
            alert.severity = clean_text(value.strip(), 40)
        elif context == "time" and not alert.timestamp:
            alert.timestamp = clean_text(value.strip(), 60)
        else:
            _set_field(alert, context, value)


# --- CEF -----------------------------------------------------------------------------
_CEF_EXT = re.compile(r"(\w+)=((?:[^\\=]|\\.)*?)(?=\s+\w+=|$)")


def _parse_cef(text: str) -> ParsedAlert:
    line = text.strip().splitlines()[0]
    # CEF:Version|Vendor|Product|Version|SignatureID|Name|Severity|Extension
    parts = re.split(r"(?<!\\)\|", line, maxsplit=7)

    def unescape(field: str) -> str:
        return field.replace("\\|", "|").replace("\\\\", "\\")

    alert = ParsedAlert(format="cef")
    if len(parts) >= 7:
        alert.vendor = clean_text(unescape(parts[1]), 80) or None
        alert.product = clean_text(unescape(parts[2]), 80) or None
        alert.name = clean_text(unescape(parts[5]), 200) or None
        alert.severity = clean_text(parts[6], 40) or None
    ext = parts[7] if len(parts) >= 8 else ""
    for match in _CEF_EXT.finditer(ext):
        _ingest_pair(alert, match.group(1), match.group(2).replace("\\=", "=").replace("\\|", "|"))
    return alert


# --- LEEF ----------------------------------------------------------------------------
def _parse_leef(text: str) -> ParsedAlert:
    line = text.strip().splitlines()[0]
    parts = line.split("|")
    alert = ParsedAlert(format="leef")
    # LEEF:Version|Vendor|Product|Version|EventID|(Delimiter?)|attributes
    if len(parts) >= 5:
        alert.vendor = clean_text(parts[1], 80) or None
        alert.product = clean_text(parts[2], 80) or None
        alert.name = clean_text(parts[4], 200) or None
    body = parts[-1]
    # The attribute delimiter is a tab by default, but x09 / a caret are common.
    delim = "\t"
    if "\t" not in body:
        delim = "^" if "^" in body and "=" in body else None  # type: ignore[assignment]
    tokens = body.split(delim) if delim else re.split(r"\s+(?=\w+=)", body)
    for token in tokens:
        if "=" in token:
            key, _, value = token.partition("=")
            _ingest_pair(alert, key, value)
    return alert


# --- JSON ----------------------------------------------------------------------------
def _parse_json(text: str) -> ParsedAlert:
    alert = ParsedAlert(format="json")
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):  # malformed, or nested too deeply to parse
        return alert
    _walk_json(data, alert, depth=0)
    # Common top-level names for the rule/signature.
    if isinstance(data, dict):
        for key in ("rule_name", "rule", "signature", "alert", "name", "title", "message"):
            val = data.get(key)
            if isinstance(val, str) and val and not alert.name:
                alert.name = clean_text(val, 200)
                break
    return alert


def _walk_json(node: Any, alert: ParsedAlert, depth: int) -> None:
    if depth > 8 or len(alert.indicators) >= MAX_INDICATORS * 2:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, str):
                _ingest_pair(alert, str(key), value)
            elif isinstance(value, (int, float, bool)):
                continue
            else:
                _walk_json(value, alert, depth + 1)
    elif isinstance(node, list):
        for item in node[:200]:
            _walk_json(item, alert, depth + 1)


# --- free-text sweep + finalize -----------------------------------------------------
def _sweep_free_text(text: str, alert: ParsedAlert) -> None:
    """Catch indicators the structured parse missed (anywhere in the raw blob)."""
    for found in extract_indicators(text, limit=MAX_INDICATORS):
        alert.indicators.append(
            AlertIndicator(
                value=clean_text(found.value, 2048),
                type=_INDICATOR_TYPES.get(found.kind, "unknown"),
                role=None,
            )
        )


def _finalize(alert: ParsedAlert) -> None:
    # Dedup by value; keep the first (role-labelled) occurrence.
    seen: dict[str, AlertIndicator] = {}
    for ind in alert.indicators:
        key = ind.value.lower()
        if key not in seen or (seen[key].role is None and ind.role is not None):
            seen[key] = ind
    alert.indicators = list(seen.values())[:MAX_INDICATORS]
