"""Defensive exports: blocklists and an ATT&CK Navigator layer.

Turn a scan or alert report into artifacts a SOC pushes to its own tooling —
a plain IOC blocklist, Suricata/Snort rules, or a MITRE ATT&CK Navigator layer.
These use the real (un-defanged) indicator values so they're directly usable;
internal indicators (private IPs, your own domains) and anything below the
Suspicious bar are left out. Built from the output dict, live or from history.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from checker import APP_NAME, __version__
from checker.models import Verdict
from checker.report.export import refang_value, tlp_label
from checker.sanitize import clean_text

MAX_ENTRIES = 2000
_ACTIONABLE = {Verdict.MALICIOUS.value, Verdict.SUSPICIOUS.value}
GENERATED_BY = f"{APP_NAME} {__version__}"


def _flatten(data: dict[str, Any]) -> list[dict[str, Any]]:
    out = [data]
    for child in data.get("children") or []:
        out += _flatten(child)
    return out


def _raw(ind: dict[str, Any], key: str, shown_key: str) -> str | None:
    value = ind.get(key)
    if value:
        return str(value)
    shown = ind.get(shown_key)
    return refang_value(str(shown)) if shown else None


class BlockEntry:
    __slots__ = ("score", "type", "value", "verdict")

    def __init__(self, type_: str, value: str, verdict: str, score: float) -> None:
        self.type = type_
        self.value = clean_text(value, 2048)
        self.verdict = verdict
        self.score = score


def collect_entries(data: dict[str, Any]) -> list[BlockEntry]:
    """Actionable IOCs (Suspicious/Malicious, not internal), deduped by value."""
    entries: dict[tuple[str, str], BlockEntry] = {}
    for item in _flatten(data):
        if item["verdict"] not in _ACTIONABLE:
            continue
        ind = item["indicator"]
        if ind.get("is_internal"):
            continue
        kind = ind["type"]
        score = item.get("score") or 0
        verdict = item["verdict"]
        if kind == "file":
            sha = (item.get("file") or {}).get("sha256")
            if sha:
                _put(entries, "hash", sha, verdict, score)
        elif kind == "hash":
            _put(entries, "hash", _raw(ind, "raw_value", "value") or "", verdict, score)
        elif kind == "ip":
            _put(entries, "ip", _raw(ind, "raw_value", "value") or "", verdict, score)
        elif kind == "domain":
            _put(entries, "domain", _raw(ind, "raw_value", "value") or "", verdict, score)
        elif kind == "email":
            _put(entries, "email", _raw(ind, "raw_value", "value") or "", verdict, score)
        elif kind == "url":
            _put(entries, "url", _raw(ind, "raw_value", "value") or "", verdict, score)
            host = _raw(ind, "raw_host", "host")
            if host:
                kind2 = "ip" if _looks_ip(host) else "domain"
                _put(entries, kind2, host, verdict, score)
    return list(entries.values())[:MAX_ENTRIES]


def _put(
    entries: dict[tuple[str, str], BlockEntry], kind: str, value: str, verdict: str, score: float
) -> None:
    value = value.strip()
    if not value:
        return
    key = (kind, value.lower())
    existing = entries.get(key)
    if existing is None or score > existing.score:
        entries[key] = BlockEntry(kind, value, verdict, score)


def _looks_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


# --- plain blocklist ----------------------------------------------------------------
_SECTIONS = [
    ("ip", "IP addresses"),
    ("domain", "Domains"),
    ("url", "URLs"),
    ("email", "Email addresses"),
    ("hash", "File hashes (SHA-256)"),
]


def to_blocklist(data: dict[str, Any]) -> str:
    entries = collect_entries(data)
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%SZ")
    lines = [
        f"# {GENERATED_BY} blocklist — generated {now}",
        "# Suspicious/Malicious indicators only. Review before enforcing.",
    ]
    if tlp_label(data):
        lines.insert(1, f"# {tlp_label(data)}")
    for kind, title in _SECTIONS:
        values = sorted({e.value for e in entries if e.type == kind})
        if values:
            lines.append(f"\n# {title}")
            lines.extend(values)
    if not entries:
        lines.append("# (no actionable indicators)")
    return "\n".join(lines) + "\n"


# --- Suricata / Snort ---------------------------------------------------------------
def _escape_rule(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace(";", "\\;")


# Bytes with a meaning inside content:"..." ('|' opens hex mode): written in hex
# notation, which Suricata and Snort both accept.
_CONTENT_HEX = {"\\": "|5C|", '"': "|22|", ";": "|3B|", "|": "|7C|"}


def _content(value: str) -> str:
    return "".join(_CONTENT_HEX.get(ch, ch) for ch in value)


def to_suricata(data: dict[str, Any]) -> str:
    entries = collect_entries(data)
    now = datetime.now(UTC).strftime("%Y-%m-%d")
    lines = [f"# {GENERATED_BY} Suricata/Snort rules — {now}. Tune sid range before use."]
    if tlp_label(data):
        lines.append(f"# {tlp_label(data)}")
    sid = 2_000_000
    for entry in entries:
        rule = _rule(entry, sid)
        if rule:
            lines.append(rule)
            sid += 1
    if sid == 2_000_000:
        lines.append("# (no IP/domain/URL indicators to turn into rules)")
    return "\n".join(lines) + "\n"


def _rule(entry: BlockEntry, sid: int) -> str | None:
    msg = f"{APP_NAME} {entry.verdict} {entry.type}"
    tail = f'msg:"{_escape_rule(msg)}"; sid:{sid}; rev:1;'
    if entry.type == "ip":
        return f"alert ip $HOME_NET any -> {entry.value} any ({tail})"
    if entry.type == "domain":
        host = _content(entry.value)
        return f'alert dns $HOME_NET any -> any any (dns.query; content:"{host}"; nocase; {tail})'
    if entry.type == "url":
        from urllib.parse import urlsplit

        try:
            path = urlsplit(entry.value).path or "/"
        except ValueError:
            return None
        content = _content(path)
        return f'alert http $HOME_NET any -> any any (http.uri; content:"{content}"; {tail})'
    return None


# --- MITRE ATT&CK Navigator layer ---------------------------------------------------
def _techniques(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tech: dict[str, dict[str, Any]] = {}
    for item in _flatten(data):
        for signal in item.get("signals") or []:
            for tid in signal.get("attack") or []:
                tid = clean_text(str(tid), 20)
                entry = tech.setdefault(tid, {"count": 0, "detail": ""})
                entry["count"] += 1
                if not entry["detail"]:
                    entry["detail"] = clean_text(str(signal.get("detail", "")), 200)
    return tech


def _color(count: int) -> str:
    # Pale → strong orange by how many signals touched the technique.
    if count <= 1:
        return "#ffe0b2"
    return "#fb8c00" if count <= 3 else "#e65100"


def to_navigator(data: dict[str, Any]) -> dict[str, Any]:
    tech = _techniques(data)
    ind = data.get("indicator", {})
    name = clean_text(f"{APP_NAME}: {ind.get('value', 'scan')}", 120)
    techniques = [
        {
            "techniqueID": tid,
            "score": min(100, info["count"] * 25),
            "color": _color(info["count"]),
            "comment": info["detail"],
            "enabled": True,
        }
        for tid, info in sorted(tech.items())
    ]
    return {
        "name": name,
        "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": clean_text(str(data.get("summary", "")), 500),
        "techniques": techniques,
        "gradient": {"colors": ["#ffe0b2", "#e65100"], "minValue": 0, "maxValue": 100},
        "legendItems": [],
        "metadata": [{"name": "generated-by", "value": GENERATED_BY}]
        + ([{"name": "tlp", "value": str(tlp_label(data))}] if tlp_label(data) else []),
    }


def to_navigator_json(data: dict[str, Any]) -> str:
    return json.dumps(to_navigator(data), indent=2, ensure_ascii=False)
