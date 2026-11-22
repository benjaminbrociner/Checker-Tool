"""Hunting-rule exports: Sigma (SIEM queries) and YARA (file hashes).

Turns the actionable IOCs of a report (Suspicious/Malicious, not internal) into
rules a SOC can drop into its SIEM or EDR to sweep for other hits:

- Sigma: one rule per IOC family — DNS queries for domains, firewall/network
  connections for IPs, proxy logs for URLs, process-creation hashes for files.
  Field names follow the Sigma taxonomy so any backend (Splunk, Elastic,
  Sentinel, QRadar via pySigma) can convert them.
- YARA: a hash-module rule matching the exact samples (MD5/SHA-1/SHA-256).

Built with the same collector as the blocklist, from live or history reports.
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import yaml

from checker import APP_NAME
from checker.models import Verdict
from checker.report.defensive import GENERATED_BY, BlockEntry, collect_entries
from checker.report.export import tlp_label, tlp_of
from checker.sanitize import clean_text

_HASH_ALGOS = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX = re.compile(r"^[0-9a-f]+$")
# A stable namespace so the same IOC set exported twice keeps the same rule ids.
_NS = uuid.UUID("6b1e1a52-3c5e-4f4e-9a57-0c3c1f3f7a11")


def _attack_tags(data: dict[str, Any]) -> list[str]:
    tags: set[str] = set()
    stack = [data]
    while stack:
        item = stack.pop()
        stack.extend(item.get("children") or [])
        for signal in item.get("signals") or []:
            for tid in signal.get("attack") or []:
                tid = clean_text(str(tid), 20).lower()
                if re.fullmatch(r"t\d{4}(\.\d{3})?", tid):
                    tags.add(f"attack.{tid}")
    return sorted(tags)


def _level(entries: list[BlockEntry]) -> str:
    return "high" if any(e.verdict == Verdict.MALICIOUS.value for e in entries) else "medium"


def _hashes(entries: list[BlockEntry]) -> list[tuple[str, str]]:
    out = []
    for e in entries:
        value = e.value.lower()
        algo = _HASH_ALGOS.get(len(value))
        if e.type == "hash" and algo and _HEX.match(value):
            out.append((algo, value))
    return out


def _subject(data: dict[str, Any]) -> str:
    ind = data.get("indicator") or {}
    return clean_text(str(ind.get("value") or "scan"), 120)


# --- Sigma ----------------------------------------------------------------------------
def _sigma_rules(data: dict[str, Any]) -> list[dict[str, Any]]:
    entries = collect_entries(data)
    if not entries:
        return []
    today = datetime.now(UTC).strftime("%Y-%m-%d")
    subject = _subject(data)
    tags = _attack_tags(data)
    if tlp_of(data):
        tags.append(f"tlp.{tlp_of(data)}")
    rules: list[dict[str, Any]] = []

    def rule(kind: str, title: str, logsource: dict[str, str], detection: dict[str, Any],
             group: list[BlockEntry]) -> None:  # fmt: skip
        values = sorted(e.value.lower() for e in group)
        rules.append(
            {
                "title": f"{title} ({APP_NAME})",
                "id": str(uuid.uuid5(_NS, f"{kind}|{'|'.join(values)}")),
                "status": "experimental",
                "description": clean_text(
                    f"IOCs from {APP_NAME} triage of {subject}. Review and tune before use.",
                    300,
                ),
                "author": GENERATED_BY,
                "date": today,
                "tags": tags or None,
                "logsource": logsource,
                "detection": detection,
                "falsepositives": ["Legitimate use of a shared or compromised resource"],
                "level": _level(group),
            }
        )

    domains = [e for e in entries if e.type == "domain"]
    if domains:
        names = sorted({e.value.lower().rstrip(".") for e in domains})
        rule(
            "dns",
            "DNS query to flagged domain",
            {"category": "dns"},
            {
                "selection_exact": {"query": names},
                "selection_sub": {"query|endswith": [f".{n}" for n in names]},
                "condition": "1 of selection_*",
            },
            domains,
        )
    ips = [e for e in entries if e.type == "ip"]
    if ips:
        addrs = sorted({e.value.strip("[]") for e in ips})
        rule(
            "ip",
            "Connection to flagged IP",
            {"category": "firewall"},
            {"selection": {"dst_ip": addrs}, "condition": "selection"},
            ips,
        )
    urls = [e for e in entries if e.type == "url"]
    if urls:
        matches = []
        for e in urls:
            try:
                parts = urlsplit(e.value)
            except ValueError:
                continue
            if not parts.hostname:
                continue
            match: dict[str, Any] = {"cs-host": parts.hostname}
            path = parts.path if parts.path not in ("", "/") else None
            if path:
                match["c-uri|contains"] = path
            if match not in matches:
                matches.append(match)
        if matches:
            rule(
                "url",
                "Proxy request to flagged URL",
                {"category": "proxy"},
                {"selection": matches, "condition": "selection"},
                urls,
            )
    hashes = _hashes(entries)
    if hashes:
        rule(
            "hash",
            "Execution of flagged file hash",
            {"category": "process_creation", "product": "windows"},
            {
                "selection": {"Hashes|contains": [f"{a.upper()}={v}" for a, v in hashes]},
                "condition": "selection",
            },
            [e for e in entries if e.type == "hash"],
        )
    for r in rules:
        if r["tags"] is None:
            del r["tags"]
    return rules


def to_sigma(data: dict[str, Any]) -> str:
    rules = _sigma_rules(data)
    head = [f"# {GENERATED_BY} Sigma rules — convert with pySigma/sigma-cli for your SIEM."]
    if tlp_label(data):
        head.append(f"# {tlp_label(data)}")
    if not rules:
        return "\n".join([*head, "# (no actionable indicators)"]) + "\n"
    docs = [
        yaml.safe_dump(r, sort_keys=False, allow_unicode=True, default_flow_style=False)
        for r in rules
    ]
    return "\n".join(head) + "\n" + "---\n".join(docs)


# --- YARA -----------------------------------------------------------------------------
def _rule_name(data: dict[str, Any]) -> str:
    base = re.sub(r"[^A-Za-z0-9_]", "_", _subject(data))[:60].strip("_") or "scan"
    if base[0].isdigit():
        base = "h_" + base
    return f"checker_{base}"


def to_yara(data: dict[str, Any]) -> str:
    hashes = _hashes(collect_entries(data))
    now = datetime.now(UTC).strftime("%Y-%m-%d")
    head = [f"// {GENERATED_BY} YARA — exact-sample hash rule. Generated {now}."]
    if tlp_label(data):
        head.append(f"// {tlp_label(data)}")
    if not hashes:
        return "\n".join([*head, "// (no flagged file hashes)"]) + "\n"
    conditions = [f'        hash.{algo}(0, filesize) == "{value}"' for algo, value in hashes]
    desc = clean_text(f"Flagged samples from {APP_NAME} triage", 200).replace('"', "'")
    lines = [
        *head,
        'import "hash"',
        "",
        f"rule {_rule_name(data)}",
        "{",
        "    meta:",
        f'        description = "{desc}"',
        f'        author = "{GENERATED_BY}"',
        f'        date = "{now}"',
    ]
    if tlp_label(data):
        lines.append(f'        tlp = "{tlp_label(data)}"')
    lines += [
        "    condition:",
        " or\n".join(conditions),
        "}",
    ]
    return "\n".join(lines) + "\n"
