"""Report exports: Markdown (tickets), IOC CSV, STIX 2.1 bundle (TIPs / MISP / OpenCTI).

Markdown and CSV are built from the output dict, so they're defanged unless the
caller asked for raw IOCs. STIX patterns must be machine-usable, so STIX is
built from the Report itself (raw values), with every string still sanitized
and only Suspicious/Malicious indicators included by default. Internal
indicators (private IPs, your own domains) and values too long to export
intact are never included: a TIP must not receive a wrong or internal IOC.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from checker import APP_NAME
from checker.defang import defang
from checker.models import Confidence, Verdict
from checker.sanitize import clean_text

STIX_CONFIDENCE = {Confidence.LOW: 15, Confidence.MEDIUM: 50, Confidence.HIGH: 85}
STIX_TYPES = {Verdict.MALICIOUS: ["malicious-activity"], Verdict.SUSPICIOUS: ["anomalous-activity"]}
MAX_PATTERN_VALUE = 2048

# --- TLP (Traffic Light Protocol 2.0) ---------------------------------------------
TLP_LEVELS = ("clear", "green", "amber", "amber+strict", "red")
# STIX 2.1's predefined TLP marking definitions (TLP 1.0 names; CLEAR = WHITE,
# AMBER+STRICT has no STIX object so it maps to AMBER plus an explicit label).
STIX_TLP = {
    "clear": "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9",
    "green": "marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da",
    "amber": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "amber+strict": "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82",
    "red": "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed",
}


def tlp_of(data: dict[str, Any]) -> str | None:
    value = str(data.get("tlp") or "").strip().lower().removeprefix("tlp:")
    return value if value in TLP_LEVELS else None


def tlp_label(data: dict[str, Any]) -> str | None:
    """'TLP:AMBER+STRICT' for headers/comments, or None when unmarked."""
    tlp = tlp_of(data)
    return f"TLP:{tlp.upper()}" if tlp else None


# --- Sightings ------------------------------------------------------------------
def sightings_line(seen: dict[str, Any] | None) -> str | None:
    """'Seen 3x before (first 2026-11-02, last 2026-11-14: Malicious 72) · ...'."""
    if not seen or not seen.get("count"):
        return None

    def day(ts: float) -> str:
        return datetime.fromtimestamp(ts, UTC).strftime("%Y-%m-%d")

    count = int(seen["count"])
    line = (
        f"Seen {count}x before in local history (first {day(seen['first_seen'])}, "
        f"last {day(seen['last_seen'])}: {seen['last_verdict']} {seen['last_score']:g})"
    )
    verdicts = seen.get("verdicts") or {}
    if len(verdicts) > 1:
        line += " · " + ", ".join(f"{k} {v}" for k, v in sorted(verdicts.items()))
    return line


# --- Markdown ------------------------------------------------------------------
def _md(value: Any) -> str:
    """Neutralize Markdown: tables, code spans, links and HTML can't be injected."""
    text = clean_text("" if value is None else str(value), 500)
    for ch in ("\\", "`", "*", "_", "[", "]", "<", ">", "|", "#"):
        text = text.replace(ch, "\\" + ch)
    return text


def _code(value: Any) -> str:
    text = clean_text("" if value is None else str(value), 500).replace("`", "'")
    return f"`{text}`"


def to_markdown(data: dict[str, Any], *, max_signals: int = 12) -> str:
    """Ticket-ready summary of an output dict (from report_to_dict)."""
    ind = data["indicator"]
    kind = {"eml": "Email", "file": "File"}.get(ind["type"], ind["type"].upper())
    lines = [
        f"## {APP_NAME}: {_md(data['verdict'])} ({data['score']:g}/100, "
        f"{_md(data['confidence'])} confidence)",
        "",
        f"**{kind}:** {_code(ind['value'])}  ",
        f"**Generated:** {_md(data['generated_at'])} · {APP_NAME} {_md(data['tool_version'])}",
        "",
        _md(data["summary"]),
        "",
    ]
    tlp = tlp_label(data)
    if tlp:
        lines[1:1] = ["", f"**{tlp}**"]
    seen = sightings_line(data.get("sightings"))
    if seen:
        lines += [f"**History:** {_md(seen)}", ""]
    signals = [s for s in data["signals"] if s["contribution"] != 0][:max_signals]
    if signals:
        lines += ["### Evidence", "", "| Score | Signal | Source | ATT&CK |", "|---:|---|---|---|"]
        for s in signals:
            techniques = ", ".join(s.get("attack") or [])
            lines.append(
                f"| {s['contribution']:+g} | {_md(s['detail'])} | {_md(s['source'])} | "
                f"{_md(techniques)} |"
            )
        lines.append("")
    attack = sorted({t for s in data["signals"] for t in (s.get("attack") or [])})
    if attack:
        lines += [f"**MITRE ATT&CK:** {', '.join(_md(t) for t in attack)}", ""]
    if data.get("file"):
        f = data["file"]
        lines += [
            "### File",
            "",
            f"- SHA256: {_code(f['sha256'])}",
            f"- MD5: {_code(f['md5'])}",
            f"- Type: {_md(f.get('detected_type'))}, {f['size']:,} bytes; parsed in the "
            f"{_md(f.get('sandbox'))} sandbox, never executed",
            "",
        ]
    if data.get("email"):
        e = data["email"]
        auth = e.get("auth") or {}
        lines += [
            "### Email",
            "",
            f"- From: {_code(e.get('from_address'))} ({_md(e.get('from_name'))})",
            f"- Subject: {_md(e.get('subject'))}",
            f"- SPF {_md(auth.get('spf'))} · DKIM {_md(auth.get('dkim'))} · "
            f"DMARC {_md(auth.get('dmarc'))} "
            f"({'verified' if auth.get('verified') else 'unverified'})",
            f"- Links: {len(e.get('links') or [])} · "
            f"Attachments: {len(e.get('attachments') or [])}",
            "",
        ]
    children = data.get("children") or []
    if children:
        lines += [
            "### Indicators found inside",
            "",
            "| Verdict | Score | Type | Indicator |",
            "|---|---:|---|---|",
        ]
        for c in children:
            lines.append(
                f"| {_md(c['verdict'])} | {c['score']:g} | {_md(c['indicator']['type'])} | "
                f"{_code(c['indicator']['value'])} |"
            )
        lines.append("")
    if data.get("notes"):
        lines += ["### Notes", ""] + [f"- {_md(n)}" for n in data["notes"]] + [""]
    lines.append(f"_{_md(data['disclaimer'])}_")
    return "\n".join(lines) + "\n"


# --- IOC CSV ---------------------------------------------------------------------
def _walk(data: dict[str, Any], parent: str) -> list[dict[str, Any]]:
    ind = data["indicator"]
    value = ind.get("raw_value") or ind["value"]
    rows = []
    if ind["type"] not in ("eml",):
        rows.append(
            {
                "type": "sha256" if ind["type"] == "file" else ind["type"],
                "value": (data.get("file") or {}).get("sha256") if ind["type"] == "file" else value,
                "verdict": data["verdict"],
                "score": data["score"],
                "context": parent,
            }
        )
    label = ind["value"] if ind["type"] in ("eml", "file") else value
    for child in data.get("children") or []:
        rows += _walk(child, f"{parent} > {label}" if parent else str(label))
    return rows


def to_ioc_csv(data: dict[str, Any]) -> str:
    """One row per indicator (the scanned one and everything found inside)."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=["type", "value", "verdict", "score", "context"])
    writer.writeheader()
    for row in _walk(data, ""):
        # Formula injection guard for spreadsheet users.
        row = {
            k: ("'" + v if isinstance(v, str) and v and v[0] in "=+-@\t\r" else v)
            for k, v in row.items()
        }
        writer.writerow(row)
    return buf.getvalue()


# --- STIX 2.1 ---------------------------------------------------------------------
_REFANG = (("hxxps://", "https://"), ("hxxp://", "http://"), ("fxp://", "ftp://"),
           ("[.]", "."), ("[@]", "@"), ("[:]", ":"))  # fmt: skip


def refang_value(value: str) -> str:
    """Undo our own defanging (only the forms defang() produces)."""
    for old, new in _REFANG:
        value = value.replace(old, new)
    return value


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _pattern(data: dict[str, Any]) -> str | None:
    ind = data["indicator"]
    kind = ind["type"]
    if ind.get("is_internal"):
        return None
    if kind == "file":
        sha = (data.get("file") or {}).get("sha256")
        return f"[file:hashes.'SHA-256' = '{_escape(sha)}']" if sha else None
    raw = ind.get("raw_value")
    if raw is None:
        # From history (stored defanged): undo our defanging, but only trust the
        # result if defanging it again gives back exactly what was stored; text
        # like "[.]" inside a URL's query would otherwise be silently altered.
        stored = str(ind["value"])
        raw = refang_value(stored)
        if defang(raw) != stored:
            return None
    cleaned = clean_text(raw, MAX_PATTERN_VALUE)
    if cleaned != raw or cleaned.endswith("…"):
        return None  # truncated or altered: the pattern would match something else
    value = _escape(cleaned)
    if kind == "url":
        return f"[url:value = '{value}']"
    if kind == "domain":
        return f"[domain-name:value = '{value}']"
    if kind == "ip":
        return f"[{'ipv6-addr' if ':' in raw else 'ipv4-addr'}:value = '{value}']"
    if kind == "email":
        return f"[email-addr:value = '{value}']"
    if kind == "hash" and ind.get("hash_type") in ("md5", "sha1", "sha256"):
        algo = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[ind["hash_type"]]
        return f"[file:hashes.'{algo}' = '{value}']"
    return None


def _flatten(data: dict[str, Any]) -> list[dict[str, Any]]:
    out = [data]
    for child in data.get("children") or []:
        out += _flatten(child)
    return out


def to_stix(data: dict[str, Any], *, include_all: bool = False) -> dict[str, Any]:
    """STIX 2.1 bundle of indicator objects from an output dict (live or from history)."""
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in _flatten(data):
        verdict = Verdict(item["verdict"])
        if not include_all and verdict not in STIX_TYPES:
            continue
        pattern = _pattern(item)
        if pattern is None or pattern in seen:
            continue
        seen.add(pattern)
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                # Fresh id per export: STIX treats a reused id as a new *version* of
                # the same object, which these (new created/valid_from) are not.
                "id": f"indicator--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "name": clean_text(f"{verdict.value}: {item['indicator']['value']}", 300),
                "description": clean_text(str(item["summary"]), 1000),
                "indicator_types": STIX_TYPES.get(verdict, ["unknown"]),
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
                "confidence": STIX_CONFIDENCE[Confidence(item["confidence"])],
                "labels": [f"checker-tool-score-{int(item['score'])}"],
            }
        )
    tlp = tlp_of(data)
    if tlp:
        for obj in objects:
            obj["object_marking_refs"] = [STIX_TLP[tlp]]
            obj["labels"].append(f"tlp:{tlp}")
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def to_stix_json(data: dict[str, Any], *, include_all: bool = False) -> str:
    return json.dumps(to_stix(data, include_all=include_all), indent=2, ensure_ascii=False)


def _blocklist(data: dict[str, Any]) -> str:
    from checker.report.defensive import to_blocklist

    return to_blocklist(data)


def _suricata(data: dict[str, Any]) -> str:
    from checker.report.defensive import to_suricata

    return to_suricata(data)


def _sigma(data: dict[str, Any]) -> str:
    from checker.report.hunting import to_sigma

    return to_sigma(data)


def _yara(data: dict[str, Any]) -> str:
    from checker.report.hunting import to_yara

    return to_yara(data)


def _navigator(data: dict[str, Any]) -> str:
    from checker.report.defensive import to_navigator_json

    return to_navigator_json(data)


# format -> (exporter(data) -> str, media type, file extension).
# Blocklist/Suricata need the real values, so the caller builds the dict with
# raw_iocs=True (see cli._output / NEEDS_RAW).
EXPORTERS = {
    "md": (to_markdown, "text/markdown", "md"),
    "csv": (to_ioc_csv, "text/csv", "csv"),
    "stix": (to_stix_json, "application/json", "stix.json"),
    "blocklist": (_blocklist, "text/plain", "blocklist.txt"),
    "suricata": (_suricata, "text/plain", "suricata.rules"),
    "attack": (_navigator, "application/json", "attack-layer.json"),
    "sigma": (_sigma, "application/yaml", "sigma.yml"),
    "yara": (_yara, "text/plain", "yar"),
}
# Formats that need un-defanged indicator values to be usable.
NEEDS_RAW = frozenset({"stix", "blocklist", "suricata", "sigma", "yara"})
