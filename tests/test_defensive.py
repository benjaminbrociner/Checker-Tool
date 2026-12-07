"""Phase 4E: defensive exports — blocklists, Suricata rules, ATT&CK Navigator."""

from __future__ import annotations

import json

from checker.report.defensive import (
    collect_entries,
    to_blocklist,
    to_navigator,
    to_suricata,
)


def report(
    ind_type: str,
    value: str,
    verdict: str = "Malicious",
    *,
    host: str | None = None,
    internal: bool = False,
    score: float = 90,
    attack: list[str] | None = None,
    children: list[dict] | None = None,
    file_sha: str | None = None,
) -> dict:
    return {
        "indicator": {"type": ind_type, "value": value, "host": host, "is_internal": internal},
        "verdict": verdict,
        "score": score,
        "confidence": "high",
        "summary": "test",
        "signals": [{"attack": attack or [], "detail": "d", "contribution": 10}],
        "file": {"sha256": file_sha} if file_sha else None,
        "children": children or [],
    }


# --- collection ---------------------------------------------------------------------
def test_collect_filters_internal_and_clean() -> None:
    data = report(
        "url",
        "hxxps://evil[.]com/c2",
        host="evil[.]com",
        children=[
            report("ip", "10[.]0[.]0[.]5", internal=True),  # internal: dropped
            report("ip", "8[.]8[.]8[.]8", verdict="Clean"),  # clean: dropped
            report("ip", "185[.]220[.]101[.]1", verdict="Malicious"),
        ],
    )
    entries = collect_entries(data)
    by_type = {(e.type, e.value) for e in entries}
    assert ("ip", "185.220.101.1") in by_type  # refanged
    assert ("domain", "evil.com") in by_type  # URL host extracted
    assert ("url", "https://evil.com/c2") in by_type
    assert not any(e.value == "10.0.0.5" for e in entries)
    assert not any(e.value == "8.8.8.8" for e in entries)


def test_collect_prefers_raw_value() -> None:
    data = report("ip", "1[.]2[.]3[.]4")
    data["indicator"]["raw_value"] = "1.2.3.4"
    assert collect_entries(data)[0].value == "1.2.3.4"


def test_collect_file_hash() -> None:
    data = report("file", "evil.exe", file_sha="a" * 64)
    entries = collect_entries(data)
    assert entries[0].type == "hash" and entries[0].value == "a" * 64


# --- blocklist ----------------------------------------------------------------------
def test_blocklist_sections_and_header() -> None:
    data = report("domain", "bad[.]test-domain.com", children=[report("ip", "9[.]9[.]9[.]9")])
    out = to_blocklist(data)
    assert out.startswith("# Checker-Tool")
    assert "# IP addresses\n9.9.9.9" in out
    assert "bad.test-domain.com" in out


def test_blocklist_empty() -> None:
    out = to_blocklist(report("ip", "1[.]1[.]1[.]1", verdict="Clean"))
    assert "no actionable indicators" in out


# --- suricata -----------------------------------------------------------------------
def test_suricata_rules() -> None:
    data = report(
        "domain",
        "evil-domain.com",
        children=[report("ip", "203[.]0[.]113[.]9"), report("url", "http://evil-domain.com/x")],
    )
    out = to_suricata(data)
    assert "alert ip $HOME_NET any -> 203.0.113.9 any" in out
    assert 'dns.query; content:"evil-domain.com"' in out
    assert 'http.uri; content:"/x"' in out
    # sids are sequential and unique
    sids = [int(line.split("sid:")[1].split(";")[0]) for line in out.splitlines() if "sid:" in line]
    assert len(sids) == len(set(sids))


def test_suricata_escapes_rule_specials() -> None:
    data = report("domain", 'ev"il;.com')
    out = to_suricata(data)
    assert 'content:"ev|22|il|3B|.com"' in out  # quote and semicolon in hex notation


def test_suricata_hex_escapes_pipe_in_url_path() -> None:
    # '|' would otherwise open Suricata's hex mode and break the rule.
    data = report("url", "https://bad.example/a|b\\c")
    out = to_suricata(data)
    assert 'http.uri; content:"/a|7C|b|5C|c"' in out


# --- ATT&CK Navigator ---------------------------------------------------------------
def test_navigator_layer() -> None:
    data = report(
        "file",
        "x.exe",
        file_sha="b" * 64,
        attack=["T1059.001", "T1105"],
        children=[report("url", "http://c2.test/a", attack=["T1059.001"])],
    )
    layer = to_navigator(data)
    assert layer["domain"] == "enterprise-attack"
    tech = {t["techniqueID"]: t for t in layer["techniques"]}
    assert set(tech) == {"T1059.001", "T1105"}
    # T1059.001 seen twice (parent + child) -> higher score than T1105
    assert tech["T1059.001"]["score"] > tech["T1105"]["score"]
    assert json.dumps(layer)  # serializable


def test_navigator_no_techniques() -> None:
    layer = to_navigator(report("ip", "1[.]2[.]3[.]4"))
    assert layer["techniques"] == []


# --- integration via EXPORTERS ------------------------------------------------------
def test_exporters_registered() -> None:
    from checker.report.export import EXPORTERS, NEEDS_RAW

    for fmt in ("blocklist", "suricata", "attack"):
        assert fmt in EXPORTERS
    assert {"blocklist", "suricata"} <= NEEDS_RAW


def test_web_history_export_blocklist(crack_web) -> None:  # type: ignore[no-untyped-def]

    # Seed history by scanning, then export it as an ATT&CK layer.
    crack_web.post("/api/scan", json={"indicator": "http://8.8.8.8:8080/x"})
    items = crack_web.get("/api/history").json()["items"]
    resp = crack_web.get(f"/api/history/{items[0]['id']}/export?format=attack")
    assert resp.status_code == 200
    assert resp.json()["domain"] == "enterprise-attack"
