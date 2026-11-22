"""Sightings correlation, TLP marking, and Sigma/YARA hunting-rule exports."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import yaml

from checker.checkers.heuristics import HeuristicsChecker
from checker.models import Verdict
from checker.pipeline import ioc_key
from checker.report.export import EXPORTERS, STIX_TLP, sightings_line, to_markdown, to_stix
from checker.report.hunting import to_sigma, to_yara
from checker.report.serialize import report_to_dict
from checker.store import Store
from tests.conftest import sample_report

SHA = "a" * 64


def flagged(**extra: Any) -> dict[str, Any]:
    """A report dict with a URL, a domain, an IP and a hash child, all actionable."""
    data = report_to_dict(sample_report(), raw_iocs=True)
    data["signals"][0]["attack"] = ["T1071", "T1566.002", "bogus"]

    def child(kind: str, value: str, **ind: Any) -> dict[str, Any]:
        return {
            "indicator": {"type": kind, "value": value, "raw_value": value, **ind},
            "verdict": "Malicious",
            "score": 80,
            "confidence": "medium",
            "summary": f"Malicious {kind}",
            "signals": [],
            "children": [],
        }

    data["children"] = [
        child("domain", "bad.example"),
        child("ip", "203.0.113.7"),
        child("hash", SHA, hash_type="sha256"),
        child("ip", "10.0.0.5", is_internal=True),
    ]
    data.update(extra)
    return data


# --- sightings ---------------------------------------------------------------------
def test_ioc_key_shares_hash_between_file_and_hash_scans() -> None:
    r = sample_report()
    assert ioc_key(r) == "url:https://evil.example/payload"


async def test_rescan_reports_earlier_sightings(make_pipeline, store: Store) -> None:  # type: ignore[no-untyped-def]
    pipeline = make_pipeline([HeuristicsChecker])
    first = await pipeline.scan("evil-login.example")
    assert first.sightings is None
    second = await pipeline.scan("EVIL-LOGIN[.]example")
    assert second.sightings is not None
    assert second.sightings["count"] == 1
    assert second.sightings["last_id"] == first.history_id
    third = await pipeline.scan("evil-login.example")
    assert third.sightings and third.sightings["count"] == 2
    out = report_to_dict(third)
    assert out["sightings"]["count"] == 2
    assert "Seen 2x before" in (sightings_line(out["sightings"]) or "")


async def test_other_indicators_are_not_sightings(make_pipeline) -> None:  # type: ignore[no-untyped-def]
    pipeline = make_pipeline([HeuristicsChecker])
    await pipeline.scan("one.example")
    other = await pipeline.scan("two.example")
    assert other.sightings is None


def test_legacy_rows_without_key_still_match(tmp_path: Path) -> None:
    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.executescript(
        "CREATE TABLE history (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at REAL NOT NULL,"
        " indicator TEXT NOT NULL, type TEXT NOT NULL, verdict TEXT NOT NULL,"
        " score REAL NOT NULL, report TEXT NOT NULL);"
        "INSERT INTO history VALUES (1, 1700000000, 'evil[.]com', 'domain', 'Malicious', 90, '{}');"
    )
    conn.commit()
    conn.close()
    s = Store(path)  # migrates: adds ioc_key
    try:
        seen = s.sightings("domain:evil.com", "domain", "EVIL.com")
        assert seen and seen["count"] == 1 and seen["last_verdict"] == "Malicious"
        assert s.sightings("domain:evil.com", "url", "evil.com") is None  # type must match
    finally:
        s.close()


def test_markdown_and_serialized_sightings() -> None:
    data = flagged()
    data["sightings"] = {
        "count": 3, "first_seen": 1_700_000_000, "last_seen": 1_700_500_000,
        "last_verdict": "Suspicious", "last_score": 55, "last_id": 9,
        "verdicts": {"Suspicious": 2, "Malicious": 1},
    }  # fmt: skip
    md = to_markdown(data)
    assert "**History:** Seen 3x before" in md and "Malicious 1, Suspicious 2" in md


# --- TLP ---------------------------------------------------------------------------
def test_stix_tlp_marking() -> None:
    bundle = to_stix(flagged(tlp="amber+strict"))
    assert bundle["objects"]
    for obj in bundle["objects"]:
        assert obj["object_marking_refs"] == [STIX_TLP["amber"]]
        assert "tlp:amber+strict" in obj["labels"]
    assert all("object_marking_refs" not in o for o in to_stix(flagged())["objects"])


def test_tlp_in_text_exports_and_bad_values_ignored() -> None:
    assert "**TLP:RED**" in to_markdown(flagged(tlp="red"))
    for fmt in ("blocklist", "suricata", "sigma", "yara"):
        assert "TLP:GREEN" in EXPORTERS[fmt][0](flagged(tlp="TLP:green")), fmt
    assert "TLP" not in to_markdown(flagged(tlp="purple"))


# --- Sigma -------------------------------------------------------------------------
def test_sigma_rules_per_ioc_family() -> None:
    text = to_sigma(flagged(tlp="amber"))
    rules = [r for r in yaml.safe_load_all(text) if r]
    by_cat = {r["logsource"]["category"]: r for r in rules}
    assert set(by_cat) == {"dns", "firewall", "proxy", "process_creation"}
    dns = by_cat["dns"]["detection"]
    assert "bad.example" in dns["selection_exact"]["query"]
    assert ".evil.example" in dns["selection_sub"]["query|endswith"]
    assert by_cat["firewall"]["detection"]["selection"]["dst_ip"] == ["203.0.113.7"]
    assert {"cs-host": "evil.example", "c-uri|contains": "/payload"} in by_cat["proxy"][
        "detection"
    ]["selection"]
    assert (
        f"SHA256={SHA}" in by_cat["process_creation"]["detection"]["selection"]["Hashes|contains"]
    )
    for r in rules:
        assert r["level"] == "high" and r["status"] == "experimental"
        assert "attack.t1071" in r["tags"] and "attack.t1566.002" in r["tags"]
        assert "tlp.amber" in r["tags"]
        assert not any("bogus" in t for t in r["tags"])
    assert "10.0.0.5" not in text  # internal never exported


def test_sigma_ids_are_stable_and_empty_is_commented() -> None:
    ids1 = [r["id"] for r in yaml.safe_load_all(to_sigma(flagged())) if r]
    ids2 = [r["id"] for r in yaml.safe_load_all(to_sigma(flagged())) if r]
    assert ids1 == ids2
    clean = report_to_dict(sample_report(verdict=Verdict.CLEAN))
    assert "no actionable indicators" in to_sigma(clean)


# --- YARA --------------------------------------------------------------------------
def test_yara_hash_rule() -> None:
    text = to_yara(flagged())
    assert 'import "hash"' in text
    assert f'hash.sha256(0, filesize) == "{SHA}"' in text
    assert text.count("rule checker_") == 1


def test_yara_skips_non_hex_and_reports_empty() -> None:
    data = flagged()
    data["children"] = [
        {
            "indicator": {"type": "hash", "value": 'x"' * 32, "raw_value": 'x"' * 32},
            "verdict": "Malicious", "score": 90, "signals": [], "children": [],
        }
    ]  # fmt: skip
    assert "no flagged file hashes" in to_yara(data)


# --- HUD ---------------------------------------------------------------------------
def test_web_export_sigma_yara_and_tlp(crack_web) -> None:  # type: ignore[no-untyped-def]
    scan = crack_web.post("/api/scan", json={"indicator": "evil-login.example"}).json()
    hid = scan["history_id"]
    assert hid
    for fmt in ("sigma", "yara"):
        resp = crack_web.get(f"/api/history/{hid}/export?format={fmt}&tlp=red")
        assert resp.status_code == 200 and "TLP:RED" in resp.text
    stix = crack_web.get(f"/api/history/{hid}/export?format=stix&tlp=none")
    assert "marking-definition" not in stix.text
    assert crack_web.get(f"/api/history/{hid}/export?format=yara&tlp=pink").status_code == 422
    again = crack_web.post("/api/scan", json={"indicator": "evil-login.example"}).json()
    assert again["sightings"]["count"] == 1 and again["sightings"]["last_id"] == hid
    assert json.loads(json.dumps(again["sightings"]))  # plain JSON
