"""Phase 4C: SIEM/SOAR alert intake and triage."""

from __future__ import annotations

import hashlib
import json

from checker.alerts.parse import detect_format, parse_alert
from checker.alerts.triage import overall_verdict, recommended_actions
from checker.models import Verdict

EICAR_MD5 = hashlib.md5(b"x", usedforsecurity=False).hexdigest()


def roles(alert) -> dict[str, str]:  # type: ignore[no-untyped-def]
    return {i.role or "_": i.value for i in alert.indicators}


# --- format detection ---------------------------------------------------------------
def test_detect_format() -> None:
    assert detect_format("CEF:0|a|b|c") == "cef"
    assert detect_format("LEEF:2.0|a|b") == "leef"
    assert detect_format('{"a": 1}') == "json"
    assert detect_format("<34>1 2026-01-01 host app") == "syslog"
    assert detect_format("just a log line") == "text"


# --- CEF ----------------------------------------------------------------------------
def test_parse_cef() -> None:
    cef = (
        "CEF:0|Palo Alto|PAN-OS|10.1|threat|Malware C2|8|"
        "src=10.1.2.3 dst=93.184.216.34 request=http://evil.test/beacon "
        f"suser=jdoe fileHash={EICAR_MD5} shost=WS-01"
    )
    a = parse_alert(cef)
    assert a.format == "cef" and a.name == "Malware C2" and a.severity == "8"
    assert a.vendor == "Palo Alto" and a.product == "PAN-OS"
    r = roles(a)
    assert r["source_ip"] == "10.1.2.3" and r["dest_ip"] == "93.184.216.34"
    assert r["url"] == "http://evil.test/beacon" and r["hash"] == EICAR_MD5
    assert a.fields.get("host") == "WS-01" and a.fields.get("user") == "jdoe"


def test_cef_escaped_pipe_in_extension() -> None:
    a = parse_alert(r"CEF:0|V|P|1|sig|Odd\|Name|5|src=10.0.0.1 msg=a\=b")
    assert a.name == r"Odd|Name"
    assert any(i.value == "10.0.0.1" for i in a.indicators)


# --- LEEF ---------------------------------------------------------------------------
def test_parse_leef_tab_delimited() -> None:
    sha = "a" * 64
    leef = f"LEEF:2.0|IBM|QRadar|1.0|12345|src=10.0.0.5\tdst=1.2.3.4\turl=https://phish.test/login\tsha256={sha}"
    a = parse_alert(leef)
    assert a.format == "leef" and a.vendor == "IBM"
    r = roles(a)
    assert r["source_ip"] == "10.0.0.5" and r["url"] == "https://phish.test/login"
    assert r["hash"] == sha


# --- JSON ---------------------------------------------------------------------------
def test_parse_json_nested() -> None:
    alert = {
        "rule_name": "Suspicious PowerShell",
        "severity": "high",
        "src_ip": "10.9.9.9",
        "event": {"dest_ip": "203.0.113.5", "process": {"url": "http://malware.test/x.exe"}},
        "user": "svc-admin",
        "file": {"sha256": EICAR_MD5},
    }
    a = parse_alert(json.dumps(alert))
    assert a.format == "json" and a.name == "Suspicious PowerShell" and a.severity == "high"
    r = roles(a)
    assert r["source_ip"] == "10.9.9.9" and r["dest_ip"] == "203.0.113.5"
    assert r["url"] == "http://malware.test/x.exe"
    assert a.fields.get("user") == "svc-admin"


def test_json_invalid_falls_back_gracefully() -> None:
    a = parse_alert('{"broken": ')  # not valid JSON
    assert a.format == "json" and a.indicators == []


# --- syslog / text ------------------------------------------------------------------
def test_syslog_kv_and_free_text() -> None:
    log = "<34>Oct 11 22:14 fw01 threat: blocked dst=185.220.101.1 url=http://bad.test/c2 user=bob"
    a = parse_alert(log)
    assert a.format == "syslog"
    r = roles(a)
    assert r.get("dest_ip") == "185.220.101.1" and r.get("url") == "http://bad.test/c2"
    assert a.fields.get("user") == "bob"


def test_plain_text_extraction() -> None:
    a = parse_alert("analyst note: seen hitting 8.8.8.8 and evil-domain.com today")
    vals = {i.value for i in a.indicators}
    assert "8.8.8.8" in vals and "evil-domain.com" in vals


def test_dedup_prefers_labelled_role() -> None:
    # The same IP appears as a structured field and in free text: keep the role.
    a = parse_alert("CEF:0|V|P|1|s|n|5|src=10.1.1.1 msg=traffic from 10.1.1.1 blocked")
    matches = [i for i in a.indicators if i.value == "10.1.1.1"]
    assert len(matches) == 1 and matches[0].role == "source_ip"


def test_indicator_cap() -> None:
    many = " ".join(f"10.0.{i // 256}.{i % 256}" for i in range(300))
    assert len(parse_alert(many).indicators) <= 100


# --- triage -------------------------------------------------------------------------
def test_overall_verdict_is_worst() -> None:
    assert overall_verdict([Verdict.CLEAN, Verdict.MALICIOUS, Verdict.UNKNOWN]) is Verdict.MALICIOUS
    assert overall_verdict([Verdict.CLEAN, Verdict.SUSPICIOUS]) is Verdict.SUSPICIOUS
    assert overall_verdict([]) is Verdict.UNKNOWN


def test_recommended_actions() -> None:
    assert any("Block" in a for a in recommended_actions(Verdict.MALICIOUS))
    assert recommended_actions(Verdict.CLEAN)


# --- HUD endpoint -------------------------------------------------------------------
def test_web_alert(crack_web) -> None:  # type: ignore[no-untyped-def]
    cef = "CEF:0|V|P|1|sig|Tor beacon|8|src=10.1.2.3 dst=185.220.101.1 request=http://evil.test/c2"
    data = crack_web.post("/api/alert", json={"text": cef}).json()
    assert data["alert"]["format"] == "cef" and data["alert"]["name"] == "Tor beacon"
    by_role = {i["role"]: i for i in data["indicators"] if i["role"]}
    assert by_role["dest_ip"]["value"] == "185[.]220[.]101[.]1"  # defanged
    assert data["verdict"] in {"Malicious", "Suspicious", "Unknown"}
    assert data["actions"]


def test_web_alert_no_scan(crack_web) -> None:  # type: ignore[no-untyped-def]
    data = crack_web.post(
        "/api/alert", json={"text": "src=1.2.3.4 url=http://x.test/a", "scan": False}
    ).json()
    assert data["verdict"] is None
    assert all("verdict" not in i for i in data["indicators"])


def test_web_alert_requires_csrf(crack_web) -> None:  # type: ignore[no-untyped-def]
    resp = crack_web.post("/api/alert", json={"text": "x"}, headers={"x-requested-with": ""})
    assert resp.status_code == 403


# --- structured fields hold more than the indicator ---------------------------------
def test_role_fields_keep_only_the_indicator() -> None:
    alert = parse_alert(
        json.dumps({"src_ip": "203.0.113.9:4444", "request": "GET http://bad.example/a HTTP/1.1"})
    )
    by_role = {i.role: i for i in alert.indicators if i.role}
    assert by_role["source_ip"].value == "203.0.113.9"
    assert by_role["source_ip"].type == "ip"
    assert by_role["url"].value == "http://bad.example/a"
    # The free-text sweep finds the same values: no unlabelled duplicates remain.
    assert [i.value for i in alert.indicators].count("203.0.113.9") == 1


def test_deeply_nested_json_does_not_crash() -> None:
    alert = parse_alert("[" * 200_000)
    assert alert.format == "json" and alert.indicators == []


def test_web_alert_deep_json_is_not_a_server_error(crack_web) -> None:  # type: ignore[no-untyped-def]
    resp = crack_web.post("/api/alert", json={"text": "[" * 200_000, "scan": False})
    assert resp.status_code == 200
    assert resp.json()["indicators"] == []
