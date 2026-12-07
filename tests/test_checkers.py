"""Checker tests against hand-written responses shaped like each API's documented format."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx

from checker.checkers.abuseipdb import CHECK_URL, AbuseIPDBChecker
from checker.checkers.base import Checker
from checker.checkers.heuristics import HeuristicsChecker
from checker.checkers.malwarebazaar import API_URL as MB_URL
from checker.checkers.malwarebazaar import MalwareBazaarChecker
from checker.checkers.rdap import BOOTSTRAP_URL, RDAPChecker
from checker.checkers.urlhaus import BASE_URL as UH_URL
from checker.checkers.urlhaus import URLhausChecker
from checker.checkers.virustotal import BASE_URL as VT_URL
from checker.checkers.virustotal import VirusTotalChecker, url_id
from checker.detect import detect
from checker.models import CheckStatus

SHA256 = "a" * 64
MakeChecker = Callable[..., Checker]


def ids(result: Any) -> set[str]:
    return {s.id for s in result.signals}


# --- VirusTotal --------------------------------------------------------------
def vt_payload(
    malicious: int,
    suspicious: int = 0,
    harmless: int = 60,
    reputation: int = 0,
    undetected: int = 10,
) -> dict[str, Any]:
    return {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": undetected,
                    "timeout": 0,
                },
                "last_analysis_results": {
                    "EngineA": {"category": "malicious", "result": "Trojan.Gen"},
                    "EngineB": {"category": "harmless", "result": None},
                },
                "reputation": reputation,
                "last_analysis_date": 1767225600,
                "popular_threat_classification": {"suggested_threat_label": "trojan.emotet"},
                "type_description": "Win32 EXE",
            }
        }
    }


async def test_vt_hash_malicious(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    route = api.get(f"{VT_URL}/files/{SHA256}").respond(200, json=vt_payload(12, 2, reputation=-60))
    result = await make_checker(VirusTotalChecker).check(detect(SHA256))
    assert route.calls.last.request.headers["x-apikey"] == "vt-test-key"
    assert result.status is CheckStatus.OK
    assert ids(result) == {
        "vt.malicious_detections",
        "vt.suspicious_detections",
        "vt.negative_reputation",
    }
    mal = next(s for s in result.signals if s.id == "vt.malicious_detections")
    assert mal.strength == 1.0  # 12 >= saturation 10
    assert result.facts["threat_label"] == "trojan.emotet"
    assert result.vouches


async def test_vt_clean_url_uses_url_id(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    url = "https://example.com/"
    api.get(f"{VT_URL}/urls/{url_id(url)}").respond(200, json=vt_payload(0))
    result = await make_checker(VirusTotalChecker).check(detect(url))
    assert result.status is CheckStatus.OK
    assert result.signals == []
    assert result.vouches
    assert "=" not in url_id(url)


async def test_vt_not_found(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(f"{VT_URL}/domains/new-domain.com").respond(
        404, json={"error": {"code": "NotFoundError"}}
    )
    result = await make_checker(VirusTotalChecker).check(detect("new-domain.com"))
    assert result.status is CheckStatus.NOT_FOUND
    assert not result.vouches


@pytest.mark.parametrize(
    ("code", "status"),
    [(401, CheckStatus.ERROR), (429, CheckStatus.RATE_LIMITED), (500, CheckStatus.ERROR)],
)
async def test_vt_http_failures(
    api: respx.MockRouter, make_checker: MakeChecker, code: int, status: CheckStatus
) -> None:
    api.get(f"{VT_URL}/ip_addresses/8.8.8.8").respond(code, json={})
    result = await make_checker(VirusTotalChecker).check(detect("8.8.8.8"))
    assert result.status is status


async def test_vt_unexpected_shape(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(f"{VT_URL}/ip_addresses/8.8.8.8").respond(200, json={"data": "nope"})
    result = await make_checker(VirusTotalChecker).check(detect("8.8.8.8"))
    assert result.status is CheckStatus.ERROR


async def test_vt_few_engines_do_not_vouch(
    api: respx.MockRouter, make_checker: MakeChecker
) -> None:
    payload = vt_payload(0, harmless=0, undetected=3)
    api.get(f"{VT_URL}/ip_addresses/8.8.8.8").respond(200, json=payload)
    result = await make_checker(VirusTotalChecker).check(detect("8.8.8.8"))
    # Only 3 engines looked at it (< min_engines_to_vouch) - too thin to support "Clean".
    assert not result.vouches
    assert str(result.facts["detections"]).endswith("of 3 engines")


# --- AbuseIPDB ---------------------------------------------------------------
def abuse_payload(score: int, **extra: Any) -> dict[str, Any]:
    data = {
        "ipAddress": "198.51.100.20",
        "abuseConfidenceScore": score,
        "totalReports": 321,
        "numDistinctUsers": 45,
        "lastReportedAt": "2026-11-14T10:00:00+00:00",
        "isp": "Example Hosting",
        "usageType": "Data Center/Web Hosting/Transit",
        "countryCode": "DE",
        "isWhitelisted": False,
        "isTor": False,
    }
    data.update(extra)
    return {"data": data}


async def test_abuseipdb_high_score(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    route = api.get(CHECK_URL).respond(200, json=abuse_payload(100, isTor=True))
    result = await make_checker(AbuseIPDBChecker).check(detect("198.51.100.20"))
    request = route.calls.last.request
    assert request.headers["Key"] == "abuseipdb-test-key"
    assert request.url.params["ipAddress"] == "198.51.100.20"
    assert request.url.params["maxAgeInDays"] == "90"
    assert ids(result) == {"abuseipdb.abuse_confidence", "abuseipdb.tor_node"}
    assert result.signals[0].strength == 1.0
    assert result.vouches and result.facts["country"] == "DE"


async def test_abuseipdb_whitelisted(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(CHECK_URL).respond(200, json=abuse_payload(0, isWhitelisted=True, totalReports=0))
    result = await make_checker(AbuseIPDBChecker).check(detect("8.8.8.8"))
    assert ids(result) == {"abuseipdb.whitelisted"}


async def test_abuseipdb_applies_to_ip_urls(make_checker: MakeChecker) -> None:
    checker = make_checker(AbuseIPDBChecker)
    assert checker.applies_to(detect("http://8.8.8.8/x"))
    assert not checker.applies_to(detect("http://example.com/x"))
    assert checker.cache_query(detect("http://8.8.8.8/x")) == "ip:8.8.8.8"


async def test_abuseipdb_bad_response(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(CHECK_URL).respond(200, text="<html>maintenance</html>")
    result = await make_checker(AbuseIPDBChecker).check(detect("8.8.8.8"))
    assert result.status is CheckStatus.ERROR


# --- URLhaus -----------------------------------------------------------------
URL_LISTED = {
    "query_status": "ok",
    "url_status": "online",
    "threat": "malware_download",
    "date_added": "2026-11-10 12:00:00 UTC",
    "tags": ["elf", "mirai"],
}
HOST_LISTED = {
    "query_status": "ok",
    "url_count": "7",
    "firstseen": "2026-10-01 00:00:00 UTC",
    "blacklists": {"spamhaus_dbl": "abused_legit_malware", "surbl": "not listed"},
    "urls": [{"url_status": "online"}, {"url_status": "offline"}],
}


async def test_urlhaus_url_and_host(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    url_route = api.post(f"{UH_URL}/url/").respond(200, json=URL_LISTED)
    api.post(f"{UH_URL}/host/").respond(200, json=HOST_LISTED)
    result = await make_checker(URLhausChecker).check(detect("http://bad.example.net/bin.sh"))
    assert url_route.calls.last.request.headers["Auth-Key"] == "abusech-test-key"
    assert b"url=http" in url_route.calls.last.request.content
    assert result.status is CheckStatus.OK
    assert ids(result) == {
        "urlhaus.url_listed",
        "urlhaus.url_online",
        "urlhaus.host_listed",
        "urlhaus.host_online_urls",
        "urlhaus.spamhaus_dbl",
    }
    host_sig = next(s for s in result.signals if s.id == "urlhaus.host_listed")
    assert host_sig.strength == 1.0  # 7 >= saturation 5
    assert not result.vouches


async def test_urlhaus_not_listed(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.post(f"{UH_URL}/host/").respond(200, json={"query_status": "no_results"})
    result = await make_checker(URLhausChecker).check(detect("example.org"))
    assert result.status is CheckStatus.NOT_FOUND
    assert result.signals == []


async def test_urlhaus_shared_platform(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.post(f"{UH_URL}/url/").respond(200, json={"query_status": "no_results"})
    api.post(f"{UH_URL}/host/").respond(200, json=HOST_LISTED)
    result = await make_checker(URLhausChecker).check(
        detect("https://raw.githubusercontent.com/a/b")
    )
    assert "urlhaus.host_listed_shared_platform" in ids(result)
    assert "urlhaus.host_listed" not in ids(result)


async def test_urlhaus_partial_failure(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.post(f"{UH_URL}/url/").respond(503)
    api.post(f"{UH_URL}/host/").respond(200, json={"query_status": "no_results"})
    result = await make_checker(URLhausChecker).check(detect("http://example.org/x"))
    assert result.status is CheckStatus.NOT_FOUND
    assert "partial" in result.message


async def test_urlhaus_auth_failure(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.post(f"{UH_URL}/host/").respond(401, json={"query_status": "unknown_auth_key"})
    result = await make_checker(URLhausChecker).check(detect("example.org"))
    assert result.status is CheckStatus.ERROR
    assert "ABUSECH_AUTH_KEY" in result.message


async def test_urlhaus_payload_md5(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    md5 = "d41d8cd98f00b204e9800998ecf8427e"
    route = api.post(f"{UH_URL}/payload/").respond(
        200, json={"query_status": "ok", "url_count": "3", "signature": "Mozi", "file_type": "elf"}
    )
    result = await make_checker(URLhausChecker).check(detect(md5))
    assert f"md5_hash={md5}".encode() in route.calls.last.request.content
    assert ids(result) == {"urlhaus.payload_known"}


async def test_urlhaus_payload_sha1_skipped(make_checker: MakeChecker) -> None:
    result = await make_checker(URLhausChecker).check(detect("a" * 40))
    assert result.status is CheckStatus.SKIPPED


# --- MalwareBazaar -----------------------------------------------------------
async def test_malwarebazaar_hit(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    route = api.post(MB_URL).respond(
        200,
        json={
            "query_status": "ok",
            "data": [
                {
                    "sha256_hash": SHA256,
                    "signature": "AgentTesla",
                    "file_type": "exe",
                    "file_name": "invoice.exe",
                    "first_seen": "2026-11-01 08:00:00",
                    "tags": ["AgentTesla", "exe"],
                }
            ],
        },
    )
    result = await make_checker(MalwareBazaarChecker).check(detect(SHA256))
    assert b"query=get_info" in route.calls.last.request.content
    assert ids(result) == {"malwarebazaar.known_sample"}
    assert result.facts["signature"] == "AgentTesla"


@pytest.mark.parametrize(
    ("query_status", "status"),
    [("hash_not_found", CheckStatus.NOT_FOUND), ("illegal_hash", CheckStatus.ERROR)],
)
async def test_malwarebazaar_statuses(
    api: respx.MockRouter, make_checker: MakeChecker, query_status: str, status: CheckStatus
) -> None:
    api.post(MB_URL).respond(200, json={"query_status": query_status})
    result = await make_checker(MalwareBazaarChecker).check(detect(SHA256))
    assert result.status is status


# --- RDAP --------------------------------------------------------------------
BOOTSTRAP = {
    "services": [
        [["com", "net"], ["https://rdap.example-registry.test/v1/"]],
        [["org"], ["http://insecure.test/", "https://rdap.org-registry.test/"]],
    ]
}


def rdap_record(days_old: int) -> dict[str, Any]:
    registered = (datetime.now(UTC) - timedelta(days=days_old)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "events": [{"eventAction": "registration", "eventDate": registered}],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
            }
        ],
    }


@pytest.mark.parametrize(
    ("days", "expected"),
    [
        (5, {"rdap.domain_very_new"}),
        (90, {"rdap.domain_new"}),
        (400, set()),
        (3000, {"rdap.domain_established"}),
    ],
)
async def test_rdap_age_signals(
    api: respx.MockRouter, make_checker: MakeChecker, days: int, expected: set[str]
) -> None:
    api.get(BOOTSTRAP_URL).respond(200, json=BOOTSTRAP)
    api.get("https://rdap.example-registry.test/v1/domain/evil.com").respond(
        200, json=rdap_record(days)
    )
    result = await make_checker(RDAPChecker).check(detect("https://login.evil.com/x"))
    assert result.status is CheckStatus.OK
    assert ids(result) == expected
    assert result.facts["registrar"] == "Example Registrar"


async def test_rdap_prefers_https_service(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(BOOTSTRAP_URL).respond(200, json=BOOTSTRAP)
    api.get("https://rdap.org-registry.test/domain/example.org").respond(404)
    result = await make_checker(RDAPChecker).check(detect("example.org"))
    assert result.status is CheckStatus.NOT_FOUND


async def test_rdap_no_service_for_tld(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(BOOTSTRAP_URL).respond(200, json=BOOTSTRAP)
    result = await make_checker(RDAPChecker).check(detect("example.de"))
    assert result.status is CheckStatus.NOT_FOUND
    assert ".de" in result.message


async def test_rdap_rejects_http_redirect(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(BOOTSTRAP_URL).respond(200, json=BOOTSTRAP)
    api.get("https://rdap.example-registry.test/v1/domain/evil.com").respond(
        302, headers={"Location": "http://169.254.169.254/latest/meta-data"}
    )
    result = await make_checker(RDAPChecker).check(detect("evil.com"))
    assert result.status is CheckStatus.ERROR


async def test_rdap_skips_ip_urls(make_checker: MakeChecker) -> None:
    assert not make_checker(RDAPChecker).applies_to(detect("http://8.8.8.8/"))


# --- Heuristics --------------------------------------------------------------
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("http://paypal.com@evil.com/", {"heuristic.userinfo_in_url"}),
        ("http://8.8.8.8/x", {"heuristic.ip_literal_host"}),
        ("https://evil.com:8443/", {"heuristic.non_standard_port"}),
        ("xn--pypal-4ve.com", {"heuristic.punycode_domain"}),
        ("a.b.c.d.e.evil.com", {"heuristic.deep_subdomains"}),
        ("https://example.com/", set()),
    ],
)
async def test_heuristics(make_checker: MakeChecker, value: str, expected: set[str]) -> None:
    result = await make_checker(HeuristicsChecker).check(detect(value))
    assert ids(result) == expected
    assert not result.external


async def test_unmocked_request_is_blocked(make_checker: MakeChecker) -> None:
    """Safety net: anything not explicitly mocked must fail instead of going live."""
    with pytest.raises(Exception):  # noqa: B017
        await make_checker(VirusTotalChecker).check(detect("8.8.8.8"))


async def test_transport_error_propagates(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(f"{VT_URL}/ip_addresses/8.8.8.8").mock(side_effect=httpx.ConnectError("boom"))
    with pytest.raises(httpx.ConnectError):
        await make_checker(VirusTotalChecker).check(detect("8.8.8.8"))


def behaviour_summary() -> dict:
    return {
        "data": {
            "processes_created": ["C:\\Windows\\System32\\cmd.exe", "powershell.exe"],
            "command_executions": ["powershell -enc ZQBj..."],
            "files_written": ["C:\\Users\\v\\AppData\\evil.exe"],
            "registry_keys_set": [{"key": "HKCU\\...\\Run", "value": "evil"}, {"key": "x"}],
            "mutexes_created": ["Global\\abc123"],
            "dns_lookups": [{"hostname": "c2.evil-domain.com", "resolved_ips": ["203.0.113.9"]}],
            "ip_traffic": [{"destination_ip": "203.0.113.9", "destination_port": 443}],
            "http_conversations": [{"url": "http://c2.evil-domain.com/gate.php"}],
            "mitre_attack_techniques": [{"id": "T1059.001"}, {"id": "T1071"}],
        }
    }


async def test_vt_hash_behaviour(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(f"{VT_URL}/files/{SHA256}").respond(200, json=vt_payload(12, 2, reputation=-60))
    beh = api.get(f"{VT_URL}/files/{SHA256}/behaviour_summary").respond(
        200, json=behaviour_summary()
    )
    result = await make_checker(VirusTotalChecker).check(detect(SHA256))
    assert beh.called
    assert "vt.sandbox_network_contact" in ids(result)
    assert "c2.evil-domain.com" in result.facts["sandbox_contacted_hosts"]
    assert "T1059.001" in result.facts["sandbox_mitre"]
    assert "powershell.exe" in result.facts["sandbox_processes"]
    assert result.facts["sandbox_registry_changes"] == 2
    sig = next(s for s in result.signals if s.id == "vt.sandbox_network_contact")
    assert "203.0.113.9" in sig.evidence["hosts"]


async def test_vt_behaviour_skipped_when_clean(
    api: respx.MockRouter, make_checker: MakeChecker
) -> None:
    # No detections -> no behaviour fetch (saves quota).
    api.get(f"{VT_URL}/files/{SHA256}").respond(200, json=vt_payload(0))
    beh = api.get(f"{VT_URL}/files/{SHA256}/behaviour_summary").respond(
        200, json=behaviour_summary()
    )
    result = await make_checker(VirusTotalChecker).check(detect(SHA256))
    assert not beh.called and "vt.sandbox_network_contact" not in ids(result)


async def test_vt_behaviour_absent_is_graceful(
    api: respx.MockRouter, make_checker: MakeChecker
) -> None:
    api.get(f"{VT_URL}/files/{SHA256}").respond(200, json=vt_payload(12, 2, reputation=-60))
    api.get(f"{VT_URL}/files/{SHA256}/behaviour_summary").respond(404, json={})
    result = await make_checker(VirusTotalChecker).check(detect(SHA256))
    assert result.status is CheckStatus.OK  # main result unaffected
    assert "sandbox_contacted_hosts" not in result.facts


async def test_vt_behaviour_counts_against_rate_guard(
    api: respx.MockRouter, make_checker: MakeChecker
) -> None:
    from dataclasses import replace

    from checker.http import RateGuard

    api.get(f"{VT_URL}/files/{SHA256}").respond(200, json=vt_payload(12, 2, reputation=-60))
    beh = api.get(f"{VT_URL}/files/{SHA256}/behaviour_summary").respond(
        200, json=behaviour_summary()
    )
    checker = make_checker(VirusTotalChecker)
    guard = RateGuard(per_minute=1)
    assert guard.try_acquire()  # the main lookup already used the only slot
    checker.ctx = replace(checker.ctx, rate_guard=guard)
    result = await checker.check(detect(SHA256))
    assert not beh.called
    assert result.status is CheckStatus.OK and "behaviour skipped" in result.message
    assert "vt.malicious_detections" in ids(result)
