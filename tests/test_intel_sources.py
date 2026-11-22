"""Phase 4D: new passive intel sources — ThreatFox and crt.sh."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
import respx

from checker.checkers.base import Checker
from checker.checkers.crtsh import BASE_URL as CRTSH_URL
from checker.checkers.crtsh import CrtShChecker
from checker.checkers.threatfox import API_URL as TF_URL
from checker.checkers.threatfox import ThreatFoxChecker
from checker.detect import detect
from checker.models import CheckStatus

MakeChecker = Callable[..., Checker]


# --- ThreatFox ----------------------------------------------------------------------
def tf_hit(**over: object) -> dict:
    return {
        "query_status": "ok",
        "data": [
            {
                "ioc": "1.2.3.4:443",
                "threat_type": "botnet_cc",
                "malware": "win.cobalt_strike",
                "malware_printable": "Cobalt Strike",
                "confidence_level": 90,
                "first_seen": "2026-01-01 10:00:00",
                "last_seen": "2026-02-01 10:00:00",
                "tags": ["CobaltStrike", "c2"],
                **over,
            }
        ],
    }


async def test_threatfox_listed(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    route = api.post(TF_URL).respond(200, json=tf_hit())
    result = await make_checker(ThreatFoxChecker).check(detect("1.2.3.4"))
    assert route.calls.last.request.headers["Auth-Key"] == "abusech-test-key"
    import json

    assert json.loads(route.calls.last.request.content)["search_term"] == "1.2.3.4"
    assert result.status is CheckStatus.OK
    ids = {s.id for s in result.signals}
    assert "threatfox.listed" in ids and "threatfox.botnet_c2" in ids
    listed = next(s for s in result.signals if s.id == "threatfox.listed")
    assert listed.strength == 0.9  # confidence 90 -> strength 0.90
    assert result.facts["malware"] == "Cobalt Strike" and result.facts["confidence"] == 90


async def test_threatfox_low_confidence_has_floor(
    api: respx.MockRouter, make_checker: MakeChecker
) -> None:
    api.post(TF_URL).respond(200, json=tf_hit(confidence_level=0, threat_type="payload"))
    result = await make_checker(ThreatFoxChecker).check(detect("1.2.3.4"))
    listed = next(s for s in result.signals if s.id == "threatfox.listed")
    assert listed.strength == 0.6  # floor so a listing always counts
    assert "threatfox.botnet_c2" not in {s.id for s in result.signals}


async def test_threatfox_not_listed(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.post(TF_URL).respond(200, json={"query_status": "no_result"})
    result = await make_checker(ThreatFoxChecker).check(detect("8.8.8.8"))
    assert result.status is CheckStatus.NOT_FOUND and not result.signals


async def test_threatfox_error(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.post(TF_URL).respond(200, json={"query_status": "illegal_search_term"})
    result = await make_checker(ThreatFoxChecker).check(detect("8.8.8.8"))
    assert result.status is CheckStatus.ERROR


# --- crt.sh -------------------------------------------------------------------------
def crt_record(name_value: str, not_before: str, issuer: str = "C=US, O=Let's Encrypt") -> dict:
    return {"name_value": name_value, "not_before": not_before, "issuer_name": issuer}


async def test_crtsh_subdomains_and_recent_cert(
    api: respx.MockRouter, make_checker: MakeChecker
) -> None:
    recent = (datetime.now(UTC) - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%S")
    old = "2025-01-01T00:00:00"
    route = api.get(CRTSH_URL).respond(
        200,
        json=[
            crt_record("evil.com\n*.evil.com\nlogin.evil.com", recent),
            crt_record("mail.evil.com", old),
            crt_record("unrelated.other.com", old),  # not a subdomain: ignored
        ],
    )
    result = await make_checker(CrtShChecker).check(detect("evil.com"))
    assert route.calls.last.request.url.params["q"] == "evil.com"
    assert result.status is CheckStatus.OK
    assert result.facts["subdomains_found"] == 2  # login., mail. (apex & wildcard excluded)
    assert "login.evil.com" in result.facts["subdomains_sample"]
    assert "unrelated.other.com" not in result.facts["subdomains_sample"]
    assert "crtsh.recent_certificate" in {s.id for s in result.signals}


async def test_crtsh_no_recent_cert_no_signal(
    api: respx.MockRouter, make_checker: MakeChecker
) -> None:
    api.get(CRTSH_URL).respond(
        200, json=[crt_record("site.example-domain.com", "2024-06-01T00:00:00")]
    )
    result = await make_checker(CrtShChecker).check(detect("example-domain.com"))
    assert result.status is CheckStatus.OK and not result.signals


async def test_crtsh_no_records(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    api.get(CRTSH_URL).respond(200, json=[])
    result = await make_checker(CrtShChecker).check(detect("nothing-here.example-domain.com"))
    assert result.status is CheckStatus.NOT_FOUND


async def test_crtsh_url_uses_host(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    route = api.get(CRTSH_URL).respond(
        200, json=[crt_record("shop.example-domain.com", "2024-01-01T00:00:00")]
    )
    await make_checker(CrtShChecker).check(detect("https://shop.example-domain.com/x"))
    assert route.calls.last.request.url.params["q"] == "shop.example-domain.com"


async def test_crtsh_skips_ip(api: respx.MockRouter, make_checker: MakeChecker) -> None:
    result = await make_checker(CrtShChecker).check(detect("8.8.8.8"))
    assert result.status is CheckStatus.SKIPPED


# --- registration -------------------------------------------------------------------
def test_new_sources_are_discovered() -> None:
    from checker.checkers.base import discover_checkers

    names = {c.name for c in discover_checkers()}
    assert {"threatfox", "crtsh"} <= names


@pytest.mark.parametrize(
    ("cls", "host"),
    [(ThreatFoxChecker, "threatfox-api.abuse.ch"), (CrtShChecker, "crt.sh")],
)
def test_new_sources_declare_egress(cls: type[Checker], host: str) -> None:
    assert cls.egress_hosts == frozenset({host})
