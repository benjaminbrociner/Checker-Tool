"""CORE RULE: passive-only. Scanning must never touch the investigated infrastructure.

These tests run the full pipeline with every real checker and prove that no
request ever goes to the target, and that only approved intel hosts are used.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import ClassVar

import httpx
import pytest
import respx

from checker.checkers.base import Checker, discover_checkers
from checker.checkers.maildns import DOH_URL
from checker.checkers.rdap import BOOTSTRAP_URL, RDAPChecker
from checker.checkers.urlscan import SEARCH_URL
from checker.http import EgressBlockedError, EgressPolicy
from checker.models import CheckResult, CheckStatus, Indicator, IndicatorType
from checker.pipeline import Pipeline
from checker.web.app import CONTENT_SECURITY_POLICY

from .eml_samples import phishing_email

TARGET_DOMAIN = "evil-target.com"
TARGET_IP = "93.184.216.34"
REGISTRY_HOST = "rdap.registry.test"
INTEL_HOSTS = {
    "www.virustotal.com",
    "api.abuseipdb.com",
    "urlhaus-api.abuse.ch",
    "mb-api.abuse.ch",
    "data.iana.org",
    "cloudflare-dns.com",  # DNS-over-HTTPS: the target's DNS only ever sees Cloudflare
    "urlscan.io",  # search of existing scans only; never a submission
    REGISTRY_HOST,
}


def mock_intel_services(api: respx.MockRouter) -> None:
    """Every approved service answers 'nothing known'."""
    api.get(BOOTSTRAP_URL).respond(
        200, json={"services": [[["com"], [f"https://{REGISTRY_HOST}/"]]]}
    )
    api.route(host=REGISTRY_HOST).respond(404)
    api.route(host="www.virustotal.com").respond(404)
    api.route(host="api.abuseipdb.com").respond(
        200, json={"data": {"abuseConfidenceScore": 0, "totalReports": 0}}
    )
    api.route(host="urlhaus-api.abuse.ch").respond(200, json={"query_status": "no_results"})
    api.route(host="mb-api.abuse.ch").respond(200, json={"query_status": "hash_not_found"})
    api.get(DOH_URL).respond(200, json={"Status": 0, "Answer": []})
    api.get(SEARCH_URL).respond(200, json={"results": [], "total": 0})


@pytest.mark.parametrize(
    "indicator",
    [
        f"https://{TARGET_DOMAIN}/login.php?user=victim@corp.example",
        f"http://admin@{TARGET_DOMAIN}:8443/x",
        TARGET_DOMAIN,
        f"sub.{TARGET_DOMAIN}",
        TARGET_IP,
        f"http://{TARGET_IP}:8080/bin.sh",
        f"ceo@{TARGET_DOMAIN}",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ],
)
async def test_scan_never_contacts_target(
    api: respx.MockRouter, make_pipeline: Callable[..., Pipeline], indicator: str
) -> None:
    mock_intel_services(api)
    target_routes = [
        api.route(host=TARGET_DOMAIN).respond(200),
        api.route(host=f"sub.{TARGET_DOMAIN}").respond(200),
        api.route(host=TARGET_IP).respond(200),
    ]

    report = await make_pipeline().scan(indicator, use_cache=False)

    assert not any(r.called for r in target_routes), "scan touched the target"
    contacted = {call.request.url.host for call in api.calls}
    assert contacted <= INTEL_HOSTS, f"unexpected hosts: {contacted - INTEL_HOSTS}"
    assert all(call.request.url.scheme == "https" for call in api.calls)
    blocked = [c for c in report.checks if "passive-only" in c.message]
    assert not blocked, "a real checker hit the egress block"


async def test_eml_scan_never_contacts_anything_in_the_email(
    api: respx.MockRouter, make_pipeline: Callable[..., Pipeline]
) -> None:
    """Links, the tracking pixel, relay IPs and sender domains must never be contacted."""
    mock_intel_services(api)
    email_hosts = [
        "paypa1-secure.com",
        "mail.paypa1-secure.com",
        "collect.evil-cdn.example",
        "track.evil-cdn.example",  # tracking pixel
        "nam02.safelinks.protection.outlook.com",
        "mailer.evil.net",
        "gmail.com",
        "93.184.216.34",
        "93.184.215.14",
    ]
    target_routes = [api.route(host=h).respond(200) for h in email_hosts]

    report = await make_pipeline().scan_eml(phishing_email(), use_cache=False)

    assert report.children, "lookups should have run"
    assert not any(r.called for r in target_routes), "scan touched something from the email"
    contacted = {call.request.url.host for call in api.calls}
    assert contacted <= INTEL_HOSTS, f"unexpected hosts: {contacted - INTEL_HOSTS}"
    every_check = [c for child in report.children for c in child.checks]
    assert not [c for c in every_check if "passive-only" in c.message]


async def test_eml_offline_mode_sends_nothing(
    api: respx.MockRouter, make_pipeline: Callable[..., Pipeline]
) -> None:
    mock_intel_services(api)
    await make_pipeline().scan_eml(phishing_email(), lookups=False)
    assert not api.calls, "offline mode must not make any request"


def test_every_external_checker_declares_egress_hosts() -> None:
    for cls in discover_checkers():
        if cls.external:
            assert cls.egress_hosts, f"{cls.name} has no approved egress hosts"
            assert TARGET_DOMAIN not in cls.egress_hosts


# --- the enforcement itself ----------------------------------------------------
@pytest.mark.parametrize(
    "url",
    [
        f"https://{TARGET_DOMAIN}/",  # not approved
        "http://www.virustotal.com/api/v3/",  # approved host, but not https
        f"https://{TARGET_IP}/",  # raw IP
        "https://www.virustotal.com.evil-target.com/",  # suffix trick
    ],
)
def test_policy_blocks(url: str) -> None:
    policy = EgressPolicy({"www.virustotal.com"})
    with pytest.raises(EgressBlockedError):
        policy.check(httpx.URL(url))


def test_policy_allows_approved_https() -> None:
    EgressPolicy({"www.virustotal.com"}).check(httpx.URL("https://WWW.VirusTotal.com/api/v3/x"))


async def test_client_blocks_before_sending(
    api: respx.MockRouter, http_client: httpx.AsyncClient
) -> None:
    route = api.route(host=TARGET_DOMAIN).respond(200)
    with pytest.raises(EgressBlockedError):
        await http_client.get(f"https://{TARGET_DOMAIN}/")
    assert not route.called


class RogueChecker(Checker):
    """Simulates a buggy/malicious checker that tries to fetch the indicator itself."""

    name = "test_rogue"
    display_name = "Rogue"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.URL})

    async def check(self, indicator: Indicator) -> CheckResult:
        await self.fetch("GET", indicator.value)
        return self.result(CheckStatus.OK)


async def test_rogue_checker_is_stopped(
    api: respx.MockRouter, make_pipeline: Callable[..., Pipeline]
) -> None:
    route = api.route(host=TARGET_DOMAIN).respond(200)
    report = await make_pipeline([RogueChecker]).scan(f"https://{TARGET_DOMAIN}/payload")
    assert not route.called
    assert report.checks[0].status is CheckStatus.ERROR
    assert "passive-only" in report.checks[0].message


async def test_rdap_redirect_to_target_is_blocked(
    api: respx.MockRouter, make_pipeline: Callable[..., Pipeline]
) -> None:
    api.get(BOOTSTRAP_URL).respond(
        200, json={"services": [[["com"], [f"https://{REGISTRY_HOST}/"]]]}
    )
    api.route(host=REGISTRY_HOST).respond(
        302, headers={"Location": f"https://{TARGET_DOMAIN}/rdap"}
    )
    target = api.route(host=TARGET_DOMAIN).respond(200)
    report = await make_pipeline([RDAPChecker]).scan(TARGET_DOMAIN)
    assert not target.called
    assert report.checks[0].status is CheckStatus.ERROR


def test_hud_browser_cannot_load_target_resources() -> None:
    # Even if a value slipped through unescaped, the browser may only talk to
    # the local server: no images, scripts or fetches from the target.
    assert "default-src 'none'" in CONTENT_SECURITY_POLICY
    assert "connect-src 'self'" in CONTENT_SECURITY_POLICY
    assert "img-src 'self' data:" in CONTENT_SECURITY_POLICY


async def test_urlscan_only_searches_never_submits(
    api: respx.MockRouter, make_pipeline: Callable[..., Pipeline]
) -> None:
    from checker.checkers.urlscan import UrlscanChecker

    search = api.get(SEARCH_URL).respond(200, json={"results": [], "total": 0})
    submit = api.post("https://urlscan.io/api/v1/scan/").respond(200)
    await make_pipeline([UrlscanChecker]).scan(f"https://{TARGET_DOMAIN}/login")
    assert search.called and not submit.called
    assert all(call.request.method == "GET" for call in api.calls)


async def test_offline_cracking_opens_no_sockets(
    tmp_path: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unlocking artifacts and cracking hashes must contact nothing at all."""
    import socket as socket_mod

    from checker.crack import wordlist
    from checker.crack.service import crack_hashes_sync, unlock_artifact
    from checker.files.protocol import WorkerResponse
    from checker.files.worker import handle

    from .conftest import make_settings

    def no_sockets(*_a: object, **_k: object) -> None:
        raise AssertionError("cracking must never open a network socket")

    monkeypatch.setattr(socket_mod.socket, "connect", no_sockets)
    monkeypatch.setattr(socket_mod, "create_connection", no_sockets)

    import hashlib
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("a.txt", b"hi")

    async def runner(request, data, settings, trailer):  # type: ignore[no-untyped-def]
        return WorkerResponse.model_validate(handle(request, data, trailer)), "test"

    settings = make_settings(tmp_path)  # type: ignore[arg-type]
    cands = wordlist.build_candidates(cap=200)
    await unlock_artifact(settings, buf.getvalue(), "a.zip", cands, runner=runner)
    crack_hashes_sync([hashlib.md5(b"x", usedforsecurity=False).hexdigest()], cands, timeout=2)
