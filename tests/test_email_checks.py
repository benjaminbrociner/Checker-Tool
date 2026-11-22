"""Phase 2 address-level checks: lookalikes, mail DNS, disposable/free providers, lists."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import respx

from checker.checkers.base import Checker
from checker.checkers.emailchecks import EmailChecksChecker
from checker.checkers.lookalike import LookalikeChecker
from checker.checkers.maildns import DOH_URL, MailDNSChecker, txt_value
from checker.config import Settings
from checker.detect import detect
from checker.lookalike import edit_distance, find_lookalike, skeleton
from checker.maillists import (
    DISPOSABLE_SOURCE_URL,
    ListUpdateError,
    disposable_domains,
    is_disposable,
    parse_domain_list,
    update_disposable_list,
)
from checker.models import CheckStatus, Verdict
from checker.pipeline import Pipeline
from checker.scoring import ScoringConfig

from .conftest import make_settings

INTERNAL = ["localhost", ".local", ".corp", ".internal"]


def ind(raw: str) -> Any:
    return detect(raw, internal_suffixes=INTERNAL)


# --- lookalike ---------------------------------------------------------------
@pytest.fixture
def brands(scoring: ScoringConfig) -> tuple[list[str], list[str]]:
    params = scoring.params_for("lookalike")
    return params["protected_domains"], params["known_legitimate"]


@pytest.mark.parametrize(
    ("host", "kind", "brand"),
    [
        ("paypa1.com", "homoglyph", "paypal.com"),
        ("xn--pypal-4ve.com", "homoglyph", "paypal.com"),  # Cyrillic а
        ("rnicrosoft.com", "homoglyph", "microsoft.com"),
        ("lnstagram.com", "homoglyph", "instagram.com"),
        ("paypa1-secure.com", "homoglyph", "paypal.com"),
        ("gooogle.com", "typosquat", "google.com"),
        ("microsfot.com", "typosquat", "microsoft.com"),  # transposition
        ("paypal.com.account-verify.net", "brand_in_subdomain", "paypal.com"),
        ("paypal-login.github.io", "brand_in_subdomain", "paypal.com"),
        ("paypal-secure-login.com", "brand_in_domain", "paypal.com"),
        ("dhl-tracking.info", "brand_in_domain", "dhl.com"),
        ("paypal.co", "tld_swap", "paypal.com"),
    ],
)
def test_lookalikes_detected(
    brands: tuple[list[str], list[str]], host: str, kind: str, brand: str
) -> None:
    match = find_lookalike(host, *brands)
    assert match is not None and (match.kind, match.brand) == (kind, brand)


@pytest.mark.parametrize(
    "host",
    [
        "paypal.com",
        "www.paypal.com",
        "login.microsoftonline.com",  # known legitimate
        "s3.amazonaws.com",
        "someone.github.io",
        "pineapple.com",  # short brand "apple" only matched as a token
        "apply.com",  # 1 edit from "apple" but short brands skip typo matching
        "steeplechase.org",
        "wikipedia.org",
    ],
)
def test_no_false_positives(brands: tuple[list[str], list[str]], host: str) -> None:
    assert find_lookalike(host, *brands) is None


def test_skeleton_and_distance() -> None:
    assert skeleton("pаypa1") == skeleton("paypal")
    assert skeleton("rnicrosoft") == skeleton("microsoft")
    assert edit_distance("microsoft", "microsfot") == 1
    assert edit_distance("abc", "abcdefgh", limit=2) == 3


async def test_lookalike_checker_uses_org_domains(
    make_checker: Callable[..., Checker], tmp_path: Path
) -> None:
    settings = make_settings(tmp_path, protected_domains=["acmecorp.com"])
    checker = make_checker(LookalikeChecker, settings)
    result = await checker.check(ind("billing@acrnecorp.com"))
    assert result.signals[0].id == "lookalike.homoglyph"
    assert result.facts["resembles"] == "acmecorp.com"


async def test_lookalike_checker_clean(make_checker: Callable[..., Checker]) -> None:
    result = await make_checker(LookalikeChecker).check(ind("https://www.python.org/"))
    assert result.status is CheckStatus.OK and not result.signals


# --- mail DNS (DNS-over-HTTPS) -------------------------------------------------
def doh(api: respx.MockRouter, answers: dict[tuple[str, str], Any]) -> respx.Route:
    def handler(request: Any) -> Any:
        name = request.url.params["name"]
        rtype = request.url.params["type"]
        assert request.headers["accept"] == "application/dns-json"
        value = answers.get((name, rtype), [])
        if value == "NXDOMAIN":
            return respx.MockResponse(200, json={"Status": 3})
        code = {"MX": 15, "TXT": 16}[rtype]
        return respx.MockResponse(
            200, json={"Status": 0, "Answer": [{"type": code, "data": d} for d in value]}
        )

    return api.get(DOH_URL).mock(side_effect=handler)


async def test_maildns_healthy_domain(
    api: respx.MockRouter, make_checker: Callable[..., Checker]
) -> None:
    doh(
        api,
        {
            ("corp.example.com", "MX"): ["10 mx1.corp.example.com.", "5 mx0.corp.example.com."],
            ("corp.example.com", "TXT"): ['"v=spf1 include:_spf.example.com " "-all"'],
            ("_dmarc.corp.example.com", "TXT"): ['"v=DMARC1; p=reject; rua=mailto:x@y"'],
        },
    )
    result = await make_checker(MailDNSChecker).check(ind("ceo@corp.example.com"))
    assert result.status is CheckStatus.OK
    assert [s.id for s in result.signals] == ["maildns.dmarc_enforced"]
    assert result.facts["mx"] == "mx0.corp.example.com, mx1.corp.example.com"
    assert result.facts["spf"] == "v=spf1 include:_spf.example.com -all"


async def test_maildns_weak_domain(
    api: respx.MockRouter, make_checker: Callable[..., Checker]
) -> None:
    doh(api, {})
    result = await make_checker(MailDNSChecker).check(ind("a@shady.example.com"))
    ids = {s.id for s in result.signals}
    assert {"maildns.no_mx", "maildns.no_spf", "maildns.no_dmarc"} <= ids


async def test_maildns_permissive_spf_and_org_dmarc(
    api: respx.MockRouter, make_checker: Callable[..., Checker]
) -> None:
    doh(
        api,
        {
            ("mail.shop.example.com", "MX"): ["10 mx.shop.example.com."],
            ("mail.shop.example.com", "TXT"): ['"v=spf1 +all"'],
            ("_dmarc.example.com", "TXT"): ['"v=DMARC1; p=none"'],
        },
    )
    result = await make_checker(MailDNSChecker).check(ind("x@mail.shop.example.com"))
    ids = {s.id for s in result.signals}
    assert "maildns.spf_permissive" in ids and "maildns.no_dmarc" not in ids
    assert result.facts["dmarc_policy"] == "none"


async def test_maildns_null_mx_and_nxdomain(
    api: respx.MockRouter, make_checker: Callable[..., Checker]
) -> None:
    doh(api, {("nomail.example.com", "MX"): ["0 ."], ("gone.example.com", "MX"): "NXDOMAIN"})
    checker = make_checker(MailDNSChecker)
    null_mx = await checker.check(ind("a@nomail.example.com"))
    assert any("null MX" in s.detail for s in null_mx.signals)
    gone = await checker.check(ind("a@gone.example.com"))
    assert [s.id for s in gone.signals] == ["maildns.domain_not_found"]


async def test_maildns_resolver_failure(
    api: respx.MockRouter, make_checker: Callable[..., Checker]
) -> None:
    api.get(DOH_URL).respond(200, json={"Status": 2})
    result = await make_checker(MailDNSChecker).check(ind("a@x.example.com"))
    assert result.status is CheckStatus.ERROR


def test_txt_value_joins_strings() -> None:
    assert txt_value('"v=spf1 " "a -all"') == "v=spf1 a -all"
    assert txt_value("unquoted") == "unquoted"


# --- disposable / free providers ---------------------------------------------
async def test_disposable_address(make_checker: Callable[..., Checker]) -> None:
    result = await make_checker(EmailChecksChecker).check(ind("x@mailinator.com"))
    assert [s.id for s in result.signals] == ["email.disposable_domain"]


async def test_disposable_subdomain(make_checker: Callable[..., Checker]) -> None:
    result = await make_checker(EmailChecksChecker).check(ind("x@sub.mailinator.com"))
    assert result.signals and result.signals[0].id == "email.disposable_domain"


async def test_free_provider_address(make_checker: Callable[..., Checker]) -> None:
    result = await make_checker(EmailChecksChecker).check(ind("ceo.urgent@gmail.com"))
    assert [s.id for s in result.signals] == ["email.free_provider"]
    assert result.facts["provider"] == "free webmail"


async def test_free_mailbox_never_clean_from_domain_reputation(
    make_pipeline: Callable[..., Pipeline],
) -> None:
    class VouchingChecker(Checker):
        name = "test_vouch"
        display_name = "Vouch"
        supported_types = frozenset({ind("a@b.example.com").type})

        async def check(self, indicator: Any) -> Any:
            return self.result(CheckStatus.OK, "domain reputation fine", vouches=True)

    report = await make_pipeline([VouchingChecker]).scan("ceo.urgent@gmail.com")
    assert report.verdict is Verdict.UNKNOWN
    assert any("public mail provider" in n for n in report.notes)
    corp = await make_pipeline([VouchingChecker]).scan("ceo@corp-example.com")
    assert corp.verdict is Verdict.CLEAN


def test_parse_domain_list_rejects_junk() -> None:
    text = "# comment\nGood.Example.com\nbad domain\n<script>\n-x.com\nok.io # trailing\n\n"
    assert parse_domain_list(text) == frozenset({"good.example.com", "ok.io"})


def test_bundled_list_loaded(settings: Settings) -> None:
    listed = disposable_domains(settings.data_dir)
    assert len(listed) > 5000 and "mailinator.com" in listed


async def test_update_lists(api: respx.MockRouter, settings: Settings) -> None:
    domains = "\n".join(f"throwaway{i}.example" for i in range(1500))
    api.get(DISPOSABLE_SOURCE_URL).respond(200, text=domains)
    assert await update_disposable_list(settings) == 1500
    target = settings.data_dir / "lists" / "disposable_domains.txt"
    assert target.stat().st_mode & 0o777 == 0o600
    assert is_disposable("throwaway7.example", None, settings.data_dir)


async def test_update_lists_rejects_tiny_download(
    api: respx.MockRouter, settings: Settings
) -> None:
    api.get(DISPOSABLE_SOURCE_URL).respond(200, text="only.example\n")
    with pytest.raises(ListUpdateError):
        await update_disposable_list(settings)
    assert not (settings.data_dir / "lists" / "disposable_domains.txt").exists()
    assert "mailinator.com" in disposable_domains(settings.data_dir)  # bundled still used


async def test_update_lists_only_contacts_github(api: respx.MockRouter, settings: Settings) -> None:
    api.get(DISPOSABLE_SOURCE_URL).respond(302, headers={"Location": "https://evil.example/list"})
    with pytest.raises(ListUpdateError):
        await update_disposable_list(settings)
    assert {c.request.url.host for c in api.calls} == {"raw.githubusercontent.com"}
