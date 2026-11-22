"""Domain registration date via RDAP (keyless).

RDAP is the structured successor to WHOIS. The server for each TLD comes from
the IANA bootstrap file (RFC 9224): https://data.iana.org/rdap/dns.json
Some ccTLDs have no RDAP service yet; those return NOT_FOUND (no WHOIS fallback).
"""

from __future__ import annotations

import time
from datetime import UTC, datetime
from typing import Any, ClassVar
from urllib.parse import urljoin, urlsplit

from checker.checkers.base import Checker
from checker.models import CheckResult, CheckStatus, FactValue, Indicator, IndicatorType, Signal

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_BOOTSTRAP_TTL = 24 * 3600


class RDAPChecker(Checker):
    name = "rdap"
    display_name = "RDAP"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.DOMAIN, IndicatorType.URL, IndicatorType.EMAIL}
    )
    egress_hosts: ClassVar[frozenset[str]] = frozenset(
        {"data.iana.org"}
    )  # + registry hosts from bootstrap
    order = 50

    # Class-level so every pipeline in the process shares one bootstrap copy.
    _bootstrap: ClassVar[dict[str, str]] = {}
    _bootstrap_loaded_at: ClassVar[float] = 0.0

    def applies_to(self, indicator: Indicator) -> bool:
        return (
            indicator.type in self.supported_types
            and not indicator.host_is_ip
            and indicator.registered_domain is not None
        )

    def cache_query(self, indicator: Indicator) -> str:
        return f"domain:{indicator.registered_domain}"

    async def check(self, indicator: Indicator) -> CheckResult:
        domain = str(indicator.registered_domain)
        tld = domain.rsplit(".", 1)[-1]
        base = await self._server_for(tld)
        if base is None:
            return self.result(
                CheckStatus.NOT_FOUND, f"No RDAP service published for .{tld} (WHOIS not used)."
            )
        record = await self._get_record(urljoin(base, f"domain/{domain}"))
        if isinstance(record, CheckResult):
            return record
        return self._evaluate(domain, record)

    async def _server_for(self, tld: str) -> str | None:
        cls = type(self)
        if not cls._bootstrap or time.time() - cls._bootstrap_loaded_at > _BOOTSTRAP_TTL:
            resp = await self.fetch("GET", BOOTSTRAP_URL)
            if resp.status_code != 200 or not isinstance(resp.payload, dict):
                raise RuntimeError("could not load IANA RDAP bootstrap")
            cls._bootstrap = _parse_bootstrap(resp.payload)
            cls._bootstrap_loaded_at = time.time()
        # Registry RDAP servers (IANA-published) are the only extra hosts this
        # checker may reach; redirects elsewhere are blocked by the egress policy.
        self.ctx.egress.allow([urlsplit(u).hostname or "" for u in cls._bootstrap.values()])
        return cls._bootstrap.get(tld.lower())

    async def _get_record(self, url: str) -> dict[str, Any] | CheckResult:
        max_redirects = int(self.params.get("max_redirects", 3))
        for _ in range(max_redirects + 1):
            resp = await self.fetch("GET", url, headers={"Accept": "application/rdap+json"})
            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location", "")
                nxt = urljoin(url, location)
                # Only https hops; the egress policy further restricts them to
                # IANA-listed registry servers.
                if urlsplit(nxt).scheme != "https" or not location:
                    return self.result(CheckStatus.ERROR, "RDAP redirect rejected (not https).")
                url = nxt
                continue
            if resp.status_code == 404:
                return self.result(
                    CheckStatus.NOT_FOUND,
                    "Registry has no record of this domain (may be unregistered).",
                )
            failure = self.http_failure(resp)
            if failure is not None:
                return failure
            if not isinstance(resp.payload, dict):
                return self.result(CheckStatus.ERROR, "RDAP returned a non-JSON response.")
            return resp.payload
        return self.result(CheckStatus.ERROR, "Too many RDAP redirects.")

    def _evaluate(self, domain: str, record: dict[str, Any]) -> CheckResult:
        registered = _event_date(record, "registration")
        expires = _event_date(record, "expiration")
        facts: dict[str, FactValue] = {
            "domain": domain,
            "registered": registered.date().isoformat() if registered else None,
            "expires": expires.date().isoformat() if expires else None,
            "registrar": _registrar(record),
        }
        signals: list[Signal] = []
        if registered is None:
            message = "Registration date not published by the registry."
        else:
            age = (datetime.now(UTC) - registered).days
            facts["age_days"] = age
            message = f"Registered {age} days ago."
            signals.extend(self._age_signals(age))
        return self.result(
            CheckStatus.OK,
            message,
            signals=signals,
            facts={k: v for k, v in facts.items() if v is not None},
        )

    def _age_signals(self, age: int) -> list[Signal]:
        very_new = int(self.params.get("very_new_days", 30))
        new = int(self.params.get("new_days", 180))
        established = int(self.params.get("established_days", 730))
        evidence: dict[str, FactValue | list[str]] = {"age_days": age}
        if age < very_new:
            return [
                self.signal(
                    "rdap.domain_very_new", f"domain is only {age} days old", evidence=evidence
                )
            ]
        if age < new:
            return [self.signal("rdap.domain_new", f"domain is {age} days old", evidence=evidence)]
        if age >= established:
            return [
                self.signal(
                    "rdap.domain_established",
                    f"domain registered {age // 365} years ago",
                    evidence=evidence,
                )
            ]
        return []


def _parse_bootstrap(payload: dict[str, Any]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    for service in payload.get("services", []):
        if not (isinstance(service, list) and len(service) == 2):
            continue
        tlds, urls = service
        https = [u for u in urls if isinstance(u, str) and u.startswith("https://")]
        if not https:
            continue
        base = https[0] if https[0].endswith("/") else https[0] + "/"
        for tld in tlds:
            if isinstance(tld, str):
                mapping[tld.lower()] = base
    return mapping


def _event_date(record: dict[str, Any], action: str) -> datetime | None:
    for event in record.get("events", []) or []:
        if isinstance(event, dict) and event.get("eventAction") == action:
            try:
                parsed = datetime.fromisoformat(str(event.get("eventDate")))
            except ValueError:
                return None
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    return None


def _registrar(record: dict[str, Any]) -> str | None:
    for entity in record.get("entities", []) or []:
        if not isinstance(entity, dict) or "registrar" not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
            for prop in vcard[1]:
                if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                    return str(prop[3])
    return None
