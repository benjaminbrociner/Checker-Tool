"""crt.sh Certificate Transparency search, lookup only.

GET https://crt.sh/?q=<domain>&output=json returns the CT-logged certificates
for a domain. This is **passive**: it reads public Certificate Transparency logs,
never connecting to the domain or doing a TLS handshake with it. Useful for
mapping infrastructure (subdomains) and spotting freshly issued certs (common
for phishing kits). Context only — it doesn't vouch for anything.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, ClassVar

from checker.checkers.base import Checker
from checker.models import CheckResult, CheckStatus, FactValue, Indicator, IndicatorType, Signal

BASE_URL = "https://crt.sh/"
MAX_CERTS = 1000


class CrtShChecker(Checker):
    name = "crtsh"
    display_name = "crt.sh (CT logs)"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.DOMAIN, IndicatorType.URL}
    )
    egress_hosts: ClassVar[frozenset[str]] = frozenset({"crt.sh"})
    order = 48

    def _domain(self, indicator: Indicator) -> str | None:
        host = indicator.value if indicator.type is IndicatorType.DOMAIN else indicator.host
        return str(host) if host and not indicator.host_is_ip else None

    def cache_query(self, indicator: Indicator) -> str:
        return f"crtsh:{self._domain(indicator)}"

    async def check(self, indicator: Indicator) -> CheckResult:
        domain = self._domain(indicator)
        if domain is None:
            return self.result(CheckStatus.SKIPPED, "crt.sh needs a domain name.")
        resp = await self.fetch(
            "GET", BASE_URL, params={"q": domain, "output": "json", "exclude": "expired"}
        )
        failure = self.http_failure(resp)
        if failure is not None:
            return failure
        if resp.status_code != 200 or not isinstance(resp.payload, list):
            return self.result(CheckStatus.ERROR, f"crt.sh returned HTTP {resp.status_code}.")
        certs = [c for c in resp.payload[:MAX_CERTS] if isinstance(c, dict)]
        if not certs:
            return self.result(CheckStatus.NOT_FOUND, "No Certificate Transparency records.")
        return self._evaluate(domain, certs)

    def _evaluate(self, domain: str, certs: list[dict[str, Any]]) -> CheckResult:
        names: set[str] = set()
        issuers: set[str] = set()
        newest: datetime | None = None
        for cert in certs:
            for name in str(cert.get("name_value") or "").splitlines():
                name = name.strip().lstrip("*.").lower()
                if name and _is_subdomain(name, domain):
                    names.add(name)
            issuer = str(cert.get("issuer_name") or "")
            if issuer:
                issuers.add(_issuer_org(issuer))
            seen = _parse_date(cert.get("not_before"))
            if seen and (newest is None or seen > newest):
                newest = seen

        subdomains = sorted(names - {domain})
        age_days = (datetime.now(UTC) - newest).days if newest else None
        facts: dict[str, FactValue] = {
            "certificates": len(certs),
            "subdomains_found": len(subdomains),
            "subdomains_sample": ", ".join(subdomains[:15]),
            "issuers": ", ".join(sorted(issuers)[:5]),
            "newest_cert": newest.strftime("%Y-%m-%d") if newest else "",
            "newest_cert_age_days": age_days if age_days is not None else "",
        }
        signals: list[Signal] = []
        new_days = int(self.params.get("new_cert_days", 7))
        if age_days is not None and 0 <= age_days <= new_days:
            signals.append(
                self.signal(
                    "crtsh.recent_certificate",
                    f"a TLS certificate for {domain} was issued only {age_days} day(s) ago",
                    evidence={"age_days": age_days, "issuers": sorted(issuers)[:3]},
                )
            )
        message = (
            f"{len(certs)} CT record(s); {len(subdomains)} subdomain(s) seen"
            f"{f'; newest cert {age_days}d old' if age_days is not None else ''}."
        )
        return self.result(
            CheckStatus.OK,
            message,
            signals=signals,
            facts={k: v for k, v in facts.items() if v not in ("", None)},
        )


def _is_subdomain(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _issuer_org(issuer: str) -> str:
    for part in issuer.split(","):
        part = part.strip()
        if part.upper().startswith("O="):
            return part[2:].strip('"')[:60]
    return issuer[:60]


def _parse_date(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.replace("Z", "").split(".")[0]
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None
