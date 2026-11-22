"""Mail DNS for an email domain: MX, SPF and DMARC records (keyless).

Passive by design: records are fetched from Cloudflare's public
DNS-over-HTTPS resolver (JSON API), never from the domain's own name servers.
The target's DNS at most sees a routine query from Cloudflare's resolver,
the same lookup every mail server on the internet makes.
API: https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/
"""

from __future__ import annotations

import asyncio
import re
from typing import ClassVar

from checker.checkers.base import Checker
from checker.models import CheckResult, CheckStatus, FactValue, Indicator, IndicatorType, Signal

DOH_URL = "https://cloudflare-dns.com/dns-query"
_TYPE_CODES = {"MX": 15, "TXT": 16}
_NOERROR, _NXDOMAIN = 0, 3
_QUOTED_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
_DMARC_POLICY_RE = re.compile(r"(?:^|;)\s*p\s*=\s*([a-z]+)", re.IGNORECASE)


class DNSQueryError(Exception):
    """The resolver could not answer (SERVFAIL, refused, malformed reply)."""


def txt_value(data: str) -> str:
    """Join the quoted character-strings of a TXT record ('"v=spf1 " "-all"')."""
    parts = _QUOTED_RE.findall(data)
    return "".join(parts) if parts else data


class MailDNSChecker(Checker):
    name = "maildns"
    display_name = "Mail DNS"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.EMAIL})
    egress_hosts: ClassVar[frozenset[str]] = frozenset({"cloudflare-dns.com"})
    order = 55

    def applies_to(self, indicator: Indicator) -> bool:
        return indicator.type is IndicatorType.EMAIL and bool(indicator.host)

    def cache_query(self, indicator: Indicator) -> str:
        return f"maildomain:{indicator.host}"

    async def _query(self, name: str, rtype: str) -> tuple[int, list[str]]:
        resp = await self.fetch(
            "GET",
            DOH_URL,
            params={"name": name, "type": rtype},
            headers={"Accept": "application/dns-json"},
        )
        failure = self.http_failure(resp)
        if failure is not None or resp.status_code != 200 or not isinstance(resp.payload, dict):
            raise DNSQueryError(f"HTTP {resp.status_code}")
        status = resp.payload.get("Status")
        if status not in (_NOERROR, _NXDOMAIN):
            raise DNSQueryError(f"DNS status {status}")
        code = _TYPE_CODES[rtype]
        answers = [
            str(a.get("data", ""))
            for a in resp.payload.get("Answer", []) or []
            if isinstance(a, dict) and a.get("type") == code
        ]
        return int(status), answers

    async def check(self, indicator: Indicator) -> CheckResult:
        domain = str(indicator.host)
        try:
            (mx_status, mx), (_, txt), (_, dmarc) = await asyncio.gather(
                self._query(domain, "MX"),
                self._query(domain, "TXT"),
                self._query(f"_dmarc.{domain}", "TXT"),
            )
            org = indicator.registered_domain
            dmarc_records = [r for r in map(txt_value, dmarc) if r.lower().startswith("v=dmarc1")]
            if not dmarc_records and org and org != domain:
                # RFC 7489: fall back to the organizational domain's policy.
                _, org_dmarc = await self._query(f"_dmarc.{org}", "TXT")
                dmarc_records = [
                    r for r in map(txt_value, org_dmarc) if r.lower().startswith("v=dmarc1")
                ]
        except DNSQueryError as exc:
            return self.result(CheckStatus.ERROR, f"DNS-over-HTTPS lookup failed ({exc}).")

        if mx_status == _NXDOMAIN:
            return self.result(
                CheckStatus.OK,
                "Domain does not exist in DNS.",
                signals=[
                    self.signal(
                        "maildns.domain_not_found",
                        f"{domain} does not exist in DNS; mail from it can't be genuine",
                    )
                ],
                facts={"domain": domain},
            )
        spf = [r for r in map(txt_value, txt) if r.lower().startswith("v=spf1")]
        return self._evaluate(domain, mx, spf, dmarc_records)

    def _evaluate(
        self, domain: str, mx: list[str], spf: list[str], dmarc: list[str]
    ) -> CheckResult:
        signals: list[Signal] = []
        hosts = _mx_hosts(mx)
        facts: dict[str, FactValue] = {"domain": domain, "mx_count": len(hosts)}
        if hosts:
            facts["mx"] = ", ".join(hosts[:3]) + (" …" if len(hosts) > 3 else "")
        null_mx = len(mx) == 1 and hosts == []  # RFC 7505 "0 ."
        if not hosts:
            reason = "explicitly refuses email (null MX)" if null_mx else "has no MX record"
            signals.append(
                self.signal(
                    "maildns.no_mx",
                    f"{domain} {reason}: it is not set up to receive mail, so replies go nowhere",
                )
            )

        if spf:
            facts["spf"] = spf[0][:200]
            if re.search(r"(?:^|\s)\+?all\b", spf[0]):
                signals.append(
                    self.signal(
                        "maildns.spf_permissive",
                        "SPF ends in '+all': any server may send as this domain",
                    )
                )
        else:
            signals.append(self.signal("maildns.no_spf", f"{domain} publishes no SPF record"))

        if dmarc:
            match = _DMARC_POLICY_RE.search(dmarc[0])
            policy = match.group(1).lower() if match else "unknown"
            facts["dmarc_policy"] = policy
            if policy in ("reject", "quarantine"):
                signals.append(
                    self.signal(
                        "maildns.dmarc_enforced",
                        f"DMARC policy p={policy}: spoofing this exact domain is hard",
                    )
                )
        else:
            facts["dmarc_policy"] = "none published"
            signals.append(self.signal("maildns.no_dmarc", f"{domain} publishes no DMARC policy"))

        flags = sum(1 for s in signals if s.id != "maildns.dmarc_enforced")
        message = (
            f"Mail records checked; {flags} weakness(es)." if flags else "Mail records look normal."
        )
        return self.result(CheckStatus.OK, message, signals=signals, facts=facts)


def _mx_hosts(records: list[str]) -> list[str]:
    hosts: list[tuple[int, str]] = []
    for record in records:
        pref, _, host = record.strip().partition(" ")
        host = host.strip().rstrip(".").lower()
        if host and pref.isdigit():
            hosts.append((int(pref), host))
    return [h for _, h in sorted(hosts)]
