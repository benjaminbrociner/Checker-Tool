"""AbuseIPDB API v2 `check` endpoint.

GET https://api.abuseipdb.com/api/v2/check?ipAddress=..&maxAgeInDays=..
Headers: `Key`, `Accept: application/json`. Free tier: 1,000 checks/day.
"""

from __future__ import annotations

from typing import Any, ClassVar

from checker.checkers.base import Checker
from checker.models import CheckResult, CheckStatus, FactValue, Indicator, IndicatorType, Signal

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBChecker(Checker):
    name = "abuseipdb"
    display_name = "AbuseIPDB"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.IP})
    egress_hosts: ClassVar[frozenset[str]] = frozenset({"api.abuseipdb.com"})
    key_setting = "abuseipdb_api_key"
    key_env = "ABUSEIPDB_API_KEY"
    order = 20

    def applies_to(self, indicator: Indicator) -> bool:
        # Also enrich URLs that point straight at an IP.
        return indicator.type is IndicatorType.IP or (
            indicator.type is IndicatorType.URL and indicator.host_is_ip
        )

    def cache_query(self, indicator: Indicator) -> str:
        return f"ip:{self._ip(indicator)}"

    @staticmethod
    def _ip(indicator: Indicator) -> str:
        return indicator.value if indicator.type is IndicatorType.IP else str(indicator.host)

    async def check(self, indicator: Indicator) -> CheckResult:
        max_age = max(1, min(365, int(self.params.get("max_age_days", 90))))
        resp = await self.fetch(
            "GET",
            CHECK_URL,
            headers={"Key": self.api_key() or "", "Accept": "application/json"},
            params={"ipAddress": self._ip(indicator), "maxAgeInDays": max_age},
        )
        failure = self.http_failure(resp)
        if failure is not None:
            return failure
        data = resp.payload.get("data") if isinstance(resp.payload, dict) else None
        if resp.status_code != 200 or not isinstance(data, dict):
            return self.result(CheckStatus.ERROR, "AbuseIPDB returned an unexpected response.")
        return self._evaluate(data, max_age)

    def _evaluate(self, data: dict[str, Any], max_age: int) -> CheckResult:
        score = data.get("abuseConfidenceScore")
        score = score if isinstance(score, int) else 0
        reports = data.get("totalReports") or 0
        users = data.get("numDistinctUsers") or 0
        last = data.get("lastReportedAt")

        signals: list[Signal] = []
        if score > 0:
            signals.append(
                self.signal(
                    "abuseipdb.abuse_confidence",
                    f"abuse confidence {score}% ({reports} reports from {users} users "
                    f"in {max_age} days)",
                    score / 100,
                    {"abuse_confidence": score, "reports": reports, "distinct_users": users},
                )
            )
        if data.get("isTor") is True:
            signals.append(self.signal("abuseipdb.tor_node", "IP is a Tor exit node"))
        if data.get("isWhitelisted") is True:
            signals.append(self.signal("abuseipdb.whitelisted", "IP is whitelisted by AbuseIPDB"))

        facts: dict[str, FactValue] = {
            "abuse_confidence": f"{score}%",
            "reports": reports if isinstance(reports, int) else None,
            "last_reported": last if isinstance(last, str) else None,
            "isp": data.get("isp"),
            "usage_type": data.get("usageType"),
            "country": data.get("countryCode"),
            "domain": data.get("domain"),
        }
        return self.result(
            CheckStatus.OK,
            "Reputation profile found." if reports else "No abuse reports in the window.",
            signals=signals,
            facts={k: v for k, v in facts.items() if isinstance(v, str | int) and v != ""},
            vouches=True,
        )
