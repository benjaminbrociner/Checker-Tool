"""ThreatFox (abuse.ch) IOC database, lookup only.

POST https://threatfox-api.abuse.ch/api/v1/ with JSON {"query":"search_ioc",
"search_term":"<ioc>"} and header `Auth-Key` (the shared abuse.ch key, free at
https://auth.abuse.ch/). `query_status` is "ok" with a `data` list when the IOC
is known, "no_result" when not. Passive: only the IOC string is sent.
"""

from __future__ import annotations

from typing import Any, ClassVar

from checker.checkers.base import Checker, saturating
from checker.models import (
    CheckResult,
    CheckStatus,
    FactValue,
    Indicator,
    IndicatorType,
)

API_URL = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFoxChecker(Checker):
    name = "threatfox"
    display_name = "ThreatFox"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.URL, IndicatorType.DOMAIN, IndicatorType.IP, IndicatorType.HASH}
    )
    egress_hosts: ClassVar[frozenset[str]] = frozenset({"threatfox-api.abuse.ch"})
    key_setting = "abusech_auth_key"
    key_env = "ABUSECH_AUTH_KEY"
    order = 35

    async def check(self, indicator: Indicator) -> CheckResult:
        resp = await self.fetch(
            "POST",
            API_URL,
            headers={"Auth-Key": self.api_key() or ""},
            json={"query": "search_ioc", "search_term": indicator.value},
        )
        failure = self.http_failure(resp)
        if failure is not None:
            return failure
        payload = resp.payload if isinstance(resp.payload, dict) else {}
        status = payload.get("query_status")
        if status == "no_result":
            return self.result(CheckStatus.NOT_FOUND, "Not listed in ThreatFox.")
        if status != "ok":
            return self.result(
                CheckStatus.ERROR, f"ThreatFox lookup failed ({status or 'no status'})."
            )
        data = [d for d in (payload.get("data") or []) if isinstance(d, dict)]
        if not data:
            return self.result(CheckStatus.NOT_FOUND, "Not listed in ThreatFox.")
        return self._evaluate(data)

    def _evaluate(self, data: list[dict[str, Any]]) -> CheckResult:
        latest = data[0]
        families = sorted(
            {str(d.get("malware_printable") or d.get("malware") or "") for d in data} - {""}
        )
        threat_types = sorted({str(d.get("threat_type") or "") for d in data} - {""})
        confidence = _as_int(latest.get("confidence_level"))
        tags = _str_list(latest.get("tags"))
        family_label = ", ".join(families[:5]) or "unknown family"

        facts: dict[str, FactValue] = {
            "malware": family_label,
            "threat_type": ", ".join(threat_types[:5]),
            "confidence": confidence,
            "first_seen": str(latest.get("first_seen") or ""),
            "last_seen": str(latest.get("last_seen") or ""),
            "entries": len(data),
            "tags": ", ".join(tags[:10]),
        }
        # Confidence 0-100 scales the strength, with a floor (a listing is signal itself).
        strength = max(0.6, saturating(confidence, 100.0))
        signals = [
            self.signal(
                "threatfox.listed",
                f"listed in ThreatFox as {family_label}"
                + (f" ({', '.join(threat_types[:3])})" if threat_types else "")
                + f"; abuse confidence {confidence}%",
                strength,
                evidence={
                    "malware": families[:5],
                    "threat_type": threat_types[:5],
                    "confidence": confidence,
                    "tags": tags[:10],
                },
            )
        ]
        if any(str(d.get("threat_type")) == "botnet_cc" for d in data):
            signals.append(
                self.signal(
                    "threatfox.botnet_c2", "ThreatFox flags this as botnet C2 infrastructure"
                )
            )
        return self.result(
            CheckStatus.OK,
            f"Listed in ThreatFox as {family_label}.",
            signals=signals,
            facts={k: v for k, v in facts.items() if v not in ("", None)},
        )


def _as_int(value: Any) -> int:
    try:
        return max(0, min(100, int(value)))
    except (TypeError, ValueError):
        return 0


def _str_list(value: Any) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []
