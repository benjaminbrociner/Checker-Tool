"""URLhaus (abuse.ch) API v1, lookup only.

POST https://urlhaus-api.abuse.ch/v1/{url,host,payload}/ with form data and
header `Auth-Key` (required since 2025; free at https://auth.abuse.ch/).
`query_status` is "ok" when listed, "no_results" when not.
"""

from __future__ import annotations

import asyncio
from typing import Any, ClassVar

from checker.checkers.base import Checker, saturating
from checker.models import (
    CheckResult,
    CheckStatus,
    FactValue,
    HashType,
    Indicator,
    IndicatorType,
    Signal,
)

BASE_URL = "https://urlhaus-api.abuse.ch/v1"
_NOT_LISTED = {"not listed", ""}


class _Lookup:
    """Outcome of one URLhaus endpoint call."""

    def __init__(self, listed: bool, payload: dict[str, Any] | None, error: str | None = None):
        self.listed = listed
        self.payload = payload or {}
        self.error = error


class URLhausChecker(Checker):
    name = "urlhaus"
    display_name = "URLhaus"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.URL, IndicatorType.DOMAIN, IndicatorType.IP, IndicatorType.HASH}
    )
    egress_hosts: ClassVar[frozenset[str]] = frozenset({"urlhaus-api.abuse.ch"})
    key_setting = "abusech_auth_key"
    key_env = "ABUSECH_AUTH_KEY"
    order = 30

    async def check(self, indicator: Indicator) -> CheckResult:
        if indicator.type is IndicatorType.HASH:
            return await self._check_payload(indicator)
        if indicator.type is IndicatorType.URL:
            url_res, host_res = await asyncio.gather(
                self._lookup("url", {"url": indicator.value}),
                self._lookup("host", {"host": str(indicator.host)}),
            )
            return self._combine(indicator, url_res, host_res)
        host_res = await self._lookup("host", {"host": indicator.value})
        return self._combine(indicator, None, host_res)

    async def _lookup(self, endpoint: str, form: dict[str, str]) -> _Lookup:
        resp = await self.fetch(
            "POST",
            f"{BASE_URL}/{endpoint}/",
            headers={"Auth-Key": self.api_key() or ""},
            data=form,
        )
        failure = self.http_failure(resp)
        if failure is not None:
            return _Lookup(False, None, failure.message)
        payload = resp.payload if isinstance(resp.payload, dict) else {}
        status = payload.get("query_status")
        if status == "ok":
            return _Lookup(True, payload)
        if status == "no_results":
            return _Lookup(False, payload)
        return _Lookup(False, None, f"URLhaus {endpoint} lookup failed ({status or 'no status'}).")

    def _combine(
        self, indicator: Indicator, url_res: _Lookup | None, host_res: _Lookup
    ) -> CheckResult:
        lookups = [r for r in (url_res, host_res) if r is not None]
        errors = [r.error for r in lookups if r.error]
        if len(errors) == len(lookups):
            return self.result(CheckStatus.ERROR, " ".join(errors))

        signals: list[Signal] = []
        facts: dict[str, FactValue] = {}
        if url_res is not None and url_res.listed:
            signals.extend(self._url_signals(url_res.payload, facts))
        if host_res.listed:
            signals.extend(self._host_signals(str(indicator.host), host_res.payload, facts))

        listed = any(r.listed for r in lookups)
        message = "Listed in URLhaus." if listed else "Not listed in URLhaus."
        if errors:
            message += " (partial: " + " ".join(errors) + ")"
        return self.result(
            CheckStatus.OK if listed else CheckStatus.NOT_FOUND,
            message,
            signals=signals,
            facts={k: v for k, v in facts.items() if v not in ("", None)},
        )

    def _url_signals(self, payload: dict[str, Any], facts: dict[str, FactValue]) -> list[Signal]:
        threat = str(payload.get("threat") or "malware")
        status = str(payload.get("url_status") or "unknown")
        tags = _str_list(payload.get("tags"))
        facts.update(
            {
                "url_threat": threat,
                "url_status": status,
                "url_added": str(payload.get("date_added") or ""),
                "url_tags": ", ".join(tags[:10]),
            }
        )
        signals = [
            self.signal(
                "urlhaus.url_listed",
                f"URL listed as {threat} (status: {status})",
                evidence={"threat": threat, "status": status, "tags": tags[:10]},
            )
        ]
        if status == "online":
            signals.append(self.signal("urlhaus.url_online", "listed URL is still online"))
        return signals

    def _host_signals(
        self, host: str, payload: dict[str, Any], facts: dict[str, FactValue]
    ) -> list[Signal]:
        count = _as_int(payload.get("url_count"))
        raw_urls = payload.get("urls")
        urls: list[Any] = raw_urls if isinstance(raw_urls, list) else []
        online = sum(1 for u in urls if isinstance(u, dict) and u.get("url_status") == "online")
        facts.update(
            {
                "host_malware_urls": count,
                "host_online_urls": online,
                "host_first_seen": str(payload.get("firstseen") or ""),
            }
        )
        signals: list[Signal] = []
        if self._is_shared_platform(host):
            signals.append(
                self.signal(
                    "urlhaus.host_listed_shared_platform",
                    f"host is a shared platform with {count} abusive URLs listed; judge the "
                    "specific URL, not the platform",
                    evidence={"url_count": count},
                )
            )
        else:
            signals.append(
                self.signal(
                    "urlhaus.host_listed",
                    f"host has served {count} malware URL(s)",
                    saturating(count, float(self.params.get("host_url_saturation", 5))),
                    {"url_count": count, "online": online},
                )
            )
            if online:
                signals.append(
                    self.signal(
                        "urlhaus.host_online_urls",
                        f"{online} malware URL(s) on this host are online",
                        evidence={"online": online},
                    )
                )
        blacklists = payload.get("blacklists")
        if isinstance(blacklists, dict):
            dbl = str(blacklists.get("spamhaus_dbl") or "")
            surbl = str(blacklists.get("surbl") or "")
            if dbl.lower() not in _NOT_LISTED:
                facts["spamhaus_dbl"] = dbl
                signals.append(self.signal("urlhaus.spamhaus_dbl", f"Spamhaus DBL: {dbl}"))
            if surbl.lower() not in _NOT_LISTED:
                facts["surbl"] = surbl
                signals.append(self.signal("urlhaus.surbl", f"SURBL: {surbl}"))
        return signals

    def _is_shared_platform(self, host: str) -> bool:
        platforms = self.params.get("shared_platforms") or []
        return any(host == p or host.endswith("." + p) for p in platforms)

    async def _check_payload(self, indicator: Indicator) -> CheckResult:
        field = {HashType.MD5: "md5_hash", HashType.SHA256: "sha256_hash"}.get(
            indicator.hash_type or HashType.SHA1
        )
        if field is None:
            return self.result(
                CheckStatus.SKIPPED, "URLhaus payload lookup supports MD5 and SHA256 only."
            )
        res = await self._lookup("payload", {field: indicator.value})
        if res.error:
            return self.result(CheckStatus.ERROR, res.error)
        if not res.listed:
            return self.result(CheckStatus.NOT_FOUND, "Payload not seen by URLhaus.")
        p = res.payload
        count = _as_int(p.get("url_count"))
        signature = str(p.get("signature") or "unknown family")
        facts: dict[str, FactValue] = {
            "signature": signature,
            "file_type": str(p.get("file_type") or ""),
            "first_seen": str(p.get("firstseen") or ""),
            "last_seen": str(p.get("lastseen") or ""),
            "distribution_urls": count,
        }
        return self.result(
            CheckStatus.OK,
            "Payload known to URLhaus.",
            signals=[
                self.signal(
                    "urlhaus.payload_known",
                    f"payload ({signature}) distributed via {count} malware URL(s)",
                    evidence={"signature": signature, "url_count": count},
                )
            ],
            facts={k: v for k, v in facts.items() if v != ""},
        )


def _as_int(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _str_list(value: Any) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else []
