"""urlscan.io: what earlier scans by anyone saw at this domain/IP. SEARCH ONLY.

Passive by design: we only query urlscan's existing scan database
(GET /api/v1/search/). We never submit a scan; that would make urlscan's
browser visit the target on our behalf.

Works without a key (urlscan allows 30 anonymous searches/minute per IP);
URLSCAN_API_KEY raises the quota. Free search results carry no verdicts, so
this source adds context (prior sightings, page title, hosting, certificate
age, popularity) rather than vouching for anything.

Searches are by host (page.domain / page.ip). For a URL, page details come
from a scan of that exact URL when one exists; otherwise they describe some
other page on the same host, and the facts/message say so ("scope").
Endpoint/fields verified against a live response (2026-11).
"""

from __future__ import annotations

import re
from typing import Any, ClassVar
from urllib.parse import urlsplit, urlunsplit

from checker.checkers.base import Checker
from checker.models import CheckResult, CheckStatus, FactValue, Indicator, IndicatorType, Signal

SEARCH_URL = "https://urlscan.io/api/v1/search/"
_RESERVED = re.compile(r'([+\-=&|><!(){}\[\]^"~*?:\\/])')


def escape(value: str) -> str:
    """Escape Elasticsearch query-string reserved characters (per urlscan docs)."""
    return _RESERVED.sub(r"\\\1", value)


class UrlscanChecker(Checker):
    name = "urlscan"
    display_name = "urlscan.io"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.URL, IndicatorType.DOMAIN, IndicatorType.IP}
    )
    egress_hosts: ClassVar[frozenset[str]] = frozenset({"urlscan.io"})
    key_env = "URLSCAN_API_KEY"  # optional: works anonymously with a lower quota
    order = 45

    def query(self, indicator: Indicator) -> str:
        if indicator.type is IndicatorType.IP:
            return f"page.ip:{escape(indicator.value)}"
        if indicator.host_is_ip and indicator.host:
            return f"page.ip:{escape(indicator.host)}"
        return f"page.domain:{escape(str(indicator.host))}"

    def cache_query(self, indicator: Indicator) -> str:
        return self.query(indicator)

    async def check(self, indicator: Indicator) -> CheckResult:
        headers = {"Accept": "application/json"}
        key = self.ctx.settings.urlscan_api_key
        if key is not None:
            headers["API-Key"] = key.get_secret_value()
        resp = await self.fetch(
            "GET",
            SEARCH_URL,
            params={"q": self.query(indicator), "size": int(self.params.get("size", 20))},
            headers=headers,
        )
        failure = self.http_failure(resp)
        if failure is not None:
            return failure
        if resp.status_code == 400:
            return self.result(CheckStatus.ERROR, "urlscan.io rejected the search query.")
        if resp.status_code != 200 or not isinstance(resp.payload, dict):
            return self.result(CheckStatus.ERROR, f"urlscan.io returned HTTP {resp.status_code}.")
        results = [r for r in resp.payload.get("results") or [] if isinstance(r, dict)]
        if not results:
            return self.result(CheckStatus.NOT_FOUND, "Never scanned on urlscan.io (public scans).")
        return self._evaluate(indicator, resp.payload, results)

    def _evaluate(
        self, indicator: Indicator, payload: dict[str, Any], results: list[dict[str, Any]]
    ) -> CheckResult:
        target = _norm_url(indicator.value)
        exact_scans = [
            r
            for r in results
            if isinstance(r.get("task"), dict) and _norm_url(r["task"].get("url")) == target
        ]
        is_url = indicator.type is IndicatorType.URL
        latest = exact_scans[0] if exact_scans else results[0]  # sorted newest first
        host = str(indicator.host or indicator.value)
        total = payload.get("total")
        partial = isinstance(total, int) and total > len(results)
        not_seen = (
            f"this URL isn't among the {len(results)} most recent scans of the host"
            if partial
            else "this URL itself was never scanned"
        )
        scope = (
            "this exact URL"
            if exact_scans
            else f"another page on {host} ({not_seen})"
            if is_url
            else f"host {host}"
        )
        raw_task, raw_page = latest.get("task"), latest.get("page")
        task: dict[str, Any] = raw_task if isinstance(raw_task, dict) else {}
        page: dict[str, Any] = raw_page if isinstance(raw_page, dict) else {}
        facts: dict[str, FactValue] = {
            "scope": scope,
            "host_scans": int(total) if isinstance(total, int) else len(results),
            "last_scanned": _str(task.get("time")),
            "page_title": _str(page.get("title"), 200),
            "server": _str(page.get("server")),
            "ip": _str(page.get("ip")),
            "asn": _str(page.get("asnname"), 120),
            "http_status": page.get("status")
            if isinstance(page.get("status"), int | str)
            else None,
            "popularity_rank": page.get("umbrellaRank")
            if isinstance(page.get("umbrellaRank"), int)
            else None,
            "tls_age_days": page.get("tlsAgeDays")
            if isinstance(page.get("tlsAgeDays"), int)
            else None,
        }
        if is_url:
            facts["exact_url_scans"] = len(exact_scans)
        uuid = _str(task.get("uuid"), 64)
        if uuid and re.fullmatch(r"[0-9a-f-]{36}", uuid):
            facts["latest_scan"] = f"https://urlscan.io/result/{uuid}/"

        signals: list[Signal] = []
        tls_age = facts["tls_age_days"]
        if isinstance(tls_age, int) and 0 <= tls_age <= int(self.params.get("new_tls_days", 7)):
            signals.append(
                self.signal(
                    "urlscan.new_tls_certificate",
                    f"{host}'s TLS certificate was only {tls_age} day(s) old when last scanned",
                    evidence={"tls_age_days": tls_age},
                )
            )
        rank = facts["popularity_rank"]
        if isinstance(rank, int) and 0 < rank <= int(self.params.get("popular_rank", 100_000)):
            signals.append(
                self.signal(
                    "urlscan.popular_domain",
                    f"{host} is a popular site (Umbrella rank {rank:,}); "
                    "says nothing about one URL on it",
                    evidence={"rank": rank},
                )
            )
        message = (
            f"{host} seen in {facts['host_scans']} public scan(s)"
            + (
                f", this exact URL in {len(exact_scans)}{'+' if partial and exact_scans else ''}"
                if is_url
                else ""
            )
            + f"; details from {scope}, scanned {facts['last_scanned'] or 'at an unknown time'}."
        )
        return self.result(
            CheckStatus.OK,
            message,
            signals=signals,
            facts={k: v for k, v in facts.items() if v not in (None, "")},
        )


def _norm_url(url: Any) -> str | None:
    """Compare URLs the way urlscan records them: case-insensitive scheme/host,
    "/" for an empty path, no fragment."""
    if not isinstance(url, str):
        return None
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    return urlunsplit(
        (parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", parts.query, "")
    )


def _str(value: Any, limit: int = 100) -> str | None:
    return str(value)[:limit] if isinstance(value, str | int | float) and str(value) else None
