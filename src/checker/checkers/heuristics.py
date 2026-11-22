"""Local URL/domain heuristics. No network access, so they also run on internal indicators."""

from __future__ import annotations

from typing import ClassVar
from urllib.parse import urlsplit

from checker.checkers.base import Checker
from checker.models import CheckResult, CheckStatus, Indicator, IndicatorType, Signal


def _unicode_form(host: str) -> str:
    try:
        return host.encode("ascii").decode("idna")
    except UnicodeError:
        return host


class HeuristicsChecker(Checker):
    name = "heuristics"
    display_name = "Heuristics"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.URL, IndicatorType.DOMAIN, IndicatorType.EMAIL}
    )
    external = False
    order = 90

    async def check(self, indicator: Indicator) -> CheckResult:
        signals: list[Signal] = []
        host = indicator.host or ""

        if indicator.type is IndicatorType.URL:
            parts = urlsplit(indicator.value)
            if "@" in parts.netloc:
                signals.append(
                    self.signal(
                        "heuristic.userinfo_in_url",
                        "URL hides its real host behind a user-info prefix ('…@'); the "
                        "destination is the part after the '@'",
                    )
                )
            if indicator.host_is_ip:
                signals.append(
                    self.signal("heuristic.ip_literal_host", "URL points to a raw IP address")
                )
            if parts.port is not None and parts.port not in (80, 443):
                signals.append(
                    self.signal("heuristic.non_standard_port", f"non-standard port {parts.port}")
                )

        if host and not indicator.host_is_ip:
            if any(label.startswith("xn--") for label in host.split(".")):
                signals.append(
                    self.signal(
                        "heuristic.punycode_domain",
                        f"punycode domain, displays as '{_unicode_form(host)}'; check for "
                        "lookalike characters",
                    )
                )
            depth = int(self.params.get("max_subdomain_depth", 4))
            labels = host.count(".") + 1
            if labels > depth + 2:
                signals.append(
                    self.signal("heuristic.deep_subdomains", f"{labels} labels in hostname")
                )

        message = f"{len(signals)} heuristic flag(s)." if signals else "No heuristic flags."
        return self.result(CheckStatus.OK, message, signals=signals)
