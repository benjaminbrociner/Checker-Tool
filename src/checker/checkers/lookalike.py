"""Lookalike / typosquat check for domains, URL hosts and email domains. No network."""

from __future__ import annotations

from typing import ClassVar

from checker.checkers.base import Checker
from checker.lookalike import find_lookalike
from checker.models import CheckResult, CheckStatus, Indicator, IndicatorType


class LookalikeChecker(Checker):
    name = "lookalike"
    display_name = "Lookalike"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.URL, IndicatorType.DOMAIN, IndicatorType.EMAIL}
    )
    external = False
    order = 85

    def applies_to(self, indicator: Indicator) -> bool:
        return (
            indicator.type in self.supported_types
            and not indicator.host_is_ip
            and bool(indicator.host)
        )

    def protected(self) -> list[str]:
        brands = [str(d) for d in self.params.get("protected_domains", []) or []]
        return brands + list(self.ctx.settings.protected_domains)

    async def check(self, indicator: Indicator) -> CheckResult:
        match = find_lookalike(
            str(indicator.host),
            self.protected(),
            [str(d) for d in self.params.get("known_legitimate", []) or []],
            int(self.params.get("min_embed_length", 6)),
        )
        if match is None:
            return self.result(CheckStatus.OK, "No resemblance to protected domains.")
        return self.result(
            CheckStatus.OK,
            f"Resembles {match.brand}.",
            signals=[
                self.signal(
                    f"lookalike.{match.kind}", match.detail, evidence={"resembles": match.brand}
                )
            ],
            facts={"resembles": match.brand, "technique": match.kind.replace("_", " ")},
        )
