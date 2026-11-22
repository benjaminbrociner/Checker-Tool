"""Local email-address checks: disposable and free-webmail providers. No network."""

from __future__ import annotations

from typing import ClassVar

from checker.checkers.base import Checker
from checker.maillists import is_disposable, is_free_provider
from checker.models import CheckResult, CheckStatus, Indicator, IndicatorType, Signal


class EmailChecksChecker(Checker):
    name = "emailchecks"
    display_name = "Email checks"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.EMAIL})
    external = False
    order = 80

    async def check(self, indicator: Indicator) -> CheckResult:
        domain = str(indicator.host)
        registered = indicator.registered_domain
        signals: list[Signal] = []
        kind = "custom domain"
        if is_disposable(domain, registered, self.ctx.settings.data_dir):
            kind = "disposable"
            signals.append(
                self.signal(
                    "email.disposable_domain",
                    f"{domain} is a disposable (throwaway) email provider",
                )
            )
        elif is_free_provider(domain, registered, self.params):
            kind = "free webmail"
            signals.append(
                self.signal(
                    "email.free_provider",
                    f"{domain} is free webmail: anyone can register an address, so claims "
                    "to be a company or official sender need verifying",
                )
            )
        return self.result(
            CheckStatus.OK, f"Provider type: {kind}.", signals=signals, facts={"provider": kind}
        )
