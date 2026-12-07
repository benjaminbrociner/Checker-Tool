"""The common checker interface.

To add a data source: create a module in this package with a `Checker`
subclass. It is discovered automatically; the pipeline, scoring and
reports need no changes. Give its signals weights in scoring.yaml.
"""

from __future__ import annotations

import importlib
import pkgutil
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, ClassVar

import httpx

from checker.config import Settings
from checker.http import ApiResponse, EgressPolicy, RateGuard, request_json
from checker.models import CheckResult, CheckStatus, FactValue, Indicator, IndicatorType, Signal


@dataclass(frozen=True, slots=True)
class CheckerContext:
    settings: Settings
    client: httpx.AsyncClient
    params: dict[str, Any]
    egress: EgressPolicy
    # The source's local rate guard, for checkers that make more than one call per check.
    rate_guard: RateGuard | None = None


class Checker(ABC):
    """A passive data source.

    CORE RULE: a checker only *looks up* indicators in third-party
    intelligence services. It never connects to, resolves through, or fetches
    from the indicator itself. `egress_hosts` lists the only hosts it may
    contact; the shared HTTP client blocks everything else.
    """

    name: ClassVar[str]  # machine name; matches scoring.yaml params/sources keys
    display_name: ClassVar[str]
    supported_types: ClassVar[frozenset[IndicatorType]]
    egress_hosts: ClassVar[frozenset[str]] = frozenset()  # approved API hosts
    key_setting: ClassVar[str | None] = None  # Settings attribute holding the key
    key_env: ClassVar[str | None] = None  # env var shown to users when missing
    external: ClassVar[bool] = True  # False = purely local, never touches the network
    order: ClassVar[int] = 100  # display order in reports

    def __init__(self, ctx: CheckerContext) -> None:
        self.ctx = ctx
        self.params = ctx.params

    # --- configuration ---------------------------------------------------
    def api_key(self) -> str | None:
        if self.key_setting is None:
            return None
        secret = getattr(self.ctx.settings, self.key_setting, None)
        return secret.get_secret_value() if secret is not None else None

    def is_configured(self) -> bool:
        return self.key_setting is None or self.api_key() is not None

    def applies_to(self, indicator: Indicator) -> bool:
        return indicator.type in self.supported_types

    def cache_query(self, indicator: Indicator) -> str:
        return f"{indicator.type.value}:{indicator.value}"

    @abstractmethod
    async def check(self, indicator: Indicator) -> CheckResult:
        """Query the source. May raise; the pipeline turns exceptions into ERROR results."""

    # --- helpers for subclasses -------------------------------------------
    def result(
        self,
        status: CheckStatus,
        message: str = "",
        *,
        signals: list[Signal] | None = None,
        facts: dict[str, FactValue] | None = None,
        vouches: bool = False,
    ) -> CheckResult:
        return CheckResult(
            source=self.display_name,
            status=status,
            message=message,
            signals=signals or [],
            facts=facts or {},
            vouches=vouches,
            external=self.external,
        )

    def signal(
        self,
        signal_id: str,
        detail: str,
        strength: float = 1.0,
        evidence: dict[str, FactValue | list[str]] | None = None,
    ) -> Signal:
        return Signal(
            id=signal_id,
            source=self.display_name,
            strength=max(0.0, min(1.0, strength)),
            detail=detail,
            evidence=evidence or {},
        )

    async def fetch(self, method: str, url: str, **kwargs: Any) -> ApiResponse:
        return await request_json(
            self.ctx.client,
            method,
            url,
            max_bytes=self.ctx.settings.max_response_bytes,
            **kwargs,
        )

    def http_failure(self, resp: ApiResponse) -> CheckResult | None:
        """Map common HTTP failures to results; None means the caller handles it."""
        code = resp.status_code
        if code in (401, 403):
            hint = f" Check {self.key_env}." if self.key_env else ""
            return self.result(
                CheckStatus.ERROR, f"{self.display_name} rejected the request (HTTP {code}).{hint}"
            )
        if code == 429:
            return self.result(
                CheckStatus.RATE_LIMITED, f"{self.display_name} quota or rate limit reached."
            )
        if code >= 400 and code != 404:
            return self.result(CheckStatus.ERROR, f"{self.display_name} returned HTTP {code}.")
        return None


def saturating(value: float, saturation: float) -> float:
    """Map a count onto 0..1, reaching 1.0 at `saturation`."""
    if saturation <= 0:
        return 1.0 if value > 0 else 0.0
    return max(0.0, min(1.0, value / saturation))


def discover_checkers() -> list[type[Checker]]:
    """Import every module in this package and return the Checker subclasses."""
    package = importlib.import_module("checker.checkers")
    for module in pkgutil.iter_modules(package.__path__):
        if module.name != "base":
            importlib.import_module(f"checker.checkers.{module.name}")
    # Only classes defined in this package: a Checker subclass created elsewhere
    # (tests, an imported third-party module) must not silently join every scan.
    found = [
        cls
        for cls in Checker.__subclasses__()
        if getattr(cls, "name", None) and cls.__module__.startswith(f"{__package__}.")
    ]
    return sorted(found, key=lambda cls: (cls.order, cls.name))
