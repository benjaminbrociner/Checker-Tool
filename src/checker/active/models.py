"""Result type for the opt-in active lookup (urlscan submission)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

_STRICT = ConfigDict(extra="forbid")


class SubmitResult(BaseModel):
    model_config = _STRICT

    submitted_url: str
    uuid: str
    visibility: str
    result_url: str
    ready: bool = False
    page_title: str | None = None
    final_url: str | None = None
    screenshot_url: str | None = None
    malicious: bool = False
    score: int = 0
    # Domains/IPs the target contacted, as observed by urlscan's sandbox — scan these
    # passively next.
    contacted_domains: list[str] = Field(default_factory=list)
    contacted_ips: list[str] = Field(default_factory=list)
    note: str | None = None
