"""Parsed-alert types for SIEM/SOAR intake."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

_STRICT = ConfigDict(extra="forbid")


class AlertIndicator(BaseModel):
    model_config = _STRICT

    value: str
    type: str  # ip / url / domain / hash / email
    role: str | None = None  # source_ip / dest_ip / url / file_hash / sender ...


class ParsedAlert(BaseModel):
    model_config = _STRICT

    format: str  # cef / leef / json / syslog / text
    name: str | None = None  # signature / rule name
    severity: str | None = None
    vendor: str | None = None
    product: str | None = None
    timestamp: str | None = None
    # Context that isn't a scannable indicator (host, user, message...).
    fields: dict[str, str] = Field(default_factory=dict)
    indicators: list[AlertIndicator] = Field(default_factory=list)
