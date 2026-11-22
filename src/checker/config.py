"""Runtime settings loaded from environment variables and .env files.

API keys use their conventional names (VT_API_KEY, ...). Everything else uses
the CHECKER_ prefix. Keys are SecretStr so they never appear in reprs or logs.
"""

from __future__ import annotations

import ipaddress
import os
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from checker import APP_NAME, __version__


def _xdg_dir(env_var: str, fallback: str) -> Path:
    base = os.environ.get(env_var) or str(Path.home() / fallback)
    return Path(base) / "checker-tool"


def user_config_dir() -> Path:
    return _xdg_dir("XDG_CONFIG_HOME", ".config")


def default_data_dir() -> Path:
    return _xdg_dir("XDG_DATA_HOME", ".local/share")


class Settings(BaseSettings):
    # Later files win: a project-local .env overrides the per-user one.
    model_config = SettingsConfigDict(
        env_prefix="CHECKER_",
        env_file=(user_config_dir() / ".env", ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    # --- API keys (conventional names, no prefix) ---
    vt_api_key: SecretStr | None = Field(default=None, validation_alias="VT_API_KEY")
    abuseipdb_api_key: SecretStr | None = Field(default=None, validation_alias="ABUSEIPDB_API_KEY")
    abusech_auth_key: SecretStr | None = Field(default=None, validation_alias="ABUSECH_AUTH_KEY")
    # Optional: urlscan.io search also works anonymously, with a lower quota.
    urlscan_api_key: SecretStr | None = Field(default=None, validation_alias="URLSCAN_API_KEY")

    # --- Behaviour ---
    http_timeout: float = Field(default=10.0, gt=0, le=120)
    check_timeout: float = Field(default=25.0, gt=0, le=300)
    max_response_bytes: int = Field(default=5_000_000, gt=0)
    max_input_length: int = Field(default=2048, ge=64, le=16384)
    cache_enabled: bool = True
    data_dir: Path = Field(default_factory=default_data_dir)
    scoring_config: Path | None = None
    history_limit: int = Field(default=200, ge=0, le=10_000)
    log_level: str = "WARNING"
    log_json: bool = False
    # Hostnames with these suffixes are treated as internal and never sent out.
    internal_domain_suffixes: list[str] = Field(
        default_factory=lambda: [
            "localhost",
            ".local",
            ".lan",
            ".internal",
            ".intranet",
            ".corp",
            ".home",
            ".home.arpa",
        ]
    )

    # --- Email (Phase 2) ---
    # Your organisation's domains: lookalikes of these are flagged (on top of the
    # brand list in scoring.yaml). JSON list, e.g. ["acme.com","acme.co.uk"].
    protected_domains: list[str] = Field(default_factory=list)
    # authserv-id(s) of YOUR receiving mail servers (e.g. "mx.google.com"); only
    # their Authentication-Results are marked verified. Wildcards allowed.
    trusted_authserv_ids: list[str] = Field(default_factory=list)
    max_eml_bytes: int = Field(default=25_000_000, ge=1024, le=100_000_000)
    # Extracted URLs/IPs/hashes looked up per .eml (VirusTotal allows 4/min).
    eml_max_indicators: int = Field(default=15, ge=0, le=100)

    # --- Files (Phase 3) ---
    # Parsers for hostile files only run inside a sandbox: "auto" picks bubblewrap,
    # then Docker. There is deliberately no unsandboxed option.
    sandbox: Literal["auto", "bwrap", "docker"] = "auto"
    sandbox_image: str = "checker-tool:latest"  # for sandbox=docker
    sandbox_timeout: float = Field(default=60.0, ge=5, le=600)
    sandbox_memory_mb: int = Field(default=1024, ge=256, le=8192)
    max_file_bytes: int = Field(default=50_000_000, ge=1024, le=500_000_000)
    # URLs/IPs/archive members looked up per file.
    file_max_indicators: int = Field(default=10, ge=0, le=100)
    # Also pull VirusTotal's sandbox behaviour report for flagged hashes (what the
    # file did when others detonated it). Passive: it reads existing reports, costs
    # one extra VT call, and is only fetched for hashes VT already flagged.
    vt_behaviour: bool = True

    # --- Sharing ---
    # Default TLP marking stamped on exports (STIX object markings, rule headers,
    # Markdown). None = unmarked. Overridable per export (--tlp / HUD selector).
    tlp: Literal["clear", "green", "amber", "amber+strict", "red"] | None = None

    # --- Active lookup (OFF by default; NOT passive) ---
    # When true, the opt-in `submit` action may ask urlscan.io to scan a URL —
    # which makes urlscan's browser VISIT the target. This breaks the passive-only
    # guarantee and can tip off the operator, so it is disabled unless set here and
    # is never part of an ordinary scan.
    allow_active_submit: bool = False
    # Seconds to wait for a submitted scan's result before returning the pending link.
    active_submit_timeout: float = Field(default=60.0, ge=10, le=180)

    # --- Offline cracking (decrypt) ---
    crack_enabled: bool = True
    # Seconds budget for a single unlock/crack run.
    crack_timeout: float = Field(default=45.0, ge=5, le=600)
    # Most candidates tried per run (also bounded by the engine's hard cap).
    crack_max_candidates: int = Field(default=50_000, ge=1, le=200_000)
    # Optional extra wordlist file (rockyou etc.), tried after the built-in list.
    crack_wordlist: Path | None = None

    # --- Web HUD ---
    web_host: str = "127.0.0.1"
    web_port: int = Field(default=8765, ge=1, le=65535)
    # The HUD has no authentication; binding beyond loopback must be explicit.
    allow_remote: bool = False
    # Extra Host header values to accept (loopback names are always allowed).
    allowed_hosts: list[str] = Field(default_factory=list)
    max_concurrent_scans: int = Field(default=4, ge=1, le=64)
    # Open the HUD in a chromeless Chrome/Chromium "app" window when available.
    app_window: bool = True
    # When the HUD runs in a normal browser tab, stop the server after this
    # many minutes without activity (0 = never).
    idle_shutdown_minutes: float = Field(default=15.0, ge=0)

    @field_validator(
        "vt_api_key", "abuseipdb_api_key", "abusech_auth_key", "urlscan_api_key", mode="before"
    )
    @classmethod
    def _empty_key_is_missing(cls, value: Any) -> Any:
        # `VT_API_KEY=` in .env.example copies must mean "not configured".
        if value is None:
            return None
        text = value.get_secret_value() if isinstance(value, SecretStr) else str(value)
        return text.strip() or None

    @property
    def user_agent(self) -> str:
        return f"{APP_NAME}/{__version__}"

    @property
    def web_host_is_loopback(self) -> bool:
        if self.web_host == "localhost":
            return True
        try:
            return ipaddress.ip_address(self.web_host.strip("[]")).is_loopback
        except ValueError:
            return False

    def secret_values(self) -> list[str]:
        """All configured secrets, used to scrub log output."""
        keys = (
            self.vt_api_key,
            self.abuseipdb_api_key,
            self.abusech_auth_key,
            self.urlscan_api_key,
        )
        return [k.get_secret_value() for k in keys if k is not None]


def human_bytes(size: int) -> str:
    """'25 MB', '512 KB', '900 bytes' (decimal units, as the limits are configured)."""
    for unit, factor in (("GB", 10**9), ("MB", 10**6), ("KB", 10**3)):
        if size >= factor:
            value = size / factor
            return (
                f"{value:.0f} {unit}"
                if value >= 10 or value.is_integer()
                else f"{value:.1f} {unit}"
            )
    return f"{size} bytes"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
