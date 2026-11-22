"""Environment self-check: what works here, and how to fix what doesn't.

`checker doctor` (and GET /api/doctor) answers the question that matters when
you deploy on a new machine: is the sandbox available, are my keys loaded,
which optional tools are installed, where does my data live? It reads config
and probes the environment only — it never contacts the network, and it never
prints a secret value (keys are reported present/absent, by length).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Literal

from checker import APP_NAME, __version__
from checker.addons import addons
from checker.config import Settings, get_settings
from checker.files.sandbox import (
    FORGE_RULES,
    SandboxUnavailableError,
    choose_mode,
    describe,
    rule_files,
    rules_dir,
)
from checker.maillists import DISPOSABLE_FILE, disposable_domains, lists_dir

Status = Literal["ok", "warn", "info", "error"]


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    status: Status
    detail: str
    hint: str | None = None  # a command or setting that improves things

    def as_dict(self) -> dict[str, object]:
        return {"name": self.name, "status": self.status, "detail": self.detail, "hint": self.hint}


@dataclass(frozen=True, slots=True)
class Report:
    app: str
    version: str
    groups: dict[str, list[Check]] = field(default_factory=dict)

    @property
    def checks(self) -> list[Check]:
        return [c for group in self.groups.values() for c in group]

    @property
    def worst(self) -> Status:
        order: list[Status] = ["error", "warn", "info", "ok"]
        present = {c.status for c in self.checks}
        return next((s for s in order if s in present), "ok")

    def as_dict(self) -> dict[str, object]:
        return {
            "app": self.app,
            "version": self.version,
            "worst": self.worst,
            "groups": {g: [c.as_dict() for c in checks] for g, checks in self.groups.items()},
        }


def _key_check(name: str, env: str, secret: object, used_for: str) -> Check:
    if secret is not None:
        return Check(name, "ok", f"{env} is set.", None)
    return Check(name, "info", f"{env} not set — {used_for} will be skipped.", f"add {env} to .env")


async def run_doctor(settings: Settings | None = None) -> Report:
    settings = settings or get_settings()
    groups: dict[str, list[Check]] = {}

    # --- core guarantee ---
    groups["core"] = [
        Check(
            "passive-only",
            "ok",
            "Scans never contact the target; outbound traffic is restricted to approved "
            "intel APIs (egress allowlist).",
        ),
        Check(
            "active submit",
            "ok" if not settings.allow_active_submit else "warn",
            (
                "Opt-in active URL submission is OFF (default)."
                if not settings.allow_active_submit
                else "Active submission is ENABLED: `checker submit` lets urlscan visit a target."
            ),
            None
            if not settings.allow_active_submit
            else "unset CHECKER_ALLOW_ACTIVE_SUBMIT to disable",
        ),
    ]

    # --- sandbox (file analysis) ---
    try:
        mode = await choose_mode(settings)
        sandbox = Check("file sandbox", "ok", describe(mode), None)
    except SandboxUnavailableError as exc:
        sandbox = Check(
            "file sandbox",
            "warn",
            f"{exc} File *contents* won't be parsed; hash lookups still run.",
            "sudo apt install bubblewrap  (or build the Docker image)",
        )
    rules = rule_files(settings)
    forge = rules_dir(settings) / FORGE_RULES
    bundled = any(r.name != FORGE_RULES for r in rules)
    if forge.is_file():
        yara = Check("YARA rules", "ok", f"bundled + YARA Forge ({len(rules)} rule file(s)).", None)
    else:
        yara = Check(
            "YARA rules",
            "info" if bundled else "warn",
            "bundled rules only; YARA Forge not installed.",
            "checker update-rules",
        )
    groups["sandbox"] = [sandbox, yara]

    # --- API keys (presence only, never values) ---
    groups["api keys"] = [
        _key_check("VirusTotal", "VT_API_KEY", settings.vt_api_key, "VirusTotal"),
        _key_check("AbuseIPDB", "ABUSEIPDB_API_KEY", settings.abuseipdb_api_key, "AbuseIPDB"),
        _key_check(
            "abuse.ch",
            "ABUSECH_AUTH_KEY",
            settings.abusech_auth_key,
            "URLhaus/MalwareBazaar/ThreatFox",
        ),
        _key_check(
            "urlscan.io", "URLSCAN_API_KEY", settings.urlscan_api_key, "a higher urlscan quota"
        ),
    ]

    # --- storage & lists ---
    data = settings.data_dir
    writable = _writable(data)
    storage = [
        Check(
            "data directory",
            "ok" if writable else "error",
            f"{data} ({'writable' if writable else 'NOT writable'}).",
            None if writable else "set CHECKER_DATA_DIR to a writable path",
        )
    ]
    updated_list = lists_dir(data) / DISPOSABLE_FILE
    count = len(disposable_domains(data))
    origin = "updated copy" if updated_list.is_file() else "bundled snapshot"
    storage.append(
        Check(
            "disposable-domain list",
            "ok",
            f"{count:,} domains ({origin}).",
            None if updated_list.is_file() else "checker update-lists  (optional)",
        )
    )
    groups["storage"] = storage

    # --- optional tools ---
    available = [a for a in addons() if a.available]
    groups["optional tools"] = [
        Check(
            "add-ons",
            "ok" if available else "info",
            f"{len(available)} of {len(addons())} installed"
            + (f" ({', '.join(a.key for a in available)})." if available else " (none needed)."),
            None if available else "checker addons  (to see install commands)",
        )
    ]
    return Report(app=APP_NAME, version=__version__, groups=groups)


def _writable(path: object) -> bool:
    from pathlib import Path

    p = Path(str(path))
    probe = p if p.exists() else p.parent
    try:
        return probe.exists() and os.access(probe, os.W_OK)
    except OSError:
        return False
