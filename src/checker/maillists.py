"""Offline reference lists for email checks.

The disposable-domain list ships with the package. It is refreshed only when
the analyst runs `checker update-lists`, which downloads it from GitHub: never
from anything being investigated, and never during a scan.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

from checker.config import Settings
from checker.http import EgressPolicy, build_client, request_json

DISPOSABLE_SOURCE_URL = (
    "https://raw.githubusercontent.com/disposable-email-domains/"
    "disposable-email-domains/main/disposable_email_blocklist.conf"
)
DISPOSABLE_FILE = "disposable_domains.txt"
_MIN_EXPECTED_ENTRIES = 1000  # a much smaller download is a broken/hijacked source
_DOMAIN_LINE_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)


class ListUpdateError(Exception):
    """The list download failed validation; the existing list is kept."""


def parse_domain_list(text: str) -> frozenset[str]:
    """One domain per line; comments and anything that isn't a plain domain are dropped."""
    out: set[str] = set()
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip().lower().rstrip(".")
        if entry and len(entry) <= 253 and _DOMAIN_LINE_RE.fullmatch(entry):
            out.add(entry)
    return frozenset(out)


def lists_dir(data_dir: Path) -> Path:
    return data_dir / "lists"


@lru_cache(maxsize=4)
def _load_file(path: str, _mtime: float) -> frozenset[str]:
    # mtime is part of the cache key so a running HUD sees `update-lists` results.
    return parse_domain_list(Path(path).read_text(encoding="utf-8", errors="replace"))


@lru_cache(maxsize=1)
def _bundled() -> frozenset[str]:
    text = resources.files("checker.data").joinpath(DISPOSABLE_FILE).read_text("utf-8")
    return parse_domain_list(text)


def disposable_domains(data_dir: Path) -> frozenset[str]:
    """The updated copy in the data dir if present and valid, else the bundled snapshot."""
    override = lists_dir(data_dir) / DISPOSABLE_FILE
    try:
        found = _load_file(str(override), override.stat().st_mtime)
    except OSError:
        return _bundled()
    return found if len(found) >= _MIN_EXPECTED_ENTRIES else _bundled()


def _domain_and_parents(domain: str, registered: str | None) -> Iterable[str]:
    yield domain
    if registered and registered != domain:
        yield registered


def is_disposable(domain: str, registered: str | None, data_dir: Path) -> bool:
    listed = disposable_domains(data_dir)
    return any(d in listed for d in _domain_and_parents(domain, registered))


def free_providers(params: Mapping[str, Any]) -> frozenset[str]:
    return frozenset(str(d).lower() for d in params.get("free_providers", []) or [])


def is_free_provider(domain: str, registered: str | None, params: Mapping[str, Any]) -> bool:
    providers = free_providers(params)
    return any(d in providers for d in _domain_and_parents(domain, registered))


async def update_disposable_list(settings: Settings) -> int:
    """Download the current list, validate it, and atomically replace the local copy."""
    egress = EgressPolicy({"raw.githubusercontent.com"})
    async with build_client(settings, egress) as client:
        resp = await request_json(
            client, "GET", DISPOSABLE_SOURCE_URL, max_bytes=settings.max_response_bytes
        )
    if resp.status_code != 200:
        raise ListUpdateError(f"Download failed (HTTP {resp.status_code}).")
    domains = parse_domain_list(resp.body.decode("utf-8", errors="replace"))
    if len(domains) < _MIN_EXPECTED_ENTRIES:
        raise ListUpdateError(
            f"Downloaded list has only {len(domains)} valid entries; keeping the current list."
        )

    target_dir = lists_dir(settings.data_dir)
    target_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = target_dir / DISPOSABLE_FILE
    tmp = target.with_suffix(".tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(f"# Source: {DISPOSABLE_SOURCE_URL}\n")
        fh.write("\n".join(sorted(domains)) + "\n")
    os.replace(tmp, target)
    return len(domains)
