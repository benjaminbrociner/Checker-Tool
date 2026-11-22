"""`checker update-rules`: download the YARA Forge "core" rule set.

YARA Forge (github.com/YARAHQ/yara-forge) packages quality-tested public rules;
each rule keeps its own licence (meta.license_url). Only GitHub is contacted,
redirects are followed manually (https, GitHub hosts only), the download is
size-capped, and the rules must pass two checks before they replace the current
set: no YARA modules outside an allowlist (e.g. "console" could write into the
worker's output), and compiling inside the sandbox (libyara's parser never sees
downloaded text outside it).
"""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from checker.config import Settings
from checker.files.protocol import WorkerRequest
from checker.files.sandbox import (
    FORGE_RULES,
    SandboxFailedError,
    SandboxUnavailableError,
    disallowed_modules,
    rules_dir,
    run_worker,
)
from checker.http import EgressPolicy, build_client, request_json

FORGE_URL = (
    "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
)
FORGE_MEMBER = "packages/core/yara-rules-core.yar"
GITHUB_HOSTS = frozenset(
    {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
)
MAX_DOWNLOAD = 50_000_000
MAX_RULES_FILE = 60_000_000
MIN_RULES = 500


class RulesUpdateError(Exception):
    """Download or validation failed; the current rules are kept."""


async def _download(settings: Settings) -> bytes:
    egress = EgressPolicy(GITHUB_HOSTS)
    url = FORGE_URL
    async with build_client(settings, egress) as client:
        for _ in range(5):
            resp = await request_json(client, "GET", url, max_bytes=MAX_DOWNLOAD)
            if resp.status_code in (301, 302, 303, 307, 308):
                nxt = urljoin(url, resp.headers.get("location", ""))
                if urlsplit(nxt).scheme != "https":
                    raise RulesUpdateError("redirect to a non-https location refused")
                url = nxt  # the egress policy limits it to GitHub hosts
                continue
            if resp.status_code != 200:
                raise RulesUpdateError(f"download failed (HTTP {resp.status_code})")
            return resp.body
    raise RulesUpdateError("too many redirects")


def _extract(archive: bytes) -> bytes:
    try:
        zf = zipfile.ZipFile(io.BytesIO(archive))
        info = zf.getinfo(FORGE_MEMBER)
    except (zipfile.BadZipFile, KeyError) as exc:
        raise RulesUpdateError("unexpected archive layout") from exc
    if info.file_size > MAX_RULES_FILE:
        raise RulesUpdateError("rules file is unexpectedly large")
    with zf.open(info) as fh:
        data = fh.read(MAX_RULES_FILE + 1)
    if len(data) > MAX_RULES_FILE:
        raise RulesUpdateError("rules file is unexpectedly large")
    return data


def check_source(source: bytes) -> str:
    """Host-side text checks only (nothing is parsed by libyara here)."""
    try:
        text = source.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RulesUpdateError("rules file is not UTF-8 text") from exc
    if bad := disallowed_modules(text):
        raise RulesUpdateError(f"rules import disallowed YARA modules: {', '.join(sorted(bad))}")
    return text


async def sandbox_rule_count(path: Path, settings: Settings) -> int:
    """Compile a rules file inside the sandbox; return how many rules it has."""
    request = WorkerRequest(mode="rules", size=0)
    try:
        response, _ = await run_worker(request, b"", settings, rules=[path])
    except SandboxUnavailableError as exc:
        raise RulesUpdateError(f"no sandbox to validate the rules in ({exc})") from exc
    except SandboxFailedError as exc:
        raise RulesUpdateError(f"rules failed to compile ({exc})") from exc
    return int(response.rules_count or 0)


async def update_yara_forge(settings: Settings) -> int:
    source = _extract(await _download(settings))
    check_source(source)
    target_dir = rules_dir(settings)
    target_dir.mkdir(parents=True, exist_ok=True, mode=0o755)
    target = target_dir / FORGE_RULES
    tmp = target.with_suffix(".tmp")
    # Public data, world-readable so the Docker sandbox's fixed uid can read it too.
    fd = os.open(tmp, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o644)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(source)
        os.chmod(tmp, 0o644)  # not narrowed by the umask
        count = await sandbox_rule_count(tmp, settings)
        if count < MIN_RULES:
            raise RulesUpdateError(f"only {count} rules in the download; keeping the current set")
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)
    return count
