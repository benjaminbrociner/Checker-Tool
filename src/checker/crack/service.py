"""Glue between the crack engine and the app (CLI, HUD).

Artifact unlocking runs in the sandbox worker (hostile container parsing); hash
cracking runs in-process (a hash string is just data). Both are offline.
"""

from __future__ import annotations

import asyncio
import tempfile
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import TYPE_CHECKING

from checker.crack import wordlist as wl
from checker.crack.models import ArtifactCrackResult, HashCrackResult
from checker.files.protocol import WorkerRequest, WorkerResponse
from checker.files.sandbox import (
    SandboxFailedError,
    SandboxUnavailableError,
    default_limits,
    run_worker,
)

if TYPE_CHECKING:
    from checker.config import Settings

CrackRunner = Callable[
    [WorkerRequest, bytes, "Settings", bytes], Awaitable[tuple[WorkerResponse, str]]
]


async def _default_runner(
    request: WorkerRequest, data: bytes, settings: Settings, trailer: bytes
) -> tuple[WorkerResponse, str]:
    return await run_worker(request, data, settings, trailer=trailer)


def wordlist_blob(candidates: list[str]) -> bytes:
    return "\n".join(candidates).encode("utf-8", "ignore")


async def unlock_artifact(
    settings: Settings,
    data: bytes,
    filename: str | None,
    candidates: list[str],
    *,
    runner: CrackRunner | None = None,
) -> ArtifactCrackResult:
    """Try to unlock a password-protected artifact in the sandbox."""
    if not candidates:
        return ArtifactCrackResult(kind="error", note="no candidate passwords")
    request = WorkerRequest(
        mode="crack",
        filename=filename[:300] if filename else None,
        size=len(data),
        crack_cap=min(len(candidates), wl.MAX_CANDIDATES),
        limits=default_limits(settings),
    )
    try:
        response, _ = await (runner or _default_runner)(
            request, data, settings, wordlist_blob(candidates)
        )
    except SandboxUnavailableError as exc:
        return ArtifactCrackResult(
            kind="error", note=f"no sandbox available to unlock safely ({exc})"
        )
    except SandboxFailedError as exc:
        return ArtifactCrackResult(kind="error", note=f"unlock failed ({exc})")
    if response.crack is None:
        return ArtifactCrackResult(kind="error", note="the sandbox returned no result")
    return ArtifactCrackResult.model_validate(response.crack.model_dump())


def crack_hashes_sync(
    raw_hashes: list[str],
    candidates: list[str],
    *,
    timeout: float,
    wordlist: Path | None = None,
    use_john: bool = True,
) -> HashCrackResult:
    """Crack hashes with the built-in engine, then John for the rest (if present)."""
    import time

    from checker.crack import hashes as hx
    from checker.crack import john

    deadline = time.monotonic() + max(1.0, timeout)
    result = hx.crack_hashes(raw_hashes, candidates, deadline)
    pending = [e for e in result.entries if not e.supported and not e.cracked]
    if use_john and pending and john.available():
        path, cleanup = _wordlist_path(wordlist, candidates)
        try:
            john_result = john.crack_with_john(result.entries, path, timeout)
            result.backend = "builtin+john"
            result.timed_out = result.timed_out or john_result.timed_out
        finally:
            cleanup()
    return result


def _wordlist_path(wordlist: Path | None, candidates: list[str]) -> tuple[Path, Callable[[], None]]:
    if wordlist is not None and wordlist.is_file():
        return wordlist, lambda: None
    tmp = tempfile.NamedTemporaryFile(  # noqa: SIM115 - cleaned up by the caller
        "w", prefix="checker-wl-", suffix=".txt", delete=False, encoding="utf-8"
    )
    tmp.write("\n".join(candidates))
    tmp.close()
    path = Path(tmp.name)
    return path, lambda: path.unlink(missing_ok=True)


async def crack_hashes_async(
    raw_hashes: list[str], candidates: list[str], *, budget: float, wordlist: Path | None = None
) -> HashCrackResult:
    return await asyncio.to_thread(
        crack_hashes_sync, raw_hashes, candidates, timeout=budget, wordlist=wordlist
    )
