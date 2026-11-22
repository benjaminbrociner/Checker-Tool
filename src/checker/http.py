"""Shared HTTP plumbing for checkers: bounded responses, light retries, rate guards."""

from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

import httpx

from checker.config import Settings

_RETRYABLE_STATUS = frozenset({500, 502, 503, 504})


class ResponseTooLargeError(Exception):
    """The upstream response exceeded max_response_bytes."""


@dataclass(frozen=True, slots=True)
class ApiResponse:
    status_code: int
    payload: Any  # parsed JSON, or None if the body wasn't JSON
    headers: httpx.Headers
    body: bytes = b""


class EgressBlockedError(Exception):
    """A request targeted a host that is not an approved intelligence service."""


class EgressPolicy:
    """Passive-only rule, enforced in code.

    Checker-Tool must never touch the infrastructure it investigates: no
    connections, probes or fetches to the scanned IP/URL/domain, so the
    adversary sees nothing and our traffic can't look like an attack. Every
    outbound request must go over HTTPS to an explicitly approved
    threat-intelligence host. Anything else is blocked before it is sent.
    """

    def __init__(self, hosts: set[str] | frozenset[str] = frozenset()) -> None:
        self._hosts: set[str] = set()
        self.allow(hosts)

    def allow(self, hosts: set[str] | frozenset[str] | list[str]) -> None:
        self._hosts.update(h.lower().rstrip(".") for h in hosts if h)

    @property
    def hosts(self) -> frozenset[str]:
        return frozenset(self._hosts)

    def check(self, url: httpx.URL) -> None:
        if url.scheme != "https" or url.host.lower() not in self._hosts:
            raise EgressBlockedError(
                "Blocked outbound request to a non-approved host (passive-only rule)."
            )


def build_client(settings: Settings, egress: EgressPolicy) -> httpx.AsyncClient:
    async def _enforce_egress(request: httpx.Request) -> None:
        egress.check(request.url)

    return httpx.AsyncClient(
        timeout=httpx.Timeout(settings.http_timeout),
        headers={"User-Agent": settings.user_agent},
        # Redirects are never followed implicitly; a checker that needs them
        # handles them explicitly and validates each hop.
        follow_redirects=False,
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        # Runs before every request on this client, whoever sends it.
        event_hooks={"request": [_enforce_egress]},
    )


async def request_json(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    headers: dict[str, str] | None = None,
    params: dict[str, str | int] | None = None,
    data: dict[str, str] | None = None,
    json: dict[str, object] | None = None,
    retries: int = 1,
) -> ApiResponse:
    """Send a request and parse JSON, refusing bodies larger than `max_bytes`.

    Retries once on transport errors and 5xx. 4xx (incl. 429) are returned
    as-is: retrying a quota error only burns more quota.
    """
    attempt = 0
    while True:
        try:
            async with client.stream(
                method, url, headers=headers, params=params, data=data, json=json
            ) as resp:
                body = await _read_bounded(resp, max_bytes)
                if resp.status_code in _RETRYABLE_STATUS and attempt < retries:
                    raise _RetryableStatusError
                return ApiResponse(resp.status_code, _parse_json(body), resp.headers, body)
        except (httpx.TransportError, _RetryableStatusError):
            if attempt >= retries:
                raise
            attempt += 1
            await asyncio.sleep(0.5 * attempt)


class _RetryableStatusError(Exception):
    pass


async def _read_bounded(resp: httpx.Response, max_bytes: int) -> bytes:
    declared = resp.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > max_bytes:
        raise ResponseTooLargeError
    chunks: list[bytes] = []
    total = 0
    async for chunk in resp.aiter_bytes():
        total += len(chunk)
        if total > max_bytes:
            raise ResponseTooLargeError
        chunks.append(chunk)
    return b"".join(chunks)


def _parse_json(body: bytes) -> Any:
    if not body:
        return None
    try:
        return json.loads(body)
    except ValueError:
        return None


class RateGuard:
    """Sliding-window limiter: refuses (rather than waits) when the window is full.

    Refusing keeps the HUD responsive and makes the limit visible in the
    report instead of silently stalling a scan for a minute.
    """

    def __init__(self, per_minute: int, window: float = 60.0) -> None:
        self.per_minute = per_minute
        self.window = window
        self._calls: deque[float] = deque()

    def try_acquire(self) -> bool:
        if self.per_minute <= 0:
            return True
        now = time.monotonic()
        while self._calls and now - self._calls[0] >= self.window:
            self._calls.popleft()
        if len(self._calls) >= self.per_minute:
            return False
        self._calls.append(now)
        return True
