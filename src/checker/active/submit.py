"""Active lookup: ask urlscan.io to scan a URL (OPT-IN, NOT passive).

Unlike every other part of this tool, this does NOT stay passive: submitting a
URL makes urlscan's browser VISIT the target, so a watchful operator can see
that their page was scanned (just not by whom). It is therefore:

  * off unless Settings.allow_active_submit is true,
  * never called by an ordinary scan — only by the explicit `submit` action,
  * defaulted to "unlisted" visibility (kept off urlscan's public feed),
  * always accompanied by a plain warning.

The tool itself still only ever connects to urlscan.io — it never touches the
target directly. The content comes back from urlscan's sandbox: the rendered
page, a screenshot link, verdicts, and the domains/IPs the target contacted
(which you can then scan passively).
"""

from __future__ import annotations

import asyncio
from typing import Any, Literal

from checker.active.models import SubmitResult
from checker.config import Settings
from checker.http import EgressBlockedError, EgressPolicy, build_client
from checker.sanitize import clean_text

SUBMIT_URL = "https://urlscan.io/api/v1/scan/"
RESULT_URL = "https://urlscan.io/api/v1/result/"
EGRESS_HOST = "urlscan.io"
POLL_INTERVAL = 3.0  # seconds between result polls (tests set this to 0)
Visibility = Literal["unlisted", "private", "public"]

WARNING = (
    "Active lookup: this sends the URL to urlscan.io, whose browser WILL VISIT the "
    "target. It is not passive and may tip off the operator (they can see a scan, "
    "though not who requested it)."
)


class ActiveSubmitError(Exception):
    """The submission could not be made (disabled, no key, or rejected)."""


async def submit_url(
    settings: Settings, url: str, *, visibility: Visibility = "unlisted"
) -> SubmitResult:
    """Submit `url` to urlscan and wait (bounded) for the result. Caller must have
    already confirmed the user wants an active, non-passive lookup."""
    if not settings.allow_active_submit:
        raise ActiveSubmitError(
            "Active submission is disabled. Set CHECKER_ALLOW_ACTIVE_SUBMIT=true to enable it "
            "(this makes urlscan visit the target; it is not passive)."
        )
    key = settings.urlscan_api_key
    if key is None:
        raise ActiveSubmitError("Active submission needs URLSCAN_API_KEY (urlscan.io account).")

    egress = EgressPolicy({EGRESS_HOST})
    async with build_client(settings, egress) as client:
        try:
            resp = await _submit(client, settings, url, visibility)
        except EgressBlockedError as exc:  # pragma: no cover - defensive
            raise ActiveSubmitError(str(exc)) from exc
        uuid = resp["uuid"]
        result = SubmitResult(
            submitted_url=clean_text(url, 2048),
            uuid=uuid,
            visibility=visibility,
            result_url=f"https://urlscan.io/result/{uuid}/",
        )
        await _poll_result(client, settings, uuid, result)
    return result


async def _submit(
    client: Any, settings: Settings, url: str, visibility: Visibility
) -> dict[str, Any]:
    from checker.http import request_json

    resp = await request_json(
        client,
        "POST",
        SUBMIT_URL,
        max_bytes=settings.max_response_bytes,
        headers={"API-Key": settings.urlscan_api_key.get_secret_value()},  # type: ignore[union-attr]
        json={"url": url, "visibility": visibility},
    )
    if resp.status_code in (400, 429, 401, 403):
        detail = ""
        if isinstance(resp.payload, dict):
            detail = clean_text(
                str(resp.payload.get("message") or resp.payload.get("description") or ""), 300
            )
        raise ActiveSubmitError(
            f"urlscan rejected the submission (HTTP {resp.status_code}). {detail}".strip()
        )
    if resp.status_code not in (200, 201) or not isinstance(resp.payload, dict):
        raise ActiveSubmitError(f"urlscan submission failed (HTTP {resp.status_code}).")
    if not resp.payload.get("uuid"):
        raise ActiveSubmitError("urlscan did not return a scan id.")
    return resp.payload


async def _poll_result(client: Any, settings: Settings, uuid: str, result: SubmitResult) -> None:
    from checker.http import request_json

    deadline = asyncio.get_event_loop().time() + settings.active_submit_timeout
    while asyncio.get_event_loop().time() < deadline:
        await asyncio.sleep(POLL_INTERVAL)
        resp = await request_json(
            client, "GET", f"{RESULT_URL}{uuid}/", max_bytes=settings.max_response_bytes
        )
        if resp.status_code == 404:
            continue  # not ready yet
        if resp.status_code == 200 and isinstance(resp.payload, dict):
            _fill(result, resp.payload)
            result.ready = True
            return
        break
    result.note = "Scan still running; open the result link in a minute."


def _dict(node: Any, key: str) -> dict[str, Any]:
    value = node.get(key) if isinstance(node, dict) else None
    return value if isinstance(value, dict) else {}


def _fill(result: SubmitResult, payload: dict[str, Any]) -> None:
    page = _dict(payload, "page")
    task = _dict(payload, "task")
    overall = _dict(_dict(payload, "verdicts"), "overall")
    lists = _dict(payload, "lists")

    result.page_title = clean_text(str(page.get("title") or ""), 300) or None
    result.final_url = clean_text(str(page.get("url") or ""), 2048) or None
    result.screenshot_url = clean_text(str(task.get("screenshotURL") or ""), 300) or None
    result.malicious = bool(overall.get("malicious"))
    result.score = _as_int(overall.get("score"))
    result.contacted_domains = _str_list(lists.get("domains"))[:50]
    result.contacted_ips = _str_list(lists.get("ips"))[:50]


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _str_list(value: Any) -> list[str]:
    return [clean_text(str(v), 300) for v in value] if isinstance(value, list) else []
