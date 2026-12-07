"""FastAPI backend for the HUD.

Threat model for a local, unauthenticated web app:
  * DNS rebinding  -> TrustedHostMiddleware only accepts loopback Host headers.
  * CSRF from other sites -> state-changing API calls require a custom header
    (forces a CORS preflight we never approve) and a same-origin Origin.
  * XSS -> strict CSP (no inline script), UI renders with textContent only,
    and every value is already sanitized + defanged server-side.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from functools import partial
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field
from starlette.middleware.trustedhost import TrustedHostMiddleware

from checker import APP_NAME, __version__
from checker.aggregate import gather_limited
from checker.config import Settings, get_settings
from checker.defang import defang
from checker.detect import InvalidIndicatorError, detect
from checker.eml.parse import InvalidEmailError
from checker.extract import extract_indicators
from checker.files.scan import FileTooLargeError
from checker.filetypes import KNOWN_FILE_EXT, extension, looks_like_email, sniff
from checker.models import IndicatorType, Report
from checker.pipeline import Pipeline, open_pipeline
from checker.report.export import EXPORTERS
from checker.report.serialize import report_to_dict
from checker.sanitize import clean_text
from checker.store import StoreError

STATIC_DIR = Path(__file__).parent / "static"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "checker-hud"
UPLOAD_SECONDS = 120
LOOPBACK_HOSTS = ["127.0.0.1", "localhost", "[::1]"]
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
EML_CONTENT_TYPES = frozenset({"application/octet-stream", "message/rfc822"})
# Uploads are always sent as raw bytes; never parsed as forms (no multipart parser).
FILE_CONTENT_TYPES = frozenset({"application/octet-stream"})

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)
SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), clipboard-read=()",
}


class BulkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=200_000)
    use_cache: bool = True
    limit: int = Field(default=25, ge=1, le=50)


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Hard upper bound here; the configured max_input_length is enforced by detect().
    indicator: str = Field(min_length=1, max_length=16384)
    type: IndicatorType | None = None
    use_cache: bool = True


class HashCrackRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hashes: str = Field(min_length=1, max_length=200_000)
    context: str | None = Field(default=None, max_length=2000)


class DecodeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=1_000_000)
    recipe: list[str] | None = Field(default=None, max_length=20)


class SubmitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=4096)
    visibility: Literal["unlisted", "private", "public"] = "unlisted"


class PermutationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: str = Field(min_length=1, max_length=253)
    check: bool = False
    limit: int = Field(default=25, ge=1, le=100)


class AlertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=1_000_000)
    use_cache: bool = True
    scan: bool = True


def create_app(
    settings: Settings | None = None,
    pipeline: Pipeline | None = None,
    instance_secret: str | None = None,
) -> FastAPI:
    """Build the app. Pass `pipeline` to inject a prepared one (tests).

    instance_secret: lets the launcher verify that a server on the port is this
    HUD (see launcher.py) before pointing a window at it.
    """
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if pipeline is not None:
            app.state.pipeline = pipeline
            yield
            return
        async with open_pipeline(settings) as opened:
            app.state.pipeline = opened
            yield

    app = FastAPI(
        title=APP_NAME,
        version=__version__,
        lifespan=lifespan,
        # Swagger UI loads scripts from a CDN, which the CSP (rightly) blocks.
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.settings = settings
    app.state.instance_secret = instance_secret
    app.state.scan_slots = asyncio.Semaphore(settings.max_concurrent_scans)
    # Uploads are buffered in memory: bound how many bodies can be held at once,
    # including ones still waiting for a scan slot.
    app.state.upload_slots = asyncio.Semaphore(max(1, min(4, settings.max_concurrent_scans)))
    app.state.last_activity = time.monotonic()

    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=[*LOOPBACK_HOSTS, *settings.allowed_hosts]
    )

    @app.middleware("http")
    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.url.path == "/" or request.headers.get(CSRF_HEADER) == CSRF_VALUE:
            # Only the HUD keeps the server alive (not other sites poking at the port).
            app.state.last_activity = time.monotonic()
        rejection = _csrf_rejection(request)
        response = rejection or await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        elif request.url.path == "/" or request.url.path.startswith("/static/"):
            # Revalidate the HUD assets every load (ETag 304s are cheap on loopback), so a
            # code update always shows up on reopen instead of a stale cached app.js.
            response.headers["Cache-Control"] = "no-cache"
        return response

    @app.exception_handler(StoreError)
    async def store_failed(_request: Request, exc: StoreError) -> JSONResponse:
        return JSONResponse({"detail": f"History database unavailable: {exc}"}, status_code=503)

    _register_routes(app)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    return app


def instance_proof(secret: str, port: int, nonce: str) -> str:
    # Bound to the port the server really listens on: a program squatting on another
    # port can't relay the challenge to the real HUD and replay its answer.
    message = f"checker-instance:{port}:{nonce}".encode()
    return hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()


def _csrf_rejection(request: Request) -> Response | None:
    if not request.url.path.startswith("/api/") or request.method in SAFE_METHODS:
        return None
    if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
        return JSONResponse({"detail": "Missing anti-CSRF header."}, status_code=403)
    origin = request.headers.get("origin")
    if origin and urlsplit(origin).netloc != request.headers.get("host"):
        return JSONResponse({"detail": "Cross-origin request rejected."}, status_code=403)
    return None


async def _read_limited(request: Request, limit: int) -> bytes:
    too_large = HTTPException(
        status_code=413, detail=f"The file is larger than the {limit // 1_000_000} MB limit."
    )
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > limit:
        raise too_large
    body = bytearray()
    try:
        # A stalled client must not hold an upload slot forever.
        async with asyncio.timeout(UPLOAD_SECONDS):
            async for chunk in request.stream():
                body.extend(chunk)
                if len(body) > limit:
                    raise too_large
    except TimeoutError:
        raise HTTPException(status_code=408, detail="The upload took too long.") from None
    if not body:
        raise HTTPException(status_code=400, detail="The file is empty.")
    return bytes(body)


def _pipeline(request: Request) -> Pipeline:
    pipeline: Pipeline = request.app.state.pipeline
    return pipeline


# Names whose content is routed by sniffing; a known file type (.js, .html, .hta...)
# always gets file analysis, even if it starts with mail-like header lines.
_MAIL_EXTS = frozenset({None, "eml", "txt", "msg", "mbox"})


def _route_as_email(data: bytes, filename: str | None) -> bool:
    ext, _ = extension(filename)
    if ext == "eml":
        return sniff(data) is None  # a program renamed .eml still goes to the sandbox
    if ext not in _MAIL_EXTS and ext in KNOWN_FILE_EXT:
        return False
    return looks_like_email(data)


def _crack_dict(result: Any) -> dict[str, Any]:
    # The cracked password is the deliverable, so it's returned (control chars stripped,
    # never defanged). The HUD renders it with textContent only.
    data: dict[str, Any] = result.model_dump()
    for key in ("kind", "password", "note"):
        if data.get(key) is not None:
            data[key] = clean_text(str(data[key]), 300)
    return data


def _require_ctype(request: Request, allowed: frozenset[str], message: str) -> None:
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype not in allowed:
        raise HTTPException(status_code=415, detail=message)


async def _scan_eml(
    request: Request, data: bytes, filename: str | None, use_cache: bool, lookups: bool
) -> dict[str, Any]:
    async with request.app.state.scan_slots:
        try:
            report = await _pipeline(request).scan_eml(
                data, filename=filename, use_cache=use_cache, lookups=lookups
            )
        except InvalidEmailError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
    return report_to_dict(report)


async def _scan_file(
    request: Request,
    data: bytes,
    filename: str | None,
    use_cache: bool,
    lookups: bool,
    password: str | None = None,
) -> dict[str, Any]:
    async with request.app.state.scan_slots:
        try:
            report = await _pipeline(request).scan_file(
                data,
                filename=filename,
                use_cache=use_cache,
                lookups=lookups,
                passwords=[password] if password else None,
            )
        except FileTooLargeError as exc:
            raise HTTPException(status_code=413, detail=str(exc)) from None
    return report_to_dict(report)


def _register_routes(app: FastAPI) -> None:
    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html")

    @app.get("/api/doctor")
    async def doctor(request: Request) -> dict[str, Any]:
        from checker.doctor import run_doctor

        report = await run_doctor(request.app.state.settings)
        return report.as_dict()

    @app.get("/api/status")
    async def status(request: Request) -> dict[str, Any]:
        return {
            "app": APP_NAME,
            "version": __version__,
            "sources": _pipeline(request).source_status(),
            "lookups_only": True,
            "max_eml_bytes": request.app.state.settings.max_eml_bytes,
            "max_file_bytes": request.app.state.settings.max_file_bytes,
            "active_submit": request.app.state.settings.allow_active_submit,
            "tlp": request.app.state.settings.tlp,
        }

    @app.get("/api/instance")
    async def instance(
        request: Request, nonce: str = Query(min_length=16, max_length=128, pattern="^[0-9a-f]+$")
    ) -> dict[str, str | None]:
        secret = request.app.state.instance_secret
        server = request.scope.get("server") or (None, None)
        port = server[1]
        if not secret or not isinstance(port, int):
            return {"proof": None}
        return {"proof": instance_proof(secret, port, nonce)}

    @app.get("/api/heartbeat")
    async def heartbeat(request: Request) -> dict[str, bool]:
        # The middleware recorded activity (only with the HUD's header); this keeps
        # idle shutdown at bay while the HUD is open.
        if request.headers.get(CSRF_HEADER) != CSRF_VALUE:
            raise HTTPException(status_code=403, detail="Missing anti-CSRF header.")
        return {"ok": True}

    @app.post("/api/scan")
    async def scan(body: ScanRequest, request: Request) -> dict[str, Any]:
        async with request.app.state.scan_slots:
            try:
                report = await _pipeline(request).scan(
                    body.indicator, forced_type=body.type, use_cache=body.use_cache
                )
            except InvalidIndicatorError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from None
        return report_to_dict(report)

    @app.post("/api/scan-eml")
    async def scan_eml(
        request: Request,
        filename: str | None = Query(default=None, max_length=255),
        use_cache: bool = True,
        lookups: bool = True,
    ) -> dict[str, Any]:
        # Raw body (no multipart parser): read in memory, bounded, never written to disk.
        _require_ctype(request, EML_CONTENT_TYPES, "Send the .eml file as raw bytes.")
        async with request.app.state.upload_slots:
            data = await _read_limited(request, request.app.state.settings.max_eml_bytes)
            return await _scan_eml(request, data, filename, use_cache, lookups)

    @app.post("/api/scan-file")
    async def scan_file(
        request: Request,
        filename: str | None = Query(default=None, max_length=255),
        use_cache: bool = True,
        lookups: bool = True,
        password: str | None = Query(default=None, max_length=300),
    ) -> dict[str, Any]:
        """Static analysis in the sandbox. Kept in memory; never written to disk or uploaded.

        password: tried first on encrypted archives/documents (before infected/malware/virus).
        """
        _require_ctype(request, FILE_CONTENT_TYPES, "Send the file as raw bytes.")
        async with request.app.state.upload_slots:
            data = await _read_limited(request, request.app.state.settings.max_file_bytes)
            return await _scan_file(request, data, filename, use_cache, lookups, password)

    @app.post("/api/scan-upload")
    async def scan_upload(
        request: Request,
        filename: str | None = Query(default=None, max_length=255),
        use_cache: bool = True,
        lookups: bool = True,
        password: str | None = Query(default=None, max_length=300),
    ) -> dict[str, Any]:
        """Any dropped/opened file: emails (by content, not just a .eml name) go to the
        email analysis, everything else to the sandboxed file analysis (where `password`
        is tried first on encrypted archives/documents)."""
        _require_ctype(request, FILE_CONTENT_TYPES, "Send the file as raw bytes.")
        settings = request.app.state.settings
        async with request.app.state.upload_slots:
            data = await _read_limited(
                request, max(settings.max_file_bytes, settings.max_eml_bytes)
            )
            is_email = _route_as_email(data, filename)
            limit = settings.max_eml_bytes if is_email else settings.max_file_bytes
            if len(data) > limit:
                raise HTTPException(
                    status_code=413,
                    detail=f"The file is larger than the {limit // 1_000_000} MB limit.",
                )
            if is_email:
                return await _scan_eml(request, data, filename, use_cache, lookups)
            return await _scan_file(request, data, filename, use_cache, lookups, password)

    @app.post("/api/submit")
    async def submit(body: SubmitRequest, request: Request) -> dict[str, Any]:
        """ACTIVE lookup (NOT passive): urlscan visits the target. Off unless enabled."""
        settings = request.app.state.settings
        if not settings.allow_active_submit:
            raise HTTPException(
                status_code=403,
                detail="Active submission is disabled (set CHECKER_ALLOW_ACTIVE_SUBMIT=true).",
            )
        from checker.active.submit import ActiveSubmitError, submit_url

        try:
            indicator = detect(body.url)
        except InvalidIndicatorError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        if indicator.type not in (IndicatorType.URL, IndicatorType.DOMAIN):
            raise HTTPException(status_code=400, detail="submit takes a URL or domain.")
        try:
            result = await submit_url(settings, indicator.value, visibility=body.visibility)
        except ActiveSubmitError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from None
        data: dict[str, Any] = result.model_dump()
        # Defang the shown values; the result link/screenshot stay usable.
        for key in ("submitted_url", "final_url", "page_title"):
            if data.get(key):
                data[key] = defang(clean_text(str(data[key]), 2048))
        data["contacted_domains"] = [defang(clean_text(d, 300)) for d in data["contacted_domains"]]
        data["contacted_ips"] = [defang(clean_text(d, 300)) for d in data["contacted_ips"]]
        return data

    @app.post("/api/alert")
    async def alert(body: AlertRequest, request: Request) -> dict[str, Any]:
        """Parse a SIEM/SOAR alert, pull out its indicators, and triage them."""
        from checker.alerts.parse import parse_alert
        from checker.alerts.triage import overall_verdict, recommended_actions
        from checker.models import Verdict

        # Parsing up to 1 MB is CPU work: keep it off the event loop.
        parsed = await asyncio.to_thread(parse_alert, body.text)
        pipeline = _pipeline(request)

        async def one(value: str) -> Report | str:
            try:
                return await pipeline.scan(value, use_cache=body.use_cache)
            except InvalidIndicatorError as exc:
                return str(exc)

        results: list[Report | str] = []
        if body.scan and parsed.indicators:
            jobs = [partial(one, i.value) for i in parsed.indicators]
            async with request.app.state.scan_slots:
                results = await gather_limited(jobs)  # type: ignore[arg-type, assignment]
        padded: list[Report | str | None] = list(results) or [None] * len(parsed.indicators)
        items: list[dict[str, Any]] = []
        verdicts: list[Verdict] = []
        for ind, res in zip(parsed.indicators, padded, strict=True):
            row: dict[str, Any] = {"role": ind.role, "type": ind.type, "value": defang(ind.value)}
            if isinstance(res, str):
                row |= {"verdict": "Error", "summary": clean_text(res, 300)}
            elif res is not None:
                out = report_to_dict(res)
                row |= {"value": out["indicator"]["value"], "verdict": out["verdict"],
                        "score": out["score"], "summary": out["summary"],
                        "history_id": out["history_id"]}  # fmt: skip
                verdicts.append(res.verdict)
            items.append(row)
        verdict = overall_verdict(verdicts) if verdicts else None
        return {
            "alert": parsed.model_dump(),
            "indicators": items,
            "verdict": verdict.value if verdict else None,
            "actions": recommended_actions(verdict) if verdict else [],
        }

    @app.post("/api/permutations")
    async def permutations(body: PermutationRequest, request: Request) -> dict[str, Any]:
        """Generate domain typosquats / look-alikes; optionally scan a bounded subset."""
        from checker.permutations import generate

        perms = await asyncio.to_thread(generate, body.domain)
        if not perms:
            raise HTTPException(status_code=400, detail="Not a registrable domain.")
        items: list[dict[str, Any]] = [{"domain": p.domain, "fuzzer": p.fuzzer} for p in perms]
        if body.check:
            pipeline = _pipeline(request)

            async def one(value: str) -> Report | str:
                try:
                    return await pipeline.scan(value, use_cache=True)
                except InvalidIndicatorError as exc:
                    return str(exc)

            subset = perms[: body.limit]
            jobs = [partial(one, p.domain) for p in subset]
            async with request.app.state.scan_slots:
                results = await gather_limited(jobs)  # type: ignore[arg-type]
            for item, res in zip(items, results, strict=False):
                if isinstance(res, str):
                    item |= {"verdict": "Error", "summary": clean_text(res, 200)}
                else:
                    out = report_to_dict(res)
                    item |= {
                        "verdict": out["verdict"],
                        "score": out["score"],
                        "summary": out["summary"],
                        "history_id": out["history_id"],
                    }
        return {
            "domain": body.domain,
            "count": len(perms),
            "checked": body.check,
            "permutations": items,
        }

    @app.post("/api/decode")
    async def decode(body: DecodeRequest) -> dict[str, Any]:
        """Decode/deobfuscate a pasted payload offline (auto, or a manual recipe)."""
        from checker.decode.magic import apply_chain, magic

        data = body.text.encode("utf-8", "replace")
        # Decoding a large blob takes seconds: run it in a worker thread so the HUD
        # (other requests, heartbeats) stays responsive.
        if body.recipe:
            result = await asyncio.to_thread(apply_chain, data, body.recipe)
        else:
            result = await asyncio.to_thread(magic, data)
        return result.model_dump()

    @app.get("/api/addons")
    async def addons() -> dict[str, Any]:
        from checker.addons import addons as list_addons

        return {"addons": [a.as_dict() for a in list_addons()]}

    @app.post("/api/crack")
    async def crack(
        request: Request,
        filename: str | None = Query(default=None, max_length=255),
        context: str | None = Query(default=None, max_length=2000),
    ) -> dict[str, Any]:
        """Unlock a password-protected artifact offline (nothing is sent anywhere)."""
        settings = request.app.state.settings
        if not settings.crack_enabled:
            raise HTTPException(status_code=403, detail="Cracking is disabled.")
        _require_ctype(request, FILE_CONTENT_TYPES, "Send the file as raw bytes.")
        from checker.crack.service import unlock_artifact
        from checker.crack.wordlist import build_candidates

        async with request.app.state.upload_slots:
            data = await _read_limited(request, settings.max_file_bytes)
            hints = [h for h in (context or "").split(",") if h.strip()][:20]
            candidates = build_candidates(
                context=[*hints, filename or ""],
                wordlist=settings.crack_wordlist,
                cap=settings.crack_max_candidates,
            )
            result = await unlock_artifact(settings, data, filename, candidates)
        return _crack_dict(result)

    @app.post("/api/crack-hash")
    async def crack_hash(body: HashCrackRequest, request: Request) -> dict[str, Any]:
        """Crack pasted password hashes offline with a wordlist."""
        settings = request.app.state.settings
        if not settings.crack_enabled:
            raise HTTPException(status_code=403, detail="Cracking is disabled.")
        from checker.crack.service import crack_hashes_async
        from checker.crack.wordlist import build_candidates

        hashes = [h.strip() for h in body.hashes.splitlines() if h.strip()][:500]
        if not hashes:
            raise HTTPException(status_code=400, detail="No hashes provided.")
        hints = [h for h in (body.context or "").split(",") if h.strip()][:20]
        candidates = build_candidates(
            context=hints, wordlist=settings.crack_wordlist, cap=settings.crack_max_candidates
        )
        async with request.app.state.scan_slots:
            result = await crack_hashes_async(
                hashes, candidates, budget=settings.crack_timeout, wordlist=settings.crack_wordlist
            )
        return result.model_dump()

    @app.post("/api/scan-bulk")
    async def scan_bulk(body: BulkRequest, request: Request) -> dict[str, Any]:
        """Extract indicators from pasted text and scan each (each is saved to history)."""
        found = await asyncio.to_thread(extract_indicators, body.text, limit=body.limit)
        if not found:
            raise HTTPException(status_code=400, detail="No indicators found in the text.")
        pipeline = _pipeline(request)

        async def one(value: str, kind: IndicatorType) -> Report | str:
            try:
                return await pipeline.scan(value, forced_type=kind, use_cache=body.use_cache)
            except InvalidIndicatorError as exc:
                return str(exc)

        async with request.app.state.scan_slots:
            results = await gather_limited([partial(one, f.value, f.kind) for f in found])  # type: ignore[misc]
        items = []
        for item, result in zip(found, results, strict=True):
            if isinstance(result, str):
                items.append(
                    {
                        "input": defang(clean_text(item.value, 300)),
                        "type": item.kind.value,
                        "error": result,
                    }
                )
                continue
            out = report_to_dict(result)
            items.append(
                {
                    "input": out["indicator"]["value"],
                    "type": out["indicator"]["type"],
                    "verdict": out["verdict"],
                    "score": out["score"],
                    "summary": out["summary"],
                    "history_id": out["history_id"],
                }
            )
        return {"items": items, "found": len(found)}

    @app.get("/api/history/{entry_id}/export")
    async def export_entry(
        entry_id: int,
        request: Request,
        format: Literal[
            "md", "csv", "stix", "blocklist", "suricata", "attack", "sigma", "yara"
        ] = "md",
        tlp: Literal["", "none", "clear", "green", "amber", "amber+strict", "red"] = "",
    ) -> Response:
        store = _pipeline(request).store
        report = store.history_get(entry_id) if store else None
        if report is None:
            raise HTTPException(status_code=404, detail="History entry not found.")
        # "" = use the configured default; "none" = explicitly unmarked.
        marking = None if tlp == "none" else (tlp or _pipeline(request).settings.tlp)
        if marking:
            report["tlp"] = marking
        exporter, media, ext = EXPORTERS[format]
        return Response(
            exporter(report),
            media_type=f"{media}; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="checker-{entry_id}.{ext}"'},
        )

    @app.get("/api/history")
    async def history(
        request: Request,
        limit: int = Query(default=50, ge=1, le=500),
        q: str | None = Query(default=None, max_length=200),
    ) -> dict[str, Any]:
        store = _pipeline(request).store
        items = store.history_list(limit, query=q) if store else []
        return {"items": items, "enabled": store is not None}

    @app.get("/api/history/{entry_id}")
    async def history_entry(entry_id: int, request: Request) -> dict[str, Any]:
        store = _pipeline(request).store
        report = store.history_get(entry_id) if store else None
        if report is None:
            raise HTTPException(status_code=404, detail="History entry not found.")
        return report

    @app.delete("/api/history")
    async def clear_history(request: Request) -> dict[str, bool]:
        store = _pipeline(request).store
        if store:
            store.history_clear()
        return {"ok": True}
