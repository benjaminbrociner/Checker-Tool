"""Shared fixtures. All HTTP is intercepted by respx: an unmocked request fails the
check it came from, so no test can ever reach a live API."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from checker.checkers.base import Checker, CheckerContext
from checker.checkers.rdap import RDAPChecker
from checker.config import Settings
from checker.files.protocol import WorkerRequest, WorkerResponse
from checker.files.sandbox import SandboxFailedError
from checker.http import EgressPolicy, build_client
from checker.models import (
    CheckResult,
    CheckStatus,
    Confidence,
    Indicator,
    IndicatorType,
    Report,
    ScoredSignal,
    Verdict,
)
from checker.pipeline import Pipeline
from checker.scoring import ScoringConfig, load_scoring_config
from checker.store import Store


@pytest.fixture(autouse=True)
def api() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        yield router


@pytest.fixture(autouse=True)
def _reset_rdap_bootstrap() -> Iterator[None]:
    RDAPChecker._bootstrap = {}
    RDAPChecker._bootstrap_loaded_at = 0.0
    yield
    RDAPChecker._bootstrap = {}


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "vt_api_key": "vt-test-key",
        "abuseipdb_api_key": "abuseipdb-test-key",
        "abusech_auth_key": "abusech-test-key",
        "data_dir": tmp_path / "data",
        "check_timeout": 5.0,
    }
    values.update(overrides)
    # _env_file=None: never read a developer's real .env during tests.
    return Settings(_env_file=None, **values)  # type: ignore[call-arg]


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


@pytest.fixture
def scoring() -> ScoringConfig:
    return load_scoring_config()


@pytest.fixture
def egress() -> EgressPolicy:
    return EgressPolicy()


@pytest.fixture
async def http_client(settings: Settings, egress: EgressPolicy) -> AsyncIterator[httpx.AsyncClient]:
    """The production client, egress hook included."""
    async with build_client(settings, egress) as client:
        yield client


@pytest.fixture
async def raw_client() -> AsyncIterator[httpx.AsyncClient]:
    """Plain client for testing the HTTP helpers in isolation."""
    async with httpx.AsyncClient(follow_redirects=False) as client:
        yield client


@pytest.fixture
def store(tmp_path: Path) -> Iterator[Store]:
    s = Store(tmp_path / "store" / "checker.db", history_limit=50)
    yield s
    s.close()


@pytest.fixture
def make_checker(
    settings: Settings,
    scoring: ScoringConfig,
    http_client: httpx.AsyncClient,
    egress: EgressPolicy,
) -> Callable[..., Checker]:
    def _make(cls: type[Checker], settings_override: Settings | None = None) -> Checker:
        egress.allow(cls.egress_hosts)
        ctx = CheckerContext(
            settings_override or settings, http_client, scoring.params_for(cls.name), egress
        )
        return cls(ctx)

    return _make


@pytest.fixture
def make_pipeline(
    settings: Settings,
    scoring: ScoringConfig,
    http_client: httpx.AsyncClient,
    store: Store,
    egress: EgressPolicy,
) -> Callable[..., Pipeline]:
    def _make(
        classes: list[type[Checker]] | None = None,
        settings_override: Settings | None = None,
        use_store: bool = True,
    ) -> Pipeline:
        pipeline = Pipeline(
            settings_override or settings,
            scoring,
            http_client,
            store if use_store else None,
            egress,
            classes,
        )
        pipeline.worker_runner = in_process_runner
        return pipeline

    return _make


async def in_process_runner(
    request: WorkerRequest, data: bytes, settings: Settings, allow_restricted: bool
) -> tuple[WorkerResponse, str]:
    """TEST ONLY: run the sandbox worker's exact code in-process (bundled YARA rules).

    Production has no unsandboxed file analysis; tests use this so they don't
    depend on bubblewrap. tests/test_sandbox.py covers the real sandbox.
    """
    from importlib import resources

    from checker.files.worker import handle

    rules = str(resources.files("checker.data").joinpath("yara", "checker-tool.yar"))
    request = request.model_copy(update={"rule_files": [rules]})
    response = WorkerResponse.model_validate(handle(request, data))
    if not response.ok:
        raise SandboxFailedError(response.error or "failed")
    return response, "test"


def sample_report(verdict: Verdict = Verdict.MALICIOUS, score: float = 88.0) -> Report:
    return Report(
        indicator=Indicator(
            raw="hxxps://evil[.]example/payload",
            value="https://evil.example/payload",
            type=IndicatorType.URL,
            host="evil.example",
            registered_domain="evil.example",
        ),
        score=score,
        verdict=verdict,
        confidence=Confidence.MEDIUM,
        summary="Malicious: URL listed at https://evil.example/payload",
        signals=[
            ScoredSignal(
                id="urlhaus.url_listed",
                source="URLhaus",
                detail="URL listed; also seen on evil.example",
                evidence={"host": "evil.example"},
                strength=1.0,
                weight=70,
                contribution=70,
            )
        ],
        checks=[
            CheckResult(
                source="URLhaus",
                status=CheckStatus.OK,
                message="Listed",
                facts={"host": "evil.example"},
            )
        ],
        notes=[],
        generated_at=datetime(2026, 1, 1, tzinfo=UTC),
        tool_version="test",
    )


@pytest.fixture
def crack_web(settings, make_pipeline):  # type: ignore[no-untyped-def]
    """A TestClient wired with the anti-CSRF header, for decrypt/decode endpoints."""
    from fastapi.testclient import TestClient

    from checker.checkers.heuristics import HeuristicsChecker
    from checker.web.app import CSRF_HEADER, CSRF_VALUE, create_app

    app = create_app(settings, pipeline=make_pipeline([HeuristicsChecker]))
    with TestClient(app, base_url="http://127.0.0.1:8765") as tc:
        tc.headers.update({CSRF_HEADER: CSRF_VALUE})
        yield tc
