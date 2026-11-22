"""Launcher port selection and the YARA Forge rules updater."""

from __future__ import annotations

import io
import socket
import zipfile
from collections.abc import Iterator
from pathlib import Path

import pytest
import respx

from checker.files.rules import FORGE_MEMBER, FORGE_URL, RulesUpdateError, update_yara_forge
from checker.files.sandbox import FORGE_RULES, rule_files, rules_dir
from checker.web import launcher

from .conftest import make_settings


# --- launcher -----------------------------------------------------------------------
@pytest.fixture
def busy_port() -> Iterator[int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    yield sock.getsockname()[1]
    sock.close()


def test_busy_port_moves_to_next_free(
    tmp_path: Path, busy_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(launcher, "_existing_instance", lambda *_: False)
    settings = make_settings(tmp_path, web_port=busy_port)
    port, running = launcher.choose_port(settings, None)
    assert not running and port > busy_port


def test_explicit_busy_port_is_an_error(
    tmp_path: Path, busy_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(launcher, "_existing_instance", lambda *_: False)
    with pytest.raises(SystemExit):
        launcher.choose_port(make_settings(tmp_path), busy_port)


def test_running_instance_found_via_instance_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = make_settings(tmp_path, web_port=8765)
    launcher._write_instance(settings, 8771, "s" * 64)
    assert (settings.data_dir / launcher.INSTANCE_FILE).stat().st_mode & 0o777 == 0o600
    monkeypatch.setattr(
        launcher, "_existing_instance", lambda url, secret: ":8771/" in url and secret == "s" * 64
    )
    assert launcher.choose_port(settings, None) == (8771, True)
    launcher._clear_instance(settings, 8771)
    assert launcher._recorded_port(settings) is None


def test_impostor_on_port_is_not_trusted(
    tmp_path: Path,
) -> None:
    """A server that answers like the HUD but can't prove the secret is ignored."""
    from fastapi.testclient import TestClient

    from checker.web.app import create_app, instance_proof

    settings = make_settings(tmp_path)
    real = TestClient(
        create_app(settings, instance_secret="k" * 64), base_url="http://127.0.0.1:8765"
    )
    nonce = "ab" * 16
    good = real.get("/api/instance", params={"nonce": nonce}).json()["proof"]
    assert good == instance_proof("k" * 64, 8765, nonce)
    assert good != instance_proof("x" * 64, 8765, nonce)
    assert good != instance_proof("k" * 64, 8766, nonce)  # relayed from another port
    assert real.get("/api/instance", params={"nonce": "zz"}).status_code == 422
    assert launcher._existing_instance("http://127.0.0.1:1/", None) is False  # no secret


def test_port_probe_ignores_time_wait(tmp_path: Path) -> None:
    sock = launcher.bind_socket("127.0.0.1", 0)
    assert sock is not None
    port = sock.getsockname()[1]
    assert not launcher._port_free("127.0.0.1", port)  # listening: busy
    sock.close()
    assert launcher._port_free("127.0.0.1", port)


def test_launch_lock_serializes(tmp_path: Path) -> None:
    import fcntl
    import os

    settings = make_settings(tmp_path)
    with launcher._launch_lock(settings):
        fd = os.open(settings.data_dir / launcher.LOCK_FILE, os.O_RDWR)
        try:
            with pytest.raises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)


def test_corrupt_instance_file_is_ignored(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    settings.data_dir.mkdir(parents=True)
    (settings.data_dir / launcher.INSTANCE_FILE).write_text("{not json")
    assert launcher._recorded_port(settings) is None


# --- YARA Forge updater -------------------------------------------------------------
@pytest.fixture(autouse=True)
def in_process_rule_check(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run the worker's "rules" mode in-process (test_sandbox.py covers the real one)."""
    from checker.files import rules as rules_mod
    from checker.files.protocol import WorkerRequest, WorkerResponse
    from checker.files.worker import handle

    async def count(path: Path, settings: object) -> int:
        request = WorkerRequest(mode="rules", size=0, rule_files=[str(path)])
        response = WorkerResponse.model_validate(handle(request, b""))
        if not response.ok:
            raise RulesUpdateError(f"rules failed to compile ({response.error})")
        return int(response.rules_count or 0)

    monkeypatch.setattr(rules_mod, "sandbox_rule_count", count)


def forge_zip(rule_count: int) -> bytes:
    rules = "\n".join(
        f'rule R{i} {{ meta: score = 60 strings: $a = "token{i}" condition: $a }}'
        for i in range(rule_count)
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(FORGE_MEMBER, rules)
    return buf.getvalue()


ASSET = "https://release-assets.githubusercontent.com/asset/1"


async def test_update_rules_follows_github_redirects(api: respx.MockRouter, tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    api.get(FORGE_URL).respond(302, headers={"Location": ASSET})
    api.get(ASSET).respond(200, content=forge_zip(600))
    assert await update_yara_forge(settings) == 600
    target = rules_dir(settings) / FORGE_RULES
    assert target.stat().st_mode & 0o777 == 0o644
    assert not target.with_suffix(".tmp").exists()
    assert target in rule_files(settings)


async def test_update_rules_refuses_foreign_redirect(api: respx.MockRouter, tmp_path: Path) -> None:
    from checker.http import EgressBlockedError

    api.get(FORGE_URL).respond(302, headers={"Location": "https://evil.example/rules.zip"})
    with pytest.raises(EgressBlockedError):
        await update_yara_forge(make_settings(tmp_path))
    assert {c.request.url.host for c in api.calls} == {"github.com"}


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"not a zip", "layout"),
        (None, "only"),  # too few rules
    ],
)
async def test_update_rules_validation(
    api: respx.MockRouter, tmp_path: Path, content: bytes | None, message: str
) -> None:
    api.get(FORGE_URL).respond(200, content=content if content is not None else forge_zip(3))
    with pytest.raises(RulesUpdateError, match=message):
        await update_yara_forge(make_settings(tmp_path))
    assert not (rules_dir(make_settings(tmp_path)) / FORGE_RULES).exists()


async def test_update_rules_rejects_uncompilable(api: respx.MockRouter, tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(FORGE_MEMBER, "rule broken { condition: nope( }" * 600)
    api.get(FORGE_URL).respond(200, content=buf.getvalue())
    with pytest.raises(RulesUpdateError, match="compile"):
        await update_yara_forge(make_settings(tmp_path))


async def test_rules_with_includes_are_rejected(api: respx.MockRouter, tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        rules = "".join(f"rule a{i} {{ condition: true }}\n" for i in range(600))
        zf.writestr(FORGE_MEMBER, 'include "/etc/passwd"\n' + rules)
    api.get(FORGE_URL).respond(200, content=buf.getvalue())
    with pytest.raises(RulesUpdateError, match="compile"):
        await update_yara_forge(make_settings(tmp_path))


async def test_rules_with_disallowed_module_are_rejected(
    api: respx.MockRouter, tmp_path: Path
) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        rules = "".join(f"rule a{i} {{ condition: true }}\n" for i in range(600))
        zf.writestr(FORGE_MEMBER, 'import "console"\n' + rules)
    api.get(FORGE_URL).respond(200, content=buf.getvalue())
    with pytest.raises(RulesUpdateError, match="console"):
        await update_yara_forge(make_settings(tmp_path))
    assert not (rules_dir(make_settings(tmp_path)) / FORGE_RULES).exists()


def test_scan_time_compile_skips_disallowed_modules(tmp_path: Path) -> None:
    from checker.files import yarascan

    bad = tmp_path / "bad.yar"
    bad.write_text('import "console"\nrule x { condition: console.log("hi") }')
    errors: list[str] = []
    assert yarascan.compile_rules([str(bad)], errors) == []
    assert "console" in errors[0]


@pytest.mark.parametrize(
    ("host", "url_host"),
    [("127.0.0.1", "127.0.0.1"), ("localhost", "127.0.0.1"), ("::1", "[::1]"), ("[::1]", "[::1]")],
)
def test_url_host_matches_bound_address(tmp_path: Path, host: str, url_host: str) -> None:
    settings = make_settings(tmp_path, web_host=host)
    assert settings.web_host_is_loopback
    assert launcher._url_host(settings) == url_host


def test_asset_version_changes_with_static_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from checker.web import launcher

    before = launcher.asset_version()
    assert before.isdigit()
    # Touching a static file bumps the token (so a code update busts the cache).
    static = Path(launcher.__file__).parent / "static" / "app.js"
    monkeypatch.setattr(launcher, "asset_version", lambda: str(int(static.stat().st_mtime) + 1))
    assert launcher.asset_version() != before


def test_clear_window_cache_removes_cache_dirs(tmp_path: Path) -> None:
    from checker.web.launcher import _clear_window_cache

    profile = tmp_path / "profile"
    cache = profile / "Default" / "Cache"
    cache.mkdir(parents=True)
    (cache / "stale.js").write_text("old")
    _clear_window_cache(profile)
    assert not cache.exists() and profile.exists()
