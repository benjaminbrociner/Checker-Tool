"""The real sandbox. Skipped where bubblewrap can't run (e.g. inside some containers)."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from checker.config import Settings
from checker.files import sandbox
from checker.files.sandbox import (
    SandboxFailedError,
    SandboxUnavailableError,
    _run,
    analyze_in_sandbox,
    bwrap_argv,
    choose_mode,
)

from . import file_samples as fs
from .conftest import make_settings

PROJECT_ENV = Path(__file__).resolve().parent.parent / ".env"


def _bwrap_usable() -> bool:
    if shutil.which("bwrap") is None:
        return False
    probe = subprocess.run(
        [
            "bwrap",
            "--unshare-all",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind-try",
            "/lib",
            "/lib",
            "--ro-bind-try",
            "/lib64",
            "/lib64",
            "--ro-bind-try",
            "/bin",
            "/bin",
            "true",
        ],
        capture_output=True,
        check=False,
    )
    return probe.returncode == 0


needs_bwrap = pytest.mark.skipif(not _bwrap_usable(), reason="bubblewrap not usable here")


@pytest.fixture(autouse=True)
def _fresh_probe_cache() -> None:
    sandbox._probe_cache.clear()


def sandbox_settings(tmp_path: Path, **overrides: object) -> Settings:
    return make_settings(tmp_path, sandbox="bwrap", **overrides)


def probe_argv(settings: Settings, code: str) -> list[str]:
    """The exact production sandbox, running `code` instead of the worker."""
    argv = bwrap_argv(settings, [])
    return [*argv[: argv.index(sys.executable)], sys.executable, "-I", "-c", code]


@needs_bwrap
async def test_eicar_through_real_sandbox(tmp_path: Path) -> None:
    outcome = await analyze_in_sandbox(fs.EICAR, "eicar.com", sandbox_settings(tmp_path), [])
    assert outcome.mode == "bwrap"
    assert [m.rule for m in outcome.result.yara] == ["CT_EICAR_Test_File"]


@needs_bwrap
async def test_complex_sample_through_real_sandbox(tmp_path: Path) -> None:
    outcome = await analyze_in_sandbox(
        fs.smuggling_html(), "Invoice.html", sandbox_settings(tmp_path), []
    )
    found = {f.id for f in outcome.result.findings}
    assert {"file.html_smuggling", "file.contains_executable"} <= found


@needs_bwrap
def test_sandbox_isolation(tmp_path: Path) -> None:
    code = (
        "import json, os, socket\n"
        "out = {'env': sorted(os.environ)}\n"
        "try:\n"
        "    socket.create_connection(('1.1.1.1', 443), timeout=2); out['net'] = 'open'\n"
        "except OSError: out['net'] = 'blocked'\n"
        f"out['env_file_visible'] = os.path.exists({str(PROJECT_ENV)!r})\n"
        f"out['home'] = any(os.path.exists(os.path.join({str(Path.home())!r}, d)) "
        "for d in ('.ssh', '.config', '.local'))\n"
        "try:\n"
        "    open('/usr/pwned', 'w'); out['usr_writable'] = True\n"
        "except OSError: out['usr_writable'] = False\n"
        "print(json.dumps(out))\n"
    )
    settings = sandbox_settings(tmp_path)
    proc = subprocess.run(
        probe_argv(settings, code), capture_output=True, check=True, timeout=30,
        env={"VT_API_KEY": "secret-should-not-leak", "PATH": "/usr/bin"},
    )  # fmt: skip
    out = json.loads(proc.stdout)
    assert out["net"] == "blocked"
    assert out["env_file_visible"] is False and out["home"] is False
    assert out["usr_writable"] is False
    assert "VT_API_KEY" not in out["env"]


@needs_bwrap
def test_worker_limits_its_own_resources(tmp_path: Path) -> None:
    code = (
        "import resource, json\n"
        "from checker.files.worker import _limit_resources\n"
        "_limit_resources()\n"
        "soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)\n"
        "try:\n"
        "    resource.setrlimit(resource.RLIMIT_AS, (resource.RLIM_INFINITY,) * 2); raised = True\n"
        "except (ValueError, OSError): raised = False\n"
        "print(json.dumps({'fsize': hard, 'can_raise': raised}))\n"
    )
    proc = subprocess.run(
        probe_argv(sandbox_settings(tmp_path), code), capture_output=True, check=True, timeout=30
    )
    out = json.loads(proc.stdout)
    assert out == {"fsize": 0, "can_raise": False}


async def test_timeout_kills_worker() -> None:
    with pytest.raises(TimeoutError):
        await _run(["sleep", "30"], b"", b"", 0.5)


async def test_output_flood_is_cut_off() -> None:
    with pytest.raises(SandboxFailedError, match="too much output"):
        await _run(["yes"], b"", b"", 20)


async def test_garbage_output_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def always(_: Settings) -> str:
        return "bwrap"

    monkeypatch.setattr(sandbox, "choose_mode", always)
    monkeypatch.setattr(
        sandbox,
        "bwrap_argv",
        lambda *_: ["sh", "-c", 'cat >/dev/null; echo \'{"ok": true, "result": {"evil": 1}}\''],
    )
    with pytest.raises(SandboxFailedError, match="invalid result"):
        await analyze_in_sandbox(b"x", "x", make_settings(tmp_path), [])


async def test_no_sandbox_available(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox.shutil, "which", lambda _: None)
    with pytest.raises(SandboxUnavailableError, match="bubblewrap"):
        await choose_mode(make_settings(tmp_path, sandbox="auto"))


async def test_docker_mode_needs_image(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, sandbox="docker", sandbox_image="checker-tool-missing:none")
    with pytest.raises(SandboxUnavailableError, match="Docker"):
        await choose_mode(settings)


def test_docker_argv_is_locked_down(tmp_path: Path) -> None:
    argv = sandbox.docker_argv(make_settings(tmp_path), [], "checker-sbx-test")
    joined = " ".join(argv)
    for flag in (
        "--network none",
        "--read-only",
        "--cap-drop ALL",
        "no-new-privileges",
        "--pids-limit",
    ):
        assert flag in joined
    assert "--env VT_API_KEY" not in joined


def test_bwrap_argv_never_binds_home_or_env(tmp_path: Path) -> None:
    argv = bwrap_argv(make_settings(tmp_path), [])
    binds = [
        argv[i + 1] for i, a in enumerate(argv) if a in ("--bind", "--ro-bind", "--ro-bind-try")
    ]
    assert "--bind" not in argv  # nothing writable from the host
    assert "--clearenv" in argv and "--unshare-all" in argv
    assert not any(b == str(Path.home()) or b.endswith(".env") for b in binds)


def test_concurrent_runs_are_independent() -> None:
    async def both() -> list[bytes]:
        return list(
            await asyncio.gather(_run(["cat"], b"o", b"ne", 5), _run(["cat"], b"t", b"wo", 5))
        )

    assert asyncio.run(both()) == [b"one", b"two"]


@needs_bwrap
async def test_rules_compile_inside_real_sandbox(tmp_path: Path) -> None:
    from checker.files.rules import RulesUpdateError, sandbox_rule_count

    good = tmp_path / "good.yar"
    good.write_text("rule a { condition: true }\nrule b { condition: false }\n")
    assert await sandbox_rule_count(good, sandbox_settings(tmp_path)) == 2
    bad = tmp_path / "bad.yar"
    bad.write_text("rule broken { condition: nope( }")
    with pytest.raises(RulesUpdateError, match="compile"):
        await sandbox_rule_count(bad, sandbox_settings(tmp_path))


@needs_bwrap
async def test_crack_mode_in_real_sandbox(tmp_path: Path) -> None:
    """The crack worker mode runs inside the real bubblewrap sandbox."""
    from checker.crack import wordlist
    from checker.crack.service import unlock_artifact
    from tests.test_crack import encrypted_7z

    data = encrypted_7z({"x.txt": b"hi"}, "infected")
    cands = wordlist.build_candidates(cap=500)
    result = await unlock_artifact(sandbox_settings(tmp_path), data, "a.7z", cands)
    assert result.cracked and result.password == "infected"
