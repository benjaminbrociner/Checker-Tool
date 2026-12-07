"""Phase 4A: offline decrypt & credential recovery."""

from __future__ import annotations

import hashlib
import io
import shutil
import subprocess
import time
import zipfile
from pathlib import Path

import pytest

from checker.config import Settings
from checker.crack import wordlist
from checker.crack.artifacts import detect, split_candidates
from checker.crack.hashes import crack_hashes, identify
from checker.crack.md4 import ntlm
from checker.crack.service import crack_hashes_sync, unlock_artifact
from checker.files.protocol import WorkerResponse
from checker.files.worker import handle

from .conftest import make_settings


async def worker_runner(request, data, settings, trailer):  # type: ignore[no-untyped-def]
    """Run the crack worker in-process (the real sandbox is covered in test_sandbox)."""
    return WorkerResponse.model_validate(handle(request, data, trailer)), "test"


def encrypted_zip(tmp: Path, members: dict[str, bytes], password: str) -> bytes | None:
    if shutil.which("zip") is None:
        return None
    src = tmp / "z"
    src.mkdir(exist_ok=True)
    for name, data in members.items():
        (src / name).write_bytes(data)
    out = tmp / "enc.zip"
    subprocess.run(["zip", "-q", "-P", password, str(out), *members], cwd=src, check=True)
    return out.read_bytes()


def encrypted_7z(members: dict[str, bytes], password: str) -> bytes:
    import py7zr

    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, "w", password=password, header_encryption=True) as arc:
        for name, data in members.items():
            arc.writestr(data, name)
    return buf.getvalue()


def minimal_docx() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/'
            '2006/content-types"><Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/vnd.'
            'openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>',
        )
        z.writestr(
            "_rels/.rels",
            '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/'
            'package/2006/relationships"><Relationship Id="R1" Type="http://schemas.'
            'openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
            'Target="word/document.xml"/></Relationships>',
        )
        z.writestr(
            "word/document.xml",
            '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/'
            'wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>hi</w:t></w:r></w:p>'
            "</w:body></w:document>",
        )
    return buf.getvalue()


def encrypted_docx(password: str) -> bytes:
    import msoffcrypto.format.ooxml as ox

    out = io.BytesIO()
    ox.OOXMLFile(io.BytesIO(minimal_docx())).encrypt(password, out)
    return out.getvalue()


# --- wordlist ------------------------------------------------------------------------
def test_candidate_order_and_context() -> None:
    cands = wordlist.build_candidates(
        explicit=["first"], email_passwords=["Inv-2026"], context=["Acme Corp"], cap=2000
    )
    assert cands[0] == "first"  # explicit wins
    assert "Inv-2026" in cands[:5]
    assert "Acme2026" in cands  # context + year mutation
    assert "infected" in cands  # bundled common list included
    assert len(cands) == len(set(cands))  # deduped


def test_wordlist_file_is_bounded(tmp_path: Path) -> None:
    wl = tmp_path / "w.txt"
    wl.write_text("\n".join(f"pw{i}" for i in range(100)))
    cands = wordlist.build_candidates(include_common=False, wordlist=wl, cap=10)
    assert len(cands) == 10 and cands[0] == "pw0"


# --- hashes --------------------------------------------------------------------------
def test_identify() -> None:
    assert identify(hashlib.md5(b"x", usedforsecurity=False).hexdigest()).algorithm == "md5/ntlm"
    assert identify(hashlib.sha256(b"x").hexdigest()).algorithm == "sha256"
    assert identify("$2b$12$" + "a" * 22).algorithm == "bcrypt"
    assert not identify("$2b$12$" + "a" * 22).supported
    assert identify("user:1001:aad3b:" + ntlm("pw") + ":::").algorithm == "md5/ntlm"
    assert identify("nonsense").algorithm == "unknown"


def test_crack_hashes_builtin() -> None:
    targets = [
        hashlib.md5(b"letmein", usedforsecurity=False).hexdigest(),
        hashlib.sha256(b"hunter2").hexdigest(),
        ntlm("password"),
        "deadbeef" * 8,  # sha256-length but no match
    ]
    result = crack_hashes(targets, ["letmein", "hunter2", "password"], time.monotonic() + 10)
    by_raw = {e.raw: e for e in result.entries}
    assert by_raw[targets[0]].password == "letmein" and by_raw[targets[0]].algorithm == "md5"
    assert by_raw[targets[2]].password == "password" and by_raw[targets[2]].algorithm == "ntlm"
    assert not by_raw["deadbeef" * 8].cracked


def test_crack_hashes_timeout_is_reported() -> None:
    result = crack_hashes(
        [hashlib.md5(b"zzz", usedforsecurity=False).hexdigest()], ["a", "b"], time.monotonic() - 1
    )
    assert result.timed_out and not result.entries[0].cracked


# --- artifacts (through the worker, like production) ---------------------------------
async def test_unlock_zip(tmp_path: Path) -> None:
    data = encrypted_zip(tmp_path, {"run.bat": b"@echo x"}, "letmein")
    if data is None:
        pytest.skip("zip CLI not available")
    cands = wordlist.build_candidates(cap=500)
    result = await unlock_artifact(
        make_settings(tmp_path), data, "a.zip", cands, runner=worker_runner
    )
    assert result.kind == "zip" and result.encrypted and result.cracked
    assert result.password == "letmein"


async def test_unlock_7z_with_context(tmp_path: Path) -> None:
    data = encrypted_7z({"x.txt": b"hi"}, "Globex2026")
    cands = wordlist.build_candidates(context=["Globex"], cap=3000)
    result = await unlock_artifact(
        make_settings(tmp_path), data, "a.7z", cands, runner=worker_runner
    )
    assert result.cracked and result.password == "Globex2026"


async def test_unlock_office(tmp_path: Path) -> None:
    data = encrypted_docx("Secret123")
    assert detect(data, "doc.docx")[:2] == ("office", True)
    cands = wordlist.build_candidates(context=["Secret"], cap=2000)
    result = await unlock_artifact(
        make_settings(tmp_path), data, "doc.docx", cands, runner=worker_runner
    )
    assert result.cracked and result.password == "Secret123"


async def test_unlock_reports_wrong_password_exhausted(tmp_path: Path) -> None:
    data = encrypted_7z({"x.txt": b"hi"}, "unguessable-" + "z" * 20)
    result = await unlock_artifact(
        make_settings(tmp_path), data, "a.7z", ["nope", "wrong"], runner=worker_runner
    )
    assert result.encrypted and not result.cracked and result.exhausted


async def test_unlock_skips_unencrypted(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", b"hello")
    result = await unlock_artifact(
        make_settings(tmp_path), buf.getvalue(), "a.zip", ["x"], runner=worker_runner
    )
    assert not result.encrypted and not result.cracked


def test_aes_zip_without_pyzipper_is_noted(tmp_path: Path) -> None:
    # compress_type 99 = AES. stdlib can't write it, so patch an encrypted ZIP's
    # method field; detect() should flag the add-on, not crash.
    import importlib.util

    raw = encrypted_zip(tmp_path, {"x.txt": b"enc"}, "pw")
    if raw is None:
        pytest.skip("zip CLI not available")
    data = bytearray(raw)
    for sig, off in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):
        pos = data.find(sig)
        data[pos + off : pos + off + 2] = (99).to_bytes(2, "little")
    _, encrypted, note = detect(bytes(data), "a.zip")
    if importlib.util.find_spec("pyzipper") is None:
        assert encrypted and note and "pyzipper" in note


def test_split_candidates_is_bounded() -> None:
    blob = b"\n".join(f"pw{i}".encode() for i in range(100))
    assert list(split_candidates(blob, 5)) == ["pw0", "pw1", "pw2", "pw3", "pw4"]


# --- service / john gating ----------------------------------------------------------
def test_crack_hashes_sync_without_john(tmp_path: Path) -> None:
    result = crack_hashes_sync(
        [hashlib.md5(b"letmein", usedforsecurity=False).hexdigest(), "$2b$12$" + "a" * 22],
        ["letmein"],
        timeout=5,
    )
    assert result.entries[0].cracked
    assert not result.entries[1].cracked  # bcrypt needs john; absent here


def test_addons_lists_install_commands() -> None:
    from checker.crack.addons import addons

    john = next(a for a in addons() if a.key == "john")
    assert john.install == ("sudo apt install john",)
    assert "pyzipper" in next(a for a in addons() if a.key == "pyzipper").install[0]


def test_crack_disabled_setting() -> None:
    assert Settings(crack_enabled=False).crack_enabled is False


# --- HUD endpoints -------------------------------------------------------------------
def test_web_addons(crack_web) -> None:  # type: ignore[no-untyped-def]
    data = crack_web.get("/api/addons").json()
    keys = {a["key"] for a in data["addons"]}
    assert {"john", "pyzipper", "pikepdf"} <= keys
    john = next(a for a in data["addons"] if a["key"] == "john")
    assert john["install"] == ["sudo apt install john"]


def test_web_crack_hash(crack_web) -> None:  # type: ignore[no-untyped-def]
    md5 = hashlib.md5(b"letmein", usedforsecurity=False).hexdigest()
    body = {"hashes": f"{md5}\n{ntlm('password')}\ndeadbeef"}
    data = crack_web.post("/api/crack-hash", json=body).json()
    by = {e["raw"]: e for e in data["entries"]}
    assert by[md5]["password"] == "letmein"
    assert by[ntlm("password")]["password"] == "password"
    assert not by["deadbeef"]["supported"]


def test_web_crack_hash_requires_csrf_and_nonempty(crack_web) -> None:  # type: ignore[no-untyped-def]
    assert crack_web.post("/api/crack-hash", json={"hashes": ""}).status_code == 422
    no_hdr = crack_web.post(
        "/api/crack-hash", json={"hashes": "x"}, headers={"x-requested-with": ""}
    )
    assert no_hdr.status_code == 403


def test_web_crack_artifact_wiring(crack_web, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    seen: dict[str, object] = {}

    from checker.crack.models import ArtifactCrackResult

    async def fake_unlock(settings, data, filename, candidates, **_):  # type: ignore[no-untyped-def]
        seen["filename"] = filename
        seen["candidates"] = candidates
        return ArtifactCrackResult(kind="zip", encrypted=True, cracked=True, password="letmein")

    monkeypatch.setattr("checker.crack.service.unlock_artifact", fake_unlock)
    resp = crack_web.post(
        "/api/crack?filename=a.zip&context=Acme",
        content=b"PK\x03\x04blob",
        headers={"Content-Type": "application/octet-stream"},
    )
    assert resp.status_code == 200 and resp.json()["password"] == "letmein"
    assert "Acme2026" in seen["candidates"]  # context fed into the wordlist
    bad = crack_web.post("/api/crack", content=b"x", headers={"Content-Type": "text/plain"})
    assert bad.status_code == 415


def test_web_crack_disabled(settings, make_pipeline) -> None:  # type: ignore[no-untyped-def]
    from fastapi.testclient import TestClient

    from checker.checkers.heuristics import HeuristicsChecker
    from checker.web.app import CSRF_HEADER, CSRF_VALUE, create_app

    off = settings.model_copy(update={"crack_enabled": False})
    app = create_app(off, pipeline=make_pipeline([HeuristicsChecker], settings_override=off))
    with TestClient(app, base_url="http://127.0.0.1:8765") as tc:
        tc.headers.update({CSRF_HEADER: CSRF_VALUE})
        assert tc.post("/api/crack-hash", json={"hashes": "x"}).status_code == 403
        octet = {"Content-Type": "application/octet-stream"}
        assert tc.post("/api/crack", content=b"x", headers=octet).status_code == 403


def test_candidate_length_is_capped() -> None:
    cands = wordlist.build_candidates(explicit=["x" * 500, "ok"], include_common=False, cap=50)
    assert "ok" in cands and "x" * 500 not in cands  # over-long candidate dropped


def test_cli_crack_reports_sandbox_failure_as_error(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from typer.testing import CliRunner

    from checker import cli
    from checker.crack.models import ArtifactCrackResult

    async def fail(*_a, **_k):  # type: ignore[no-untyped-def]
        return ArtifactCrackResult(kind="error", note="no sandbox available to unlock safely")

    monkeypatch.setattr("checker.crack.service.unlock_artifact", fail)
    f = tmp_path / "a.zip"
    f.write_bytes(b"PK\x03\x04blob")
    cli.get_settings.cache_clear()
    result = CliRunner().invoke(cli.app, ["crack", str(f)])
    cli.get_settings.cache_clear()
    assert result.exit_code == 1  # NOT a clean exit 0
    assert "could not inspect" in result.stdout and "no sandbox" in result.stdout


# --- add-on registry (all optional tools) -------------------------------------------
def test_addon_registry_covers_all_tools() -> None:
    from checker.addons import addons

    by_key = {a.key: a for a in addons()}
    assert {
        "john",
        "hashcat",
        "capa",
        "floss",
        "clamav",
        "exiftool",
        "geoip",
        "spamassassin",
        "tshark",
        "zeek",
        "volatility3",
        "pyzipper",
        "pikepdf",
    } <= set(by_key)
    for a in addons():  # every add-on names a real install command
        assert a.install and all(cmd.strip() for cmd in a.install)
        assert a.category in {
            "decrypt",
            "hashes",
            "file-analysis",
            "enrichment",
            "email",
            "network",
            "memory",
        }


def test_addon_backcompat_shim() -> None:
    from checker.addons import addons as general
    from checker.crack.addons import addons as shim

    assert {a.key for a in shim()} == {a.key for a in general()}


def test_web_addons_grouped(crack_web) -> None:  # type: ignore[no-untyped-def]
    data = crack_web.get("/api/addons").json()
    cats = {a["category"] for a in data["addons"]}
    assert {"decrypt", "hashes", "file-analysis", "enrichment", "memory", "network"} <= cats
    clam = next(a for a in data["addons"] if a["key"] == "clamav")
    assert clam["note"] and "freshclam" in clam["note"]


def test_duplicate_hashes_all_cracked_and_users_kept() -> None:
    nt = ntlm("Summer2026")
    lines = [f"alice:1001:aad3b:{nt}:::", f"bob:1002:aad3b:{nt}:::", nt.upper()]
    result = crack_hashes(lines, ["nope", "Summer2026"], time.monotonic() + 5)
    assert [e.cracked for e in result.entries] == [True, True, True]
    assert {e.password for e in result.entries} == {"Summer2026"}
    assert [e.user for e in result.entries] == ["alice", "bob", None]
    assert all(e.algorithm == "ntlm" for e in result.entries)
