"""Unlock a password-protected artifact by trying candidates offline.

Runs INSIDE the sandbox worker: testing a candidate means parsing the encrypted
container (ZIP/7z/Office/PDF), which is hostile-file parsing like any other.
Nothing is written to disk and nothing is sent anywhere.

Coverage with no add-ons: ZipCrypto ZIP, 7z, encrypted Office (OOXML/OLE).
Add-ons widen it: pyzipper (AES ZIP), pikepdf (PDF). See crack.addons.
"""

from __future__ import annotations

import io
import time
import zipfile
import zlib
from collections.abc import Callable, Iterator, Sequence

from checker.crack.models import ArtifactCrackResult
from checker.filetypes import sniff

MAX_PASSWORD_LEN = 128  # a returned password is capped here (protocol field is bounded)
BOMB_MIN_BYTES = 10_000_000
BOMB_RATIO = 500


def detect(data: bytes, name: str | None) -> tuple[str, bool, str | None]:
    """(kind, encrypted, note). note explains an add-on that would be needed."""
    kind = sniff(data) or ""
    if kind == "zip":
        return _zip_state(data)
    if kind == "7z":
        return "7z", _sevenzip_encrypted(data), None
    if kind in ("ole", "ooxml") or (name or "").lower().endswith(
        (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx")
    ):
        return "office", _office_encrypted(data), None
    if kind == "pdf":
        return "pdf", _pdf_encrypted(data), None if _has_pikepdf() else "install the pikepdf add-on"
    return kind or "unknown", False, None


def crack_artifact(
    data: bytes, name: str | None, candidates: Sequence[str], deadline: float
) -> ArtifactCrackResult:
    kind, encrypted, note = detect(data, name)
    result = ArtifactCrackResult(kind=kind, encrypted=encrypted, cracked=False, note=note)
    if not encrypted:
        return result
    tester = _TESTERS.get(kind)
    started = time.monotonic()
    if tester is None:
        result.note = note or f"{kind}: unlocking this type isn't supported yet"
        return result
    try:
        attempt = tester(data)
    except _Unsupported as exc:
        result.note = str(exc)
        return result
    tried = 0
    for password in candidates:
        if time.monotonic() > deadline:  # per-iteration: one attempt can be a slow KDF
            result.timed_out = True
            break
        tried += 1
        try:
            if attempt(password):
                result.cracked = True
                result.password = password[:MAX_PASSWORD_LEN]
                break
        except _Unsupported as exc:
            result.note = str(exc)
            break
    else:
        result.exhausted = not result.timed_out
    result.tried = tried
    result.seconds = round(time.monotonic() - started, 3)
    return result


class _Unsupported(Exception):
    """This artifact needs an add-on, or can't be cracked by the built-in engine."""


# --- ZIP ----------------------------------------------------------------------------
def _zip_state(data: bytes) -> tuple[str, bool, str | None]:
    try:
        infos = [i for i in zipfile.ZipFile(io.BytesIO(data)).infolist() if not i.is_dir()]
    except (zipfile.BadZipFile, OSError):
        return "zip", False, None
    encrypted = [i for i in infos if i.flag_bits & 0x1]
    if not encrypted:
        return "zip", False, None
    if any(i.compress_type == 99 for i in encrypted) and not _has_pyzipper():
        return "zip", True, "AES ZIP: install the pyzipper add-on"
    return "zip", True, None


def _zip_tester(data: bytes) -> Callable[[str], bool]:
    aes = any(i.compress_type == 99 for i in zipfile.ZipFile(io.BytesIO(data)).infolist())
    if aes:
        try:
            import pyzipper
        except ImportError as exc:
            raise _Unsupported("AES ZIP: install the pyzipper add-on") from exc
        zf = pyzipper.AESZipFile(io.BytesIO(data))
    else:
        zf = zipfile.ZipFile(io.BytesIO(data))
    info = next((i for i in zf.infolist() if not i.is_dir() and i.flag_bits & 0x1), None)
    if info is None:
        raise _Unsupported("no encrypted entry found")

    def attempt(password: str) -> bool:
        try:
            with zf.open(info, pwd=password.encode("utf-8", "ignore")) as fh:
                fh.read(16)  # wrong password raises before this returns
            return True
        except (RuntimeError, zipfile.BadZipFile, zlib.error, OSError):
            return False

    return attempt


# --- 7z -----------------------------------------------------------------------------
def _sevenzip_encrypted(data: bytes) -> bool:
    try:
        import py7zr

        with py7zr.SevenZipFile(io.BytesIO(data)) as arc:
            return bool(arc.needs_password())
    except Exception:  # header-encrypted archives raise here: they ARE encrypted
        return True


def _sevenzip_tester(data: bytes) -> Callable[[str], bool]:
    import py7zr

    try:  # header-encrypted archives hide their sizes until a password works
        with py7zr.SevenZipFile(io.BytesIO(data)) as probe:
            declared = sum(int(f.uncompressed or 0) for f in probe.list())
        if declared > BOMB_MIN_BYTES and declared > len(data) * BOMB_RATIO:
            raise _Unsupported("archive looks like a decompression bomb; not cracked")
    except _Unsupported:
        raise
    except Exception:  # noqa: S110 - can't read sizes yet; sandbox rlimits still bound it
        pass

    def attempt(password: str) -> bool:
        try:
            with py7zr.SevenZipFile(io.BytesIO(data), password=password) as arc:
                return arc.test() is not False  # True or None (no CRC) = accepted
        except Exception:
            return False

    return attempt


# --- Office -------------------------------------------------------------------------
def _office_encrypted(data: bytes) -> bool:
    try:
        import msoffcrypto

        return bool(msoffcrypto.OfficeFile(io.BytesIO(data)).is_encrypted())
    except Exception:
        return False


def _office_tester(data: bytes) -> Callable[[str], bool]:
    import msoffcrypto

    def attempt(password: str) -> bool:
        try:
            office = msoffcrypto.OfficeFile(io.BytesIO(data))
            office.load_key(password=password, verify_password=True)
            return True
        except Exception:
            return False

    return attempt


# --- PDF (optional: pikepdf) --------------------------------------------------------
def _has_pikepdf() -> bool:
    import importlib.util

    return importlib.util.find_spec("pikepdf") is not None


def _has_pyzipper() -> bool:
    import importlib.util

    return importlib.util.find_spec("pyzipper") is not None


def _pdf_encrypted(data: bytes) -> bool:
    head = data[:4096]
    return b"/Encrypt" in data[:2_000_000] if head.startswith(b"%PDF") else False


def _pdf_tester(data: bytes) -> Callable[[str], bool]:
    try:
        import pikepdf
    except ImportError as exc:
        raise _Unsupported("PDF: install the pikepdf add-on") from exc

    def attempt(password: str) -> bool:
        try:
            with pikepdf.open(io.BytesIO(data), password=password):
                return True
        except pikepdf.PasswordError:
            return False
        except Exception:
            return False

    return attempt


_TESTERS = {
    "zip": _zip_tester,
    "7z": _sevenzip_tester,
    "office": _office_tester,
    "pdf": _pdf_tester,
}


def split_candidates(blob: bytes, cap: int) -> Iterator[str]:
    seen = 0
    for line in blob.split(b"\n"):
        text = line.rstrip(b"\r").decode("utf-8", "replace")
        if text:
            yield text
            seen += 1
            if seen >= cap:
                return
