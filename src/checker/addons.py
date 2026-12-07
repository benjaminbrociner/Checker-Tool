"""Optional external tools and how to install them.

Checker-Tool works with none of these. Each one listed here is used by the
code when present and widens what offline decrypt / credential recovery can
do; it only ever works on an artifact or hash already in hand and never
contacts a target (see the passive-only rule). The HUD and `checker addons`
show the one-line install command next to each, so a user can enable one and
reopen the app.

A single registry so every surface (CLI, HUD, doctor) agrees on what's
available and how to get it.
"""

from __future__ import annotations

import importlib.util
import shutil
from dataclasses import dataclass

# pip installs target the running interpreter, not a bare "pip" that might be wrong.
_PIP = "python -m pip install"


@dataclass(frozen=True, slots=True)
class Addon:
    key: str
    name: str
    category: str  # decrypt / hashes
    unlocks: str
    install: tuple[str, ...]
    available: bool
    note: str | None = None  # an extra setup step, if any

    def as_dict(self) -> dict[str, object]:
        return {
            "key": self.key,
            "name": self.name,
            "category": self.category,
            "unlocks": self.unlocks,
            "install": list(self.install),
            "available": self.available,
            "note": self.note,
        }


def _module(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _bin(name: str) -> bool:
    return shutil.which(name) is not None


# key -> (name, category, unlocks, install lines, availability probe, note)
_DEFS: tuple[tuple[str, str, str, str, tuple[str, ...], object, str | None], ...] = (
    # --- decrypt ---
    (
        "pyzipper",
        "AES ZIP support",
        "decrypt",
        "unlock AES-encrypted ZIPs (WinZip/7-Zip AES); ZipCrypto already works",
        (f"{_PIP} pyzipper",),
        lambda: _module("pyzipper"),
        None,
    ),
    (
        "pikepdf",
        "PDF unlock",
        "decrypt",
        "recover the password of encrypted PDFs",
        (f"{_PIP} pikepdf",),
        lambda: _module("pikepdf"),
        None,
    ),
    # --- hashes ---
    (
        "john",
        "John the Ripper",
        "hashes",
        "crack slow/salted hashes the built-in engine can't (bcrypt, sha512crypt, md5crypt…)",
        ("sudo apt install john",),
        lambda: _bin("john"),
        None,
    ),
)


def addons() -> list[Addon]:
    out: list[Addon] = []
    for key, name, cat, unlocks, install, probe, note in _DEFS:
        out.append(Addon(key, name, cat, unlocks, install, bool(probe()), note))  # type: ignore[operator]
    return out


def is_available(key: str) -> bool:
    return any(a.key == key and a.available for a in addons())


def available_keys() -> set[str]:
    return {a.key for a in addons() if a.available}
