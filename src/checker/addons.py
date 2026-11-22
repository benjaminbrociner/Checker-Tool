"""Optional external tools and how to install them.

Checker-Tool works with none of these. Each one widens coverage, and is always
offline — it runs on a file, hash, capture or image already in hand, and never
contacts a target (see the passive-only rule). The HUD and `checker addons` show
the one-line install command next to each, so a user can enable one and reopen
the app.

A single registry so every surface (CLI, HUD, file worker) agrees on what's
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
    category: str  # decrypt / hashes / file-analysis / enrichment / email / network / memory
    unlocks: str
    install: tuple[str, ...]
    available: bool
    note: str | None = None  # extra step, e.g. "then run: freshclam"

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
        "crack slow/salted hashes (bcrypt, sha512crypt…), PDF/RAR, extract doc hashes",
        ("sudo apt install john",),
        lambda: _bin("john"),
        None,
    ),
    (
        "hashcat",
        "hashcat",
        "hashes",
        "GPU-accelerated hash cracking, as a faster alternative to John",
        ("sudo apt install hashcat",),
        lambda: _bin("hashcat"),
        None,
    ),
    # --- file analysis (run inside the sandbox on a file in hand) ---
    (
        "capa",
        "capa",
        "file-analysis",
        "name a program's capabilities and map them to MITRE ATT&CK, from static analysis",
        (f"{_PIP} flare-capa",),
        lambda: _module("capa"),
        None,
    ),
    (
        "floss",
        "FLOSS",
        "file-analysis",
        "extract obfuscated / stack / decoded strings that plain strings misses",
        (f"{_PIP} flare-floss",),
        lambda: _module("floss"),
        None,
    ),
    (
        "clamav",
        "ClamAV",
        "file-analysis",
        "a local signature AV second opinion on the file",
        ("sudo apt install clamav",),
        lambda: _bin("clamscan"),
        "then run: freshclam",
    ),
    (
        "exiftool",
        "ExifTool",
        "file-analysis",
        "document/image metadata: author, creation tool, GPS (attribution)",
        ("sudo apt install libimage-exiftool-perl",),
        lambda: _bin("exiftool"),
        None,
    ),
    # --- enrichment ---
    (
        "geoip",
        "MaxMind GeoLite2",
        "enrichment",
        "offline geo + ASN/hosting for IPs, from a local database you supply",
        (f"{_PIP} geoip2",),
        lambda: _module("geoip2"),
        "set CHECKER_GEOIP_DB to a GeoLite2 .mmdb (free MaxMind account)",
    ),
    # --- email ---
    (
        "spamassassin",
        "SpamAssassin",
        "email",
        "offline spam/phish score for a .eml (local-only rules, no network tests)",
        ("sudo apt install spamassassin",),
        lambda: _bin("spamassassin"),
        None,
    ),
    # --- network (PCAP triage, offline on a capture already taken) ---
    (
        "tshark",
        "tshark / Wireshark",
        "network",
        "triage a PCAP: connections, DNS, HTTP, TLS (offline on a saved capture)",
        ("sudo apt install tshark",),
        lambda: _bin("tshark"),
        None,
    ),
    (
        "zeek",
        "Zeek",
        "network",
        "rich PCAP logs (conn, dns, http, files) from a saved capture",
        ("sudo apt install zeek",),
        lambda: _bin("zeek"),
        None,
    ),
    # --- memory forensics ---
    (
        "volatility3",
        "Volatility 3",
        "memory",
        "triage a memory image: process list, injected code, network artifacts",
        (f"{_PIP} volatility3",),
        lambda: _module("volatility3"),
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
