"""Offline hash-cracking workbench.

Paste hashes recovered during IR (an NTLM dump, a leaked table) and recover the
passwords with a wordlist. A hash string is not a hostile file, so this runs in
process; it is pure computation and contacts nothing.

Built-in (no add-ons): MD5, SHA-1/224/256/384/512, NTLM. Slow/salted schemes
(bcrypt, sha512crypt…) are detected and handed to John the Ripper when it's
installed; otherwise they're reported with the one-line install command.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Callable, Iterable, Sequence

from checker.crack.md4 import ntlm
from checker.crack.models import HashCrackResult, HashEntry
from checker.sanitize import clean_text

_HEX = re.compile(r"\A[0-9a-fA-F]+\Z")
_DEADLINE_EVERY = 2048


def _digest(algo: str, password: str) -> str:
    return hashlib.new(algo, password.encode("utf-8", "ignore"), usedforsecurity=False).hexdigest()


# algorithm -> (hex length, how to hash a candidate)
_BUILTIN: dict[str, tuple[int, Callable[[str], str]]] = {
    "md5": (32, lambda p: _digest("md5", p)),
    "ntlm": (32, ntlm),
    "sha1": (40, lambda p: _digest("sha1", p)),
    "sha224": (56, lambda p: _digest("sha224", p)),
    "sha256": (64, lambda p: _digest("sha256", p)),
    "sha384": (96, lambda p: _digest("sha384", p)),
    "sha512": (128, lambda p: _digest("sha512", p)),
}
_LEN_TO_ALGOS = {
    32: ["md5", "ntlm"],  # same length: both are tried
    40: ["sha1"],
    56: ["sha224"],
    64: ["sha256"],
    96: ["sha384"],
    128: ["sha512"],
}
# Prefix -> John format name, for the optional external backend.
_CRYPT = {
    "$2a$": "bcrypt", "$2b$": "bcrypt", "$2y$": "bcrypt",
    "$1$": "md5crypt", "$5$": "sha256crypt", "$6$": "sha512crypt",
    "$apr1$": "apache-md5", "$P$": "phpass", "$H$": "phpass",
}  # fmt: skip


def identify(raw: str) -> HashEntry:
    """Detect what a single hash is, and whether the built-in engine can try it."""
    value = raw.strip()
    user: str | None = None
    # NTLM dumps are often "user:rid:lm:ntlm:::": take the NTLM field, keep the account.
    if value.count(":") >= 3 and _HEX.match(value.split(":")[3] or ""):
        fields = value.split(":")
        user = clean_text(fields[0], 256) or None
        value = fields[3]
    for prefix, algo in _CRYPT.items():
        if value.startswith(prefix):
            return HashEntry(raw=raw, algorithm=algo, supported=False,
                             note="needs the John the Ripper add-on")  # fmt: skip
    if _HEX.match(value):
        algos = _LEN_TO_ALGOS.get(len(value))
        if algos:
            label = "/".join(algos) if len(algos) > 1 else algos[0]
            return HashEntry(raw=value.lower(), user=user, algorithm=label, supported=True)
    return HashEntry(raw=raw, algorithm="unknown", supported=False,
                     note="unrecognized hash format")  # fmt: skip


def crack_hashes(
    raw_hashes: Iterable[str], candidates: Sequence[str], deadline: float
) -> HashCrackResult:
    entries = [identify(h) for h in raw_hashes if h.strip()]
    result = HashCrackResult(entries=entries)
    # Group the supported hashes by the algorithm(s) their length allows. The same hash
    # can appear on several lines (accounts sharing a password): all of them get the hit.
    targets: dict[str, dict[str, list[HashEntry]]] = {}
    for entry in entries:
        if not entry.supported:
            continue
        for algo in entry.algorithm.split("/"):
            targets.setdefault(algo, {}).setdefault(entry.raw, []).append(entry)
    if not targets:
        return result
    started = time.monotonic()
    tried = 0
    for password in candidates:
        if tried % _DEADLINE_EVERY == 0 and time.monotonic() > deadline:
            result.timed_out = True
            break
        tried += 1
        for algo, wanted in targets.items():
            if not wanted:
                continue
            digest = _BUILTIN[algo][1](password)
            hits = wanted.pop(digest, None)
            if not hits:
                continue
            for hit in hits:
                if not hit.cracked:
                    hit.cracked = True
                    hit.password = password
                    hit.algorithm = algo  # resolve md5-vs-ntlm ambiguity to the real one
            # An md5/ntlm-length hash also waits in the other group: drop it there too.
            for other in targets.values():
                if other.get(digest) and all(e.cracked for e in other[digest]):
                    del other[digest]
        if all(not w for w in targets.values()):
            break
    result.tried = tried
    result.seconds = round(time.monotonic() - started, 3)
    return result
