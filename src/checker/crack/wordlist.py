"""Password candidates for offline cracking.

Order matters (cheapest, likeliest first): explicit passwords the user supplied,
passwords quoted in the phishing email, context-derived guesses (company, sender,
subject, file name — with common mutations), then the bundled common-password
list, then an optional user wordlist file streamed from disk.

Everything is generated locally; nothing is sent anywhere.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from datetime import date
from importlib import resources
from pathlib import Path

MAX_CANDIDATES = 200_000
MAX_WORDLIST_BYTES = 64 * 1024 * 1024
MAX_CONTEXT_WORDS = 40
MAX_PASSWORD_LEN = 128  # candidates longer than this are skipped (keeps results bounded)
_SUFFIXES = ("", "1", "12", "123", "1234", "!", "123!", "@", "#", "01", "2024", "2025", "2026")
_LEET = str.maketrans({"a": "@", "s": "$", "o": "0", "i": "1", "e": "3"})


def bundled_common() -> list[str]:
    text = resources.files("checker.data.wordlists").joinpath("common.txt").read_text("utf-8")
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.startswith("#")]


def _years() -> list[str]:
    this = date.today().year
    return [str(y) for y in range(this - 3, this + 1)]


def context_candidates(words: Iterable[str]) -> list[str]:
    """Guesses built from investigation context (company, sender, subject, file name)."""
    seeds: list[str] = []
    for word in words:
        for token in str(word).replace("_", " ").replace("-", " ").replace(".", " ").split():
            token = token.strip()
            if 2 <= len(token) <= 32 and token.isprintable():
                seeds.append(token)
            if len(seeds) >= MAX_CONTEXT_WORDS:
                break
    out: list[str] = []
    years = _years()
    for seed in dict.fromkeys(seeds):
        bases = {seed, seed.lower(), seed.capitalize(), seed.upper(), seed.translate(_LEET)}
        for base in bases:
            for suffix in (*_SUFFIXES, *years):
                out.append(base + suffix)
    return out


def _dedup_cap(items: Iterable[str], seen: set[str], out: list[str], cap: int) -> bool:
    """Append new, non-empty items. Returns True when the cap is reached."""
    for item in items:
        if not item or len(item) > MAX_PASSWORD_LEN or item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) >= cap:
            return True
    return False


def _file_lines(path: Path) -> Iterator[str]:
    read = 0
    with path.open("rb") as fh:
        for raw in fh:
            read += len(raw)
            if read > MAX_WORDLIST_BYTES:
                return
            line = raw.rstrip(b"\r\n")
            if line:
                yield line.decode("utf-8", "replace")


def build_candidates(
    *,
    explicit: Iterable[str] = (),
    email_passwords: Iterable[str] = (),
    context: Iterable[str] = (),
    wordlist: Path | None = None,
    include_common: bool = True,
    cap: int = MAX_CANDIDATES,
) -> list[str]:
    cap = max(1, min(cap, MAX_CANDIDATES))
    seen: set[str] = set()
    out: list[str] = []
    groups: list[Iterable[str]] = [explicit, email_passwords, context_candidates(context)]
    if include_common:
        groups.append(bundled_common())
    if wordlist is not None and wordlist.is_file():
        groups.append(_file_lines(wordlist))
    for group in groups:
        if _dedup_cap(group, seen, out, cap):
            break
    return out
