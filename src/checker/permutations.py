"""Domain typosquat / permutation generator (a dnstwist-style look-alike finder).

Given a domain you want to protect, generate the look-alikes an attacker would
plausibly register — typos, character swaps, homoglyphs, bit flips, extra words
('login-', '-secure'), hyphenations, sub-domain splits and TLD swaps — so you can
hunt for them. Pure generation: nothing is looked up or contacted here. The caller
can then check which permutations actually exist, passively, through the pipeline.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from checker.detect import psl

MAX_PERMUTATIONS = 2000

# QWERTY neighbours for realistic typos.
_KEYBOARD: dict[str, str] = {
    "q": "was", "w": "qeasd", "e": "wrsdf", "r": "etdfg", "t": "ryfgh", "y": "tughj",
    "u": "yihjk", "i": "uojkl", "o": "ipkl", "p": "ol", "a": "qwsz", "s": "qweadzx",
    "d": "wersfcx", "f": "ertdgvc", "g": "rtyfhbv", "h": "tyugjnb", "j": "yuihknm",
    "k": "uiojlm", "l": "iopk", "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb",
    "b": "vghn", "n": "bhjm", "m": "njk",
}  # fmt: skip
# ASCII homoglyph confusions (and a few common Unicode ones).
_HOMOGLYPHS: dict[str, tuple[str, ...]] = {
    "a": ("4", "@"), "b": ("d", "lb", "ib"), "c": ("e",), "d": ("b", "cl", "dl"),
    "e": ("c", "3"), "g": ("q", "9", "6"), "h": ("lh", "ih"), "i": ("1", "l", "!"),
    "l": ("1", "i", "I"), "m": ("rn", "nn"), "n": ("m", "r"), "o": ("0", "q"),
    "q": ("g", "9"), "s": ("5", "$"), "u": ("v", "µ"), "v": ("u", "w"),
    "w": ("vv", "uu"), "z": ("2",),
}  # fmt: skip
_VOWELS = "aeiou"
# Words commonly prepended/appended in phishing domains.
_AFFIXES = (
    "login",
    "secure",
    "account",
    "verify",
    "support",
    "update",
    "signin",
    "auth",
    "my",
    "portal",
    "mail",
    "web",
    "online",
    "service",
    "help",
    "security",
)
# TLDs attackers often swap to.
_TLDS = (
    "com",
    "net",
    "org",
    "info",
    "biz",
    "co",
    "io",
    "app",
    "dev",
    "xyz",
    "top",
    "online",
    "site",
    "live",
    "shop",
    "club",
    "icu",
    "vip",
    "cc",
    "pw",
    "me",
    "cn",
    "ru",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "support",
    "email",
    "security",
)


@dataclass(frozen=True, slots=True)
class Permutation:
    domain: str
    fuzzer: str  # omission / repetition / transposition / replacement / ...


def _is_valid(label: str) -> bool:
    return 1 <= len(label) <= 63 and label.strip("-") == label and ".." not in label


def _bitsquat(label: str) -> Iterator[str]:
    for i, ch in enumerate(label):
        for bit in (1, 2, 4, 8, 16, 32, 64, 128):
            flipped = chr(ord(ch) ^ bit)
            if flipped.isalnum() and flipped in "abcdefghijklmnopqrstuvwxyz0123456789-":
                yield label[:i] + flipped + label[i + 1 :]


def _sld_fuzzers(sld: str) -> Iterator[tuple[str, str]]:
    """(fuzzer, new_sld) variations of the second-level label."""
    n = len(sld)
    # omission
    for i in range(n):
        yield "omission", sld[:i] + sld[i + 1 :]
    # repetition
    for i in range(n):
        yield "repetition", sld[:i] + sld[i] + sld[i:]
    # transposition
    for i in range(n - 1):
        yield "transposition", sld[:i] + sld[i + 1] + sld[i] + sld[i + 2 :]
    # replacement + insertion (keyboard neighbours)
    for i, ch in enumerate(sld):
        for nb in _KEYBOARD.get(ch, ""):
            yield "replacement", sld[:i] + nb + sld[i + 1 :]
            yield "insertion", sld[:i] + nb + sld[i:]
    # homoglyph
    for i, ch in enumerate(sld):
        for glyph in _HOMOGLYPHS.get(ch, ()):
            yield "homoglyph", sld[:i] + glyph + sld[i + 1 :]
    # vowel swap
    for i, ch in enumerate(sld):
        if ch in _VOWELS:
            for v in _VOWELS:
                if v != ch:
                    yield "vowel-swap", sld[:i] + v + sld[i + 1 :]
    # bitsquatting
    for squat in _bitsquat(sld):
        yield "bitsquat", squat
    # hyphenation
    for i in range(1, n):
        yield "hyphenation", sld[:i] + "-" + sld[i:]
    # addition (trailing char)
    for ch in "abcdefghijklmnopqrstuvwxyz0123456789":
        yield "addition", sld + ch


def generate(domain: str, *, cap: int = MAX_PERMUTATIONS) -> list[Permutation]:
    """Look-alike domains of `domain`, de-duplicated, excluding the original."""
    parts = psl()(domain.strip().lower())
    sld, suffix = parts.domain, parts.suffix
    if not sld or not suffix:
        return []
    original = f"{sld}.{suffix}"
    seen: set[str] = {original}
    out: list[Permutation] = []

    def add(fuzzer: str, candidate: str) -> bool:
        candidate = candidate.lower()
        if candidate in seen:
            return False
        seen.add(candidate)
        out.append(Permutation(candidate, fuzzer))
        return len(out) >= cap

    for fuzzer, new_sld in _sld_fuzzers(sld):
        if _is_valid(new_sld) and add(fuzzer, f"{new_sld}.{suffix}"):
            return out
    # affix words
    for affix in _AFFIXES:
        if add("affix", f"{affix}-{sld}.{suffix}") or add("affix", f"{sld}-{affix}.{suffix}"):
            return out
    # sub-domain split (paypal.com -> pay.pal.com)
    for i in range(1, len(sld)):
        if (
            _is_valid(sld[:i])
            and _is_valid(sld[i:])
            and add("subdomain", f"{sld[:i]}.{sld[i:]}.{suffix}")
        ):
            return out
    # TLD swap
    base_tld = suffix.split(".")[-1]
    for tld in _TLDS:
        if tld != base_tld and add("tld-swap", f"{sld}.{tld}"):
            return out
    return out
