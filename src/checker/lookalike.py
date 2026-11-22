"""Lookalike / typosquat detection against a list of protected domains.

Pure and offline. Catches the common phishing tricks:
  homoglyph       paypa1.com, pаypal.com (Cyrillic а), rnicrosoft.com
  typosquat       gooogle.com, amazn.com, paypall.com   (1-2 edits)
  brand_in_subdomain  paypal.com.account-verify.net, login-microsoft.evil.net
  brand_in_domain     paypal-secure-login.com
  tld_swap        paypal.co (same name, different suffix; often the brand's own)
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache

from checker.detect import psl

# Ranked strongest first; only the best match per host is reported.
KINDS = ("homoglyph", "typosquat", "brand_in_subdomain", "brand_in_domain", "tld_swap")

# Characters that render (nearly) like an ASCII letter. Applied after
# lower-casing and stripping accents. i/l/1/| all collapse to "l".
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "l", "ј": "j", "ԁ": "d", "һ": "h", "ӏ": "l", "ѕ": "s", "ԛ": "q", "ԝ": "w",
    "к": "k", "м": "m", "н": "h", "т": "t", "ь": "b", "ɡ": "g",
    # Greek
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "ι": "l", "κ": "k", "χ": "x", "υ": "u",
    "τ": "t", "ε": "e", "β": "b",
    # Latin lookalikes and digits
    "ı": "l", "i": "l", "1": "l", "|": "l", "0": "o", "3": "e", "4": "a", "5": "s",
    "7": "t", "8": "b", "9": "g", "$": "s", "@": "a",
}  # fmt: skip
_MULTI = (("rn", "m"), ("vv", "w"))


@dataclass(frozen=True, slots=True)
class Brand:
    domain: str  # e.g. "paypal.com"
    label: str  # e.g. "paypal"


@dataclass(frozen=True, slots=True)
class LookalikeMatch:
    kind: str
    brand: str
    detail: str


def unicode_label(label: str) -> str:
    if label.startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except UnicodeError:
            return label
    return label


def skeleton(text: str) -> str:
    """Collapse visually confusable characters so lookalikes compare equal."""
    decomposed = unicodedata.normalize("NFKD", text.lower())
    stripped = "".join(ch for ch in decomposed if not unicodedata.combining(ch))
    out = "".join(_CONFUSABLES.get(ch, ch) for ch in stripped)
    for seq, repl in _MULTI:
        out = out.replace(seq, repl)
    return out


def edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Optimal-string-alignment distance (insert/delete/substitute/transpose), capped."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


@lru_cache(maxsize=16)
def parse_brands(domains: tuple[str, ...]) -> tuple[Brand, ...]:
    out: dict[str, Brand] = {}
    for raw in domains:
        name = raw.strip().lower().rstrip(".")
        parts = psl()(name)
        if parts.domain and parts.suffix:
            reg = parts.top_domain_under_public_suffix
            out[reg] = Brand(reg, parts.domain)
    return tuple(out.values())


def _registered(host: str) -> tuple[str, str] | None:
    parts = psl()(host)
    if not parts.domain or not parts.suffix:
        return None
    return parts.top_domain_under_public_suffix, parts.domain


def _contains_brand(label: str, brand: str, min_embed: int) -> bool:
    if label == brand:
        return False
    tokens = label.split("-")
    if brand in tokens or skeleton(brand) in (skeleton(t) for t in tokens):
        return True
    return len(brand) >= min_embed and (brand in label or skeleton(brand) in skeleton(label))


def _typo_limit(brand_label: str) -> int:
    if len(brand_label) >= 10:
        return 2
    if len(brand_label) >= 6:
        return 1
    return 0  # "apple" vs "apply": short brands collide with real words


def _match_subdomain(host: str, reg: str, brand: Brand, min_embed: int) -> LookalikeMatch | None:
    sub = host[: -len(reg) - 1] if host != reg and host.endswith("." + reg) else ""
    if not sub:
        return None
    b_sk = skeleton(brand.label)
    if brand.domain in sub or any(
        label == brand.label
        or skeleton(label) == b_sk
        or _contains_brand(label, brand.label, min_embed)
        for label in sub.split(".")
    ):
        return LookalikeMatch(
            "brand_in_subdomain",
            brand.domain,
            f"'{brand.label}' used in the subdomain of an unrelated domain ({reg})",
        )
    return None


def _match_brand(
    host: str, reg: str, reg_label: str, brand: Brand, min_embed: int
) -> LookalikeMatch | None:
    uni = unicode_label(reg_label)
    sk = skeleton(uni)
    b_sk = skeleton(brand.label)
    if reg_label == brand.label:
        suffix = reg[len(reg_label) + 1 :]
        return LookalikeMatch(
            "tld_swap",
            brand.domain,
            f"same name as {brand.domain} under a different suffix (.{suffix}); may be the "
            "brand's own site, verify",
        )
    disguised = [t for t in uni.split("-") if t != brand.label and skeleton(t) == b_sk]
    if sk == b_sk or disguised:
        shown = f" (displays as '{uni}')" if uni != reg_label else ""
        part = f" ('{disguised[0]}')" if disguised and sk != b_sk else ""
        return LookalikeMatch(
            "homoglyph",
            brand.domain,
            f"{reg}{shown} imitates {brand.domain} with lookalike characters{part}",
        )
    limit = _typo_limit(brand.label)
    if limit and edit_distance(uni, brand.label, limit) <= limit:
        return LookalikeMatch(
            "typosquat", brand.domain, f"{reg} is a misspelling of {brand.domain}"
        )
    sub_match = _match_subdomain(host, reg, brand, min_embed)
    if sub_match is not None:
        return sub_match
    if _contains_brand(uni, brand.label, min_embed):
        return LookalikeMatch(
            "brand_in_domain", brand.domain, f"{reg} embeds the brand name '{brand.label}'"
        )
    return None


def find_lookalike(
    host: str,
    protected: Iterable[str],
    known_legitimate: Iterable[str] = (),
    min_embed_length: int = 6,
) -> LookalikeMatch | None:
    """Best lookalike match for `host`, or None (also None for the brands themselves)."""
    host = host.lower().rstrip(".")
    found = _registered(host)
    if found is None:
        return None
    reg, reg_label = found
    brands = parse_brands(tuple(sorted(set(protected))))
    if reg in {b.domain for b in brands}:
        return None  # the brand itself (any subdomain of it)
    # Known-legitimate domains (amazonaws.com, github.io...) aren't lookalikes
    # themselves, but their subdomains are user-controlled: "paypal-login.github.io".
    shared = reg in {d.lower() for d in known_legitimate}

    best: LookalikeMatch | None = None
    for brand in brands:
        if shared:
            match = _match_subdomain(host, reg, brand, min_embed_length)
        else:
            match = _match_brand(host, reg, reg_label, brand, min_embed_length)
        if match and (best is None or KINDS.index(match.kind) < KINDS.index(best.kind)):
            best = match
    return best
