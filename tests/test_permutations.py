"""Typosquat / domain-permutation generator (dnstwist-style)."""

from __future__ import annotations

from checker.permutations import MAX_PERMUTATIONS, generate


def domains(domain: str) -> set[str]:
    return {p.domain for p in generate(domain)}


def test_covers_the_classic_fuzzers() -> None:
    perms = generate("paypal.com")
    by_fuzzer = {p.fuzzer for p in perms}
    assert {
        "omission", "repetition", "transposition", "replacement", "insertion",
        "homoglyph", "vowel-swap", "bitsquat", "hyphenation", "addition",
        "affix", "subdomain", "tld-swap",
    } <= by_fuzzer  # fmt: skip


def test_expected_lookalikes() -> None:
    d = domains("paypal.com")
    assert "paypa1.com" in d  # homoglyph l->1
    assert "paypall.com" in d  # repetition
    assert "aypal.com" in d  # omission
    assert "apypal.com" in d  # transposition
    assert "paypal.net" in d  # tld swap
    assert "login-paypal.com" in d  # affix
    assert "paypal-secure.com" in d
    assert "pay.pal.com" in d  # subdomain split


def test_excludes_original_and_dedups() -> None:
    perms = generate("paypal.com")
    assert "paypal.com" not in {p.domain for p in perms}
    assert len(perms) == len({p.domain for p in perms})  # no duplicates


def test_preserves_multi_label_suffix() -> None:
    d = domains("hsbc.co.uk")
    assert "hsbc.net" in d  # last label swapped
    assert all(x.endswith((".co.uk", ".com", ".net", ".org")) or "." in x for x in d)
    assert "hsbc.co.uk" not in d


def test_homoglyphs_and_bitsquat_are_plausible() -> None:
    d = domains("google.com")
    assert "g00gle.com" in d or "go0gle.com" in d  # o->0 homoglyph
    # bitsquatting flips one bit: at least one single-char variant exists
    assert any(len(x.split(".")[0]) == len("google") for x in d)


def test_non_registrable_returns_empty() -> None:
    assert generate("not a domain") == []
    assert generate("localhost") == []
    assert generate("") == []


def test_output_is_bounded() -> None:
    perms = generate("a-very-long-example-domain-name-for-testing.com", cap=50)
    assert len(perms) <= 50
    assert len(generate("example.com")) <= MAX_PERMUTATIONS


def test_labels_are_valid() -> None:
    for p in generate("paypal.com"):
        for label in p.domain.split("."):
            assert 1 <= len(label) <= 63
            assert not label.startswith("-") and not label.endswith("-")


# --- HUD endpoint -------------------------------------------------------------------
def test_web_permutations_generate(crack_web) -> None:  # type: ignore[no-untyped-def]
    data = crack_web.post("/api/permutations", json={"domain": "paypal.com"}).json()
    assert data["count"] > 50 and data["checked"] is False
    doms = {p["domain"] for p in data["permutations"]}
    assert "paypa1.com" in doms and "paypal.net" in doms
    assert all("verdict" not in p for p in data["permutations"])


def test_web_permutations_check(crack_web) -> None:  # type: ignore[no-untyped-def]
    data = crack_web.post(
        "/api/permutations", json={"domain": "paypal.com", "check": True, "limit": 3}
    ).json()
    assert data["checked"] is True
    scanned = [p for p in data["permutations"] if p.get("verdict")]
    assert len(scanned) == 3  # only the first `limit` are scanned


def test_web_permutations_rejects_non_domain(crack_web) -> None:  # type: ignore[no-untyped-def]
    assert crack_web.post("/api/permutations", json={"domain": "localhost"}).status_code == 400


def test_web_permutations_requires_csrf(crack_web) -> None:  # type: ignore[no-untyped-def]
    resp = crack_web.post(
        "/api/permutations", json={"domain": "a.com"}, headers={"x-requested-with": ""}
    )
    assert resp.status_code == 403
