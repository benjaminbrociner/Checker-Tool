from __future__ import annotations

import pytest

from checker.defang import defang
from checker.sanitize import clean_text, deep_clean


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("https://evil.com/a.php", "hxxps://evil[.]com/a[.]php"),
        ("http://1.2.3.4:8080/", "hxxp://1[.]2[.]3[.]4:8080/"),
        ("ftp://files.evil.org", "fxp://files[.]evil[.]org"),
        ("contact bob@evil.co.uk now", "contact bob[@]evil[.]co[.]uk now"),
        ("seen on sub.evil.com and 10.0.0.1", "seen on sub[.]evil[.]com and 10[.]0[.]0[.]1"),
    ],
)
def test_defang(text: str, expected: str) -> None:
    assert defang(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "score 12.5 of 100",
        "version 1.2.3",
        "d41d8cd98f00b204e9800998ecf8427e",
        "2026-01-01T00:00:00.000Z",
        "no indicators here",
    ],
)
def test_defang_leaves_non_indicators(text: str) -> None:
    assert defang(text) == text


def test_defang_idempotent() -> None:
    once = defang("https://a.evil.com/x and me@evil.com")
    assert defang(once) == once


def test_clean_text_strips_terminal_escapes_and_bidi() -> None:
    assert clean_text("bad\x1b[31mred\x07") == "bad[31mred"
    assert clean_text("invoice\u202efdp.exe") == "invoicefdp.exe"
    assert clean_text("line1\nline2\ttab") == "line1 line2 tab"


def test_clean_text_truncates() -> None:
    out = clean_text("x" * 50, max_len=10)
    assert len(out) == 10 and out.endswith("…")


def test_deep_clean_with_transform() -> None:
    data = {"k": ["evil.com", {"n": "a\x00b"}], "num": 3}
    assert deep_clean(data, defang) == {"k": ["evil[.]com", {"n": "ab"}], "num": 3}


def test_source_tree_has_no_literal_bidi_controls() -> None:
    """'Trojan Source' guard: bidi controls in code must be written as \\u escapes."""
    import re
    from pathlib import Path

    bidi = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
    root = Path(__file__).resolve().parent.parent
    files = [*root.glob("src/**/*.py"), *root.glob("tests/**/*.py"), *root.glob("src/**/*.js")]
    offenders = [str(f) for f in files if bidi.search(f.read_text(encoding="utf-8"))]
    assert not offenders


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("пример.рф", "пример[.]рф"),  # IDN
        ("evil。com", "evil[.]com"),  # ideographic full stop
        ("xn--80ak6aa92e.com", "xn--80ak6aa92e[.]com"),
    ],
)
def test_defang_unicode_domains(text: str, expected: str) -> None:
    assert defang(text) == expected
    assert defang(defang(text)) == defang(text)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("invoice.pdf.exe", "invoice.pdf.exe"),
        ("Payment.zip > docs/readme.txt", "Payment.zip > docs/readme.txt"),
        ("paypal.com", "paypal[.]com"),
        ("https://evil.example/a.exe", "hxxps://evil[.]example/a.exe"),
        ("for bob@evil.net.txt", "for bob[@]evil[.]net[.]txt"),  # after @: an address, defanged
    ],
)
def test_defang_filename(name: str, expected: str) -> None:
    from checker.defang import defang_filename

    assert defang_filename(name) == expected
