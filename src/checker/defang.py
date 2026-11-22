"""Defang indicators in output so they can't be clicked or auto-linked by accident."""

from __future__ import annotations

import re

_HTTP_RE = re.compile(r"\bhttp(s?)://", re.IGNORECASE)
_FTP_RE = re.compile(r"\bftp://", re.IGNORECASE)
# Dots browsers accept between domain labels: ASCII, ideographic, fullwidth, halfwidth.
_DOTS = ".\u3002\uff0e\uff61"
# Domain-like tokens (last label starts with a letter, any script: IDNs too) and
# dotted IPv4. Versions like "1.2.3" and decimals like "12.5" are not matched.
# A token may follow "[" or "." ("[www.evil.com]", ".evil.com"); idempotency comes
# from "[.]" never being part of a token, not from refusing those starts.
_TOKEN_RE = re.compile(
    r"(?<![\w-])"
    rf"((?:[\w-]+[{_DOTS}])+[^\W\d_][\w-]{{1,62}}|(?:\d{{1,3}}\.){{3}}\d{{1,3}})"
    r"(?![\w-])"
)
_DOT_RE = re.compile(f"[{_DOTS}]")
_AT_RE = re.compile(r"(?<=[\w.+-])@(?=[\w-])")


def defang(text: str) -> str:
    """Return `text` with URLs, domains, IPv4 addresses and emails defanged.

    Idempotent: defanging already-defanged text changes nothing.
    """
    out = _HTTP_RE.sub(lambda m: f"hxxp{m.group(1)}://", text)
    out = _FTP_RE.sub("fxp://", out)
    out = _TOKEN_RE.sub(lambda m: _DOT_RE.sub("[.]", m.group(1)), out)
    return _AT_RE.sub("[@]", out)


def defang_filename(name: str) -> str:
    """Defang a file name / archive path without mangling ordinary names.

    "invoice.pdf.exe" stays readable (it ends in a file extension), while
    "paypal.com", "login@evil.net" or "http://..." inside a name are defanged.
    """

    def token(match: re.Match[str]) -> str:
        value = match.group(1)
        if _readable_name(value, match.string[: match.start()]):
            return value
        return _DOT_RE.sub("[.]", value)

    out = _HTTP_RE.sub(lambda m: f"hxxp{m.group(1)}://", name)
    out = _FTP_RE.sub("fxp://", out)
    out = _TOKEN_RE.sub(token, out)
    return _AT_RE.sub("[@]", out)


def _readable_name(token: str, before: str) -> bool:
    """Is this dotted token an ordinary file name rather than a domain?"""
    from checker.detect import psl
    from checker.filetypes import KNOWN_FILE_EXT

    if before.endswith(("://", "@")) or any(d in token for d in _DOTS[1:]):
        return False  # a URL host / address, or browser-only dots: always a domain
    labels = token.split(".")
    last = labels[-1].lower()
    if last not in KNOWN_FILE_EXT:
        return False
    # "report.zip" / "invoice.pdf.exe" stay readable; "www.evil.zip" (an extension
    # that is also a real TLD, with more labels in front) is a domain.
    return len(labels) == 2 or not psl()(f"x.{last}").suffix
