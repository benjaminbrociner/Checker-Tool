"""Sanitize strings that came from third parties before they reach any output.

API responses are attacker-influenced (registrant names, file names, tags...).
Stripping control and format characters stops terminal escape-sequence
injection and Unicode bidi tricks (e.g. "invoice<U+202E>fdp.exe").
"""

from __future__ import annotations

import unicodedata
from collections.abc import Callable
from typing import Any

_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})
DEFAULT_MAX_LEN = 1000


def clean_text(value: str, max_len: int = DEFAULT_MAX_LEN, *, keep_newlines: bool = False) -> str:
    out: list[str] = []
    for ch in value:
        if ch == "\n" and keep_newlines:
            out.append("\n")
        elif ch in "\n\r\t":
            out.append(" ")
        elif unicodedata.category(ch) not in _DROP_CATEGORIES:
            out.append(ch)
    text = "".join(out)
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text


def deep_clean(obj: Any, transform: Callable[[str], str] | None = None) -> Any:
    """Recursively clean every string in dicts/lists; optionally transform it too."""
    if isinstance(obj, str):
        text = clean_text(obj)
        return transform(text) if transform else text
    if isinstance(obj, dict):
        return {clean_text(str(k), 200): deep_clean(v, transform) for k, v in obj.items()}
    if isinstance(obj, list | tuple):
        return [deep_clean(v, transform) for v in obj]
    return obj
