"""OneNote (.one): extract embedded files (FileDataStoreObject, MS-ONESTORE 2.6.13).

Attackers embed .hta/.bat/.exe files behind a fake "double-click to view" button.
Pasted pictures are stored the same way; they're listed but don't count as
embedded files. The original file names live in a separate property set that
can't be tied to a payload reliably, so they're reported as names referenced
in the notebook rather than guessed onto members.
"""

from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING

from checker.filetypes import EXECUTABLE_EXT, RISKY_EXT, extension, identify

if TYPE_CHECKING:
    from checker.files.engine import Context

# {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC}, little-endian on disk.
FILE_DATA_GUID = bytes.fromhex("e716e3bd65261145a4c48d4d0b7a9eac")
HEADER = 16 + 8 + 4 + 8  # guid, cbLength (u64), unused (u32), reserved (u64)
IMAGE_KINDS = frozenset({"png", "jpeg", "gif", "bmp", "emf", "wmf", "tiff"})
# The ".ext" end of a UTF-16LE file name (embedded-file names are stored this way);
# the name itself is then read backwards, so any script (not just ASCII) works.
_UTF16_EXT = re.compile(rb"\.\x00((?:[A-Za-z0-9]\x00){1,5})(?=\x00\x00)")
_NAME_STOP = frozenset('\\/:*?"<>|')
MAX_NAME_CHARS = 120


def _name_before(data: bytes, dot: int) -> str:
    chars: list[str] = []
    pos = dot - 2
    while pos >= 0 and len(chars) < MAX_NAME_CHARS:
        ch = chr(int.from_bytes(data[pos : pos + 2], "little"))
        if not ch.isprintable() or ch in _NAME_STOP:
            break  # start of the string, or a folder separator (keep the base name)
        chars.append(ch)
        pos -= 2
    return "".join(reversed(chars)).strip()


def referenced_names(data: bytes, limit: int = 20) -> list[str]:
    names: dict[str, None] = {}
    for match in _UTF16_EXT.finditer(data):
        base = _name_before(data, match.start())
        if not base:
            continue
        text = f"{base}.{match.group(1).decode('utf-16-le')}"
        ext, _ = extension(text)
        if ext in EXECUTABLE_EXT or ext in RISKY_EXT:
            names[text] = None
            if len(names) >= limit:
                break
    return list(names)


def analyze(
    data: bytes, name: str | None, kind: str, ctx: Context, depth: int, where: str | None
) -> None:
    files = 0
    images = 0
    start = 0
    while (pos := data.find(FILE_DATA_GUID, start)) != -1:
        start = pos + 16
        if pos + HEADER > len(data):
            break
        (length,) = struct.unpack_from("<Q", data, pos + 16)
        if length == 0 or pos + HEADER + length > len(data):
            continue
        label = f"embedded file {files + images + 1}"
        head = data[pos + HEADER : pos + HEADER + 64]
        if identify(head, None) in IMAGE_KINDS:
            images += 1  # a pasted picture (often the fake "click here" button)
            start = pos + HEADER + length
            continue
        if length > ctx.member_budget():
            files += 1
            ctx.member(None, label, where, depth + 1, size=length,
                       flags=["not_opened_too_large"])  # fmt: skip
            continue
        payload = data[pos + HEADER : pos + HEADER + length]
        start = pos + HEADER + length
        ctx.charge(len(payload))
        files += 1
        ctx.member(payload, label, where, depth + 1)
    ctx.fact("onenote_embedded_files", files, where)
    if images:
        ctx.fact("onenote_images", images, where)
    names = referenced_names(data)
    if names:
        ctx.fact("onenote_file_names", ", ".join(names), where)
    if files:
        ctx.add(
            "file.onenote_embedded_file",
            f"{files} file(s) embedded in the notebook (a common malware delivery trick)",
            strength=0.8 if names else 0.5,
            where=where,
            evidence=names,
        )
