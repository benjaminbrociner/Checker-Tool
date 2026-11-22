"""PDF: risky keywords (pdfid-style), including inside encoded object streams.

Names are de-obfuscated (/J#61vaScript == /JavaScript); streams are decoded
(Flate, ASCIIHex, ASCII85, chained) within a budget, streams that look risky
first, because malicious PDFs hide JavaScript and actions in object streams.
Everything is linear-time: no regex runs once per occurrence over the file.

Benign look-alikes are recognized: Acrobat's form-formatting helpers
(AFNumber_Format...) and field-level /AA on form widgets are normal; only
/OpenAction and document/page /AA run on open. ZUGFeRD/Factur-X e-invoices
legitimately embed an XML file.
"""

from __future__ import annotations

import base64
import binascii
import bisect
import re
import zlib
from collections import Counter
from typing import TYPE_CHECKING

from checker.files.iocs import urls_in

if TYPE_CHECKING:
    from checker.files.engine import Context

MAX_STREAMS = 20_000
MAX_DECODED = 60_000_000
MAX_STREAM_DECODED = 20_000_000
MAX_OCCURRENCES = 1000
_NAME_RE = re.compile(rb"/([A-Za-z0-9#_.+-]{1,64})")
_HEX_ESCAPE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
_STREAM_RE = re.compile(rb"stream\r?\n")
_ENDSTREAM_RE = re.compile(rb"endstream")
_OBJ_RE = re.compile(rb"\d+\s+\d+\s+obj\b")
_PAGE_RE = re.compile(rb"/Type\s*/Page(?![s\w])")
_ON_OPEN_TYPE = re.compile(rb"/Type\s*/(?:Catalog|Page)(?![s\w])")
_FILTER_RE = re.compile(rb"/(FlateDecode|Fl|ASCIIHexDecode|AHx|ASCII85Decode|A85)\b")
_RISKY_DICT = re.compile(rb"/(?:ObjStm|JS|JavaScript|EmbeddedFile|XFA)\b")
_FORM_HELPERS = re.compile(
    r"^\s*(?:(?:AF(?:Number|Date|Time|Special|Percent|Simple|Range)_\w+|AFMergeChange|"
    r"event\.\w+)\s*(?:\([^()]{0,200}\))?\s*;?\s*)+$"
)
_EINVOICE = re.compile(rb"(?i)factur-x\.xml|zugferd|xrechnung")
WATCHED = (
    "JS", "JavaScript", "OpenAction", "AA", "Launch", "EmbeddedFile", "EmbeddedFiles",
    "XFA", "AcroForm", "URI", "RichMedia", "SubmitForm", "GoToR", "GoToE", "ObjStm",
    "Encrypt", "ImportData",
)  # fmt: skip


def _names(buf: bytes, counts: Counter[str]) -> int:
    """Count watched names in `buf`; return how many were hex-obfuscated."""
    obfuscated = 0
    for match in _NAME_RE.finditer(buf):
        raw = match.group(1)
        name = raw
        if b"#" in raw:
            name = _HEX_ESCAPE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), raw)
        text = name.decode("latin-1")
        if text in WATCHED:
            counts[text] += 1
            if name != raw:
                obfuscated += 1
    return obfuscated


def _decode(body: bytes, filters: list[bytes], limit: int) -> bytes | None:
    out = body
    for name in filters:
        if name in (b"FlateDecode", b"Fl"):
            inflater = zlib.decompressobj()
            try:
                out = inflater.decompress(out, limit)
            except zlib.error:
                return None
        elif name in (b"ASCIIHexDecode", b"AHx"):
            hexed = re.sub(rb"[^0-9A-Fa-f]", b"", out.split(b">", 1)[0])
            try:
                out = binascii.unhexlify(hexed[: len(hexed) // 2 * 2])
            except binascii.Error:
                return None
        elif name in (b"ASCII85Decode", b"A85"):
            try:
                out = base64.a85decode(out.split(b"~>", 1)[0].strip(), ignorechars=b" \t\r\n")
            except ValueError:
                return None
        if len(out) > limit:
            out = out[:limit]
    return out


def _streams(data: bytes) -> tuple[list[bytes], bool]:
    """Decode streams within budget, risky-looking ones first. Returns (blobs, truncated)."""
    ends = [m.start() for m in _ENDSTREAM_RE.finditer(data)]
    candidates: list[tuple[bool, int, int, list[bytes]]] = []
    truncated = False
    for index, match in enumerate(_STREAM_RE.finditer(data)):
        if index >= MAX_STREAMS:
            truncated = True
            break
        pos = bisect.bisect_left(ends, match.end())
        if pos == len(ends):
            break
        head = data[max(0, match.start() - 1500) : match.start()]
        filters = _FILTER_RE.findall(head[head.rfind(b"<<") :] if b"<<" in head else head)
        risky = bool(_RISKY_DICT.search(head[-600:]))
        candidates.append((not risky, match.end(), ends[pos], filters))
    candidates.sort(key=lambda c: c[0])  # risky first; stable otherwise
    blobs: list[bytes] = []
    total = 0
    for _, start, end, filters in candidates:
        if total >= MAX_DECODED:
            truncated = True
            break
        if not filters:
            continue  # raw stream bytes are already covered by the whole-file scan
        decoded = _decode(data[start:end], filters, MAX_STREAM_DECODED)
        if decoded:
            total += len(decoded)
            blobs.append(decoded)
    return blobs, truncated


def _literal_after(buf: bytes, pos: int, limit: int = 4000) -> bytes | None:
    """The PDF literal string `( ... )` starting at/after `pos`, handling escapes/nesting."""
    i = pos
    while i < len(buf) and i < pos + 20 and buf[i] in b" \t\r\n":
        i += 1
    if i >= len(buf) or buf[i : i + 1] != b"(":
        return None
    depth, j, end = 0, i, min(len(buf), i + limit)
    while j < end:
        ch = buf[j : j + 1]
        if ch == b"\\":
            j += 2
            continue
        if ch == b"(":
            depth += 1
        elif ch == b")":
            depth -= 1
            if depth == 0:
                return buf[i + 1 : j]
        j += 1
    return None


def _occurrences(buf: bytes, token: bytes) -> list[int]:
    out: list[int] = []
    start = 0
    while len(out) < MAX_OCCURRENCES and (pos := buf.find(token, start)) != -1:
        out.append(pos + len(token))
        start = pos + 1
    return out


def _on_open_aa(blob: bytes) -> bool:
    """/AA in a Catalog or Page dictionary (runs on open), not on a form widget."""
    for pos in _occurrences(blob, b"/AA"):
        window = blob[max(0, pos - 2000) : pos]
        obj = list(_OBJ_RE.finditer(window))
        segment = window[obj[-1].end() :] if obj else window
        if _ON_OPEN_TYPE.search(segment) and b"/Widget" not in segment:
            return True
    return False


def analyze(
    data: bytes, name: str | None, kind: str, ctx: Context, depth: int, where: str | None
) -> None:
    counts: Counter[str] = Counter()
    streams, truncated = _streams(data)
    blobs = [data, *streams]
    obfuscated = sum(_names(blob, counts) for blob in blobs)
    offset = data.find(b"%PDF-")
    ctx.fact(
        "pdf_version",
        data[offset + 5 : offset + 8].decode("latin-1", "replace") if offset >= 0 else None,
        where,
    )
    ctx.fact("pdf_pages", len(_PAGE_RE.findall(data[:MAX_DECODED])), where)
    present = {k: v for k, v in counts.items() if v}
    if present:
        ctx.fact("pdf_keywords", ", ".join(f"/{k}={v}" for k, v in sorted(present.items())), where)

    scripts: list[str] = []
    for blob in blobs:
        for pos in _occurrences(blob, b"/URI"):
            uri = _literal_after(blob, pos, 2048)
            if uri:
                ctx.ioc(uri.decode("latin-1", "replace"))
        for pos in _occurrences(blob, b"/JS"):
            js = _literal_after(blob, pos)
            if js:
                scripts.append(js.decode("latin-1", "replace"))
        for url in urls_in(blob):
            ctx.ioc(url)

    has_js = bool(counts["JS"] or counts["JavaScript"])
    form_helpers_only = bool(scripts) and all(_FORM_HELPERS.match(s) for s in scripts)
    on_open = bool(counts["OpenAction"]) or any(_on_open_aa(b) for b in blobs)
    if has_js:
        if form_helpers_only:
            ctx.add("file.pdf_javascript", "form-field formatting JavaScript (Acrobat helpers)",
                    strength=0.2, where=where)  # fmt: skip
        else:
            ctx.add("file.pdf_javascript", "contains JavaScript", where=where)
        real = [s for s in scripts if not _FORM_HELPERS.match(s)] or scripts
        if real:
            ctx.preview("PDF JavaScript", real[0])
    if on_open:
        dangerous = (has_js and not form_helpers_only) or counts["Launch"]
        ctx.add(
            "file.pdf_auto_action",
            "runs an action automatically when opened"
            + (" (with JavaScript)" if dangerous else ""),
            strength=1.0 if dangerous else 0.3,
            where=where,
        )
    if counts["Launch"]:
        ctx.add("file.pdf_launch", "/Launch action: can start a program", where=where)
    if counts["EmbeddedFile"] or counts["EmbeddedFiles"]:
        einvoice = bool(_EINVOICE.search(data[:MAX_DECODED]))
        ctx.add(
            "file.pdf_embedded_file",
            "carries an embedded file" + (" (e-invoice XML, normal)" if einvoice else ""),
            strength=0.15 if einvoice else 0.6,
            where=where,
        )
    if counts["SubmitForm"] or counts["XFA"] or counts["ImportData"]:
        ctx.add("file.pdf_form_submit", "form that submits data to a server (credential phishing "
                "pattern)", strength=0.6, where=where)  # fmt: skip
    if counts["RichMedia"]:
        ctx.add("file.pdf_javascript", "RichMedia (Flash) content", strength=0.6, where=where)
    if obfuscated:
        ctx.add(
            "file.pdf_name_obfuscation",
            f"{obfuscated} keyword(s) hex-obfuscated to evade scanners (e.g. /J#61vaScript)",
            where=where,
        )
    if truncated:
        ctx.result.partial = True
        ctx.add("file.analysis_truncated", "PDF too large/complex to scan every stream",
                where=where)  # fmt: skip
