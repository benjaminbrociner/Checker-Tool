"""HTML, SVG and HTA files: phishing pages and HTML smuggling.

HTML smuggling: the page carries a payload (zip/iso/exe) as base64 and makes
the browser "download" it, so mail and web gateways never see the file. We
decode such blobs here (never in a browser) and analyze them as embedded files.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import TYPE_CHECKING

from checker.files.scripts import decode_text, obfuscation_points, scan_text
from checker.filetypes import sniff

if TYPE_CHECKING:
    from checker.files.engine import Context

_I = re.IGNORECASE
_BLOB = re.compile(r"new\s+Blob\s*\(", _I)
_SAVE = re.compile(r"createObjectURL|msSaveOrOpenBlob|msSaveBlob", _I)
_DOWNLOAD_ATTR = re.compile(r"\.download\s*=|\bdownload\s*=|setAttribute\(\s*['\"]download", _I)
_DOWNLOAD_NAME = re.compile(
    r"""(?:\.download\s*=\s*|download\s*=\s*)["'`]([^"'`]{1,200})["'`]""", _I
)
_DATA_URI = re.compile(r"data:([a-z0-9.+/-]{1,80});base64,([A-Za-z0-9+/=\s]{200,})", _I)
_B64_STRING = re.compile(r"""["'`]([A-Za-z0-9+/]{2000,}={0,2})["'`]""")
# When the page clearly builds a download from a Blob, smaller payloads count too.
_B64_SHORT = re.compile(r"""["'`]([A-Za-z0-9+/]{200,}={0,2})["'`]""")
_PASSWORD_INPUT = re.compile(r"<input[^>]{0,300}type\s*=\s*[\"']?password", _I)
_FORM_ACTION = re.compile(r"<form[^>]{0,300}action\s*=\s*[\"']?(https?://[^\"'\s>]{1,500})", _I)
_JS_SEND = re.compile(r"\bfetch\s*\(|XMLHttpRequest|\$\.(?:ajax|post)\s*\(|sendBeacon\s*\(", _I)
_PREFILLED_EMAIL = re.compile(r"value\s*=\s*[\"'][\w.+-]{1,64}@[\w-]{1,63}\.[\w.-]{2,}[\"']", _I)
_REDIRECT = re.compile(
    r"(?:window\.|document\.)?location(?:\.href)?\s*=\s*[\"'`]?https?://|location\.replace\s*\(|"
    r"http-equiv\s*=\s*[\"']?refresh",
    _I,
)
_ENCODED_SOURCE = re.compile(r"\batob\s*\(|Uint8Array|charCodeAt|fromCharCode|base64", _I)
_SVG_SCRIPT = re.compile(r"<script\b|\bon(?:load|click|mouseover)\s*=", _I)
_HREF = re.compile(r"""(?:href|src|action)\s*=\s*["']?(https?://[^"'\s>]{4,2048})""", _I)
PAYLOAD_KINDS = frozenset(
    {"zip", "7z", "rar", "pe", "elf", "iso", "lnk", "ole", "pdf", "gzip", "cab", "onenote"}
)
MAX_BLOBS = 10


def analyze(
    data: bytes, name: str | None, kind: str, ctx: Context, depth: int, where: str | None
) -> None:
    text = decode_text(data)
    lowered_kind = {"svg": "SVG image", "hta": "HTML application (HTA)"}.get(kind, "HTML page")
    if kind == "hta":
        ctx.preview("HTA source", text)
        ctx.add(
            "file.script_execution",
            "HTML application (.hta): runs with full user rights outside the browser sandbox",
            where=where,
        )

    # A Blob download alone is normal (CSV export); smuggling builds it from encoded data.
    blob_api = (
        bool(_BLOB.search(text))
        and bool(_SAVE.search(text) or _DOWNLOAD_ATTR.search(text))
        and bool(_ENCODED_SOURCE.search(text))
    )
    payloads = _embedded_payloads(text, ctx, depth, where, short=blob_api)
    if payloads or blob_api:
        ctx.add(
            "file.html_smuggling",
            "HTML smuggling: builds a file in the browser to slip it past mail/web filters",
            strength=1.0 if payloads else 0.7,
            where=where,
            evidence=payloads[:10],
        )

    if _PASSWORD_INPUT.search(text):
        action = _FORM_ACTION.search(text)
        sends = bool(action) or bool(_JS_SEND.search(text))
        evidence = [f"posts to {action.group(1)}"] if action else []
        if _PREFILLED_EMAIL.search(text):
            evidence.append("victim's email address is pre-filled")
        ctx.add(
            "file.html_credential_form",
            f"{lowered_kind} asks for a password" + (" and sends it off" if sends else ""),
            strength=1.0 if sends else 0.7,
            where=where,
            evidence=evidence,
        )
    if kind == "svg" and _SVG_SCRIPT.search(text):
        ctx.add(
            "file.svg_script", "SVG image contains script (images shouldn't run code)", where=where
        )
    if _REDIRECT.search(text):
        ctx.add(
            "file.html_redirect", "redirects the browser to another site", strength=0.5, where=where
        )
    reasons = obfuscation_points(text)
    if re.search(r"document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)", text, _I):
        reasons.append("writes decoded content into the page")
    if len(reasons) >= 2:
        ctx.add(
            "file.html_obfuscation",
            "obfuscated JavaScript: " + ", ".join(reasons),
            strength=min(1.0, len(reasons) / 3),
            where=where,
        )
    for url in _HREF.findall(text):
        ctx.ioc(url)
    # Download cradles / LOLBins / exfil endpoints inside script blocks.
    scan_text(text, ctx, where, label=kind, obfuscation=False)


def _embedded_payloads(
    text: str, ctx: Context, depth: int, where: str | None, *, short: bool = False
) -> list[str]:
    found: list[str] = []
    name_match = _DOWNLOAD_NAME.search(text)
    suggested = name_match.group(1) if name_match else None
    candidates = [m.group(2) for m in _DATA_URI.finditer(text)][:MAX_BLOBS]
    pattern = _B64_SHORT if short else _B64_STRING
    candidates += [m.group(1) for m in pattern.finditer(text)][:MAX_BLOBS]
    for index, blob in enumerate(candidates[:MAX_BLOBS]):
        compact = "".join(blob.split())
        if len(compact) * 3 // 4 > ctx.member_budget():
            continue
        try:
            raw = base64.b64decode(compact + "=" * (-len(compact) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        kind = sniff(raw)
        if kind not in PAYLOAD_KINDS:
            continue  # images, fonts and the like are normal in pages
        ctx.charge(len(raw))
        label = suggested or f"embedded payload {index + 1}.{kind}"
        found.append(f"{label} ({kind}, {len(raw):,} bytes)")
        ctx.member(raw, label, where, depth + 1)
    return found
