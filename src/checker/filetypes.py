"""File-type knowledge shared by the email parser and the file analyzer.

Types come from content (magic bytes), never from the name or declared MIME
type alone: both are attacker-controlled.
"""

from __future__ import annotations

import re

_BIDI_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")

EXECUTABLE_EXT = frozenset(
    [
        "exe",
        "scr",
        "com",
        "pif",
        "cpl",
        "msi",
        "msp",
        "mst",
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "psd1",
        "vbs",
        "vbe",
        "js",
        "jse",
        "wsf",
        "wsh",
        "wsc",
        "hta",
        "jar",
        "lnk",
        "reg",
        "dll",
        "appx",
        "appxbundle",
        "msix",
        "msixbundle",
        "application",
        "gadget",
        "chm",
        "inf",
        "sct",
        "scf",
        "url",
        "xll",
        "iqy",
        "slk",
        "ws",
        "msh",
        "appref-ms",
        "settingcontent-ms",
    ]
)
RISKY_EXT = frozenset(
    [
        "iso",
        "img",
        "vhd",
        "vhdx",
        "one",
        "onepkg",
        "html",
        "htm",
        "shtml",
        "xhtml",
        "svg",
        "docm",
        "dotm",
        "xlsm",
        "xltm",
        "xlam",
        "pptm",
        "potm",
        "ppam",
        "ppsm",
        "sldm",
    ]
)
ARCHIVE_EXT = frozenset(
    ["zip", "7z", "rar", "ace", "arj", "cab", "gz", "tgz", "bz2", "xz", "z", "lzh", "r00", "uue"]
)
DECOY_EXT = frozenset(
    [
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "txt",
        "rtf",
        "csv",
        "odt",
        "ods",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "bmp",
        "mp3",
        "mp4",
        "wav",
    ]
)
# What a file with this extension must start with (see _sniff).
EXPECTED_TYPES: dict[str, frozenset[str]] = {
    "pdf": frozenset({"pdf"}),
    "png": frozenset({"png"}),
    "jpg": frozenset({"jpeg"}),
    "jpeg": frozenset({"jpeg"}),
    "gif": frozenset({"gif"}),
    "docx": frozenset({"zip", "ooxml"}),
    "xlsx": frozenset({"zip", "ooxml"}),
    "pptx": frozenset({"zip", "ooxml"}),
    "zip": frozenset({"zip"}),
    "doc": frozenset({"ole", "rtf"}),
    "xls": frozenset({"ole"}),
    "ppt": frozenset({"ole"}),
    "rtf": frozenset({"rtf"}),
    "7z": frozenset({"7z"}),
    "rar": frozenset({"rar"}),
    "gz": frozenset({"gzip"}),
}
_MAGIC: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "pe"),
    (b"\x7fELF", "elf"),
    (b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (b"%PDF-", "pdf"),
    (b"PK\x03\x04", "zip"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (b"{\\rt", "rtf"),  # Word accepts "{\\rt" (attackers drop the "f")
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x8b", "gzip"),
    (b"MSCF", "cab"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"GIF8", "gif"),
)
_HTML_STARTS = (b"<!doctype html", b"<html", b"<head", b"<body", b"<script", b"<svg", b"<?xml")


SCRIPT_EXT = frozenset(
    {"js", "jse", "vbs", "vbe", "ps1", "psm1", "psd1", "bat", "cmd", "wsf", "wsh", "wsc",
     "sct", "hta", "sh", "py"}
)  # fmt: skip
HTML_EXT = frozenset({"html", "htm", "shtml", "xhtml", "svg"})
VBA_EXT = frozenset({"bas", "vba", "cls", "frm"})  # exported VBA source
# Kinds that run code when opened (the analyzer's identify() result).
EXECUTABLE_KINDS = frozenset({"pe", "elf", "lnk", "script", "hta"})
CONTAINER_KINDS = frozenset(
    {"zip", "7z", "gzip", "tar", "ooxml", "ole", "rtf", "onenote", "html", "svg", "hta"}
)
ONENOTE_MAGIC = bytes.fromhex("e4525c7b8cd8a74daeb15378d02996d3")


# Extensions a name may end in without being mistaken for a domain when defanging
# ("com" is left out on purpose: a ".com" name is far more often a domain).
KNOWN_FILE_EXT = (
    (EXECUTABLE_EXT | RISKY_EXT | ARCHIVE_EXT | DECOY_EXT | SCRIPT_EXT | HTML_EXT | VBA_EXT)
    | frozenset(
        {"txt", "log", "csv", "json", "xml", "eml", "msg", "jpg", "jpeg", "png", "gif", "bmp",
         "svg", "tar", "bin", "dat", "dll", "sys", "tmp", "ini", "cfg", "yar", "md", "rtf",
         "odt", "ods", "odp", "mp3", "mp4", "wav", "avi", "mov", "webp", "ico", "lnk", "url"}
    )
) - {"com"}  # fmt: skip


def sniff(data: bytes) -> str | None:
    """File type from content (magic bytes); the declared name/type can lie."""
    for magic, kind in _MAGIC:
        if data.startswith(magic):
            return kind
    if any(data[off : off + 5] == b"CD001" for off in (0x8001, 0x8801, 0x9001)):
        return "iso"
    # Readers accept these with junk in front (PDF: header anywhere in the first
    # 1 KB; ZIP: located from the end, so SFX/polyglot prefixes work).
    if b"%PDF-" in data[:1024]:
        return "pdf"
    if len(data) > 22 and b"PK\x05\x06" in data[-65_557:] and b"PK\x03\x04" in data[:1_000_000]:
        return "zip"
    head = data[:512].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith(_HTML_STARTS):
        return "html"
    return None


def extension(name: str | None) -> tuple[str | None, str | None]:
    """(last extension, the one before it), ignoring trailing dots/spaces like Windows."""
    if not name:
        return None, None
    parts = [p.strip().lower() for p in name.strip().rstrip(". ").split(".")]
    if len(parts) < 2:
        return None, None
    prev = parts[-2] if len(parts) >= 3 else None
    return parts[-1] or None, prev or None


def zip_encrypted(data: bytes) -> bool:
    # Local file header general-purpose flag, bit 0 = encrypted entry.
    return data.startswith(b"PK\x03\x04") and len(data) > 8 and bool(data[6] & 0x01)


def attachment_flags(name: str | None, detected: str | None, data: bytes) -> list[str]:
    ext, prev = extension(name)
    flags: list[str] = []
    if name and any(ch in _BIDI_CHARS for ch in name):
        flags.append("bidi_name")
    if (ext in EXECUTABLE_EXT) or detected in ("pe", "elf", "lnk"):
        flags.append("executable")
    if ext in EXECUTABLE_EXT and prev in DECOY_EXT:
        flags.append("double_extension")
    if ext in RISKY_EXT or detected in ("iso", "html"):
        flags.append("risky_type")
    is_archive = ext in ARCHIVE_EXT or detected in ("zip", "7z", "rar", "gzip", "cab")
    if is_archive and ext not in ("docx", "xlsx", "pptx"):  # OOXML files are zips too
        flags.append("archive")
    if zip_encrypted(data):
        flags.append("encrypted_archive")
    if mismatch_strength(ext, detected, data) > 0:
        flags.append("type_mismatch")
    return flags


IMAGE_KINDS = frozenset({"png", "jpeg", "gif"})
_OOXML_EXT = frozenset({"docx", "xlsx", "pptx", "docm", "xlsm", "pptm"})


def mismatch_strength(ext: str | None, detected: str | None, data: bytes) -> float:
    """How suspicious it is that the content isn't what the extension says (0 = fine).

    Everyday mix-ups don't count: a PNG named .jpg, an encrypted .docx (an OLE
    container), an Office file. HTML/XML "spreadsheets" named .xls (bank and ERP
    exports) count only weakly; a program or HTML page named .pdf/.jpg counts fully.
    """
    expected = EXPECTED_TYPES.get(ext or "")
    if not expected or not data or detected in expected:
        return 0.0
    if ext in ("jpg", "jpeg", "png", "gif") and detected in IMAGE_KINDS:
        return 0.0
    if ext in _OOXML_EXT and detected in ("ooxml", "zip", "ole"):
        return 0.0  # password-protected OOXML is an OLE container
    if ext in ("xls", "doc") and detected in ("html", None) and b"<" in data[:2048]:
        return 0.3  # HTML/SpreadsheetML exports named .xls
    return 1.0


def looks_like_text(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return False
    if sample.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return True
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 128)
    return printable / len(sample) > 0.95


_MAIL_HEADERS = frozenset(
    {b"from", b"to", b"subject", b"date", b"received", b"return-path", b"message-id",
     b"mime-version", b"delivered-to", b"reply-to", b"cc", b"x-mailer", b"dkim-signature",
     b"authentication-results", b"arc-seal", b"content-type", b"x-received"}
)  # fmt: skip
_HEADER_LINE = re.compile(rb"^([A-Za-z0-9-]{1,76}):[ \t]?")


def looks_like_email(data: bytes) -> bool:
    """An RFC 5322 message: starts with header lines, several of them well-known mail
    headers (From/Received/Message-ID...). A name ending in .eml isn't needed."""
    if sniff(data) is not None or not looks_like_text(data):
        return False
    known = 0
    lines = data[:65536].splitlines()
    if lines and lines[0].startswith(b"From "):  # mbox separator line
        lines = lines[1:]
    for index, line in enumerate(lines[:200]):
        if not line.strip():
            break  # end of the header block
        if line[:1] in (b" ", b"\t") and index:
            continue  # folded continuation
        match = _HEADER_LINE.match(line)
        if match is None:
            return False
        if match.group(1).lower() in _MAIL_HEADERS:
            known += 1
    return known >= 3


def is_ooxml(data: bytes) -> bool:
    """A real Office package: a central-directory entry named exactly
    [Content_Types].xml plus word/, xl/ or ppt/ parts (not just the string)."""
    import io
    import zipfile

    try:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    except (zipfile.BadZipFile, ValueError, OSError, EOFError):
        return False
    return "[Content_Types].xml" in names and any(
        n.startswith(("word/", "xl/", "ppt/")) for n in names
    )


def identify(data: bytes, name: str | None) -> str:
    """Analyzer type for `data`: content first, the name only as a tie-breaker for text."""
    kind = sniff(data)
    ext, _ = extension(name)
    if data.startswith(ONENOTE_MAGIC):
        return "onenote"
    if kind == "zip" and is_ooxml(data):
        return "ooxml"
    if kind is None and len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    if kind == "html":
        if ext == "hta" or b"<hta:application" in data[:65536].lower():
            return "hta"
        if ext == "svg" or b"<svg" in data[:4096].lower():
            return "svg"
        return "html"
    if kind is not None:
        return kind
    if looks_like_text(data):
        if ext == "hta":
            return "hta"
        if ext in VBA_EXT:
            return "vba"
        if ext in SCRIPT_EXT:
            return "script"
        if ext in HTML_EXT:
            return "svg" if ext == "svg" else "html"
        return "text"
    return "unknown"
