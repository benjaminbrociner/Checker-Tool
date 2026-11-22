"""Office documents: OLE (doc/xls/ppt/msg), OOXML (docx/xlsm/...), RTF, exported VBA.

Macros via oletools (olevba + mraptor), plus the macro-less tricks: remote
template injection, DDE fields, embedded objects/packages, the Equation Editor
exploit (CVE-2017-11882) and password-encrypted documents.

Robustness rules (each step is isolated, so one parser failure never hides the
others): olevba never sees a whole OOXML package (it would decompress parts
without limits); it only gets the bounded vbaProject.bin parts.
"""

from __future__ import annotations

import io
import logging
import re
import zipfile
from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from xml.etree import ElementTree

from checker.files.archives import open_zip_entry, read_bounded
from checker.files.iocs import urls_in

if TYPE_CHECKING:
    from checker.files.engine import Context

MAX_MACRO_CHARS = 1_000_000
MAX_XML_PART = 20_000_000
MAX_SPIN_COUNT = 10_000_000  # ECMA-376 maximum; beyond is a CPU-exhaustion trap
MAX_DECRYPT_ATTEMPTS = 6
_TEMPLATE_TYPES = ("attachedtemplate", "oleobject", "frame", "subdocument", "externallinkpath")
_DDE_TOKEN = re.compile(r"(?i)^\s*DDE(?:AUTO)?\b")
_DDE_RAW = re.compile(rb"(?i)DDEAUTO|\bddeService\b|<\w*:?ddeLink\b")
_SPIN_RE = re.compile(rb'spinCount="(\d{1,12})"')
EQUATION_CLSIDS = frozenset(
    {"0002CE02-0000-0000-C000-000000000046", "0002CE03-0000-0000-C000-000000000046"}
)
_EQUATION_MARKERS = (
    b"Equation.3",
    b"\x02\xce\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46",
)
OFFICE_PREFIXES = (
    "word/",
    "xl/",
    "ppt/",
    "docprops/",
    "_rels/",
    "customxml/",
    "[content_types].xml",
)
# Excel's documented built-in key for "encrypted without a password" workbooks.
EXCEL_DEFAULT_PASSWORD = "VelvetSweatshop"  # noqa: S105
EQUATION_DETAIL = "embeds an Equation Editor object (exploited by CVE-2017-11882 and CVE-2018-0802)"

logging.getLogger("olevba").setLevel(logging.CRITICAL)
logging.getLogger("oletools").setLevel(logging.CRITICAL)


def _guarded(
    ctx: Context, where: str | None, step: str, fn: Callable[..., None], *args: Any
) -> None:
    """Run one analysis step; a failure is noted, and the other steps still run."""
    from checker.files.engine import BudgetExceededError

    try:
        fn(*args)
    except BudgetExceededError:
        raise
    except Exception as exc:
        ctx.error(where, f"{step} failed ({type(exc).__name__})")


def analyze(
    data: bytes, name: str | None, kind: str, ctx: Context, depth: int, where: str | None
) -> None:
    if kind == "vba":
        _guarded(ctx, where, "macro analysis", _macros, data, name, ctx, where)
        from checker.files.scripts import decode_text, scan_text

        scan_text(decode_text(data), ctx, where, label="VBA source")
    elif kind == "ole":
        _guarded(ctx, where, "macro analysis", _macros, data, name, ctx, where)
        _guarded(ctx, where, "OLE structure", _ole, data, ctx, depth, where)
    elif kind == "ooxml":
        _ooxml(data, ctx, depth, where)
    elif kind == "rtf":
        _rtf(data, ctx, depth, where)  # RTF can't hold VBA; olevba would only refuse it


# --- macros ------------------------------------------------------------------
def _macros(data: bytes, name: str | None, ctx: Context, where: str | None) -> None:
    from oletools.mraptor import MacroRaptor
    from oletools.olevba import VBA_Parser

    parser = VBA_Parser(name or "document", data=data, disable_pcode=True)
    try:
        has_vba = parser.detect_vba_macros()
        has_xlm = parser.detect_xlm_macros()
        if not (has_vba or has_xlm):
            return
        parts: list[str] = []
        size = 0
        for _, _, _, code in parser.extract_macros():
            text = code if isinstance(code, str) else str(code)
            parts.append(text)
            size += len(text)
            if size > MAX_MACRO_CHARS:
                break
        code = "\n".join(parts)[:MAX_MACRO_CHARS]
        results = parser.analyze_macros() or []
    finally:
        parser.close()

    keywords = sorted({str(r[1])[:80] for r in results if r[0] in ("AutoExec", "Suspicious")})
    label = ("VBA" + (" + Excel 4 (XLM)" if has_xlm else "")) if has_vba else "Excel 4 (XLM)"
    ctx.fact("macros", label, where)
    ctx.preview("macro code", code)
    for kw_type, keyword, _ in results:
        if kw_type == "IOC":
            value = str(keyword)
            if value.lower().startswith(("http://", "https://", "ftp://")):
                ctx.ioc(value)

    raptor = MacroRaptor(code)
    raptor.scan()
    actions = [
        text
        for text, hit in (("writes files", raptor.write), ("runs commands", raptor.execute))
        if hit
    ]
    if raptor.suspicious:
        ctx.add(
            "file.macro_autoexec_suspicious",
            f"macro runs automatically when opened and {' and '.join(actions)}",
            where=where,
            evidence=keywords[:20],
        )
    elif actions:
        ctx.add(
            "file.macro_suspicious",
            f"macro {' and '.join(actions)} (needs a click to run)",
            where=where,
            evidence=keywords[:20],
        )
    else:
        ctx.add("file.macro_present", "contains macros", where=where, evidence=keywords[:20])
    # One encoded constant is normal; several (or heavy Chr() arithmetic) is obfuscation.
    encoded = [
        r for r in results if str(r[0]).lower() in ("hex string", "base64 string", "dridex string")
    ]
    chr_calls = len(re.findall(r"(?i)\bchrw?\$?\(", code))
    if len(encoded) >= 3 or chr_calls > 30:
        ctx.add(
            "file.macro_obfuscation",
            "macro code is obfuscated (encoded strings / character arithmetic)",
            where=where,
            evidence=sorted({str(r[0]) for r in encoded})[:5],
        )
    if has_xlm:
        _xlm_finding(ctx, where)


def _xlm_finding(ctx: Context, where: str | None) -> None:
    ctx.add(
        "file.macro_autoexec_suspicious",
        "Excel 4.0 (XLM) macros: an old macro type heavily abused by malware",
        strength=0.8,
        where=where,
    )


# --- OOXML -------------------------------------------------------------------
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1].rsplit(":", 1)[-1].lower()


def _parse_xml(blob: bytes) -> ElementTree.Element | None:
    # Stdlib expat: no external entities, billion-laughs protection (expat >= 2.4).
    try:
        # Runs only inside the sandbox; parts are size-capped before parsing.
        return ElementTree.fromstring(blob)  # noqa: S314
    except (ElementTree.ParseError, ValueError):
        return None


def _ooxml(data: bytes, ctx: Context, depth: int, where: str | None) -> None:
    zf = zipfile.ZipFile(io.BytesIO(data))
    infos = [i for i in zf.infolist() if not i.is_dir()]
    ctx.fact("ooxml_parts", len(infos), where)
    budget = ctx.member_budget()

    external: list[str] = []
    dde = False
    instr_text: list[str] = []
    embedded = 0

    def part(info: zipfile.ZipInfo) -> tuple[bytes | None, str | None]:
        """Open a package part; a part that can't be opened is reported, not dropped."""
        blob, _, reason = open_zip_entry(zf, info, ctx)
        if blob is None:
            ctx.error(where, f"part {info.filename[:100]} not opened ({reason or 'unreadable'})")
        return blob, reason

    for info in infos:
        lower = info.filename.lower()
        if lower.endswith("vbaproject.bin"):
            # Macros are present even if the project can't be read.
            ctx.fact("vba_project", True, where)
        if info.file_size > min(
            budget, MAX_XML_PART if lower.endswith((".xml", ".rels")) else budget
        ):
            ctx.error(where, f"part {info.filename[:100]} not opened: too large")
            if "/embeddings/" in lower or not lower.startswith(OFFICE_PREFIXES):
                ctx.member(None, info.filename, where, depth + 1, size=info.file_size,
                           flags=["not_opened_too_large"])  # fmt: skip
            continue
        if lower.endswith("vbaproject.bin"):
            blob, _ = part(info)
            if blob is not None:
                _guarded(ctx, where, "macro analysis", _macros, blob, info.filename, ctx, where)
        elif "/macrosheets/" in lower or "/intlmacrosheets/" in lower:
            _xlm_finding(ctx, where)
        elif lower.endswith((".rels", ".xml")):
            blob, _ = part(info)
            if blob is None:
                continue
            root = _parse_xml(blob)
            if lower.endswith(".rels"):
                external += _external_targets(root, ctx) if root is not None else []
            elif root is not None:
                dde = dde or _dde_in(root, instr_text)
            if _DDE_RAW.search(blob):
                dde = True
            for url in urls_in(blob):
                ctx.ioc(url)
        elif "/embeddings/" in lower:
            blob, reason = part(info)
            embedded += 1
            ctx.member(blob, info.filename, where, depth + 1, size=info.file_size,
                       encrypted=reason == "encrypted",
                       flags=[reason] if reason else [])  # fmt: skip
        elif not lower.startswith(OFFICE_PREFIXES):
            # Not part of an Office package: something smuggled in. Analyze it.
            blob, reason = part(info)
            ctx.member(blob, info.filename, where, depth + 1, size=info.file_size,
                       encrypted=reason == "encrypted",
                       flags=[reason] if reason else [])  # fmt: skip
        activex = "/activex/" in lower
        if activex:
            ctx.fact("activex_controls", True, where)
    if _DDE_TOKEN.search(" ".join(instr_text)):
        dde = True
    if embedded:
        ctx.add(
            "file.office_embedded_object",
            f"{embedded} embedded object(s) (analyzed as items inside)",
            strength=0.5,
            where=where,
        )
    if external:
        ctx.add(
            "file.office_external_reference",
            "document loads a template/object from a remote location when opened "
            "(remote template injection)",
            where=where,
            evidence=external[:10],
        )
    if dde:
        ctx.add("file.office_dde", "DDE field: can run commands without macros", where=where)


def _attr(element: ElementTree.Element, name: str) -> str:
    for key, value in element.attrib.items():
        if _local(key) == name:
            return value
    return ""


def _external_targets(root: ElementTree.Element, ctx: Context) -> list[str]:
    found: list[str] = []
    for element in root.iter():
        if _local(element.tag) != "relationship":
            continue
        if _attr(element, "targetmode").strip().lower() != "external":
            continue
        target = _attr(element, "target").strip()
        if target.lower().startswith(("http://", "https://", "ftp://")):
            ctx.ioc(target)
        rel_type = _attr(element, "type").lower()
        # Any external template/object/frame counts, whatever the scheme (mhtml:, \\\\host...).
        if any(t in rel_type for t in _TEMPLATE_TYPES) and target:
            found.append(target[:300])
    return found


def _dde_in(root: ElementTree.Element, instr_text: list[str]) -> bool:
    """Field instructions, joined across runs (DD|EAUTO split over runs still counts)."""
    hit = False
    for element in root.iter():
        name = _local(element.tag)
        if name == "instrtext" and element.text:
            instr_text.append(element.text)
        else:
            simple = name == "fldsimple" and bool(_DDE_TOKEN.search(_attr(element, "instr")))
            hit = hit or simple or name == "ddelink" or bool(_attr(element, "ddeservice"))
    return hit


# --- OLE ---------------------------------------------------------------------
def _ole(data: bytes, ctx: Context, depth: int, where: str | None) -> None:
    import olefile

    ole = olefile.OleFileIO(data)
    try:
        streams = ["/".join(path) for path in ole.listdir(streams=True, storages=False)]
        ctx.fact("ole_streams", len(streams), where)
        lowered = {s.lower() for s in streams}
        if "encryptioninfo" in lowered or "encryptedpackage" in lowered:
            info = read_bounded(ole.openstream("EncryptionInfo"), 1_000_000) if ole.exists(
                "EncryptionInfo"
            ) else b""  # fmt: skip
            _encrypted(data, info, ctx, depth, where)
        equation = _has_equation_clsid(ole) or any(
            s.rsplit("/", 1)[-1].lower() == "equation native" for s in streams
        )
        for stream in streams:
            leaf = stream.rsplit("/", 1)[-1]
            if leaf == "\x01Ole10Native":
                raw = read_bounded(ole.openstream(stream), ctx.member_budget())
                ctx.charge(len(raw))
                _guarded(ctx, where, "embedded package", _ole_native, raw, ctx, depth, where)
            elif leaf == "\x01CompObj":
                comp = read_bounded(ole.openstream(stream), 65536)
                equation = equation or any(m in comp for m in _EQUATION_MARKERS)
        if equation:
            ctx.add("file.office_equation_exploit", EQUATION_DETAIL, where=where)
    finally:
        ole.close()


def _has_equation_clsid(ole: Any) -> bool:
    """The COM class lives in the storage's directory entry (CompObj is optional)."""
    try:
        entries = [[], *ole.listdir(streams=False, storages=True)]
    except Exception:
        return False
    for entry in entries[:500]:
        try:
            clsid = str(ole.getclsid(entry) if entry else ole.root.clsid).upper()
        except Exception:  # noqa: S112 - malformed entry: check the others
            continue
        if clsid in EQUATION_CLSIDS:
            return True
    return False


def _ole_native(raw: bytes, ctx: Context, depth: int, where: str | None) -> None:
    from oletools.oleobj import OleNativeStream

    native = OleNativeStream(bindata=raw)
    payload = native.data if isinstance(native.data, bytes) else b""
    filename = native.filename or native.src_path or "embedded object"
    filename = filename if isinstance(filename, str) else filename.decode("latin-1", "replace")
    short = filename.replace("/", "\\").rsplit("\\", 1)[-1]
    ctx.add("file.office_embedded_object", f"embedded file package '{short}'", where=where)
    if payload:
        ctx.member(payload, short, where, depth + 1)


def _encrypted(data: bytes, info: bytes, ctx: Context, depth: int, where: str | None) -> None:
    import msoffcrypto

    spin = _SPIN_RE.search(info)
    if spin and int(spin.group(1)) > MAX_SPIN_COUNT:
        ctx.add(
            "file.office_encrypted",
            "password-protected document with an abnormal key-derivation cost (not attempted)",
            where=where,
        )
        return
    for password in [EXCEL_DEFAULT_PASSWORD, *ctx.passwords][:MAX_DECRYPT_ATTEMPTS]:
        if ctx.expired():
            break
        try:
            office = msoffcrypto.OfficeFile(io.BytesIO(data))
            office.load_key(password=password)
            out = io.BytesIO()
            office.decrypt(out)
        except Exception:  # noqa: S112 - wrong password or unsupported scheme: try the next
            continue
        decrypted = out.getvalue()
        ctx.charge(len(decrypted))
        if password != EXCEL_DEFAULT_PASSWORD:
            ctx.add(
                "file.office_encrypted",
                "password-protected document (opened with a supplied password and analyzed)",
                strength=0.6,
                where=where,
            )
        ctx.member(decrypted, "decrypted document", where, depth + 1)
        return
    ctx.add(
        "file.office_encrypted",
        "password-protected document: contents can't be inspected (common way to evade scanners)",
        where=where,
    )


# --- RTF ---------------------------------------------------------------------
def _rtf(data: bytes, ctx: Context, depth: int, where: str | None) -> None:
    from oletools.rtfobj import RtfObjParser

    if _DDE_RAW.search(data):
        ctx.add("file.office_dde", "DDE field: can run commands without macros", where=where)
    parser = RtfObjParser(data)
    parser.parse()
    ctx.fact("rtf_objects", len(parser.objects), where)
    auto_update = b"\\objupdate" in data
    packages = 0
    for index, obj in enumerate(parser.objects[: ctx.limits.max_members]):
        class_name = obj.class_name or b""
        if isinstance(class_name, str):
            class_name = class_name.encode("latin-1", "replace")
        clsid = str(getattr(obj, "clsid", "") or "").upper()
        if b"equation" in class_name.lower() or clsid in EQUATION_CLSIDS:
            ctx.add("file.office_equation_exploit", EQUATION_DETAIL, where=where)
        if obj.is_package and obj.olepkgdata:
            name = obj.filename or f"package {index + 1}"
            name = name if isinstance(name, str) else name.decode("latin-1", "replace")
            packages += 1
            ctx.charge(len(obj.olepkgdata))
            ctx.member(obj.olepkgdata, name, where, depth + 1)
        elif obj.is_ole and obj.oledata and len(obj.oledata) > 0:
            ctx.charge(len(obj.oledata))
            ctx.member(obj.oledata, f"object {index + 1}.bin", where, depth + 1)
    if packages:
        ctx.add(
            "file.office_embedded_object",
            f"{packages} embedded file package(s)" + (" (auto-updating)" if auto_update else ""),
            where=where,
        )
