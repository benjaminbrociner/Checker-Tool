"""Windows executables (PE): imports, packing, timestamps, signature. Parsed with pefile."""

from __future__ import annotations

import math
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from checker.files.engine import Context

INJECTION = frozenset(
    {
        "virtualallocex",
        "writeprocessmemory",
        "createremotethread",
        "createremotethreadex",
        "ntcreatethreadex",
        "rtlcreateuserthread",
        "queueuserapc",
        "setthreadcontext",
        "ntunmapviewofsection",
        "zwunmapviewofsection",
    }
)
DOWNLOAD = frozenset(
    {
        "urldownloadtofilea",
        "urldownloadtofilew",
        "internetopenurla",
        "internetopenurlw",
        "internetreadfile",
        "winhttpopen",
        "winhttpsendrequest",
        "httpsendrequesta",
        "httpsendrequestw",
    }
)
EXECUTE = frozenset(
    {"winexec", "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
     "createprocessa", "createprocessw"}
)  # fmt: skip
PACKER_SECTIONS = frozenset(
    {"upx0", "upx1", "upx2", ".aspack", ".adata", ".petite", ".themida", ".vmp0", ".vmp1",
     "mpress1", ".mpress1", ".nsp0", ".nsp1", ".packed", ".enigma1"}
)  # fmt: skip
DELPHI_TIMESTAMP = 0x2A425E19  # old Borland linkers write this constant


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in counts.values())


def analyze(
    data: bytes, name: str | None, kind: str, ctx: Context, depth: int, where: str | None
) -> None:
    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    try:
        dirs = pefile.DIRECTORY_ENTRY
        pe.parse_data_directories(
            directories=[dirs["IMAGE_DIRECTORY_ENTRY_IMPORT"], dirs["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
        )
        _facts(pe, data, ctx, where)
        _imports(pe, ctx, where)
        _sections(pe, ctx, where)
    finally:
        pe.close()


def _facts(pe: object, data: bytes, ctx: Context, where: str | None) -> None:
    import pefile

    assert isinstance(pe, pefile.PE)
    header = pe.FILE_HEADER
    opt = pe.OPTIONAL_HEADER
    is_dll = bool(header.Characteristics & 0x2000)
    ctx.fact("pe_kind", "DLL" if is_dll else "EXE", where)
    ctx.fact("pe_machine", pefile.MACHINE_TYPE.get(header.Machine, hex(header.Machine)), where)
    ctx.fact("pe_subsystem", pefile.SUBSYSTEM_TYPE.get(opt.Subsystem, str(opt.Subsystem)), where)
    dirs = opt.DATA_DIRECTORY
    security = dirs[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    ctx.fact("pe_signed", bool(security.VirtualAddress and security.Size), where)
    com = dirs[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]]
    ctx.fact("pe_dotnet", bool(com.VirtualAddress and com.Size), where)
    try:
        ctx.fact("pe_imphash", pe.get_imphash() or None, where)
    except Exception:  # imphash needs a valid import table
        ctx.fact("pe_imphash", None, where)
    overlay = pe.get_overlay_data_start_offset()
    if overlay:
        ctx.fact("pe_overlay_bytes", len(data) - overlay, where)

    stamp = header.TimeDateStamp
    if stamp and stamp != DELPHI_TIMESTAMP:
        when = datetime.fromtimestamp(stamp, UTC)
        ctx.fact("pe_compiled", when.isoformat(), where)
        if when > datetime.now(UTC) + timedelta(days=2):
            ctx.add(
                "file.pe_suspicious_timestamp",
                f"compile time is in the future ({when.date()}): forged header",
                where=where,
            )
    elif not stamp:
        ctx.add("file.pe_suspicious_timestamp", "compile time is zeroed out", 0.5, where=where)


def _imports(pe: object, ctx: Context, where: str | None) -> None:
    names: set[str] = set()
    count = 0
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) or []:
        for imp in entry.imports or []:
            count += 1
            if imp.name:
                names.add(imp.name.decode("ascii", errors="ignore").lower())
    ctx.fact("pe_import_count", count, where)

    injection = sorted(names & INJECTION)
    if "writeprocessmemory" in names and len(injection) >= 3:
        ctx.add(
            "file.pe_injection_imports",
            "imports the API set used to inject code into other processes",
            where=where,
            evidence=injection,
        )
    downloads = sorted(names & DOWNLOAD)
    if downloads:
        executes = sorted(names & EXECUTE)
        ctx.add(
            "file.pe_downloader_imports",
            "imports APIs to download files" + (" and run programs" if executes else ""),
            strength=1.0 if executes else 0.6,
            where=where,
            evidence=downloads + executes,
        )


def _sections(pe: object, ctx: Context, where: str | None) -> None:
    packed_names: list[str] = []
    high_entropy: list[str] = []
    for section in getattr(pe, "sections", []) or []:
        name = section.Name.rstrip(b"\x00").decode("ascii", errors="replace").lower()
        if name in PACKER_SECTIONS:
            packed_names.append(name)
        raw = section.get_data()
        if len(raw) > 4096 and entropy(raw) > 7.2:
            high_entropy.append(name or "?")
    if packed_names or high_entropy:
        evidence = [f"section {n}" for n in packed_names] + [
            f"high-entropy section {n}" for n in high_entropy
        ]
        ctx.add(
            "file.pe_packed",
            "packed or encrypted code (hides its real contents from static analysis)",
            strength=1.0 if packed_names else 0.7,
            where=where,
            evidence=evidence[:10],
        )
