"""Windows shortcuts (.lnk), per MS-SHLLINK. The command line is what matters.

Malicious shortcuts point at cmd/powershell/mshta with arguments, often padded
with whitespace so the Properties dialog hides them, and with a document icon.
"""

from __future__ import annotations

import re
import struct
from typing import TYPE_CHECKING

from checker.files.scripts import scan_text

if TYPE_CHECKING:
    from checker.files.engine import Context

HAS_ID_LIST = 0x01
HAS_LINK_INFO = 0x02
HAS_NAME = 0x04
HAS_RELATIVE_PATH = 0x08
HAS_WORKING_DIR = 0x10
HAS_ARGUMENTS = 0x20
HAS_ICON = 0x40
IS_UNICODE = 0x80
ENV_BLOCK = 0xA0000001
LAUNCHERS = frozenset(
    [
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "mshta.exe",
        "wscript.exe",
        "cscript.exe",
        "rundll32.exe",
        "regsvr32.exe",
        "certutil.exe",
        "bitsadmin.exe",
        "msiexec.exe",
        "forfiles.exe",
        "conhost.exe",
        "curl.exe",
        "schtasks.exe",
        "wmic.exe",
        "cmstp.exe",
        "msbuild.exe",
        "installutil.exe",
        "hh.exe",
    ]
)


class LnkError(ValueError):
    pass


def _u16(data: bytes, off: int) -> int:
    if off + 2 > len(data):
        raise LnkError("truncated")
    return int(struct.unpack_from("<H", data, off)[0])


def _u32(data: bytes, off: int) -> int:
    if off + 4 > len(data):
        raise LnkError("truncated")
    return int(struct.unpack_from("<I", data, off)[0])


def _cstring(data: bytes, off: int, limit: int = 1024) -> str:
    end = data.find(b"\x00", off, off + limit)
    return data[off : end if end != -1 else off + limit].decode("cp1252", errors="replace")


def parse(data: bytes) -> dict[str, str | int | None]:
    if len(data) < 76 or _u32(data, 0) != 0x4C:
        raise LnkError("not a shell link")
    flags = _u32(data, 0x14)
    show = _u32(data, 0x3C)
    off = 76
    info: dict[str, str | int | None] = {"show_command": show, "target": None}
    if flags & HAS_ID_LIST:
        size = _u16(data, off)
        info["idlist_target"] = _idlist_path(data[off + 2 : off + 2 + size])
        off += 2 + size
    if flags & HAS_LINK_INFO:
        size = _u32(data, off)
        link_flags = _u32(data, off + 8)
        base_off = _u32(data, off + 16)
        net_off = _u32(data, off + 20)
        suffix_off = _u32(data, off + 24)
        base = _cstring(data, off + base_off) if link_flags & 0x1 and 0 < base_off < size else ""
        suffix = _cstring(data, off + suffix_off) if 0 < suffix_off < size else ""
        share = ""
        if link_flags & 0x2 and 0 < net_off < size:  # CommonNetworkRelativeLink: UNC/WebDAV
            net = off + net_off
            share = _cstring(data, net + _u32(data, net + 8))
            info["network_share"] = share
        if base:
            info["target"] = base + suffix
        elif share:
            info["target"] = share.rstrip("\\") + ("\\" + suffix if suffix else "")
        off += size
    unicode = bool(flags & IS_UNICODE)
    for flag, key in (
        (HAS_NAME, "name"),
        (HAS_RELATIVE_PATH, "relative_path"),
        (HAS_WORKING_DIR, "working_dir"),
        (HAS_ARGUMENTS, "arguments"),
        (HAS_ICON, "icon"),
    ):
        if flags & flag:
            count = _u16(data, off)
            width = 2 if unicode else 1
            raw = data[off + 2 : off + 2 + count * width]
            if len(raw) < count * width:
                raise LnkError("truncated string")
            info[key] = raw.decode("utf-16-le" if unicode else "cp1252", errors="replace")
            off += 2 + count * width
    # Extra data blocks: the environment-variable block often holds the real target.
    for _ in range(32):
        if off + 8 > len(data):
            break
        size = _u32(data, off)
        if size < 8:
            break
        if _u32(data, off + 4) == ENV_BLOCK and size >= 788:
            env_target = data[off + 268 : off + 788].decode("utf-16-le", "replace").split("\x00")[0]
            info["env_target"] = env_target or _cstring(data, off + 8, 260)
        off += size
    return info


def _idlist_path(idlist: bytes) -> str | None:
    """Rebuild a path from shell items (volume + file-entry short names)."""
    parts: list[str] = []
    pos = 0
    for _ in range(64):
        if pos + 2 > len(idlist):
            break
        size = _u16(idlist, pos)
        if size < 3 or pos + size > len(idlist):
            break
        item = idlist[pos : pos + size]
        kind = item[2]
        if kind == 0x2F and len(item) > 3:  # volume: "C:\"
            parts.append(_cstring(item, 3, 4).rstrip("\\"))
        elif kind & 0x70 == 0x30 and len(item) > 14:  # file entry: 8.3 / ASCII name at +14
            name = _cstring(item, 14, 260)
            if name:
                parts.append(name)
        pos += size
    return "\\".join(parts) or None


def analyze(
    data: bytes, name: str | None, kind: str, ctx: Context, depth: int, where: str | None
) -> None:
    info = parse(data)
    target = str(
        info.get("target")
        or info.get("env_target")
        or info.get("idlist_target")
        or info.get("relative_path")
        or ""
    )
    args = str(info.get("arguments") or "")
    for key in ("target", "env_target", "idlist_target", "network_share", "relative_path",
                "arguments", "icon", "working_dir"):  # fmt: skip
        value = info.get(key)
        if value:
            ctx.fact(f"lnk_{key}", str(value)[:500], where)
    command = f"{target} {args}".strip()
    ctx.preview("shortcut command line", command)

    exe = target.replace("/", "\\").rsplit("\\", 1)[-1].lower()
    share = str(info.get("network_share") or "")
    evidence = [command[:200]]
    if len(args) > 255 or args[:60].isspace() or "   " * 20 in args:
        evidence.append("arguments are padded with whitespace to hide them")
    icon = str(info.get("icon") or "").lower()
    if (
        icon.endswith((".pdf", ".docx", ".doc", ".xlsx", ".jpg", ".png"))
        or "imageres" in icon
        or "shell32" in icon
    ):
        evidence.append(f"uses a document/system icon ({icon[:80]}) to look harmless")
    if info.get("show_command") == 7:
        evidence.append("window starts minimized")
    launcher_in_args = re.search(
        r"(?i)\b(?:powershell|pwsh|mshta|wscript|cscript)\b|\bcmd(?:\.exe)?\s+/[ckr]\b", args
    )
    if share or exe in LAUNCHERS or launcher_in_args:
        ctx.add(
            "file.lnk_command",
            f"shortcut runs {exe or 'a command interpreter'}" + (" with arguments" if args else ""),
            strength=1.0 if args else 0.6,
            where=where,
            evidence=evidence,
        )
    if command:
        scan_text(command, ctx, where, label="shortcut command line")
