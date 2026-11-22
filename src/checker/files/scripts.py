"""Scripts and text (js/vbs/ps1/bat/hta/...; also LNK command lines and decoded payloads).

Pattern-based: download cradles, encoded PowerShell (decoded and re-scanned),
abuse of built-in Windows tools ("LOLBins"), exfiltration endpoints and
obfuscation. Nothing is executed or de-obfuscated by running it.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import TYPE_CHECKING

from checker.files.iocs import urls_in

if TYPE_CHECKING:
    from checker.files.engine import Context

MAX_TEXT = 5_000_000
_FLAGS = re.IGNORECASE

# Each entry: (pattern, case_sensitive). VBScript/COM names are matched
# case-insensitively (VBScript doesn't care); names that collide with everyday
# code (Python's .execute(), Angular's .run(), a JS downloadFile() helper) are
# deliberately not matched at all.
DOWNLOADER = [
    (r"\.Download(?:String|File|Data)(?:Async)?\s*\(", False),  # WebClient method calls
    (r"\bInvoke-WebRequest\b|\biwr\s+-?\w*\s*https?://|\bInvoke-RestMethod\b", False),
    (r"\bNet\.WebClient\b|\bStart-BitsTransfer\b", False),
    (r"\bMSXML2\.ServerXMLHTTP\b|\bWinHttp\.WinHttpRequest\b", False),
    (r"\bADODB\.Stream\b[\s\S]{0,400}\bSaveToFile\b", False),
]
# Only in real scripts (not README text): "curl https://... | sh" is a normal install line.
SCRIPT_ONLY_DOWNLOADER = [(r"\b(?:curl|wget)(?:\.exe)?\s+[^\n]{0,200}https?://", False)]
EXECUTION = [
    (r"\bWScript\.Shell\b|\bShell\.Application\b|\bShellExecute(?:Ex)?\b", False),
    (r"\bInvoke-Expression\b|(?<![\w-])iex(?![\w-])\s*[\(\$]", False),
    (r"\bnew\s+ActiveXObject\s*\(\s*[\"'](?!(?:Microsoft|Msxml2)\.XMLHTTP)", False),
    (r"\bStart-Process\b|\bcmd(?:\.exe)?\s+/[ckr]\b", False),
    (r"\bExecute(?:Global)?\s*\(?\s*[A-Za-z\"]", True),  # VBScript; not Python's execute()
]
LOLBINS = [
    (r"\bcertutil(?:\.exe)?\b[^\n]{0,200}-(?:urlcache|decode|decodehex)\b", False),
    (r"\bmshta(?:\.exe)?\b[^\n]{0,50}(?:https?:|vbscript:|javascript:)", False),
    (r"\bregsvr32(?:\.exe)?\b[^\n]{0,100}/i:\s*https?:", False),
    (r"\brundll32(?:\.exe)?\b[^\n]{0,100}javascript:", False),
    (r"\bbitsadmin(?:\.exe)?\b[^\n]{0,100}/transfer\b", False),
    (r"\bmsiexec(?:\.exe)?\b[^\n]{0,50}/i\s*https?:", False),
    (r"\bwmic(?:\.exe)?\b[^\n]{0,100}process\s+call\s+create\b", False),
    (r"\bschtasks(?:\.exe)?\b[^\n]{0,50}/create\b", False),
    (r"\breg(?:\.exe)?\s+add\b[^\n]{0,200}\\CurrentVersion\\Run\b", False),
    (
        r"\bSet-MpPreference\b[^\n]{0,100}-Disable|\bAdd-MpPreference\b[^\n]{0,100}-ExclusionPath",
        False,
    ),
]
EXFIL = [
    (r"api\.telegram\.org/bot", False),
    (r"discord(?:app)?\.com/api/webhooks/", False),
    (r"hooks\.slack\.com/services/", False),
]
# PowerShell accepts -, /, en dash and em dash, and any unambiguous prefix of a switch.
_DASH = "[-/\u2013\u2014]"
_HIDDEN_WINDOW = re.compile(
    rf"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{{0,300}}?\s{_DASH}w(?:i(?:n(?:d(?:o(?:w(?:s(?:t(?:y(?:l"
    rf"(?:e)?)?)?)?)?)?)?)?)?)?\s+(?:h(?:i(?:d(?:d(?:e(?:n)?)?)?)?)?|1)\b",
    re.IGNORECASE,
)
_ENCODED_PS = re.compile(
    rf"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{{0,300}}?\s{_DASH}(?:e|ec|en|enc|enco|encod|encode|"
    r"encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|"
    r"encodedcommand)\s+[\"']?([A-Za-z0-9+/]{20,}={0,2})",
    re.IGNORECASE,
)
_LONG_B64 = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")


def _compile(patterns: list[tuple[str, bool]]) -> list[re.Pattern[str]]:
    return [re.compile(p, 0 if case_sensitive else re.IGNORECASE) for p, case_sensitive in patterns]


_DOWNLOADER = _compile(DOWNLOADER)
_SCRIPT_DOWNLOADER = _compile(SCRIPT_ONLY_DOWNLOADER)
_EXECUTION = _compile(EXECUTION)
_LOLBINS = _compile(LOLBINS)
_EXFIL = _compile(EXFIL)


def decode_text(data: bytes) -> str:
    sample = data[:MAX_TEXT]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return sample.decode("utf-16", errors="replace")
    if sample[:1000].count(b"\x00") > 100:
        return sample.decode("utf-16-le", errors="replace")
    return sample.decode("utf-8", errors="replace")


def _hits(patterns: list[re.Pattern[str]], text: str) -> list[str]:
    out = []
    for pattern in patterns:
        match = pattern.search(text)
        if match:
            out.append(" ".join(match.group(0).split())[:120])
    return out


def obfuscation_points(text: str) -> list[str]:
    reasons = []
    if _LONG_B64.search(text):
        reasons.append("long base64 blob")
    if re.search(r"FromBase64String|\batob\s*\(|base64\s+-d", text, _FLAGS):
        reasons.append("base64 decoding")
    if len(re.findall(r"fromCharCode|\[char\]\s*\d|\bchrw?\s*\(\s*\d", text, _FLAGS)) >= 15:
        reasons.append("character-code arithmetic")
    if len(re.findall(r"[\"']\s*\+\s*[\"']", text)) >= 25:
        reasons.append("strings split into many pieces")
    if text.count("^") >= 25 and re.search(r"\bc\^?m\^?d|p\^?o\^?w\^?e\^?r", text, _FLAGS):
        reasons.append("cmd caret escaping")
    if len(re.findall(r"%[^%\s]{1,30}:~-?\d+,-?\d+%", text)) >= 5:
        reasons.append("environment-variable substring tricks")
    if len(re.findall(r"\b_0x[0-9a-f]{4,}\b", text)) >= 20:
        reasons.append("javascript-obfuscator style names")
    if (
        re.search(r"\b(?:eval|Invoke-Expression|iex|Execute(?:Global)?)\b", text, _FLAGS)
        and reasons
    ):
        reasons.append("decodes and then executes code")
    return reasons


def scan_text(
    text: str,
    ctx: Context,
    where: str | None,
    *,
    label: str,
    nested: int = 0,
    obfuscation: bool = True,
    plain_text: bool = False,
) -> None:
    """Pattern scan; also used by the LNK and HTML analyzers.

    `obfuscation=False` when the caller scores obfuscation itself (HTML), so the
    same markers aren't counted twice. `plain_text=True` for files that aren't
    scripts (notes, READMEs): matches there count at reduced strength.
    """
    weight = 0.5 if plain_text else 1.0
    downloads = _hits(_DOWNLOADER, text) + ([] if plain_text else _hits(_SCRIPT_DOWNLOADER, text))
    if downloads:
        ctx.add(
            "file.script_downloader",
            "downloads content from the internet",
            strength=weight,
            where=where,
            evidence=downloads,
        )
    lolbins = _hits(_LOLBINS, text)
    hidden = _HIDDEN_WINDOW.search(text)
    if hidden:
        lolbins.append(" ".join(hidden.group(0).split())[-60:])
    if hits := lolbins:
        ctx.add(
            "file.lolbin_abuse",
            "abuses built-in Windows tools (download, persistence, hiding or disabling defenses)",
            where=where,
            evidence=hits,
        )
    if hits := _hits(_EXECUTION, text):
        ctx.add(
            "file.script_execution",
            "runs commands or other programs",
            strength=weight,
            where=where,
            evidence=hits,
        )
    if hits := _hits(_EXFIL, text):
        ctx.add(
            "file.exfil_endpoint",
            "sends data to a chat-bot/webhook endpoint (common in stealers and phishing kits)",
            where=where,
            evidence=hits,
        )
    reasons = obfuscation_points(text) if obfuscation else []
    if len(reasons) >= 2:
        ctx.add(
            "file.script_obfuscation",
            "obfuscated code: " + ", ".join(reasons),
            strength=min(1.0, len(reasons) / 3),
            where=where,
        )
    for url in urls_in(text.encode("utf-8", errors="ignore")[:MAX_TEXT]):
        ctx.ioc(url)
    if nested < 2:
        _encoded_powershell(text, ctx, where, nested)


def _encoded_powershell(text: str, ctx: Context, where: str | None, nested: int) -> None:
    for match in list(_ENCODED_PS.finditer(text))[:5]:
        blob = match.group(1)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        script = decoded.decode("utf-16-le", errors="replace")
        ctx.add(
            "file.script_encoded_powershell",
            "runs base64-encoded PowerShell (hides the real command)",
            where=where,
            evidence=[" ".join(script.split())[:200]],
        )
        ctx.preview("decoded PowerShell", script)
        inner = f"{where} > decoded PowerShell" if where else "decoded PowerShell"
        scan_text(script, ctx, inner, label="decoded PowerShell", nested=nested + 1)


def analyze(
    data: bytes, name: str | None, kind: str, ctx: Context, depth: int, where: str | None
) -> None:
    text = decode_text(data)
    ctx.fact("script_lines", text.count("\n") + 1, where)
    if kind in ("script", "hta"):
        ctx.preview(f"{kind} source", text)
    scan_text(text, ctx, where, label=kind, plain_text=kind == "text")
