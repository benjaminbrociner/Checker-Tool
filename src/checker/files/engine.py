"""Analysis engine (runs INSIDE the sandbox worker only).

`analyze()` identifies a blob by content, runs the matching analyzer, YARA and
IOC extraction, and recurses into containers (archives, documents with
embedded objects, OneNote, HTML-smuggled payloads) within strict budgets:
nesting depth, member count, per-member size and total unpacked bytes.
Nothing is ever executed: every analyzer only reads bytes.
"""

from __future__ import annotations

import hashlib
import math
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from checker.files.protocol import Finding, Limits, Member, WorkerResult
from checker.filetypes import (
    CONTAINER_KINDS,
    DECOY_EXT,
    EXECUTABLE_EXT,
    EXECUTABLE_KINDS,
    RISKY_EXT,
    extension,
    identify,
    mismatch_strength,
)
from checker.models import FactValue

RISKY_KINDS = frozenset({"iso", "onenote", "html", "svg"})
# Right-to-left / directional overrides used to fake extensions ("exe.pdf").
BIDI_CONTROLS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200e\u200f")


class BudgetExceededError(Exception):
    """Unpacking would exceed the configured size/count budget."""


@dataclass
class Context:
    limits: Limits
    passwords: list[str] = field(default_factory=list)
    rules: list[Any] = field(default_factory=list)  # compiled yara.Rules
    result: WorkerResult = field(default_factory=WorkerResult)
    unpacked: int = 0
    member_count: int = 0
    deadline: float = math.inf  # time.monotonic() value; past it, return partial results
    _iocs: dict[str, None] = field(default_factory=dict)
    _per_id: dict[str, int] = field(default_factory=dict)

    # --- recording -------------------------------------------------------
    def add(
        self,
        finding_id: str,
        detail: str,
        strength: float = 1.0,
        where: str | None = None,
        evidence: list[str] | None = None,
    ) -> None:
        # Per-id cap so cheap repeated findings can't crowd out important ones.
        self._per_id[finding_id] = self._per_id.get(finding_id, 0) + 1
        if self._per_id[finding_id] > 20 or len(self.result.findings) >= 500:
            return
        text = f"{where}: {detail}" if where else detail
        self.result.findings.append(
            Finding(
                id=finding_id,
                detail=text[:2000],
                strength=max(0.0, min(1.0, strength)),
                where=where[:300] if where else None,
                evidence=[e[:300] for e in (evidence or [])][:20],
            )
        )

    def fact(self, key: str, value: FactValue, where: str | None) -> None:
        # Facts describe the scanned file itself; members only add findings.
        if where is None and len(self.result.facts) < 60:
            self.result.facts[key[:300]] = value[:2000] if isinstance(value, str) else value

    def ioc(self, value: str) -> None:
        if len(self._iocs) < self.limits.max_iocs:
            self._iocs[value[:2000]] = None

    @property
    def iocs(self) -> list[str]:
        return list(self._iocs)

    def preview(self, label: str, code: str) -> None:
        """Keep the first (most relevant) code excerpt: macro, script, LNK command line."""
        if self.result.code_preview is None and code.strip():
            limit = self.limits.preview_chars
            self.result.code_preview = f"[{label}]\n{code.strip()[:limit]}"

    def error(self, where: str | None, message: str) -> None:
        if len(self.result.errors) < 100:
            self.result.errors.append(f"{where + ': ' if where else ''}{message}"[:2000])

    def ran(self, analyzer: str) -> None:
        if analyzer not in self.result.analyzers:
            self.result.analyzers.append(analyzer)

    def expired(self) -> bool:
        if time.monotonic() <= self.deadline:
            return False
        if not self.result.partial:
            self.result.partial = True
            self.error(None, "time budget reached: results are partial")
        return True

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    # --- budgets -----------------------------------------------------------
    def limit_reached(self) -> bool:
        """True (and noted once) when no more embedded items may be recorded."""
        if self.member_count < self.limits.max_members:
            return False
        if "member_limit" not in self.result.facts:
            self.result.facts["member_limit"] = (
                f"stopped after {self.limits.max_members} embedded items"
            )
            self.result.partial = True
            self.add(
                "file.analysis_truncated",
                f"more than {self.limits.max_members} embedded items: the rest weren't analyzed",
            )
        return True

    def charge(self, size: int) -> None:
        """Account for `size` more unpacked bytes, or raise BudgetExceededError."""
        if (
            size > self.limits.max_member_bytes
            or self.unpacked + size > self.limits.max_total_bytes
        ):
            raise BudgetExceededError
        self.unpacked += size

    def member_budget(self) -> int:
        return max(
            0, min(self.limits.max_member_bytes, self.limits.max_total_bytes - self.unpacked)
        )

    # --- containers --------------------------------------------------------
    def member(
        self,
        content: bytes | None,
        name: str,
        parent: str | None,
        depth: int,
        *,
        size: int | None = None,
        encrypted: bool = False,
        flags: list[str] | None = None,
    ) -> None:
        """Record an item found inside a container and (within budget) analyze it."""
        path = f"{parent} > {name}" if parent else name
        if self.limit_reached():
            return
        self.member_count += 1
        flags = list(flags or [])
        flags += name_flags(name)
        kind = identify(content, name) if content is not None else None
        too_deep = depth > self.limits.max_depth
        if too_deep and kind in CONTAINER_KINDS:
            flags.append("not_opened_nesting_limit")
        self.result.members.append(
            Member(
                path=path[:1000],
                size=len(content) if content is not None else (size or 0),
                sha256=hashlib.sha256(content).hexdigest() if content is not None else None,
                detected_type=kind,
                encrypted=encrypted,
                flags=flags[:20],
            )
        )
        self._member_findings(name, path, kind, flags)
        opened = content is not None and not (too_deep and kind in CONTAINER_KINDS)
        if opened and content is not None and not self.expired():
            analyze(content, name, self, depth, where=path)

    def _member_findings(self, name: str, path: str, kind: str | None, flags: list[str]) -> None:
        ext, _ = extension(name)
        if kind in EXECUTABLE_KINDS or ext in EXECUTABLE_EXT:
            self.add(
                "file.contains_executable",
                f"contains a program/script ({kind or ext})",
                where=path,
            )
        elif kind in RISKY_KINDS or ext in RISKY_EXT:
            self.add(
                "file.contains_risky_file",
                f"contains a {kind or ext} file (often used for phishing/malware)",
                strength=0.6,
                where=path,
            )
        if "path_traversal" in flags:
            self.add(
                "file.archive_path_traversal",
                "entry name escapes the extraction folder ('../' or absolute path)",
                where=path,
            )
        _name_findings(self, name, flags, path)


def name_flags(name: str) -> list[str]:
    flags: list[str] = []
    ext, prev = extension(name)
    if any(ch in BIDI_CONTROLS for ch in name):  # not ZWNJ/ZWJ: normal in Persian, emoji
        flags.append("bidi_name")
    if ext in EXECUTABLE_EXT and prev in DECOY_EXT:
        flags.append("double_extension")
    normalized = name.replace("\\", "/")
    if (
        normalized.startswith("/")
        or "../" in normalized
        or normalized.startswith("..")
        or (len(normalized) > 1 and normalized[1] == ":")
    ):
        flags.append("path_traversal")
    return flags


def _name_findings(ctx: Context, name: str, flags: list[str], where: str | None) -> None:
    if "bidi_name" in flags:
        ctx.add(
            "file.filename_spoofing",
            "name uses invisible/bidi characters to fake its extension",
            where=where,
        )
    if "double_extension" in flags:
        ctx.add(
            "file.double_extension",
            f"name hides a dangerous extension behind a harmless one ({name})",
            where=where,
        )


# --- dispatch ----------------------------------------------------------------
def _analyzers() -> dict[str, Callable[[bytes, str | None, str, Context, int, str | None], None]]:
    # Imported lazily so a missing optional parser only disables its file type.
    from checker.files import archives, lnk, office, onenote, pdf, pe, scripts, web

    return {
        "pe": pe.analyze,
        "ole": office.analyze,
        "ooxml": office.analyze,
        "rtf": office.analyze,
        "vba": office.analyze,
        "pdf": pdf.analyze,
        "script": scripts.analyze,
        "text": scripts.analyze,
        "lnk": lnk.analyze,
        "html": web.analyze,
        "svg": web.analyze,
        "hta": web.analyze,
        "zip": archives.analyze,
        "7z": archives.analyze,
        "gzip": archives.analyze,
        "tar": archives.analyze,
        "onenote": onenote.analyze,
    }


NOT_OPENED = {
    "rar": "RAR archive: listed by hash only (contents not opened)",
    "iso": "disk image: listed by hash only (contents not opened)",
    "cab": "CAB archive: listed by hash only (contents not opened)",
}


def analyze(
    data: bytes, name: str | None, ctx: Context, depth: int = 0, where: str | None = None
) -> str:
    """Analyze one blob (the file, or an item found inside it). Returns its kind."""
    kind = identify(data, name)
    if depth == 0:
        ctx.result.detected_type = kind
        _top_level_name_checks(ctx, name, kind, data)
    handler = _analyzers().get(kind)
    if handler is not None:
        ctx.ran(kind)
        try:
            handler(data, name, kind, ctx, depth, where)
        except BudgetExceededError:
            ctx.result.partial = True
            ctx.add(
                "file.archive_bomb",
                "unpacking stopped: size limits exceeded (possible decompression bomb)",
                where=where,
            )
        except RecursionError:
            ctx.error(where, f"{kind}: structure nested too deeply")
        except MemoryError:
            ctx.error(where, f"{kind}: ran out of memory")
        except Exception as exc:  # a malformed file must never abort the whole analysis
            ctx.error(where, f"{kind} analyzer failed ({type(exc).__name__})")
    elif kind in NOT_OPENED:
        ctx.fact("container", NOT_OPENED[kind], where)

    from checker.files import iocs, yarascan

    if not ctx.expired():
        yarascan.scan(data, ctx, where)
    if kind not in ("zip", "7z", "gzip", "ooxml"):  # compressed bytes have no readable strings
        iocs.extract(data, ctx)
    return kind


def _top_level_name_checks(ctx: Context, name: str | None, kind: str, data: bytes) -> None:
    if not name:
        return
    flags = name_flags(name)
    _name_findings(ctx, name, flags, None)
    ext, _ = extension(name)
    strength = mismatch_strength(ext, kind, data)
    if strength:
        ctx.add(
            "file.type_mismatch",
            f"content is {kind}, not the .{ext} its name claims",
            strength=strength,
        )
