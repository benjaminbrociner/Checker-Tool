"""Messages between the app and the sandboxed worker.

app -> worker (stdin):  one JSON line (WorkerRequest), then the raw input bytes.
worker -> app (stdout): one JSON document (WorkerResponse).

The worker's output is untrusted: if a crafted input compromised a parser, the
attacker controls it. So it is size-capped, strictly validated here (unknown
fields rejected; every number, string and list bounded; no NaN/Infinity) and
later sanitized and defanged like any third-party data.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from checker.models import EmailSummary

MAX_REQUEST_HEADER = 64 * 1024
MAX_RESPONSE_BYTES = 4_000_000
# The worker trims its own answer to fit this (leaving headroom for JSON overhead).
RESPONSE_BUDGET = 3_500_000

Short = Annotated[str, StringConstraints(max_length=300)]
Medium = Annotated[str, StringConstraints(max_length=2000)]
Long = Annotated[str, StringConstraints(max_length=20_000)]
FindingId = Annotated[str, StringConstraints(pattern=r"^file\.[a-z0-9_]{1,60}$")]
Sha256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
BoundedInt = Annotated[int, Field(ge=-(2**53), le=2**53)]
FiniteFloat = Annotated[float, Field(allow_inf_nan=False, ge=-1e15, le=1e15)]
SafeFact = Medium | bool | BoundedInt | FiniteFloat | None

_STRICT = ConfigDict(extra="forbid")


class Limits(BaseModel):
    model_config = _STRICT

    max_depth: int = Field(default=2, ge=0, le=5)  # archive in archive in file
    max_members: int = Field(default=200, ge=1, le=1000)
    max_member_bytes: int = Field(default=50_000_000, ge=1)
    max_total_bytes: int = Field(default=200_000_000, ge=1)  # everything unpacked
    max_ratio: int = Field(default=100, ge=2)  # unpacked/packed; above (and > 10 MB) = bomb
    max_iocs: int = Field(default=100, ge=0, le=1000)
    preview_chars: int = Field(default=4000, ge=0, le=20_000)
    # Seconds of analysis before returning partial results (the hard kill comes later).
    deadline_seconds: float = Field(default=50.0, gt=0, le=600)


class WorkerRequest(BaseModel):
    model_config = _STRICT

    mode: Literal["file", "eml", "rules", "crack"] = "file"
    filename: Short | None = None
    size: int = Field(ge=0, le=500_000_000)
    passwords: list[Short] = Field(default_factory=list, max_length=20)
    # crack mode: candidates stream in after the data; this caps how many are read.
    crack_cap: int = Field(default=50_000, ge=1, le=200_000)
    rule_files: list[Medium] = Field(default_factory=list, max_length=10)
    limits: Limits = Field(default_factory=Limits)
    # eml mode
    trusted_authserv_ids: list[Short] = Field(default_factory=list, max_length=20)
    analyze_attachments: bool = True


class Finding(BaseModel):
    model_config = _STRICT

    id: FindingId
    detail: Medium
    strength: float = Field(default=1.0, ge=0.0, le=1.0, allow_inf_nan=False)
    where: Short | None = None  # archive member / embedded object path
    evidence: list[Short] = Field(default_factory=list, max_length=20)


class Member(BaseModel):
    """An item found inside the file (strict mirror of models.ArchiveMember)."""

    model_config = _STRICT

    path: Annotated[str, StringConstraints(max_length=1000)]
    size: int = Field(ge=0, le=2**53)
    sha256: Sha256 | None = None
    detected_type: Short | None = None
    encrypted: bool = False
    flags: list[Short] = Field(default_factory=list, max_length=20)


class Yara(BaseModel):
    model_config = _STRICT

    rule: Short
    namespace: Short = ""
    score: int | None = Field(default=None, ge=0, le=100)
    description: Short | None = None
    where: Short | None = None


class WorkerResult(BaseModel):
    model_config = _STRICT

    detected_type: Short | None = None
    analyzers: list[Short] = Field(default_factory=list, max_length=50)
    findings: list[Finding] = Field(default_factory=list, max_length=500)
    facts: dict[Short, SafeFact] = Field(default_factory=dict, max_length=60)
    members: list[Member] = Field(default_factory=list, max_length=1000)
    yara: list[Yara] = Field(default_factory=list, max_length=200)
    iocs: list[Medium] = Field(default_factory=list, max_length=1000)
    code_preview: Long | None = None
    errors: list[Medium] = Field(default_factory=list, max_length=100)
    partial: bool = False  # deadline or budget reached; results are incomplete


class EmailResult(BaseModel):
    model_config = _STRICT

    summary: EmailSummary
    passwords: list[Short] = Field(default_factory=list, max_length=20)
    # Aligned with summary.attachments; None = not analyzed (inline image, empty, offline...).
    attachments: list[WorkerResult | None] = Field(default_factory=list, max_length=300)


class CrackResult(BaseModel):
    model_config = _STRICT

    kind: Short
    encrypted: bool = False
    cracked: bool = False
    password: Medium | None = None
    tried: BoundedInt = 0
    seconds: FiniteFloat = 0.0
    exhausted: bool = False
    timed_out: bool = False
    note: Medium | None = None


class WorkerResponse(BaseModel):
    model_config = _STRICT

    ok: bool
    mode: Literal["file", "eml", "rules", "crack"] = "file"
    result: WorkerResult | None = None
    email: EmailResult | None = None
    rules_count: int | None = Field(default=None, ge=0)
    crack: CrackResult | None = None
    error: Medium | None = None
