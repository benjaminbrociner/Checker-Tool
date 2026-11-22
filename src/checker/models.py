"""Core data models shared by detection, checkers, scoring and reporting."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

# Facts are small, display-only key/value pairs. Keeping them scalar makes them
# trivially safe to sanitize, defang and render in every output format.
FactValue = str | int | float | bool | None


class IndicatorType(StrEnum):
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    HASH = "hash"
    EMAIL = "email"
    # A whole message (.eml file); never produced by detect(), only by scan_eml().
    EML = "eml"
    # A file (static analysis); never produced by detect(), only by scan_file().
    FILE = "file"


class HashType(StrEnum):
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"


class Indicator(BaseModel):
    """A validated, normalized indicator plus the derived fields checkers need."""

    model_config = ConfigDict(frozen=True)

    raw: str
    value: str
    type: IndicatorType
    hash_type: HashType | None = None
    # URL: hostname; domain: itself; email: the domain part; IP/hash: None.
    host: str | None = None
    # eTLD+1 (e.g. "evil.co.uk"); what registries (RDAP) know about.
    registered_domain: str | None = None
    host_is_ip: bool = False
    # Internal/non-public indicators are never sent to third-party services.
    is_internal: bool = False
    internal_reason: str | None = None


class CheckStatus(StrEnum):
    OK = "ok"  # source returned data about the indicator
    NOT_FOUND = "not_found"  # source answered but has no record
    SKIPPED = "skipped"  # not run (no key, internal indicator, unsupported variant)
    RATE_LIMITED = "rate_limited"
    ERROR = "error"


ANSWERED_STATUSES = frozenset({CheckStatus.OK, CheckStatus.NOT_FOUND})


class Signal(BaseModel):
    """A single piece of evidence raised by a checker.

    Checkers only say *how strongly* a signal fired (0..1); how much it matters
    is decided centrally by the YAML weights, so analysts can tune scoring
    without touching checker code.
    """

    id: str
    source: str
    strength: float = Field(default=1.0, ge=0.0, le=1.0)
    detail: str
    evidence: dict[str, FactValue | list[str]] = Field(default_factory=dict)


class CheckResult(BaseModel):
    source: str
    status: CheckStatus
    message: str = ""
    signals: list[Signal] = Field(default_factory=list)
    # True when the source actually assessed the indicator well enough that
    # "nothing found" is meaningful evidence (e.g. VirusTotal scanned it with
    # many engines). Blocklists that simply don't list something do not vouch.
    vouches: bool = False
    facts: dict[str, FactValue] = Field(default_factory=dict)
    cached: bool = False
    duration_ms: int = 0
    # Local checks (heuristics) don't count towards confidence/coverage.
    external: bool = True


class Verdict(StrEnum):
    CLEAN = "Clean"
    SUSPICIOUS = "Suspicious"
    MALICIOUS = "Malicious"
    UNKNOWN = "Unknown"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class ScoredSignal(BaseModel):
    id: str
    source: str
    detail: str
    evidence: dict[str, Any] = Field(default_factory=dict)
    strength: float
    weight: float
    contribution: float
    attack: list[str] = Field(default_factory=list)  # MITRE ATT&CK technique IDs


class AuthResults(BaseModel):
    """SPF/DKIM/DMARC outcome as recorded by a receiving mail server."""

    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    authserv_id: str | None = None
    header_from: str | None = None  # domain DMARC was evaluated against
    mailfrom: str | None = None  # envelope sender domain (SPF)
    source: str = "none"  # authentication-results | received-spf | none
    # True only when the header came from a server listed in
    # CHECKER_TRUSTED_AUTHSERV_IDS; headers added before your server can be forged.
    verified: bool = False


class ReceivedHop(BaseModel):
    from_host: str | None = None
    by_host: str | None = None
    ip: str | None = None
    timestamp: str | None = None


class EmailLink(BaseModel):
    url: str
    source: str  # html | text
    text: str | None = None  # visible link text (HTML anchors)
    text_domain: str | None = None  # domain the visible text claims to go to
    mismatch: bool = False  # visible text names a different domain than the target
    unwrapped_from: str | None = None  # e.g. "safelinks" when a rewriter was removed


class EmailAttachment(BaseModel):
    filename: str | None = None
    content_type: str
    size: int
    md5: str
    sha1: str
    sha256: str
    detected_type: str | None = None  # from magic bytes, not the (spoofable) name
    inline: bool = False
    flags: list[str] = Field(default_factory=list)


class EmailSummary(BaseModel):
    """What was found in an .eml file. Parsed offline: nothing in it is loaded."""

    filename: str | None = None
    subject: str | None = None
    from_name: str | None = None
    from_address: str | None = None
    reply_to: str | None = None
    return_path: str | None = None
    sender: str | None = None
    to_count: int = 0
    cc_count: int = 0
    date: str | None = None
    message_id: str | None = None
    mailer: str | None = None
    x_originating_ip: str | None = None
    auth: AuthResults = Field(default_factory=AuthResults)
    hops: list[ReceivedHop] = Field(default_factory=list)
    sender_ip: str | None = None  # connecting IP per the receiving server's auth header
    origin_ip: str | None = None  # bottom-most Received IP: claimed, can be forged
    links: list[EmailLink] = Field(default_factory=list)
    remote_images: int = 0
    remote_image_hosts: list[str] = Field(default_factory=list)
    has_html: bool = False
    has_form: bool = False
    body_preview: str = ""
    attachments: list[EmailAttachment] = Field(default_factory=list)
    parts: int = 0
    defects: int = 0
    truncated: bool = False
    lookups: bool = True  # False = offline: extracted indicators were not looked up


class ArchiveMember(BaseModel):
    path: str  # "outer.zip > inner.7z > payload.exe"
    size: int
    sha256: str | None = None  # None when not extracted (encrypted, over budget)
    detected_type: str | None = None
    encrypted: bool = False
    flags: list[str] = Field(default_factory=list)


class YaraMatch(BaseModel):
    rule: str
    namespace: str = ""
    score: int | None = Field(default=None, ge=0, le=100)  # rule's own score (YARA Forge)
    description: str | None = None
    where: str | None = None  # archive member the rule matched in, if not the file itself


class FileSummary(BaseModel):
    """Static analysis of one file. It was never executed and never uploaded."""

    filename: str | None = None
    size: int
    md5: str
    sha1: str
    sha256: str
    detected_type: str | None = None
    # How the parsers were isolated: bwrap | docker | none (not analyzed).
    sandbox: str = "none"
    sandbox_note: str | None = None
    analyzers: list[str] = Field(default_factory=list)
    facts: dict[str, FactValue] = Field(default_factory=dict)
    members: list[ArchiveMember] = Field(default_factory=list)
    yara: list[YaraMatch] = Field(default_factory=list)
    iocs: list[str] = Field(default_factory=list)  # URLs/IPs found inside
    code_preview: str | None = None  # macro / script source excerpt (text only)
    errors: list[str] = Field(default_factory=list)
    lookups: bool = True


class Report(BaseModel):
    indicator: Indicator
    score: float
    verdict: Verdict
    confidence: Confidence
    summary: str
    signals: list[ScoredSignal]
    checks: list[CheckResult]
    notes: list[str] = Field(default_factory=list)
    generated_at: datetime
    tool_version: str
    # .eml scans only: the parsed message and one report per extracted indicator.
    email: EmailSummary | None = None
    file: FileSummary | None = None
    children: list[Report] = Field(default_factory=list)
    history_id: int | None = None  # set when the report was saved to history
    # Earlier local scans of the same IOC (count, first/last seen, verdicts).
    sightings: dict[str, Any] | None = None
