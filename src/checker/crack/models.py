"""Result types for offline cracking (artifact unlock and hash recovery)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

_STRICT = ConfigDict(extra="forbid")


class ArtifactCrackResult(BaseModel):
    model_config = _STRICT

    kind: str  # zip / 7z / office / pdf / unknown
    encrypted: bool = False
    cracked: bool = False
    password: str | None = None
    tried: int = 0
    seconds: float = 0.0
    exhausted: bool = False  # all candidates tried without success
    timed_out: bool = False
    note: str | None = None  # e.g. "AES ZIP: install the pyzipper add-on"


class HashEntry(BaseModel):
    model_config = _STRICT

    raw: str
    # Account name when the line was a dump record ("user:rid:lm:ntlm:::").
    user: str | None = None
    algorithm: str  # detected or chosen (md5 / sha1 / sha256 / ntlm / bcrypt / unknown)
    supported: bool  # the built-in engine can attempt it
    cracked: bool = False
    password: str | None = None
    note: str | None = None


class HashCrackResult(BaseModel):
    model_config = _STRICT

    entries: list[HashEntry] = Field(default_factory=list)
    tried: int = 0
    seconds: float = 0.0
    timed_out: bool = False
    backend: str = "builtin"  # builtin / john
