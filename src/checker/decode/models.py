"""Result types for the decode / deobfuscation lab."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

_STRICT = ConfigDict(extra="forbid")


class DecodeStep(BaseModel):
    model_config = _STRICT

    op: str
    label: str
    preview: str = ""  # short preview of this step's output (defanged at the edge)


class FoundIndicator(BaseModel):
    model_config = _STRICT

    value: str
    type: str


class DecodeResult(BaseModel):
    model_config = _STRICT

    decoded: bool  # did any operation change the input?
    recipe: list[DecodeStep] = Field(default_factory=list)
    output: str = ""  # final output as text (may be lossy for binary)
    is_text: bool = True
    output_bytes: int = 0
    binary: bool = False  # final output is mostly non-text (e.g. an embedded file)
    detected_type: str | None = None  # if the final output is a known file type
    indicators: list[FoundIndicator] = Field(default_factory=list)
    note: str | None = None

    @property
    def recipe_str(self) -> str:
        return " → ".join(step.label for step in self.recipe)
