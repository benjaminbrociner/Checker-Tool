"""Auto-decode ("magic"): peel apart layered encodings offline.

A bounded best-first search over the decode operations. From the input it tries
each applicable operation, keeps whichever results look more like a payload
(printable text, with IOCs or script keywords), and recurses — so a
base64 → gzip → UTF-16 PowerShell blob comes apart in one shot. Pure Python,
no execution, bounded depth/breadth/output.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from checker.decode.models import DecodeResult, DecodeStep, FoundIndicator
from checker.decode.operations import FUZZY_OPS, OPS_BY_KEY, STRUCTURAL_OPS, Op

MAX_DEPTH = 8
MAX_NODES = 400
MAX_INPUT = 1_000_000  # pasted blobs are small; above this the input is truncated
MIN_GAIN = 0.12  # a decode must improve the "interesting" score by at least this much

_KEYWORDS = re.compile(
    rb"(?i)http|ftp|powershell|cmd|/c |-enc|invoke|iex|downloadstring|wscript|"
    rb"cscript|rundll32|regsvr32|mshta|certutil|bitsadmin|base64|frombase64|eval\(|"
    rb"new-object|webclient|shellcode|\\\\|createobject"
)


def _printable(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if b in (9, 10, 13) or 32 <= b < 127)
    return good / len(data)


def _score(data: bytes) -> float:
    """How much this looks like a revealed payload (higher = more interesting)."""
    if not data:
        return -1.0
    p = _printable(data)
    score = p
    if _KEYWORDS.search(data):
        score += 0.6
    # A mostly-text blob with structure beats random bytes of the same printability.
    if p > 0.85 and (b" " in data or b"\n" in data or b"/" in data):
        score += 0.1
    return score


@dataclass
class _Node:
    data: bytes
    chain: tuple[str, ...]
    score: float
    depth: int = 0


@dataclass
class _Search:
    best: _Node
    seen: set[bytes] = field(default_factory=set)
    nodes: int = 0
    # Binary intermediates a cipher might hide behind (hex → xor, base64 → xor).
    fuzzy_seeds: list[_Node] = field(default_factory=list)


def _try_ops(node: _Node, search: _Search, ops: tuple[Op, ...]) -> list[_Node]:
    children: list[_Node] = []
    for op in ops:
        if search.nodes >= MAX_NODES:
            break
        try:
            if not op.applies(node.data):
                continue
            out = op.decode(node.data)
        except Exception:  # noqa: S112 - a decoder must never crash the search
            continue
        if out is None or not out or out == node.data:
            continue
        digest = hashlib.sha1(out, usedforsecurity=False).digest()
        if digest in search.seen:
            continue
        search.seen.add(digest)
        search.nodes += 1
        child = _Node(out, (*node.chain, op.key), _score(out), node.depth + 1)
        children.append(child)
        if child.score > search.best.score:
            search.best = child
        # A shallow structural decode with no obvious signal yet may be a cipher
        # layer (hex → xor, base64 → xor): remember it for the fallback phase.
        if child.depth <= 2 and not _KEYWORDS.search(out) and len(search.fuzzy_seeds) < 8:
            search.fuzzy_seeds.append(child)
    return children


def _has_signal(data: bytes) -> bool:
    if _KEYWORDS.search(data):
        return True
    from checker.extract import extract_indicators

    return bool(extract_indicators(data.decode("utf-8", "replace"), limit=1))


def _acceptable(node: _Node, root_score: float) -> bool:
    if not node.chain:
        return False
    if node.score >= root_score + MIN_GAIN:
        return True
    # A reliable decode that lands on readable text with a URL/IP/command is worth
    # showing even when the score barely moved (e.g. URL-decoding a command line).
    return _printable(node.data) >= 0.9 and _has_signal(node.data)


def _explore(root_node: _Node, search: _Search, ops: tuple[Op, ...]) -> None:
    """Breadth-covering search over `ops` (structural ops don't explode, so we can
    expand low-scoring binary intermediates — e.g. base64 → gzip bytes — too)."""
    frontier = [root_node]
    while frontier and search.nodes < MAX_NODES:
        frontier.sort(key=lambda n: (n.depth == 0, n.score), reverse=True)
        node = frontier.pop(0)
        if node.depth >= MAX_DEPTH:
            continue
        frontier.extend(_try_ops(node, search, ops))


def magic(data: bytes) -> DecodeResult:
    data = data[:MAX_INPUT]
    root_score = _score(data)
    root = _Node(data, (), root_score)
    seen = {hashlib.sha1(data, usedforsecurity=False).digest()}

    # Phase 1: reliable structural decoders.
    search = _Search(best=root, seen=set(seen))
    _explore(root, search, STRUCTURAL_OPS)
    if _acceptable(search.best, root_score):
        return _result(data, search.best.chain)

    # Phase 2: fallback ciphers. Try each fuzzy op once on the input AND on any
    # binary dead-end from phase 1 (hex → xor, base64 → xor), then let structural
    # decoders work on the result (xor → base64). Never stack fuzzy on fuzzy.
    best = search.best
    seeds = [root, *search.fuzzy_seeds]
    for seed in seeds:
        for op in FUZZY_OPS:
            if search.nodes >= MAX_NODES:
                break
            try:
                out = op.decode(seed.data)
            except Exception:  # noqa: S112 - fuzzy op may not apply
                continue
            if not out or out == seed.data:
                continue
            search.nodes += 1
            node = _Node(out, (*seed.chain, op.key), _score(out), seed.depth + 1)
            if node.score > best.score:
                best = node
            sub = _Search(best=node, seen=set(seen))
            _explore(node, sub, STRUCTURAL_OPS)
            if sub.best.score > best.score:
                best = sub.best
    if _acceptable(best, root_score):
        return _result(data, best.chain)
    return DecodeResult(decoded=False, output="", output_bytes=0,
                        note="No decoding made the input more readable.")  # fmt: skip


def apply_chain(data: bytes, keys: list[str]) -> DecodeResult:
    """Apply a fixed sequence of operations (manual recipe)."""
    current = data
    applied: list[str] = []
    for key in keys:
        op = OPS_BY_KEY.get(key)
        if op is None:
            return DecodeResult(decoded=False, note=f"Unknown operation: {key}")
        out = op.decode(current)
        if out is None:
            return DecodeResult(
                decoded=bool(applied),
                recipe=_steps(applied, data),
                note=f"'{op.label}' could not be applied at step {len(applied) + 1}.",
                output=_as_text(current)[0],
                output_bytes=len(current),
            )
        current = out
        applied.append(key)
    return _result(data, tuple(applied))


# --- building the result -----------------------------------------------------------
def _rebuild(data: bytes, chain: tuple[str, ...]) -> list[bytes]:
    stages = [data]
    current = data
    for key in chain:
        out = OPS_BY_KEY[key].decode(current)
        if out is None:
            break
        current = out
        stages.append(current)
    return stages


def _steps(chain: list[str] | tuple[str, ...], data: bytes) -> list[DecodeStep]:
    from checker.defang import defang
    from checker.sanitize import clean_text

    stages = _rebuild(data, tuple(chain))[1:]
    steps: list[DecodeStep] = []
    for key, stage in zip(chain, stages, strict=False):
        op = OPS_BY_KEY[key]
        preview = defang(clean_text(_as_text(stage)[0], 160))
        steps.append(DecodeStep(op=key, label=op.label, preview=preview))
    return steps


def _as_text(data: bytes) -> tuple[str, bool]:
    """(text, is_text). Non-text bytes come back as a hex-ish placeholder note."""
    if _printable(data) >= 0.85:
        return data.decode("utf-8", "replace"), True
    return data[:64].hex(), False


def _result(data: bytes, chain: tuple[str, ...]) -> DecodeResult:
    from checker.defang import defang
    from checker.extract import extract_indicators
    from checker.filetypes import sniff
    from checker.sanitize import clean_text

    final = _rebuild(data, chain)[-1]
    text, is_text = _as_text(final)
    kind = sniff(final)
    iocs = [
        FoundIndicator(value=defang(clean_text(f.value, 300)), type=f.kind.value)
        for f in extract_indicators(text if is_text else "", limit=50)
    ]
    return DecodeResult(
        decoded=True,
        recipe=_steps(chain, data),
        output=defang(clean_text(text, 20_000, keep_newlines=True)) if is_text else "",
        is_text=is_text,
        output_bytes=len(final),
        binary=not is_text,
        detected_type=kind if not is_text else None,
        indicators=iocs,
    )
