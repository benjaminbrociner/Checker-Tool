"""YARA scanning (inside the sandbox). Rules are compiled from source per run."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from checker.files.protocol import Yara

if TYPE_CHECKING:
    from checker.files.engine import Context

MATCH_TIMEOUT = 20  # seconds per blob
MAX_MATCHES = 200


def compile_rules(paths: list[str], errors: list[str]) -> list[Any]:
    """Compile each rule file separately so one bad file doesn't disable the others."""
    try:
        import yara
    except ImportError:
        errors.append("yara-python is not installed; YARA scanning skipped")
        return []
    from checker.files.sandbox import disallowed_modules

    compiled = []
    for index, path in enumerate(paths):
        try:
            with open(path, encoding="utf-8") as fh:
                source = fh.read()
            if bad := disallowed_modules(source):
                errors.append(
                    f"YARA rules #{index + 1} import disallowed modules: {', '.join(sorted(bad))}"
                )
                continue
            compiled.append(yara.compile(source=source, includes=False))
        except (yara.Error, OSError, UnicodeDecodeError) as exc:
            errors.append(f"YARA rules #{index + 1} could not be compiled ({type(exc).__name__})")
    return compiled


def _score(meta: dict[str, Any]) -> int | None:
    try:
        value = int(meta.get("score"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return max(0, min(100, value))


def scan(data: bytes, ctx: Context, where: str | None) -> None:
    if not ctx.rules or not data:
        return
    import yara

    for rules in ctx.rules:
        try:
            seconds = max(1, int(min(MATCH_TIMEOUT, ctx.remaining())))
            matches = rules.match(data=data, timeout=seconds)
        except yara.TimeoutError:
            ctx.error(where, "YARA scan timed out")
            continue
        except yara.Error as exc:
            ctx.error(where, f"YARA scan failed ({type(exc).__name__})")
            continue
        for match in matches:
            if len(ctx.result.yara) >= MAX_MATCHES:
                return
            meta = match.meta or {}
            description = meta.get("description")
            ctx.result.yara.append(
                Yara(
                    rule=str(match.rule)[:200],
                    namespace=str(match.namespace)[:100],
                    score=_score(meta),
                    description=str(description)[:300] if description else None,
                    where=where[:300] if where else None,
                )
            )
