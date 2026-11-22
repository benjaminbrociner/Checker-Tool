"""Structured logging to stderr with secret redaction.

stdout is reserved for reports (so `--json` output stays machine-readable).
"""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import MutableMapping
from typing import Any

import structlog

from checker.config import Settings

# Query-string credentials (e.g. Google Safe Browsing's ?key=) in logged URLs.
_QUERY_SECRET_RE = re.compile(r"(?i)([?&](?:key|apikey|api_key|token|auth|auth-key)=)[^&\s]+")


def _make_redactor(secrets: list[str]) -> Any:
    def scrub(text: str) -> str:
        for secret in secrets:
            if secret:
                text = text.replace(secret, "***")
        return _QUERY_SECRET_RE.sub(r"\1***", text)

    def redact(
        _logger: Any, _method: str, event_dict: MutableMapping[str, Any]
    ) -> MutableMapping[str, Any]:
        for key, value in list(event_dict.items()):
            if isinstance(value, str):
                event_dict[key] = scrub(value)
        return event_dict

    return redact


class _StderrLogger:
    """Looks up sys.stderr on every write, so redirected/replaced streams work."""

    def msg(self, message: str) -> None:
        print(message, file=sys.stderr, flush=True)

    log = debug = info = warning = warn = error = critical = exception = fatal = msg


def _stderr_logger_factory(*_args: Any) -> _StderrLogger:
    return _StderrLogger()


def configure_logging(settings: Settings) -> None:
    level = logging.getLevelNamesMapping().get(settings.log_level.upper(), logging.WARNING)
    renderer: Any = (
        structlog.processors.JSONRenderer()
        if settings.log_json
        else structlog.dev.ConsoleRenderer(colors=False)
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.format_exc_info,
            _make_redactor(settings.secret_values()),
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=_stderr_logger_factory,
        cache_logger_on_first_use=False,
    )
    # httpx logs full request URLs at INFO; keep it quiet so keys in query
    # strings can never reach a log line.
    for noisy in ("httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
