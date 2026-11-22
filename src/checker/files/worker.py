"""Sandbox worker: `python -I -m checker.files.worker`.

Runs inside bubblewrap/Docker with no network, no home directory and an empty
environment. Before reading any input it:
  * lowers its own hard resource limits (they can't be raised again);
  * moves its real stdout to a private descriptor and points fd 1 at /dev/null,
    so nothing a parser, YARA module or native library prints can corrupt the
    protocol channel.
Modes: "file" (static analysis), "eml" (parse an email and analyze its
attachments), "rules" (compile YARA rules, report the count).
Protocol: see checker.files.protocol.
"""

from __future__ import annotations

import json
import os
import sys
import time
import unicodedata
import warnings
from typing import Any

EXIT_BAD_INPUT = 2
_DROP = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})


def _limit_resources() -> None:
    import resource

    memory = int(os.environ.get("CHECKER_SANDBOX_MEMORY_MB", "1024")) * 1024 * 1024
    cpu = int(os.environ.get("CHECKER_SANDBOX_CPU_SECONDS", "60"))
    limits = {
        resource.RLIMIT_AS: memory,
        resource.RLIMIT_CPU: cpu,
        resource.RLIMIT_CORE: 0,
        resource.RLIMIT_NOFILE: 64,
        # Analysis is in memory; the only writes are to the protocol pipe.
        resource.RLIMIT_FSIZE: 0,
    }
    for which, value in limits.items():
        resource.setrlimit(which, (value, value))
    nproc = int(os.environ.get("CHECKER_SANDBOX_NPROC", "0"))
    if nproc > 0:  # no fork bombs (only set inside the sandbox's own user namespace)
        resource.setrlimit(resource.RLIMIT_NPROC, (nproc, nproc))


def _private_stdout() -> Any:
    """Return a writer for the real stdout; fd 1 now goes to /dev/null."""
    real = os.dup(1)
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, 1)
    os.close(devnull)
    sys.stdout = open(os.devnull, "w")  # noqa: SIM115 - Python-level prints go nowhere too
    return os.fdopen(real, "wb")


# --- output hygiene ----------------------------------------------------------------
def scrub(obj: Any) -> Any:
    """Strip control/format characters from every string (newlines kept)."""
    if isinstance(obj, str):
        return "".join(ch for ch in obj if ch in "\n\t" or unicodedata.category(ch) not in _DROP)
    if isinstance(obj, dict):
        return {scrub(k): scrub(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub(v) for v in obj]
    return obj


def _size(obj: Any) -> int:
    return len(json.dumps(obj, ensure_ascii=False).encode("utf-8"))


def _trim_result(result: dict[str, Any], level: int) -> None:
    """Drop detail in order of least value. Member hashes and YARA hits go last."""
    if level >= 1:
        result["errors"] = result.get("errors", [])[:5]
        if result.get("code_preview"):
            result["code_preview"] = result["code_preview"][:1000]
    if level >= 2:
        for finding in result.get("findings", []):
            finding["evidence"] = finding.get("evidence", [])[:3]
            finding["detail"] = finding["detail"][:300]
        result["iocs"] = result.get("iocs", [])[:50]
    if level >= 3:
        for member in result.get("members", []):
            member["path"] = member["path"][:200]
            member["flags"] = member.get("flags", [])[:5]
        result["findings"] = result.get("findings", [])[:100]
        result["code_preview"] = None
    if level >= 4:
        result["members"] = [m for m in result.get("members", []) if m.get("sha256")][:200]
        result["iocs"] = result.get("iocs", [])[:20]
        result["facts"] = dict(list(result.get("facts", {}).items())[:20])
    result["partial"] = result.get("partial", False) or level >= 2


def fit(response: dict[str, Any], budget: int) -> dict[str, Any]:
    response = scrub(response)
    for level in range(1, 6):
        if _size(response) <= budget:
            return response
        if level == 5:
            break
        results = [response["result"]] if response.get("result") else []
        email = response.get("email")
        if email:
            results += [r for r in email.get("attachments", []) if r]
            summary = email["summary"]
            if level >= 2:
                summary["body_preview"] = summary.get("body_preview", "")[:500]
                summary["hops"] = summary.get("hops", [])[:10]
            if level >= 3:
                summary["links"] = summary.get("links", [])[:100]
        for result in results:
            _trim_result(result, level)
    return {"ok": False, "mode": response.get("mode", "file"), "error": "result too large"}


# --- modes -----------------------------------------------------------------------------
def _analyze_file(data: bytes, name: str | None, request: Any, rules: list[Any],
                  deadline: float, budget_used: int = 0) -> Any:  # fmt: skip
    from checker.files.engine import Context, analyze

    limits = request.limits.model_copy(
        update={"max_total_bytes": max(1, request.limits.max_total_bytes - budget_used)}
    )
    ctx = Context(limits=limits, passwords=list(request.passwords), deadline=deadline)
    ctx.rules = rules
    try:
        analyze(data, name, ctx)
    except MemoryError:
        ctx.error(None, "analysis ran out of memory; results are partial")
        ctx.result.partial = True
    ctx.result.iocs = ctx.iocs
    return ctx


def handle(request: Any, data: bytes, trailer: bytes = b"") -> dict[str, Any]:
    """Run one request. Shared by the sandbox entry point and the test suite.

    trailer: extra stdin bytes after the input (crack mode: the candidate wordlist).
    """
    from checker.files import yarascan
    from checker.files.protocol import RESPONSE_BUDGET

    deadline = time.monotonic() + request.limits.deadline_seconds
    errors: list[str] = []
    rules = yarascan.compile_rules(list(request.rule_files), errors)

    if request.mode == "rules":
        count = sum(1 for compiled in rules for _ in compiled)
        if errors:
            return {"ok": False, "mode": "rules", "error": errors[0]}
        return {"ok": True, "mode": "rules", "rules_count": count}

    if request.mode == "crack":
        from checker.crack.artifacts import crack_artifact, split_candidates

        candidates = list(split_candidates(trailer, request.crack_cap))
        outcome = crack_artifact(data, request.filename, candidates, deadline)
        crack_out: dict[str, Any] = scrub(
            {"ok": True, "mode": "crack", "crack": outcome.model_dump()}
        )
        return crack_out

    if request.mode == "file":
        ctx = _analyze_file(data, request.filename, request, rules, deadline)
        ctx.result.errors = errors + ctx.result.errors
        response = {"ok": True, "mode": "file", "result": ctx.result.model_dump()}
        return fit(response, RESPONSE_BUDGET)

    from checker.eml.parse import InvalidEmailError, parse_eml

    try:
        parsed = parse_eml(
            data,
            filename=request.filename,
            trusted_authserv_ids=list(request.trusted_authserv_ids),
        )
    except InvalidEmailError as exc:
        return {"ok": False, "mode": "eml", "error": f"invalid email: {exc}"}
    passwords = list(dict.fromkeys([*request.passwords, *parsed.passwords]))[:20]
    request = request.model_copy(update={"passwords": passwords})
    results: list[dict[str, Any] | None] = []
    used = 0
    for att, blob in zip(parsed.summary.attachments, parsed.attachment_data, strict=False):
        skip = (att.inline and att.content_type.startswith("image/")) or not blob
        if skip or not request.analyze_attachments or time.monotonic() > deadline:
            results.append(None)
            continue
        ctx = _analyze_file(blob, att.filename, request, rules, deadline, used)
        used += ctx.unpacked
        results.append(ctx.result.model_dump())
    response = {
        "ok": True,
        "mode": "eml",
        "email": {
            "summary": parsed.summary.model_dump(),
            "passwords": parsed.passwords[:20],
            "attachments": results,
        },
    }
    return fit(response, RESPONSE_BUDGET)


def main() -> int:
    _limit_resources()
    out = _private_stdout()
    warnings.simplefilter("ignore")  # library deprecation noise

    def respond(payload: dict[str, Any]) -> None:
        out.write(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
        out.flush()

    from checker.files.protocol import MAX_REQUEST_HEADER, WorkerRequest

    stdin = sys.stdin.buffer
    try:
        request = WorkerRequest.model_validate_json(stdin.readline(MAX_REQUEST_HEADER))
    except ValueError:
        respond({"ok": False, "error": "malformed request header"})
        return EXIT_BAD_INPUT
    data = stdin.read(request.size)
    if len(data) != request.size:
        respond({"ok": False, "mode": request.mode, "error": "input size does not match"})
        return EXIT_BAD_INPUT
    trailer = b""
    if request.mode == "crack":
        from checker.crack.wordlist import MAX_WORDLIST_BYTES

        trailer = stdin.read(MAX_WORDLIST_BYTES + 1)
    elif stdin.read(1):  # other modes: no trailing bytes allowed
        respond({"ok": False, "mode": request.mode, "error": "input size does not match"})
        return EXIT_BAD_INPUT
    try:
        respond(handle(request, data, trailer))
    except Exception as exc:  # last resort: still answer in protocol form
        respond(
            {"ok": False, "mode": request.mode, "error": f"worker failed ({type(exc).__name__})"}
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
