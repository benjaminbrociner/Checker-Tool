"""Command-line interface.

Exit codes let scripts branch on the verdict without parsing output:
  0 Clean · 10 Suspicious · 20 Malicious · 30 Unknown · 1 error · 2 invalid input
(scan-bulk exits with the worst verdict among its results.)

Output formats (--format): text (default), json, md (ticket summary), csv (IOC
list), stix (STIX 2.1 bundle). --json is kept as a shortcut for --format json.
"""

from __future__ import annotations

import asyncio
import csv
import io
import json
import sys
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table
from rich.text import Text

from checker import APP_NAME, __version__
from checker.aggregate import gather_limited
from checker.config import get_settings
from checker.defang import defang
from checker.detect import InvalidIndicatorError, detect
from checker.eml.parse import InvalidEmailError
from checker.extract import extract_indicators
from checker.files.rules import RulesUpdateError, update_yara_forge
from checker.files.scan import FileTooLargeError
from checker.logging_setup import configure_logging
from checker.maillists import ListUpdateError, update_disposable_list
from checker.models import IndicatorType, Report, Verdict
from checker.pipeline import open_pipeline, open_store
from checker.report.export import EXPORTERS
from checker.report.serialize import report_to_dict
from checker.report.text import render_text
from checker.sanitize import clean_text

EXIT_CODES = {
    Verdict.CLEAN: 0,
    Verdict.SUSPICIOUS: 10,
    Verdict.MALICIOUS: 20,
    Verdict.UNKNOWN: 30,
}
EXIT_ERROR = 1
EXIT_INVALID_INPUT = 2
# Worst first: the order scan-bulk uses to pick its exit code.
SEVERITY = [Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.UNKNOWN, Verdict.CLEAN]
MAX_BULK_TEXT = 1_000_000


class OutputFormat(StrEnum):
    text = "text"
    json = "json"
    md = "md"
    csv = "csv"
    stix = "stix"
    blocklist = "blocklist"
    suricata = "suricata"
    attack = "attack"
    sigma = "sigma"
    yara = "yara"


class Tlp(StrEnum):
    clear = "clear"
    green = "green"
    amber = "amber"
    amber_strict = "amber+strict"
    red = "red"


FormatOpt = Annotated[
    OutputFormat | None,
    typer.Option(
        "--format",
        "-f",
        help="text, json, md (ticket), csv (IOCs), stix, blocklist, suricata, attack "
        "(Navigator layer), sigma (SIEM hunt rules) or yara (hash rule).",
    ),
]
TlpOpt = Annotated[
    Tlp | None,
    typer.Option("--tlp", help="TLP marking for exports (default: CHECKER_TLP)."),
]
JsonOpt = Annotated[bool, typer.Option("--json", help="Same as --format json.")]

app = typer.Typer(
    name="checker",
    help=f"{APP_NAME}: threat triage for URLs, domains, IPs, hashes, emails, .eml and files.",
    add_completion=False,
    no_args_is_help=True,
)
err = Console(stderr=True)


def _setup() -> None:
    configure_logging(get_settings())


async def _scan(indicator: str, forced: IndicatorType | None, use_cache: bool) -> Report:
    async with open_pipeline() as pipeline:
        return await pipeline.scan(indicator, forced_type=forced, use_cache=use_cache)


@app.command()
def scan(
    indicator: Annotated[str, typer.Argument(help="URL, domain, IP, email or hash (defanged OK).")],
    type_: Annotated[
        IndicatorType | None, typer.Option("--type", "-t", help="Skip auto-detection.")
    ] = None,
    json_out: JsonOpt = False,
    fmt: FormatOpt = None,
    raw_iocs: Annotated[
        bool, typer.Option("--raw-iocs", help="Include the un-defanged indicator in JSON.")
    ] = False,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Ignore cached results.")] = False,
    tlp: TlpOpt = None,
) -> None:
    """Assess an indicator and print the verdict with its evidence."""
    _setup()
    try:
        report = asyncio.run(_scan(indicator, type_, not no_cache))
    except InvalidIndicatorError as exc:
        err.print(Text(f"Invalid indicator: {exc}", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT) from None
    except (OSError, ValueError) as exc:
        err.print(Text(f"Error: {exc}", style="red"))
        raise typer.Exit(EXIT_ERROR) from None

    _output(report, _fmt(fmt, json_out), raw_iocs, tlp)


def _fmt(fmt: OutputFormat | None, json_out: bool) -> OutputFormat:
    if fmt is not None and json_out and fmt is not OutputFormat.json:
        err.print(Text("--json and --format disagree; use one of them.", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT)
    return fmt or (OutputFormat.json if json_out else OutputFormat.text)


def _output(report: Report, fmt: OutputFormat, raw_iocs: bool, tlp: Tlp | None = None) -> None:
    from checker.report.export import NEEDS_RAW

    # Blocklists/STIX need the real values; they never put them in descriptive text.
    data = report_to_dict(report, raw_iocs=raw_iocs or fmt.value in NEEDS_RAW)
    marking = tlp.value if tlp else get_settings().tlp
    if marking:
        data["tlp"] = marking
    if fmt is OutputFormat.json:
        sys.stdout.write(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    elif fmt is OutputFormat.text:
        render_text(data)
    else:
        exporter, _, _ = EXPORTERS[fmt.value]
        out = exporter(data)
        sys.stdout.write(out if out.endswith("\n") else out + "\n")
    raise typer.Exit(EXIT_CODES[report.verdict])


def _read_eml(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise InvalidEmailError(f"No such file: {path}")
    with path.open("rb") as fh:
        data = fh.read(limit + 1)  # never read more than the limit into memory
    if len(data) > limit:
        raise InvalidEmailError(f"The file is larger than the {limit // 1_000_000} MB limit.")
    return data


async def _scan_eml(data: bytes, name: str, use_cache: bool, lookups: bool) -> Report:
    async with open_pipeline() as pipeline:
        return await pipeline.scan_eml(data, filename=name, use_cache=use_cache, lookups=lookups)


@app.command("scan-eml")
def scan_eml(
    path: Annotated[Path, typer.Argument(help="Email file (.eml) to analyze.")],
    json_out: JsonOpt = False,
    fmt: FormatOpt = None,
    raw_iocs: Annotated[
        bool, typer.Option("--raw-iocs", help="Include un-defanged indicators in JSON.")
    ] = False,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Ignore cached results.")] = False,
    offline: Annotated[
        bool,
        typer.Option(
            "--offline", help="Analyze locally only: nothing from the email is looked up."
        ),
    ] = False,
    tlp: TlpOpt = None,
) -> None:
    """Analyze an email file: headers, links, attachments. Nothing in it is opened or loaded."""
    _setup()
    try:
        data = _read_eml(path, get_settings().max_eml_bytes)
        report = asyncio.run(_scan_eml(data, path.name, not no_cache, not offline))
    except InvalidEmailError as exc:
        err.print(Text(f"Invalid email: {exc}", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT) from None
    except (OSError, ValueError) as exc:
        err.print(Text(f"Error: {exc}", style="red"))
        raise typer.Exit(EXIT_ERROR) from None
    _output(report, _fmt(fmt, json_out), raw_iocs, tlp)


def _read_limited(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise FileNotFoundError(f"No such file: {path}")
    with path.open("rb") as fh:
        data = fh.read(limit + 1)  # never more than the limit into memory
    if len(data) > limit:
        raise FileTooLargeError(f"The file is larger than the {limit // 1_000_000} MB limit.")
    return data


async def _scan_file(
    data: bytes, name: str, use_cache: bool, lookups: bool, passwords: list[str]
) -> Report:
    async with open_pipeline() as pipeline:
        return await pipeline.scan_file(
            data, filename=name, use_cache=use_cache, lookups=lookups, passwords=passwords
        )


@app.command("scan-file")
def scan_file(
    path: Annotated[Path, typer.Argument(help="File to analyze (any type).")],
    json_out: JsonOpt = False,
    fmt: FormatOpt = None,
    raw_iocs: Annotated[
        bool, typer.Option("--raw-iocs", help="Include un-defanged indicators in JSON.")
    ] = False,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Ignore cached results.")] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="Local analysis only: nothing is looked up.")
    ] = False,
    password: Annotated[
        list[str] | None,
        typer.Option(
            "--password",
            "-p",
            help="Password for an encrypted archive/document (repeatable; tried before "
            "infected/malware/virus).",
        ),
    ] = None,
    tlp: TlpOpt = None,
) -> None:
    """Static analysis in a sandbox. Never executed or uploaded: only hashes are looked up."""
    _setup()
    settings = get_settings()
    try:
        data = _read_limited(path, settings.max_file_bytes)
        report = asyncio.run(
            _scan_file(data, path.name, not no_cache, not offline, list(password or []))
        )
    except (FileNotFoundError, FileTooLargeError) as exc:
        err.print(Text(f"Invalid file: {exc}", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT) from None
    except (OSError, ValueError) as exc:
        err.print(Text(f"Error: {exc}", style="red"))
        raise typer.Exit(EXIT_ERROR) from None
    _output(report, _fmt(fmt, json_out), raw_iocs, tlp)


async def _scan_bulk(found: list[Any], use_cache: bool) -> list[Report | str]:
    async with open_pipeline() as pipeline:

        async def one(value: str, kind: IndicatorType) -> Report | str:
            try:
                return await pipeline.scan(value, forced_type=kind, use_cache=use_cache)
            except InvalidIndicatorError as exc:
                return str(exc)

        jobs = [partial(one, f.value, f.kind) for f in found]
        return await gather_limited(jobs)  # type: ignore[arg-type, return-value]


def _candidates(settings: Any, wordlist: Path | None, context: list[str], passwords: list[str]):  # type: ignore[no-untyped-def]
    from checker.crack import wordlist as wl

    return wl.build_candidates(
        explicit=passwords,
        context=context,
        wordlist=wordlist or settings.crack_wordlist,
        cap=settings.crack_max_candidates,
    )


@app.command("crack")
def crack(
    path: Annotated[Path, typer.Argument(help="Password-protected file (ZIP, 7z, Office, PDF).")],
    wordlist: Annotated[
        Path | None, typer.Option("--wordlist", "-w", help="Extra wordlist (rockyou etc.).")
    ] = None,
    context: Annotated[
        list[str] | None,
        typer.Option("--context", "-c", help="Hint words (company, sender) to build guesses."),
    ] = None,
    password: Annotated[
        list[str] | None, typer.Option("--password", "-p", help="Try this exact password first.")
    ] = None,
    json_out: JsonOpt = False,
) -> None:
    """Unlock a password-protected artifact offline (nothing is sent anywhere)."""
    _setup()
    settings = get_settings()
    try:
        data = _read_limited(path, settings.max_file_bytes)
    except (FileNotFoundError, FileTooLargeError) as exc:
        err.print(Text(f"Invalid file: {exc}", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT) from None
    from checker.crack.service import unlock_artifact

    cands = _candidates(settings, wordlist, [*(context or []), path.name], password or [])
    result = asyncio.run(unlock_artifact(settings, data, path.name, cands))
    if json_out:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
    else:
        _print_crack(path.name, result)
    if result.kind == "error":  # the file was never inspected (no sandbox, or a failure)
        raise typer.Exit(EXIT_ERROR)
    if not result.encrypted:
        raise typer.Exit(EXIT_CODES[Verdict.CLEAN])
    raise typer.Exit(
        EXIT_CODES[Verdict.CLEAN] if result.cracked else EXIT_CODES[Verdict.SUSPICIOUS]
    )


def _print_crack(name: str, result: Any) -> None:
    console = Console()
    password = clean_text(result.password or "", 300)
    if result.kind == "error":
        console.print(Text(f"{name}: could not inspect — {result.note or 'unknown error'}", "red"))
        return
    if not result.encrypted:
        console.print(Text(f"{name}: not password-protected ({result.kind}).", style="yellow"))
        return
    if result.cracked:
        console.print(Text(f"✓ {name}: password is ", style="green") + Text(password, "bold"))
        console.print(
            Text(f"  ({result.kind}, {result.tried} tried in {result.seconds:g}s)", "dim")
        )
    else:
        why = "timed out" if result.timed_out else "exhausted the wordlist"
        console.print(Text(f"✗ {name}: not cracked ({why}, {result.tried} tried).", style="red"))
    if result.note:
        console.print(Text(f"  Note: {result.note}", style="yellow"))


@app.command("crack-hash")
def crack_hash(
    source: Annotated[
        str, typer.Argument(help="A hash, or a file of hashes (one per line), or - for stdin.")
    ],
    wordlist: Annotated[
        Path | None, typer.Option("--wordlist", "-w", help="Extra wordlist (rockyou etc.).")
    ] = None,
    context: Annotated[
        list[str] | None, typer.Option("--context", "-c", help="Hint words for guesses.")
    ] = None,
    json_out: JsonOpt = False,
) -> None:
    """Crack password hashes offline (MD5/SHA/NTLM built in; bcrypt etc. via the John add-on)."""
    _setup()
    settings = get_settings()
    hashes = _read_hashes(source)
    if not hashes:
        err.print(Text("No hashes given.", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT)
    from checker.crack.service import crack_hashes_sync

    cands = _candidates(settings, wordlist, context or [], [])
    result = crack_hashes_sync(
        hashes, cands, timeout=settings.crack_timeout, wordlist=wordlist or settings.crack_wordlist
    )
    if json_out:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
    else:
        table = Table(title=Text(f"{len(result.entries)} hash(es) · {result.backend}"))
        for col in ("Algorithm", "Status", "Password", "User", "Hash"):
            table.add_column(col)
        for e in result.entries:
            label = e.note or "not found"
            status = Text("cracked", "green") if e.cracked else Text(label, "yellow")
            table.add_row(
                Text(e.algorithm),
                status,
                Text(e.password or ""),
                Text(clean_text(e.user or "", 64)),
                Text(e.raw[:48]),
            )
        Console().print(table)
    raise typer.Exit(
        EXIT_CODES[Verdict.MALICIOUS if any(e.cracked for e in result.entries) else Verdict.UNKNOWN]
    )


def _read_hashes(source: str) -> list[str]:
    if source == "-":
        text = sys.stdin.read(1_000_000)
    else:
        path = Path(source)
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")[:1_000_000]
        else:
            text = source  # a single hash on the command line
    return [ln.strip() for ln in text.splitlines() if ln.strip()]


@app.command("addons")
def addons_cmd() -> None:
    """Show every optional tool, grouped, with the one-line command to enable each."""
    from checker.addons import addons

    table = Table(title=Text("Optional tools (offline; Checker-Tool needs none of them)"))
    for col in ("Group", "Tool", "Installed", "Adds", "Install"):
        table.add_column(col, overflow="fold")
    last_cat = None
    for a in addons():
        cat = a.category if a.category != last_cat else ""
        last_cat = a.category
        install = "  ".join(a.install)
        if a.note:
            install += f"  ({a.note})"
        table.add_row(
            Text(cat),
            Text(a.name),
            Text("yes", "green") if a.available else Text("no", "yellow"),
            Text(a.unlocks),
            Text(install, style="dim" if a.available else "bold"),
        )
    Console().print(table)


async def _scan_values(values: list[str], use_cache: bool) -> list[Report | str]:
    async with open_pipeline() as pipeline:

        async def one(value: str) -> Report | str:
            try:
                return await pipeline.scan(value, use_cache=use_cache)
            except InvalidIndicatorError as exc:
                return str(exc)

        jobs = [partial(one, v) for v in values]
        return await gather_limited(jobs)  # type: ignore[arg-type, return-value]


class Visibility(StrEnum):
    unlisted = "unlisted"
    private = "private"
    public = "public"


@app.command("submit")
def submit_cmd(
    url: Annotated[str, typer.Argument(help="URL (or domain) to actively scan via urlscan.io.")],
    visibility: Annotated[
        Visibility,
        typer.Option(
            "--visibility", help="urlscan visibility (unlisted keeps it off the public feed)."
        ),
    ] = Visibility.unlisted,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Skip the confirmation prompt.")] = False,
    json_out: JsonOpt = False,
) -> None:
    """ACTIVE lookup (NOT passive): ask urlscan.io to scan a URL — its browser visits the target.

    Disabled unless CHECKER_ALLOW_ACTIVE_SUBMIT=true. Use for a URL nobody has scanned yet.
    """
    _setup()
    from checker.active.submit import WARNING, ActiveSubmitError, submit_url

    try:
        indicator = detect(url)
    except InvalidIndicatorError as exc:
        err.print(Text(f"Invalid URL: {exc}", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT) from None
    if indicator.type not in (IndicatorType.URL, IndicatorType.DOMAIN):
        err.print(Text("submit takes a URL or domain.", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT)

    err.print(Text(f"⚠ {WARNING}", style="yellow"))
    if not yes:
        typer.confirm("Proceed with the active scan?", abort=True)
    try:
        result = asyncio.run(
            submit_url(get_settings(), indicator.value, visibility=visibility.value)
        )
    except ActiveSubmitError as exc:
        err.print(Text(f"Active lookup failed: {exc}", style="red"))
        raise typer.Exit(EXIT_ERROR) from None
    except Exception as exc:  # network etc.
        err.print(Text(f"Active lookup failed ({type(exc).__name__}).", style="red"))
        raise typer.Exit(EXIT_ERROR) from None

    if json_out:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
        raise typer.Exit(0)
    console = Console()
    console.print(Text(f"Submitted ({result.visibility}) → {result.result_url}", "bold"))
    if result.ready:
        verdict = Text("malicious", "red") if result.malicious else Text("no verdict", "dim")
        console.print(Text("urlscan verdict: ") + verdict + Text(f" (score {result.score})", "dim"))
        if result.page_title:
            console.print(Text(f"  page: {defang(result.page_title)}", "dim"))
        if result.screenshot_url:
            console.print(Text(f"  screenshot: {result.screenshot_url}"))
        contacted = [*result.contacted_domains, *result.contacted_ips]
        if contacted:
            console.print(
                Text(f"  target contacted {len(contacted)} host(s); scan them passively:", "dim")
            )
            for host in contacted[:20]:
                console.print(Text(f"    {defang(host)}"))
    else:
        console.print(Text(result.note or "Result not ready yet.", "yellow"))
    raise typer.Exit(0)


@app.command("alert")
def alert_cmd(
    source: Annotated[
        str, typer.Argument(help="Alert file (JSON/CEF/LEEF/syslog), or - for stdin.")
    ],
    json_out: JsonOpt = False,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Ignore cached results.")] = False,
    no_scan: Annotated[
        bool, typer.Option("--no-scan", help="Only extract indicators; don't scan them.")
    ] = False,
) -> None:
    """Parse a SIEM/SOAR alert, pull out its indicators, and triage them."""
    _setup()
    from checker.alerts.parse import parse_alert
    from checker.alerts.triage import overall_verdict, recommended_actions

    text = _read_blob(source).decode("utf-8", "replace")
    if not text.strip():
        err.print(Text("The alert is empty.", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT)
    parsed = parse_alert(text)
    results: list[Report | str] = []
    if not no_scan and parsed.indicators:
        results = asyncio.run(_scan_values([i.value for i in parsed.indicators], not no_cache))
    padded: list[Report | str | None] = list(results) or [None] * len(parsed.indicators)

    if json_out:
        rows = [
            {**ind.model_dump(), **_verdict_fields(res)}
            for ind, res in zip(parsed.indicators, padded, strict=True)
        ]
        verdict = overall_verdict(
            [Verdict(r["verdict"]) for r in rows if r.get("verdict") in Verdict._value2member_map_]
        )
        out = {"alert": parsed.model_dump(), "indicators": rows, "verdict": verdict.value}
        sys.stdout.write(json.dumps(out, indent=2, ensure_ascii=False) + "\n")
        raise typer.Exit(EXIT_CODES[verdict] if not no_scan else 0)

    _print_alert(parsed, padded, overall_verdict, recommended_actions, no_scan)


def _verdict_fields(result: Report | str | None) -> dict[str, Any]:
    if result is None:
        return {}
    if isinstance(result, str):
        return {"verdict": "Error", "score": None, "summary": result}
    return {"verdict": result.verdict.value, "score": result.score, "summary": result.summary}


def _print_alert(
    parsed: Any, results: list[Any], overall: Any, actions: Any, no_scan: bool
) -> None:
    console = Console()
    head = f"{parsed.format.upper()} alert"
    if parsed.name:
        head += f": {parsed.name}"
    console.print(Text(head, style="bold"))
    meta = " · ".join(
        f"{k}: {v}"
        for k, v in (
            ("severity", parsed.severity),
            ("vendor", parsed.vendor),
            ("product", parsed.product),
        )
        if v
    )
    if meta:
        console.print(Text(meta, "dim"))
    for key, val in parsed.fields.items():
        console.print(Text(f"  {key}: ", "dim") + Text(val))
    if not parsed.indicators:
        console.print(Text("No indicators found in the alert.", "yellow"))
        raise typer.Exit(EXIT_CODES[Verdict.UNKNOWN])

    from checker.report.serialize import report_to_dict

    table = Table(title=Text(f"{len(parsed.indicators)} indicator(s)"))
    for col in ("Role", "Type", "Indicator", "Verdict", "Score"):
        table.add_column(col)
    verdicts: list[Verdict] = []
    for ind, res in zip(parsed.indicators, results, strict=True):
        shown = (
            report_to_dict(res)["indicator"]["value"]
            if hasattr(res, "verdict")
            else defang(ind.value)
        )
        vf = _verdict_fields(res)
        if vf.get("verdict") in Verdict._value2member_map_:
            verdicts.append(Verdict(vf["verdict"]))
        table.add_row(
            Text(ind.role or "-"), Text(ind.type), Text(shown),
            Text(str(vf.get("verdict", "—"))),
            Text("" if vf.get("score") in (None, "") else f"{vf['score']:g}"),
        )  # fmt: skip
    console.print(table)
    if not no_scan:
        verdict = overall(verdicts)
        console.print(Text(f"\nOverall: {verdict.value}", style="bold"))
        console.print(Text("Recommended:", "dim"))
        for action in actions(verdict):
            console.print(Text(f"  • {action}"))
        raise typer.Exit(EXIT_CODES[verdict])


@app.command("permutations")
def permutations_cmd(
    domain: Annotated[str, typer.Argument(help="Domain to find typosquats / look-alikes of.")],
    check: Annotated[
        bool, typer.Option("--check", help="Also scan the permutations (passive; rate-limited).")
    ] = False,
    limit: Annotated[
        int, typer.Option("--limit", min=1, max=200, help="Most permutations to scan with --check.")
    ] = 25,
    json_out: JsonOpt = False,
) -> None:
    """Generate domain typosquats / look-alikes (dnstwist-style). Nothing is contacted."""
    _setup()
    from checker.permutations import generate

    perms = generate(domain)
    if not perms:
        err.print(Text("Not a registrable domain.", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT)
    checked: list[tuple[Any, Report | str]] = []
    if check:
        subset = perms[:limit]
        results = asyncio.run(_scan_values([p.domain for p in subset], use_cache=True))
        checked = list(zip(subset, results, strict=True))

    if json_out:
        if check:
            rows = [
                {"domain": p.domain, "fuzzer": p.fuzzer, **_verdict_fields(r)} for p, r in checked
            ]
        else:
            rows = [{"domain": p.domain, "fuzzer": p.fuzzer} for p in perms]
        sys.stdout.write(json.dumps({"domain": domain, "permutations": rows}, indent=2) + "\n")
        raise typer.Exit(0)

    console = Console()
    if not check:
        console.print(Text(f"{len(perms)} look-alike(s) of {domain}:", "bold"))
        table = Table()
        table.add_column("Fuzzer")
        table.add_column("Domain")
        for p in perms:
            table.add_row(Text(p.fuzzer), Text(p.domain))
        console.print(table)
        console.print(Text(f"\nRe-run with --check to scan the first {limit} passively.", "dim"))
        raise typer.Exit(0)

    rank = {v: i for i, v in enumerate(SEVERITY)}

    def _rank(pair: tuple[Any, Report | str]) -> int:
        verdict = getattr(pair[1], "verdict", None)
        return rank.get(verdict, 99) if verdict is not None else 99

    checked.sort(key=_rank)
    table = Table(title=Text(f"{len(checked)} of {len(perms)} look-alikes scanned"))
    for col in ("Fuzzer", "Domain", "Verdict", "Score"):
        table.add_column(col)
    worst_list: list[Verdict] = []
    for p, res in checked:
        vf = _verdict_fields(res)
        if vf.get("verdict") in Verdict._value2member_map_:
            worst_list.append(Verdict(vf["verdict"]))
        table.add_row(
            Text(p.fuzzer), Text(defang(p.domain)),
            Text(str(vf.get("verdict", "—"))),
            Text("" if vf.get("score") in (None, "") else f"{vf['score']:g}"),
        )  # fmt: skip
    console.print(table)
    worst = next((v for v in SEVERITY if v in worst_list), Verdict.UNKNOWN)
    raise typer.Exit(EXIT_CODES[worst])


@app.command("decode")
def decode(
    source: Annotated[str, typer.Argument(help="Encoded text, a file path, or - for stdin.")],
    recipe: Annotated[
        str | None,
        typer.Option("--from", "-f", help="Manual chain, e.g. base64,gzip (else auto-detect)."),
    ] = None,
    json_out: JsonOpt = False,
) -> None:
    """Decode/deobfuscate an encoded payload offline (base64, gzip, XOR, PowerShell -enc, …)."""
    _setup()
    from checker.decode.magic import apply_chain, magic

    raw = _read_blob(source)
    if not raw:
        err.print(Text("Nothing to decode.", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT)
    result = apply_chain(raw, [s.strip() for s in recipe.split(",")]) if recipe else magic(raw)
    if json_out:
        sys.stdout.write(result.model_dump_json(indent=2) + "\n")
        raise typer.Exit(0 if result.decoded else EXIT_CODES[Verdict.UNKNOWN])
    console = Console()
    if not result.decoded and not result.recipe:
        console.print(Text(result.note or "No decoding applied.", style="yellow"))
        raise typer.Exit(EXIT_CODES[Verdict.UNKNOWN])
    console.print(Text("Recipe: ", style="dim") + Text(result.recipe_str or "(none)", "bold"))
    if result.binary:
        console.print(
            Text(f"[binary output: {result.output_bytes} bytes, {result.detected_type}]", "cyan")
        )
    else:
        console.print(Text(result.output or "(empty)"))
    if result.indicators:
        console.print(Text(f"\nIndicators ({len(result.indicators)}):", style="dim"))
        for ind in result.indicators:
            console.print(Text(f"  {ind.type}: ", "dim") + Text(ind.value))
    if result.note:
        console.print(Text(result.note, style="yellow"))
    raise typer.Exit(0)


def _read_blob(source: str) -> bytes:
    if source == "-":
        return sys.stdin.buffer.read(2_000_000)
    path = Path(source)
    if path.is_file():
        return path.read_bytes()[:2_000_000]
    return source.encode("utf-8", "replace")


@app.command("scan-bulk")
def scan_bulk(
    source: Annotated[
        str, typer.Argument(help="Text file with indicators (alert, report, log), or - for stdin.")
    ],
    json_out: JsonOpt = False,
    fmt: FormatOpt = None,
    limit: Annotated[int, typer.Option("--limit", min=1, max=500, help="Most to scan.")] = 50,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Ignore cached results.")] = False,
) -> None:
    """Pull every indicator out of some text (defanged OK) and scan each one."""
    _setup()
    output = _fmt(fmt, json_out)
    if output not in (OutputFormat.text, OutputFormat.json, OutputFormat.csv):
        err.print(Text("scan-bulk supports text, json and csv output.", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT)
    try:
        if source == "-":
            stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
            text = stdin.read(MAX_BULK_TEXT)
        else:
            with Path(source).open(encoding="utf-8", errors="replace") as fh:
                text = fh.read(MAX_BULK_TEXT)
    except OSError as exc:
        err.print(Text(f"Cannot read {source}: {exc.strerror or exc}", style="red"))
        raise typer.Exit(EXIT_INVALID_INPUT) from None
    found = extract_indicators(text, limit=limit)
    if not found:
        err.print(Text("No indicators found in the text.", style="yellow"))
        raise typer.Exit(EXIT_INVALID_INPUT)
    try:
        results = asyncio.run(_scan_bulk(found, not no_cache))
    except (OSError, ValueError) as exc:
        err.print(Text(f"Error: {exc}", style="red"))
        raise typer.Exit(EXIT_ERROR) from None
    rows = [_bulk_row(f.value, f.kind, r) for f, r in zip(found, results, strict=True)]
    if output is OutputFormat.json:
        sys.stdout.write(json.dumps({"items": rows}, indent=2, ensure_ascii=False) + "\n")
    elif output is OutputFormat.csv:
        buf = io.StringIO()
        writer = csv.DictWriter(
            buf, fieldnames=["type", "indicator", "verdict", "score", "summary"]
        )
        writer.writeheader()
        for row in rows:
            writer.writerow({k: _csv_safe(row[k]) for k in writer.fieldnames})
        sys.stdout.write(buf.getvalue())
    else:
        table = Table(title=Text(f"{len(rows)} indicator(s)"))
        for col in ("Verdict", "Score", "Type", "Indicator", "Summary"):
            table.add_column(col)
        for row in rows:
            table.add_row(
                Text(str(row["verdict"])),
                Text("" if row["score"] is None else f"{row['score']:g}"),
                Text(str(row["type"])),
                Text(str(row["indicator"])),
                Text(str(row["summary"])),
            )
        Console().print(table)
    verdicts = {Verdict(r["verdict"]) for r in rows if r["verdict"] in Verdict._value2member_map_}
    worst = next((v for v in SEVERITY if v in verdicts), None)
    raise typer.Exit(EXIT_CODES[worst] if worst else EXIT_INVALID_INPUT)


def _csv_safe(value: Any) -> Any:
    # Formula injection guard for spreadsheet users.
    risky = ("=", "+", "-", "@", "\t", "\r")
    return "'" + value if isinstance(value, str) and value[:1] in risky else value


def _bulk_row(value: str, kind: IndicatorType, result: Report | str) -> dict[str, Any]:
    if isinstance(result, str):
        return {
            "type": kind.value,
            "indicator": defang(clean_text(value, 300)),
            "verdict": "Error",
            "score": None,
            "summary": clean_text(result, 300),
        }
    data = report_to_dict(result)
    return {
        "type": data["indicator"]["type"],
        "indicator": data["indicator"]["value"],
        "verdict": data["verdict"],
        "score": data["score"],
        "summary": data["summary"],
        "history_id": data["history_id"],
    }


@app.command("update-rules")
def update_rules() -> None:
    """Download the YARA Forge "core" rule set (from GitHub) for file analysis."""
    _setup()
    try:
        count = asyncio.run(update_yara_forge(get_settings()))
    except (RulesUpdateError, OSError) as exc:
        err.print(Text(f"Update failed: {exc}", style="red"))
        raise typer.Exit(EXIT_ERROR) from None
    except Exception as exc:  # network errors etc.
        err.print(Text(f"Update failed ({type(exc).__name__}).", style="red"))
        raise typer.Exit(EXIT_ERROR) from None
    Console().print(Text(f"YARA Forge core rules installed: {count} rules."))


@app.command("update-lists")
def update_lists() -> None:
    """Refresh the disposable-email domain list (downloads from GitHub)."""
    _setup()
    try:
        count = asyncio.run(update_disposable_list(get_settings()))
    except (ListUpdateError, OSError) as exc:
        err.print(Text(f"Update failed: {exc}", style="red"))
        raise typer.Exit(EXIT_ERROR) from None
    except Exception as exc:  # network errors etc.
        err.print(Text(f"Update failed ({type(exc).__name__}).", style="red"))
        raise typer.Exit(EXIT_ERROR) from None
    Console().print(Text(f"Disposable-domain list updated: {count} domains."))


@app.command()
def sources() -> None:
    """Show data sources and whether their API keys are configured."""
    _setup()

    async def _status() -> list[dict[str, object]]:
        async with open_pipeline() as pipeline:
            return pipeline.source_status()

    table = Table(title=Text(f"{APP_NAME} data sources"))
    for col in ("Source", "Ready", "Key", "Indicator types"):
        table.add_column(col)
    for src in asyncio.run(_status()):
        ready = Text("yes", "green") if src["configured"] else Text("no key", "yellow")
        table.add_row(
            Text(str(src["display_name"])),
            ready,
            Text(str(src["key_env"] or "not needed")),
            Text(", ".join(src["types"])),  # type: ignore[arg-type]
        )
    Console().print(table)


@app.command("clear-cache")
def clear_cache() -> None:
    """Delete cached API results (scan history is kept)."""
    _setup()
    store = open_store(get_settings())
    if store is None:
        err.print(Text("Cache database is not available.", style="red"))
        raise typer.Exit(EXIT_ERROR)
    store.cache_clear()
    store.close()
    Console().print(Text("Cache cleared."))


@app.command("app")
def launch_app(
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Only start the server.")
    ] = False,
) -> None:
    """Open the interactive HUD (same as the `checker-app` command)."""
    from checker.web.launcher import run

    run(open_window=not no_browser)


_DOCTOR_STYLES = {"ok": "green", "warn": "yellow", "info": "cyan", "error": "red"}
_DOCTOR_MARKS = {"ok": "OK", "warn": "WARN", "info": "info", "error": "FAIL"}


@app.command()
def doctor(
    json_out: Annotated[bool, typer.Option("--json", help="Machine-readable JSON.")] = False,
) -> None:
    """Check this machine: sandbox, API keys, optional tools, storage. Contacts nothing."""
    _setup()
    from checker.doctor import run_doctor

    report = asyncio.run(run_doctor(get_settings()))
    if json_out:
        sys.stdout.write(json.dumps(report.as_dict(), indent=2) + "\n")
        raise typer.Exit(0)
    console = Console()
    head = Text(f"{report.app} {report.version}  ", style="bold")
    head.append("self-check", style="dim")
    console.print(head)
    for group, checks in report.groups.items():
        console.print(Text(f"\n{group.upper()}", style="bold"))
        for c in checks:
            line = Text("  ")
            line.append(f"[{_DOCTOR_MARKS[c.status]:4}] ", style=_DOCTOR_STYLES[c.status])
            line.append(f"{c.name}: ", style="bold")
            line.append(c.detail)
            if c.hint:
                line.append(f"  → {c.hint}", style="dim")
            console.print(line)
    # Exit 0 unless something essential is broken (an 'error' check).
    raise typer.Exit(1 if report.worst == "error" else 0)


@app.command()
def version() -> None:
    """Print the version."""
    Console().print(Text(f"{APP_NAME} {__version__}"))


if __name__ == "__main__":
    app()
