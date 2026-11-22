"""Terminal rendering of an output dict (already defanged and sanitized).

Every value is wrapped in rich `Text`, which never interprets markup, so a
third-party string like "[link=...]" is shown literally instead of executed.
"""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from checker.report.export import sightings_line

VERDICT_STYLES = {
    "Malicious": "bold white on red",
    "Suspicious": "bold black on yellow",
    "Clean": "bold black on green",
    "Unknown": "bold white on grey37",
}
STATUS_STYLES = {
    "ok": "green",
    "not_found": "cyan",
    "skipped": "grey50",
    "rate_limited": "yellow",
    "error": "red",
}


def _t(value: Any, style: str = "") -> Text:
    return Text("" if value is None else str(value), style=style)


def render_text(data: dict[str, Any], console: Console | None = None) -> None:
    console = console or Console()
    ind = data["indicator"]
    verdict = data["verdict"]

    head = Text()
    head.append(f" {verdict.upper()} ", style=VERDICT_STYLES.get(verdict, "bold"))
    head.append(f"  score {data['score']:g}/100  ·  {data['confidence']} confidence\n\n")
    if ind["type"] in ("eml", "file"):
        head.append("Email: " if ind["type"] == "eml" else "File: ", style="bold")
        head.append(str(ind["value"]))
    else:
        head.append("Indicator: ", style="bold")
        head.append(str(ind["value"]))
        kind = ind["type"] + (f", {ind['hash_type']}" if ind["hash_type"] else "")
        head.append(f"  ({kind})")
    head.append("\n\n")
    head.append(str(data["summary"]))
    seen = sightings_line(data.get("sightings"))
    if seen:
        head.append("\n\n")
        head.append(seen, style="magenta")
    console.print(Panel(head, title=_t("Checker-Tool"), border_style="cyan"))
    if data.get("email"):
        _render_email(data["email"], data.get("children") or [], console)
    if data.get("file"):
        _render_file(data["file"], data.get("children") or [], console)

    if data["signals"]:
        table = Table(title=_t("Evidence"), title_justify="left", expand=True)
        table.add_column("Contribution", justify="right", no_wrap=True)
        table.add_column("Signal", no_wrap=True)
        table.add_column("Source", no_wrap=True)
        table.add_column("Detail")
        for sig in data["signals"]:
            contrib = sig["contribution"]
            style = "red" if contrib >= 30 else "yellow" if contrib > 0 else "green"
            table.add_row(
                _t(f"{contrib:+g}", style), _t(sig["id"]), _t(sig["source"]), _t(sig["detail"])
            )
        console.print(table)
    else:
        console.print(_t("No risk signals were raised.", "dim"))

    checks = Table(title=_t("Checks"), title_justify="left", expand=True)
    checks.add_column("Source", no_wrap=True)
    checks.add_column("Status", no_wrap=True)
    checks.add_column("Time", justify="right", no_wrap=True)
    checks.add_column("Details")
    for c in data["checks"]:
        detail = _t(c["message"])
        facts = c.get("facts") or {}
        if facts:
            detail.append("\n" + "; ".join(f"{k}: {v}" for k, v in facts.items()), style="dim")
        timing = "cache" if c["cached"] else f"{c['duration_ms']} ms"
        checks.add_row(
            _t(c["source"]), _t(c["status"], STATUS_STYLES.get(c["status"], "")), _t(timing), detail
        )
    console.print(checks)

    for note in data["notes"]:
        console.print(_t(f"Note: {note}", "yellow"))
    console.print(_t(data["disclaimer"], "dim italic"))


AUTH_STYLES = {"pass": "green", "fail": "red", "softfail": "yellow"}


def _render_email(email: dict[str, Any], children: list[dict[str, Any]], console: Console) -> None:
    info = Table(title=_t("Message"), title_justify="left", expand=True, show_header=False)
    info.add_column("Field", style="bold", no_wrap=True)
    info.add_column("Value")
    sender = email.get("from_address") or ""
    if email.get("from_name"):
        sender = f"{email['from_name']} <{sender}>"
    auth = email.get("auth") or {}
    auth_text = Text()
    for method in ("spf", "dkim", "dmarc"):
        value = auth.get(method) or "none"
        auth_text.append(f"{method.upper()} ", style="bold")
        auth_text.append(f"{value}   ", style=AUTH_STYLES.get(value, "grey50"))
    if auth.get("source") != "none":
        auth_text.append("verified" if auth.get("verified") else "unverified", style="dim")
    rows = [
        ("Subject", email.get("subject")),
        ("From", sender),
        ("Reply-To", email.get("reply_to")),
        ("Return-Path", email.get("return_path")),
        ("Date", email.get("date")),
        ("Sending IP", email.get("sender_ip")),
        ("Origin IP", email.get("origin_ip")),
        ("Mailer", email.get("mailer")),
    ]
    for label, value in rows:
        if value:
            info.add_row(_t(label), _t(value))
    info.add_row(_t("Auth"), auth_text)
    console.print(info)

    if email.get("attachments"):
        atts = Table(
            title=_t("Attachments (hashed, never opened)"), title_justify="left", expand=True
        )
        for col in ("Name", "Type", "Size", "SHA256", "Flags"):
            atts.add_column(col, overflow="fold")
        for att in email["attachments"]:
            kind = att["content_type"] + (
                f" / {att['detected_type']}" if att.get("detected_type") else ""
            )
            atts.add_row(
                _t(att.get("filename") or "(unnamed)"),
                _t(kind),
                _t(att["size"]),
                _t(att["sha256"]),
                _t(", ".join(att.get("flags") or []), "yellow"),
            )
        console.print(atts)

    links = email.get("links") or []
    if links:
        table = Table(
            title=_t(f"Links ({len(links)}, none opened)"), title_justify="left", expand=True
        )
        table.add_column("URL", overflow="fold")
        table.add_column("Note", overflow="fold")
        for link in links[:20]:
            note = Text()
            if link.get("mismatch"):
                note.append(f"text shows {link.get('text_domain')}", style="red")
            elif link.get("unwrapped_from"):
                note.append(f"unwrapped from {link['unwrapped_from']}", style="dim")
            table.add_row(_t(link["url"]), note)
        console.print(table)
        if len(links) > 20:
            console.print(_t(f"… {len(links) - 20} more link(s) in the JSON output.", "dim"))

    _render_children(children, "Indicators found in the email", console)


def _render_children(children: list[dict[str, Any]], title: str, console: Console) -> None:
    if children:
        table = Table(title=_t(title), title_justify="left", expand=True)
        for col in ("Verdict", "Score", "Type", "Indicator"):
            table.add_column(col, overflow="fold")
        for child in children:
            verdict = child["verdict"]
            table.add_row(
                _t(verdict, VERDICT_STYLES.get(verdict, "")),
                _t(f"{child['score']:g}"),
                _t(child["indicator"]["type"]),
                _t(child["indicator"]["value"]),
            )
        console.print(table)


def _render_file(info: dict[str, Any], children: list[dict[str, Any]], console: Console) -> None:
    table = Table(title=_t("File (never executed or uploaded)"), title_justify="left",
                  expand=True, show_header=False)  # fmt: skip
    table.add_column("Field", style="bold", no_wrap=True)
    table.add_column("Value", overflow="fold")
    rows = [
        ("Name", info.get("filename")),
        ("Size", f"{info['size']:,} bytes"),
        ("Type", info.get("detected_type")),
        ("SHA256", info["sha256"]),
        ("MD5", info["md5"]),
        ("Sandbox", info.get("sandbox_note") or info.get("sandbox")),
    ]
    for key, value in (info.get("facts") or {}).items():
        rows.append((key.replace("_", " "), value))
    for label, value in rows:
        if value not in (None, ""):
            table.add_row(_t(label), _t(value))
    console.print(table)

    yara = info.get("yara") or []
    if yara:
        matches = Table(title=_t("YARA matches"), title_justify="left", expand=True)
        for col in ("Rule", "Score", "Where", "Description"):
            matches.add_column(col, overflow="fold")
        for m in yara[:20]:
            matches.add_row(_t(m["rule"]), _t(m.get("score")), _t(m.get("where") or "file"),
                            _t(m.get("description")))  # fmt: skip
        console.print(matches)

    members = info.get("members") or []
    if members:
        items = Table(title=_t(f"Inside ({len(members)} item(s), never executed)"),
                      title_justify="left", expand=True)  # fmt: skip
        for col in ("Path", "Type", "Size", "Flags"):
            items.add_column(col, overflow="fold")
        for m in members[:30]:
            items.add_row(_t(m["path"]), _t(m.get("detected_type")), _t(f"{m['size']:,}"),
                          _t(", ".join(m.get("flags") or []), "yellow"))  # fmt: skip
        console.print(items)

    if info.get("code_preview"):
        console.print(Panel(_t(info["code_preview"][:3000]), title=_t("Code excerpt (defanged)"),
                            border_style="grey50"))  # fmt: skip
    _render_children(children, "Indicators found in the file", console)
