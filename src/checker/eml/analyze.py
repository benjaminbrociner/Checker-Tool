"""Turn a parsed email into evidence (signals) and a prioritized lookup list.

All local: these functions never touch the network.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from checker.detect import psl
from checker.lookalike import parse_brands
from checker.maillists import is_free_provider
from checker.models import (
    CheckResult,
    CheckStatus,
    EmailSummary,
    FactValue,
    IndicatorType,
    Signal,
)

HEADERS_SOURCE = "Email headers"
CONTENT_SOURCE = "Email content"
ATTACHMENTS_SOURCE = "Attachments"
_ADDRESS_IN_TEXT_RE = re.compile(r"[\w.+-]{1,64}@([\w-]{1,63}(?:\.[\w-]{1,63})+)")


def registered(domain: str | None) -> str | None:
    if not domain:
        return None
    return psl()(domain.lower().rstrip(".")).top_domain_under_public_suffix or None


def domain_of(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    return address.rpartition("@")[2].lower()


def _signal(
    source: str,
    signal_id: str,
    detail: str,
    strength: float = 1.0,
    evidence: dict[str, FactValue | list[str]] | None = None,
) -> Signal:
    return Signal(
        id=signal_id,
        source=source,
        strength=max(0.0, min(1.0, strength)),
        detail=detail,
        evidence=evidence or {},
    )


def _result(
    source: str,
    message: str,
    signals: list[Signal],
    facts: dict[str, FactValue],
    vouches: bool = False,
) -> CheckResult:
    return CheckResult(
        source=source,
        status=CheckStatus.OK,
        message=message,
        signals=signals,
        facts={k: v for k, v in facts.items() if v not in (None, "")},
        vouches=vouches,
        external=False,
    )


# --- headers -----------------------------------------------------------------
def header_checks(
    s: EmailSummary,
    *,
    free_params: Mapping[str, Any],
    protected: list[str],
    known_legitimate: list[str],
) -> CheckResult:
    signals: list[Signal] = []
    auth = s.auth
    from_domain = domain_of(s.from_address)
    from_reg = registered(from_domain)
    free = bool(from_domain) and is_free_provider(str(from_domain), from_reg, free_params)
    label = "" if auth.verified else " (unverified header)"

    if auth.source == "none":
        signals.append(
            _signal(
                HEADERS_SOURCE,
                "email.auth_missing",
                "no SPF/DKIM/DMARC results in the headers; sender authenticity unknown",
            )
        )
    if auth.dmarc == "fail":
        signals.append(
            _signal(
                HEADERS_SOURCE,
                "email.dmarc_fail",
                f"DMARC failed for {auth.header_from or from_domain or 'the sender'}{label}",
            )
        )
    if auth.spf in ("fail", "softfail"):
        signals.append(
            _signal(
                HEADERS_SOURCE,
                "email.spf_fail",
                f"SPF {auth.spf}: the sending server isn't authorized for "
                f"{auth.mailfrom or from_domain or 'the sender domain'}{label}",
                strength=1.0 if auth.spf == "fail" else 0.5,
            )
        )
    if auth.dkim == "fail":
        signals.append(_signal(HEADERS_SOURCE, "email.dkim_fail", f"DKIM signature failed{label}"))

    spoof = _display_name_spoof(s.from_name, from_domain, from_reg, protected, known_legitimate)
    if spoof is not None:
        signals.append(spoof)

    reply_domain = domain_of(s.reply_to)
    if s.reply_to and s.from_address and s.reply_to.lower() != s.from_address.lower():
        reply_reg = registered(reply_domain)
        if reply_reg and from_reg and reply_reg != from_reg:
            signals.append(
                _signal(
                    HEADERS_SOURCE,
                    "email.reply_to_mismatch",
                    f"replies go to {s.reply_to}, not the sender's domain ({from_domain})",
                )
            )
        elif free:
            signals.append(
                _signal(
                    HEADERS_SOURCE,
                    "email.reply_to_mismatch",
                    f"replies go to a different {from_domain} account ({s.reply_to})",
                    strength=0.6,
                )
            )

    return_reg = registered(domain_of(s.return_path))
    if return_reg and from_reg and return_reg != from_reg:
        signals.append(
            _signal(
                HEADERS_SOURCE,
                "email.return_path_mismatch",
                f"envelope sender domain ({return_reg}) differs from From ({from_reg})",
            )
        )

    aligned = auth.header_from is None or registered(auth.header_from) == from_reg
    # Only a header your own server added can vouch: anyone can write "dmarc=pass"
    # into a message (CHECKER_TRUSTED_AUTHSERV_IDS marks your server's header verified).
    vouches = (
        auth.verified and auth.dmarc == "pass" and aligned and not free and from_reg is not None
    )
    facts: dict[str, FactValue] = {
        "spf": auth.spf or "none",
        "dkim": auth.dkim or "none",
        "dmarc": auth.dmarc or "none",
        "auth_header": "verified"
        if auth.verified
        else ("unverified" if auth.source != "none" else "absent"),
        "authserv_id": auth.authserv_id,
        "hops": len(s.hops),
    }
    flags = len(signals)
    message = f"{flags} header warning(s)." if flags else "Headers look consistent."
    return _result(HEADERS_SOURCE, message, signals, facts, vouches=vouches)


def _display_name_spoof(
    name: str | None,
    from_domain: str | None,
    from_reg: str | None,
    protected: list[str],
    known_legitimate: list[str],
) -> Signal | None:
    if not name or not from_reg:
        return None
    # "support@paypal.com" <x@evil.example>
    for match in _ADDRESS_IN_TEXT_RE.finditer(name):
        shown_reg = registered(match.group(1))
        if shown_reg and shown_reg != from_reg:
            return _signal(
                HEADERS_SOURCE,
                "email.display_name_spoof",
                f"display name shows {match.group(0)} but the mail comes from {from_domain}",
            )
    if from_reg in {d.lower() for d in known_legitimate}:
        return None
    from_label = psl()(from_reg).domain
    lowered = name.lower()
    for brand in parse_brands(tuple(sorted(set(protected)))):
        if len(brand.label) < 3 or brand.domain == from_reg or brand.label == from_label:
            continue  # the brand itself, or its own country domain (dhl.de)
        if re.search(rf"(?<![a-z0-9]){re.escape(brand.label)}(?![a-z0-9])", lowered):
            return _signal(
                HEADERS_SOURCE,
                "email.display_name_spoof",
                f"display name mentions '{brand.label}' but the sender is {from_domain}",
                strength=0.7,
                evidence={"brand": brand.domain},
            )
    return None


# --- content -----------------------------------------------------------------
def content_checks(s: EmailSummary) -> CheckResult:
    signals: list[Signal] = []
    mismatched = [link for link in s.links if link.mismatch]
    if mismatched:
        examples = [f"'{m.text_domain}' -> {m.url}" for m in mismatched[:5]]
        first = mismatched[0]
        signals.append(
            _signal(
                CONTENT_SOURCE,
                "email.link_text_mismatch",
                f"link text shows {first.text_domain} but goes to {first.url}"
                + (f" (+{len(mismatched) - 1} more)" if len(mismatched) > 1 else ""),
                evidence={"links": examples},
            )
        )
    if s.has_form:
        signals.append(
            _signal(
                CONTENT_SOURCE,
                "email.html_form",
                "the HTML body contains a form (can submit credentials straight from the email)",
            )
        )
    facts: dict[str, FactValue] = {
        "links": len(s.links),
        "rewritten_links_unwrapped": sum(1 for link in s.links if link.unwrapped_from),
        "remote_images_not_loaded": s.remote_images,
        "html": s.has_html,
    }
    message = (
        f"{len(s.links)} link(s) extracted; nothing was opened." if s.links else "No links found."
    )
    return _result(CONTENT_SOURCE, message, signals, facts)


# --- attachments -------------------------------------------------------------
_FLAG_SIGNALS: dict[str, tuple[str, str]] = {
    "executable": ("email.executable_attachment", "executable or script"),
    "bidi_name": ("email.filename_spoofing", "name uses invisible/bidi characters"),
    "double_extension": ("email.double_extension", "hides a dangerous extension"),
    "type_mismatch": ("email.attachment_type_mismatch", "content doesn't match its extension"),
    "risky_type": ("email.risky_attachment", "file type often used to deliver malware"),
    "encrypted_archive": ("email.risky_attachment", "password-protected archive"),
    "archive": ("email.risky_attachment", "archive"),
}
_FLAG_STRENGTH = {"archive": 0.5}


def attachment_checks(s: EmailSummary, analyzed: set[int] | None = None) -> CheckResult:
    """Name/type flags for attachments that did NOT get full file analysis.

    Analyzed attachments are reported by their own file report (as an extracted
    indicator); flagging them here too would count the same fact twice.
    """
    analyzed = analyzed or set()
    grouped: dict[str, tuple[float, list[str], str]] = {}
    for index, att in enumerate(s.attachments):
        if index in analyzed:
            continue
        name = att.filename or f"(unnamed {att.content_type})"
        for flag in att.flags:
            if flag not in _FLAG_SIGNALS:
                continue
            signal_id, reason = _FLAG_SIGNALS[flag]
            strength = _FLAG_STRENGTH.get(flag, 1.0)
            current = grouped.get(signal_id)
            if current is None:
                grouped[signal_id] = (strength, [name], reason)
            else:
                best, names, best_reason = current
                if name not in names:
                    names.append(name)
                if strength > best:
                    grouped[signal_id] = (strength, names, reason)
                else:
                    grouped[signal_id] = (best, names, best_reason)

    signals = [
        _signal(
            ATTACHMENTS_SOURCE,
            signal_id,
            f"{names[0]}: {reason}" + (f" (+{len(names) - 1} more)" if len(names) > 1 else ""),
            strength=strength,
            evidence={"files": names[:10]},
        )
        for signal_id, (strength, names, reason) in grouped.items()
    ]
    real = [a for a in s.attachments if not a.inline]
    facts: dict[str, FactValue] = {
        "attachments": len(real),
        "inline_parts": len(s.attachments) - len(real),
    }
    message = (
        f"{len(s.attachments)} part(s) hashed; {len(analyzed)} analyzed in the sandbox "
        "(see extracted indicators); nothing was saved or executed."
        if s.attachments
        else "No attachments."
    )
    return _result(ATTACHMENTS_SOURCE, message, signals, facts)


# --- what to look up -----------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Candidate:
    value: str
    kind: IndicatorType
    reason: str
    attachment: int | None = None  # index into summary.attachments (FILE candidates)

    @property
    def payload(self) -> bool:
        """What the email delivers (must be assessed before it can be Clean)."""
        return self.kind in (IndicatorType.URL, IndicatorType.HASH, IndicatorType.FILE)


def lookup_candidates(s: EmailSummary, files: bool = True) -> list[Candidate]:
    """Everything worth looking up, payload first (lookups are rate-limited).

    Order: attachments, sender/Reply-To (cheap, no VirusTotal), misleading
    links, one link per domain, the other links, then relay IPs (context, and
    partly attacker-controlled headers, so last).
    """
    out: list[Candidate] = []
    seen: set[str] = set()

    def add(value: str | None, kind: IndicatorType, reason: str, index: int | None = None) -> None:
        if value and value not in seen:
            seen.add(value)
            out.append(Candidate(value, kind, reason, index))

    for index, att in enumerate(s.attachments):
        # Inline images are logos/signatures: rarely useful, and they'd burn quota.
        if (att.inline and att.content_type.startswith("image/")) or not att.size:
            continue
        reason = f"attachment {att.filename or '(unnamed)'}"
        if files:
            add(att.sha256, IndicatorType.FILE, reason, index)
        else:
            add(att.sha256, IndicatorType.HASH, reason)
    add(s.from_address, IndicatorType.EMAIL, "sender (From)")
    if registered(domain_of(s.reply_to)) != registered(domain_of(s.from_address)):
        add(s.reply_to, IndicatorType.EMAIL, "Reply-To")
    for link in s.links:
        if link.mismatch:
            add(link.url, IndicatorType.URL, "link with misleading text")
    domains_seen: set[str] = set()
    for link in s.links:
        reg = registered(_host(link.url)) or link.url
        if reg not in domains_seen:
            domains_seen.add(reg)
            add(link.url, IndicatorType.URL, "link")
    for link in s.links:
        add(link.url, IndicatorType.URL, "link")
    add(s.sender_ip, IndicatorType.IP, "sending server IP")
    add(s.x_originating_ip, IndicatorType.IP, "X-Originating-IP")
    add(s.origin_ip, IndicatorType.IP, "first Received hop (claimed)")
    return out


def _host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None
