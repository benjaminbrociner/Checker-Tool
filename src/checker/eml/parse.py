"""Offline .eml parser.

The message is hostile input. This module only *reads* it:
  * nothing in it is fetched: links, remote images and tracking pixels are
    listed, never loaded (passive-only rule);
  * HTML is never rendered; links are pulled out with the stdlib tokenizer;
  * attachments are hashed in memory and never written to disk or executed;
  * every collection is capped (parts, links, hops, text) so a crafted file
    can't exhaust memory or CPU.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from email import policy
from email.message import Message
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from fnmatch import fnmatch
from html.parser import HTMLParser
from urllib.parse import parse_qs, unquote, urlsplit

from checker.detect import psl
from checker.filetypes import attachment_flags, sniff
from checker.models import AuthResults, EmailAttachment, EmailLink, EmailSummary, ReceivedHop


class InvalidEmailError(ValueError):
    """The input is not a parseable email message."""


MAX_PARTS = 300
MAX_LINKS = 500
MAX_HOPS = 50
MAX_AUTH_HEADERS = 20
MAX_HTML_CHARS = 2_000_000
MAX_TEXT_CHARS = 1_000_000
PREVIEW_CHARS = 4000
HEADER_MAX = 2000

_HEADER_START_RE = re.compile(
    rb"(?im)^(?:from|received|subject|message-id|date|return-path|mime-version|to|"
    rb"delivered-to|reply-to|sender|authentication-results|x-[a-z0-9-]{1,60}):"
)
_URL_RE = re.compile(r"(?i)\b(?:https?|ftp)://[^\s<>\"'`{}|\\^\[\]]{1,2048}")
_TRAILING_PUNCT = ".,;:!?)]}'\"*"
_BRACKET_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]{3,45})\]")
_FROM_RE = re.compile(r"\bfrom\s+([^\s;()]{1,255})", re.IGNORECASE)
_BY_RE = re.compile(r"\bby\s+([^\s;()]{1,255})", re.IGNORECASE)
# Microsoft: "sender IP is X"; Received-SPF: "client-ip=X"; Gmail: "designates X as permitted".
_CLIENT_IP_RE = re.compile(
    r"(?:sender IP is|client-ip=|designates?)\s*([0-9A-Fa-f:.]{3,45})(?=[\s;)]|$)",
    re.IGNORECASE,
)
_AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
_PROP_RE = re.compile(r"\b(header\.from|smtp\.mailfrom)\s*=\s*([^\s;()]{1,255})", re.IGNORECASE)
_SPF_WORDS = frozenset({"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"})
_DOMAINISH_RE = re.compile(r"(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}", re.IGNORECASE)
_PROOFPOINT_V3_RE = re.compile(r"/v3/__(.+?)__;")


@dataclass
class ParsedEmail:
    summary: EmailSummary
    # Raw attachment names (before sanitizing) for invisible-character checks.
    raw_filenames: list[str | None] = field(default_factory=list)
    # Attachment bytes, aligned with summary.attachments; kept in memory only.
    attachment_data: list[bytes] = field(default_factory=list)
    # Possible archive passwords quoted in the body ("password: 1234").
    passwords: list[str] = field(default_factory=list)


# --- entry point ---------------------------------------------------------------
def parse_eml(
    data: bytes,
    *,
    filename: str | None = None,
    trusted_authserv_ids: list[str] | None = None,
) -> ParsedEmail:
    data = _strip_mbox_line(data)
    if not data.strip():
        raise InvalidEmailError("The file is empty.")
    if not _HEADER_START_RE.search(data[:65536]):
        raise InvalidEmailError("This doesn't look like an email message (.eml).")
    try:
        msg = BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:  # the stdlib parser is lenient; this is a last resort
        raise InvalidEmailError("The message could not be parsed.") from exc

    summary = EmailSummary(filename=_basename(filename))
    _read_headers(msg, summary, trusted_authserv_ids or [])
    raw_names, datas, body = _read_body(msg, summary)
    return ParsedEmail(
        summary=summary,
        raw_filenames=raw_names,
        attachment_data=datas,
        passwords=archive_passwords(f"{summary.subject or ''}\n{body}"),
    )


# Malware mail often ships an encrypted zip with the password in the text.
_PASSWORD_RE = re.compile(
    r"(?i)\b(?:password|passwort|passcode|pass|pwd|kennwort|wachtwoord|mot de passe|"
    r"contrase(?:\u00f1|n)a|senha|haslo|has\u0142o|parola)\b\s*(?:is|ist|est|es|:|=|-)?\s*[:=]?\s*"
    r"[\"'\u201c\u201d\u2018\u2019\u00ab]?([^\s\"'\u201c\u201d\u2018\u2019\u00ab\u00bb<>]{3,32})"
)
DEFAULT_ARCHIVE_PASSWORDS = ("infected", "malware", "virus")


def archive_passwords(text: str, limit: int = 8) -> list[str]:
    found: list[str] = []
    for match in _PASSWORD_RE.finditer(text[:MAX_TEXT_CHARS]):
        candidate = match.group(1).rstrip(".,;:!?)]}")
        if len(candidate) >= 3 and candidate not in found:
            found.append(candidate)
        if len(found) >= limit:
            break
    return found + [p for p in DEFAULT_ARCHIVE_PASSWORDS if p not in found]


def _strip_mbox_line(data: bytes) -> bytes:
    # A single message saved from mbox starts with "From sender date" (no colon).
    if data.startswith(b"From "):
        newline = data.find(b"\n")
        return data[newline + 1 :] if newline != -1 else b""
    return data


def _basename(name: str | None) -> str | None:
    if not name:
        return None
    base = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    return base[:255] or None


# --- headers -----------------------------------------------------------------
def _header(msg: Message, name: str) -> str | None:
    try:
        value = msg.get(name)
        text = None if value is None else str(value)
    except Exception:  # malformed header; skip it rather than fail the analysis
        return None
    if text is None:
        return None
    text = " ".join(text.split())
    return text[:HEADER_MAX] or None


def _headers(msg: Message, name: str, limit: int) -> list[str]:
    try:
        values = msg.get_all(name) or []
    except Exception:
        return []
    out: list[str] = []
    for value in values[:limit]:
        # A malformed header is skipped rather than failing the whole analysis.
        with contextlib.suppress(Exception):
            out.append(" ".join(str(value).split())[: HEADER_MAX * 4])
    return out


def _address(value: str | None) -> tuple[str | None, str | None]:
    """(display name, address) of the first mailbox in a header value."""
    if not value:
        return None, None
    try:
        pairs = getaddresses([value])
    except Exception:
        pairs = [parseaddr(value)]
    for name, addr in pairs:
        addr = addr.strip().strip("<>")
        if "@" in addr:
            local, _, domain = addr.rpartition("@")
            return (name.strip() or None), f"{local}@{domain.lower()}"
    return None, None


def _count_addresses(value: str | None) -> int:
    if not value:
        return 0
    try:
        return sum(1 for _, addr in getaddresses([value]) if "@" in addr)
    except Exception:
        return 0


def global_ip(text: str | None) -> str | None:
    if not text:
        return None
    try:
        ip = ipaddress.ip_address(text.strip().strip("[]"))
    except ValueError:
        return None
    return str(ip) if ip.is_global else None


def _read_headers(msg: Message, s: EmailSummary, trusted: list[str]) -> None:
    s.subject = _header(msg, "Subject")
    s.from_name, s.from_address = _address(_header(msg, "From"))
    s.reply_to = _address(_header(msg, "Reply-To"))[1]
    s.return_path = _address(_header(msg, "Return-Path"))[1]
    s.sender = _address(_header(msg, "Sender"))[1]
    s.to_count = _count_addresses(_header(msg, "To"))
    s.cc_count = _count_addresses(_header(msg, "Cc"))
    s.message_id = _header(msg, "Message-ID")
    s.mailer = _header(msg, "X-Mailer") or _header(msg, "User-Agent")
    s.x_originating_ip = global_ip(_header(msg, "X-Originating-IP"))
    date = _header(msg, "Date")
    s.date = _iso_date(date) or date

    s.hops = [_parse_hop(h) for h in _headers(msg, "Received", MAX_HOPS)]
    s.origin_ip = next((h.ip for h in reversed(s.hops) if global_ip(h.ip)), None)
    s.auth, s.sender_ip = select_auth(
        _headers(msg, "Authentication-Results", MAX_AUTH_HEADERS),
        _headers(msg, "Received-SPF", 5),
        trusted,
    )


def _iso_date(value: str | None) -> str | None:
    if not value:
        return None
    try:
        return parsedate_to_datetime(value).isoformat()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def _parse_hop(text: str) -> ReceivedHop:
    route, sep, when = text.rpartition(";")
    if not sep:
        route, when = text, ""
    from_m = _FROM_RE.search(route)
    by_m = _BY_RE.search(route)
    return ReceivedHop(
        from_host=from_m.group(1).lower() if from_m else None,
        by_host=by_m.group(1).lower() if by_m else None,
        ip=_hop_ip(route),
        timestamp=_iso_date(when.strip()),
    )


def _hop_ip(route: str) -> str | None:
    """The connecting IP of a Received hop.

    "from helo-name (rdns [1.2.3.4])": the bracketed IP inside the parentheses
    is what the receiving server saw; a bracketed HELO name ("from [10.0.0.5]")
    is whatever the sender claimed. Prefer the former, and public over private.
    """
    in_parens = [
        ip for chunk in re.findall(r"\(([^()]*)\)", route) for ip in _BRACKET_IP_RE.findall(chunk)
    ]
    valid: list[str] = []
    for candidate in [*in_parens, *_BRACKET_IP_RE.findall(route)]:
        try:
            valid.append(str(ipaddress.ip_address(candidate)))
        except ValueError:
            continue
    return next((ip for ip in valid if global_ip(ip)), valid[0] if valid else None)


def parse_authentication_results(value: str) -> AuthResults:
    """Parse one Authentication-Results header (RFC 8601; Microsoft omits the authserv-id)."""
    head, sep, rest = value.partition(";")
    authserv: str | None = None
    body = value
    if sep and "=" not in head:
        tokens = head.split()
        authserv = tokens[0].lower()[:255] if tokens else None
        body = rest
    results: dict[str, str] = {}
    for method, result in _AUTH_RE.findall(body):
        key, res = method.lower(), result.lower()
        if key == "dkim":
            # Several signatures: any passing one counts.
            if res == "pass" or "dkim" not in results:
                results["dkim"] = res
        else:
            results.setdefault(key, res)
    props: dict[str, str] = {}
    for prop, prop_value in _PROP_RE.findall(body):
        props.setdefault(prop.lower(), prop_value.rsplit("@", 1)[-1].lower().strip("<>"))
    return AuthResults(
        spf=results.get("spf"),
        dkim=results.get("dkim"),
        dmarc=results.get("dmarc"),
        authserv_id=authserv,
        header_from=props.get("header.from"),
        mailfrom=props.get("smtp.mailfrom"),
        source="authentication-results",
    )


def select_auth(
    auth_headers: list[str], received_spf: list[str], trusted: list[str]
) -> tuple[AuthResults, str | None]:
    """Pick the authentication result to show, plus the connecting IP it recorded.

    The top-most header was added last, normally by your own server. If trusted
    authserv-ids are configured, only a header from one of them is 'verified'.
    """
    chosen: tuple[AuthResults, str] | None = None
    parsed = [(parse_authentication_results(h), h) for h in auth_headers]
    if trusted:
        for auth, text in parsed:
            if auth.authserv_id and any(fnmatch(auth.authserv_id, p.lower()) for p in trusted):
                chosen = (auth.model_copy(update={"verified": True}), text)
                break
    if chosen is None and parsed:
        chosen = parsed[0]
    if chosen is None and received_spf:
        word = received_spf[0].split(None, 1)[0].lower() if received_spf[0].split() else ""
        if word in _SPF_WORDS:
            chosen = (AuthResults(spf=word, source="received-spf"), received_spf[0])
    if chosen is None:
        return AuthResults(), None
    auth, text = chosen
    ip_match = _CLIENT_IP_RE.search(text)
    if ip_match is None and received_spf:
        ip_match = _CLIENT_IP_RE.search(received_spf[0])
    return auth, global_ip(ip_match.group(1)) if ip_match else None


# --- body --------------------------------------------------------------------
class _LinkExtractor(HTMLParser):
    """Collects link targets and anchor text. Never fetches or renders anything."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str | None]] = []
        self.images: list[str] = []
        self.has_form = False
        self.text: list[str] = []
        self.free_text: list[str] = []  # visible text outside links (bare URLs live here)
        self._text_len = 0
        self._skip_depth = 0
        self._anchor_href: str | None = None
        self._anchor_text: list[str] = []

    def _add_link(self, href: str | None, text: str | None = None) -> None:
        if href and len(self.links) < MAX_LINKS * 2:
            self.links.append((href.strip(), text))

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "a":
            self._close_anchor()
            self._anchor_href = a.get("href") or None
            self._anchor_text = []
        elif tag == "area":
            self._add_link(a.get("href"))
        elif tag == "form":
            self.has_form = True
            self._add_link(a.get("action"))
        elif tag == "img":
            if len(self.images) < MAX_LINKS:
                self.images.append(a.get("src", ""))
        elif tag in ("iframe", "frame", "embed"):
            self._add_link(a.get("src"))
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            _, _, target = a.get("content", "").partition("=")
            self._add_link(target.strip(" '\""))
        elif tag in ("script", "style", "head", "title"):
            self._skip_depth += 1
        elif tag in ("br", "p", "div", "tr", "li", "h1", "h2", "h3", "table"):
            self._append_text("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._close_anchor()
        elif tag in ("script", "style", "head", "title") and self._skip_depth:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._skip_depth:
            return
        if self._anchor_href is not None:
            # Anchor text is what the reader *sees*; the href is the real target.
            if sum(map(len, self._anchor_text)) < 500:
                self._anchor_text.append(data)
        elif self._text_len < MAX_TEXT_CHARS:
            self.free_text.append(data)
        self._append_text(data)

    def close(self) -> None:
        super().close()
        self._close_anchor()

    def _append_text(self, data: str) -> None:
        if self._text_len < MAX_TEXT_CHARS:
            self.text.append(data)
            self._text_len += len(data)

    def _close_anchor(self) -> None:
        if self._anchor_href is not None:
            text = " ".join("".join(self._anchor_text).split())[:300] or None
            self._add_link(self._anchor_href, text)
        self._anchor_href = None
        self._anchor_text = []


def _decode_text(part: Message) -> str:
    # get_content() decodes the declared charset; unknown/broken charsets fall back to UTF-8.
    with contextlib.suppress(Exception):
        content = part.get_content()  # type: ignore[attr-defined]
        if isinstance(content, str):
            return content
    payload = part.get_payload(decode=True)
    return payload.decode("utf-8", errors="replace") if isinstance(payload, bytes) else ""


def _read_body(msg: Message, s: EmailSummary) -> tuple[list[str | None], list[bytes], str]:
    plain: list[str] = []
    html_links: list[tuple[str, str | None]] = []
    html_text: list[str] = []
    html_free: list[str] = []
    images: list[str] = []
    raw_names: list[str | None] = []
    datas: list[bytes] = []
    count = 0
    try:
        for part in msg.walk():
            count += 1
            s.defects += len(getattr(part, "defects", []) or [])
            if count > MAX_PARTS:
                s.truncated = True
                break
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            disposition = part.get_content_disposition()
            name = _safe_filename(part)
            if ctype in ("text/plain", "text/html") and disposition != "attachment" and not name:
                text = _decode_text(part)[:MAX_HTML_CHARS]
                if ctype == "text/plain":
                    plain.append(text)
                else:
                    s.has_html = True
                    extractor = _LinkExtractor()
                    try:
                        extractor.feed(text)
                        extractor.close()
                    except Exception:
                        s.defects += 1
                    html_links.extend(extractor.links)
                    images.extend(extractor.images)
                    html_text.append("".join(extractor.text))
                    html_free.append(" ".join(extractor.free_text))
                    s.has_form = s.has_form or extractor.has_form
                continue
            payload = part.get_payload(decode=True)
            data = payload if isinstance(payload, bytes) else b""
            raw_names.append(name)
            datas.append(data)
            s.attachments.append(_attachment(name, ctype, data, disposition == "inline"))
    except RecursionError as exc:
        raise InvalidEmailError("The message is nested too deeply to analyze safely.") from exc
    s.parts = min(count, MAX_PARTS)

    body_text = "\n".join(plain) if plain else "\n".join(html_text)
    s.body_preview = _preview(body_text)
    # Bare URLs typed into the text: the plain part, and the HTML part's visible text
    # (HTML-only mails would otherwise hide them).
    bare = "\n".join([*plain, *html_free])[: MAX_TEXT_CHARS * 2]
    s.links = _collect_links(html_links, bare)
    remote = [i for i in images if i.lower().startswith(("http://", "https://", "//"))]
    s.remote_images = len(remote)
    hosts = {urlsplit(i if not i.startswith("//") else "https:" + i).hostname for i in remote}
    s.remote_image_hosts = sorted(h for h in hosts if h)[:20]
    return raw_names, datas, body_text


def _safe_filename(part: Message) -> str | None:
    try:
        name = part.get_filename()
    except Exception:
        return None
    return name[:1000] if name else None


def _preview(text: str) -> str:
    text = re.sub(r"[ \t\r\f\v]+", " ", text[: PREVIEW_CHARS * 4])
    text = re.sub(r"\n\s*\n+", "\n\n", text).strip()
    return text[:PREVIEW_CHARS]


# --- links -------------------------------------------------------------------
def _normalize_href(href: str) -> str | None:
    href = href.strip()
    lower = href.lower()
    if lower.startswith("//"):
        return "http:" + href
    if lower.startswith(("http://", "https://", "ftp://")):
        return href
    return None  # mailto:, tel:, cid:, #anchors, javascript:, data:


def unwrap(url: str) -> tuple[str, str | None]:
    """Undo link rewriting by mail security gateways, so lookups use the real target."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url, None
    host = (parts.hostname or "").lower()
    query = parse_qs(parts.query)
    if host.endswith("safelinks.protection.outlook.com") and query.get("url"):
        return query["url"][0], "safelinks"
    if host == "urldefense.com":
        match = _PROOFPOINT_V3_RE.search(url)
        if match:
            return match.group(1), "proofpoint"
    if host == "urldefense.proofpoint.com" and query.get("u"):
        decoded = re.sub(
            r"-([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), query["u"][0]
        ).replace("_", "/")
        return decoded, "proofpoint"
    if host in ("www.google.com", "google.com") and parts.path == "/url" and query.get("q"):
        return query["q"][0], "google-redirect"
    return url, None


def _registered(host: str | None) -> str | None:
    if not host:
        return None
    return psl()(host.lower().rstrip(".")).top_domain_under_public_suffix or None


def _url_host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _text_domain(text: str | None) -> str | None:
    """The domain a link's visible text claims, if it looks like a URL or domain."""
    if not text or " " in text.strip():
        return None
    candidate = text.strip().strip("<>()[]")
    if "://" in candidate:
        return _url_host(candidate)
    host = re.split(r"[/:?#]", candidate, maxsplit=1)[0]
    return host.lower() if _DOMAINISH_RE.fullmatch(host) else None


def _clean_url(url: str) -> str:
    url = unquote(url) if url.lower().startswith(("http%3a", "https%3a")) else url
    while url and url[-1] in _TRAILING_PUNCT:
        url = url[:-1]
    return url


def _collect_links(html_links: list[tuple[str, str | None]], plain: str) -> list[EmailLink]:
    found: dict[str, EmailLink] = {}

    def add(raw: str, text: str | None, source: str) -> None:
        normalized = _normalize_href(raw)
        if normalized is None:
            return
        target, wrapper = unwrap(_clean_url(normalized))
        if _normalize_href(target) is None:
            return
        text_domain = _text_domain(text)
        target_reg = _registered(_url_host(target))
        shown_reg = _registered(text_domain)
        mismatch = bool(target_reg and shown_reg and target_reg != shown_reg)
        existing = found.get(target)
        if existing is not None:
            if mismatch and not existing.mismatch:
                found[target] = existing.model_copy(
                    update={"mismatch": True, "text": text, "text_domain": text_domain}
                )
            return
        if len(found) >= MAX_LINKS:
            return
        found[target] = EmailLink(
            url=target[:2048],
            source=source,
            text=text,
            text_domain=text_domain if mismatch else None,
            mismatch=mismatch,
            unwrapped_from=wrapper,
        )

    for href, text in html_links:
        add(href, text, "html")
    for match in _URL_RE.finditer(plain):
        add(match.group(0), None, "text")
    return list(found.values())


# --- attachments -------------------------------------------------------------
def _attachment(name: str | None, ctype: str, data: bytes, inline: bool) -> EmailAttachment:
    detected = sniff(data)
    return EmailAttachment(
        filename=name,
        content_type=ctype[:255],
        size=len(data),
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        detected_type=detected,
        inline=inline,
        flags=attachment_flags(name, detected, data),
    )
