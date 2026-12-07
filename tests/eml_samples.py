"""Builders for test emails. Attachments are inert byte strings (no real malware)."""

from __future__ import annotations

from email.message import EmailMessage
from email.policy import SMTP

FAKE_PE = b"MZ" + b"\x00" * 62 + b"This program cannot be run in DOS mode (inert test bytes)"
HTML_AS_PDF = (
    b"<!DOCTYPE html><html><body><form action='https://evil.example/x'></form></body></html>"
)

PHISH_HTML = """\
<html><head><title>x</title><style>.a{}</style></head><body>
<p>Dear customer, your account is limited.</p>
<p><a href="https://paypa1-secure.com/login?id=victim">https://www.paypal.com/signin</a></p>
<p><a href="https://nam02.safelinks.protection.outlook.com/?url=\
https%3A%2F%2Fcollect.evil-cdn.example%2Fp&amp;data=x">Review activity</a></p>
<form action="https://paypa1-secure.com/post"><input name="password"></form>
<img src="https://track.evil-cdn.example/pixel.gif?u=victim" width="1" height="1">
<img src="cid:logo123">
<script>alert(1)</script>
</body></html>
"""


def phishing_email() -> bytes:
    msg = EmailMessage()
    msg["Received"] = (
        "from mail.paypa1-secure.com (mail.paypa1-secure.com [93.184.216.34]) "
        "by mx.google.com with ESMTPS id abc; Mon, 16 Nov 2026 09:00:02 +0000"
    )
    msg["Received"] = (
        "from [10.0.0.5] (unknown [93.184.215.14]) by mail.paypa1-secure.com; "
        "Mon, 16 Nov 2026 09:00:00 +0000"
    )
    msg["Authentication-Results"] = (
        "mx.google.com; dkim=none; spf=softfail (google.com: domain of transitioning "
        "bounce@mailer.evil.net does not designate 93.184.216.34 as permitted sender) "
        "smtp.mailfrom=bounce@mailer.evil.net; dmarc=fail (p=NONE sp=NONE dis=NONE) "
        "header.from=paypa1-secure.com"
    )
    msg["Return-Path"] = "<bounce@mailer.evil.net>"
    msg["From"] = '"PayPal Service" <service@paypa1-secure.com>'
    msg["Reply-To"] = "paypal.help.desk@gmail.com"
    msg["To"] = "victim@corp.example"
    msg["Subject"] = "Your account has been limited"
    msg["Date"] = "Mon, 16 Nov 2026 09:00:00 +0000"
    msg["Message-ID"] = "<1@paypa1-secure.com>"
    msg.set_content("Your account is limited. Visit https://paypa1-secure.com/login?id=victim now.")
    msg.add_alternative(PHISH_HTML, subtype="html")
    msg.add_attachment(
        FAKE_PE, maintype="application", subtype="octet-stream", filename="Invoice_8812.pdf.exe"
    )
    msg.add_attachment(HTML_AS_PDF, maintype="application", subtype="pdf", filename="statement.pdf")
    msg.add_attachment(
        b"inert", maintype="application", subtype="octet-stream", filename="report\u202efdp.scr"
    )
    return msg.as_bytes(policy=SMTP)


def clean_email() -> bytes:
    msg = EmailMessage()
    msg["Received"] = (
        "from mail.example.org (mail.example.org [192.0.2.10]) by mx.corp.example; "
        "Mon, 16 Nov 2026 08:00:00 +0000"
    )
    msg["Authentication-Results"] = (
        "mx.corp.example; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; "
        "dmarc=pass header.from=example.org"
    )
    msg["From"] = "Example News <news@example.org>"
    msg["To"] = "analyst@corp.example"
    msg["Subject"] = "Monthly update"
    msg["Date"] = "Mon, 16 Nov 2026 08:00:00 +0000"
    msg.set_content("Hello! Read more at https://www.example.org/news.")
    return msg.as_bytes(policy=SMTP)


def text_only_email(**headers: str) -> bytes:
    msg = EmailMessage()
    for name, value in headers.items():
        msg[name.replace("_", "-")] = value
    msg.set_content("Please call me back, it's urgent.")
    return msg.as_bytes(policy=SMTP)
