from __future__ import annotations

import pytest

from checker.detect import InvalidIndicatorError, detect, refang
from checker.models import HashType, IndicatorType

INTERNAL = (".local", ".corp", "localhost")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("hxxps://evil[.]com/a", "https://evil.com/a"),
        ("hXXp://evil(.)com", "http://evil.com"),
        ("evil[dot]com", "evil.com"),
        ("user[@]evil[.]com", "user@evil.com"),
        ("1.2.3[.]4", "1.2.3.4"),
        ("  <evil.com>  ", "evil.com"),
        ("http[://]evil.com", "http://evil.com"),
    ],
)
def test_refang(raw: str, expected: str) -> None:
    assert refang(raw) == expected


@pytest.mark.parametrize(
    ("value", "hash_type"),
    [
        ("d41d8cd98f00b204e9800998ecf8427e", HashType.MD5),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", HashType.SHA1),
        ("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855", HashType.SHA256),
    ],
)
def test_hashes(value: str, hash_type: HashType) -> None:
    ind = detect(value)
    assert ind.type is IndicatorType.HASH
    assert ind.hash_type is hash_type
    assert ind.value == value.lower()


def test_public_ipv4() -> None:
    ind = detect("8.8.8.8")
    assert ind.type is IndicatorType.IP
    assert not ind.is_internal


@pytest.mark.parametrize("ip", ["10.0.0.1", "192.168.1.10", "127.0.0.1", "169.254.1.1", "::1"])
def test_non_public_ips_are_internal(ip: str) -> None:
    ind = detect(ip)
    assert ind.type is IndicatorType.IP
    assert ind.is_internal


def test_ipv6_normalized() -> None:
    assert detect("2001:4860:4860:0:0:0:0:8888").value == "2001:4860:4860::8888"


def test_domain_normalized() -> None:
    ind = detect("WWW.Example.CO.UK.")
    assert ind.type is IndicatorType.DOMAIN
    assert ind.value == "www.example.co.uk"
    assert ind.registered_domain == "example.co.uk"


def test_unicode_domain_becomes_punycode() -> None:
    ind = detect("bücher.de")
    assert ind.value == "xn--bcher-kva.de"


def test_url_with_scheme() -> None:
    ind = detect("HTTPS://Evil.Example.com:8443/Path?q=1#frag")
    assert ind.type is IndicatorType.URL
    assert ind.value == "https://evil.example.com:8443/Path?q=1#frag"
    assert ind.host == "evil.example.com"
    assert ind.registered_domain == "example.com"


def test_url_without_scheme_gets_http() -> None:
    ind = detect("evil.com/login")
    assert ind.type is IndicatorType.URL
    assert ind.value == "http://evil.com/login"


def test_url_userinfo_is_kept() -> None:
    ind = detect("http://paypal.com@evil.com/x")
    assert ind.host == "evil.com"
    assert ind.value == "http://paypal.com@evil.com/x"


def test_url_with_ip_host() -> None:
    ind = detect("http://8.8.4.4/x")
    assert ind.host_is_ip and ind.host == "8.8.4.4"


def test_email() -> None:
    ind = detect("Alice@Example.COM")
    assert ind.type is IndicatorType.EMAIL
    assert ind.host == "example.com"
    assert ind.value == "Alice@example.com"


@pytest.mark.parametrize("value", ["fileserver.corp", "printer.local", "localhost:8080/admin"])
def test_internal_domains(value: str) -> None:
    assert detect(value, internal_suffixes=INTERNAL).is_internal


def test_domain_without_public_suffix_is_internal() -> None:
    ind = detect("intranet.notarealtld")
    assert ind.is_internal
    assert ind.registered_domain is None


@pytest.mark.parametrize(
    "value",
    [
        "",
        "   ",
        "evil .com",
        "javascript:alert(1)",
        "data:text/html,hi",
        "file:///etc/passwd",
        "notadomain",
        "evil.c0m1",
        "http://",
        "http://evil.com:99999/",
        "evil\x1b[31m.com",
        "invoice\u202efdp.exe.com",
        "-bad-.com",
    ],
)
def test_rejects_invalid(value: str) -> None:
    with pytest.raises(InvalidIndicatorError):
        detect(value)


def test_length_limit() -> None:
    with pytest.raises(InvalidIndicatorError, match="longer than"):
        detect("a" * 100 + ".com", max_length=64)


def test_forced_type_mismatch() -> None:
    with pytest.raises(InvalidIndicatorError):
        detect("8.8.8.8", forced_type=IndicatorType.HASH)


def test_forced_type_url_for_bare_domain() -> None:
    ind = detect("example.com", forced_type=IndicatorType.URL)
    assert ind.type is IndicatorType.URL
    assert ind.value == "http://example.com"
