import ipaddress
import re
from urllib.parse import urlparse


MD5_PATTERN = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_PATTERN = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_PATTERN = re.compile(r"^[a-fA-F0-9]{64}$")
DOMAIN_PATTERN = re.compile(
    r"^(?!-)(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}$"
)


def normalize_indicator(value: str) -> str:
    if value is None:
        return ""

    value = value.strip()
    if not value:
        return ""

    return value.strip("\"'")


def is_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def is_md5(value: str) -> bool:
    return bool(MD5_PATTERN.fullmatch(value))


def is_sha1(value: str) -> bool:
    return bool(SHA1_PATTERN.fullmatch(value))


def is_sha256(value: str) -> bool:
    return bool(SHA256_PATTERN.fullmatch(value))


def is_domain(value: str) -> bool:
    if not value or is_ipv4(value):
        return False
    return bool(DOMAIN_PATTERN.fullmatch(value))


def is_url(value: str) -> bool:
    if not value:
        return False

    try:
        parsed = urlparse(value)
        return parsed.scheme in {"http", "https"} and bool(parsed.netloc)
    except Exception:
        return False


def detect_indicator_type(value: str) -> str:
    value = normalize_indicator(value)

    if not value:
        return "unknown"
    if is_url(value):
        return "url"
    if is_ipv4(value):
        return "ip"
    if is_md5(value):
        return "md5"
    if is_sha1(value):
        return "sha1"
    if is_sha256(value):
        return "sha256"
    if is_domain(value):
        return "domain"

    return "unknown"