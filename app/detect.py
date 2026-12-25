from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

EMAIL_RE = re.compile(r"^[A-Z0-9._%+\-]+@[A-Z0-9.\-]+\.[A-Z]{2,}$", re.I)
USERNAME_RE = re.compile(r"^[A-Za-z0-9._\-]{2,64}$")
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
BTC_RE = re.compile(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$")
ETH_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
PHONE_DIGITS_RE = re.compile(r"^\+?[0-9().\-\s]{7,20}$")

SUPPORTED_TYPES = ("email", "phone", "username", "domain", "ip", "url", "crypto")


def detect_type(query: str) -> str:
    value = query.strip()
    if not value:
        raise ValueError("query is empty")

    if EMAIL_RE.match(value):
        return "email"

    if value.lower().startswith(("http://", "https://")):
        return "url"

    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass

    if BTC_RE.match(value) or ETH_RE.match(value):
        return "crypto"

    if PHONE_DIGITS_RE.match(value) and sum(ch.isdigit() for ch in value) >= 7:
        digits = re.sub(r"\D", "", value)
        if value.startswith("+") or len(digits) >= 10:
            return "phone"

    parsed = urlparse(value if "://" in value else f"//{value}")
    host = parsed.hostname or value
    if DOMAIN_RE.match(host) and "." in host and " " not in value:
        return "domain"

    if USERNAME_RE.match(value):
        return "username"

    return "username"
