from __future__ import annotations

import dns.asyncresolver
import dns.exception
import dns.reversename
import dns.resolver

from app.http_client import get_client

DOH_URL = "https://cloudflare-dns.com/dns-query"
TYPE_CODES = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
}


def _clean(value: str) -> str:
    return value.strip().strip('"')


async def _system_resolve(name: str, rdtype: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 2.5
    try:
        answer = await resolver.resolve(name, rdtype)
        return [_clean(item.to_text()) for item in answer]
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.resolver.YXDOMAIN,
    ):
        return []


async def _doh_resolve(name: str, rdtype: str) -> list[str]:
    client = get_client()
    resp = await client.get(
        DOH_URL,
        params={"name": name, "type": rdtype},
        headers={"accept": "application/dns-json"},
    )
    if resp.status_code != 200:
        raise RuntimeError(f"DoH HTTP {resp.status_code}")
    data = resp.json()
    wanted = TYPE_CODES.get(rdtype)
    rows: list[str] = []
    for answer in data.get("Answer") or []:
        if wanted is not None and answer.get("type") not in {wanted, None}:
            # Keep CNAME chain data only when asking for CNAME; otherwise keep the requested type.
            if rdtype != "CNAME" and answer.get("type") != wanted:
                continue
        rows.append(_clean(str(answer.get("data") or "")))
    return [row for row in rows if row]


def _looks_intercepted(rows: list[str]) -> bool:
    return bool(rows) and all(row.startswith("198.18.") or row.startswith("198.19.") for row in rows)


async def resolve_records(name: str, rdtype: str) -> list[str]:
    system_rows = await _system_resolve(name, rdtype)
    if system_rows and not _looks_intercepted(system_rows):
        return system_rows
    try:
        doh_rows = await _doh_resolve(name, rdtype)
    except Exception:
        return system_rows
    if doh_rows:
        return doh_rows
    return [] if _looks_intercepted(system_rows) else system_rows


async def resolve_ptr(ip: str) -> list[str]:
    try:
        rev = str(dns.reversename.from_address(ip))
    except Exception:
        return []
    return await resolve_records(rev, "PTR")
