from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from html import unescape
from urllib.parse import quote, urlparse

import httpx

from app.dns_lookup import resolve_ptr, resolve_records
from app.http_client import get_client
from app.tools.common import edge, entity, finding, result

DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")
SCAM_TLDS = {"zip", "mov", "country", "gq", "tk", "ml", "cf", "ga", "top", "xyz", "click", "loan", "work"}
BRAND_TOKENS = ("paypal", "google", "microsoft", "apple", "amazon", "facebook", "deconflict", "bank", "secure", "login")


def host_from_query(query: str, kind: str) -> str:
    value = query.strip()
    if kind == "url" or value.lower().startswith(("http://", "https://")):
        parsed = urlparse(value if "://" in value else f"https://{value}")
        if not parsed.hostname:
            raise ValueError("URL has no hostname")
        return parsed.hostname
    if kind == "email" and "@" in value:
        return value.rsplit("@", 1)[-1]
    return value.rstrip(".")


def url_from_query(query: str, kind: str) -> str:
    value = query.strip()
    if value.lower().startswith(("http://", "https://")):
        return value
    if kind == "ip":
        return f"http://{value}"
    return f"https://{value}"


async def dns_lookup(query: str, kind: str) -> dict:
    host = host_from_query(query, kind)
    findings = []
    entities = [entity(f"domain:{host}", "domain" if kind != "ip" else "ip", host, "dnspython", "high")]
    edges = []
    hits = 0
    collected: dict[str, list[str]] = {}
    if kind == "ip":
        ptr = await resolve_ptr(host)
        collected["PTR"] = ptr
        if ptr:
            hits += len(ptr)
            findings.append(finding("dnspython", kind, f"PTR for {host}", "; ".join(ptr), severity="info"))
            for name in ptr:
                target = name.rstrip(".")
                entities.append(entity(f"domain:{target}", "domain", target, "dnspython", "high"))
                edges.append(edge(f"ip:{host}", f"domain:{target}", "ptr", "dnspython"))
        else:
            findings.append(finding("dnspython", kind, f"No PTR for {host}", "Reverse DNS returned no names", severity="info"))
    else:
        for rdtype in DNS_TYPES:
            rows = await resolve_records(host, rdtype)
            collected[rdtype] = rows
            if rows:
                hits += len(rows)
                findings.append(
                    finding("dnspython", kind, f"{rdtype} records for {host}", "; ".join(rows)[:500], severity="info")
                )
                for row in rows:
                    if rdtype in {"A", "AAAA"}:
                        entities.append(entity(f"ip:{row}", "ip", row, "dnspython", "high", rdtype=rdtype))
                        edges.append(edge(f"domain:{host}", f"ip:{row}", rdtype.lower(), "dnspython"))
                    elif rdtype == "MX":
                        mx_host = row.split()[-1].rstrip(".")
                        entities.append(entity(f"mx:{mx_host}", "mail_host", mx_host, "dnspython", "high", record=row))
                        edges.append(edge(f"domain:{host}", f"mx:{mx_host}", "mx", "dnspython"))
                    elif rdtype == "NS":
                        ns_host = row.rstrip(".")
                        entities.append(entity(f"ns:{ns_host}", "nameserver", ns_host, "dnspython", "high"))
                        edges.append(edge(f"domain:{host}", f"ns:{ns_host}", "ns", "dnspython"))
        spf = [row for row in collected.get("TXT", []) if row.lower().startswith("v=spf1")]
        dmarc = await resolve_records(f"_dmarc.{host}", "TXT")
        collected["SPF"] = spf
        collected["DMARC"] = dmarc
        if spf:
            hits += len(spf)
            findings.append(finding("dnspython", kind, "SPF policy", " | ".join(spf), severity="info"))
        else:
            findings.append(finding("dnspython", kind, "No SPF record", f"{host} has no v=spf1 TXT", severity="warning"))
        if dmarc:
            hits += len(dmarc)
            findings.append(finding("dnspython", kind, "DMARC policy", " | ".join(dmarc), severity="info"))
        else:
            findings.append(finding("dnspython", kind, "No DMARC record", f"_dmarc.{host} missing", severity="warning"))
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"DNS {host}: " + ", ".join(f"{k}={len(v)}" for k, v in collected.items()),
    )


async def rdap_lookup(query: str, kind: str) -> dict:
    client = get_client()
    if kind == "ip":
        target = query.strip()
        url = f"https://rdap.org/ip/{quote(target)}"
        root_id = f"ip:{target}"
    else:
        target = host_from_query(query, kind)
        url = f"https://rdap.org/domain/{quote(target)}"
        root_id = f"domain:{target}"
    resp = await client.get(url, headers={"Accept": "application/rdap+json, application/json"})
    if resp.status_code == 404:
        return result(
            findings=[finding("rdap", kind, "RDAP object not found", f"{url} returned 404", url=url, severity="info")],
            hitCount=0,
            summary="RDAP 404",
        )
    if resp.status_code != 200:
        raise RuntimeError(f"RDAP HTTP {resp.status_code}")
    data = resp.json()
    handle = data.get("handle") or data.get("ldhName") or target
    status = data.get("status") or []
    events = data.get("events") or []
    nameservers = [ns.get("ldhName") for ns in data.get("nameservers") or [] if ns.get("ldhName")]
    entities_rdap = data.get("entities") or []
    registrar = ""
    for item in entities_rdap:
        roles = item.get("roles") or []
        vcard = item.get("vcardArray")
        if "registrar" in roles:
            registrar = item.get("handle") or ""
            if isinstance(vcard, list) and len(vcard) > 1:
                for field in vcard[1]:
                    if field and field[0] == "fn":
                        registrar = str(field[3])
    event_txt = ", ".join(f"{ev.get('eventAction')}={ev.get('eventDate')}" for ev in events[:6])
    findings = [
        finding(
            "rdap",
            kind,
            f"RDAP record for {target}",
            f"handle={handle} registrar={registrar or 'unknown'} status={','.join(status) or 'n/a'} {event_txt}".strip(),
            url=url,
            severity="info",
        )
    ]
    entities = [entity(root_id, "ip" if kind == "ip" else "domain", target, "rdap", "high", handle=handle, registrar=registrar, status=status)]
    edges = []
    if registrar:
        entities.append(entity(f"registrar:{registrar}", "registrar", registrar, "rdap", "medium"))
        edges.append(edge(root_id, f"registrar:{registrar}", "registrar", "rdap"))
    for ns in nameservers[:8]:
        entities.append(entity(f"ns:{ns}", "nameserver", ns, "rdap", "medium"))
        edges.append(edge(root_id, f"ns:{ns}", "ns", "rdap"))
        findings.append(finding("rdap", kind, f"Nameserver {ns}", ns, severity="info"))
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=1,
        summary=f"RDAP {target} registrar={registrar or 'unknown'}",
    )


async def crtsh_lookup(query: str, kind: str) -> dict:
    host = host_from_query(query, kind)
    client = get_client()
    url = f"https://crt.sh/?q={quote(host)}&output=json"
    rows = None
    last_error = "crt.sh did not return JSON"
    for _attempt in range(2):
        try:
            resp = await client.get(url, timeout=httpx.Timeout(6.0, connect=4.0))
            if resp.status_code == 200:
                rows = resp.json()
                break
            last_error = f"crt.sh HTTP {resp.status_code}"
        except Exception as exc:  # noqa: BLE001
            last_error = f"crt.sh {type(exc).__name__}: {exc}"
    source_note = "crt.sh"
    names: set[str] = set()
    if isinstance(rows, list):
        for row in rows:
            value = str(row.get("name_value") or "")
            for part in value.split("\n"):
                name = part.strip().lower().lstrip("*.")
                if name.endswith(host) or name == host:
                    names.add(name)
    else:
        spotter = (
            "https://api.certspotter.com/v1/issuances"
            f"?domain={quote(host)}&include_subdomains=true&expand=dns_names"
        )
        resp = await client.get(spotter, timeout=httpx.Timeout(5.0, connect=4.0))
        if resp.status_code != 200:
            raise RuntimeError(f"{last_error}; certspotter HTTP {resp.status_code}")
        source_note = f"crt.sh unavailable ({last_error}); certspotter"
        url = spotter
        for row in resp.json() if resp.headers.get("content-type", "").startswith("application/json") else []:
            for name in row.get("dns_names") or []:
                clean = str(name).strip().lower().lstrip("*.")
                if clean.endswith(host) or clean == host:
                    names.add(clean)
    ordered = sorted(names)
    findings = [
        finding(
            "crtsh",
            kind,
            f"{len(ordered)} certificate-transparency name(s) for {host}",
            f"{source_note}: " + (", ".join(ordered[:40]) or "no names"),
            url=f"https://crt.sh/?q={quote(host)}",
            severity="signal" if ordered else "info",
        )
    ]
    entities = [entity(f"domain:{host}", "domain", host, "crtsh", "high")]
    edges = []
    for name in ordered[:50]:
        if name == host:
            continue
        entities.append(entity(f"domain:{name}", "subdomain", name, "crtsh", "medium"))
        edges.append(edge(f"domain:{host}", f"domain:{name}", "ct_subdomain", "crtsh"))
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=len(ordered),
        summary=f"{source_note} found {len(ordered)} name(s) for {host}",
    )


def _extract_title(html: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)
    if not match:
        return ""
    return unescape(re.sub(r"\s+", " ", match.group(1))).strip()[:200]


async def http_inspect(query: str, kind: str) -> dict:
    target = url_from_query(query, kind)
    client = get_client()
    resp = await client.get(target, timeout=httpx.Timeout(8.0, connect=5.0))
    history = [str(item.url) for item in resp.history]
    title = _extract_title(resp.text[:200_000]) if "html" in resp.headers.get("content-type", "").lower() or resp.text[:32].lstrip().startswith("<") else ""
    interesting = [
        "server",
        "x-powered-by",
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "location",
        "content-type",
    ]
    headers = {key: resp.headers.get(key) for key in interesting if resp.headers.get(key)}
    findings = [
        finding(
            "http-inspect",
            kind,
            f"HTTP {resp.status_code} {title or target}",
            f"final={resp.url} redirects={len(history)} headers={headers}",
            url=str(resp.url),
            severity="info",
        )
    ]
    if not headers.get("strict-transport-security") and str(resp.url).startswith("https://"):
        findings.append(
            finding("http-inspect", kind, "HSTS header missing", str(resp.url), url=str(resp.url), severity="warning")
        )
    entities = [
        entity(
            f"url:{resp.url}",
            "url",
            title or str(resp.url),
            "http-inspect",
            "high",
            status=resp.status_code,
            title=title,
            headers=headers,
            redirects=history,
        )
    ]
    edges = []
    host = urlparse(str(resp.url)).hostname
    if host:
        edges.append(edge(f"domain:{host}", f"url:{resp.url}", "serves", "http-inspect"))
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=1,
        summary=f"HTTP {resp.status_code} {title or resp.url}",
    )


def _tls_sync(host: str, port: int = 443) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=6) as sock:
        with context.wrap_socket(sock, server_hostname=host) as ssock:
            cert = ssock.getpeercert()
            cipher = ssock.cipher()
            version = ssock.version()
    return {"cert": cert or {}, "cipher": cipher, "version": version}


async def tls_inspect(query: str, kind: str) -> dict:
    host = host_from_query(query, kind)
    data = await asyncio.to_thread(_tls_sync, host, 443)
    cert = data["cert"]
    subject = dict(x[0] for x in cert.get("subject", []) if x)
    issuer = dict(x[0] for x in cert.get("issuer", []) if x)
    sans = [value for typ, value in cert.get("subjectAltName", []) if typ == "DNS"]
    not_after = cert.get("notAfter")
    not_before = cert.get("notBefore")
    findings = [
        finding(
            "tls-cert",
            kind,
            f"TLS certificate for {host}",
            (
                f"subject={subject.get('commonName')} issuer={issuer.get('commonName') or issuer.get('organizationName')} "
                f"notBefore={not_before} notAfter={not_after} version={data.get('version')} "
                f"SAN={', '.join(sans[:12])}"
            ),
            url=f"https://{host}",
            severity="info",
        )
    ]
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expiry - datetime.now(timezone.utc)).days
            if days < 21:
                findings.append(
                    finding("tls-cert", kind, f"Certificate expires in {days} day(s)", not_after, severity="warning")
                )
        except ValueError:
            pass
    entities = [
        entity(
            f"cert:{host}",
            "certificate",
            subject.get("commonName") or host,
            "tls-cert",
            "high",
            issuer=issuer,
            sans=sans,
            notAfter=not_after,
            version=data.get("version"),
        )
    ]
    edges = [edge(f"domain:{host}", f"cert:{host}", "presents_certificate", "tls-cert")]
    for san in sans[:20]:
        if san.lower() != host.lower():
            entities.append(entity(f"domain:{san.lower()}", "domain", san, "tls-cert", "medium"))
            edges.append(edge(f"cert:{host}", f"domain:{san.lower()}", "san", "tls-cert"))
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=1,
        summary=f"TLS {host} issuer={issuer.get('organizationName') or issuer.get('commonName')}",
    )


async def geoip_lookup(query: str, kind: str) -> dict:
    ips: list[str] = []
    if kind == "ip":
        ips = [query.strip()]
    else:
        host = host_from_query(query, kind)
        ips = await resolve_records(host, "A")
        if not ips:
            ips = await resolve_records(host, "AAAA")
    if not ips:
        return result(
            findings=[finding("geoip", kind, "No address to geolocate", query, severity="info")],
            hitCount=0,
            summary="no IP resolved",
        )
    client = get_client()
    findings = []
    entities = []
    edges = []
    hits = 0
    for ip in ips[:3]:
        url = f"http://ip-api.com/json/{quote(ip)}?fields=status,message,country,regionName,city,isp,org,as,asname,query,reverse,mobile,proxy,hosting"
        resp = await client.get(url)
        if resp.status_code != 200:
            raise RuntimeError(f"ip-api HTTP {resp.status_code}")
        data = resp.json()
        if data.get("status") != "success":
            findings.append(finding("geoip", kind, f"GeoIP failed for {ip}", str(data.get("message")), severity="warning"))
            continue
        hits += 1
        label = f"{data.get('city')}, {data.get('regionName')}, {data.get('country')}"
        detail = (
            f"{ip} {label} isp={data.get('isp')} org={data.get('org')} as={data.get('as')} "
            f"reverse={data.get('reverse')} proxy={data.get('proxy')} hosting={data.get('hosting')} mobile={data.get('mobile')}"
        )
        findings.append(finding("geoip", kind, f"GeoIP {ip}: {label}", detail, url=url, severity="info"))
        entities.append(entity(f"ip:{ip}", "ip", ip, "geoip", "high", **{k: data.get(k) for k in data}))
        if data.get("as"):
            entities.append(entity(f"asn:{data.get('as')}", "asn", str(data.get("as")), "geoip", "medium"))
            edges.append(edge(f"ip:{ip}", f"asn:{data.get('as')}", "announced_by", "geoip"))
        rdap_url = f"https://rdap.org/ip/{quote(ip)}"
        rdap_resp = await client.get(rdap_url, headers={"Accept": "application/rdap+json"})
        if rdap_resp.status_code == 200:
            rdap = rdap_resp.json()
            findings.append(
                finding(
                    "geoip",
                    kind,
                    f"RDAP IP {ip}",
                    f"handle={rdap.get('handle')} name={rdap.get('name')} type={rdap.get('type')} country={rdap.get('country')}",
                    url=rdap_url,
                    severity="info",
                )
            )
    return result(entities=entities, edges=edges, findings=findings, hitCount=hits, summary=f"geolocated {hits} address(es)")


def _typo_variants(domain: str) -> list[str]:
    host = domain.lower().strip(".")
    labels = host.split(".")
    if len(labels) < 2:
        return []
    name, tld = labels[0], labels[-1]
    variants = set()
    if len(name) > 3:
        variants.add(name[:-1] + "." + tld)
        variants.add(name[1:] + "." + tld)
        variants.add(name + name[-1] + "." + tld)
        variants.add(name[0] + name[0] + name[1:] + "." + tld)
    for i in range(len(name) - 1):
        swapped = list(name)
        swapped[i], swapped[i + 1] = swapped[i + 1], swapped[i]
        variants.add("".join(swapped) + "." + tld)
    for alt in ("com", "net", "org", "info", "co"):
        if alt != tld:
            variants.add(f"{name}.{alt}")
    variants.add(name.replace("o", "0") + "." + tld)
    variants.add(name.replace("l", "1") + "." + tld)
    variants.add(f"{name}-login.{tld}")
    variants.add(f"secure-{name}.{tld}")
    variants.discard(host)
    return [item for item in variants if item and "." in item][:16]


async def typosquat_check(query: str, kind: str) -> dict:
    host = host_from_query(query, kind)
    findings = []
    entities = [entity(f"domain:{host}", "domain", host, "typosquat", "high")]
    edges = []
    hits = 0
    tld = host.rsplit(".", 1)[-1]
    reasons = []
    if tld in SCAM_TLDS:
        reasons.append(f"TLD .{tld} is frequently abused")
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("punycode / IDN hostname")
    if host.count("-") >= 3:
        reasons.append("unusually many hyphens")
    if any(token in host for token in BRAND_TOKENS) and host not in {"deconflict.com"}:
        reasons.append("hostname contains a high-risk brand or lure token")
    if reasons:
        findings.append(
            finding("typosquat", kind, "Lookalike / scam heuristics triggered", "; ".join(reasons), severity="warning")
        )
    wildcard_probe = await resolve_records(f"zzqxnotreal-{host.split('.')[0]}.{host.split('.', 1)[-1]}", "A")
    if wildcard_probe:
        findings.append(
            finding(
                "typosquat",
                kind,
                "Wildcard DNS detected",
                f"Random label resolved to {', '.join(wildcard_probe)}; lookalike hits are suppressed",
                severity="warning",
            )
        )
        return result(
            entities=entities,
            edges=edges,
            findings=findings,
            hitCount=0,
            summary=f"wildcard DNS on {host}; lookalike resolution is not distinctive",
        )
    resolved = []
    for variant in _typo_variants(host):
        rows = await resolve_records(variant, "A")
        if rows:
            hits += 1
            resolved.append(f"{variant} -> {', '.join(rows)}")
            entities.append(entity(f"domain:{variant}", "lookalike_domain", variant, "typosquat", "medium", addresses=rows))
            edges.append(edge(f"domain:{host}", f"domain:{variant}", "resolving_lookalike", "typosquat"))
            findings.append(
                finding(
                    "typosquat",
                    kind,
                    f"Lookalike resolves: {variant}",
                    ", ".join(rows),
                    severity="warning",
                )
            )
    if not resolved:
        findings.append(
            finding(
                "typosquat",
                kind,
                "No resolving lookalikes in bounded set",
                f"Checked {len(_typo_variants(host))} generated variants of {host}",
                severity="info",
            )
        )
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"{hits} resolving lookalike(s) for {host}",
    )
