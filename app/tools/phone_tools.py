from __future__ import annotations

import base64
import json
import re
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, quote_plus, urlparse

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberType, carrier, geocoder, timezone

from app.http_client import get_client
from app.runtime import TOOL_TIMEOUT_S, python_bin, run_subprocess
from app.tools.common import edge, entity, finding, result

TOLL_FREE_NPA = {"800", "888", "877", "866", "855", "844", "833", "822"}
VOIP_NPA = {"500", "521", "522", "523", "524", "525", "526", "527", "528", "529", "533", "544", "566", "577", "588"}
PERSONAL_NPA = {"500", "533", "544"}

TYPE_NAMES = {
    PhoneNumberType.FIXED_LINE: "fixed_line",
    PhoneNumberType.MOBILE: "mobile",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "fixed_line_or_mobile",
    PhoneNumberType.TOLL_FREE: "toll_free",
    PhoneNumberType.PREMIUM_RATE: "premium_rate",
    PhoneNumberType.SHARED_COST: "shared_cost",
    PhoneNumberType.VOIP: "voip",
    PhoneNumberType.PERSONAL_NUMBER: "personal_number",
    PhoneNumberType.PAGER: "pager",
    PhoneNumberType.UAN: "uan",
    PhoneNumberType.VOICEMAIL: "voicemail",
    PhoneNumberType.UNKNOWN: "unknown",
}


def parse_phone(query: str) -> phonenumbers.PhoneNumber:
    raw = query.strip()
    try:
        if raw.startswith("+"):
            return phonenumbers.parse(raw, None)
        digits = re.sub(r"\D", "", raw)
        if len(digits) == 10:
            return phonenumbers.parse(digits, "US")
        if len(digits) == 11 and digits.startswith("1"):
            return phonenumbers.parse("+" + digits, None)
        return phonenumbers.parse(raw, "US")
    except NumberParseException as exc:
        raise ValueError(f"unparseable phone number: {exc}") from exc


async def phonenumbers_lookup(query: str, kind: str) -> dict:
    parsed = parse_phone(query)
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    international = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    region = phonenumbers.region_code_for_number(parsed)
    valid = phonenumbers.is_valid_number(parsed)
    possible = phonenumbers.is_possible_number(parsed)
    ntype = phonenumbers.number_type(parsed)
    type_name = TYPE_NAMES.get(ntype, str(ntype))
    carrier_name = carrier.name_for_number(parsed, "en") or ""
    location = geocoder.description_for_number(parsed, "en") or ""
    zones = list(timezone.time_zones_for_number(parsed))
    findings = [
        finding(
            "phonenumbers",
            "phone",
            f"{international} ({type_name})",
            (
                f"valid={valid} possible={possible} region={region} "
                f"carrier={carrier_name or 'unknown'} location={location or 'unknown'} "
                f"timezones={', '.join(zones) or 'unknown'}"
            ),
            severity="info" if valid else "warning",
        )
    ]
    entities = [
        entity(
            f"phone:{e164}",
            "phone",
            international,
            "phonenumbers",
            "high" if valid else "low",
            e164=e164,
            region=region,
            type=type_name,
            carrier=carrier_name,
            location=location,
            timezones=zones,
            valid=valid,
        )
    ]
    if carrier_name:
        entities.append(entity(f"carrier:{carrier_name}", "carrier", carrier_name, "phonenumbers", "medium"))
    edges = []
    if carrier_name:
        edges.append(edge(f"phone:{e164}", f"carrier:{carrier_name}", "carrier", "phonenumbers"))
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=1 if valid else 0,
        summary=f"{e164} {type_name} {carrier_name or 'unknown carrier'} {location}".strip(),
    )


async def ignorant_check(query: str, kind: str) -> dict:
    parsed = parse_phone(query)
    country = str(parsed.country_code)
    national = str(parsed.national_number)
    script = str(Path(__file__).resolve().parents[1] / "cli" / "ignorant_json.py")
    code, stdout, stderr = await run_subprocess(
        [python_bin(), script, country, national],
        timeout=max(1.0, TOOL_TIMEOUT_S - 0.4),
    )
    if code != 0:
        raise RuntimeError(stderr.strip() or f"ignorant exited {code}")
    payload = json.loads(stdout or "{}")
    rows = payload.get("results") or []
    findings = []
    entities = []
    edges = []
    hits = 0
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    for row in rows:
        domain = str(row.get("domain") or row.get("name") or "site")
        if row.get("rateLimit"):
            findings.append(
                finding(
                    "ignorant",
                    "phone",
                    f"{domain}: rate limited",
                    "Site refused the lookup; existence is unknown",
                    url=f"https://{domain}",
                    severity="warning",
                )
            )
            continue
        if row.get("exists") is True:
            hits += 1
            eid = f"account:{domain}:{e164}"
            entities.append(entity(eid, "account", f"{domain} account", "ignorant", "medium", domain=domain))
            edges.append(edge(f"phone:{e164}", eid, "registered_on", "ignorant"))
            findings.append(
                finding(
                    "ignorant",
                    "phone",
                    f"Phone registered on {domain}",
                    f"{e164} appears associated with an account on {domain}",
                    url=f"https://{domain}",
                    severity="signal",
                )
            )
        else:
            findings.append(
                finding(
                    "ignorant",
                    "phone",
                    f"No account signal on {domain}",
                    f"{e164} was not reported as registered on {domain}",
                    url=f"https://{domain}",
                    severity="info",
                )
            )
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"ignorant checked {len(rows)} sites, {hits} registered",
    )


async def nanpa_heuristics(query: str, kind: str) -> dict:
    parsed = parse_phone(query)
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    findings = []
    entities = [entity(f"phone:{e164}", "phone", e164, "nanpa", "medium")]
    if parsed.country_code != 1:
        findings.append(
            finding(
                "nanpa",
                "phone",
                "NANPA heuristics apply to +1 numbers",
                f"Country code {parsed.country_code} is outside the North American Numbering Plan",
                severity="info",
            )
        )
        return result(entities=entities, findings=findings, hitCount=0, summary="not a NANPA number")
    national = str(parsed.national_number)
    npa = national[:3]
    nxx = national[3:6]
    notes = [f"NPA {npa}", f"NXX {nxx}"]
    severity = "info"
    if npa in TOLL_FREE_NPA:
        notes.append("toll-free NPA")
        severity = "signal"
    if npa in VOIP_NPA:
        notes.append("non-geographic / VoIP-style NPA")
        severity = "signal"
    if npa in PERSONAL_NPA:
        notes.append("personal communications service NPA")
    ntype = phonenumbers.number_type(parsed)
    if ntype == PhoneNumberType.VOIP:
        notes.append("libphonenumber classifies this as VoIP")
        severity = "signal"
    if ntype == PhoneNumberType.TOLL_FREE:
        notes.append("libphonenumber classifies this as toll-free")
        severity = "signal"
    findings.append(
        finding(
            "nanpa",
            "phone",
            f"NANPA classification for {e164}",
            "; ".join(notes),
            url=f"https://www.nationalnanpa.com/",
            severity=severity,
        )
    )
    return result(
        entities=entities,
        findings=findings,
        hitCount=1,
        summary="; ".join(notes),
    )


def _decode_bing_href(href: str) -> str:
    href = unescape(href)
    if "bing.com/ck/" not in href:
        return href
    encoded = (parse_qs(urlparse(href).query).get("u") or [""])[0]
    if encoded.startswith("a1"):
        raw = encoded[2:]
        pad = "=" * (-len(raw) % 4)
        try:
            return base64.urlsafe_b64decode(raw + pad).decode("utf-8", "replace")
        except Exception:
            return href
    return href


def _parse_bing(html: str) -> list[tuple[str, str, str]]:
    hits: list[tuple[str, str, str]] = []
    for block in re.split(r'<li class="b_algo"', html)[1:]:
        titles = re.findall(r"<h2[^>]*>(.*?)</h2>", block, re.I | re.S)
        hrefs = re.findall(r'href="(https?://[^"]+)"', block)
        snippets = re.findall(r"<p[^>]*>(.*?)</p>", block, re.I | re.S)
        title = unescape(re.sub("<[^>]+>", "", titles[0])).strip() if titles else ""
        href = ""
        for candidate in hrefs:
            decoded = _decode_bing_href(candidate)
            if decoded.startswith("http") and "bing.com/" not in decoded and "r.bing.com/" not in decoded:
                href = decoded
                break
        snippet = unescape(re.sub("<[^>]+>", "", snippets[0])).strip() if snippets else ""
        if title or href:
            hits.append((title or href, href, snippet))
        if len(hits) >= 8:
            break
    return hits


def _parse_ddg(html: str) -> list[tuple[str, str, str]]:
    hits: list[tuple[str, str, str]] = []
    for match in re.finditer(
        r'class="result__a"[^>]*href="(?P<href>[^"]+)"[^>]*>(?P<title>.*?)</a>.*?'
        r'class="result__snippet"[^>]*>(?P<snippet>.*?)</(?:a|td|div)',
        html,
        re.I | re.S,
    ):
        title = unescape(re.sub("<[^>]+>", "", match.group("title"))).strip()
        snippet = unescape(re.sub("<[^>]+>", "", match.group("snippet"))).strip()
        href = unescape(match.group("href"))
        hits.append((title, href, snippet))
        if len(hits) >= 8:
            break
    if hits:
        return hits
    for match in re.finditer(r'uddg=([^&"]+)', html):
        href = unescape(match.group(1))
        hits.append((href, href, ""))
        if len(hits) >= 8:
            break
    return hits


async def phone_footprint(query: str, kind: str) -> dict:
    parsed = parse_phone(query)
    e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
    international = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
    national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
    digits = re.sub(r"\D", "", e164)
    national_digits = str(parsed.national_number)
    queries = [
        national_digits,
        f"{national_digits} scam OR fraud OR spam OR robocall",
    ]
    client = get_client()
    findings = []
    entities = [entity(f"phone:{e164}", "phone", e164, "phone-footprint", "medium")]
    edges = []
    hits = 0
    for q in queries:
        url = f"https://html.duckduckgo.com/html/?q={quote_plus(q)}"
        resp = await client.get(url, headers={"Accept": "text/html"})
        rows = _parse_ddg(resp.text) if resp.status_code in {200, 202} else []
        if not rows:
            bing = f"https://www.bing.com/search?q={quote_plus(q)}"
            bing_resp = await client.get(bing, headers={"Accept": "text/html"})
            if bing_resp.status_code != 200:
                raise RuntimeError(
                    f"DuckDuckGo HTML HTTP {resp.status_code}; Bing HTTP {bing_resp.status_code}"
                )
            rows = _parse_bing(bing_resp.text)
            url = bing
        for title, href, snippet in rows:
            hits += 1
            scammy = bool(re.search(r"scam|fraud|spam|robocall|complaint", f"{title} {snippet}", re.I))
            findings.append(
                finding(
                    "phone-footprint",
                    "phone",
                    title or href,
                    snippet or q,
                    url=href,
                    severity="warning" if scammy else "info",
                )
            )
            if href.startswith("http"):
                eid = f"url:{href}"
                entities.append(entity(eid, "url", title or href, "phone-footprint", "low", query=q))
                edges.append(edge(f"phone:{e164}", eid, "mentioned_on", "phone-footprint"))
    if hits == 0:
        findings.append(
            finding(
                "phone-footprint",
                "phone",
                "No public web hits parsed",
                f"Searched public HTML results for {e164}",
                url=f"https://html.duckduckgo.com/html/?q={quote_plus(e164)}",
                severity="info",
            )
        )
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"public web footprint: {hits} parsed result(s)",
    )
