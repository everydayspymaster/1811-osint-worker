from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from urllib.parse import quote

from app.dns_lookup import resolve_records
from app.http_client import get_client
from app.runtime import TOOL_TIMEOUT_S, python_bin, resolve_bin, run_subprocess
from app.tools.common import edge, entity, finding, result

ROOT = Path(__file__).resolve().parents[2]
DISPOSABLE_PATH = ROOT / "data" / "disposable_domains.txt"


def _load_disposable() -> set[str]:
    domains: set[str] = set()
    if DISPOSABLE_PATH.exists():
        for line in DISPOSABLE_PATH.read_text(encoding="utf-8").splitlines():
            item = line.strip().lower()
            if item and not item.startswith("#"):
                domains.add(item)
    return domains


DISPOSABLE = _load_disposable()


def email_domain(query: str) -> str:
    return query.strip().rsplit("@", 1)[-1].lower()


async def holehe_check(query: str, kind: str) -> dict:
    script = str(Path(__file__).resolve().parents[1] / "cli" / "holehe_json.py")
    code, stdout, stderr = await run_subprocess(
        [python_bin(), script, query],
        timeout=max(1.0, TOOL_TIMEOUT_S - 0.4),
    )
    if code != 0:
        raise RuntimeError(stderr.strip() or f"holehe exited {code}")
    payload = json.loads(stdout or "{}")
    rows = payload.get("results") or []
    findings = []
    entities = []
    edges = []
    hits = 0
    rate_limited = 0
    for row in rows:
        name = str(row.get("name") or row.get("domain") or "site")
        domain = str(row.get("domain") or name)
        if row.get("rateLimit"):
            rate_limited += 1
            continue
        if row.get("exists") is True:
            hits += 1
            eid = f"account:{domain}:{query.lower()}"
            entities.append(
                entity(eid, "account", f"{domain} account", "holehe", "high", domain=domain, email=query)
            )
            edges.append(edge(f"email:{query.lower()}", eid, "registered_on", "holehe"))
            detail_bits = [f"{query} is registered on {domain}"]
            if row.get("emailrecovery"):
                detail_bits.append(f"recovery email hint: {row['emailrecovery']}")
            if row.get("phoneNumber"):
                detail_bits.append(f"recovery phone hint: {row['phoneNumber']}")
            findings.append(
                finding(
                    "holehe",
                    "email",
                    f"Registered on {domain}",
                    "; ".join(detail_bits),
                    url=f"https://{domain}",
                    severity="signal",
                )
            )
    modules = int(payload.get("modules") or len(rows))
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"holehe checked {modules} sites, {hits} registered, {rate_limited} rate-limited",
    )


async def socialscan_check(query: str, kind: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        out_path = os.path.join(tmp, "socialscan.json")
        socialscan_bin = resolve_bin("socialscan")
        if not socialscan_bin:
            raise RuntimeError("socialscan binary is not installed")
        code, stdout, stderr = await run_subprocess(
            [socialscan_bin, "--json", out_path, query],
            timeout=max(1.0, TOOL_TIMEOUT_S - 0.4),
            cwd=tmp,
        )
        if not os.path.exists(out_path):
            raise RuntimeError(stderr.strip() or stdout.strip() or f"socialscan exited {code}")
        payload = json.loads(Path(out_path).read_text(encoding="utf-8"))
    rows = payload.get(query) or payload.get(query.lower()) or []
    if not rows and isinstance(payload, dict):
        for value in payload.values():
            if isinstance(value, list):
                rows = value
                break
    findings = []
    entities = []
    edges = []
    hits = 0
    errors = 0
    for row in rows:
        platform = str(row.get("platform") or "platform")
        success = str(row.get("success")).lower() == "true"
        available = str(row.get("available")).lower() == "true"
        valid = str(row.get("valid")).lower() == "true"
        link = str(row.get("link") or "")
        message = str(row.get("message") or "")
        if not success:
            errors += 1
            continue
        if valid and not available:
            hits += 1
            eid = f"account:{platform.lower()}:{query.lower()}"
            entities.append(
                entity(eid, "account", f"{platform} account", "socialscan", "high", platform=platform)
            )
            edges.append(edge(f"{kind}:{query.lower()}", eid, "registered_on", "socialscan"))
            findings.append(
                finding(
                    "socialscan",
                    kind,
                    f"{platform}: identifier in use",
                    message or f"{query} is taken on {platform}",
                    url=link,
                    severity="signal",
                )
            )
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"socialscan {hits} in-use, {errors} platform error(s), {len(rows)} queried",
    )


async def gravatar_email(query: str, kind: str) -> dict:
    digest = hashlib.md5(query.strip().lower().encode("utf-8")).hexdigest()
    client = get_client()
    profile_url = f"https://www.gravatar.com/{digest}.json"
    avatar_url = f"https://www.gravatar.com/avatar/{digest}?d=404"
    findings = []
    entities = []
    edges = []
    profile_resp = await client.get(profile_url)
    avatar_resp = await client.get(avatar_url)
    if profile_resp.status_code == 200:
        data = profile_resp.json()
        entries = data.get("entry") or []
        entry = entries[0] if entries else {}
        display = entry.get("displayName") or entry.get("preferredUsername") or digest
        profile = entry.get("profileUrl") or f"https://www.gravatar.com/{digest}"
        eid = f"gravatar:{digest}"
        entities.append(
            entity(
                eid,
                "profile",
                str(display),
                "gravatar",
                "high",
                hash=digest,
                preferredUsername=entry.get("preferredUsername"),
                aboutMe=entry.get("aboutMe"),
            )
        )
        edges.append(edge(f"email:{query.lower()}", eid, "has_gravatar", "gravatar"))
        findings.append(
            finding(
                "gravatar",
                "email",
                "Gravatar profile found",
                f"Display name: {display}",
                url=str(profile),
                severity="signal",
            )
        )
        for account in entry.get("accounts") or []:
            url = account.get("url") or ""
            name = account.get("shortname") or account.get("domain") or "account"
            findings.append(
                finding(
                    "gravatar",
                    "email",
                    f"Linked {name}",
                    url or name,
                    url=url,
                    severity="info",
                )
            )
    elif avatar_resp.status_code == 200:
        findings.append(
            finding(
                "gravatar",
                "email",
                "Gravatar avatar exists",
                f"Avatar hash {digest} returned an image without a public JSON profile",
                url=avatar_url,
                severity="info",
            )
        )
        entities.append(entity(f"gravatar:{digest}", "avatar", digest, "gravatar", "medium", hash=digest))
        edges.append(edge(f"email:{query.lower()}", f"gravatar:{digest}", "has_gravatar", "gravatar"))
    else:
        findings.append(
            finding(
                "gravatar",
                "email",
                "No public Gravatar profile",
                f"Hash {digest} returned HTTP {profile_resp.status_code}/{avatar_resp.status_code}",
                url=profile_url,
                severity="info",
            )
        )
    hits = sum(1 for item in findings if item["severity"] == "signal")
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"gravatar hash {digest}: {hits} profile hit(s)",
    )


async def openpgp_lookup(query: str, kind: str) -> dict:
    client = get_client()
    url = f"https://keys.openpgp.org/vks/v1/by-email/{quote(query.strip())}"
    resp = await client.get(url, headers={"Accept": "application/pgp-keys"})
    findings = []
    entities = []
    edges = []
    if resp.status_code == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in resp.text:
        body = resp.text
        eid = f"pgp:{query.lower()}"
        entities.append(entity(eid, "pgp_key", f"OpenPGP key for {query}", "openpgp", "high"))
        edges.append(edge(f"email:{query.lower()}", eid, "has_pgp_key", "openpgp"))
        findings.append(
            finding(
                "openpgp",
                "email",
                "OpenPGP public key published",
                f"keys.openpgp.org returned a public key ({len(body)} bytes)",
                url=url,
                severity="signal",
            )
        )
        hits = 1
    elif resp.status_code == 404:
        findings.append(
            finding(
                "openpgp",
                "email",
                "No OpenPGP key on keys.openpgp.org",
                "The keyserver has no published key for this address",
                url=url,
                severity="info",
            )
        )
        hits = 0
    else:
        raise RuntimeError(f"OpenPGP lookup HTTP {resp.status_code}")
    return result(entities=entities, edges=edges, findings=findings, hitCount=hits, summary=findings[0]["title"])


async def github_email_search(query: str, kind: str) -> dict:
    client = get_client()
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    findings = []
    entities = []
    edges = []
    user_url = f"https://api.github.com/search/users?q={quote(query)}+in:email"
    commit_url = f"https://api.github.com/search/commits?q={quote('author-email:' + query)}"
    user_resp = await client.get(user_url, headers=headers)
    if user_resp.status_code == 403:
        raise RuntimeError("GitHub API rate limited")
    if user_resp.status_code != 200:
        raise RuntimeError(f"GitHub user search HTTP {user_resp.status_code}")
    user_data = user_resp.json()
    for item in (user_data.get("items") or [])[:5]:
        login = item.get("login")
        html = item.get("html_url") or f"https://github.com/{login}"
        eid = f"github:{login}"
        entities.append(entity(eid, "username", str(login), "github-email", "high", url=html))
        edges.append(edge(f"email:{query.lower()}", eid, "github_profile_email", "github-email"))
        findings.append(
            finding(
                "github-email",
                "email",
                f"GitHub user {login} lists this email",
                html,
                url=html,
                severity="signal",
            )
        )
    commit_resp = await client.get(commit_url, headers=headers)
    if commit_resp.status_code == 200:
        commit_data = commit_resp.json()
        total = int(commit_data.get("total_count") or 0)
        if total:
            findings.append(
                finding(
                    "github-email",
                    "email",
                    f"{total} public commit(s) authored with this email",
                    "GitHub commit search matched author-email",
                    url=f"https://github.com/search?q=author-email%3A{quote(query)}&type=commits",
                    severity="signal",
                )
            )
            for item in (commit_data.get("items") or [])[:5]:
                repo = ((item.get("repository") or {}).get("full_name")) or "repo"
                html = item.get("html_url") or ""
                sha = (item.get("sha") or "")[:10]
                findings.append(
                    finding(
                        "github-email",
                        "email",
                        f"Commit {sha} in {repo}",
                        html,
                        url=html,
                        severity="info",
                    )
                )
    elif commit_resp.status_code not in {403, 422}:
        raise RuntimeError(f"GitHub commit search HTTP {commit_resp.status_code}")
    hits = sum(1 for item in findings if item["severity"] == "signal")
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"github email search: {user_data.get('total_count', 0)} user(s)",
    )


async def email_dns(query: str, kind: str) -> dict:
    domain = email_domain(query)
    mx = await resolve_records(domain, "MX")
    txt = await resolve_records(domain, "TXT")
    dmarc = await resolve_records(f"_dmarc.{domain}", "TXT")
    spf = [row for row in txt if row.lower().startswith("v=spf1")]
    findings = []
    entities = [entity(f"domain:{domain}", "domain", domain, "email-dns", "high")]
    edges = [edge(f"email:{query.lower()}", f"domain:{domain}", "mailbox_domain", "email-dns")]
    if mx:
        findings.append(
            finding("email-dns", "email", f"MX records for {domain}", "; ".join(mx), severity="info")
        )
        for record in mx:
            host = record.split()[-1].rstrip(".")
            entities.append(entity(f"mx:{host}", "mail_host", host, "email-dns", "high", record=record))
            edges.append(edge(f"domain:{domain}", f"mx:{host}", "mx", "email-dns"))
    else:
        findings.append(
            finding("email-dns", "email", f"No MX records for {domain}", "Domain has no mail exchangers", severity="warning")
        )
    if spf:
        findings.append(finding("email-dns", "email", "SPF policy", " | ".join(spf), severity="info"))
    else:
        findings.append(finding("email-dns", "email", "No SPF record", f"{domain} has no v=spf1 TXT", severity="warning"))
    if dmarc:
        findings.append(finding("email-dns", "email", "DMARC policy", " | ".join(dmarc), severity="info"))
    else:
        findings.append(
            finding("email-dns", "email", "No DMARC record", f"_dmarc.{domain} has no TXT", severity="warning")
        )
    other_txt = [row for row in txt if row not in spf][:8]
    if other_txt:
        findings.append(finding("email-dns", "email", "Other TXT records", " | ".join(other_txt)[:500], severity="info"))
    hits = len(mx) + len(spf) + len(dmarc)
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"{domain}: {len(mx)} MX, SPF={'yes' if spf else 'no'}, DMARC={'yes' if dmarc else 'no'}",
    )


async def disposable_check(query: str, kind: str) -> dict:
    domain = email_domain(query)
    disposable = domain in DISPOSABLE
    findings = [
        finding(
            "disposable-email",
            "email",
            "Disposable email domain" if disposable else "Domain not in disposable list",
            f"{domain} {'matches' if disposable else 'does not match'} the bundled disposable-domain list ({len(DISPOSABLE)} domains)",
            severity="warning" if disposable else "info",
        )
    ]
    entities = [
        entity(
            f"domain:{domain}",
            "domain",
            domain,
            "disposable-email",
            "high",
            disposable=disposable,
        )
    ]
    return result(
        entities=entities,
        findings=findings,
        hitCount=1 if disposable else 0,
        summary="disposable domain" if disposable else "not a known disposable domain",
    )
