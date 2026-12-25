from __future__ import annotations

import json
import re
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import quote

from app.http_client import get_client
from app.runtime import TOOL_TIMEOUT_S, resolve_bin, run_subprocess
from app.tools.common import edge, entity, finding, result


async def maigret_check(query: str, kind: str) -> dict:
    maigret_bin = resolve_bin("maigret")
    if not maigret_bin:
        raise RuntimeError("maigret binary is not installed")
    with tempfile.TemporaryDirectory() as tmp:
        args = [
            maigret_bin,
            query,
            "--timeout",
            "5",
            "--top-sites",
            "25",
            "--no-recursion",
            "--no-extracting",
            "--no-color",
            "--no-progressbar",
            "--no-autoupdate",
            "-J",
            "simple",
            "--folderoutput",
            tmp,
        ]
        code, stdout, stderr = await run_subprocess(
            args,
            timeout=max(1.0, TOOL_TIMEOUT_S - 0.4),
            cwd=tmp,
        )
        reports = list(Path(tmp).glob("report_*_simple.json"))
        payload = {}
        if reports:
            payload = json.loads(reports[0].read_text(encoding="utf-8"))
        elif code != 0:
            raise RuntimeError((stderr or stdout or f"maigret exited {code}")[:300])
    findings = []
    entities = []
    edges = []
    hits = 0
    for site, row in (payload or {}).items():
        status = ((row or {}).get("status") or {}).get("status")
        url = (row or {}).get("url_user") or ((row or {}).get("status") or {}).get("url") or ""
        if status != "Claimed":
            continue
        hits += 1
        eid = f"account:{str(site).lower()}:{query.lower()}"
        entities.append(entity(eid, "account", f"{site}/{query}", "maigret", "medium", url=url))
        edges.append(edge(f"username:{query.lower()}", eid, "profile", "maigret"))
        findings.append(
            finding("maigret", "username", f"{site} profile found", url, url=url, severity="signal")
        )
    if hits == 0:
        for match in re.finditer(r"\[\+\]\s+([^:]+):\s+(\S+)", stdout + "\n" + stderr):
            site = match.group(1).strip()
            url = match.group(2).strip()
            if site.upper().startswith("MAIGRET"):
                continue
            hits += 1
            eid = f"account:{site.lower()}:{query.lower()}"
            entities.append(entity(eid, "account", f"{site}/{query}", "maigret", "medium", url=url))
            edges.append(edge(f"username:{query.lower()}", eid, "profile", "maigret"))
            findings.append(
                finding("maigret", "username", f"{site} profile found", url, url=url, severity="signal")
            )
    return result(
        entities=entities,
        edges=edges,
        findings=findings,
        hitCount=hits,
        summary=f"maigret bounded top-site scan, {hits} found",
    )


async def _username_http(
    tool: str,
    query: str,
    url: str,
    *,
    ok_statuses: set[int] | None = None,
    missing_statuses: set[int] | None = None,
    json_ok: Callable[..., Any] | None = None,
    headers: dict[str, str] | None = None,
) -> dict:
    client = get_client()
    resp = await client.get(url, headers=headers or {})
    ok_statuses = ok_statuses or {200}
    missing_statuses = missing_statuses or {404}
    findings = []
    entities = []
    edges = []
    hits = 0
    present = False
    detail = f"HTTP {resp.status_code}"
    meta: dict = {"status": resp.status_code}
    if json_ok is not None and resp.status_code in ok_statuses:
        try:
            payload = resp.json()
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(f"{tool} returned non-JSON: {exc}") from exc
        present, detail, meta = json_ok(payload, resp)
    elif resp.status_code in ok_statuses:
        present = True
        detail = f"{url} returned HTTP {resp.status_code}"
    elif resp.status_code in missing_statuses:
        present = False
        detail = f"{url} returned HTTP {resp.status_code}"
    else:
        raise RuntimeError(f"{tool} HTTP {resp.status_code}")
    if present:
        hits = 1
        eid = f"account:{tool}:{query.lower()}"
        entities.append(entity(eid, "account", f"{tool}/{query}", tool, "high", **meta))
        edges.append(edge(f"username:{query.lower()}", eid, "profile", tool))
        findings.append(finding(tool, "username", f"{tool} profile found", detail, url=url, severity="signal"))
    else:
        findings.append(finding(tool, "username", f"No {tool} profile", detail, url=url, severity="info"))
    return result(entities=entities, edges=edges, findings=findings, hitCount=hits, summary=detail)


async def github_username(query: str, kind: str) -> dict:
    def parse(payload, resp):
        if not isinstance(payload, dict) or not payload.get("login"):
            return False, "GitHub user payload missing login", {}
        detail = (
            f"{payload.get('login')} name={payload.get('name')} "
            f"company={payload.get('company')} blog={payload.get('blog')} "
            f"public_repos={payload.get('public_repos')} followers={payload.get('followers')} "
            f"created={payload.get('created_at')}"
        )
        return True, detail, {
            "login": payload.get("login"),
            "name": payload.get("name"),
            "bio": payload.get("bio"),
            "company": payload.get("company"),
            "blog": payload.get("blog"),
            "location": payload.get("location"),
            "public_repos": payload.get("public_repos"),
            "followers": payload.get("followers"),
            "created_at": payload.get("created_at"),
            "html_url": payload.get("html_url"),
        }

    return await _username_http(
        "github",
        query,
        f"https://api.github.com/users/{quote(query)}",
        json_ok=parse,
        headers={"Accept": "application/vnd.github+json"},
    )


async def reddit_username(query: str, kind: str) -> dict:
    def parse(payload, resp):
        data = payload.get("data") if isinstance(payload, dict) else None
        if not data or data.get("is_suspended"):
            return False, "Reddit user missing or suspended", {}
        name = data.get("name") or query
        detail = (
            f"u/{name} karma={data.get('total_karma')} "
            f"created={data.get('created_utc')} icon={data.get('icon_img')}"
        )
        return True, detail, {"name": name, "total_karma": data.get("total_karma"), "created_utc": data.get("created_utc")}

    return await _username_http(
        "reddit",
        query,
        f"https://www.reddit.com/user/{quote(query)}/about.json",
        json_ok=parse,
        headers={"Accept": "application/json"},
    )


async def keybase_username(query: str, kind: str) -> dict:
    def parse(payload, resp):
        them = ((payload or {}).get("them") or [None])[0]
        if not them:
            return False, "Keybase returned no user", {}
        basics = them.get("basics") or {}
        profile = them.get("profile") or {}
        detail = f"{basics.get('username')} {profile.get('full_name') or ''} {profile.get('location') or ''}".strip()
        return True, detail, {"username": basics.get("username"), "full_name": profile.get("full_name")}

    return await _username_http(
        "keybase",
        query,
        f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={quote(query)}",
        json_ok=parse,
    )


async def hackernews_username(query: str, kind: str) -> dict:
    def parse(payload, resp):
        if not payload or not isinstance(payload, dict) or not payload.get("id"):
            return False, "Hacker News user not found", {}
        detail = f"id={payload.get('id')} karma={payload.get('karma')} created={payload.get('created')}"
        return True, detail, {"id": payload.get("id"), "karma": payload.get("karma"), "created": payload.get("created")}

    client = get_client()
    url = f"https://hacker-news.firebaseio.com/v0/user/{quote(query)}.json"
    resp = await client.get(url)
    if resp.status_code != 200:
        raise RuntimeError(f"hackernews HTTP {resp.status_code}")
    payload = resp.json()
    present, detail, meta = parse(payload, resp)
    findings = []
    entities = []
    edges = []
    hits = 0
    profile = f"https://news.ycombinator.com/user?id={quote(query)}"
    if present:
        hits = 1
        eid = f"account:hackernews:{query.lower()}"
        entities.append(entity(eid, "account", f"hn/{query}", "hackernews", "high", **meta))
        edges.append(edge(f"username:{query.lower()}", eid, "profile", "hackernews"))
        findings.append(finding("hackernews", "username", "Hacker News profile found", detail, url=profile, severity="signal"))
    else:
        findings.append(finding("hackernews", "username", "No Hacker News profile", detail, url=profile, severity="info"))
    return result(entities=entities, edges=edges, findings=findings, hitCount=hits, summary=detail)


async def gitlab_username(query: str, kind: str) -> dict:
    def parse(payload, resp):
        if not isinstance(payload, list) or not payload:
            return False, "GitLab returned no users", {}
        user = payload[0]
        detail = f"{user.get('username')} name={user.get('name')} state={user.get('state')}"
        return True, detail, {"username": user.get("username"), "name": user.get("name"), "web_url": user.get("web_url")}

    return await _username_http(
        "gitlab",
        query,
        f"https://gitlab.com/api/v4/users?username={quote(query)}",
        json_ok=parse,
    )


async def pypi_username(query: str, kind: str) -> dict:
    client = get_client()
    url = f"https://pypi.org/user/{quote(query)}/"
    resp = await client.get(url)
    body = resp.text[:4000]
    if "Client Challenge" in body or "challenge" in body.lower() and "pypi" in body.lower() and query.lower() not in body.lower():
        raise RuntimeError("PyPI returned a bot challenge page")
    if resp.status_code == 404:
        return result(
            findings=[finding("pypi", "username", "No PyPI profile", f"{url} returned HTTP 404", url=url)],
            hitCount=0,
            summary="PyPI user not found",
        )
    if resp.status_code != 200:
        raise RuntimeError(f"pypi HTTP {resp.status_code}")
    present = query.lower() in body.lower() and "Client Challenge" not in body
    if not present:
        return result(
            findings=[finding("pypi", "username", "No PyPI profile", "Profile page did not mention the username", url=url)],
            hitCount=0,
            summary="PyPI user not confirmed",
        )
    eid = f"account:pypi:{query.lower()}"
    return result(
        entities=[entity(eid, "account", f"pypi/{query}", "pypi", "medium", url=url)],
        edges=[edge(f"username:{query.lower()}", eid, "profile", "pypi")],
        findings=[finding("pypi", "username", "PyPI profile found", url, url=url, severity="signal")],
        hitCount=1,
        summary=f"PyPI profile {url}",
    )


async def npm_username(query: str, kind: str) -> dict:
    return await _username_http("npm", query, f"https://www.npmjs.com/~{quote(query)}")


async def medium_username(query: str, kind: str) -> dict:
    return await _username_http(
        "medium",
        query,
        f"https://medium.com/@{quote(query)}",
        missing_statuses={404, 410},
    )


async def mastodon_username(query: str, kind: str) -> dict:
    def parse(payload, resp):
        if not isinstance(payload, dict) or not payload.get("username"):
            return False, "Mastodon account not found", {}
        detail = (
            f"@{payload.get('acct')} display={payload.get('display_name')} "
            f"followers={payload.get('followers_count')} statuses={payload.get('statuses_count')}"
        )
        return True, detail, {
            "acct": payload.get("acct"),
            "display_name": payload.get("display_name"),
            "url": payload.get("url"),
            "followers_count": payload.get("followers_count"),
        }

    return await _username_http(
        "mastodon",
        query,
        f"https://mastodon.social/api/v1/accounts/lookup?acct={quote(query)}",
        json_ok=parse,
    )


async def gravatar_username(query: str, kind: str) -> dict:
    def parse(payload, resp):
        entries = (payload or {}).get("entry") or []
        if not entries:
            return False, "No Gravatar JSON profile", {}
        entry = entries[0]
        detail = f"{entry.get('displayName')} {entry.get('preferredUsername')}"
        return True, detail, {"displayName": entry.get("displayName"), "profileUrl": entry.get("profileUrl")}

    return await _username_http(
        "gravatar-username",
        query,
        f"https://www.gravatar.com/{quote(query)}.json",
        json_ok=parse,
    )
