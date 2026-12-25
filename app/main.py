from __future__ import annotations

import hmac
import os
from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse

from app.detect import SUPPORTED_TYPES, detect_type
from app.http_client import close_client
from app.models import EnrichRequest
from app.probe import capabilities_payload, live_tool_ids, probe_live_tools
from app.runtime import execute_tool, rss_mb
from app.tools import crypto_tools, email_tools, media_tools, network_tools, phone_tools, username_tools
from app.tools.email_tools import preload_holehe
from app.tools.username_tools import preload_maigret

app = FastAPI(title="1811-osint-worker", version="1.0.0", docs_url=None, redoc_url=None)

TOOL_FUNCS = {
    "holehe": (email_tools.holehe_check, True),
    "socialscan": (email_tools.socialscan_check, True),
    "gravatar": (email_tools.gravatar_email, False),
    "openpgp": (email_tools.openpgp_lookup, False),
    "github-email": (email_tools.github_email_search, False),
    "dnspython": (None, False),  # filled per type
    "disposable-email": (email_tools.disposable_check, False),
    "ignorant": (phone_tools.ignorant_check, True),
    "phonenumbers": (phone_tools.phonenumbers_lookup, False),
    "nanpa": (phone_tools.nanpa_heuristics, False),
    "phone-footprint": (phone_tools.phone_footprint, False),
    "maigret": (username_tools.maigret_check, True),
    "github": (username_tools.github_username, False),
    "reddit": (username_tools.reddit_username, False),
    "keybase": (username_tools.keybase_username, False),
    "hackernews": (username_tools.hackernews_username, False),
    "gitlab": (username_tools.gitlab_username, False),
    "pypi": (username_tools.pypi_username, False),
    "npm": (username_tools.npm_username, False),
    "medium": (username_tools.medium_username, False),
    "mastodon": (username_tools.mastodon_username, False),
    "gravatar-username": (username_tools.gravatar_username, False),
    "rdap": (network_tools.rdap_lookup, False),
    "crtsh": (network_tools.crtsh_lookup, False),
    "http-inspect": (network_tools.http_inspect, False),
    "tls-cert": (network_tools.tls_inspect, False),
    "geoip": (network_tools.geoip_lookup, False),
    "typosquat": (network_tools.typosquat_check, False),
    "exiftool": (media_tools.exiftool_inspect, False),
    "crypto": (crypto_tools.crypto_lookup, False),
}

TYPE_TOOLS = {
    "email": [
        "holehe",
        "socialscan",
        "gravatar",
        "openpgp",
        "github-email",
        "dnspython",
        "disposable-email",
    ],
    "phone": ["ignorant", "phonenumbers", "nanpa", "phone-footprint"],
    "username": [
        "maigret",
        "socialscan",
        "github",
        "reddit",
        "keybase",
        "hackernews",
        "gitlab",
        "pypi",
        "npm",
        "medium",
        "mastodon",
        "gravatar-username",
    ],
    "domain": ["dnspython", "rdap", "crtsh", "http-inspect", "tls-cert", "geoip", "typosquat"],
    "ip": ["dnspython", "rdap", "geoip", "http-inspect"],
    "url": ["http-inspect", "tls-cert", "dnspython", "rdap", "crtsh", "geoip", "typosquat", "exiftool"],
    "crypto": ["crypto"],
}


def _expected_token() -> str:
    return os.environ.get("OSINT_WORKER_TOKEN", "").strip()


async def require_token(authorization: str | None = Header(default=None)) -> None:
    expected = _expected_token()
    if not expected:
        return
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="missing bearer token")
    provided = authorization.split(" ", 1)[1].strip()
    if not hmac.compare_digest(provided, expected):
        raise HTTPException(status_code=401, detail="invalid bearer token")


def _tool_fn(tool_id: str, kind: str):
    if tool_id == "dnspython":
        if kind == "email":
            return email_tools.email_dns, False
        return network_tools.dns_lookup, False
    fn, heavy = TOOL_FUNCS[tool_id]
    return fn, heavy


def _dedupe(items: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for item in items:
        marker = str(item.get(key) or item)
        if marker in seen:
            continue
        seen.add(marker)
        out.append(item)
    return out


@app.on_event("startup")
async def _startup() -> None:
    preload_holehe()
    preload_maigret()


@app.on_event("shutdown")
async def _shutdown() -> None:
    await close_client()


@app.get("/")
async def root() -> dict[str, Any]:
    return {
        "service": "1811-osint-worker",
        "health": "/health",
        "capabilities": "/capabilities",
        "enrich": "/api/enrich",
    }


@app.get("/health")
async def health() -> dict[str, Any]:
    live = probe_live_tools()
    return {
        "ok": True,
        "profile": "render-free",
        "memoryLimitMb": 512,
        "liveTools": [item["id"] for item in live],
        "rssMb": rss_mb(),
    }


@app.get("/capabilities")
async def capabilities() -> dict[str, Any]:
    return capabilities_payload()


async def _enrich(body: EnrichRequest) -> dict[str, Any]:
    query = body.query.strip()
    if not query:
        raise HTTPException(status_code=400, detail="query is required")
    kind = body.type or detect_type(query)
    if kind not in SUPPORTED_TYPES:
        raise HTTPException(status_code=400, detail=f"unsupported type {kind}")

    live = set(live_tool_ids())
    selected = [tool for tool in TYPE_TOOLS[kind] if tool in live]
    skipped = [tool for tool in TYPE_TOOLS[kind] if tool not in live]

    root_entity = {
        "id": f"{kind}:{query.lower() if kind != 'url' else query}",
        "type": kind,
        "label": query,
        "source": "query",
        "confidence": "high",
        "meta": {},
    }

    import asyncio

    tasks = []
    for tool_id in selected:
        fn, heavy = _tool_fn(tool_id, kind)
        tasks.append(execute_tool(tool_id, query, kind, fn, heavy=heavy))
    runs = await asyncio.gather(*tasks) if tasks else []

    entities = [root_entity]
    edges: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    tool_runs: list[dict[str, Any]] = []
    for run in runs:
        entities.extend(run.get("entities") or [])
        edges.extend(run.get("edges") or [])
        findings.extend(run.get("findings") or [])
        tool_runs.append(
            {
                "tool": run["tool"],
                "status": run["status"],
                "durationMs": run["durationMs"],
                "hitCount": run["hitCount"],
                "summary": run["summary"],
            }
        )
    for tool_id in skipped:
        tool_runs.append(
            {
                "tool": tool_id,
                "status": "skipped",
                "durationMs": 0,
                "hitCount": 0,
                "summary": "tool is not installed on this host",
            }
        )

    return {
        "query": query,
        "type": kind,
        "executedAt": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "entities": _dedupe(entities, "id"),
        "edges": edges,
        "findings": findings,
        "toolRuns": tool_runs,
    }


@app.post("/api/enrich")
async def enrich_api(body: EnrichRequest, _: None = Depends(require_token)) -> JSONResponse:
    payload = await _enrich(body)
    return JSONResponse(payload)


@app.post("/enrich")
async def enrich_alias(body: EnrichRequest, _: None = Depends(require_token)) -> JSONResponse:
    payload = await _enrich(body)
    return JSONResponse(payload)
