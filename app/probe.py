from __future__ import annotations

import importlib.metadata
import subprocess
from typing import Any

from app.catalog import ACCOUNTING, RESTRICTED_TOOLS, SERVER_TOOLS
from app.runtime import resolve_bin

LIVE_TOOL_SPECS: list[dict[str, Any]] = [
    {"id": "holehe", "kind": "python", "module": "holehe", "bin": "holehe", "identifiers": ["email"]},
    {"id": "socialscan", "kind": "python", "module": "socialscan", "bin": "socialscan", "identifiers": ["email", "username"]},
    {"id": "gravatar", "kind": "builtin", "identifiers": ["email"]},
    {"id": "openpgp", "kind": "builtin", "identifiers": ["email"]},
    {"id": "github-email", "kind": "builtin", "identifiers": ["email"]},
    {"id": "dnspython", "kind": "python", "module": "dns", "dist": "dnspython", "identifiers": ["email", "domain", "ip", "url"]},
    {"id": "disposable-email", "kind": "builtin", "identifiers": ["email"]},
    {"id": "ignorant", "kind": "python", "module": "ignorant", "bin": "ignorant", "identifiers": ["phone"]},
    {"id": "phonenumbers", "kind": "python", "module": "phonenumbers", "identifiers": ["phone"]},
    {"id": "nanpa", "kind": "builtin", "identifiers": ["phone"]},
    {"id": "phone-footprint", "kind": "builtin", "identifiers": ["phone"]},
    {"id": "maigret", "kind": "python", "module": "maigret", "bin": "maigret", "identifiers": ["username"]},
    {"id": "github", "kind": "builtin", "identifiers": ["username"]},
    {"id": "reddit", "kind": "builtin", "identifiers": ["username"]},
    {"id": "keybase", "kind": "builtin", "identifiers": ["username"]},
    {"id": "hackernews", "kind": "builtin", "identifiers": ["username"]},
    {"id": "gitlab", "kind": "builtin", "identifiers": ["username"]},
    {"id": "pypi", "kind": "builtin", "identifiers": ["username"]},
    {"id": "npm", "kind": "builtin", "identifiers": ["username"]},
    {"id": "medium", "kind": "builtin", "identifiers": ["username"]},
    {"id": "mastodon", "kind": "builtin", "identifiers": ["username"]},
    {"id": "gravatar-username", "kind": "builtin", "identifiers": ["username"]},
    {"id": "rdap", "kind": "builtin", "identifiers": ["domain", "ip", "url"]},
    {"id": "crtsh", "kind": "builtin", "identifiers": ["domain", "url"]},
    {"id": "http-inspect", "kind": "python", "module": "httpx", "identifiers": ["domain", "ip", "url"]},
    {"id": "tls-cert", "kind": "builtin", "identifiers": ["domain", "url"]},
    {"id": "geoip", "kind": "builtin", "identifiers": ["domain", "ip", "url"]},
    {"id": "typosquat", "kind": "builtin", "identifiers": ["domain", "url"]},
    {"id": "exiftool", "kind": "binary", "bin": "exiftool", "identifiers": ["url"]},
    {"id": "crypto", "kind": "builtin", "identifiers": ["crypto"]},
]


def _dist_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _module_ok(name: str) -> bool:
    try:
        __import__(name)
        return True
    except Exception:
        return False


def _binary_version(binary: str) -> str | None:
    path = resolve_bin(binary)
    if not path:
        return None
    for args in ([path, "--version"], [path, "-ver"], [path, "-v"]):
        try:
            proc = subprocess.run(args, capture_output=True, text=True, timeout=4)
            text = (proc.stdout or proc.stderr or "").strip().splitlines()
            if text:
                return text[0][:80]
        except Exception:
            continue
    return path


def probe_live_tools() -> list[dict[str, Any]]:
    live: list[dict[str, Any]] = []
    for spec in LIVE_TOOL_SPECS:
        version = "builtin"
        installed = True
        if spec["kind"] == "python":
            module = spec["module"]
            dist = spec.get("dist") or module
            installed = _module_ok(module)
            version = _dist_version(dist) or ("present" if installed else "missing")
            if spec.get("bin") and not resolve_bin(spec["bin"]) and spec["id"] in {"holehe", "socialscan", "ignorant", "maigret"}:
                installed = False
        elif spec["kind"] == "binary":
            version = _binary_version(spec["bin"])
            installed = version is not None
        if installed:
            live.append(
                {
                    "id": spec["id"],
                    "version": version,
                    "identifiers": spec["identifiers"],
                }
            )
    return live


def live_tool_ids() -> list[str]:
    return [item["id"] for item in probe_live_tools()]


def capabilities_payload() -> dict[str, Any]:
    live = probe_live_tools()
    live_ids = {item["id"] for item in live}
    return {
        "profile": "render-free",
        "liveTools": live,
        "liveToolCount": len(live),
        "catalog": {
            **ACCOUNTING,
            "serverTools": SERVER_TOOLS,
            "restrictedTools": RESTRICTED_TOOLS,
            "liveOnThisHost": sorted(live_ids),
            "serverRunnableNotLiveHere": [
                item["id"] for item in SERVER_TOOLS if item["id"] not in live_ids
            ],
        },
    }
