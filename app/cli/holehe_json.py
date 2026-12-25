#!/usr/bin/env python3
"""Run holehe modules and emit structured JSON. No update checks, no TTY UI."""

from __future__ import annotations

import json
import sys
from types import SimpleNamespace

import httpx
import trio
from holehe.core import get_functions, import_submodules, launch_module


async def run(email: str) -> None:
    args = SimpleNamespace(nopasswordrecovery=False)
    modules = import_submodules("holehe.modules")
    websites = get_functions(modules, args)
    out: list[dict] = []
    timeout = httpx.Timeout(8.0, connect=5.0)
    limits = httpx.Limits(max_connections=40, max_keepalive_connections=20)
    async with httpx.AsyncClient(timeout=timeout, limits=limits, follow_redirects=True) as client:
        async with trio.open_nursery() as nursery:
            for website in websites:
                nursery.start_soon(launch_module, website, email, client, out)
    payload = {
        "tool": "holehe",
        "email": email,
        "modules": len(websites),
        "results": out,
    }
    sys.stdout.write(json.dumps(payload, default=str))
    sys.stdout.flush()


def main() -> None:
    if len(sys.argv) != 2 or "@" not in sys.argv[1]:
        sys.stderr.write("usage: holehe_json.py email@example.com\n")
        sys.exit(2)
    trio.run(run, sys.argv[1].strip())


if __name__ == "__main__":
    main()
