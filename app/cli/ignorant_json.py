#!/usr/bin/env python3
"""Run ignorant modules and emit structured JSON."""

from __future__ import annotations

import json
import sys

import httpx
import trio
from ignorant.core import get_functions, import_submodules, launch_module


async def run(country_code: str, phone: str) -> None:
    modules = import_submodules("ignorant.modules")
    websites = get_functions(modules)
    out: list[dict] = []
    timeout = httpx.Timeout(8.0, connect=5.0)
    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        async with trio.open_nursery() as nursery:
            for website in websites:
                nursery.start_soon(launch_module, website, phone, country_code, client, out)
    payload = {
        "tool": "ignorant",
        "countryCode": country_code,
        "phone": phone,
        "modules": len(websites),
        "results": out,
    }
    sys.stdout.write(json.dumps(payload, default=str))
    sys.stdout.flush()


def main() -> None:
    if len(sys.argv) != 3:
        sys.stderr.write("usage: ignorant_json.py COUNTRY_CODE NATIONAL_NUMBER\n")
        sys.exit(2)
    trio.run(run, sys.argv[1].strip().lstrip("+"), sys.argv[2].strip())


if __name__ == "__main__":
    main()
