from __future__ import annotations

import asyncio
import os
import shutil
import sys
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

TOOL_TIMEOUT_S = float(os.environ.get("OSINT_TOOL_TIMEOUT", "12"))
TOOL_TIMEOUTS = {
    "holehe": float(os.environ.get("OSINT_HOLEHE_TIMEOUT", "25")),
    "socialscan": float(os.environ.get("OSINT_SOCIALSCAN_TIMEOUT", "25")),
    "maigret": float(os.environ.get("OSINT_MAIGRET_TIMEOUT", "25")),
}
MAX_CONCURRENCY = int(os.environ.get("OSINT_MAX_CONCURRENCY", "3"))
SEMAPHORE = asyncio.Semaphore(MAX_CONCURRENCY)
HEAVY_LOCK = asyncio.Semaphore(1)


def tool_timeout(name: str) -> float:
    return TOOL_TIMEOUTS.get(name, TOOL_TIMEOUT_S)

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)


def rss_mb() -> float:
    try:
        with open("/proc/self/status", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    return round(kb / 1024.0, 1)
    except OSError:
        return 0.0
    return 0.0


async def run_subprocess(
    args: list[str],
    timeout: float = TOOL_TIMEOUT_S,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[int, str, str]:
    merged = os.environ.copy()
    bindir = str(interpreter_bin_dir())
    merged["PATH"] = bindir + os.pathsep + merged.get("PATH", "")
    if env:
        merged.update(env)
    proc = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=cwd,
        env=merged,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        try:
            await asyncio.wait_for(proc.wait(), timeout=2)
        except asyncio.TimeoutError:
            pass
        raise
    return proc.returncode or 0, stdout.decode("utf-8", "replace"), stderr.decode("utf-8", "replace")


def python_bin() -> str:
    return sys.executable


def interpreter_bin_dir() -> Path:
    return Path(sys.prefix) / "bin"


def resolve_bin(name: str) -> str | None:
    candidate = interpreter_bin_dir() / name
    if candidate.exists() and os.access(candidate, os.X_OK):
        return str(candidate)
    found = shutil.which(name)
    if found:
        return found
    return None


ToolFn = Callable[[str, str], Awaitable[dict[str, Any]]]


async def execute_tool(name: str, query: str, kind: str, fn: ToolFn, heavy: bool = False) -> dict[str, Any]:
    started = time.perf_counter()
    empty = {
        "entities": [],
        "edges": [],
        "findings": [],
        "hitCount": 0,
        "summary": "",
    }
    lock = HEAVY_LOCK if heavy else None
    timeout_s = tool_timeout(name)
    try:
        async with SEMAPHORE:
            if lock is not None:
                await lock.acquire()
            try:
                result = await asyncio.wait_for(fn(query, kind), timeout=timeout_s)
            finally:
                if lock is not None:
                    lock.release()
        duration = int((time.perf_counter() - started) * 1000)
        payload = {**empty, **(result or {})}
        raw_hits = payload.get("hitCount")
        hit_count = int(len(payload.get("findings") or []) if raw_hits is None else raw_hits)
        return {
            "tool": name,
            "status": "ok",
            "durationMs": duration,
            "hitCount": hit_count,
            "summary": payload.get("summary") or f"{hit_count} hit(s)",
            "entities": payload.get("entities") or [],
            "edges": payload.get("edges") or [],
            "findings": payload.get("findings") or [],
        }
    except asyncio.TimeoutError:
        duration = int((time.perf_counter() - started) * 1000)
        return {
            "tool": name,
            "status": "timeout",
            "durationMs": duration,
            "hitCount": 0,
            "summary": f"Timed out after {int(timeout_s)}s",
            "entities": [],
            "edges": [],
            "findings": [],
        }
    except Exception as exc:  # noqa: BLE001 - tool isolation boundary
        duration = int((time.perf_counter() - started) * 1000)
        return {
            "tool": name,
            "status": "error",
            "durationMs": duration,
            "hitCount": 0,
            "summary": f"{type(exc).__name__}: {exc}"[:300],
            "entities": [],
            "edges": [],
            "findings": [],
        }
