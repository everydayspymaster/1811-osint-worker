from __future__ import annotations

import json
import os
import tempfile
from urllib.parse import urlparse

import httpx

from app.http_client import get_client
from app.runtime import TOOL_TIMEOUT_S, resolve_bin, run_subprocess
from app.tools.common import entity, finding, result

IMAGE_EXTS = (".jpg", ".jpeg", ".png", ".gif", ".webp", ".tif", ".tiff", ".bmp", ".heic")


def _looks_like_image(url: str, content_type: str) -> bool:
    path = urlparse(url).path.lower()
    if any(path.endswith(ext) for ext in IMAGE_EXTS):
        return True
    return content_type.lower().startswith("image/")


async def exiftool_inspect(query: str, kind: str) -> dict:
    target = query.strip()
    if not target.lower().startswith(("http://", "https://")):
        if kind == "url":
            target = "https://" + target
        else:
            return result(
                findings=[
                    finding(
                        "exiftool",
                        kind,
                        "No image URL to inspect",
                        "exiftool runs when the query is an image URL or the fetched resource is an image",
                        severity="info",
                    )
                ],
                hitCount=0,
                summary="skipped: query is not an image URL",
            )
    client = get_client()
    resp = await client.get(target, timeout=httpx.Timeout(8.0, connect=5.0))
    content_type = resp.headers.get("content-type", "")
    if not _looks_like_image(str(resp.url), content_type):
        return result(
            findings=[
                finding(
                    "exiftool",
                    kind,
                    "Fetched resource is not an image",
                    f"{resp.url} content-type={content_type or 'unknown'}",
                    url=str(resp.url),
                    severity="info",
                )
            ],
            hitCount=0,
            summary="not an image",
        )
    body = resp.content[: 2_000_000]
    suffix = os.path.splitext(urlparse(str(resp.url)).path)[1] or ".bin"
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, f"sample{suffix}")
        with open(path, "wb") as handle:
            handle.write(body)
        exiftool_bin = resolve_bin("exiftool") or "exiftool"
        code, stdout, stderr = await run_subprocess(
            [exiftool_bin, "-json", "-n", path],
            timeout=max(1.0, TOOL_TIMEOUT_S - 0.4),
        )
    if code != 0:
        raise RuntimeError(stderr.strip() or f"exiftool exited {code}")
    rows = json.loads(stdout or "[]")
    meta = rows[0] if rows else {}
    interesting = {
        key: meta.get(key)
        for key in (
            "FileType",
            "MIMEType",
            "ImageWidth",
            "ImageHeight",
            "Make",
            "Model",
            "DateTimeOriginal",
            "CreateDate",
            "GPSLatitude",
            "GPSLongitude",
            "Software",
            "Artist",
            "Copyright",
        )
        if meta.get(key) not in (None, "")
    }
    gps = interesting.get("GPSLatitude") is not None and interesting.get("GPSLongitude") is not None
    findings = [
        finding(
            "exiftool",
            kind,
            "Image metadata extracted",
            json.dumps(interesting, default=str)[:800],
            url=str(resp.url),
            severity="warning" if gps else "info",
        )
    ]
    entities = [
        entity(
            f"file:{resp.url}",
            "image",
            str(resp.url),
            "exiftool",
            "high",
            metadata=interesting,
        )
    ]
    return result(
        entities=entities,
        findings=findings,
        hitCount=1 if interesting else 0,
        summary=f"exiftool fields={len(interesting)} gps={gps}",
    )
