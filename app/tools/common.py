from __future__ import annotations

from typing import Any


def entity(
    eid: str,
    etype: str,
    label: str,
    source: str,
    confidence: str = "medium",
    **meta: Any,
) -> dict[str, Any]:
    return {
        "id": eid,
        "type": etype,
        "label": label,
        "source": source,
        "confidence": confidence,
        "meta": meta,
    }


def edge(frm: str, to: str, label: str, source: str) -> dict[str, Any]:
    return {"from": frm, "to": to, "label": label, "source": source}


def finding(
    tool: str,
    category: str,
    title: str,
    detail: str,
    url: str = "",
    severity: str = "info",
) -> dict[str, Any]:
    return {
        "tool": tool,
        "category": category,
        "title": title,
        "detail": detail,
        "url": url,
        "severity": severity,
    }


def result(
    *,
    entities: list[dict[str, Any]] | None = None,
    edges: list[dict[str, Any]] | None = None,
    findings: list[dict[str, Any]] | None = None,
    summary: str = "",
    hitCount: int | None = None,
) -> dict[str, Any]:
    findings = findings or []
    entities = entities or []
    return {
        "entities": entities,
        "edges": edges or [],
        "findings": findings,
        "summary": summary,
        "hitCount": len(findings) if hitCount is None else hitCount,
    }
