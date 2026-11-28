"""证据回放：把报告里的请求重新发一次，比较状态/长度/关键文本。

用途不是重新挖，而是确认「报告里的证据还能复现」。回放仍走 Egress，
所以 scope、预算、限速、审计全部生效。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

REQUEST_RE = re.compile(
    r"\b(GET|HEAD|POST|PUT|PATCH|OPTIONS|DELETE)\s+(https?://[^\s'\"]+)",
    re.IGNORECASE,
)


@dataclass(slots=True)
class ReplayResult:
    fact_id: str
    title: str
    method: str
    url: str
    status: int
    length: int
    ok: bool
    error: str = ""

    def as_dict(self) -> dict:
        return {
            "fact_id": self.fact_id,
            "title": self.title,
            "method": self.method,
            "url": self.url,
            "status": self.status,
            "length": self.length,
            "ok": self.ok,
            "error": self.error,
        }


def _request_from_fact(fact: dict) -> tuple[str, str]:
    for evidence in fact.get("evidence") or []:
        for key in ("request", "action"):
            text = str(evidence.get(key) or "")
            match = REQUEST_RE.search(text)
            if match:
                return match.group(1).upper(), match.group(2)
    return "", ""


async def replay_fact(egress, fact: dict, *, identity: str = "") -> ReplayResult:
    fact_id = str(fact.get("id") or "")
    title = str(fact.get("title") or "")
    method, url = _request_from_fact(fact)
    if not method or not url:
        return ReplayResult(
            fact_id=fact_id, title=title, method="", url="", status=0,
            length=0, ok=False, error="没有可解析的请求",
        )
    try:
        result = await egress.request(
            method, url, tag="replay", worker="replay", identity=identity
        )
    except Exception as exc:  # noqa: BLE001
        return ReplayResult(
            fact_id=fact_id, title=title, method=method, url=url,
            status=0, length=0, ok=False, error=f"{type(exc).__name__}: {exc}",
        )
    return ReplayResult(
        fact_id=fact_id,
        title=title,
        method=method,
        url=url,
        status=result.status,
        length=result.size,
        ok=result.ok,
        error=result.error,
    )


async def replay_report(
    path: str | Path,
    egress,
    *,
    limit: int = 50,
    identity: str = "",
) -> list[ReplayResult]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    facts = payload.get("vulnerabilities") or []
    results: list[ReplayResult] = []
    for fact in facts[: max(1, int(limit))]:
        results.append(await replay_fact(egress, fact, identity=identity))
    return results
