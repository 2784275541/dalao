"""DOM XSS 静态判定：脚本里有没有「可控来源 → 危险 sink」的直连。

不是真浏览器，所以只能给现象：
    location.hash / search  →  innerHTML / eval / document.write

真实可利用性依赖运行时（框架转义、CSP、sink 是否真的执行），静态分析看不出来。
"""

from __future__ import annotations

import re

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact

SOURCES = (
    "location.hash",
    "location.search",
    "location.href",
    "document.url",
    "document.referrer",
    "urlsearchparams",
)

SINKS = (
    ("innerhtml", "innerHTML"),
    ("outerhtml", "outerHTML"),
    ("document.write", "document.write"),
    ("eval(", "eval"),
    ("settimeout(", "setTimeout"),
    ("setinterval(", "setInterval"),
    ("insertadjacenthtml", "insertAdjacentHTML"),
    ("srcdoc", "srcdoc"),
)

SCRIPT_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.I | re.S)


async def run(ctx, url: str, result):
    content_type = (result.headers.get("content-type") or "").lower()
    if "html" not in content_type:
        return []

    scripts = SCRIPT_RE.findall(result.text or "")
    if not scripts:
        return []

    facts = []
    seen: set[tuple[str, str]] = set()
    for script in scripts:
        lowered = script.lower()
        source = next((item for item in SOURCES if item in lowered), "")
        if not source:
            continue
        sink = next((label for key, label in SINKS if key in lowered), "")
        if not sink:
            continue
        if (source, sink) in seen:
            continue
        seen.add((source, sink))
        facts.append(
            _fact(
                ctx,
                FactCategory.CLIENT_SINK,
                f"疑似 DOM XSS: {sink} ← {source}",
                f"{url} 的内联脚本里同时出现可控来源（{source}）与危险 sink"
                f"（{sink}），数据可能未经净化就进入 DOM。"
                f"这是静态判断，运行时是否真的执行需要浏览器确认。",
                Severity.LOW,
                FactStatus.PHENOMENON,
                action=f"GET {url} 并静态分析内联脚本",
                target=url,
                observed=f"脚本中同时出现 {source} 与 {sink}",
            )
        )
        if len(facts) >= 3:
            break
    return facts


CHECK = CheckSpec(
    name="dom_sinks",
    run=run,
    target="url",
    order=45,
    description="DOM XSS 静态判定（来源 → sink 直连）",
    rule_id="dom_xss_static",
    category="client_sink",
    severity="low",
    pack="client",
    tags=("dom", "xss", "static"),
    docs="扫描内联脚本中 location.hash/search 到 innerHTML/eval 的直连",
    test="verify_stage3.py",
)
