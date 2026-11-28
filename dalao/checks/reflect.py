"""反射型 XSS：标记串是否被原样回显在 HTML 里。"""

from __future__ import annotations

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact, with_param


async def run(ctx, url: str, name: str):
    payload = f"<{ctx.marker}x>"
    probe = with_param(url, name, payload)
    result = await ctx.request("GET", probe, tag="xss")
    if not result.ok or payload not in result.text:
        return []
    if f"&lt;{ctx.marker}" in result.text:
        return []

    content_type = (result.headers.get("content-type") or "").lower()
    if "text/html" not in content_type:
        # 回显在 JSON / 纯文本里不算 XSS。这种情况只记现象，绝不升级成漏洞。
        return [
            _fact(
                ctx,
                FactCategory.CLIENT_SINK,
                f"参数 {name} 被原样回显（非 HTML 上下文）",
                f"向 {name} 参数发送 {payload}，响应里包含未编码的原始内容，但"
                f" Content-Type 是 {content_type or '未知'}，不构成可执行上下文，"
                f" 暂按现象保留。",
                action=f"发送 {payload} 到 {name} 参数",
                target=probe,
                observed=f"响应 {result.status}，body 含 {payload}，"
                f"Content-Type={content_type or '未知'}",
            )
        ]

    detail = (
        f"向 {name} 参数发送标记串 {payload}，响应体中原样回显且未做 HTML "
        f"实体编码，浏览器会把它解析为标签，构成反射型 XSS。"
    )
    return [
        _fact(
            ctx,
            FactCategory.CLIENT_SINK,
            f"反射型 XSS: {name} 参数",
            detail,
            Severity.MEDIUM,
            FactStatus.VULNERABILITY,
            action=f"发送 {payload} 到 {name} 参数",
            target=probe,
            observed=f"响应 {result.status}，body 原样包含 {payload}",
            request=f"GET {probe}",
            response=result.snippet(200),
        )
    ]


CHECK = CheckSpec(
    name="reflect",
    run=run,
    order=10,
    description="反射型 XSS（只认 HTML 上下文）",
    rule_id="xss_reflect",
    category="client_sink",
    severity="medium",
    pack="injection",
    tags=("xss", "html"),
    docs="标记串是否原样出现在 text/html，且未做 HTML 实体编码",
    test="verify_coverage.py",
)
