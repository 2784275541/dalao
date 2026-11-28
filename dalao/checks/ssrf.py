"""SSRF：URL 类参数指向自家 canary，看服务端是否替我们取回。"""

from __future__ import annotations

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact, with_param

URL_PARAM_HINTS = (
    "url",
    "uri",
    "link",
    "redirect",
    "next",
    "target",
    "fetch",
    "site",
    "webhook",
    "callback",
    "img",
)


def applies(param_name: str) -> bool:
    return param_name.lower() in URL_PARAM_HINTS


async def run(ctx, url: str, name: str):
    # OOB：盲 SSRF 不依赖目标回显，服务端只要访问我们的回连地址即可确认
    if getattr(ctx, "oob", None) is not None:
        token = ctx.oob.issue("ssrf")
        oob_url = ctx.oob.url(token)
        probe = with_param(url, name, oob_url)
        result = await ctx.request("GET", probe, tag="ssrf")
        hits = await ctx.oob.await_hit(token, timeout=2.0)
        if hits:
            hit = hits[0]
            return [
                _fact(
                    ctx,
                    FactCategory.PARSER,
                    f"SSRF（OOB）: {name} 参数",
                    f"把 {name} 参数改成 OOB 地址后，服务端从 {hit.remote} "
                    f"访问了 {hit.method} {hit.path}，证明请求目标可控。",
                    Severity.HIGH,
                    FactStatus.VULNERABILITY,
                    action=f"发送 OOB 地址到 {name} 参数",
                    target=probe,
                    observed=f"OOB 命中 {hit.method} {hit.path}，来源 {hit.remote}",
                    request=f"GET {probe}",
                    response=result.snippet(200),
                    extra_evidence=[
                        {
                            "action": "OOB 回连",
                            "target": oob_url,
                            "observed": f"{hit.method} {hit.path} from {hit.remote}",
                            "identity": "",
                        }
                    ],
                )
            ]

    canary = f"{ctx.base_url.rstrip('/')}/__canary?t={ctx.marker}"
    probe = with_param(url, name, canary)
    result = await ctx.request("GET", probe, tag="ssrf")
    if not result.ok or ctx.marker not in result.text:
        return []

    detail = (
        f"把 {name} 参数改成内部地址 {canary} 后，服务端代我们发起了请求并把 "
        f"canary 内容回显出来，说明该参数可控服务端请求目标，存在 SSRF。"
    )
    return [
        _fact(
            ctx,
            FactCategory.PARSER,
            f"SSRF: {name} 参数",
            detail,
            Severity.HIGH,
            FactStatus.VULNERABILITY,
            action=f"发送内部地址到 {name} 参数",
            target=probe,
            observed=f"响应 {result.status}，body 含 canary 标记 {ctx.marker}",
            request=f"GET {probe}",
            response=result.snippet(200),
        )
    ]


CHECK = CheckSpec(
    name="ssrf",
    run=run,
    applies=applies,
    order=40,
    description="SSRF（仅 URL 类参数，指向自家 canary）",
    rule_id="ssrf_canary",
    category="parser",
    severity="high",
    pack="injection",
    tags=("ssrf",),
    docs="URL 类参数改成自家 canary，观察服务端是否代发请求",
    test="verify_coverage.py",
)
