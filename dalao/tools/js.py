"""JS 端点提取：从首页内联脚本里捞 /api 形式的路径。"""

from __future__ import annotations

from ..jsanalysis import analyze_js
from ..models import FactCategory, FactStatus, Severity
from ..registry import ToolSpec
from ..worker.tools import _fact, js_recon


async def run(ctx, target: str, verb: str):
    facts, note = await js_recon(ctx)
    if not getattr(ctx.egress.scope, "js_analysis_enabled", False):
        return facts, note

    page = await ctx.request("GET", ctx.base_url)
    report = analyze_js(page.text, ctx.base_url)
    if report.endpoints:
        facts.append(
            _fact(
                ctx,
                FactCategory.ENTRY,
                f"JS 端点分析: {len(report.endpoints)} 个",
                f"从内联脚本/source map 提取 {len(report.endpoints)} 个端点："
                f"{', '.join(report.endpoints[:12])}。",
                action=f"分析 {ctx.base_url} 的 JS",
                target=ctx.base_url,
                observed=f"endpoints={len(report.endpoints)}",
            )
        )
    for item in report.taints[:8]:
        facts.append(
            _fact(
                ctx,
                FactCategory.CLIENT_SINK,
                f"JS source→sink 候选: {item.source} → {item.sink}",
                f"检测到 {item.source} 流向 {item.sink} 的静态候选；"
                f"需要用浏览器运行时确认是否可执行。",
                action=f"静态分析 {ctx.base_url} 的 JS",
                target=ctx.base_url,
                observed=item.window[:200],
            )
        )
    for item in report.secrets[:8]:
        facts.append(
            _fact(
                ctx,
                FactCategory.DATA_EXPOSURE,
                f"JS 硬编码密钥候选: {item.kind}",
                f"在 JS 中发现 {item.kind} 形态的字符串；先确认是否真实凭证，"
                f"不要把候选直接写成漏洞。",
                Severity.MEDIUM,
                FactStatus.PHENOMENON,
                action=f"扫描 {ctx.base_url} 的 JS 密钥",
                target=ctx.base_url,
                observed=item.value[:12] + "…",
            )
        )
    if report.source_maps:
        facts.append(
            _fact(
                ctx,
                FactCategory.ENTRY,
                f"JS source map: {len(report.source_maps)} 个",
                f"发现 sourceMappingURL：{', '.join(report.source_maps[:5])}。"
                f"内联 map 已解析 {len(report.map_contents)} 份。",
                action=f"检查 {ctx.base_url} 的 source map",
                target=ctx.base_url,
                observed=f"maps={len(report.source_maps)}",
            )
        )
    return facts, f"{note}；JS 分析 {len(report.endpoints)} 端点 / {len(report.taints)} sink 候选"


TOOL = ToolSpec(
    name="js",
    run=run,
    prefixes=("js:",),
    tier="passive",
    description="从首页 JS 中提取接口路径（可选 AST/taint/source map）",
)
