"""浏览器渲染（可选）：装了 Playwright 才跑，没装就明确说「没跑」。

为什么单独一个工具而不是内置检查：Playwright 是重依赖（要下载浏览器），
绝大多数环境下没有。这里做成「有则用、无则明说」，不假装跑过。
"""

from __future__ import annotations

import importlib.util

from ..models import FactCategory, FactStatus, Severity
from ..registry import ToolSpec
from ..worker.tools import _fact


def _available() -> bool:
    return importlib.util.find_spec("playwright") is not None


async def run(ctx, target: str, verb: str):
    scope = ctx.egress.scope
    if not scope.browser_enabled:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.CLIENT_SINK,
                    "浏览器渲染未启用",
                    "scope 里 browser_enabled 为 false，没有做浏览器渲染。"
                    "DOM XSS 与 SPA 路由仍是静态分析的结论。",
                    action="检查 scope.browser_enabled",
                    target=ctx.base_url,
                    observed="browser_enabled=false",
                )
            ],
            "浏览器渲染未启用",
        )

    if not _available() and ctx.browser is None:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.CLIENT_SINK,
                    "浏览器渲染未执行：未安装 playwright",
                    "本机没有 playwright，浏览器渲染这一层没有跑。"
                    "安装方式：pip install playwright 然后 playwright install chromium。",
                    action="检查 playwright 是否可用",
                    target=ctx.base_url,
                    observed="找不到 playwright 模块",
                )
            ],
            "未安装 playwright",
        )

    path = target.split(":", 1)[1].strip() or "/"
    url = ctx.url(path)
    engine = ctx.browser
    owns = False
    if engine is None:
        from ..browser_runtime import BrowserUnavailable, PlaywrightEngine

        engine = PlaywrightEngine()
        owns = True
    try:
        snapshot = await engine.render(url)
    except Exception as exc:  # noqa: BLE001
        return (
            [
                _fact(
                    ctx,
                    FactCategory.CLIENT_SINK,
                    "浏览器渲染失败",
                    f"渲染 {url} 时浏览器层报错：{type(exc).__name__}: {exc}。"
                    f"这一条是「没跑成」，不是「没有 DOM XSS」。",
                    action=f"用浏览器渲染 {url}",
                    target=url,
                    observed=f"{type(exc).__name__}: {exc}",
                )
            ],
            f"渲染失败: {type(exc).__name__}",
        )
    finally:
        if owns:
            await engine.close()

    facts = [
        _fact(
            ctx,
            FactCategory.CLIENT_SINK,
            f"浏览器渲染完成: {path}",
            f"{url} 经 Chromium 渲染后 DOM 长度 {len(snapshot.html)}，"
            f"最终 URL {snapshot.final_url}，控制台错误 {len(snapshot.errors)} 条，"
            f"网络请求 {len(snapshot.requests)} 条。渲染结果可用于确认 SPA 路由、"
            f"运行时 DOM sink 与前端存储。",
            action=f"用浏览器渲染 {url}",
            target=url,
            observed=f"DOM 长度 {len(snapshot.html)}，标题 {snapshot.title!r}，"
            f"错误 {len(snapshot.errors)}，请求 {len(snapshot.requests)}",
            extra_evidence=[
                {
                    "action": "收集渲染快照",
                    "target": url,
                    "observed": f"final={snapshot.final_url}; "
                    f"storage_keys={sorted(snapshot.local_storage)[:10]}; "
                    f"cookies={[c.get('name') for c in snapshot.cookies][:10]}",
                }
            ],
        )
    ]
    return facts, f"渲染完成，DOM {len(snapshot.html)} 字节"


TOOL = ToolSpec(
    name="browser",
    run=run,
    prefixes=("browser:",),
    tier="safe",
    requires="playwright",
    description="浏览器渲染（可选，未安装则明确跳过）",
)
