"""默认工具：内置 HTTP 探测 + 参数级检查。

没有前缀，是兜底：任何 `GET /path` 形式的 target 都落到这里。
"""

from __future__ import annotations

from ..registry import ToolSpec
from ..worker.tools import (
    IdentityError,
    OutOfScope,
    crawl,
    inspect,
    parse_target,
)


async def run(ctx, target: str, verb: str):
    method, paths = parse_target(target)
    if not method or not paths:
        return [], f"target 不符合约定，未执行: {target[:80]}"

    facts = []
    notes: list[str] = []
    for path in paths[:6]:
        url = ctx.url(path)
        try:
            if verb == "crawl":
                facts.extend(await crawl(ctx, url))
            else:
                facts.extend(await inspect(ctx, method, url))
        except OutOfScope as exc:
            notes.append(f"越界跳过 {url}: {exc}")
        except IdentityError as exc:
            notes.append(f"身份不可用 {url}: {exc}")

    return facts, "; ".join(notes) or f"处理 {min(len(paths), 6)} 个目标"


TOOL = ToolSpec(
    name="web",
    run=run,
    is_default=True,
    tier="safe",
    description="内置 HTTP 探测、爬取与参数级注入检查",
)
