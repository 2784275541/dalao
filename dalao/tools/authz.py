"""跨身份对比：同一个路径用不同身份各打一次，比差异。"""

from __future__ import annotations

from ..registry import ToolSpec
from ..worker.tools import check_authz


async def run(ctx, target: str, verb: str):
    path = target.split(":", 1)[1].strip() or "/"
    return await check_authz(ctx, path), "鉴权对比完成"


TOOL = ToolSpec(
    name="authz",
    run=run,
    prefixes=("authz:",),
    tier="safe",
    description="跨身份对比，判定未授权 / 水平越权 / 垂直越权",
)
