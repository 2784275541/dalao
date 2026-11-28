"""模板扫描：子进程 nuclei，命中一律落现象。"""

from __future__ import annotations

from ..registry import ToolSpec
from ..worker.tools import nuclei_probe


async def run(ctx, target: str, verb: str):
    path = target.split(":", 1)[1].strip() or "/"
    return await nuclei_probe(ctx, path), "nuclei 扫描完成"


TOOL = ToolSpec(
    name="nuclei",
    run=run,
    prefixes=("nuclei:",),
    tier="intrusive",
    requires="nuclei",
    description="按标签/严重度裁剪的模板扫描（需 scope.nuclei_enabled）",
)
