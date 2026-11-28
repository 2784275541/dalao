"""端口扫描：子进程 nmap，边界在 external.nmap_scan 里校验。"""

from __future__ import annotations

from ..registry import ToolSpec
from ..worker.tools import port_scan


async def run(ctx, target: str, verb: str):
    return await port_scan(ctx), "端口扫描完成"


TOOL = ToolSpec(
    name="nmap",
    run=run,
    prefixes=("scan:",),
    tier="intrusive",
    requires="nmap",
    description="端口扫描（需 scope.scan_ports 显式开启，需 nmap 已安装）",
)
