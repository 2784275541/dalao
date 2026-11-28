"""远程 Worker：连接一个独立 Scheduler 进程，只负责认领/执行 Intent。

调度器（orchestrator/serve）与执行器可以分进程部署：
    终端 A: python -m dalao serve --db .dalao/board.db
    终端 B: python -m dalao worker --scheduler http://127.0.0.1:8777 ...

租约、心跳、预算、Egress、规则策略仍由本进程创建；黑板书通过 HTTP 访问。
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from .browser_runtime import build_engine
from .checks import check_registry
from .egress import Egress, Scope
from .identity import IdentityBook
from .oob import from_scope as oob_from_scope
from .rulebook import apply_scope
from .worker.runtime import Worker
from .worker.tools import ToolContext


async def run_worker(
    *,
    scheduler: str,
    target: str,
    scope_path: str,
    evidence_dir: str = ".dalao/evidence",
    identities_path: str = "",
    owner: str = "remote-1",
    polls: int = 120,
    interval: float = 1.0,
    verbose: bool = True,
) -> dict:
    scope = Scope.load(scope_path)
    allowed, reason = scope.check("GET", target)
    if not allowed:
        raise RuntimeError(f"目标不在授权范围内: {reason}")
    apply_scope(scope)
    book = IdentityBook.empty()
    identity_file = Path(identities_path) if identities_path else Path("config/identities.json")
    if identity_file.exists():
        book = IdentityBook.load(identity_file)

    http_client = httpx.AsyncClient(base_url=scheduler, timeout=30.0)
    from .worker.client import BlackboardClient

    board = BlackboardClient(client=http_client)
    egress = Egress(scope, ".dalao/remote-audit.jsonl", identities=book)
    oob = oob_from_scope(scope)
    browser = build_engine(scope)
    ctx = ToolContext(
        egress=egress,
        base_url=target,
        evidence_dir=Path(evidence_dir),
        worker_id=owner,
        oob=oob,
        browser=browser,
    )
    worker = Worker(
        board,
        ctx,
        owner=owner,
        lease_seconds=90,
        heartbeat_seconds=20,
        soft_timeout=scope.intent_soft_timeout,
    )
    done = 0
    try:
        for _ in range(max(1, polls)):
            if await worker.run_once():
                done += 1
                continue
            if verbose:
                print(f"[{owner}] 暂无方向，等待调度器")
            await asyncio.sleep(max(0.1, interval))
    finally:
        await egress.aclose()
        await http_client.aclose()
        if browser is not None:
            await browser.close()
        check_registry.reset_policy()
    return {
        "owner": owner,
        "scheduler": scheduler,
        "done": done,
        "worker_done": worker.done,
        "worker_failed": worker.failed,
        "worker_interrupted": worker.interrupted,
    }
