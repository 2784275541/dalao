"""Worker 运行时：无状态 OODA 循环。

文档里的三条约束在这里落地：

    * Worker 本身不携带状态：每轮都从黑板重新读方向，崩了重启能接着跑
    * Worker 之间不通信：抢方向靠 claim，抢不到就换一个
    * 租约要心跳：执行期间定期续租，超时别人可以接手

一轮 = 认领一个 Intent -> 执行 -> 结果写回黑板 -> 结束该 Intent。
"""

from __future__ import annotations

import asyncio
import contextlib

from ..models import Intent
from .client import BlackboardClient
from .tools import ToolContext, execute


class Worker:
    def __init__(
        self,
        board: BlackboardClient,
        ctx: ToolContext,
        owner: str = "worker-1",
        lease_seconds: int = 90,
        heartbeat_seconds: int = 20,
        soft_timeout: int = 120,
    ) -> None:
        self.board = board
        self.ctx = ctx
        self.owner = owner
        self.lease_seconds = lease_seconds
        self.heartbeat_seconds = heartbeat_seconds
        # 软超时：到点先收结果，而不是把已经拿到的证据全丢掉
        self.soft_timeout = soft_timeout
        self.done = 0
        self.failed = 0
        self.interrupted = 0

    async def _keep_alive(self, intent_id: str, lost: asyncio.Event) -> None:
        while True:
            await asyncio.sleep(self.heartbeat_seconds)
            try:
                ok = await self.board.heartbeat(
                    intent_id, self.owner, self.lease_seconds
                )
            except Exception:  # noqa: BLE001 - 网络抖动不该杀掉执行
                continue
            if not ok:
                lost.set()
                return

    async def run_once(self) -> bool:
        """做一件活就返回 True；没有可认领的方向返回 False。"""
        try:
            intents = await self.board.list_intents("open", limit=20)
        except Exception:  # noqa: BLE001
            return False

        if not intents:
            return False

        for candidate in intents[:5]:
            intent_id = candidate.get("id", "")
            if not intent_id:
                continue

            claimed = await self.board.claim(
                intent_id, self.owner, self.lease_seconds
            )
            if claimed is None:
                continue

            intent = Intent.model_validate(claimed)
            self.ctx.collected.clear()
            lost = asyncio.Event()
            beat = asyncio.create_task(self._keep_alive(intent_id, lost))
            work = asyncio.create_task(execute(self.ctx, intent))
            lost_wait = asyncio.create_task(lost.wait())

            interrupted = ""
            outcome = None
            try:
                await asyncio.wait(
                    {work, lost_wait},
                    timeout=self.soft_timeout,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if work.done() and not work.cancelled() and work.exception() is None:
                    outcome = work.result()
                elif lost.is_set():
                    interrupted = "租约丢失，已中止"
                else:
                    interrupted = f"软超时 {self.soft_timeout}s，已中止"
            except Exception as exc:  # noqa: BLE001 - 单条方向失败不该终止整体
                self.failed += 1
                await self.board.complete(
                    intent_id,
                    "failed",
                    f"{type(exc).__name__}: {exc}"[:400],
                    [],
                )
                return True
            finally:
                for task in (work, lost_wait):
                    if not task.done():
                        task.cancel()
                await asyncio.gather(work, lost_wait, return_exceptions=True)
                beat.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await beat

            if interrupted or outcome is None:
                # 抢救已产出的事实：宁可落一半结论，也不整条丢掉
                partial = list(self.ctx.collected)
                saved = await self._submit(partial)
                self.interrupted += 1
                await self.board.complete(
                    intent_id,
                    "done" if saved else "failed",
                    f"{interrupted or '执行中断'}；已保存 {len(saved)} 条部分结果",
                    saved,
                )
                self.done += 1
                return True

            saved = await self._submit(outcome.facts)
            await self.board.complete(intent_id, "done", outcome.note, saved)
            self.done += 1
            return True

        return False

    async def _submit(self, facts) -> list[str]:
        saved: list[str] = []
        for fact in facts:
            record = await self.board.submit_fact(fact.model_dump(mode="json"))
            fact_id = record.get("id")
            if fact_id:
                saved.append(fact_id)
        return saved
