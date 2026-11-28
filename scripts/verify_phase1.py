"""验证阶段一的两项运行时保障：软超时抢救结果、租约丢失即中止。

不跑完整扫描：直接给 Worker 一个假黑板和一段「会卡住」的执行体。
"""

from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dalao.models import Fact, FactCategory  # noqa: E402
from dalao.worker import runtime as runtime_mod  # noqa: E402
from dalao.worker.runtime import Worker  # noqa: E402
from dalao.worker.tools import ToolContext, ToolOutcome  # noqa: E402

INTENT = {
    "id": "i_test",
    "action": {
        "verb": "probe",
        "target": "GET /slow",
        "evidence_sink": "evidence/probe",
        "success_criteria": "永远不返回",
    },
    "status": "open",
    "owner": "",
    "lease_until": 0.0,
    "heartbeat_at": 0.0,
    "attempts": 0,
    "dimension": "service",
    "chain_id": "",
    "parent_fact": "",
    "from_facts": [],
    "result_note": "",
    "result_facts": [],
    "created_at": 0.0,
    "updated_at": 0.0,
}


class FakeBoard:
    def __init__(self, heartbeat_ok: bool = True) -> None:
        self.heartbeat_ok = heartbeat_ok
        self.completed: list[tuple[str, str, list[str]]] = []
        self.submitted: list[dict] = []

    async def list_intents(self, status=None, limit=50):
        return [dict(INTENT)]

    async def claim(self, intent_id, owner, lease_seconds=90):
        return dict(INTENT, status="claimed", owner=owner)

    async def heartbeat(self, intent_id, owner, lease_seconds=90):
        return self.heartbeat_ok

    async def submit_fact(self, payload):
        self.submitted.append(payload)
        return {"id": f"f_{len(self.submitted)}"}

    async def complete(self, intent_id, status="done", note="", fact_ids=None):
        self.completed.append((status, note, list(fact_ids or [])))
        return {}


class DummyEgress:
    scope = None
    identities = None


def make_ctx() -> ToolContext:
    return ToolContext(
        egress=DummyEgress(),
        base_url="http://127.0.0.1:8000",
        evidence_dir=Path(".dalao/tmp"),
    )


def _install_slow_execute() -> None:
    async def slow(ctx, intent):
        ctx.collected.append(Fact(category=FactCategory.ENTRY, title="部分结果"))
        await asyncio.sleep(30)
        return ToolOutcome(facts=[], note="不该走到这里")

    runtime_mod.execute = slow


async def case_soft_timeout() -> list[str]:
    failures: list[str] = []
    _install_slow_execute()
    board = FakeBoard()
    worker = Worker(board, make_ctx(), soft_timeout=1, heartbeat_seconds=30)
    started = time.monotonic()
    ok = await worker.run_once()
    elapsed = time.monotonic() - started

    if not ok:
        failures.append("软超时后 run_once 应返回 True")
    if elapsed > 6:
        failures.append(f"软超时没有及时生效：{elapsed:.1f}s")
    if not board.completed:
        failures.append("没有把 intent 标记完成")
    else:
        _status, note, fact_ids = board.completed[0]
        if "软超时" not in note:
            failures.append(f"结束原因没写清：{note}")
        if not fact_ids:
            failures.append("部分结果没有落板")
    print(
        f"  软超时: {elapsed:.1f}s -> "
        f"{board.completed[0][1] if board.completed else '无'}"
    )
    return failures


async def case_lease_lost() -> list[str]:
    failures: list[str] = []
    _install_slow_execute()
    board = FakeBoard(heartbeat_ok=False)
    worker = Worker(board, make_ctx(), soft_timeout=30, heartbeat_seconds=0.1)
    started = time.monotonic()
    ok = await worker.run_once()
    elapsed = time.monotonic() - started

    if not ok:
        failures.append("租约丢失后 run_once 应返回 True")
    if elapsed > 8:
        failures.append(f"租约丢失没有及时中止：{elapsed:.1f}s")
    if board.completed and "租约丢失" not in board.completed[0][1]:
        failures.append(f"结束原因没写清：{board.completed[0][1]}")
    print(
        f"  租约丢失: {elapsed:.1f}s -> "
        f"{board.completed[0][1] if board.completed else '无'}"
    )
    return failures


async def main() -> int:
    print("== 阶段一运行时保障 ==")
    failures: list[str] = []
    failures += await case_soft_timeout()
    failures += await case_lease_lost()
    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 软超时会抢救部分结果；租约丢失会立即中止")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
