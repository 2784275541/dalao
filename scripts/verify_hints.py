"""验证人工干预链路：steer / deny / stop 三种 hint 真的生效。

不需要网络：靶场与调度器都走 ASGI。
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.lab import create_lab_app  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402
from dalao.store import BlackboardStore  # noqa: E402

SCOPE = {
    "engagement": "offline-verify-hints",
    "authorized_by": "自动化验证脚本（本地靶场）",
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 400,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}


async def _prepare(root: Path) -> tuple[Path, Path]:
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(SCOPE, ensure_ascii=False), encoding="utf-8")
    return root, scope_path


async def _run(root: Path, hints: list[dict], rounds: int = 12) -> dict:
    root, scope_path = await _prepare(root)
    lab_app = create_lab_app()
    lab_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab_app),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    lab_app.state.fetch_client = lab_client

    try:
        return await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(root / "board.db"),
            audit_log=str(root / "audit.jsonl"),
            evidence_dir=str(root / "evidence"),
            out_dir=str(root),
            rounds=rounds,
            owner="verify-hints",
            verbose=False,
            egress_client=lab_client,
            initial_hints=hints,
        )
    finally:
        await lab_client.aclose()


async def _main() -> int:
    base = Path(__file__).resolve().parents[1] / ".dalao"
    failures: list[str] = []

    # ---- 场景 A：指引 + 禁测 ------------------------------------------
    report = await _run(
        base / "verify-hints-a",
        [
            {"kind": "deny", "text": "/download"},
            {"kind": "steer", "text": "看看 /admin/stats 有没有角色校验"},
            {"kind": "steer", "text": "试试 /download?file=readme.txt"},
        ],
        rounds=20,
    )
    hints_intents = [
        item for item in report["intents"] if item.get("created_by") == "hint"
    ]
    audit_path = base / "verify-hints-a" / "audit.jsonl"
    audit_text = audit_path.read_text(encoding="utf-8") if audit_path.exists() else ""

    # 报告只展示前 50 条现象，deny 事实是 entry 类会被排到后面，
    # 所以这里直接查黑板，而不是查报告切片。
    store = BlackboardStore(base / "verify-hints-a" / "board.db")
    try:
        deny_facts = [f.title for f in store.list_facts() if "人工禁测" in f.title]
    finally:
        store.close()

    print("== 场景 A：指引 + 禁测 ==")
    print(f"  人工方向 : {[i['target'] for i in hints_intents]}")
    print(f"  禁测跳过 : {deny_facts}")
    print(f"  请求数   : {report['traffic']['requests_sent']}")

    if not any("/admin/stats" in (i.get("target") or "") for i in hints_intents):
        failures.append("steer 没有转成 /admin/stats 方向")
    if "/download" in audit_text:
        failures.append("deny 失效：审计里出现了 /download 请求")
    if not deny_facts:
        failures.append("没有落「人工禁测跳过」的事实")

    # ---- 场景 B：立即停止 ---------------------------------------------
    stopped_report = await _run(
        base / "verify-hints-b", [{"kind": "stop", "text": "用户叫停"}]
    )
    run_info = stopped_report.get("run", {})
    print()
    print("== 场景 B：立即停止 ==")
    print(f"  stopped  : {run_info.get('stopped')}")
    print(f"  停止原因 : {run_info.get('stop_reason')}")
    print(f"  请求数   : {stopped_report['traffic']['requests_sent']}")

    if not run_info.get("stopped"):
        failures.append("stop hint 没有让 run 停下")
    if stopped_report["traffic"]["requests_sent"] > 0:
        failures.append("stop 之后仍然发出了请求")

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] steer / deny / stop 三种人工干预全部生效")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
