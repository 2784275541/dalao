"""验证多 Worker、工作挡位与工具级限速。

    1. workers=3 时确实有 3 个 Worker 参与，审计里有 3 个 worker 名
    2. standard 保持 1 Worker；strong 提升到 3 Worker / 高预算 / 工具限速
    3. Egress 工具级 tool_rps 生效
    4. 多协程并发请求不会突破 max_requests

跑法：python scripts/verify_workers.py
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.egress import BudgetExhausted, Egress, Scope  # noqa: E402
from dalao.gear import GearError, resolve_gear  # noqa: E402
from dalao.lab import create_lab_app  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402

BASE_SCOPE = {
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 600,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}


def _scope(**extra) -> Scope:
    data = dict(BASE_SCOPE)
    data.update(extra)
    return Scope.model_validate(data)


def _gear_checks() -> list[str]:
    failures: list[str] = []
    standard = _scope()
    effective, summary = resolve_gear(standard)
    if effective.workers != 1 or summary.gear != "standard":
        failures.append("standard 应保持 1 Worker")

    effective, summary = resolve_gear(standard, gear="strong")
    if summary.workers != 3:
        failures.append("strong 没有提升到 3 Worker")
    if summary.max_requests < 2000:
        failures.append("strong 没有提升预算")
    if summary.rate_per_host_rps < 10:
        failures.append("strong 没有提升 host 速率")
    if summary.max_tier != "intrusive":
        failures.append("strong 没有提升强度档")
    if not summary.tool_rps:
        failures.append("strong 没有配置工具级限速")

    effective, summary = resolve_gear(standard, gear="strong", workers=5)
    if effective.workers != 5:
        failures.append("--workers 没有覆盖 strong 默认")

    for bad in (
        lambda: resolve_gear(standard, gear="turbo"),
        lambda: resolve_gear(standard, workers=0),
        lambda: resolve_gear(standard, workers=9),
    ):
        try:
            bad()
        except GearError:
            pass
        else:
            failures.append("非法挡位/Worker 数没有报错")
    return failures


async def _rate_checks() -> list[str]:
    failures: list[str] = []
    scope = _scope(
        rate_per_host_rps=1000.0,
        tool_rps={"dirb": 10},
        max_requests=100,
    )
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, text="ok")
    )
    client = httpx.AsyncClient(
        transport=transport,
        base_url="http://127.0.0.1:8000",
        timeout=5.0,
    )
    egress = Egress(scope, ".dalao/verify-workers/audit-rate.jsonl", client=client)
    try:
        started = time.monotonic()
        await egress.request("GET", "http://127.0.0.1:8000/a", tag="dirb")
        await egress.request("GET", "http://127.0.0.1:8000/b", tag="dirb")
        elapsed = time.monotonic() - started
        if elapsed < 0.08:
            failures.append(f"tool_rps 未生效，两次间隔 {elapsed:.3f}s")
    finally:
        await egress.aclose()
        await client.aclose()

    # 并发预算：10 个协程，预算 3，最多只应成功 3 个
    scope = _scope(rate_per_host_rps=1000.0, max_requests=3)
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(lambda request: httpx.Response(200, text="ok")),
        base_url="http://127.0.0.1:8000",
        timeout=5.0,
    )
    egress = Egress(scope, ".dalao/verify-workers/audit-budget.jsonl", client=client)
    try:
        results = await asyncio.gather(
            *(
                egress.request("GET", f"http://127.0.0.1:8000/{index}", tag="inspect")
                for index in range(10)
            ),
            return_exceptions=True,
        )
        ok = sum(1 for item in results if not isinstance(item, Exception))
        exhausted = sum(1 for item in results if isinstance(item, BudgetExhausted))
        if ok != 3 or exhausted != 7:
            failures.append(f"并发预算不正确：ok={ok} exhausted={exhausted} used={egress.used}")
        if egress.used != 3:
            failures.append(f"并发预算超发：used={egress.used}")
    finally:
        await egress.aclose()
        await client.aclose()
    return failures


async def _worker_run(root: Path) -> list[str]:
    failures: list[str] = []
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        path = root / stale
        if path.exists():
            path.unlink()
    scope_path = root / "scope.json"
    scope_path.write_text(
        json.dumps({**BASE_SCOPE, "engagement": "verify-workers", "authorized_by": "验证脚本"}),
        encoding="utf-8",
    )
    identities = root / "identities.json"
    identities.write_text(
        json.dumps(
            {
                "identities": [
                    {"name": "anon"},
                    {"name": "userA", "role": "low", "cookies": {"sid": "sess-alice"}},
                    {"name": "userB", "role": "low", "cookies": {"sid": "sess-bob"}},
                    {"name": "admin", "role": "high", "cookies": {"sid": "sess-root"}},
                ]
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    lab = create_lab_app()
    lab.state.sessions.update(
        {"sess-alice": "alice", "sess-bob": "bob", "sess-root": "root"}
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    try:
        report = await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(root / "board.db"),
            audit_log=str(root / "audit.jsonl"),
            evidence_dir=str(root / "evidence"),
            out_dir=str(root),
            rounds=60,
            owner="verify-workers",
            verbose=False,
            egress_client=client,
            identities_path=str(identities),
            workers=3,
        )
    finally:
        await client.aclose()

    run = report.get("run") or {}
    print(
        f"  多 Worker: workers={run.get('workers')} gear={run.get('gear')} "
        f"done={run.get('worker_done')} errors={run.get('worker_errors')}"
    )
    if run.get("workers") != 3:
        failures.append("report.run.workers 不是 3")
    if run.get("worker_errors"):
        failures.append(f"Worker 异常 {run.get('worker_errors')} 次")

    audit = root / "audit.jsonl"
    workers = set()
    for line in audit.read_text(encoding="utf-8").splitlines():
        try:
            workers.add(str(json.loads(line).get("worker") or ""))
        except json.JSONDecodeError:
            continue
    workers.discard("")
    if len(workers) < 3:
        failures.append(f"审计里只有 {len(workers)} 个 worker: {workers}")

    ids = [item.get("id") for item in report.get("vulnerabilities") or []]
    if len(ids) != len(set(ids)):
        failures.append("多 Worker 写入了重复漏洞 ID")
    return failures


async def main() -> int:
    base = Path(__file__).resolve().parents[1] / ".dalao" / "verify-workers"
    failures = _gear_checks()
    failures.extend(await _rate_checks())
    failures.extend(await _worker_run(base / "run"))

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 多 Worker、挡位与工具级限速均生效")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
