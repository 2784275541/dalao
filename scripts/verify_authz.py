"""验证越权判定与归属证明（本轮增强）。

四块：

    1. 身份一致性：同一 cookie 配两个身份时能被识别，避免假越权
    2. 对象 ID 提取：从 JSON 响应里取 id/owner 等字段，作为「同一对象」证据
    3. 越权对比证据：未授权/水平/垂直结论带多身份请求、状态码与复核步骤
    4. 归属证明链：A 写入 → A 回读 → B 读取（对象 ID 模式），判为漏洞

跑法：python scripts/verify_authz.py
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.authz import (  # noqa: E402
    IdentityConsistency,
    object_ids,
    shared_object_ids,
)
from dalao.egress import Egress, Scope  # noqa: E402
from dalao.identity import Identity, IdentityBook  # noqa: E402
from dalao.lab import create_lab_app  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402
from dalao.tools.chain import run as chain_run  # noqa: E402
from dalao.worker.tools import ToolContext, check_authz  # noqa: E402

SCOPE = {
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 700,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}


def _scope(**extra) -> Scope:
    data = dict(SCOPE)
    data.update(extra)
    return Scope.model_validate(data)


def _book(*cookies: tuple[str, str, str]) -> IdentityBook:
    return IdentityBook(
        [
            Identity(name=name, role=role, cookies={"sid": sid})
            for name, role, sid in cookies
        ]
    )


async def _lab() -> tuple:
    app = create_lab_app()
    app.state.sessions.update(
        {"sess-alice": "alice", "sess-bob": "bob", "sess-root": "root"}
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    app.state.fetch_client = client
    return app, client


async def _ctx(scope: Scope, book: IdentityBook, root: Path) -> tuple:
    _, client = await _lab()
    egress = Egress(scope, root / "audit.jsonl", client=client, identities=book)
    ctx = ToolContext(
        egress=egress,
        base_url="http://127.0.0.1:8000",
        evidence_dir=root / "evidence",
        worker_id="verify-authz",
    )
    return ctx, egress, client


def unit_checks() -> list[str]:
    failures: list[str] = []

    body = '{"id":1,"email":"a@example.test"}'
    other = '{"id":3,"email":"c@example.test"}'
    consistency = IdentityConsistency()
    consistency.observe_probe("userA", body)
    consistency.observe_probe("userB", body)
    consistency.observe_probe("userC", other)
    pairs = consistency.duplicate_pairs()
    if ("userA", "userB") not in pairs:
        failures.append("相同身份探针的两个身份没有被识别为重复")
    if ("userA", "userC") in pairs or ("userB", "userC") in pairs:
        failures.append("不同身份被误判为重复")

    # 业务响应相似不代表身份重复：两个身份看到同一份 IDOR 数据是常态
    same_shape = IdentityConsistency()
    same_shape.observe_probe("userA", body)
    same_shape.observe_probe("userB", other)
    if same_shape.duplicate_pairs():
        failures.append("同结构但不同值的身份被误判为重复")

    ids = object_ids('{"id":1,"owner":7,"data":{"record_id":"abc"},"name":"x"}')
    if ids[:3] != ["1", "7", "abc"]:
        failures.append(f"对象 ID 提取不符合预期: {ids}")
    if shared_object_ids('{"id":1,"owner":7}', '{"owner":7,"id":2}') != ["7"]:
        failures.append("共享对象 ID 计算错误")
    if object_ids("not-json") != []:
        failures.append("非 JSON 不应提取出对象 ID")

    return failures


async def authz_checks(root: Path) -> list[str]:
    failures: list[str] = []
    root.mkdir(parents=True, exist_ok=True)
    book = _book(("userA", "low", "sess-alice"), ("userB", "low", "sess-bob"))
    ctx, egress, client = await _ctx(_scope(), book, root)
    try:
        facts = await check_authz(ctx, "/inbox?id=1")
        titles = [fact.title for fact in facts]
        horizontal = [f for f in facts if f.title.startswith("两个低权身份返回相同内容")]
        print("  /inbox 判定:")
        for title in titles:
            print(f"    - {title}")
        if not horizontal:
            failures.append("没有产出水平越权现象")
        else:
            fact = horizontal[0]
            identities = {e.identity for e in fact.evidence}
            if not {"userA", "userB"}.issubset(identities):
                failures.append(f"水平越权证据缺少身份: {identities}")
            if "同一对象 id=1" not in (fact.detail + fact.evidence[0].observed):
                failures.append("没有把对象 ID 写进证据")
            if len(fact.evidence) < 2:
                failures.append("水平越权证据不足两条")
            if not fact.verification:
                failures.append("缺少复核步骤")
    finally:
        await egress.aclose()
        await client.aclose()

    # 同一 cookie 配成两个身份：必须识别为重复，并跳过水平判定
    dup_root = root / "duplicate"
    dup_root.mkdir(parents=True, exist_ok=True)
    dup_book = _book(("userA", "low", "sess-alice"), ("userB", "low", "sess-alice"))
    ctx2, egress2, client2 = await _ctx(
        _scope(identity_probe_path="/api/me"), dup_book, dup_root
    )
    try:
        facts = await check_authz(ctx2, "/admin/stats")
        titles = [fact.title for fact in facts]
        print("  重复身份判定:")
        for title in titles:
            print(f"    - {title}")
        if not any(t.startswith("身份可能重复") for t in titles):
            failures.append("同一 cookie 的两个身份没有被识别")
        if any(t.startswith("两个低权身份返回相同内容") for t in titles):
            failures.append("重复身份仍被报成水平越权")
        if any(t.startswith("低权身份与高权身份") for t in titles):
            failures.append("重复身份仍被报成垂直越权")
    finally:
        await egress2.aclose()
        await client2.aclose()
    return failures


async def chain_checks(root: Path) -> list[str]:
    failures: list[str] = []
    root.mkdir(parents=True, exist_ok=True)
    book = _book(("userA", "low", "sess-alice"), ("userB", "low", "sess-bob"))
    ctx, egress, client = await _ctx(_scope(chain_enabled=True), book, root)
    try:
        facts, note = await chain_run(ctx, "chain:/records", "verify")
        vulns = [
            f for f in facts if f.status.value == "vulnerability" and "跨用户读取" in f.title
        ]
        print(f"  /records 链: {note}")
        if not vulns:
            failures.append("对象 ID 模式的跨用户链没有成立")
        else:
            fact = vulns[0]
            identities = {e.identity for e in fact.evidence}
            if not {"userA", "userB"}.issubset(identities):
                failures.append(f"链证据缺少身份: {identities}")
            if "对象 id=1" not in fact.detail:
                failures.append("链结论没有提到对象 ID")
            if len(fact.evidence) < 4:
                failures.append(f"链证据不足四步: {len(fact.evidence)}")
            if len(fact.verification) < 5:
                failures.append("链缺少完整复核步骤")
            if not fact.chain_id:
                failures.append("链事实没有 chain_id")
    finally:
        await egress.aclose()
        await client.aclose()
    return failures


async def report_checks(root: Path) -> list[str]:
    failures: list[str] = []
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()

    scope = dict(SCOPE)
    scope.update(
        {
            "engagement": "verify-authz",
            "authorized_by": "自动化验证脚本",
            "chain_enabled": True,
            "chain_paths": ["/records"],
        }
    )
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(scope, ensure_ascii=False), encoding="utf-8")
    identities_path = root / "identities.json"
    identities_path.write_text(
        json.dumps(
            {
                "identities": [
                    {"name": "anon"},
                    {"name": "userA", "role": "low", "cookies": {"sid": "sess-alice"}},
                    {"name": "userB", "role": "low", "cookies": {"sid": "sess-bob"}},
                ]
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    app, client = await _lab()
    try:
        report = await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(root / "board.db"),
            audit_log=str(root / "audit.jsonl"),
            evidence_dir=str(root / "evidence"),
            out_dir=str(root),
            rounds=60,
            owner="verify-authz",
            verbose=False,
            egress_client=client,
            identities_path=str(identities_path),
        )
    finally:
        await client.aclose()

    vulns = [v for v in report["vulnerabilities"] if "跨用户读取" in v["title"]]
    if not vulns:
        failures.append("端到端报告里没有跨用户读取漏洞")
    else:
        evidence = vulns[0]["evidence"]
        identities = {e.get("identity") for e in evidence}
        if not {"userA", "userB"}.issubset(identities):
            failures.append(f"报告证据缺少身份: {identities}")
    markdown = (root / "report.md").read_text(encoding="utf-8")
    if "复核步骤" not in markdown:
        failures.append("Markdown 报告没有渲染复核步骤")
    if "对象 id=" not in markdown:
        failures.append("Markdown 报告没有对象 ID 证据")
    return failures


async def main() -> int:
    base = Path(__file__).resolve().parents[1] / ".dalao" / "verify-authz"
    failures = unit_checks()
    failures.extend(await authz_checks(base))
    failures.extend(await chain_checks(base / "chain"))
    failures.extend(await report_checks(base / "report"))

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 重复身份可识别；越权证据含对象 ID 与复核步骤；A 写 B 读归属链成立")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
