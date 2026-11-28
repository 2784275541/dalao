"""验证观察-反思 Agent：规则版、模型版、端到端接入。

    1. 规则版：鉴权负样本 + chain 未启用 → 派生观察；不重复落板
    2. 规则版：chain 启用且路径已配置 → 产出 chain 方向
    3. 模型版：JSON 契约、来源 fact id、方向校验；无来源/坏 target 被丢弃
    4. 端到端：analyst_enabled=true 时报告里有观察与调用计数；主基线不受影响

跑法：python scripts/verify_analyst.py
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.analyst import AnalystAgent, LLMAnalystAgent  # noqa: E402
from dalao.egress import Egress, Scope  # noqa: E402
from dalao.identity import Identity, IdentityBook  # noqa: E402
from dalao.lab import create_lab_app  # noqa: E402
from dalao.llm import LLMError, ScriptedClient  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402
from dalao.scheduler.api import create_app  # noqa: E402
from dalao.store import BlackboardStore  # noqa: E402
from dalao.worker.client import BlackboardClient  # noqa: E402

BASE_SCOPE = {
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 300,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}


def _scope(**extra) -> Scope:
    data = dict(BASE_SCOPE)
    data.update(extra)
    return Scope.model_validate(data)


def _book() -> IdentityBook:
    return IdentityBook(
        [
            Identity(name="userA", role="low", cookies={"sid": "sess-alice"}),
            Identity(name="userB", role="low", cookies={"sid": "sess-bob"}),
        ]
    )


async def _board(root: Path):
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()
    store = BlackboardStore(root / "board.db")
    app = create_app(store)
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://scheduler",
        timeout=10.0,
    )
    return store, BlackboardClient(client=client), client


async def _seed_authz(board) -> str:
    saved = await board.submit_fact(
        {
            "category": "authz",
            "title": "两个低权身份返回相同内容: /inbox?id=1",
            "detail": "userA 与 userB 在同一资源上返回结构一致的内容，匿名访问被拒（401）。"
            "先按现象记录，归属证明需要多步链。",
            "severity": "medium",
            "status": "phenomenon",
            "evidence": [
                {
                    "action": "以 userA GET http://127.0.0.1:8000/inbox?id=1",
                    "target": "http://127.0.0.1:8000/inbox?id=1",
                    "observed": "响应 200，与 userB 的响应结构相似",
                    "identity": "userA",
                }
            ],
            "author": "verify-analyst",
        }
    )
    return str(saved.get("id") or "")


async def _coverage_checks(root: Path) -> list[str]:
    """新增规则的最小覆盖：authz 缺口、弱证据、JSON 参数、负样本聚集。"""
    failures: list[str] = []

    # 有身份、特权入口没有 authz 事实
    store, board, client = await _board(root / "authz-gap")
    egress = Egress(_scope(), root / "authz-gap" / "audit.jsonl", identities=_book())
    try:
        await board.submit_fact(
            {
                "category": "entry",
                "title": "GET /admin -> 200",
                "detail": "匿名与登录请求 /admin 均返回 200，入口尚未做跨身份对比。",
                "status": "phenomenon",
                "evidence": [
                    {
                        "action": "GET http://127.0.0.1:8000/admin",
                        "target": "http://127.0.0.1:8000/admin",
                        "observed": "响应 200",
                    }
                ],
            }
        )
        result = await AnalystAgent().analyze(
            board,
            base_url="http://127.0.0.1:8000",
            egress=egress,
            scope=_scope(chain_enabled=False),
        )
        intents = await board.list_intents(limit=200)
        targets = [str((i.get("action") or {}).get("target") or "") for i in intents]
        print(f"  authz 缺口: observations={result.observations} targets={targets}")
        if "authz:/admin" not in targets:
            failures.append("特权入口没有产出 authz:/admin 方向")
    finally:
        await egress.aclose()
        await client.aclose()
        store.close()

    # 漏洞缺少原始请求/响应
    store, board, client = await _board(root / "weak-evidence")
    egress = Egress(_scope(), root / "weak-evidence" / "audit.jsonl", identities=IdentityBook([]))
    try:
        await board.submit_fact(
            {
                "category": "entry",
                "title": "测试漏洞：入口存在未授权访问",
                "detail": "发送 GET 请求到 /x 后观察到响应 200，并返回了敏感字段，"
                "确认该入口存在未授权访问。",
                "status": "vulnerability",
                "evidence": [
                    {
                        "action": "发送 GET 到 /x",
                        "target": "http://127.0.0.1:8000/x",
                        "observed": "响应 200，包含敏感字段",
                    }
                ],
            }
        )
        await AnalystAgent().analyze(
            board,
            base_url="http://127.0.0.1:8000",
            egress=egress,
            scope=_scope(),
        )
        facts = await board.list_facts(limit=200)
        titles = [str(f.get("title") or "") for f in facts]
        if not any("缺原始请求/响应" in title for title in titles):
            failures.append("弱证据漏洞没有产出「缺原始请求/响应」观察")
    finally:
        await egress.aclose()
        await client.aclose()
        store.close()

    # JSON 接口 + params 开启 → params 方向
    store, board, client = await _board(root / "json-params")
    egress = Egress(
        _scope(params_enabled=True),
        root / "json-params" / "audit.jsonl",
        identities=IdentityBook([]),
    )
    try:
        await board.submit_fact(
            {
                "category": "entry",
                "title": "GET /api/users -> 200",
                "detail": "JSON 接口返回用户列表，包含 data/id/email 等键。",
                "status": "phenomenon",
                "meta": {"json_keys": ["data", "id", "email"]},
                "evidence": [
                    {
                        "action": "GET http://127.0.0.1:8000/api/users",
                        "target": "http://127.0.0.1:8000/api/users",
                        "observed": "响应 200，JSON 键 data/id/email",
                    }
                ],
            }
        )
        result = await AnalystAgent().analyze(
            board,
            base_url="http://127.0.0.1:8000",
            egress=egress,
            scope=_scope(params_enabled=True),
        )
        intents = await board.list_intents(limit=200)
        targets = [str((i.get("action") or {}).get("target") or "") for i in intents]
        if "params:/api/users" not in targets:
            failures.append("JSON 接口没有产出 params 方向")
    finally:
        await egress.aclose()
        await client.aclose()
        store.close()

    # 多个探测无发现 → 负样本聚集观察
    store, board, client = await _board(root / "negatives")
    egress = Egress(_scope(), root / "negatives" / "audit.jsonl", identities=IdentityBook([]))
    try:
        for index in range(3):
            await board.submit_fact(
                {
                    "category": "entry",
                    "title": f"探测无发现: /n{index}",
                    "detail": "对该入口的参数跑完检查，未命中任何规则。",
                    "status": "phenomenon",
                    "evidence": [
                        {
                            "action": f"检查 http://127.0.0.1:8000/n{index}",
                            "target": f"http://127.0.0.1:8000/n{index}",
                            "observed": "检查执行完毕，命中 0 条",
                        }
                    ],
                }
            )
        await AnalystAgent().analyze(
            board,
            base_url="http://127.0.0.1:8000",
            egress=egress,
            scope=_scope(),
        )
        facts = await board.list_facts(limit=200)
        titles = [str(f.get("title") or "") for f in facts]
        if not any("个入口探测无发现" in title for title in titles):
            failures.append("负样本聚集没有产出观察")
    finally:
        await egress.aclose()
        await client.aclose()
        store.close()

    return failures


async def _rule_checks(root: Path) -> list[str]:
    failures: list[str] = []
    store, board, client = await _board(root)
    egress = Egress(_scope(), root / "audit.jsonl", identities=_book())
    try:
        await _seed_authz(board)
        agent = AnalystAgent()

        scope_off = _scope(chain_enabled=False, chain_paths=["/inbox"])
        first = await agent.analyze(
            board, base_url="http://127.0.0.1:8000", egress=egress, scope=scope_off
        )
        facts = await board.list_facts(limit=200)
        observed = [f for f in facts if f.get("author") == "analyst"]
        titles = [str(f.get("title") or "") for f in observed]
        print(f"  规则版（chain 关闭）: observations={first.observations} {titles}")
        if first.observations < 1 or not observed:
            failures.append("规则版没有产出派生观察")
        elif not any("chain 未启用" in title for title in titles):
            failures.append("没有指出 chain 未启用")
        if any(f.get("status") != "phenomenon" for f in observed):
            failures.append("派生观察被写成了非现象状态")

        second = await agent.analyze(
            board, base_url="http://127.0.0.1:8000", egress=egress, scope=scope_off
        )
        if second.observations:
            failures.append("重复调用又落了同一条观察")

        scope_on = _scope(chain_enabled=True, chain_paths=["/inbox"])
        third = await agent.analyze(
            board, base_url="http://127.0.0.1:8000", egress=egress, scope=scope_on
        )
        intents = await board.list_intents(limit=200)
        targets = [str((i.get("action") or {}).get("target") or "") for i in intents]
        print(f"  规则版（chain 开启）: intents={third.intents} {targets}")
        if third.intents < 1 or "chain:/inbox" not in targets:
            failures.append("chain 开启时没有产出 chain:/inbox 方向")
    finally:
        await egress.aclose()
        await client.aclose()
        store.close()
    return failures


async def _llm_checks(root: Path) -> list[str]:
    failures: list[str] = []
    store, board, client = await _board(root)
    egress = Egress(
        _scope(chain_enabled=True, chain_paths=["/inbox"]),
        root / "audit.jsonl",
        identities=_book(),
    )
    try:
        fact_id = await _seed_authz(board)
        response = {
            "observations": [
                {
                    "title": "观察: 鉴权现象缺少归属链",
                    "detail": "两个低权身份看到同一内容，但没有 A 写 B 读的归属证明。",
                    "source_fact_ids": [fact_id],
                    "category": "authz",
                    "confidence": "medium",
                }
            ],
            "intents": [
                {
                    "verb": "verify",
                    "target": "chain:/inbox",
                    "evidence_sink": "evidence/analyst",
                    "success_criteria": "A 写入后 B 读到同一标记",
                    "dimension": "lifecycle",
                    "from_facts": [fact_id],
                }
            ],
            "note": "补归属链",
        }
        scripted = ScriptedClient([json.dumps(response, ensure_ascii=False)])
        agent = LLMAnalystAgent(scripted, max_intents=2)
        result = await agent.analyze(
            board, base_url="http://127.0.0.1:8000", egress=egress, scope=_scope()
        )
        facts = await board.list_facts(limit=200)
        intents = await board.list_intents(limit=200)
        titles = [str(f.get("title") or "") for f in facts]
        targets = [str((i.get("action") or {}).get("target") or "") for i in intents]
        print(
            f"  模型版: observations={result.observations} intents={result.intents} "
            f"calls={agent.calls}"
        )
        if result.observations != 1 or "观察: 鉴权现象缺少归属链" not in titles:
            failures.append("模型版观察没有落板")
        if result.intents != 1 or "chain:/inbox" not in targets:
            failures.append("模型版方向没有落板")
        if not any(
            (i.get("created_by") == "analyst-llm") for i in intents
        ):
            failures.append("模型版方向的 created_by 不是 analyst-llm")

        bad = ScriptedClient(
            [
                json.dumps(
                    {
                        "observations": [
                            {"title": "观察: 无来源", "detail": "x", "source_fact_ids": []}
                        ],
                        "intents": [
                            {
                                "verb": "probe",
                                "target": "ftp://x",
                                "evidence_sink": "e",
                                "success_criteria": "s",
                            }
                        ],
                    }
                )
            ]
        )
        bad_agent = LLMAnalystAgent(bad)
        try:
            await bad_agent.analyze(
                board, base_url="http://127.0.0.1:8000", egress=egress, scope=_scope()
            )
        except LLMError:
            pass
        else:
            failures.append("无来源/坏 target 的输出没有触发降级")
    finally:
        await egress.aclose()
        await client.aclose()
        store.close()
    return failures


async def _e2e_checks(root: Path) -> list[str]:
    failures: list[str] = []
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()

    scope = dict(BASE_SCOPE)
    scope.update(
        {
            "engagement": "verify-analyst",
            "authorized_by": "自动化验证脚本",
            "max_requests": 900,
            "analyst_enabled": True,
            "chain_enabled": False,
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
            rounds=100,
            owner="verify-analyst",
            verbose=False,
            egress_client=client,
            identities_path=str(identities_path),
        )
    finally:
        await client.aclose()

    analyst = report["run"].get("analyst") or {}
    phenomena = [f["title"] for f in report["phenomena"]]
    print(f"  端到端: analyst={analyst} 观察={[t for t in phenomena if t.startswith('观察:')][:3]}")
    if not analyst.get("enabled"):
        failures.append("报告没有标记 analyst.enabled")
    if int(analyst.get("calls", 0)) < 1:
        failures.append("端到端没有调用观察 Agent")
    if not any(t.startswith("观察:") for t in phenomena):
        failures.append("端到端报告没有派生观察")
    return failures


async def main() -> int:
    base = Path(__file__).resolve().parents[1] / ".dalao" / "verify-analyst"
    failures = []
    failures.extend(await _coverage_checks(base / "coverage"))
    failures.extend(await _rule_checks(base / "rules"))
    failures.extend(await _llm_checks(base / "llm"))
    failures.extend(await _e2e_checks(base / "e2e"))

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 规则版/模型版/端到端观察 Agent 均生效；无来源输出会降级")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
