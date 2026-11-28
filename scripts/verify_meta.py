"""验证 E2：Fact.meta 的信息量、白名单与快照渲染。

三块：

    1. 单测：指纹头 / JSON 键进 meta；Authorization 与 Set-Cookie 值被丢弃
    2. 端到端：跑一遍靶场，黑板事实里有 content_type / status / length /
       Server / X-Powered-By / JSON 键
    3. 预算与安全：模型快照能看到指纹与 JSON 键；审计与报告里没有 cookie 原文

跑法：python scripts/verify_meta.py
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.agents import _snapshot_text  # noqa: E402
from dalao.egress import EgressResult  # noqa: E402
from dalao.lab import create_lab_app  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402
from dalao.store import BlackboardStore  # noqa: E402
from dalao.meta import meta_from_result, sanitize_meta  # noqa: E402

SCOPE = {
    "engagement": "verify-meta",
    "authorized_by": "自动化验证脚本（本地靶场）",
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 600,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}


def _unit_checks() -> list[str]:
    failures: list[str] = []

    result = EgressResult(
        ok=True,
        status=200,
        url="http://127.0.0.1:8000/api/users",
        headers={
            "content-type": "application/json; charset=utf-8",
            "Server": "uvicorn",
            "X-Powered-By": "PHP/7.2.1",
            "Authorization": "Bearer SECRET_TOKEN",
            "Set-Cookie": "sid=SECRET_COOKIE; Path=/",
        },
        text='{"data":[{"id":1,"email":"a@example.test"}],"token":"SECRET_TOKEN"}',
        set_cookies=["sid=SECRET_COOKIE; Path=/; HttpOnly"],
    )
    meta = meta_from_result(result)
    dumped = json.dumps(meta, ensure_ascii=False)
    if meta.get("status") != 200 or meta.get("length") != len(result.text):
        failures.append("meta 缺 status / length")
    if meta.get("content_type") != "application/json":
        failures.append("meta 没有去掉 content-type 参数")
    if "json_keys" not in meta or "data" not in meta["json_keys"]:
        failures.append("meta 缺 JSON 键")
    if meta.get("headers", {}).get("Set-Cookie") != "sid":
        failures.append("Set-Cookie 没有只保留名字")
    if meta.get("headers", {}).get("Server") != "uvicorn":
        failures.append("Server 指纹没有保留")
    if meta.get("headers", {}).get("X-Powered-By") != "PHP/7.2.1":
        failures.append("X-Powered-By 指纹没有保留")
    if "SECRET" in dumped or "Authorization" in dumped:
        failures.append("meta 泄露了凭证")

    nasty = sanitize_meta(
        {
            "status": 200,
            "length": 10,
            "content_type": "text/html",
            "evil": "x",
            "headers": {
                "Authorization": "Bearer SECRET",
                "Server": "nginx",
                "Set-Cookie": "sid=SECRET; a=1; b=2",
            },
            "json_keys": ["id", "token"],
        }
    )
    if "evil" in nasty:
        failures.append("sanitize_meta 没有裁掉未知字段")
    if "Authorization" in nasty.get("headers", {}):
        failures.append("sanitize_meta 保留了 Authorization")
    if nasty.get("headers", {}).get("Set-Cookie") != "sid,a,b":
        failures.append("sanitize_meta 没有把 Set-Cookie 压成名字")
    return failures


class _BoardStub:
    """把本地 store 包成 _snapshot_text 需要的只读接口。"""

    def __init__(self, store: BlackboardStore) -> None:
        self.store = store

    async def list_facts(self, status=None, category=None, limit=200):
        facts = self.store.list_facts(status, category, limit)
        return [fact.model_dump(mode="json") for fact in facts]

    async def list_intents(self, status=None, limit=200):
        intents = self.store.list_intents(status, limit)
        return [intent.model_dump(mode="json") for intent in intents]

    async def coverage(self):
        return {"dimensions": []}


async def _e2e_checks(root: Path) -> list[str]:
    failures: list[str] = []
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()

    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(SCOPE, ensure_ascii=False), encoding="utf-8")
    identities_path = root / "identities.json"
    identities_path.write_text(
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

    lab_app = create_lab_app()
    lab_app.state.sessions.update(
        {"sess-alice": "alice", "sess-bob": "bob", "sess-root": "root"}
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab_app),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    lab_app.state.fetch_client = client
    try:
        report = await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(root / "board.db"),
            audit_log=str(root / "audit.jsonl"),
            evidence_dir=str(root / "evidence"),
            out_dir=str(root),
            rounds=60,
            owner="verify-meta",
            verbose=False,
            egress_client=client,
            identities_path=str(identities_path),
        )
    finally:
        await client.aclose()

    store = BlackboardStore(root / "board.db")
    try:
        facts = store.list_facts(None, None, 100000)
        with_meta = [fact for fact in facts if fact.meta]
        json_meta = [
            fact for fact in facts
            if isinstance(fact.meta.get("json_keys"), list) and fact.meta["json_keys"]
        ]
        fingerprint = [
            fact for fact in facts
            if "X-Powered-By" in (fact.meta.get("headers") or {})
        ]
        server = [
            fact for fact in facts
            if "Server" in (fact.meta.get("headers") or {})
        ]

        print(f"  事实 {len(facts)} 条，带 meta {len(with_meta)} 条")
        print(f"  带 JSON 键 {len(json_meta)} 条；带 X-Powered-By 指纹 {len(fingerprint)} 条")
        print(f"  带 Server 指纹 {len(server)} 条")

        if len(with_meta) < 20:
            failures.append(f"带 meta 的事实过少：{len(with_meta)} < 20")
        if not json_meta:
            failures.append("没有任何事实带 JSON 键")
        if not fingerprint:
            failures.append("没有任何事实带 X-Powered-By 指纹（供应链判断依赖它）")

        snapshot = await _snapshot_text(_BoardStub(store), "http://127.0.0.1:8000")
        has_meta_line = "meta:" in snapshot
        has_keys = "JSON 键" in snapshot
        has_fp = "指纹 " in snapshot
        print(
            f"  快照 {len(snapshot)} 字符：meta 行={has_meta_line}，"
            f"JSON 键={has_keys}，指纹={has_fp}"
        )
        if not (has_meta_line and has_keys and has_fp):
            failures.append("模型快照没有同时出现指纹与 JSON 键")
    finally:
        store.close()

    audit_text = (root / "audit.jsonl").read_text(encoding="utf-8")
    report_json = (root / "report.json").read_text(encoding="utf-8")
    report_md = (root / "report.md").read_text(encoding="utf-8")
    for secret in ("sess-alice", "sess-bob", "sess-root"):
        if secret in audit_text:
            failures.append(f"审计里出现会话凭证 {secret}")
        if secret in report_json or secret in report_md:
            failures.append(f"报告里出现会话凭证 {secret}")

    if not any(fact.get("meta") for fact in report["vulnerabilities"]):
        failures.append("报告漏洞条目没有 meta")
    if not any(fact.get("meta") for fact in report["phenomena"]):
        failures.append("报告现象条目没有 meta")
    return failures


async def main() -> int:
    base = Path(__file__).resolve().parents[1] / ".dalao" / "verify-meta"
    failures = _unit_checks()
    failures.extend(await _e2e_checks(base))

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print(
        "[PASS] 黑板事实带指纹与 JSON 键；快照可读；审计与报告无凭证原文"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
