"""离线端到端验证。

不监听端口、不访问外网：靶场和调度器都通过 ASGI 直接调用，
Egress 的 httpx 客户端也被替换成指向靶场 ASGI 的 transport。

它的用途很单一：证明「靶场 + Worker + 双 Agent + 质量门 + 报告」这条链路
真的能跑出东西，而不是只会在文档里描述。

跑法：
    python scripts/verify.py
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.lab import create_lab_app  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402


SCOPE = {
    "engagement": "offline-verify",
    "authorized_by": "自动化验证脚本（本地靶场）",
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 600,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": ["(?i)/(logout|delete-account|shutdown)"],
}


async def _main() -> int:
    # 产物必须落在工作区里：沙箱不允许写临时目录
    tmp = Path(__file__).resolve().parents[1] / ".dalao" / "verify"
    tmp.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm"):
        leftover = tmp / stale
        if leftover.exists():
            leftover.unlink()
    scope_path = tmp / "scope.json"
    scope_path.write_text(json.dumps(SCOPE, ensure_ascii=False), encoding="utf-8")

    lab_app = create_lab_app()
    lab_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab_app),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    # 让靶场的 /fetch 也走 ASGI，这样 SSRF 在离线模式下也能确定地复现
    lab_app.state.fetch_client = lab_client
    # 预置三个会话，配合下面的静态身份文件
    lab_app.state.sessions.update(
        {"sess-alice": "alice", "sess-bob": "bob", "sess-root": "root"}
    )

    identities_path = tmp / "identities.json"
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

    try:
        report = await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(tmp / "board.db"),
            audit_log=str(tmp / "audit.jsonl"),
            evidence_dir=str(tmp / "evidence"),
            out_dir=str(tmp),
            rounds=60,
            owner="verify-worker",
            verbose=True,
            egress_client=lab_client,
            identities_path=str(identities_path),
        )
    finally:
        await lab_client.aclose()

    counts = report["counts"]
    print()
    print("== 验证结果 ==")
    print(f"  漏洞 {counts['vulnerabilities']} / 现象 {counts['phenomena']} / 被拒 {counts['rejected']}")
    print(f"  请求 {report['traffic']['requests_sent']}，越界拒绝 {report['traffic']['requests_denied']}")
    print()

    titles = [v["title"] for v in report["vulnerabilities"]]
    for title in titles:
        print(f"  [漏洞] {title}")
    print()
    for fact in report["phenomena"][:8]:
        print(f"  [现象] {fact['title']}")
    print()

    failures: list[str] = []
    if counts["vulnerabilities"] < 3:
        failures.append(f"漏洞数量过少：{counts['vulnerabilities']} < 3")
    if not any("XSS" in t for t in titles):
        failures.append("没有检出 XSS")
    if not any("路径穿越" in t for t in titles):
        failures.append("没有检出路径穿越")
    if not any("敏感文件" in t for t in titles):
        failures.append("没有检出敏感文件暴露")
    if not any("未授权访问敏感数据" in t for t in titles):
        failures.append("没有检出未授权访问敏感数据（多身份对比失效）")
    phenomena_titles = [f["title"] for f in report["phenomena"]]
    if not any("两个低权身份返回相同内容" in t for t in phenomena_titles):
        failures.append("没有检出水平越权现象（IDOR 对比失效）")
    if not any("低权身份与高权身份内容一致" in t for t in phenomena_titles):
        failures.append("没有检出垂直越权现象（/admin/stats 角色校验缺失）")
    if not any(t.startswith("探测无发现") for t in phenomena_titles):
        failures.append("没有落负样本（探测无发现）")
    chains = report.get("chains") or []
    if not chains:
        failures.append("报告里没有攻击链")
    elif not all(c.get("from") and c.get("to") for c in chains):
        failures.append("攻击链缺少来源或产出")
    if not any(i.get("from_facts") for i in report["intents"]):
        failures.append("没有任何 Intent 带 from_facts 边")
    if report["traffic"]["requests_denied"] != 0:
        failures.append("出现了越界请求，Egress 边界可能失效")
    if not (tmp / "report.md").exists():
        failures.append("报告文件未生成")

    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1

    print(f"[PASS] 报告：{report['paths']['markdown']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
