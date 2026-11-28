"""验证 nuclei 接入：argv 正确、JSONL 解析、命中落成现象、预算被扣。

不需要真的装 nuclei：把 external.run_tool / tool_available 换掉即可。
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

import dalao.external as ext  # noqa: E402
from dalao.lab import create_lab_app  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402

SCOPE = {
    "engagement": "offline-verify-nuclei",
    "authorized_by": "自动化验证脚本（本地靶场）",
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 200,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
    "nuclei_enabled": True,
    "nuclei_severity": ["medium", "high"],
    "nuclei_tags": ["cve", "xss"],
    "nuclei_exclude_tags": ["dos"],
    "nuclei_rate_limit": 30,
    "nuclei_budget": 50,
}

captured: dict = {}


def _jsonl(*records: dict) -> str:
    return "\n".join(json.dumps(item, ensure_ascii=False) for item in records)


async def fake_run_tool(argv, *, timeout=120.0, max_output=2_000_000):
    captured["argv"] = argv
    stdout = _jsonl(
        {
            "template-id": "CVE-2021-44228",
            "info": {
                "name": "Apache Log4j2 RCE",
                "severity": "critical",
                "tags": ["cve", "rce", "log4j"],
            },
            "matched-at": "http://127.0.0.1:8000/",
            "type": "http",
        },
        {
            "template-id": "exposed-env",
            "info": {
                "name": "Exposed .env",
                "severity": "high",
                "tags": ["exposure", "config"],
            },
            "matched-at": "http://127.0.0.1:8000/.env",
            "type": "http",
        },
        {"template-id": "noise", "info": {"tags": "misconfig"}},
    ) + "\nthis line is not json\n"
    return ext.ToolRun(ok=True, argv=argv, stdout=stdout, code=0)


async def _main() -> int:
    root = Path(__file__).resolve().parents[1] / ".dalao" / "verify-nuclei"
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(SCOPE, ensure_ascii=False), encoding="utf-8")

    # 替换外部执行层：保留 argv 构造与解析的真实逻辑
    ext.run_tool = fake_run_tool
    ext.tool_available = lambda name: True

    lab_app = create_lab_app()
    lab_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab_app),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    lab_app.state.fetch_client = lab_client

    try:
        report = await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(root / "board.db"),
            audit_log=str(root / "audit.jsonl"),
            evidence_dir=str(root / "evidence"),
            out_dir=str(root),
            rounds=12,
            owner="verify-nuclei",
            verbose=False,
            egress_client=lab_client,
        )
    finally:
        await lab_client.aclose()

    argv = captured.get("argv") or []
    template_facts = [
        f for f in report["phenomena"] if f["title"].startswith("模板命中")
    ]
    upgraded = [
        v
        for v in report["vulnerabilities"]
        if "独立复现" in (v.get("detail") or "")
    ]

    print("== nuclei 验证 ==")
    print(f"  argv      : {' '.join(argv)}")
    print(f"  未复现的现象: {len(template_facts)}")
    for fact in template_facts:
        print(f"    - {fact['title']} | {fact['detail'][-40:]}")
    print(f"  二次验证升级: {len(upgraded)}")
    for fact in upgraded:
        print(f"    - {fact['title']}")
    print(f"  计入预算的请求  : {report['traffic']['requests_sent']}")

    failures: list[str] = []
    if "-jsonl" not in argv:
        failures.append("argv 缺少 -jsonl")
    if "-no-interactsh" not in argv:
        failures.append("argv 缺少 -no-interactsh（会打第三方回连平台）")
    if "cve,xss" not in argv:
        failures.append("argv 没有按标签裁剪")
    if "medium,high" not in argv:
        failures.append("argv 没有按严重度裁剪")
    if "-rate-limit" not in argv:
        failures.append("argv 没有限速")
    if len(template_facts) != 2:
        failures.append(f"未复现现象数不对：{len(template_facts)} != 2")
    if len(upgraded) != 1:
        failures.append(f"二次验证升级数不对：{len(upgraded)} != 1")
    elif "敏感文件" not in upgraded[0]["title"]:
        failures.append(f"升级后的标题应来自本地检查，实际是 {upgraded[0]['title']}")
    elif upgraded[0]["guardian_layer"] != 8:
        failures.append("升级后的事实没有通过质量门")
    if report["traffic"]["requests_sent"] < 50:
        failures.append("nuclei 的块预算没有计入总请求")

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 模板命中经本地检查复核：复现的升级为漏洞，未复现的降为现象")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
