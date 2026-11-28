"""验证覆盖面三项升级：凭证与会话、POST/JSON body、参数发现。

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

SCOPE = {
    "engagement": "offline-verify-coverage",
    "authorized_by": "自动化验证脚本（本地靶场）",
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 900,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}


async def _main() -> int:
    root = Path(__file__).resolve().parents[1] / ".dalao" / "verify-coverage"
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(SCOPE, ensure_ascii=False), encoding="utf-8")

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
            rounds=60,
            owner="verify-coverage",
            verbose=False,
            egress_client=lab_client,
        )
    finally:
        await lab_client.aclose()

    vulns = [v["title"] for v in report["vulnerabilities"]]
    phenomena = [f["title"] for f in report["phenomena"]]

    checks = {
        "Cookie 属性": any(t.startswith("会话 Cookie 缺少安全属性") for t in phenomena),
        "JWT 解码": any(t.startswith("JWT 配置可疑") for t in phenomena),
        "表单 POST XSS": any("表单参数反射型 XSS" in t for t in vulns),
        "JSON body SQLi": any("JSON body SQL 注入" in t for t in vulns),
    }

    print("== 覆盖面验证 ==")
    print(f"  漏洞 {len(vulns)} / 现象 {len(phenomena)} / 请求 {report['traffic']['requests_sent']}")
    print()
    for name, ok in checks.items():
        print(f"  [{'OK' if ok else '!!'}] {name}")
    print()

    if vulns:
        for title in vulns:
            print(f"  [漏洞] {title}")
        print()

    failures = [name for name, ok in checks.items() if not ok]
    if report["traffic"]["requests_denied"] != 0:
        failures.append("出现了越界请求")

    if failures:
        print("[FAIL] 缺少: " + "; ".join(failures))
        return 1
    print("[PASS] ⑧ 凭证与会话、POST/JSON body、参数发现均生效")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
