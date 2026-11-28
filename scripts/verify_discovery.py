"""验证字典路径发现：通配符基线、游标分批、敏感文件判定。"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.lab import create_lab_app  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402

WORDLIST = "hidden-admin\n.env.bak\ndefinitely-missing-xyz\n"


async def _main() -> int:
    root = Path(__file__).resolve().parents[1] / ".dalao" / "verify-discovery"
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl", "dirb-progress.json"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()

    words_dir = root / "wordlists"
    words_dir.mkdir(exist_ok=True)
    (words_dir / "test.txt").write_text(WORDLIST, encoding="utf-8")

    scope = {
        "engagement": "offline-verify-discovery",
        "authorized_by": "自动化验证脚本（本地靶场）",
        "allow_hosts": ["127.0.0.1"],
        "allow_ports": [8000],
        "allow_schemes": ["http"],
        "allow_private_ranges": True,
        "max_requests": 400,
        "rate_per_host_rps": 200.0,
        "methods": ["GET", "HEAD", "POST", "OPTIONS"],
        "deny_path_regex": [],
        "dirb_enabled": True,
        "dirb_dir": str(words_dir),
        "dirb_lists": ["test.txt"],
        "dirb_budget": 20,
    }
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(scope, ensure_ascii=False), encoding="utf-8")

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
            owner="verify-discovery",
            verbose=False,
            egress_client=lab_client,
        )
    finally:
        await lab_client.aclose()

    vulns = [v["title"] for v in report["vulnerabilities"]]
    phenomena = [f["title"] for f in report["phenomena"]]

    checks = {
        "隐藏路径被发现": any("发现隐藏路径: /hidden-admin" in t for t in phenomena),
        "敏感文件判定": any(".env.bak" in t for t in vulns),
        "不存在的路径不误报": not any("definitely-missing-xyz" in t for t in phenomena + vulns),
        "游标落盘": (root / "dirb-progress.json").exists(),
    }

    print("== 字典发现验证 ==")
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
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 字典发现可用：基线过滤生效、隐藏路径被找到、敏感文件判为漏洞、游标已保存")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
