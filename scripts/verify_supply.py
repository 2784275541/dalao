"""验证 ⑦ 供应链指纹与「参数数量上限」放开。"""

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
    "engagement": "offline-verify-supply",
    "authorized_by": "自动化验证脚本（本地靶场）",
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 700,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
    "max_params_per_url": 6,
}


async def main() -> int:
    root = Path(__file__).resolve().parents[1] / ".dalao" / "verify-supply"
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(SCOPE, ensure_ascii=False), encoding="utf-8")

    lab_app = create_lab_app()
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
            owner="verify-supply",
            verbose=False,
            egress_client=client,
        )
    finally:
        await client.aclose()

    phenomena = [f["title"] for f in report["phenomena"]]
    fingerprints = [t for t in phenomena if t.startswith("组件指纹")]
    outdated = [t for t in phenomena if t.startswith("组件版本低于修复版本")]

    audit_path = root / "audit.jsonl"
    lines = audit_path.read_text(encoding="utf-8").splitlines() if audit_path.exists() else []
    multi_requests = sum(1 for line in lines if "/multi" in line)

    checks = {
        "组件指纹（jQuery）": any("jQuery 1.12.4" in t for t in fingerprints),
        "组件指纹（PHP 响应头）": any("PHP 7.2.1" in t for t in fingerprints),
        "低版本比对": any("jQuery" in t and "3.5.0" in t for t in outdated),
        "多参数全部被测（≥6 次请求）": multi_requests >= 6,
    }

    print("== 供应链与参数上限验证 ==")
    print(f"  指纹: {fingerprints}")
    print(f"  低版本: {outdated}")
    print(f"  /multi 请求数: {multi_requests}")
    print()
    for name, ok in checks.items():
        print(f"  [{'OK' if ok else '!!'}] {name}")
    print()

    failures = [name for name, ok in checks.items() if not ok]
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 供应链指纹可识别并对低版本给出待确认结论；参数上限改为可配置")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
