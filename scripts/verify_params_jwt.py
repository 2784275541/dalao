"""验证参数名发现与 JWT 弱密钥两个机制。"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.lab import create_lab_app  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402

BASE_SCOPE = {
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 700,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}

PARAM_WORDS = "q\nquery\nkeyword\nzzz_nope_name\n"
JWT_WORDS = "hunter2\nchangeme\nsecret\nnope-secret\n"


async def _run(root: Path, scope_extra: dict, rounds: int = 60) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()

    scope = dict(BASE_SCOPE)
    scope.update({"engagement": root.name, "authorized_by": "自动化验证脚本"})
    scope.update(scope_extra)
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(scope, ensure_ascii=False), encoding="utf-8")

    lab_app = create_lab_app()
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab_app),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    lab_app.state.fetch_client = client
    try:
        return await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(root / "board.db"),
            audit_log=str(root / "audit.jsonl"),
            evidence_dir=str(root / "evidence"),
            out_dir=str(root),
            rounds=rounds,
            owner="verify-params-jwt",
            verbose=False,
            egress_client=client,
        )
    finally:
        await client.aclose()


async def main() -> int:
    base = Path(__file__).resolve().parents[1] / ".dalao"
    failures: list[str] = []

    # ---- 参数名发现 ---------------------------------------------------
    param_root = base / "verify-params"
    words_dir = param_root / "wordlists"
    words_dir.mkdir(parents=True, exist_ok=True)
    (words_dir / "params.txt").write_text(PARAM_WORDS, encoding="utf-8")

    report = await _run(
        param_root,
        {
            "params_enabled": True,
            "params_dir": str(words_dir),
            "params_lists": ["params.txt"],
            "params_budget": 60,
        },
    )
    vulns = [v["title"] for v in report["vulnerabilities"]]
    phenomena = [f["title"] for f in report["phenomena"]]

    discovered = [t for t in phenomena if t.startswith("发现有效参数")]
    print("== 参数名发现 ==")
    print(f"  有效参数: {discovered}")
    print(f"  触发检查: {[t for t in vulns if 'query' in t or 'keyword' in t]}")
    if not discovered:
        failures.append("没有发现任何有效参数")
    if not any("反射型 XSS" in t and ("query" in t or "keyword" in t) for t in vulns):
        failures.append("发现参数后没有触发注入检查")

    # ---- JWT 弱密钥 ---------------------------------------------------
    jwt_root = base / "verify-jwt"
    jwt_dir = jwt_root / "wordlists"
    jwt_dir.mkdir(parents=True, exist_ok=True)
    (jwt_dir / "jwt.txt").write_text(JWT_WORDS, encoding="utf-8")

    jwt_report = await _run(
        jwt_root,
        {
            "jwt_secret_enabled": True,
            "jwt_secret_dir": str(jwt_dir),
            "jwt_secret_list": "jwt.txt",
            "jwt_secret_limit": 100,
        },
    )
    jwt_vulns = [v["title"] for v in jwt_report["vulnerabilities"]]
    weak = [t for t in jwt_vulns if "JWT 使用弱密钥" in t]

    print()
    print("== JWT 弱密钥 ==")
    print(f"  命中: {weak}")
    if not weak:
        failures.append("没有识别出弱密钥签发的 HS256 token")
    elif not any("HS256" in t for t in weak):
        failures.append("弱密钥判定没有标注算法")

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 参数名发现能命中并触发注入检查；JWT 弱密钥能离线命中")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
