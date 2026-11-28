"""阶段三验证：DOM sink 静态判定、多步链越权证明、出口代理接线。"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao import egress as egress_mod  # noqa: E402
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


async def _run(root: Path, extra: dict, identities: list[dict] | None = None) -> dict:
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()

    scope = dict(BASE_SCOPE)
    scope.update({"engagement": root.name, "authorized_by": "自动化验证脚本"})
    scope.update(extra)
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(scope, ensure_ascii=False), encoding="utf-8")

    identities_path = root / "identities.json"
    identities_path.write_text(
        json.dumps({"identities": identities or [{"name": "anon"}]}, ensure_ascii=False),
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
        return await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(root / "board.db"),
            audit_log=str(root / "audit.jsonl"),
            evidence_dir=str(root / "evidence"),
            out_dir=str(root),
            rounds=60,
            owner="verify-stage3",
            verbose=False,
            egress_client=client,
            identities_path=str(identities_path),
        )
    finally:
        await client.aclose()


async def _check_proxy() -> bool:
    """代理配置是否真的传给了 httpx 客户端。"""
    captured: dict = {}

    class RecordingClient(httpx.AsyncClient):
        def __init__(self, *args, **kwargs):
            captured.update(kwargs)
            super().__init__(*args, **kwargs)

    original = egress_mod.httpx.AsyncClient
    egress_mod.httpx.AsyncClient = RecordingClient
    try:
        scope = egress_mod.Scope(proxy_url="http://127.0.0.1:9")
        egress = egress_mod.Egress(scope, None)
        client = await egress._get_client()
        await client.aclose()
    finally:
        egress_mod.httpx.AsyncClient = original
    return captured.get("proxy") == "http://127.0.0.1:9"


async def main() -> int:
    base = Path(__file__).resolve().parents[1] / ".dalao"
    failures: list[str] = []

    # ---- DOM sink -----------------------------------------------------
    dom_report = await _run(base / "verify-dom", {})
    dom_hits = [
        t
        for t in (f["title"] for f in dom_report["phenomena"])
        if t.startswith("疑似 DOM XSS")
    ]
    print("== DOM sink ==")
    print(f"  命中: {dom_hits}")
    if not dom_hits:
        failures.append("没有识别出 innerHTML ← location.hash")

    # ---- 多步链 -------------------------------------------------------
    chain_report = await _run(
        base / "verify-chain",
        {"chain_enabled": True, "chain_paths": ["/notes"]},
        identities=[
            {"name": "anon"},
            {"name": "userA", "role": "low", "cookies": {"sid": "sess-alice"}},
            {"name": "userB", "role": "low", "cookies": {"sid": "sess-bob"}},
        ],
    )
    chain_vulns = [v["title"] for v in chain_report["vulnerabilities"]]
    chain_hits = [t for t in chain_vulns if "跨用户读取" in t]
    print()
    print("== 多步链 ==")
    print(f"  命中: {chain_hits}")
    if not chain_hits:
        failures.append("A 写入 B 读取的跨用户链没有成立")

    # ---- 出口代理 -----------------------------------------------------
    proxy_ok = await _check_proxy()
    print()
    print("== 出口代理 ==")
    print(f"  proxy 传入 httpx: {proxy_ok}")
    if not proxy_ok:
        failures.append("proxy_url 没有传给 httpx 客户端")

    # ---- 浏览器渲染（未安装时应明确说明） -----------------------------
    browser_report = await _run(base / "verify-browser", {"browser_enabled": True})
    browser_hits = [
        t
        for t in (f["title"] for f in browser_report["phenomena"])
        if t.startswith("浏览器渲染")
    ]
    print()
    print("== 浏览器渲染 ==")
    print(f"  结论: {browser_hits}")
    if not browser_hits:
        failures.append("浏览器渲染既没跑也没说明原因")
    elif not any(("未安装" in t) or ("完成" in t) for t in browser_hits):
        failures.append("浏览器渲染的结论既不是「完成」也不是「未安装」")

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] DOM sink 可识别；跨用户链成立并判为漏洞；代理配置已接线")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
