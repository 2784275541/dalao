"""验证 Web 前端：静态页、状态 API、启动/停止、报告接口。

用 fake run_scan 隔离真实网络，只验证 UI 后端的契约。
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao import webui  # noqa: E402
from dalao.webui import create_web_app  # noqa: E402


async def _fake_run_scan(**kwargs):
    on_progress = kwargs.get("on_progress")
    if on_progress:
        on_progress({"phase": "starting", "requests": 0, "max_requests": 100,
                     "gear": {"gear": kwargs.get("gear"), "workers": kwargs.get("workers")}})
        await asyncio.sleep(0.05)
        on_progress({"phase": "reason", "requests": 2, "max_requests": 100})
        await asyncio.sleep(0.05)
        on_progress({"phase": "done", "requests": 3, "max_requests": 100,
                     "vulnerabilities": 1, "phenomena": 2})
    return {
        "vulnerabilities": [
            {
                "id": "f_web",
                "title": "测试漏洞",
                "detail": "fake",
                "severity": "high",
                "status": "vulnerability",
                "evidence": [{"target": "http://127.0.0.1:8000/x"}],
            }
        ],
        "phenomena": [],
        "traffic": {"requests_sent": 3},
        "paths": {"json": ".dalao/verify-web/report.json"},
    }


async def main() -> int:
    failures: list[str] = []
    app = create_web_app()
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://web.test"
    )
    try:
        page = await client.get("/")
        if page.status_code != 200 or "大佬" not in page.text:
            failures.append("首页没有返回")
        js = await client.get("/static/app.js")
        if js.status_code != 200 or "api/state" not in js.text:
            failures.append("静态 JS 没有返回")
        state = await client.get("/api/state")
        if state.status_code != 200 or state.json().get("phase") != "idle":
            failures.append("初始状态不正确")

        scope = await client.get("/api/scope", params={"path": "config/scope.json"})
        if scope.status_code != 200 or "allow_hosts" not in scope.json().get("scope", {}):
            failures.append("Scope 读取接口不可用")

        with patch.object(webui, "run_scan", _fake_run_scan):
            started = await client.post(
                "/api/run",
                json={
                    "target": "http://127.0.0.1:8000",
                    "scope_path": "config/scope.json",
                    "scope_config": {
                        "engagement": "verify-web",
                        "authorized_by": "fake",
                        "allow_hosts": ["127.0.0.1"],
                        "allow_ports": [8000],
                        "allow_schemes": ["http"],
                        "allow_private_ranges": True,
                        "max_requests": 100,
                        "rate_per_host_rps": 100.0,
                        "methods": ["GET", "POST"],
                        "deny_path_regex": [],
                    },
                    "identity_config": {
                        "identities": [
                            {"name": "userA", "role": "low", "cookies": {"sid": "fake"}}
                        ]
                    },
                    "gear": "standard",
                    "workers": 1,
                    "rounds": 2,
                    "out_dir": ".dalao/verify-web",
                },
            )
            if started.status_code != 200 or not started.json().get("state", {}).get("running"):
                failures.append(f"启动失败: {started.status_code} {started.text}")
            state_after = started.json().get("state", {})
            if "scope.generated.json" not in str(
                (state_after.get("request") or {}).get("scope_path", "")
            ):
                failures.append("Web Scope 没有写入生成文件")
            if (state_after.get("request") or {}).get("identity_config") != "***":
                failures.append("身份配置没有在状态里脱敏")
            conflict = await client.post(
                "/api/run",
                json={"target": "http://127.0.0.1:8000", "scope_path": "config/scope.json"},
            )
            if conflict.status_code != 409:
                failures.append(f"并发启动没有返回 409: {conflict.status_code}")
            await asyncio.sleep(0.25)
            done = await client.get("/api/state")
            data = done.json()
            if data.get("phase") != "done" or data.get("running"):
                failures.append(f"运行状态未完成: {data.get('phase')} {data.get('running')}")
            report = await client.get("/api/report")
            if report.status_code != 200:
                failures.append("完成后的报告接口不可用")
            stopped = await client.post("/api/stop")
            if stopped.status_code != 200:
                failures.append("stop 接口不可用")

            bad = await client.post(
                "/api/run",
                json={
                    "target": "http://127.0.0.1:8000",
                    "scope_config": {"allow_hosts": "not-a-list"},
                },
            )
            if bad.status_code != 400:
                failures.append(f"非法 Scope 没有返回 400: {bad.status_code}")
    finally:
        await client.aclose()

    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] Web 首页/静态资源/状态/启动/409/完成/报告/停止均生效")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
