"""用假模型端点验证「模型提方向 → 落板 → Worker 执行」整条链路。

不需要真实 API key：用 httpx.MockTransport 顶替 /chat/completions。
它证明的是**接线正确**，不证明模型聪明。
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.lab import create_lab_app  # noqa: E402
from dalao.llm import OpenAICompatClient, extract_json_object  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402

SCOPE = {
    "engagement": "offline-verify-llm",
    "authorized_by": "自动化验证脚本（本地靶场）",
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 400,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}

# 第一次调用给出两条方向，之后一律 stop
FIRST_REPLY = {
    "intents": [
        {
            "verb": "probe",
            "target": "GET /search?q=llm",
            "evidence_sink": "evidence/probe",
            "success_criteria": "标记串被原样回显且未编码",
        },
        {
            "verb": "probe",
            "target": "GET /.env",
            "evidence_sink": "evidence/probe",
            "success_criteria": "敏感文件可直接读取",
        },
    ],
    "note": "先验反射与敏感文件",
}

state = {"calls": 0, "system_prompts": []}


def handler(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content)
    messages = body.get("messages", [])
    state["calls"] += 1
    if messages:
        state["system_prompts"].append(messages[0].get("content", "")[:60])

    if state["calls"] == 1:
        content = json.dumps(FIRST_REPLY, ensure_ascii=False)
    else:
        content = json.dumps({"stop": True, "note": "无更多方向"}, ensure_ascii=False)

    return httpx.Response(
        200,
        json={
            "model": "fake-model",
            "choices": [{"message": {"content": content}}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 50},
        },
    )


async def _main() -> int:
    root = Path(__file__).resolve().parents[1] / ".dalao" / "verify-llm"
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm"):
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

    llm_http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    llm = OpenAICompatClient("http://fake-llm/v1", "test-key", "fake-model", client=llm_http)

    try:
        report = await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(root / "board.db"),
            audit_log=str(root / "audit.jsonl"),
            evidence_dir=str(root / "evidence"),
            out_dir=str(root),
            rounds=20,
            owner="verify-llm",
            verbose=True,
            egress_client=lab_client,
            planner="llm",
            llm=llm,
        )
    finally:
        await llm_http.aclose()
        await lab_client.aclose()

    run_info = report.get("run", {})
    titles = [v["title"] for v in report["vulnerabilities"]]
    llm_intents = [
        item for item in report["intents"] if "llm" in (item.get("created_by") or "")
    ]

    print()
    print("== 验证结果 ==")
    print(f"  规划器     : {run_info.get('planner')}")
    print(f"  是否降级   : {run_info.get('degraded')}")
    print(f"  模型调用   : {state['calls']} 次")
    print(f"  模型产出方向: {len(llm_intents)} 条")
    print(f"  漏洞       : {len(titles)}")
    for title in titles:
        print(f"    [漏洞] {title}")
    print()

    failures: list[str] = []
    if run_info.get("planner") != "llm":
        failures.append("规划器没有保持 llm 模式")
    if run_info.get("degraded"):
        failures.append("发生了降级（说明模型链路有异常）")
    if state["calls"] < 2:
        failures.append(f"模型调用次数异常：{state['calls']}")
    if not llm_intents:
        failures.append("没有由 reason-llm 产出的方向")
    if not any("XSS" in t for t in titles):
        failures.append("模型指定的 /search?q= 没有验出 XSS")
    if not any("敏感文件" in t for t in titles):
        failures.append("模型指定的 /.env 没有验出敏感文件")

    # 容错提取：模型常见的围栏输出也要能吃
    try:
        parsed = extract_json_object('```json\n{"intents": []}\n```')
        if parsed != {"intents": []}:
            failures.append("围栏 JSON 解析结果不对")
    except ValueError as exc:
        failures.append(f"围栏 JSON 解析失败: {exc}")

    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1

    print(f"[PASS] 报告：{report['paths']['markdown']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(_main()))
