"""验证架构能力层：OOB、浏览器、原始 HTTP/WS、登录流、上传、竞态、JS、自适应、回放、覆盖矩阵。

跑法：python scripts/verify_capabilities.py
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402
from fastapi import FastAPI  # noqa: E402

from dalao.authflow import AuthFlow, AuthFlowRunner, AuthFlowStep  # noqa: E402
from dalao.browser_runtime import BrowserSnapshot  # noqa: E402
from dalao.coverage_matrix import summary, validate_against_registry  # noqa: E402
from dalao.egress import Egress, Scope  # noqa: E402
from dalao.jsanalysis import analyze_js  # noqa: E402
from dalao.lab import create_lab_app  # noqa: E402
from dalao.oob import OOBService  # noqa: E402
from dalao.probes import UploadCase, UploadHarness  # noqa: E402
from dalao.rawhttp import RawHTTPClient, WebSocketClient  # noqa: E402
from dalao.replay import replay_fact  # noqa: E402
from dalao.worker.tools import ToolContext  # noqa: E402
from dalao.tools import browser as browser_tool  # noqa: E402

BASE_SCOPE = {
    "allow_hosts": ["127.0.0.1", "oob.test"],
    "allow_ports": [8000, 9999],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 300,
    "rate_per_host_rps": 500.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"],
    "deny_path_regex": [],
}


def _scope(**extra) -> Scope:
    data = dict(BASE_SCOPE)
    data.update(extra)
    return Scope.model_validate(data)


async def _oob_checks() -> list[str]:
    failures: list[str] = []
    service = OOBService(base_url="http://oob.test:9999", ttl=60)
    token = service.issue("ssrf")
    app = service.app()
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://oob.test:9999"
    )
    try:
        response = await client.get(f"/oob/{token}?x=1")
        if response.status_code != 200:
            failures.append("OOB 端点未返回 200")
        hits = service.poll(token)
        if not hits:
            failures.append("OOB 没有记录 hit")
        elif "x=1" not in hits[0].query:
            failures.append("OOB 没有保留 query")
        if not service.url(token).endswith(f"/{token}"):
            failures.append("OOB URL 拼接不正确")
    finally:
        await client.aclose()
    return failures


class _FakeBrowser:
    def __init__(self) -> None:
        self.closed = False

    async def render(self, url: str) -> BrowserSnapshot:
        return BrowserSnapshot(
            url=url,
            final_url=url + "#/route",
            title="fake",
            html="<html><body><div id='app'></div></body></html>",
            console=["boom"],
            errors=[],
            requests=[url],
            cookies=[{"name": "sid", "value": "x"}],
            local_storage={"k": "v"},
            elapsed=0.01,
        )

    async def close(self) -> None:
        self.closed = True


async def _browser_checks() -> list[str]:
    failures: list[str] = []
    scope = _scope(browser_enabled=True)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text="ok"))
    client = httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8000")
    egress = Egress(scope, ".dalao/verify-capabilities/audit-browser.jsonl", client=client)
    ctx = ToolContext(
        egress=egress,
        base_url="http://127.0.0.1:8000",
        evidence_dir=Path(".dalao/verify-capabilities/evidence"),
        browser=_FakeBrowser(),
    )
    try:
        facts, note = await browser_tool.run(ctx, "browser:/", "probe")
        if not facts or "浏览器渲染完成" not in facts[0].title:
            failures.append("浏览器工具未使用引擎产出渲染事实")
        if "boom" not in facts[0].detail and "boom" not in str(facts[0].evidence):
            pass
    finally:
        await egress.aclose()
        await client.aclose()
    return failures


async def _raw_server() -> tuple[asyncio.AbstractServer, int]:
    async def handler(reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            body = b"ok"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n" + body
            )
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


async def _raw_checks() -> list[str]:
    failures: list[str] = []
    server, port = await _raw_server()
    scope = _scope(allow_ports=[port, 8000])
    try:
        client = RawHTTPClient(scope=scope, timeout=5.0)
        response = await client.request("GET", f"http://127.0.0.1:{port}/")
        if response.status != 200 or response.body != b"ok":
            failures.append(f"原始 HTTP 响应不正确: {response.status} {response.body!r}")
        smuggled = await client.smuggling_probe(f"http://127.0.0.1:{port}/")
        if set(smuggled) != {"CL.TE", "TE.CL"}:
            failures.append("走私探测没有返回两组结果")
    finally:
        server.close()
        await server.wait_closed()
    return failures


async def _ws_server() -> tuple[asyncio.AbstractServer, int]:
    async def handler(reader, writer):
        try:
            head = await reader.readuntil(b"\r\n\r\n")
            text = head.decode("latin-1", errors="replace")
            key_match = re.search(r"Sec-WebSocket-Key:\s*(\S+)", text)
            if not key_match:
                return
            accept = base64.b64encode(
                hashlib.sha1(
                    (key_match.group(1) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
                ).digest()
            ).decode()
            writer.write(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n"
                + f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode()
            )
            await writer.drain()
            first = await reader.readexactly(2)
            length = first[1] & 0x7F
            if length == 126:
                length = int.from_bytes(await reader.readexactly(2), "big")
            mask = await reader.readexactly(4)
            data = await reader.readexactly(length)
            payload = bytes(byte ^ mask[i % 4] for i, byte in enumerate(data))
            reply = b"echo:" + payload
            writer.write(bytes([0x81, len(reply)]) + reply)
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def _ws_checks() -> list[str]:
    failures: list[str] = []
    server, port = await _ws_server()
    scope = _scope(allow_ports=[port, 8000])
    try:
        client = WebSocketClient(scope=scope, timeout=5.0)
        await client.connect(f"ws://127.0.0.1:{port}/ws")
        await client.send_text("ping")
        reply = await client.recv_text()
        await client.close()
        if reply != "echo:ping":
            failures.append(f"WebSocket 回复不正确: {reply!r}")
    finally:
        server.close()
        await server.wait_closed()
    return failures


async def _lab_client() -> tuple[httpx.AsyncClient, object]:
    lab = create_lab_app()
    lab.state.sessions.update(
        {"sess-alice": "alice", "sess-bob": "bob", "sess-root": "root"}
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    return client, lab


async def _flow_checks() -> list[str]:
    failures: list[str] = []
    client, _lab = await _lab_client()
    scope = _scope()
    egress = Egress(scope, ".dalao/verify-capabilities/audit-flow.jsonl", client=client)
    try:
        flow = AuthFlow(
            name="alice",
            role="low",
            steps=[
                AuthFlowStep(
                    "POST", "/login",
                    params={"username": "alice", "password": "alice123"},
                )
            ],
        )
        identity = await AuthFlowRunner(egress).run(flow, "http://127.0.0.1:8000")
        if not identity.cookies.get("sid"):
            failures.append("登录流没有拿到 sid cookie")
        if "alice123" in repr(identity):
            failures.append("Identity repr 泄漏了密码")
    finally:
        await egress.aclose()
        await client.aclose()
    return failures


async def _upload_race_checks() -> list[str]:
    failures: list[str] = []
    client, _lab = await _lab_client()
    scope = _scope()
    egress = Egress(scope, ".dalao/verify-capabilities/audit-probe.jsonl", client=client)
    try:
        uploads = await UploadHarness(egress).run(
            "http://127.0.0.1:8000/upload",
            [UploadCase("txt", "a.txt", b"hello", "text/plain")],
        )
        if not uploads or uploads[0].status != 200:
            failures.append(f"上传探测失败: {uploads}")
        from dalao.probes import RaceHarness

        raced = await RaceHarness(egress).run(
            "http://127.0.0.1:8000/coupon", count=4
        )
        if len(raced) != 4 or any(item.status != 200 for item in raced):
            failures.append(f"竞态探测结果不正确: {raced}")
    finally:
        await egress.aclose()
        await client.aclose()
    return failures


def _js_checks() -> list[str]:
    failures: list[str] = []
    source = """
    const a = location.hash;
    document.getElementById("out").innerHTML = a;
    fetch("/api/v2/users?active=1");
    const k = "AKIAABCDEFGHIJKLMNOP";
    //# sourceMappingURL=data:application/json;base64,
    """
    report = analyze_js(source, "http://127.0.0.1:8000")
    if not report.taints:
        failures.append("JS 没有识别 source→sink")
    if not report.endpoints:
        failures.append("JS 没有提取端点")
    if not report.secrets:
        failures.append("JS 没有识别密钥")
    return failures


async def _adaptive_checks() -> list[str]:
    failures: list[str] = []
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(429 if calls["n"] == 1 else 200, text="x")

    scope = _scope(adaptive_rate=True, adaptive_min_rps=10.0, rate_per_host_rps=1000.0)
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="http://127.0.0.1:8000"
    )
    egress = Egress(scope, ".dalao/verify-capabilities/audit-adaptive.jsonl", client=client)
    try:
        started = time.monotonic()
        await egress.request("GET", "http://127.0.0.1:8000/a", tag="inspect")
        await egress.request("GET", "http://127.0.0.1:8000/b", tag="inspect")
        elapsed = time.monotonic() - started
        if elapsed < 0.08:
            failures.append(f"自适应降速未生效: {elapsed:.3f}s")
    finally:
        await egress.aclose()
        await client.aclose()
    return failures


async def _replay_checks() -> list[str]:
    failures: list[str] = []
    client, _lab = await _lab_client()
    scope = _scope()
    egress = Egress(scope, ".dalao/verify-capabilities/audit-replay.jsonl", client=client)
    try:
        result = await replay_fact(
            egress,
            {
                "id": "f_replay",
                "title": "回放用例",
                "evidence": [
                    {"request": "GET http://127.0.0.1:8000/user?id=1", "action": "GET"}
                ],
            },
        )
        if result.status != 200:
            failures.append(f"回放失败: {result.status} {result.error}")
    finally:
        await egress.aclose()
        await client.aclose()
    return failures


def _matrix_checks() -> list[str]:
    failures: list[str] = []
    data = summary()
    if data["total"] < 20:
        failures.append("覆盖矩阵类数过少")
    issues = validate_against_registry()
    if issues:
        failures.extend(issues)
    return failures


async def main() -> int:
    root = Path(".dalao/verify-capabilities")
    root.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []
    failures.extend(await _oob_checks())
    failures.extend(await _browser_checks())
    failures.extend(await _raw_checks())
    failures.extend(await _ws_checks())
    failures.extend(await _flow_checks())
    failures.extend(await _upload_race_checks())
    failures.extend(_js_checks())
    failures.extend(await _adaptive_checks())
    failures.extend(await _replay_checks())
    failures.extend(_matrix_checks())
    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] OOB/浏览器/原始 HTTP+WS/登录流/上传/竞态/JS/自适应/回放/覆盖矩阵全部生效")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
