"""原始 HTTP / 请求走私 / WebSocket 工具。"""

from __future__ import annotations

from ..models import FactCategory, FactStatus, Severity
from ..rawhttp import RawHTTPClient, WebSocketClient
from ..registry import ToolSpec
from ..worker.tools import _fact


async def run(ctx, target: str, verb: str):
    raw_target = target.strip()
    if raw_target.startswith("raw:"):
        path = raw_target[4:].strip() or "/"
        url = ctx.url(path)
        client = RawHTTPClient(egress=ctx.egress, worker=ctx.worker_id, timeout=8.0)
        response = await client.request("GET", url, tag="raw")
        return (
            [
                _fact(
                    ctx,
                    FactCategory.ENTRY,
                    f"原始 HTTP 响应: {path}",
                    f"用原始 TCP 发送 GET {path}，收到 {response.status} {response.reason}，"
                    f"响应体 {len(response.body)} 字节。",
                    action=f"原始 HTTP GET {url}",
                    target=url,
                    observed=f"HTTP {response.status}，长度 {len(response.body)}",
                    extra_evidence=[
                        {
                            "action": "原始请求/响应",
                            "target": url,
                            "observed": f"status={response.status}; "
                            f"headers={list(response.headers)[:10]}",
                        }
                    ],
                )
            ],
            f"raw HTTP {response.status}",
        )

    if raw_target.startswith("smuggle:"):
        path = raw_target[8:].strip() or "/"
        url = ctx.url(path)
        client = RawHTTPClient(egress=ctx.egress, worker=ctx.worker_id, timeout=8.0)
        results = await client.smuggling_probe(url)
        facts = []
        for name, response in results.items():
            facts.append(
                _fact(
                    ctx,
                    FactCategory.ENTRY,
                    f"请求走私探测 {name}: {path}",
                    f"发送 {name} 探测后收到 {response.status}，响应体 "
                    f"{len(response.body)} 字节；这只是现象，需结合前后端解析差异确认。",
                    action=f"发送 {name} 走私探测到 {url}",
                    target=url,
                    observed=f"{name} -> HTTP {response.status}，长度 {len(response.body)}",
                )
            )
        return facts, f"走私探测 {len(results)} 组"

    if raw_target.startswith("ws:"):
        path = raw_target[3:].strip() or "/"
        url = ctx.url(path)
        ws_url = url.replace("http://", "ws://", 1).replace("https://", "wss://", 1)
        client = WebSocketClient(egress=ctx.egress, worker=ctx.worker_id, timeout=8.0)
        await client.connect(ws_url)
        try:
            await client.send_text("ping")
            reply = await client.recv_text()
        finally:
            await client.close()
        return (
            [
                _fact(
                    ctx,
                    FactCategory.AUTHZ,
                    f"WebSocket 握手完成: {path}",
                    f"完成 WebSocket 升级并发送一帧文本，收到 {len(reply)} 字符回复。"
                    f"鉴权与消息注入需要后续按业务语义验证。",
                    action=f"连接 WebSocket {ws_url} 并发送 ping",
                    target=url,
                    observed=f"升级 101，回复长度 {len(reply)}",
                )
            ],
            "WebSocket 握手完成",
        )

    return [], "未知 raw target"


TOOL = ToolSpec(
    name="raw",
    run=run,
    prefixes=("raw:", "smuggle:", "ws:"),
    tier="intrusive",
    description="原始 HTTP / 请求走私探测 / WebSocket 握手",
)
