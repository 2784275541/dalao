"""原始 HTTP/1.1 与 WebSocket 客户端。

用途：httpx 表达不了的协议级测试（请求走私、畸形 header、WebSocket 鉴权）。
边界不变：发送前必须经过 Egress.authorize_raw()，发送后 note_raw() 补审计。
HTTP/2 需要可选 `h2` 包；未安装时明确报 UnsupportedProtocol，不假装支持。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .egress import Egress, OutOfScope


class RawHTTPError(RuntimeError):
    pass


class UnsupportedProtocol(RawHTTPError):
    pass


@dataclass(slots=True)
class RawResponse:
    status: int
    reason: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    raw: bytes = b""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")

    def as_dict(self) -> dict:
        return {
            "status": self.status,
            "reason": self.reason,
            "headers": dict(self.headers),
            "length": len(self.body),
            "body": self.text[:500],
        }


def build_request(
    method: str,
    path: str,
    host: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
) -> bytes:
    lines = [f"{method} {path or '/'} HTTP/1.1", f"Host: {host}"]
    merged = {"Connection": "close", "User-Agent": "dalao-raw/1.0"}
    merged.update(headers or {})
    if body and not any(k.lower() == "content-length" for k in merged):
        merged["Content-Length"] = str(len(body))
    for key, value in merged.items():
        lines.append(f"{key}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


async def read_response(reader: asyncio.StreamReader, limit: int = 2_000_000) -> RawResponse:
    head = await reader.readuntil(b"\r\n\r\n")
    text = head.decode("latin-1", errors="replace")
    lines = text.split("\r\n")
    status_line = lines[0] if lines else ""
    parts = status_line.split(" ", 2)
    try:
        status = int(parts[1])
    except (IndexError, ValueError):
        raise RawHTTPError(f"无法解析状态行: {status_line!r}")
    reason = parts[2] if len(parts) > 2 else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()

    if headers.get("transfer-encoding", "").lower() == "chunked":
        chunks: list[bytes] = []
        while True:
            size_line = await reader.readline()
            size_text = size_line.strip().split(b";", 1)[0]
            try:
                size = int(size_text, 16)
            except ValueError:
                break
            if size == 0:
                await reader.readline()
                break
            chunks.append(await reader.readexactly(size))
            await reader.readline()
        body = b"".join(chunks)
    elif "content-length" in headers:
        try:
            length = int(headers["content-length"])
        except ValueError:
            length = 0
        body = await reader.readexactly(min(length, limit)) if length else b""
    else:
        body = await reader.read(limit)
    return RawResponse(status=status, reason=reason, headers=headers, body=body, raw=head + body)


class RawHTTPClient:
    def __init__(
        self,
        *,
        egress: Egress | None = None,
        scope=None,
        timeout: float = 10.0,
        worker: str = "",
    ) -> None:
        self.egress = egress
        self.scope = scope or (egress.scope if egress is not None else None)
        self.timeout = timeout
        self.worker = worker

    async def _open(self, url: str, headers: dict[str, str] | None):
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https"):
            raise UnsupportedProtocol(f"只支持 http/https: {url}")
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        context = ssl.create_default_context() if parsed.scheme == "https" else None
        return await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=context, server_hostname=host if context else None),
            timeout=self.timeout,
        )

    async def _send_bytes(
        self,
        url: str,
        payload: bytes,
        *,
        method: str = "RAW",
        tag: str = "raw",
    ) -> RawResponse:
        if self.egress is not None:
            await self.egress.authorize_raw(
                "GET" if method == "RAW" else method, url, tag=tag, worker=self.worker
            )
        elif self.scope is not None:
            allowed, reason = self.scope.check("GET", url)
            if not allowed:
                raise OutOfScope(reason)
        started = time.monotonic()
        writer = None
        try:
            reader, writer = await self._open(url, None)
            writer.write(payload)
            await writer.drain()
            response = await asyncio.wait_for(read_response(reader), timeout=self.timeout)
        except Exception as exc:
            if self.egress is not None:
                self.egress.note_raw(
                    worker=self.worker, tag=tag, method=method, url=url,
                    status=0, note=f"{type(exc).__name__}: {exc}",
                    elapsed=time.monotonic() - started,
                )
            raise
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:  # noqa: BLE001
                    pass
        if self.egress is not None:
            self.egress.note_raw(
                worker=self.worker, tag=tag, method=method, url=url,
                status=response.status, note="raw", elapsed=time.monotonic() - started,
            )
        return response

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        tag: str = "raw",
    ) -> RawResponse:
        parsed = urlsplit(url)
        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"
        host = parsed.netloc
        payload = build_request(method, path, host, headers=headers, body=body)
        return await self._send_bytes(url, payload, method=method, tag=tag)

    async def smuggling_probe(self, url: str, *, path: str | None = None) -> dict[str, RawResponse]:
        """CL.TE / TE.CL 两组探测；返回原始响应，不做结论。"""
        parsed = urlsplit(url)
        host = parsed.netloc
        target = path or (parsed.path or "/")
        cl_te = (
            f"POST {target} HTTP/1.1\r\nHost: {host}\r\n"
            "Content-Length: 6\r\nTransfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n0\r\n\r\nG"
        ).encode("latin-1")
        te_cl = (
            f"POST {target} HTTP/1.1\r\nHost: {host}\r\n"
            "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n"
            "Connection: close\r\n\r\n5c\r\nGPOST / HTTP/1.1\r\n\r\n0\r\n\r\n"
        ).encode("latin-1")
        results: dict[str, RawResponse] = {}
        for name, payload in (("CL.TE", cl_te), ("TE.CL", te_cl)):
            results[name] = await self._send_bytes(url, payload, method="POST", tag="smuggle")
        return results


class WebSocketClient:
    """最小 WebSocket 客户端：握手 + 单帧文本收发。"""

    def __init__(self, *, egress: Egress | None = None, scope=None, timeout: float = 10.0, worker: str = "") -> None:
        self.egress = egress
        self.scope = scope or (egress.scope if egress is not None else None)
        self.timeout = timeout
        self.worker = worker
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None

    async def connect(self, url: str, headers: dict[str, str] | None = None) -> "WebSocketClient":
        parsed = urlsplit(url)
        scheme = "https" if parsed.scheme in ("wss", "https") else "http"
        scope_url = f"{scheme}://{parsed.netloc}{parsed.path or '/'}"
        if self.egress is not None:
            await self.egress.authorize_raw("GET", scope_url, tag="ws", worker=self.worker)
        elif self.scope is not None:
            allowed, reason = self.scope.check("GET", scope_url)
            if not allowed:
                raise OutOfScope(reason)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host = parsed.netloc
        host_header = host
        path = parsed.path or "/"
        if parsed.query:
            path += f"?{parsed.query}"
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {host_header}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
        ]
        for name, value in (headers or {}).items():
            lines.append(f"{name}: {value}")
        payload = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        context = ssl.create_default_context() if scheme == "https" else None
        self.reader, self.writer = await asyncio.wait_for(
            asyncio.open_connection(
                parsed.hostname or "",
                parsed.port or (443 if scheme == "https" else 80),
                ssl=context,
                server_hostname=parsed.hostname if context else None,
            ),
            timeout=self.timeout,
        )
        self.writer.write(payload)
        await self.writer.drain()
        head = await asyncio.wait_for(self.reader.readuntil(b"\r\n\r\n"), timeout=self.timeout)
        status_line = head.decode("latin-1", errors="replace").split("\r\n", 1)[0]
        if " 101 " not in f" {status_line} ":
            await self.close()
            raise RawHTTPError(f"WebSocket 握手失败: {status_line}")
        accept = base64.b64encode(
            hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        ).decode()
        if accept.lower() not in head.decode("latin-1", errors="replace").lower():
            await self.close()
            raise RawHTTPError("WebSocket 握手缺少正确的 Sec-WebSocket-Accept")
        if self.egress is not None:
            self.egress.note_raw(worker=self.worker, tag="ws", method="GET", url=scope_url, status=101, note="ws-upgrade")
        return self

    async def send_text(self, text: str) -> None:
        if self.writer is None:
            raise RawHTTPError("WebSocket 未连接")
        data = text.encode("utf-8")
        mask = os.urandom(4)
        header = bytearray([0x81])
        length = len(data)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header += length.to_bytes(2, "big")
        else:
            header.append(0x80 | 127)
            header += length.to_bytes(8, "big")
        header += mask
        masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(data))
        self.writer.write(bytes(header) + masked)
        await self.writer.drain()

    async def recv_text(self) -> str:
        if self.reader is None:
            raise RawHTTPError("WebSocket 未连接")
        first = await asyncio.wait_for(self.reader.readexactly(2), timeout=self.timeout)
        opcode = first[0] & 0x0F
        length = first[1] & 0x7F
        if length == 126:
            length = int.from_bytes(await self.reader.readexactly(2), "big")
        elif length == 127:
            length = int.from_bytes(await self.reader.readexactly(8), "big")
        data = await self.reader.readexactly(length)
        if opcode == 0x8:
            return ""
        if opcode == 0x9:
            return await self.recv_text()
        return data.decode("utf-8", errors="replace")

    async def close(self) -> None:
        if self.writer is not None:
            self.writer.close()
            try:
                await self.writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
        self.reader = None
        self.writer = None
