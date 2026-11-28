"""OOB（带外）回连服务：给盲 SSRF / XXE / 命令注入 / 盲 SQLi 一个落点。

本模块只负责「发 token + 收 hit + 查询」，不发攻击请求。

两种用法：

    1. 独立进程：python -m dalao oob --host 0.0.0.0 --port 9999
       然后把 scope.oob_base_url 设成 http://<可达地址>:9999
    2. 测试/嵌入：OOBService().app() 挂到任意 ASGI 服务上

HTTP 回连是最小可用形态；DNS 回连需要独立 DNS 服务器，本模块不伪装支持。
"""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass, field

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse


@dataclass(slots=True)
class OOBHit:
    token: str
    method: str
    path: str
    remote: str
    headers: dict[str, str] = field(default_factory=dict)
    query: str = ""
    body: str = ""
    at: float = field(default_factory=time.time)

    def as_dict(self, *, include_body: bool = False) -> dict:
        data = {
            "token": self.token,
            "method": self.method,
            "path": self.path,
            "remote": self.remote,
            "query": self.query,
            "at": self.at,
        }
        if include_body:
            data["body"] = self.body[:500]
        return data


class OOBService:
    """进程内 token → hits 存储。"""

    def __init__(self, base_url: str = "", ttl: int = 300) -> None:
        self.base_url = base_url.rstrip("/")
        self.ttl = max(10, int(ttl))
        self._hits: dict[str, list[OOBHit]] = {}
        self._issued: dict[str, float] = {}

    # ---- token ---------------------------------------------------------
    def issue(self, label: str = "") -> str:
        token = secrets.token_urlsafe(18).replace("-", "").replace("_", "")
        if label:
            token = f"{token}-{label[:20]}"
        self._issued[token] = time.time()
        self._hits.setdefault(token, [])
        return token

    def url(self, token: str, path: str = "") -> str:
        base = self.base_url or "http://127.0.0.1:9999"
        suffix = path if path.startswith("/") else f"/{path}" if path else ""
        return f"{base}/oob/{token}{suffix}"

    def expires(self, token: str) -> bool:
        issued = self._issued.get(token)
        return issued is None or time.time() - issued > self.ttl

    # ---- 记录 ----------------------------------------------------------
    def record(self, token: str, request: Request, body: str = "") -> None:
        remote = request.client.host if request.client else ""
        hit = OOBHit(
            token=token,
            method=request.method,
            path=request.url.path,
            remote=remote,
            headers={k.lower(): v for k, v in request.headers.items()},
            query=request.url.query,
            body=body[:2000],
        )
        self._hits.setdefault(token, []).append(hit)

    def poll(self, token: str, *, clear: bool = False) -> list[OOBHit]:
        hits = list(self._hits.get(token) or [])
        if clear:
            self._hits[token] = []
        return hits

    def wait(self, token: str, timeout: float = 3.0, interval: float = 0.2) -> list[OOBHit]:
        """同步等待，供脚本/工具使用；调用方不要放在事件循环里阻塞太久。"""
        deadline = time.time() + max(0.0, timeout)
        while time.time() < deadline:
            hits = self.poll(token)
            if hits:
                return hits
            time.sleep(interval)
        return self.poll(token)

    async def await_hit(
        self, token: str, timeout: float = 3.0, interval: float = 0.2
    ) -> list[OOBHit]:
        deadline = time.time() + max(0.0, timeout)
        while time.time() < deadline:
            hits = self.poll(token)
            if hits:
                return hits
            await asyncio.sleep(interval)
        return self.poll(token)

    # ---- ASGI ----------------------------------------------------------
    def app(self) -> FastAPI:
        app = FastAPI(title="大佬 OOB", docs_url=None, redoc_url=None)

        @app.api_route("/oob/{token}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
        async def hit(token: str, request: Request) -> PlainTextResponse:
            body = ""
            if request.method in ("POST", "PUT", "PATCH"):
                raw = await request.body()
                body = raw.decode("utf-8", errors="replace")
            self.record(token, request, body)
            return PlainTextResponse("ok")

        @app.get("/health")
        async def health() -> dict:
            return {
                "ok": True,
                "tokens": len(self._issued),
                "hits": sum(len(v) for v in self._hits.values()),
            }

        return app

    def summary(self) -> dict:
        return {
            "tokens": len(self._issued),
            "hits": sum(len(v) for v in self._hits.values()),
            "base_url": self.base_url,
            "ttl": self.ttl,
        }


def from_scope(scope) -> OOBService | None:
    if not getattr(scope, "oob_enabled", False):
        return None
    return OOBService(
        base_url=str(getattr(scope, "oob_base_url", "") or ""),
        ttl=int(getattr(scope, "oob_ttl", 300)),
    )
