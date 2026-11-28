"""Worker 访问黑板的唯一通道。

Worker 里没有 sqlite，没有 store 的 import —— 想写黑板只能走 HTTP。
这条约束在测试里也验证了（tests/test_layering.py）。
"""

from __future__ import annotations

import httpx


class BlackboardError(RuntimeError):
    pass


class BlackboardClient:
    def __init__(
        self,
        base_url: str = "http://scheduler",
        *,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self._client = client or httpx.AsyncClient(base_url=base_url, timeout=15.0)
        self._owns_client = client is None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    # ---- 基础 ----------------------------------------------------------
    async def _json(self, method: str, path: str, **kwargs) -> dict | list:
        response = await self._client.request(method, path, **kwargs)
        if response.status_code >= 400:
            raise BlackboardError(
                f"{method} {path} -> {response.status_code}: {response.text[:200]}"
            )
        return response.json()

    async def health(self) -> dict:
        return await self._json("GET", "/api/health")

    # ---- Fact ----------------------------------------------------------
    async def submit_fact(self, payload: dict) -> dict:
        return await self._json("POST", "/api/facts", json=payload)

    async def list_facts(
        self,
        status: str | None = None,
        category: str | None = None,
        limit: int = 200,
    ) -> list[dict]:
        params: dict[str, object] = {"limit": limit}
        if status:
            params["status"] = status
        if category:
            params["category"] = category
        return await self._json("GET", "/api/facts", params=params)

    # ---- Intent --------------------------------------------------------
    async def propose_intent(self, payload: dict) -> dict:
        return await self._json("POST", "/api/intents", json=payload)

    async def list_intents(
        self, status: str | None = None, limit: int = 200
    ) -> list[dict]:
        params: dict[str, object] = {"limit": limit}
        if status:
            params["status"] = status
        return await self._json("GET", "/api/intents", params=params)

    async def claim(
        self, intent_id: str, owner: str, lease_seconds: int = 90
    ) -> dict | None:
        response = await self._client.post(
            f"/api/intents/{intent_id}/claim",
            json={"owner": owner, "lease_seconds": lease_seconds},
        )
        if response.status_code == 409:
            return None
        if response.status_code >= 400:
            raise BlackboardError(
                f"claim {intent_id} -> {response.status_code}: {response.text[:200]}"
            )
        return response.json()

    async def heartbeat(
        self, intent_id: str, owner: str, lease_seconds: int = 90
    ) -> bool:
        response = await self._client.post(
            f"/api/intents/{intent_id}/heartbeat",
            json={"owner": owner, "lease_seconds": lease_seconds},
        )
        return response.status_code == 200

    async def complete(
        self,
        intent_id: str,
        status: str = "done",
        note: str = "",
        fact_ids: list[str] | None = None,
    ) -> dict:
        return await self._json(
            "POST",
            f"/api/intents/{intent_id}/complete",
            json={"status": status, "note": note, "fact_ids": fact_ids or []},
        )

    # ---- 状态 ----------------------------------------------------------
    async def coverage(self) -> dict:
        return await self._json("GET", "/api/state/coverage")

    async def summary(self) -> dict:
        return await self._json("GET", "/api/state/summary")

    async def sweep(self) -> dict:
        return await self._json("POST", "/api/leases/sweep")

    async def hints(self, unconsumed: bool = True) -> list[dict]:
        return await self._json(
            "GET", "/api/hints", params={"unconsumed": str(unconsumed).lower()}
        )

    async def add_hint(self, kind: str, text: str, target: str = "") -> dict:
        return await self._json(
            "POST",
            "/api/hints",
            json={"kind": kind, "text": text, "target": target},
        )

    async def consume_hint(self, hint_id: str, actor: str) -> dict:
        return await self._json(
            "POST", f"/api/hints/{hint_id}/consume", params={"actor": actor}
        )
