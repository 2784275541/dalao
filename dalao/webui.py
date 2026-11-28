"""可视化前端的后端：启动一次 run_scan，并以轮询 API 暴露状态。

只做三件事：

    1. POST /api/run 启动一次扫描（单实例，防并发）
    2. GET  /api/state 返回实时状态：挡位、请求预算、token、Agent、黑板、结果
    3. GET  / 返回静态页面

不做鉴权：默认只建议监听 127.0.0.1；表单里的 scope 仍然决定能不能打。
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .egress import Scope
from .llm import usage_tracker
from .orchestrator import run_scan
from .store import BlackboardStore

WEB_DIR = Path(__file__).parent / "web"


class RunRequest(BaseModel):
    target: str = "http://127.0.0.1:8000"
    scope_path: str = Field(default="config/scope.json")
    # Web 内编辑的完整 Scope；有它时写生成文件，不再依赖手改 config/scope.json
    scope_config: dict | None = None
    identity_config: dict | None = None
    gear: str = "standard"
    workers: int = 1
    rounds: int = 60
    planner: str = "heuristic"
    identities_path: str = ""
    database: str = ".dalao/web/board.db"
    audit_log: str = ".dalao/web/audit.jsonl"
    evidence_dir: str = ".dalao/web/evidence"
    out_dir: str = ".dalao/web"


def _fact_dict(fact) -> dict:
    data = fact.model_dump(mode="json")
    evidence = data.get("evidence") or []
    target = ""
    if evidence:
        target = str(evidence[0].get("target") or "")
    return {
        "id": data.get("id"),
        "category": data.get("category"),
        "status": data.get("status"),
        "severity": data.get("severity"),
        "title": data.get("title"),
        "detail": data.get("detail"),
        "target": target,
        "author": data.get("author"),
        "created_at": data.get("created_at"),
        "evidence_count": len(evidence),
    }


def _intent_dict(intent) -> dict:
    action = intent.action
    return {
        "id": intent.id,
        "status": intent.status.value if hasattr(intent.status, "value") else str(intent.status),
        "verb": action.verb,
        "target": action.target,
        "dimension": intent.dimension,
        "owner": intent.owner,
        "lease_until": intent.lease_until,
        "created_by": intent.created_by,
    }


class RunManager:
    def __init__(self) -> None:
        self.task: asyncio.Task | None = None
        self.request: RunRequest | None = None
        self.phase = "idle"
        self.progress: dict[str, Any] = {}
        self.started_at = 0.0
        self.finished_at = 0.0
        self.error = ""
        self.report: dict | None = None
        self._lock = asyncio.Lock()

    @property
    def running(self) -> bool:
        return self.task is not None and not self.task.done()

    def _on_progress(self, payload: dict) -> None:
        self.phase = str(payload.get("phase") or "working")
        self.progress.update(payload)

    async def start(self, request: RunRequest) -> dict:
        async with self._lock:
            if self.running:
                raise HTTPException(status_code=409, detail="已有扫描在运行")
            out_dir = Path(request.out_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            Path(request.database).parent.mkdir(parents=True, exist_ok=True)

            effective = request
            try:
                if request.scope_config:
                    scope_obj = Scope.model_validate(request.scope_config)
                    allowed, reason = scope_obj.check("GET", request.target)
                    if not allowed:
                        raise HTTPException(
                            status_code=400,
                            detail=f"目标不在 Scope 授权范围内：{reason}",
                        )
                    scope_file = out_dir / "scope.generated.json"
                    scope_file.write_text(
                        json.dumps(request.scope_config, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8",
                    )
                    effective = effective.model_copy(
                        update={"scope_path": str(scope_file)}
                    )
                if request.identity_config:
                    identity_file = out_dir / "identities.generated.json"
                    identity_file.write_text(
                        json.dumps(request.identity_config, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8",
                    )
                    try:
                        identity_file.chmod(0o600)
                    except OSError:
                        pass
                    effective = effective.model_copy(
                        update={"identities_path": str(identity_file)}
                    )
            except HTTPException:
                raise
            except Exception as exc:  # noqa: BLE001
                raise HTTPException(
                    status_code=400,
                    detail=f"Scope/身份配置不合法：{exc}",
                ) from exc

            self.request = effective
            self.phase = "starting"
            self.progress = {
                "phase": "starting",
                "max_requests": 0,
                "requests": 0,
                "gear": {"gear": request.gear, "workers": request.workers},
            }
            self.started_at = time.time()
            self.finished_at = 0.0
            self.error = ""
            self.report = None
            usage_tracker.reset()
            self.task = asyncio.create_task(self._run(effective))
            return {"ok": True, "state": self.snapshot()}

    async def _run(self, request: RunRequest) -> None:
        try:
            report = await run_scan(
                scope_path=request.scope_path,
                target=request.target,
                database=request.database,
                audit_log=request.audit_log,
                evidence_dir=request.evidence_dir,
                out_dir=request.out_dir,
                rounds=max(1, int(request.rounds)),
                owner="web-worker-1",
                verbose=False,
                identities_path=request.identities_path,
                planner=request.planner,
                workers=max(1, min(8, int(request.workers))),
                gear=request.gear,
                interactive=False,
                on_progress=self._on_progress,
            )
            self.report = report
            self.phase = "done"
            self.progress.update(
                {
                    "phase": "done",
                    "requests": (report.get("traffic") or {}).get("requests_sent", 0),
                    "vulnerabilities": len(report.get("vulnerabilities") or []),
                    "phenomena": len(report.get("phenomena") or []),
                }
            )
        except asyncio.CancelledError:
            self.phase = "stopped"
            self.progress["phase"] = "stopped"
            raise
        except Exception as exc:  # noqa: BLE001 - 前端要看到错误而不是 500
            self.phase = "error"
            self.error = f"{type(exc).__name__}: {exc}"
            self.progress["phase"] = "error"
        finally:
            self.finished_at = time.time()

    async def stop(self) -> dict:
        if self.running and self.task is not None:
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass
        return {"ok": True, "state": self.snapshot()}

    def _read_board(self) -> tuple[list[dict], list[dict], dict]:
        if self.request is None:
            return [], [], {}
        db = Path(self.request.database)
        if not db.exists():
            return [], [], {}
        store = BlackboardStore(db)
        try:
            facts = [_fact_dict(item) for item in store.list_facts(limit=200)]
            intents = [_intent_dict(item) for item in store.list_intents(limit=200)]
            summary = store.summary()
        finally:
            store.close()
        return facts, intents, summary

    def snapshot(self) -> dict:
        facts, intents, summary = self._read_board()
        now = time.time()
        workers = []
        for intent in intents:
            if intent["status"] == "claimed" and intent["owner"]:
                if intent["lease_until"] and intent["lease_until"] < now:
                    continue
                workers.append(intent)
        phase = self.phase
        agents = [
            {
                "name": "Reason",
                "role": "收敛规划",
                "state": "working" if phase == "reason" else "idle",
                "detail": "正在根据黑板收敛下一批方向" if phase == "reason" else "",
            },
            {
                "name": "Metacog",
                "role": "发散规划",
                "state": "working" if phase == "metacog" else "idle",
                "detail": "正在找结构性盲区" if phase == "metacog" else "",
            },
            {
                "name": "Analyst",
                "role": "观察-反思",
                "state": "working" if phase == "analyst" else "idle",
                "detail": "正在综合事实与负样本" if phase == "analyst" else "",
            },
        ]
        if phase in ("working", "workers"):
            for agent in agents:
                agent["state"] = "waiting"
                agent["detail"] = "Worker 正在执行，规划器等待结果"
        if phase in ("done", "stopped", "error"):
            for agent in agents:
                agent["state"] = phase
                agent["detail"] = self.error if phase == "error" else ""

        vulnerabilities = [item for item in facts if item["status"] == "vulnerability"]
        phenomena = [item for item in facts if item["status"] == "phenomenon"]
        if self.report:
            vulnerabilities = self.report.get("vulnerabilities") or vulnerabilities
            phenomena = self.report.get("phenomena") or phenomena
        by_category: dict[str, int] = {}
        for item in facts:
            by_category[item["category"]] = by_category.get(item["category"], 0) + 1

        request_data = self.request.model_dump() if self.request else None
        if request_data and request_data.get("identity_config"):
            request_data["identity_config"] = "***"
        return {
            "running": self.running,
            "phase": phase,
            "error": self.error,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "elapsed": round((self.finished_at or now) - self.started_at, 1)
            if self.started_at
            else 0,
            "request": request_data,
            "progress": self.progress,
            "tokens": usage_tracker.snapshot(),
            "agents": agents,
            "workers": workers[:16],
            "facts": facts[-200:],
            "intents": intents[-200:],
            "vulnerabilities": vulnerabilities,
            "phenomena": phenomena[-200:],
            "stats": summary,
            "by_category": by_category,
            "report_path": (self.report or {}).get("paths", {}).get("json", ""),
        }


MANAGER = RunManager()


def create_web_app() -> FastAPI:
    app = FastAPI(title="大佬 UI", docs_url="/api/docs", redoc_url=None)
    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")

    @app.get("/api/scope")
    async def read_scope(path: str = "config/scope.json") -> dict:
        file = Path(path)
        if not file.exists():
            raise HTTPException(status_code=404, detail=f"Scope 文件不存在: {file}")
        try:
            payload = json.loads(file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Scope 不是合法 JSON: {exc}") from exc
        return {"path": str(file), "scope": payload}

    @app.get("/api/state")
    async def state() -> dict:
        return MANAGER.snapshot()

    @app.post("/api/run")
    async def start(request: RunRequest) -> dict:
        return await MANAGER.start(request)

    @app.post("/api/stop")
    async def stop() -> dict:
        return await MANAGER.stop()

    @app.get("/api/report")
    async def report() -> dict:
        if MANAGER.report is None:
            raise HTTPException(status_code=404, detail="还没有完成的报告")
        return MANAGER.report

    @app.get("/api/report/markdown")
    async def report_markdown() -> dict:
        if MANAGER.report is None:
            raise HTTPException(status_code=404, detail="还没有完成的报告")
        path = Path((MANAGER.report.get("paths") or {}).get("markdown", ""))
        if not path.exists():
            raise HTTPException(status_code=404, detail="Markdown 报告不存在")
        return {"markdown": path.read_text(encoding="utf-8")}

    return app
