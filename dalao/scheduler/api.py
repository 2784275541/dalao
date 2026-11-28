"""scheduler：黑板 HTTP API。

文档里的四条不变约束，这里是主要落点：

    只有调度器能写黑板          -> 本模块是唯一持有 BlackboardStore 的地方
    Worker 之间不直接通信        -> Worker 只能看到 /api/* 的 HTTP 接口
    调度器不直接连数据库          -> 业务代码只调用 store 的方法，不写 SQL
    Metacog 与 Reason 共享租约锁 -> 统一走 claim / heartbeat / release

Guardian 也放在这一层跑：如果放到 Worker 里，改一行代码就能绕过质量门。
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from .. import __version__, guardian
from ..meta import sanitize_meta
from ..models import (
    Action,
    Evidence,
    Fact,
    FactCategory,
    FactStatus,
    Hint,
    Intent,
    IntentStatus,
    Severity,
)
from ..store import BlackboardStore
from ..surfaces import DIMENSIONS, DIMENSION_BY_KEY


# --------------------------------------------------------------------------
# 请求体
# --------------------------------------------------------------------------

class FactIn(BaseModel):
    category: FactCategory = FactCategory.ENTRY
    title: str = Field(min_length=1, max_length=200)
    detail: str = ""
    severity: Severity = Severity.INFO
    status: FactStatus = FactStatus.PHENOMENON
    evidence: list[Evidence] = Field(default_factory=list)
    verification: list[str] = Field(default_factory=list)
    meta: dict = Field(default_factory=dict)
    requires_host: bool = False
    author: str = ""
    chain_id: str = ""
    parent_intent: str = ""


class ReverifyIn(BaseModel):
    evidence: list[Evidence] = Field(default_factory=list)
    verification: list[str] = Field(default_factory=list)
    detail: str | None = None


class IntentIn(BaseModel):
    verb: str
    target: str
    evidence_sink: str = ""
    success_criteria: str = ""
    created_by: str = ""
    chain_id: str = ""
    parent_fact: str = ""
    dimension: str = ""
    from_facts: list[str] = Field(default_factory=list)


class ClaimIn(BaseModel):
    owner: str
    lease_seconds: int = 90


class HeartbeatIn(BaseModel):
    owner: str
    lease_seconds: int = 90


class CompleteIn(BaseModel):
    status: IntentStatus = IntentStatus.DONE
    note: str = ""
    fact_ids: list[str] = Field(default_factory=list)


class HintIn(BaseModel):
    kind: str = "steer"
    text: str = ""
    target: str = ""


# --------------------------------------------------------------------------
# 应用
# --------------------------------------------------------------------------

def _existing_facts(store: BlackboardStore, fact_ids: list[str]) -> list[str]:
    """只保留真实存在的事实 id。未知 id 静默丢弃，不因为一条边写错就拒绝整个方向。"""
    kept: list[str] = []
    for fact_id in fact_ids or []:
        if fact_id and store.get_fact(fact_id) is not None:
            kept.append(fact_id)
    return kept


def create_app(
    store: BlackboardStore,
    dimensions=DIMENSIONS,
) -> FastAPI:
    app = FastAPI(
        title="大佬 Blackboard",
        version=__version__,
        description="Fact / Intent / Hint 黑板；调度器是唯一写者。",
    )

    # ---- 元信息 --------------------------------------------------------
    @app.get("/api/health")
    async def health() -> dict:
        return {"ok": True, "version": __version__}

    @app.get("/api/schema")
    async def schema() -> dict:
        return {
            "dimensions": [
                {
                    "key": d.key,
                    "label": d.label,
                    "goal": d.goal,
                    "exit_criteria": d.exit_criteria,
                    "seeds": [a.model_dump() for a in d.seeds],
                }
                for d in dimensions
            ],
            "guardian_rules": guardian.rules_table(),
        }

    # ---- Fact ----------------------------------------------------------
    @app.post("/api/facts", response_model=Fact)
    async def submit_fact(body: FactIn) -> Fact:
        fact = Fact(**body.model_dump())
        # 写黑板前再收一次：即使提交方绕过了 _fact()，凭证也进不了 meta
        fact.meta = sanitize_meta(fact.meta)
        fact.dedupe_key = fact.dedupe_key or fact.computed_dedupe()

        # 质量门在服务端跑：Worker 改不了
        if fact.status is FactStatus.VULNERABILITY:
            fact = guardian.apply(fact)

        saved = await run_in_threadpool(store.add_fact, fact)
        await run_in_threadpool(
            store.log_event,
            "fact.submit",
            fact.author,
            {
                "id": saved.id,
                "status": saved.status.value,
                "layer": saved.guardian_layer,
                "reason": saved.guardian_reason,
            },
        )
        return saved

    @app.get("/api/facts", response_model=list[Fact])
    async def list_facts(
        status: FactStatus | None = Query(default=None),
        category: FactCategory | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=5000),
    ) -> list[Fact]:
        return await run_in_threadpool(store.list_facts, status, category, limit)

    @app.get("/api/facts/{fact_id}", response_model=Fact)
    async def get_fact(fact_id: str) -> Fact:
        fact = await run_in_threadpool(store.get_fact, fact_id)
        if fact is None:
            raise HTTPException(status_code=404, detail="fact 不存在")
        return fact

    @app.post("/api/facts/{fact_id}/reverify", response_model=Fact)
    async def reverify(fact_id: str, body: ReverifyIn) -> Fact:
        """给降级的事实补证据，重新过八层。这是「降级不删除」的兑现方式。"""
        fact = await run_in_threadpool(store.get_fact, fact_id)
        if fact is None:
            raise HTTPException(status_code=404, detail="fact 不存在")

        fact.evidence.extend(body.evidence)
        fact.verification.extend(body.verification)
        if body.detail:
            fact.detail = body.detail
        fact.status = FactStatus.VULNERABILITY
        fact = guardian.apply(fact)

        saved = await run_in_threadpool(store.update_fact, fact)
        await run_in_threadpool(
            store.log_event,
            "fact.reverify",
            "api",
            {"id": saved.id, "status": saved.status.value, "layer": saved.guardian_layer},
        )
        return saved

    # ---- Intent --------------------------------------------------------
    @app.post("/api/intents", response_model=Intent)
    async def propose_intent(body: IntentIn) -> Intent:
        action = Action(
            verb=body.verb,
            target=body.target,
            evidence_sink=body.evidence_sink,
            success_criteria=body.success_criteria,
        )
        missing = action.missing_fields()
        if missing:
            # 文档：四元组缺字段即丢弃，不做兜底补全
            raise HTTPException(
                status_code=422,
                detail=f"Action 四元组缺字段，已丢弃: {missing}",
            )

        intent = Intent(
            action=action,
            created_by=body.created_by,
            chain_id=body.chain_id,
            parent_fact=body.parent_fact,
            dimension=body.dimension,
            from_facts=await run_in_threadpool(_existing_facts, store, body.from_facts),
        )
        saved = await run_in_threadpool(store.add_intent, intent)
        await run_in_threadpool(
            store.log_event,
            "intent.propose",
            body.created_by,
            {"id": saved.id, "verb": action.verb, "target": action.target},
        )
        return saved

    @app.get("/api/intents", response_model=list[Intent])
    async def list_intents(
        status: IntentStatus | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=5000),
    ) -> list[Intent]:
        return await run_in_threadpool(store.list_intents, status, limit)

    @app.post("/api/intents/{intent_id}/claim", response_model=Intent)
    async def claim_intent(intent_id: str, body: ClaimIn) -> Intent:
        intent = await run_in_threadpool(
            store.claim_intent, intent_id, body.owner, body.lease_seconds
        )
        if intent is None:
            raise HTTPException(
                status_code=409, detail="已被占用、状态不允许，或租约未过期"
            )
        return intent

    @app.post("/api/intents/{intent_id}/heartbeat", response_model=Intent)
    async def heartbeat_intent(intent_id: str, body: HeartbeatIn) -> Intent:
        ok = await run_in_threadpool(
            store.heartbeat_intent, intent_id, body.owner, body.lease_seconds
        )
        if not ok:
            raise HTTPException(status_code=409, detail="续租失败：租约已被收回")
        intent = await run_in_threadpool(store.get_intent, intent_id)
        if intent is None:
            raise HTTPException(status_code=404, detail="intent 不存在")
        return intent

    @app.post("/api/intents/{intent_id}/complete", response_model=Intent)
    async def complete_intent(intent_id: str, body: CompleteIn) -> Intent:
        if body.status not in (
            IntentStatus.DONE,
            IntentStatus.FAILED,
            IntentStatus.DROPPED,
        ):
            raise HTTPException(status_code=422, detail="非法结束状态")
        intent = await run_in_threadpool(
            store.finish_intent, intent_id, body.status, body.note, body.fact_ids
        )
        if intent is None:
            raise HTTPException(status_code=404, detail="intent 不存在")
        await run_in_threadpool(
            store.log_event,
            "intent.complete",
            intent.owner,
            {"id": intent_id, "status": body.status.value},
        )
        return intent

    @app.post("/api/leases/sweep")
    async def sweep_leases() -> dict:
        released = await run_in_threadpool(store.release_expired)
        return {"released": released, "count": len(released)}

    # ---- Hint ----------------------------------------------------------
    @app.post("/api/hints", response_model=Hint)
    async def add_hint(body: HintIn) -> Hint:
        if body.kind not in ("steer", "stop", "deny"):
            raise HTTPException(
                status_code=422, detail="kind 只能是 steer / stop / deny"
            )
        hint = Hint(kind=body.kind, text=body.text, target=body.target)
        return await run_in_threadpool(store.add_hint, hint)

    @app.get("/api/hints", response_model=list[Hint])
    async def list_hints(unconsumed: bool = Query(default=False)) -> list[Hint]:
        return await run_in_threadpool(store.list_hints, unconsumed)

    @app.post("/api/hints/{hint_id}/consume", response_model=Hint)
    async def consume_hint(hint_id: str, actor: str = Query(default="worker")) -> Hint:
        hint = await run_in_threadpool(store.consume_hint, hint_id, actor)
        if hint is None:
            raise HTTPException(status_code=404, detail="hint 不存在")
        return hint

    # ---- 状态 ----------------------------------------------------------
    @app.get("/api/state/summary")
    async def summary() -> dict:
        return await run_in_threadpool(store.summary)

    @app.get("/api/state/coverage")
    async def coverage() -> dict:
        facts = await run_in_threadpool(store.list_facts, None, None, 100000)
        intents = await run_in_threadpool(store.list_intents, None, 100000)

        rows: list[dict] = []
        for dimension in dimensions:
            dim_facts = [f for f in facts if f.category == dimension.category]
            dim_intents = [i for i in intents if i.dimension == dimension.key]
            done = [
                i for i in dim_intents if i.status in (IntentStatus.DONE,)
            ]
            vulnerabilities = [
                f for f in dim_facts if f.status is FactStatus.VULNERABILITY
            ]
            rows.append(
                {
                    "key": dimension.key,
                    "label": dimension.label,
                    "facts": len(dim_facts),
                    "vulnerabilities": len(vulnerabilities),
                    "intents": len(dim_intents),
                    "done": len(done),
                    # 覆盖只认「该维度至少完成过一个方向」，不认顺手产生的同类别事实，
                    # 否则九个维度会被其它维度的副产品假装覆盖。
                    "covered": bool(done),
                }
            )

        return {
            "dimensions": rows,
            "covered": sum(1 for row in rows if row["covered"]),
            "total": len(rows),
        }

    # ---- 事件 ----------------------------------------------------------
    @app.get("/api/events")
    async def events(limit: int = Query(default=100, ge=1, le=2000)) -> list[dict]:
        return await run_in_threadpool(store.list_events, limit)

    return app
