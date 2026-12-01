"""编排器：一次完整挖掘的入口。

把四件东西串起来：

    调度器（黑板 HTTP API，进程内 ASGI）+ Worker（执行方向）
    + Reason / Metacog（产出方向）+ 报告

Worker 仍然通过 HTTP 访问黑板（httpx 的 ASGITransport 走的是同一套
ASGI 协议），这样「Worker 只认 HTTP」这条约束在单机模式下也没被破坏。
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
import sys
import time
from pathlib import Path
from typing import Callable

import httpx

from .agents import (
    LLMMetacogAgent,
    LLMReasonAgent,
    MetacogAgent,
    ReasonAgent,
)
from .analyst import AnalystAgent, LLMAnalystAgent, MAX_ANALYST_CALLS
from .browser_runtime import build_engine
from .checks import check_registry
from .egress import Egress, Scope
from .gear import GearError, resolve_gear
from .identity import IdentityBook
from .llm import LLMClient, LLMError, build_client_from_env, usage_tracker
from .models import Action
from .oob import from_scope as oob_from_scope
from .report import build_report, render_markdown
from .rulebook import RuleConfigError, apply_scope
from .scheduler.api import create_app
from .store import BlackboardStore
from .worker.client import BlackboardClient
from .worker.runtime import Worker
from .worker.tools import ToolContext


class ScopeViolation(RuntimeError):
    """目标不在授权范围。宁可什么都不做，也不先打一发再说。"""


class StopRequested(RuntimeError):
    """人工按下了停止。"""


PATH_IN_TEXT = re.compile(r"(/[A-Za-z0-9_\-./?&=%]{1,160})")


async def _intake_hints(board, ctx: ToolContext, *, verbose: bool) -> int:
    """把黑板上未消费的 hint 变成动作。返回新增方向数。

    三类：
        steer  转成一个 probe 方向（解析不出路径就落一条事实，留痕）
        deny   加进运行时 denylist，工具层直接跳过
        stop   抛 StopRequested，整个 run 收敛
    """
    hints = await board.hints(unconsumed=True)
    added = 0
    for hint in hints:
        hint_id = hint.get("id", "")
        kind = (hint.get("kind") or "steer").lower()
        text = (hint.get("text") or "").strip()
        if not hint_id:
            continue

        if kind == "stop":
            await board.consume_hint(hint_id, "orchestrator")
            raise StopRequested(text or "人工停止")

        if kind == "deny":
            match = PATH_IN_TEXT.search(text)
            path = match.group(1) if match else (text if text.startswith("/") else "")
            if path:
                ctx.deny_paths.append(path)
                await board.consume_hint(hint_id, "orchestrator")
                if verbose:
                    print(f"[人工] 加入禁测: {path}")
            else:
                await board.consume_hint(hint_id, "orchestrator")
                if verbose:
                    print(f"[人工] deny 指令没解析出路径，已忽略: {text[:40]}")
            continue

        # steer：能解析出路径就转成方向，否则落一条事实（让人看得见它被收到了）
        match = PATH_IN_TEXT.search(text)
        if match:
            action = Action(
                verb="probe",
                target=f"GET {match.group(1)}",
                evidence_sink="evidence/hint",
                success_criteria="按人工指引验证该入口",
            )
            if not action.missing_fields():
                await board.propose_intent(
                    {
                        "verb": action.verb,
                        "target": action.target,
                        "evidence_sink": action.evidence_sink,
                        "success_criteria": action.success_criteria,
                        "created_by": "hint",
                        "dimension": "hint",
                    }
                )
                added += 1
        else:
            await board.submit_fact(
                {
                    "category": "entry",
                    "title": f"人工指引（未解析出路径）: {text[:40]}",
                    "detail": f"收到人工指引，但没能解析出可执行路径：{text}",
                    "author": "hint",
                }
            )
        await board.consume_hint(hint_id, "orchestrator")
        if verbose:
            print(f"[人工] 指引已采纳: {text[:60]}")

    return added


async def _console_pump(board, *, verbose: bool) -> None:
    """从 stdin 读人工输入。一行一条，回车即生效。"""
    loop = asyncio.get_running_loop()
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line:
            return
        text = line.strip()
        if not text:
            continue
        lowered = text.lower()
        if lowered in ("stop", "quit", "exit"):
            await board.add_hint("stop", "用户在控制台按下停止")
            return
        if lowered.startswith("deny:"):
            await board.add_hint("deny", text[5:].strip())
            continue
        await board.add_hint("steer", text)


async def run_scan(
    *,
    scope_path: str,
    target: str,
    database: str = ".dalao/board.db",
    audit_log: str = ".dalao/audit.jsonl",
    evidence_dir: str = ".dalao/evidence",
    out_dir: str = ".dalao",
    rounds: int = 60,
    owner: str = "worker-1",
    verbose: bool = True,
    egress_client: httpx.AsyncClient | None = None,
    identities_path: str = "",
    planner: str = "heuristic",
    llm: LLMClient | None = None,
    interactive: bool = False,
    initial_hints: list[dict] | None = None,
    workers: int | None = None,
    gear: str = "",
    on_progress: Callable[[dict], None] | None = None,
) -> dict:
    scope = Scope.load(scope_path)
    allowed, reason = scope.check("GET", target)
    if not allowed:
        raise ScopeViolation(f"目标不在授权范围内，拒绝启动：{reason}")

    # 工作挡位：只调并发/速率/预算，不改 scope 边界
    scope, gear_summary = resolve_gear(scope, gear=gear, workers=workers)
    rule_policy = apply_scope(scope)
    usage_tracker.reset()

    def emit(phase: str, **extra) -> None:
        if on_progress is None:
            return
        try:
            on_progress(
                {
                    "phase": phase,
                    "at": time.time(),
                    "target": target,
                    "requests": egress_ref[0].used if egress_ref else 0,
                    "max_requests": scope.max_requests,
                    **extra,
                }
            )
        except Exception:  # noqa: BLE001 - UI 回调不能影响扫描
            pass

    egress_ref: list[Egress] = []

    # 身份：默认读 config/identities.json，没有就只用匿名
    book = IdentityBook.empty()
    identity_file = (
        Path(identities_path) if identities_path else Path("config/identities.json")
    )
    if identity_file.exists():
        book = IdentityBook.load(identity_file)

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    Path(database).parent.mkdir(parents=True, exist_ok=True)

    store = BlackboardStore(database)
    app = create_app(store)
    http_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://scheduler",
        timeout=30.0,
    )
    board = BlackboardClient(client=http_client)
    egress = Egress(scope, audit_log, client=egress_client, identities=book)
    egress_ref.append(egress)
    emit(
        "starting",
        gear=gear_summary.as_dict(),
        workers=scope.workers,
        planner=planner,
        rules=rule_policy,
    )
    oob_service = oob_from_scope(scope)
    browser_engine = build_engine(scope)
    # 多个 Worker 共享 Egress（预算/限速/审计）与 deny 列表，但各自持有
    # collected/forms/authz 等单次意图状态，避免并发互相覆盖。
    shared_deny: list[str] = []
    contexts: list[ToolContext] = []
    worker_pool: list[Worker] = []
    for index in range(int(scope.workers)):
        worker_name = owner if int(scope.workers) == 1 else f"{owner}-{index + 1}"
        context = ToolContext(
            egress=egress,
            base_url=target,
            evidence_dir=Path(evidence_dir),
            worker_id=worker_name,
            deny_paths=shared_deny,
            oob=oob_service,
            browser=browser_engine,
        )
        contexts.append(context)
        worker_pool.append(
            Worker(
                board,
                context,
                owner=worker_name,
                lease_seconds=90,
                heartbeat_seconds=20,
                soft_timeout=scope.intent_soft_timeout,
            )
        )
    ctx = contexts[0]
    reason = ReasonAgent()
    metacog = MetacogAgent()
    reason.identities = book
    reason.params_enabled = scope.params_enabled
    heuristic_analyst = AnalystAgent()
    analyst = heuristic_analyst

    # 规划器：默认确定性；planner=llm 时才接模型，失败自动降级
    heuristic_reason = reason
    heuristic_metacog = metacog
    owns_llm = False
    llm_errors = 0
    degraded = False
    analyst_degraded = False
    if planner == "llm":
        client = llm or build_client_from_env()
        if client is None:
            raise LLMError(
                "planner=llm 但未配置模型：请设置 DALAO_LLM_BASE_URL / "
                "DALAO_LLM_API_KEY / DALAO_LLM_MODEL"
            )
        owns_llm = llm is None
        llm = client
        reason = LLMReasonAgent(llm, max_intents=3, identities=book)
        metacog = LLMMetacogAgent(llm, max_intents=2, identities=book)
        analyst = LLMAnalystAgent(llm, max_intents=2, temperature=0.3)
        if verbose:
            print(f"[模型] 使用 {getattr(llm, 'model', '(未命名)')} 做规划")

    reason_proposals = 0
    metacog_proposals = 0
    coverage_seed_proposals = 0
    analyst_calls = 0
    analyst_observations = 0
    analyst_intents = 0
    last_analyst_round = -99
    worker_errors = 0
    stopped: str | None = None
    started = time.time()

    def _degrade(note: str) -> None:
        nonlocal reason, metacog, analyst, planner, degraded, analyst_degraded
        planner = "heuristic"
        degraded = True
        analyst_degraded = True
        reason, metacog = heuristic_reason, heuristic_metacog
        analyst = heuristic_analyst
        if verbose:
            print(f"[降级] {note}，切回确定性规划器")

    async def _run_analyst(round_index: int) -> bool:
        """跑一次观察 Agent；返回是否产出了新观察/方向。"""
        nonlocal analyst_calls, analyst_observations, analyst_intents
        nonlocal last_analyst_round, analyst_degraded
        if not scope.analyst_enabled:
            return False
        if analyst_calls >= MAX_ANALYST_CALLS:
            return False
        if round_index - last_analyst_round < 2:
            return False
        last_analyst_round = round_index
        analyst_calls += 1
        try:
            analysis = await analyst.analyze(
                board, base_url=target, egress=egress, scope=scope
            )
        except LLMError as exc:
            analyst_degraded = True
            if verbose:
                print(f"[观察] 模型失败：{exc}，切回规则版")
            analysis = await heuristic_analyst.analyze(
                board, base_url=target, egress=egress, scope=scope
            )
        analyst_observations += analysis.observations
        analyst_intents += analysis.intents
        if analysis.accepted and verbose:
            print(
                f"[{round_index + 1:02d}] 观察新增 "
                f"{analysis.observations} 条观察、{analysis.intents} 个方向"
            )
        return analysis.accepted > 0

    # 预置 hint（脚本/测试用），等价于开跑前就有人给了指引
    for item in initial_hints or []:
        await board.add_hint(
            item.get("kind", "steer"), item.get("text", ""), item.get("target", "")
        )

    # 开了 nuclei 就先排一条模板扫描方向
    if scope.nuclei_enabled:
        await board.propose_intent(
            {
                "verb": "scan",
                "target": "nuclei:/",
                "evidence_sink": "evidence/nuclei",
                "success_criteria": "模板命中已落板，或确认未命中",
                "created_by": "orchestrator",
                "dimension": "service",
            }
        )
        if verbose:
            print(
                f"[nuclei] 已排入模板扫描（severity="
                f"{','.join(scope.nuclei_severity)}，tags="
                f"{','.join(scope.nuclei_tags) or '默认'}）"
            )

    # 开了字典发现就先排一条方向
    if scope.dirb_enabled:
        await board.propose_intent(
            {
                "verb": "recon",
                "target": "dirb:/",
                "evidence_sink": "evidence/dirb",
                "success_criteria": "按字典发现新入口，或记录无命中",
                "created_by": "orchestrator",
                "dimension": "entry",
            }
        )
        if verbose:
            print(
                f"[字典] 已排入路径发现（{', '.join(scope.dirb_lists)}，"
                f"预算 {scope.dirb_budget}）"
            )

    # 开了多步链就为每个配置的路径排一条方向
    if scope.chain_enabled:
        for path in scope.chain_paths:
            await board.propose_intent(
                {
                    "verb": "verify",
                    "target": f"chain:{path}",
                    "evidence_sink": "evidence/chain",
                    "success_criteria": "A 写入 B 读到 → 跨用户读取；否则确认未复现",
                    "created_by": "orchestrator",
                    "dimension": "lifecycle",
                }
            )
        if verbose:
            print(
                f"[多步链] 已排入 {len(scope.chain_paths)} 条："
                f"{', '.join(scope.chain_paths) or '（未配置路径）'}"
            )

    # 开了浏览器渲染就先排一条方向
    if scope.browser_enabled:
        await board.propose_intent(
            {
                "verb": "crawl",
                "target": "browser:/",
                "evidence_sink": "evidence/browser",
                "success_criteria": "渲染后 DOM 已获取，或明确记录未安装",
                "created_by": "orchestrator",
                "dimension": "client_sink",
            }
        )
        if verbose:
            print("[浏览器] 已排入渲染方向")

    console_task: asyncio.Task | None = None
    if interactive and sys.stdin is not None and sys.stdin.isatty():
        console_task = asyncio.create_task(_console_pump(board, verbose=verbose))
        if verbose:
            print("[交互] 直接输入即可：/路径 或任意文字；stop 停止；deny:/路径 禁测")

    try:
        try:
            await reason.propose(board, target)
        except LLMError as exc:
            llm_errors += 1
            degraded = True
            if verbose:
                print(f"[模型] 初始规划失败：{exc}，本次改用确定性种子")
            await heuristic_reason.propose(board, target)

        # LLM 初始方向之后补一轮确定性覆盖种子：模型可以决定“先打哪里”，
        # 但不能把敏感文件、表单、参数等固定检查整体跳过。
        if planner == "llm":
            try:
                extra = await heuristic_reason.propose(board, target)
                extra += await heuristic_metacog.propose(board, target)
                coverage_seed_proposals += extra
                if verbose and extra:
                    print(f"[覆盖] 初始补种 {extra} 条确定性方向")
            except Exception as exc:  # noqa: BLE001
                if verbose:
                    print(f"[覆盖] 初始补种失败：{type(exc).__name__}: {exc}")

        for round_index in range(rounds):
            await board.sweep()

            # 人工输入优先于一切规划：每一轮开头先消化
            try:
                added = await _intake_hints(board, ctx, verbose=verbose)
            except StopRequested as exc:
                stopped = str(exc)
                if verbose:
                    print(f"[停止] {stopped}")
                break
            if added:
                if verbose:
                    print(f"[人工] 新增 {added} 个方向")
                continue

            if egress.used >= scope.max_requests:
                if verbose:
                    print(f"[预算] 已发 {egress.used} 次请求，达到上限，提前收敛")
                break

            # 周期性观察：不打断 Worker，只把观察/方向补进黑板
            if (
                scope.analyst_enabled
                and scope.analyst_interval > 0
                and round_index > 0
                and round_index % scope.analyst_interval == 0
            ):
                await _run_analyst(round_index)

            emit("workers", round=round_index)
            outcomes = await asyncio.gather(
                *(item.run_once() for item in worker_pool),
                return_exceptions=True,
            )
            worked = 0
            for outcome in outcomes:
                if outcome is True:
                    worked += 1
                elif isinstance(outcome, Exception):
                    worker_errors += 1
                    if verbose:
                        print(f"[Worker] 异常：{type(outcome).__name__}: {outcome}")
            emit("idle", round=round_index, worked=worked)
            if worked:
                if verbose:
                    print(
                        f"[{round_index + 1:02d}] 完成 {worked} 个方向 | "
                        f"累计请求 {egress.used}"
                    )
                emit("working", round=round_index, worked=worked)
                continue

            emit("reason", round=round_index)
            try:
                progressed = await reason.propose(board, target)
            except LLMError as exc:
                llm_errors += 1
                degraded = True
                if verbose:
                    print(f"[模型] Reason 规划失败：{exc}，本轮改用确定性种子")
                progressed = await heuristic_reason.propose(board, target)

            reason_proposals += progressed
            if progressed:
                if verbose:
                    print(f"[{round_index + 1:02d}] Reason 新增 {progressed} 个方向")
                continue

            try:
                diverged = await metacog.propose(board, target)
            except LLMError as exc:
                llm_errors += 1
                degraded = True
                if verbose:
                    print(f"[模型] Metacog 规划失败：{exc}，本轮改用确定性发散")
                diverged = await heuristic_metacog.propose(board, target)
            emit("metacog", round=round_index)

            metacog_proposals += diverged
            if diverged:
                if verbose:
                    print(f"[{round_index + 1:02d}] Metacog 新增 {diverged} 个方向")
                continue

            # LLM 可能过早判断“没有方向了”。在真正收敛前补一遍确定性覆盖，
            # 防止模型跳过 dirb/敏感文件/表单/参数等固定检查。
            if planner == "llm":
                try:
                    extra = await heuristic_reason.propose(board, target)
                    extra += await heuristic_metacog.propose(board, target)
                    coverage_seed_proposals += extra
                    if extra:
                        if verbose:
                            print(
                                f"[{round_index + 1:02d}] 覆盖补种 {extra} 个方向"
                            )
                        continue
                except Exception as exc:  # noqa: BLE001
                    if verbose:
                        print(f"[覆盖] 补种失败：{type(exc).__name__}: {exc}")

            # 观察-反思 Agent：完全空转时补一轮，带冷却与调用上限
            emit("analyst", round=round_index)
            if await _run_analyst(round_index):
                continue

            if verbose:
                print("[收敛] 没有新方向了，结束")
            break

        report = build_report(store, scope=scope, egress=egress)
        report["rules"] = rule_policy
        report["run"] = {
            "target": target,
            "duration_seconds": round(time.time() - started, 1),
            "max_rounds": rounds,
            "planner": planner,
            "degraded": degraded,
            "llm_errors": llm_errors,
            "gear": gear_summary.as_dict(),
            "workers": len(worker_pool),
            "worker_errors": worker_errors,
            "stopped": stopped is not None,
            "stop_reason": stopped or "",
            "reason_proposals": reason_proposals,
            "metacog_proposals": metacog_proposals,
            "coverage_seed_proposals": coverage_seed_proposals,
            "analyst": {
                "enabled": scope.analyst_enabled,
                "calls": analyst_calls,
                "degraded": analyst_degraded,
                "observations": analyst_observations,
                "intents": analyst_intents,
            },
            "worker_done": sum(item.done for item in worker_pool),
            "worker_failed": sum(item.failed for item in worker_pool),
            "worker_interrupted": sum(item.interrupted for item in worker_pool),
            "llm_usage": usage_tracker.snapshot(),
        }

        json_path = out / "report.json"
        md_path = out / "report.md"
        json_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        md_path.write_text(render_markdown(report), encoding="utf-8")

        report["paths"] = {"json": str(json_path), "markdown": str(md_path)}
        emit(
            "done",
            requests=egress.used,
            vulnerabilities=len(report.get("vulnerabilities") or []),
            phenomena=len(report.get("phenomena") or []),
            duration=round(time.time() - started, 1),
            report=str(json_path),
        )
        return report
    finally:
        if console_task is not None:
            console_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await console_task
        await egress.aclose()
        await http_client.aclose()
        if browser_engine is not None:
            await browser_engine.close()
        if owns_llm and llm is not None:
            await llm.aclose()
        check_registry.reset_policy()
        store.close()
