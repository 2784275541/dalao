"""观察-反思 Agent：把散落的事实综合成「模式 / 矛盾 / 缺口」，再反馈给规划器。

它不是第二个执行器，也不是第二个裁判：

    * 不发请求（观察已经由工具完成）
    * 不写 vulnerability（最多派生 phenomenon）
    * 只做两件事：产出「派生观察」事实；产出 1–2 条带来源的有针对性 Intent

两种实现：
    AnalystAgent      确定性规则版（默认，零模型依赖）
    LLMAnalystAgent   模型版（独立上下文，只读黑板快照；失败降级到规则版）

触发由 Orchestrator 控制：仅在 Worker 空转、Reason/Metacog 都没有新方向时，
且 analyst_enabled=true、有冷却、未超过调用次数。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .agents import _valid_target
from .llm import LLMClient, LLMError, extract_json_object
from .models import VERBS, Action, FactCategory

MAX_OBSERVATIONS = 3
MAX_INTENTS = 2
MAX_ANALYST_CALLS = 3


@dataclass(slots=True)
class AnalystResult:
    observations: int = 0
    intents: int = 0
    notes: list[str] = field(default_factory=list)

    @property
    def accepted(self) -> int:
        return self.observations + self.intents


def _path_of(fact: dict) -> str:
    evidence = fact.get("evidence") or []
    if not evidence:
        return ""
    target = str(evidence[0].get("target") or "")
    if target.startswith(("http://", "https://")):
        return urlsplit(target).path or "/"
    if target.startswith("/"):
        return target.split("?", 1)[0]
    return ""


_PRIVILEGED_HINTS = ("admin", "manage", "internal", "debug", "console", "system")
_SENSITIVE_HINTS = ("pii", "email", "phone", "用户接口", "敏感数据", "profile", "account")


def _is_privileged(path: str) -> bool:
    lowered = (path or "").lower()
    return any(hint in lowered for hint in _PRIVILEGED_HINTS)


def _is_sensitive(fact: dict) -> bool:
    title = str(fact.get("title") or "").lower()
    keys = " ".join(
        str(key) for key in (fact.get("meta") or {}).get("json_keys") or []
    ).lower()
    return any(hint in title or hint in keys for hint in _SENSITIVE_HINTS)


def _titles(facts: list[dict], limit: int = 4) -> str:
    return "；".join(str(fact.get("title") or "") for fact in facts[:limit])


def _status(fact: dict) -> str:
    return str(fact.get("status") or "")


class AnalystAgent:
    """确定性 Analyst：规则少而硬，只输出高置信的观察与方向。"""

    def __init__(self, max_observations: int = MAX_OBSERVATIONS, max_intents: int = MAX_INTENTS):
        self.max_observations = max_observations
        self.max_intents = max_intents

    async def analyze(self, board, *, base_url="", egress=None, scope=None) -> AnalystResult:
        facts = await board.list_facts(limit=500)
        intents = await board.list_intents(limit=500)
        coverage = await board.coverage()
        existing_titles = {str(f.get("title") or "") for f in facts}
        existing_targets = {
            str((item.get("action") or {}).get("target") or "") for item in intents
        }

        observations, proposed = self._build(
            facts, coverage, egress, scope, existing_titles, existing_targets, base_url
        )
        result = AnalystResult()
        for observation in observations[: self.max_observations]:
            if observation["title"] in existing_titles:
                continue
            try:
                await board.submit_fact(observation)
            except Exception:  # noqa: BLE001 - 单条观察失败不该中断
                continue
            existing_titles.add(observation["title"])
            result.observations += 1
            result.notes.append(observation["title"])

        for intent in proposed[: self.max_intents]:
            if intent["target"] in existing_targets:
                continue
            try:
                await board.propose_intent(intent)
            except Exception:  # noqa: BLE001 - 方向非法由 API 拒绝
                continue
            existing_targets.add(intent["target"])
            result.intents += 1
        return result

    # ---- 规则 ----------------------------------------------------------
    def _build(
        self,
        facts: list[dict],
        coverage: dict,
        egress,
        scope,
        existing_titles: set[str],
        existing_targets: set[str],
        base_url: str,
    ) -> tuple[list[dict], list[dict]]:
        observations: list[dict] = []
        intents: list[dict] = []

        def add_observation(
            title: str, detail: str, category: str, source_ids: list[str], target: str
        ) -> None:
            if title in existing_titles or any(
                item["title"] == title for item in observations
            ):
                return
            observations.append(
                {
                    "category": category,
                    "title": title,
                    "detail": detail,
                    "severity": "info",
                    "status": "phenomenon",
                    "author": "analyst",
                    "verification": [
                        f"来源事实: {', '.join(source_ids[:5])}" if source_ids else "来源: 黑板状态",
                        "观察者只读事实，未发请求、未修改结论",
                    ],
                    "evidence": [],
                }
            )

        def add_intent(
            target: str,
            verb: str,
            sink: str,
            criteria: str,
            dimension: str,
            source_ids: list[str],
        ) -> None:
            if not target or target in existing_targets:
                return
            if any(item["target"] == target for item in intents):
                return
            intents.append(
                {
                    "verb": verb,
                    "target": target,
                    "evidence_sink": sink,
                    "success_criteria": criteria,
                    "created_by": "analyst",
                    "dimension": dimension,
                    "from_facts": source_ids[:5],
                }
            )

        real = egress.identities.real() if egress is not None else []
        health = egress.health.summary() if egress is not None else {}
        authz_facts = [f for f in facts if f.get("category") == "authz"]
        authz_vulns = [f for f in authz_facts if _status(f) == "vulnerability"]
        authz_signals = [
            f for f in authz_facts if _status(f) == "phenomenon"
        ]
        chain_facts = [
            f for f in facts
            if f.get("category") == "lifecycle"
            and str(f.get("title") or "").startswith(
                ("跨用户读取", "多步链未复现", "多步链未执行", "多步链未启用")
            )
        ]
        chain_paths = {_path_of(f) for f in chain_facts if _path_of(f)}

        # ① 身份健康：过期 / 重复
        expired = health.get("expired") or []
        if expired:
            names = "、".join(str(item.get("name")) for item in expired)
            add_observation(
                f"观察: 身份会话已失效: {names}",
                f"身份 {names} 在运行中返回 401 或跳登录页。"
                f"当前轮次的越权对比结果不可信，应先更新 identities 再复测；"
                f"这不是「没有越权」，而是「没测成」。",
                "authz",
                [],
                f"{base_url.rstrip('/')}/",
            )
        duplicate = [
            f for f in authz_facts if str(f.get("title") or "").startswith("身份可能重复")
        ]
        if duplicate:
            add_observation(
                "观察: 身份重复导致越权判定被跳过",
                "黑板上已出现「身份可能重复」：两个身份使用同一会话，"
                "水平/垂直越权结论被跳过。应先修正 identities 配置，"
                "否则后续越权对比都不能作为结论。",
                "authz",
                [str(f.get("id")) for f in duplicate[:3]],
                f"{base_url.rstrip('/')}/",
            )

        # ② 有身份，但特权/PII 入口没做跨身份对比
        authz_paths = {_path_of(f) for f in authz_facts if _path_of(f)}
        entry_facts = [f for f in facts if f.get("category") == "entry"]
        candidates: list[tuple[dict, str]] = []
        for fact in entry_facts:
            path = _path_of(fact)
            if not path or path == "/":
                continue
            if path.lower().endswith(
                (".js", ".css", ".png", ".jpg", ".svg", ".ico", ".woff", ".map")
            ):
                continue
            if _is_privileged(path) or _is_sensitive(fact):
                candidates.append((fact, path))

        if real and not authz_facts and entry_facts:
            fact, path = (candidates[0] if candidates else (entry_facts[0], _path_of(entry_facts[0])))
            if path:
                source_ids = [str(fact.get("id"))]
                add_observation(
                    f"观察: 有身份但没有任何越权对比: {path}",
                    f"已配置 {len(real)} 个身份，但黑板上没有任何 authz 事实。"
                    f"当前只能证明「匿名能不能看」，不能回答「A 能不能看 B 的」。"
                    f"建议先对 {path} 做一次跨身份对比。",
                    "authz",
                    source_ids,
                    path,
                )
                add_intent(
                    f"authz:{path}",
                    "verify",
                    "evidence/authz",
                    "跨身份对比无可判定差异，或命中越权",
                    "authz",
                    source_ids,
                )

        if real and authz_facts and candidates:
            for fact, path in candidates:
                if path in authz_paths:
                    continue
                source_ids = [str(fact.get("id"))]
                add_observation(
                    f"观察: 特权/PII 入口未做跨身份对比: {path}",
                    f"入口 {path} 命中特权路径或敏感字段特征，但 authz 事实里没有它。"
                    f"越权是当前项目的强项，这个入口值得补一次匿名/低权/高权对比。",
                    "authz",
                    source_ids,
                    path,
                )
                add_intent(
                    f"authz:{path}",
                    "verify",
                    "evidence/authz",
                    "跨身份对比无可判定差异，或命中越权",
                    "authz",
                    source_ids,
                )
                break

        # ③ chain 已配置但没跑过（或跑过但没覆盖该路径）
        configured_chain = list(getattr(scope, "chain_paths", []) or []) if scope is not None else []
        if (
            real
            and scope is not None
            and scope.chain_enabled
            and configured_chain
            and configured_chain[0] not in chain_paths
        ):
            first = configured_chain[0]
            add_observation(
                f"观察: 已配置 chain 但尚未覆盖: {first}",
                f"scope.chain_paths 配了 {first}，但黑板上没有该路径的跨用户链结果。"
                f"若最近的 authz 结论只有现象，下一步应做 A 写 → A 回读 → B 读。",
                "lifecycle",
                [],
                first,
            )
            add_intent(
                f"chain:{first}",
                "verify",
                "evidence/chain",
                "A 写入后 B 能读到同一标记，或确认不可复现",
                "lifecycle",
                [],
            )

        # ④ 确认漏洞缺原始请求/响应，复核成本高
        weak_vulns = []
        for fact in facts:
            if _status(fact) != "vulnerability":
                continue
            evidence = fact.get("evidence") or []
            complete = any(
                bool(e.get("action") and e.get("observed")
                     and (e.get("request") or e.get("response")))
                for e in evidence
            )
            if not complete:
                weak_vulns.append(fact)
        if weak_vulns:
            add_observation(
                f"观察: {len(weak_vulns)} 条确认漏洞缺原始请求/响应",
                "这些漏洞虽有 action/observed，但没有可复核的原始请求或响应片段。"
                "要么补证据，要么降级为现象；不要让报告只停留在结论上。",
                "entry",
                [str(f.get("id")) for f in weak_vulns[:4]],
                f"{base_url.rstrip('/')}/",
            )

        # ⑤ 鉴权结论缺归属链
        if authz_signals and not authz_vulns and real:
            unlinked = [
                f for f in authz_signals
                if _path_of(f)
                and _path_of(f) not in chain_paths
                and not str(f.get("title") or "").startswith("身份")
            ]
            if unlinked:
                path = _path_of(unlinked[0])
                source_ids = [str(f.get("id")) for f in unlinked[:3]]
                configured = set(getattr(scope, "chain_paths", []) or [])
                if scope is not None and scope.chain_enabled and path in configured:
                    title = f"观察: 鉴权结论缺归属证明: {path}"
                    detail = (
                        f"黑板上有 {len(unlinked)} 条鉴权现象（{_titles(unlinked)}），"
                        f"但没有 {path} 的跨用户归属链。"
                        f"该路径已在 scope.chain_paths 中，建议执行 A 写 → B 读验证。"
                    )
                    add_observation(title, detail, "authz", source_ids, path)
                    add_intent(
                        f"chain:{path}",
                        "verify",
                        "evidence/chain",
                        "A 写入后 B 能读到同一标记，或确认不可复现",
                        "lifecycle",
                        source_ids,
                    )
                elif scope is not None and not scope.chain_enabled:
                    add_observation(
                        f"观察: 鉴权对比停在现象，chain 未启用: {path}",
                        f"黑板上有 {len(unlinked)} 条鉴权现象（{_titles(unlinked)}），"
                        f"但 chain_enabled=false，无法给出归属证明。"
                        f"这不是「没有越权」，而是「只能证明到现象」。",
                        "authz",
                        source_ids,
                        path,
                    )
                else:
                    add_observation(
                        f"观察: 鉴权结论缺归属证明: {path}",
                        f"黑板上有 {len(unlinked)} 条鉴权现象（{_titles(unlinked)}），"
                        f"但该路径不在 chain_paths 中，无法自动做 A 写 B 读。"
                        f"建议把该路径加入 scope.chain_paths 后复核。",
                        "authz",
                        source_ids,
                        path,
                    )

        # ③ 参数发现命中但注入无结论
        param_hits = [
            f for f in facts if str(f.get("title") or "").startswith("发现有效参数")
        ]
        parser_vulns = [
            f for f in facts
            if f.get("category") in ("parser", "client_sink")
            and _status(f) == "vulnerability"
        ]
        if param_hits and not parser_vulns:
            path = next((_path_of(f) for f in param_hits if _path_of(f)), "")
            source_ids = [str(f.get("id")) for f in param_hits[:3]]
            add_observation(
                f"观察: 参数发现命中但注入无结论: {path or '多个入口'}",
                f"参数发现命中 {len(param_hits)} 个有效参数（{_titles(param_hits)}），"
                f"但 parser/client_sink 维度没有漏洞。可能是编码、上下文或过滤导致，"
                f"需要换载荷/编码或换请求位置复测。",
                "entry",
                source_ids,
                path or f"{base_url.rstrip('/')}/",
            )

        # ④ JSON 接口存在，但参数名发现没跑（或没覆盖该入口）
        if scope is not None and scope.params_enabled:
            json_entries = [
                f for f in entry_facts
                if (f.get("meta") or {}).get("json_keys")
            ]
            for fact in json_entries:
                path = _path_of(fact)
                if not path:
                    continue
                if f"params:{path}" in existing_targets:
                    continue
                source_ids = [str(fact.get("id"))]
                add_observation(
                    f"观察: JSON 接口未做参数名探测: {path}",
                    f"{path} 的响应有 JSON 键 "
                    f"{', '.join((fact.get('meta') or {}).get('json_keys') or [])[:60]}，"
                    f"但 params 方向还没覆盖它。JSON 接口的隐藏参数、mass assignment "
                    f"都从这里开始。",
                    "entry",
                    source_ids,
                    path,
                )
                add_intent(
                    f"params:{path}",
                    "fuzz",
                    "evidence/params",
                    "找到被后端使用的参数，或确认无隐藏参数",
                    "entry",
                    source_ids,
                )
                break

        # ⑤ 多个入口探测无发现：可能是检查适用面/编码问题
        probe_negatives = [
            f for f in facts
            if str(f.get("title") or "").startswith("探测无发现")
        ]
        if len(probe_negatives) >= 3:
            add_observation(
                f"观察: {len(probe_negatives)} 个入口探测无发现",
                f"已有 {len(probe_negatives)} 个「探测无发现」（{_titles(probe_negatives, 5)}）。"
                f"需要区分「服务端确实挡住了」和「检查的载荷/编码/位置不适用」；"
                f"建议抽查一个入口换 POST/JSON 或换编码复测。",
                "entry",
                [str(f.get("id")) for f in probe_negatives[:4]],
                f"{base_url.rstrip('/')}/",
            )

        # ⑥ 维度偏科：事实多、漏洞 0
        rows = coverage.get("dimensions") or []
        for row in rows:
            if int(row.get("facts", 0)) < 5:
                continue
            if int(row.get("vulnerabilities", 0)) != 0:
                continue
            if row.get("key") not in ("authz", "parser", "client_sink", "file_trust"):
                continue
            add_observation(
                f"观察: 维度 {row.get('key')} 有 {row.get('facts')} 条事实但 0 漏洞",
                f"维度 {row.get('label', row.get('key'))} 已有 "
                f"{row.get('facts')} 条事实、{row.get('done', 0)} 个完成方向，"
                f"但没有确认漏洞。可能是覆盖已足够，也可能是判定门槛过严，"
                f"建议抽查该维度的负样本与证据。",
                str(row.get("key")),
                [],
                f"{base_url.rstrip('/')}/",
            )
            break

        # ⑦ 能力未执行堆积
        missing = [
            f for f in facts
            if str(f.get("title") or "").startswith(
                ("未执行", "未启用", "强度档不允许", "浏览器渲染未执行")
            )
        ]
        if len(missing) >= 2:
            add_observation(
                f"观察: {len(missing)} 项能力未执行",
                f"黑板上有多项「未执行/未启用」（{_titles(missing, 5)}）。"
                f"这些方向不能当作「没有漏洞」，需要补依赖或显式开启能力。",
                "service",
                [str(f.get("id")) for f in missing[:4]],
                f"{base_url.rstrip('/')}/",
            )

        # ⑧ 预算接近上限
        if (
            egress is not None
            and scope is not None
            and getattr(scope, "max_requests", 0) > 0
            and getattr(egress, "used", 0) >= scope.max_requests * 0.8
        ):
            add_observation(
                "观察: 请求预算接近上限",
                f"已发 {getattr(egress, 'used', 0)}/{scope.max_requests} 次请求。"
                f"后续应优先复核已确认漏洞、补归属链，而不是继续扩大侦察面。",
                "service",
                [],
                f"{base_url.rstrip('/')}/",
            )

        return observations, intents


# --------------------------------------------------------------------------
# 模型版
# --------------------------------------------------------------------------

ANALYST_SYSTEM = """你是 大佬 的观察分析员，只做「事实综合」，不做执行、不做裁判。

你不发请求、不判断漏洞、不写证据。输入是黑板事实摘要、覆盖、负样本、身份健康和预算。

任务：找出事实之间的模式、矛盾、缺口，给出 1–2 条可执行验证方向。

硬约束：
1. observations 只能描述「黑板上的事实之间的关系/缺口」，不得声称发现漏洞；
2. 每条 observation 必须给 source_fact_ids（来自输入里的 f_ 编号），没有来源就不要写；
3. intents 最多 2 条，必须满足四元组；target 只能是：
   <METHOD> <path>（GET/HEAD/POST/OPTIONS，path 以 / 开头）
   authz:<path> / chain:<path> / params:<path> / js:extract / scan:auto
4. 不要重复「开放方向」里已有的 target；
5. 只输出 JSON，不要 markdown 围栏，不要解释。

输出：
{"observations":[{"title":"观察: ...","detail":"...","source_fact_ids":["f_..."],"category":"entry|authz|parser|...","confidence":"low|medium|high"}],
 "intents":[{"verb":"verify","target":"chain:/x","evidence_sink":"evidence/analyst","success_criteria":"...","dimension":"lifecycle","from_facts":["f_..."]}],
 "note":"一句话"}
没有值得反馈的就输出：
{"observations":[],"intents":[],"note":"为什么没有"}"""


async def _snapshot_text(board, base_url: str, *, egress=None, scope=None) -> str:
    facts = await board.list_facts(limit=500)
    intents = await board.list_intents(limit=500)
    coverage = await board.coverage()

    lines = [f"## 目标\n{base_url or '(未指定)'}"]

    if egress is not None:
        health = egress.health.summary()
        real = egress.identities.real()
        if real:
            lines.append("\n## 身份")
            expired = {str(item.get("name")) for item in health.get("expired") or []}
            for item in real:
                state = "expired" if item.name in expired else "usable"
                lines.append(f"- {item.name}（role={item.role}，{state}）")
        if health.get("expired"):
            lines.append(
                "- 已失效: " + "、".join(str(i.get("name")) for i in health["expired"])
            )
        if scope is not None:
            lines.append(
                f"\n## 预算\n已用 {getattr(egress, 'used', 0)} / "
                f"{getattr(scope, 'max_requests', 0)}"
            )

    if coverage.get("dimensions"):
        lines.append("\n## 覆盖")
        for row in coverage["dimensions"]:
            lines.append(
                f"- {row.get('key')}: facts={row.get('facts')} "
                f"vulns={row.get('vulnerabilities')} done={row.get('done')} "
                f"covered={row.get('covered')}"
            )

    counts: dict[str, int] = {}
    for fact in facts:
        key = str(fact.get("status"))
        counts[key] = counts.get(key, 0) + 1
    lines.append(
        "\n## 统计\n"
        + "，".join(f"{key}={value}" for key, value in sorted(counts.items()))
    )

    negatives = [
        fact for fact in facts
        if str(fact.get("title") or "").startswith(
            ("探测无发现", "鉴权对比无差异", "未执行", "未启用", "多步链未复现", "多步链未执行")
        )
    ]
    if negatives:
        lines.append("\n## 负样本/未执行（最多 12 条）")
        for fact in negatives[-12:]:
            lines.append(f"- {fact.get('id')} ({fact.get('category')}) {fact.get('title')}")

    recent = [f for f in facts if f.get("author") != "analyst"][-25:]
    if recent:
        lines.append("\n## 最近事实（带 id，最多 25 条）")
        for fact in recent:
            evidence = fact.get("evidence") or []
            target = evidence[0].get("target", "") if evidence else ""
            lines.append(
                f"- {fact.get('id')} [{fact.get('category')}/{fact.get('status')}] "
                f"{fact.get('title')} — {target}"
            )

    open_intents = [i for i in intents if i.get("status") == "open"]
    if open_intents:
        lines.append("\n## 开放方向（不要重复）")
        for intent in open_intents[:10]:
            action = intent.get("action") or {}
            lines.append(f"- {action.get('verb')} {action.get('target')}")

    return "\n".join(lines)


class LLMAnalystAgent:
    """模型版 Analyst：独立上下文，输出经四元组与 target 语法校验。"""

    def __init__(
        self,
        llm: LLMClient,
        *,
        max_observations: int = MAX_OBSERVATIONS,
        max_intents: int = MAX_INTENTS,
        temperature: float = 0.3,
    ) -> None:
        self.llm = llm
        self.max_observations = max_observations
        self.max_intents = max_intents
        self.temperature = temperature
        self.calls = 0
        self.dropped = 0

    async def analyze(self, board, *, base_url="", egress=None, scope=None) -> AnalystResult:
        context = await _snapshot_text(board, base_url, egress=egress, scope=scope)
        reply = await self.llm.complete(
            [
                {"role": "system", "content": ANALYST_SYSTEM},
                {"role": "user", "content": context},
            ],
            temperature=self.temperature,
        )
        self.calls += 1
        try:
            data = extract_json_object(reply.text)
        except ValueError as exc:
            raise LLMError(f"Analyst 输出不是合法 JSON: {exc}") from exc

        if not isinstance(data, dict):
            raise LLMError("Analyst 输出不是 JSON 对象")

        facts = await board.list_facts(limit=500)
        intents = await board.list_intents(limit=500)
        existing_titles = {str(f.get("title") or "") for f in facts}
        existing_targets = {
            str((item.get("action") or {}).get("target") or "") for item in intents
        }
        valid_fact_ids = {str(f.get("id")) for f in facts}
        valid_categories = {item.value for item in FactCategory}

        result = AnalystResult()
        raw_observations = data.get("observations") or []
        if not isinstance(raw_observations, list):
            raw_observations = []
        for item in raw_observations[: self.max_observations]:
            if not isinstance(item, dict):
                self.dropped += 1
                continue
            title = str(item.get("title") or "").strip()[:200]
            detail = str(item.get("detail") or "").strip()
            if not title:
                self.dropped += 1
                continue
            if title in existing_titles:
                continue
            source_ids = [
                str(fid) for fid in (item.get("source_fact_ids") or [])
                if str(fid) in valid_fact_ids
            ]
            if not source_ids:
                # 没有来源的观察不落板，避免模型自由发挥
                self.dropped += 1
                continue
            category = str(item.get("category") or "entry")
            if category not in valid_categories:
                category = "entry"
            confidence = str(item.get("confidence") or "low")
            payload = {
                "category": category,
                "title": title,
                "detail": detail or title,
                "severity": "info",
                "status": "phenomenon",
                "author": "analyst",
                "verification": [
                    f"来源事实: {', '.join(source_ids[:5])}",
                    f"置信度: {confidence}",
                    "观察者只读事实，未发请求、未修改结论",
                ],
                "evidence": [],
            }
            try:
                await board.submit_fact(payload)
            except Exception:  # noqa: BLE001
                self.dropped += 1
                continue
            existing_titles.add(title)
            result.observations += 1
            result.notes.append(title)

        raw_intents = data.get("intents") or []
        if not isinstance(raw_intents, list):
            raw_intents = []
        for item in raw_intents[: self.max_intents]:
            if not isinstance(item, dict):
                self.dropped += 1
                continue
            action = Action(
                verb=str(item.get("verb") or "").strip(),
                target=str(item.get("target") or "").strip(),
                evidence_sink=str(item.get("evidence_sink") or "").strip(),
                success_criteria=str(item.get("success_criteria") or "").strip(),
            )
            if action.missing_fields() or not _valid_target(action.target):
                self.dropped += 1
                continue
            if action.target in existing_targets:
                continue
            source_ids = [
                str(fid) for fid in (item.get("from_facts") or [])
                if str(fid) in valid_fact_ids
            ]
            payload = {
                "verb": action.verb,
                "target": action.target,
                "evidence_sink": action.evidence_sink,
                "success_criteria": action.success_criteria,
                "created_by": "analyst-llm",
                "dimension": str(item.get("dimension") or ""),
                "from_facts": source_ids,
            }
            try:
                await board.propose_intent(payload)
            except Exception:  # noqa: BLE001
                self.dropped += 1
                continue
            existing_targets.add(action.target)
            result.intents += 1

        if result.accepted == 0 and self.dropped:
            raise LLMError(f"Analyst 的 {self.dropped} 条输出全部不合法")
        return result
