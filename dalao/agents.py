"""双 Agent：Reason 负责收敛，Metacog 负责挑刺。

文档 3.3 的判断：一次 LLM 调用无法同时完成「按部就班挖」和「跳出去找盲区」
这两件互相冲突的事，所以拆成两个独立上下文。

这里两个 Agent 都是**确定性实现**，不依赖模型：

    Reason  ：按十维顺序推进 + 把已发现的带参入口推成 probe 方向
    Metacog ：五条正交策略，输出必须是可执行四元组，缺字段即丢弃

以后换真模型时，只需要替换这两个类里的决策函数，黑板协议一行不用改。
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from .llm import LLMClient, LLMError, extract_json_object
from .models import VERBS, Action
from .surfaces import DIMENSION_BY_KEY


# 这些后缀不值得单独探一次（静态资源）
STATIC_SUFFIXES = (
    ".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif",
    ".svg", ".ico", ".woff", ".woff2", ".ttf", ".webp",
)

# 这些路径通常承载表单/输入，值得优先做一次 inspect（会触发 forms 检查）。
FORM_HINTS = ("feedback", "contact", "login", "comment", "search", "subscribe")


def _authz_score(url: str) -> int:
    """跨身份对比的优先级：数值越小越先打。

    特权路径 > 带查询串 > 用户/订单类接口 > 其它。
    """
    parts = urlsplit(url)
    path = (parts.path or "").lower()
    score = 100
    if any(
        hint in path
        for hint in ("admin", "manage", "internal", "debug", "console", "system")
    ):
        score -= 60
    if parts.query:
        score -= 20
    if any(
        hint in path
        for hint in ("user", "account", "order", "inbox", "profile", "api")
    ):
        score -= 10
    return score


def _params_score(url: str) -> int:
    """参数发现的优先级：检索/列表类接口最可能有隐藏参数。

    与跨身份对比的排序刻意不同——特权接口通常要登录，参数注入价值反而低。
    """
    parts = urlsplit(url)
    path = (parts.path or "").lower()
    score = 100
    if any(
        hint in path
        for hint in ("search", "query", "filter", "list", "find", "lookup", "query")
    ):
        score -= 60
    if "api" in path:
        score -= 15
    if any(
        hint in path
        for hint in ("admin", "manage", "internal", "debug", "console", "system")
    ):
        score += 30
    return score


def _proposal(
    action: Action,
    author: str,
    dimension: str = "",
    from_facts: list[str] | None = None,
) -> dict:
    return {
        "verb": action.verb,
        "target": action.target,
        "evidence_sink": action.evidence_sink,
        "success_criteria": action.success_criteria,
        "created_by": author,
        "dimension": dimension,
        "from_facts": list(from_facts or []),
    }


async def _try_propose(board, payload: dict) -> bool:
    """投放一个方向。

    调度器对四元组缺字段会返回 422；一条方向非法不应该让整轮扫描崩掉，
    所以这里吞掉异常并返回 False，由调用方决定是否统计。
    """
    try:
        await board.propose_intent(payload)
        return True
    except Exception:  # noqa: BLE001
        return False


class ReasonAgent:
    """收敛：优先补齐没碰过的维度，其次把新入口推成探测方向。"""

    def __init__(self) -> None:
        self.identities = None
        self.params_enabled = False

    async def propose(self, board, base_url: str = "") -> int:
        before = len(await board.list_intents("open", limit=500))

        coverage = await board.coverage()

        # 1) 未覆盖维度：一轮最多推进三个，避免把预算一次灌满
        seeded = 0
        for row in coverage["dimensions"]:
            if row["covered"]:
                continue
            dimension = DIMENSION_BY_KEY.get(row["key"])
            if dimension is None:
                continue
            for action in dimension.seeds:
                await _try_propose(board, _proposal(action, "reason", dimension.key))
            seeded += 1
            if seeded >= 3:
                break

        # 2) 已发现的带参入口 -> probe。只挑带查询串的，否则会被静态资源淹掉；
        #    再按「黑板里已有的 target」过滤，避免反复推同一个入口把预算耗光。
        existing = await board.list_intents(None, limit=1000)
        known = {item.get("action", {}).get("target", "") for item in existing}
        facts = await board.list_facts(category="entry", limit=200)
        pushed = 0
        # 按发现顺序（旧→新）走：初始爬取得到的入口最该先探，
        # 用新→旧会一直追着最新探测结果跑，早期入口永远轮不到。
        for fact in facts:
            if pushed >= 4:
                break
            evidence = fact.get("evidence") or []
            target = evidence[0].get("target", "") if evidence else ""
            parts = urlsplit(target)
            path = parts.path or "/"
            # 无查询串的路径也值得探（/feedback、/session、/api/xxx 都可能带判定点），
            # 但静态资源跳过，根路径已经在种子方向里了。
            if path.lower().endswith(STATIC_SUFFIXES):
                continue
            if "?" not in target and path == "/":
                continue
            if parts.query:
                path = f"{path}?{parts.query}"
            probe_target = f"GET {path}"
            if probe_target in known:
                continue
            action = Action(
                verb="probe",
                target=probe_target,
                evidence_sink="evidence/probe",
                success_criteria="对该入口的参数完成一次注入检查",
            )
            if action.missing_fields():
                continue
            source_id = fact.get("id", "")
            await _try_propose(
                board,
                _proposal(
                    action, "reason", "entry", [source_id] if source_id else []
                ),
            )
            known.add(probe_target)
            pushed += 1

        # 2.5) 表单/输入类入口优先 inspect：forms 检查只在 inspect 页面时运行。
        # 注意：默认基线不因该启发式改变；它只在已有入口事实中挑选，不新增固定 seed。
        form_pushed = 0
        for fact in facts:
            if form_pushed >= 3:
                break
            evidence = fact.get("evidence") or []
            target_url = evidence[0].get("target", "") if evidence else ""
            parts = urlsplit(target_url)
            path = (parts.path or "").lower()
            if not any(hint in path for hint in FORM_HINTS):
                continue
            inspect_target = f"GET {parts.path or '/'}"
            if parts.query:
                inspect_target += f"?{parts.query}"
            if inspect_target in known:
                continue
            action = Action(
                verb="probe",
                target=inspect_target,
                evidence_sink="evidence/probe",
                success_criteria="对表单/输入入口完成一次 inspect 与 forms 检查",
            )
            if action.missing_fields():
                continue
            source_id = fact.get("id", "")
            await _try_propose(
                board,
                _proposal(
                    action, "reason", "client_sink", [source_id] if source_id else []
                ),
            )
            known.add(inspect_target)
            form_pushed += 1

        # 3) 配了身份时，对已发现的入口做跨身份对比
        if self.identities is not None and self.identities.real():
            authz_targets = {
                item.get("action", {}).get("target", "") for item in existing
            }
            candidates: list[tuple[int, str]] = []
            for fact in facts:
                evidence = fact.get("evidence") or []
                target_url = evidence[0].get("target", "") if evidence else ""
                parts = urlsplit(target_url)
                path = parts.path or ""
                if parts.query:
                    path = f"{path}?{parts.query}"
                if not path or path == "/":
                    continue
                authz_target = f"authz:{path}"
                if authz_target in authz_targets:
                    continue
                candidates.append((_authz_score(target_url), authz_target))

            # 先打高价值入口：特权路径 > 带查询串 > 用户/订单类接口
            candidates.sort(key=lambda item: item[0])
            for _score, authz_target in candidates[:4]:
                action = Action(
                    verb="verify",
                    target=authz_target,
                    evidence_sink="evidence/authz",
                    success_criteria="跨身份对比无可判定差异，或命中越权",
                )
                if action.missing_fields():
                    continue
                await _try_propose(board, _proposal(action, "reason", "authz"))

        # 4) 参数发现：对已发现入口试隐藏参数
        if getattr(self, "params_enabled", False):
            params_targets = {
                item.get("action", {}).get("target", "") for item in existing
            }
            ranked_params: list[tuple[int, str]] = []
            for fact in facts:
                evidence = fact.get("evidence") or []
                target_url = evidence[0].get("target", "") if evidence else ""
                parts = urlsplit(target_url)
                path = parts.path or ""
                if not path or path == "/":
                    continue
                if path.lower().endswith(STATIC_SUFFIXES):
                    continue
                marker = f"params:{path}"
                if marker in params_targets:
                    continue
                ranked_params.append((_params_score(target_url), marker))

            ranked_params.sort(key=lambda item: item[0])
            for _score, marker in ranked_params[:3]:
                action = Action(
                    verb="fuzz",
                    target=marker,
                    evidence_sink="evidence/params",
                    success_criteria="找到被后端使用的参数，或确认无隐藏参数",
                )
                if action.missing_fields():
                    continue
                await _try_propose(board, _proposal(action, "reason", "entry"))

        after = len(await board.list_intents("open", limit=500))
        return max(0, after - before)


class MetacogAgent:
    """发散：五条与主策略正交的方向，一条都产不出就算这一轮无事可做。"""

    # ---- 策略 1：实现假设 ---------------------------------------------
    def _implementation_assumption(self) -> list[Action]:
        return [
            Action(
                verb="probe",
                target="GET /actuator/env /graphql /console /manager/html",
                evidence_sink="evidence/metacog",
                success_criteria="逐个记录状态码，非 404 的方向继续验证",
            )
        ]

    # ---- 策略 2：跨维度组合 -------------------------------------------
    def _cross_dimension(self) -> list[Action]:
        return [
            Action(
                verb="mutate",
                target="POST /search?q=1",
                evidence_sink="evidence/metacog",
                success_criteria="POST 与 GET 的处理是否一致（解析层差异）",
            ),
            Action(
                verb="mutate",
                target="POST /user?id=1",
                evidence_sink="evidence/metacog",
                success_criteria="写方法与读方法是否共用同一套鉴权",
            ),
        ]

    # ---- 策略 3：单点变体 ---------------------------------------------
    def _single_point_variant(self, facts: list[dict]) -> list[Action]:
        actions: list[Action] = []
        seen: set[str] = set()
        for fact in facts:
            for evidence in fact.get("evidence") or []:
                target = evidence.get("target", "")
                if "?" not in target or target in seen:
                    continue
                seen.add(target)
                parts = urlsplit(target)
                path = parts.path or "/"
                if len(actions) >= 2:
                    return actions
                actions.append(
                    Action(
                        verb="mutate",
                        target=f"GET {path}?id=2",
                        evidence_sink="evidence/metacog",
                        success_criteria="同一入口换 id 后是否返回他人数据",
                    )
                )
        return actions

    # ---- 策略 4：完整性质疑 -------------------------------------------
    def _completeness_doubt(self, facts: list[dict]) -> list[Action]:
        actions: list[Action] = []
        for fact in facts:
            if fact.get("status") != "phenomenon":
                continue
            if fact.get("category") not in ("authz", "data_exposure"):
                continue
            evidence = fact.get("evidence") or []
            target = evidence[0].get("target", "") if evidence else ""
            if not target:
                continue
            action = Action(
                verb="verify",
                target=f"GET {urlsplit(target).path or '/'}",
                evidence_sink="evidence/metacog",
                success_criteria="换一个身份/参数复核，确认是鉴权缺失还是仅未触发",
            )
            if not action.missing_fields():
                actions.append(action)
            if len(actions) >= 2:
                break
        return actions

    # ---- 策略 5：业务价值反推 -----------------------------------------
    def _business_value_abuse(self) -> list[Action]:
        return [
            Action(
                verb="mutate",
                target="GET /user?id=999999",
                evidence_sink="evidence/metacog",
                success_criteria="越界 id 是否返回 500 或直接泄露他人数据",
            )
        ]

    async def propose(self, board, base_url: str = "") -> int:
        before = len(await board.list_intents("open", limit=500))

        facts = await board.list_facts(limit=300)
        actions: list[Action] = []
        actions.extend(self._implementation_assumption())
        actions.extend(self._cross_dimension())
        actions.extend(self._single_point_variant(facts))
        actions.extend(self._completeness_doubt(facts))
        actions.extend(self._business_value_abuse())

        dropped = 0
        sources = [facts[-1]["id"]] if facts and facts[-1].get("id") else []
        for action in actions:
            if action.missing_fields():
                dropped += 1
                continue
            await _try_propose(
                board, _proposal(action, "metacog", "", sources)
            )

        after = len(await board.list_intents("open", limit=500))
        return max(0, after - before)


# --------------------------------------------------------------------------
# 模型驱动的规划器
# --------------------------------------------------------------------------

_TARGET_RE = re.compile(
    r"^(?:(?:GET|HEAD|POST|OPTIONS)\s+/\S*|"
    r"(?:js|scan|authz|chain|params|dirb|nuclei|browser):\S+)$",
    re.IGNORECASE,
)


def _valid_target(target: str) -> bool:
    return bool(_TARGET_RE.match((target or "").strip()))


REASON_SYSTEM = """你是一次**已授权** Web 黑盒漏洞挖掘的规划器。
你只决定「下一步验证什么」，不执行、不发请求、不判断漏洞真伪。

硬性要求：
1. target 必须符合以下语法之一，否则该方向会被丢弃：
   <METHOD> <path>   METHOD 只能是 GET/HEAD/POST/OPTIONS，path 以 / 开头，可带查询串
   js:extract        从首页 JS 里提取端点
   scan:auto         对目标主机做端口扫描（需 scope 允许）
   authz:<path> / chain:<path> / params:<path>  仅当对应能力已开启时使用
2. 每条方向必须给全四个字段：verb / target / evidence_sink / success_criteria
   verb 只能是：{verbs}
3. 一次最多给 {max_intents} 条，按价值排序；不要与「开放方向」重复
4. 只输出 JSON，不要 markdown 围栏，不要任何解释文字

没有值得验证的方向时：
{{"stop": true, "note": "为什么现在没有方向"}}

有方向时：
{{"intents": [{{"verb": "probe", "target": "GET /search?q=test",
  "evidence_sink": "evidence/probe",
  "success_criteria": "响应中原样回显且未被编码"}}],
 "note": "一句话说明为什么先打这里"}}"""

METACOG_SYSTEM = """你是一次**已授权** Web 黑盒漏洞挖掘的「元认知」规划器。
主规划器一直在收敛，你负责挑它看不见的结构性盲区。

用这五种正交策略之一生成方向：
1. 业务价值反推：假设最高收益被滥用（改了别人订单、拿到管理员权限），反推哪条路最可能通
2. 实现假设：按框架/中间件的默认行为猜（Actuator、GraphQL、调试端口、默认口令）
3. 跨维度组合：把两个已覆盖维度拼起来（入口 × 方法、鉴权 × 上传）
4. 单点变体：对已知入口换参数名、换方法、换编码
5. 完整性质疑：那些被标成「现象」的结论，是真验证过，还是仅没触发报错？

输出约束与主规划器完全一致：target 语法（METHOD path / js:extract / scan:auto /
authz:<path> / chain:<path> / params:<path>）、四元组必须齐全、最多 {max_intents} 条、
只输出 JSON。
{{"stop": true, "note": "盲区理由"}} 或 {{"intents": [...], "note": "..."}}"""


def _meta_text(meta) -> str:
    """把 Fact.meta 压成一行给模型看：指纹 + JSON 键，不露值。"""
    if not isinstance(meta, dict) or not meta:
        return ""
    parts: list[str] = []
    headers = meta.get("headers") or {}
    if isinstance(headers, dict):
        fingerprints = [
            f"{key}={value}"
            for key, value in headers.items()
            if key != "Set-Cookie" and value
        ]
        cookie_names = headers.get("Set-Cookie")
        if cookie_names:
            fingerprints.append(f"Set-Cookie 名={cookie_names}")
        if fingerprints:
            parts.append("指纹 " + "，".join(fingerprints))
    keys = meta.get("json_keys") or []
    if isinstance(keys, list) and keys:
        parts.append("JSON 键 " + ", ".join(str(key) for key in keys[:12]))
    content_type = meta.get("content_type")
    if content_type:
        parts.append(f"ct={content_type}")
    status = meta.get("status")
    length = meta.get("length")
    if isinstance(status, int):
        parts.append(f"status={status}")
    if isinstance(length, int):
        parts.append(f"len={length}")
    return "；".join(parts)


async def _snapshot_text(
    board, base_url: str, *, fact_limit: int = 40, identities=None
) -> str:
    facts = await board.list_facts(limit=300)
    intents = await board.list_intents(limit=300)
    coverage = await board.coverage()

    lines: list[str] = [f"## 目标\n{base_url or '(未指定)'}"]

    if identities is not None:
        real = identities.real()
        if real:
            lines.append("\n## 可用身份（可在 target 前加 @名字 指定）")
            for item in real:
                lines.append(f"- @{item.name}（role={item.role}）")
            lines.append("- 不加前缀即匿名（anon）")
            lines.append("- 跨身份对比可用 authz:<path> 作为 target")

    covered = coverage.get("dimensions", [])
    if covered:
        lines.append("\n## 十维覆盖")
        for row in covered:
            state = "已覆盖" if row.get("covered") else "未覆盖"
            lines.append(
                f"- {row.get('label', row.get('key'))}: {state}"
                f"（{row.get('done', 0)} 个方向完成，{row.get('facts', 0)} 条事实）"
            )

    vulns = [f for f in facts if f.get("status") == "vulnerability"]
    if vulns:
        lines.append("\n## 已确认漏洞（不要重复验证）")
        for fact in vulns[:10]:
            lines.append(
                f"- [{fact.get('severity')}] {fact.get('title')}"
                f" — {(fact.get('detail') or '')[:120]}"
            )

    open_intents = [i for i in intents if i.get("status") == "open"]
    if open_intents:
        lines.append("\n## 开放方向（已有人在做，不要重复提）")
        for intent in open_intents[:10]:
            action = intent.get("action", {})
            lines.append(f"- {action.get('verb')} {action.get('target')}")

    recent = [f for f in facts if f.get("status") == "phenomenon"][-fact_limit:]
    if recent:
        lines.append("\n## 事实摘要（最近若干条）")
        for fact in recent:
            detail = (fact.get("detail") or "").replace("\n", " ")[:100]
            lines.append(f"- ({fact.get('category')}) {fact.get('title')} — {detail}")
            meta_line = _meta_text(fact.get("meta"))
            if meta_line:
                lines.append(f"  meta: {meta_line}")

    return "\n".join(lines)


class _LLMPlannerBase:
    role = "reason"
    system_template = REASON_SYSTEM

    def __init__(
        self,
        llm: LLMClient,
        *,
        max_intents: int = 3,
        temperature: float = 0.2,
        identities=None,
    ) -> None:
        self.llm = llm
        self.max_intents = max_intents
        self.temperature = temperature
        self.identities = identities
        self.calls = 0
        self.dropped = 0
        self.skipped_duplicates = 0
        self.last_note = ""

    def _system(self) -> str:
        return self.system_template.format(
            max_intents=self.max_intents, verbs="/".join(VERBS)
        )

    async def propose(self, board, base_url: str = "") -> int:
        before = len(await board.list_intents("open", limit=500))

        context = await _snapshot_text(board, base_url, identities=self.identities)
        messages = [
            {"role": "system", "content": self._system()},
            {"role": "user", "content": context},
        ]
        reply = await self.llm.complete(messages, temperature=self.temperature)
        self.calls += 1

        try:
            data = extract_json_object(reply.text)
        except ValueError as exc:
            raise LLMError(f"模型输出不是合法 JSON: {exc}") from exc

        if data.get("stop") is True:
            self.last_note = str(data.get("note", ""))[:200]
            return 0

        raw = data.get("intents")
        if not isinstance(raw, list):
            raise LLMError("模型输出缺少 intents 数组")

        self.last_note = str(data.get("note", ""))[:200]
        existing = await board.list_intents(None, limit=1000)
        known = {
            (
                str((item.get("action") or {}).get("verb", "")).strip(),
                str((item.get("action") or {}).get("target", "")).strip(),
            )
            for item in existing
        }
        accepted = 0
        rejected = 0
        for item in raw[: self.max_intents]:
            if not isinstance(item, dict):
                rejected += 1
                continue
            action = Action(
                verb=str(item.get("verb", "")).strip(),
                target=str(item.get("target", "")).strip(),
                evidence_sink=str(item.get("evidence_sink", "")).strip(),
                success_criteria=str(item.get("success_criteria", "")).strip(),
            )
            if action.missing_fields() or not _valid_target(action.target):
                rejected += 1
                continue
            key = (action.verb, action.target)
            if key in known:
                # 同一 verb+target 已经在黑板上出现过：不重复花预算。
                self.skipped_duplicates += 1
                continue
            dimension = str(item.get("dimension", "")).strip()
            await _try_propose(
                board, _proposal(action, f"{self.role}-llm", dimension)
            )
            known.add(key)
            accepted += 1

        self.dropped += rejected
        if accepted == 0 and rejected:
            # 有输出但全部不合法：说明模型没按契约来，交给上层降级
            raise LLMError(f"模型给出的 {rejected} 条方向全部不合法")

        after = len(await board.list_intents("open", limit=500))
        return max(0, after - before)


class LLMReasonAgent(_LLMPlannerBase):
    role = "reason"
    system_template = REASON_SYSTEM


class LLMMetacogAgent(_LLMPlannerBase):
    role = "metacog"
    system_template = METACOG_SYSTEM

    def __init__(
        self, llm, *, max_intents: int = 2, temperature: float = 0.4, identities=None
    ) -> None:
        super().__init__(
            llm,
            max_intents=max_intents,
            temperature=temperature,
            identities=identities,
        )
