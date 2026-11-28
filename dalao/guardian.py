"""Guardian：八层确定性质量门。

设计原则来自文档 2.4 / 3.2：

    「把质量标准写进代码，不要写进 prompt。」

所以这里没有一行 LLM 调用，全部是正则、子串、谓词。规则可审计、可测试、
不依赖模型自觉。命中任意一层即返回，不再往下走。

判定结果三选一：

    accept    通过八层，接受为 vulnerability
    downgrade 降级为 phenomenon（保留在黑板上，后续可重新验证并升级）
    reject    拒绝（投机措辞 / 描述过短），保留但不出现在最终漏洞清单里
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Fact, FactStatus, now

# --------------------------------------------------------------------------
# 规则表
# --------------------------------------------------------------------------

# ① 垃圾洞关键词：命中即降级。共 34 条，覆盖中英文常见「对着配置念经」式发现。
JUNK_KEYWORDS: tuple[str, ...] = (
    "加固评分",
    "安全评分",
    "安全基线",
    "依赖版本",
    "版本过旧",
    "组件版本",
    "最佳实践",
    "合规要求",
    "安全配置检查",
    "建议升级",
    "建议开启",
    "建议修复",
    "配置不规范",
    "信息泄露风险",
    "存在风险",
    "潜在风险",
    "风险提示",
    "仅供参考",
    "待人工复核",
    "需人工确认",
    "加固建议",
    "待验证",
    "需进一步确认",
    "outdated dependency",
    "outdated component",
    "best practice",
    "compliance",
    "hardening",
    "security score",
    "weak configuration",
    "recommend upgrading",
    "manual review",
    "not confirmed",
    "theoretical risk",
)

# ② 自我声明未验证：自称需要主机、静态分析、没真正发请求。
SELF_UNVERIFIED_KEYWORDS: tuple[str, ...] = (
    "requires host",
    "require host",
    "static only",
    "static analysis only",
    "仅静态",
    "静态分析",
    "未实际请求",
    "未发送请求",
    "需主机验证",
    "需在主机侧",
    "没有实际验证",
    "未在运行时验证",
)

# ④ 投机措辞：直接拒绝。这些词出现说明 Agent 在猜。
SPECULATION_KEYWORDS: tuple[str, ...] = (
    "可能",
    "疑似",
    "或许",
    "也许",
    "大概率",
    "推测",
    "might",
    "maybe",
    "probably",
    "likely",
    "possibly",
    "presumably",
    "could be",
)

# ⑤ 条件句投机：出现「任意 X 都能 Y」式全称断言，但前提没被验证。
CONDITIONAL_SUBJECT = ("任意", "随便", "任何", "所有", "全部")
CONDITIONAL_PREDICATE = ("都能", "都可", "都会", "均可", "一概")

# 前提已满足的标记（出现则不算条件句投机）
PRECONDITION_KEYWORDS = (
    "前提已满足",
    "已确认前置",
    "已完成前置",
    "前置条件已满足",
)

# ③ 验证谓词：必须能同时看到「做了什么」和「观察到什么」。
ACTION_RE = re.compile(
    r"(发送|请求|注入|提交|构造|访问|调用|执行|重放|遍历|上传|下载|修改|替换|"
    r"\bGET\b|\bPOST\b|\bPUT\b|\bHEAD\b|\bOPTIONS\b|\bcurl\b|payload|fuzz)",
    re.IGNORECASE,
)
OBSERVE_RE = re.compile(
    r"(返回|响应|回显|状态码|\b[1-5]\d{2}\b|HTTP/1\.[01]|uid=|root:x|token|"
    r"长度|延时|耗时|sleep|弹窗|执行成功|写入成功|包含|出现)",
    re.IGNORECASE,
)

# ⑥ 描述过短
MIN_DETAIL_CHARS = 30


@dataclass(slots=True)
class Verdict:
    decision: str      # accept | downgrade | reject
    layer: int
    reason: str


# --------------------------------------------------------------------------
# 谓词
# --------------------------------------------------------------------------

def _has_verification_predicate(fact: Fact) -> bool:
    """第 ③ 层：证据里必须同时出现「动作」和「观察结果」。"""
    for evidence in fact.evidence:
        if not evidence.is_complete():
            continue
        blob = f"{evidence.action} {evidence.observed}"
        if ACTION_RE.search(blob) and OBSERVE_RE.search(blob):
            return True
    for step in fact.verification:
        if ACTION_RE.search(step) and OBSERVE_RE.search(step):
            return True
    return False


def _is_conditional_overclaim(text: str) -> bool:
    """第 ⑤ 层：「任意 X 都能 Y」但没有任何前提验证记录。"""
    if any(k in text for k in PRECONDITION_KEYWORDS):
        return False
    has_subject = any(k in text for k in CONDITIONAL_SUBJECT)
    has_predicate = any(k in text for k in CONDITIONAL_PREDICATE)
    return has_subject and has_predicate


# --------------------------------------------------------------------------
# 八层
# --------------------------------------------------------------------------

def evaluate(fact: Fact) -> Verdict:
    """对一条「漏洞声明」跑八层检测。

    只有 status == VULNERABILITY 的提交才需要过门：把配置观察当漏洞报，
    正是文档里点名要拦的行为。纯现象（phenomenon）如实记录即可。
    """
    if fact.status is not FactStatus.VULNERABILITY:
        return Verdict("accept", 0, "非漏洞声明，按现象保留")

    text = f"{fact.title}\n{fact.detail}"
    lowered = text.lower()

    # ① 垃圾洞关键词
    for keyword in JUNK_KEYWORDS:
        if keyword in lowered:
            return Verdict("downgrade", 1, f"命中垃圾洞关键词「{keyword}」")

    # ② 自我声明未验证
    if fact.requires_host:
        return Verdict("downgrade", 2, "自称 requires_host，未完成外部验证")
    for keyword in SELF_UNVERIFIED_KEYWORDS:
        if keyword in lowered:
            return Verdict("downgrade", 2, f"自称未验证「{keyword}」")

    # ③ 缺少验证谓词
    if not _has_verification_predicate(fact):
        return Verdict(
            "downgrade", 3, "缺少「我做了 X，观察到 Y」形式的验证谓词"
        )

    # ④ 投机措辞
    for keyword in SPECULATION_KEYWORDS:
        if keyword in lowered:
            return Verdict("reject", 4, f"投机措辞「{keyword}」")

    # ⑤ 条件句投机
    if _is_conditional_overclaim(text):
        return Verdict("downgrade", 5, "全称断言但前置条件未验证")

    # ⑥ 描述过短
    if len(fact.detail.strip()) < MIN_DETAIL_CHARS:
        return Verdict(
            "reject",
            6,
            f"描述过短（{len(fact.detail.strip())} < {MIN_DETAIL_CHARS} 字）",
        )

    # ⑦ 漏洞声明但缺少证据路径
    if not fact.evidence:
        return Verdict("downgrade", 7, "漏洞声明缺少任何证据路径")
    targets = [e.target for e in fact.evidence if e.target.strip()]
    if not targets:
        return Verdict("downgrade", 7, "证据缺少具体目标（URL / 参数 / 接口）")

    # ⑧ 全部通过
    return Verdict("accept", 8, "八层检测通过")


def apply(fact: Fact) -> Fact:
    """把判定结果写回 Fact。降级不删除 —— 文档明确要求保留以便后续升级。"""
    verdict = evaluate(fact)
    fact.guardian_layer = verdict.layer
    fact.guardian_reason = verdict.reason
    if verdict.decision == "reject":
        fact.status = FactStatus.REJECTED
    elif verdict.decision == "downgrade":
        fact.status = FactStatus.PHENOMENON
    fact.updated_at = now()
    return fact


def rules_table() -> list[dict[str, str]]:
    """给报告用的规则说明，避免报告里只剩结论没有依据。"""
    return [
        {"layer": "①", "check": "垃圾洞关键词（34 条）", "action": "降级"},
        {"layer": "②", "check": "自我声明未验证 / requires_host", "action": "降级"},
        {"layer": "③", "check": "缺少「我做了 X，观察到 Y」谓词", "action": "降级"},
        {"layer": "④", "check": "投机措辞（可能 / 疑似 / might）", "action": "拒绝"},
        {"layer": "⑤", "check": "条件句全称断言但前提未发生", "action": "降级"},
        {"layer": "⑥", "check": f"描述过短（< {MIN_DETAIL_CHARS} 字）", "action": "拒绝"},
        {"layer": "⑦", "check": "漏洞声明缺少证据路径", "action": "降级"},
        {"layer": "⑧", "check": "八层全部通过", "action": "接受"},
    ]
