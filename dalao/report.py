"""报告渲染：JSON（给机器）+ Markdown（给人）。

报告里刻意分三块，对应文档的「现象与漏洞分离」：

    漏洞  通过八层质量门，带可复核证据
    现象  被观察但未验证，或验证不足被降级
    被拒  投机措辞 / 描述过短，保留原文以便追溯

任何一条漏洞都必须能顺着 evidence 里的请求和响应复核，否则它就不该出现在这块。
"""

from __future__ import annotations

import time
from collections import Counter

from . import __version__, guardian
from .models import FactCategory, FactStatus, Severity

_SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_SEVERITY_LABEL = {
    Severity.CRITICAL: "严重",
    Severity.HIGH: "高危",
    Severity.MEDIUM: "中危",
    Severity.LOW: "低危",
    Severity.INFO: "信息",
}


def _fact_to_dict(fact) -> dict:
    return {
        "id": fact.id,
        "category": fact.category.value,
        "title": fact.title,
        "detail": fact.detail,
        "severity": fact.severity.value,
        "severity_label": _SEVERITY_LABEL.get(fact.severity, ""),
        "status": fact.status.value,
        "guardian_layer": fact.guardian_layer,
        "guardian_reason": fact.guardian_reason,
        "author": fact.author,
        "evidence": [e.model_dump() for e in fact.evidence],
        "verification": list(fact.verification),
        "meta": dict(fact.meta or {}),
        "created_at": fact.created_at,
    }


def _meta_brief(meta) -> str:
    """报告里的一行元信息：只给能帮人复核的字段。"""
    if not isinstance(meta, dict) or not meta:
        return ""
    parts: list[str] = []
    headers = meta.get("headers") or {}
    if isinstance(headers, dict) and headers:
        parts.append(
            "指纹 " + "，".join(f"{key}={value}" for key, value in headers.items())
        )
    keys = meta.get("json_keys") or []
    if isinstance(keys, list) and keys:
        parts.append("JSON 键 " + ", ".join(str(key) for key in keys[:12]))
    if meta.get("content_type"):
        parts.append(f"Content-Type={meta['content_type']}")
    if isinstance(meta.get("status"), int):
        parts.append(f"status={meta['status']}")
    if isinstance(meta.get("length"), int):
        parts.append(f"len={meta['length']}")
    return "；".join(parts)


def _identity_section(egress) -> dict:
    if egress is None:
        return {"count": 0, "identities": [], "real": 0, "health": {}}
    section = dict(egress.identities.summary())
    health = getattr(egress, "health", None)
    section["health"] = (
        health.summary()
        if health is not None
        else {"expired": [], "alive": [], "unknown": []}
    )
    return section


def _build_chains(facts, intents, limit: int = 30) -> list[dict]:
    """把 Intent 的 from_facts → result_facts 还原成攻击链。"""
    by_id = {fact.id: fact for fact in facts}
    chains: list[dict] = []
    for intent in intents:
        if not intent.from_facts:
            continue
        results = intent.result_facts or []
        if not results:
            continue
        chains.append(
            {
                "from": [
                    {"id": fid, "title": by_id[fid].title if fid in by_id else ""}
                    for fid in intent.from_facts
                ],
                "intent": {
                    "verb": intent.action.verb,
                    "target": intent.action.target,
                    "status": intent.status.value,
                },
                "to": [
                    {"id": fid, "title": by_id[fid].title if fid in by_id else ""}
                    for fid in results
                ],
            }
        )
        if len(chains) >= limit:
            break
    return chains


def build_report(store, scope=None, egress=None) -> dict:
    facts = store.list_facts(None, None, 100000)
    intents = store.list_intents(None, 100000)

    vulnerabilities = sorted(
        [f for f in facts if f.status is FactStatus.VULNERABILITY],
        key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), -f.created_at),
    )
    phenomena = [f for f in facts if f.status is FactStatus.PHENOMENON]

    def _rank(fact) -> tuple:
        # 「测过没中」的负样本和「发现了什么」都比普通入口事实重要
        important = fact.title.startswith(
            (
                "探测无发现",
                "鉴权对比无差异",
                "nuclei 未命中",
                "未执行",
                "未启用",
                "发现有效参数",
                "发现隐藏路径",
                "路径存在但被拒绝",
            )
        )
        return (fact.category == FactCategory.ENTRY and not important, fact.title)

    phenomena.sort(key=_rank)
    rejected = [f for f in facts if f.status is FactStatus.REJECTED]

    by_category: Counter[str] = Counter(f.category.value for f in facts)
    intents_by_status: Counter[str] = Counter(i.status.value for i in intents)

    return {
        "generated_at": time.time(),
        "tool": {"name": "dalao", "version": __version__},
        "engagement": {
            "name": getattr(scope, "engagement", "") if scope else "",
            "authorized_by": getattr(scope, "authorized_by", "") if scope else "",
            "allow_hosts": getattr(scope, "allow_hosts", []) if scope else [],
            "max_requests": getattr(scope, "max_requests", None) if scope else None,
        },
        "counts": {
            "facts": len(facts),
            "vulnerabilities": len(vulnerabilities),
            "phenomena": len(phenomena),
            "rejected": len(rejected),
            "intents": len(intents),
            "by_category": dict(by_category),
            "intents_by_status": dict(intents_by_status),
        },
        "traffic": {
            "requests_sent": getattr(egress, "used", 0) if egress else 0,
            "requests_denied": getattr(egress, "denied", 0) if egress else 0,
        },
        "identities": _identity_section(egress),
        "guardian_rules": guardian.rules_table(),
        "vulnerabilities": [_fact_to_dict(f) for f in vulnerabilities],
        "phenomena": [_fact_to_dict(f) for f in phenomena[:80]],
        "chains": _build_chains(facts, intents),
        "rejected_titles": [f.title for f in rejected[:20]],
        "intents": [
            {
                "id": i.id,
                "verb": i.action.verb,
                "target": i.action.target,
                "status": i.status.value,
                "owner": i.owner,
                "created_by": i.created_by,
                "from_facts": list(i.from_facts),
                "attempts": i.attempts,
                "dimension": i.dimension,
                "note": i.result_note,
            }
            for i in intents
        ],
    }


def render_markdown(report: dict) -> str:
    counts = report["counts"]
    lines: list[str] = []
    lines.append("# 大佬 漏洞挖掘报告")
    lines.append("")
    lines.append(f"- 生成时间：{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(report['generated_at']))}")
    lines.append(f"- 工具版本：{report['tool']['version']}")
    if report["engagement"]["name"]:
        lines.append(f"- 任务名称：{report['engagement']['name']}")
    if report["engagement"]["authorized_by"]:
        lines.append(f"- 授权凭据：{report['engagement']['authorized_by']}")
    lines.append(f"- 请求统计：发出 {report['traffic']['requests_sent']} 次，越界拒绝 {report['traffic']['requests_denied']} 次")
    rules = report.get("rules") or {}
    if rules:
        enabled = rules.get("enabled") or []
        disabled = rules.get("disabled") or []
        lines.append(f"- 规则：启用 {len(enabled)} 条" + (f"，禁用 {len(disabled)} 条" if disabled else ""))
        if disabled:
            lines.append(f"  禁用规则：{', '.join(disabled)}（这些检查本次未执行）")
    analyst = (report.get("run") or {}).get("analyst") or {}
    run = report.get("run") or {}
    gear = run.get("gear") or {}
    if gear:
        lines.append(
            f"- 工作挡位：{gear.get('gear', '-')}，Worker {run.get('workers', 1)}，"
            f"host {gear.get('rate_per_host_rps', '-')} rps，"
            f"预算 {gear.get('max_requests', '-')}"
        )
    if analyst.get("enabled"):
        lines.append(
            f"- 观察 Agent：调用 {analyst.get('calls', 0)} 次，"
            f"产出 {analyst.get('observations', 0)} 条观察 / "
            f"{analyst.get('intents', 0)} 个方向"
            + ("（已降级规则版）" if analyst.get("degraded") else "")
        )
    expired = (report.get("identities") or {}).get("health", {}).get("expired") or []
    if expired:
        detail = "、".join(
            f"{item.get('name')}（{item.get('reason') or item.get('status')}）"
            for item in expired
        )
        lines.append(
            f"- **身份失效**：{detail}。相关越权结论不可信——这不是「没有差异」，"
            f"而是「没测成」。请重新登录后更新 identities 文件再跑。"
        )
    lines.append("")

    lines.append("## 一、结果概览")
    lines.append("")
    lines.append("| 类别 | 数量 |")
    lines.append("| --- | --- |")
    lines.append(f"| 已确认漏洞 | {counts['vulnerabilities']} |")
    lines.append(f"| 现象（未验证/被降级） | {counts['phenomena']} |")
    lines.append(f"| 被拒（投机/过短） | {counts['rejected']} |")
    lines.append(f"| 方向总数 | {counts['intents']} |")
    lines.append("")

    lines.append("## 二、确认漏洞")
    lines.append("")
    if not report["vulnerabilities"]:
        lines.append("本轮没有通过八层质量门的发现。现象区里可能有值得人工复核的线索。")
        lines.append("")
    for index, fact in enumerate(report["vulnerabilities"], start=1):
        lines.append(f"### {index}. [{fact['severity_label']}] {fact['title']}")
        lines.append("")
        lines.append(f"- 维度：`{fact['category']}`")
        lines.append(f"- 质量门：第 {fact['guardian_layer']} 层（{fact['guardian_reason']}）")
        meta_line = _meta_brief(fact.get("meta"))
        if meta_line:
            lines.append(f"- 元信息：{meta_line}")
        lines.append("")
        lines.append(fact["detail"])
        lines.append("")
        for evidence in fact["evidence"]:
            lines.append("```")
            if evidence.get("request"):
                lines.append(evidence["request"])
            if evidence.get("response"):
                lines.append(f"--> {evidence['response']}")
            lines.append("```")
            lines.append(
                f"动作：{evidence.get('action', '')} | 目标：{evidence.get('target', '')} | 观察：{evidence.get('observed', '')}"
            )
            lines.append("")
        if fact.get("verification"):
            lines.append("复核步骤：")
            lines.append("")
            for step in fact["verification"]:
                lines.append(step)
            lines.append("")

    lines.append("## 三、攻击链")
    lines.append("")
    if not report["chains"]:
        lines.append("本轮没有形成「事实 → 方向 → 新事实」的完整链路。")
    for chain in report["chains"]:
        sources = " + ".join(f"`{item['id']}`" for item in chain["from"])
        targets = "，".join(item["title"] for item in chain["to"] if item["title"])
        lines.append(
            f"- {sources} → **{chain['intent']['verb']} "
            f"{chain['intent']['target']}** → {targets or '（无产出）'}"
        )
    lines.append("")

    lines.append("## 四、现象（未升级为漏洞）")
    lines.append("")
    if not report["phenomena"]:
        lines.append("无。")
    for fact in report["phenomena"]:
        meta_line = _meta_brief(fact.get("meta"))
        suffix = f" ｜ {meta_line}" if meta_line else ""
        lines.append(
            f"- `{fact['category']}` {fact['title']} —— "
            f"{fact['guardian_reason'] or '等待验证'}{suffix}"
        )
        # 越权/多步链现象也把证据与复核步骤摊开，避免「只有一句结论」
        if fact.get("category") in ("authz", "lifecycle") and (
            fact.get("verification") or fact.get("evidence")
        ):
            for evidence in fact.get("evidence", [])[:4]:
                identity = evidence.get("identity") or "anon"
                lines.append(
                    f"  - 证据（{identity}）：{evidence.get('action', '')} → "
                    f"{evidence.get('observed', '')}"
                )
            for step in fact.get("verification", [])[:5]:
                lines.append(f"  - 复核：{step}")
    lines.append("")

    lines.append("## 五、被质量门拒绝的提交")
    lines.append("")
    if not report["rejected_titles"]:
        lines.append("无。")
    else:
        for title in report["rejected_titles"]:
            lines.append(f"- {title}")
    lines.append("")

    lines.append("## 六、质量门规则")
    lines.append("")
    lines.append("| 层 | 检查 | 命中处理 |")
    lines.append("| --- | --- | --- |")
    for rule in report["guardian_rules"]:
        lines.append(f"| {rule['layer']} | {rule['check']} | {rule['action']} |")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("本报告中的每条漏洞都可按证据区里的请求/响应复核。未复核前请勿对外引用。")
    return "\n".join(lines) + "\n"
