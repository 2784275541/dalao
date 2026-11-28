"""漏洞类覆盖矩阵：按「类」而不是按「十维」统计能力。

状态只说明工程覆盖，不代表目标上一定存在或不存在：

    implemented  有一等检查/工具，能独立判定或给出可复核证据
    partial      有部分能力，需要外部工具/人工补最后一步
    external     依赖 nuclei 等外部模板，命中后仍需本地复核
    missing      没有对应检查/工具
"""

from __future__ import annotations

from dataclasses import dataclass

from .checks import check_registry, effective_id


@dataclass(frozen=True, slots=True)
class CoverageRow:
    key: str
    label: str
    status: str
    checks: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()
    note: str = ""

    def as_dict(self) -> dict:
        return {
            "key": self.key,
            "label": self.label,
            "status": self.status,
            "checks": list(self.checks),
            "tools": list(self.tools),
            "note": self.note,
        }


ROWS: tuple[CoverageRow, ...] = (
    CoverageRow("xss_reflected", "反射型 XSS", "implemented", ("xss_reflect",), note="HTML 上下文标记串"),
    CoverageRow("xss_stored", "存储型 XSS", "missing", note="需要浏览器/持久化写入 harness"),
    CoverageRow("xss_dom_runtime", "DOM XSS（运行时）", "partial", ("dom_xss_static",), ("browser",), "静态 + 浏览器快照，尚无 taint 执行"),
    CoverageRow("sqli_error", "报错型 SQLi", "implemented", ("sqli_error",)),
    CoverageRow("sqli_blind", "盲/时间/Union SQLi", "missing", note="需要时间/布尔/Union 判定器"),
    CoverageRow("nosqli", "NoSQLi", "missing"),
    CoverageRow("command_injection", "命令注入", "missing", note="需要回显/时间/OOB 判定"),
    CoverageRow("ssti", "模板注入", "missing"),
    CoverageRow("xxe", "XXE", "missing", note="需要 OOB/文件回显"),
    CoverageRow("deserialization", "反序列化", "missing"),
    CoverageRow("traversal", "路径穿越", "implemented", ("path_traversal",)),
    CoverageRow("ssrf", "SSRF", "implemented", ("ssrf_canary",), ("web",), "canary；OOB 可选"),
    CoverageRow("open_redirect", "开放重定向", "missing"),
    CoverageRow("csrf", "CSRF", "missing"),
    CoverageRow("cors", "CORS 配置错误", "missing"),
    CoverageRow("host_header", "Host header / 缓存", "missing"),
    CoverageRow("smuggling", "请求走私", "partial", tools=("raw",), note="原始 HTTP 探测，需人工判差异"),
    CoverageRow("upload", "文件上传", "partial", tools=("probe",), note="接受面探测，不判可执行"),
    CoverageRow("race", "竞态/业务逻辑", "partial", tools=("probe",), note="并发分布，需业务语义"),
    CoverageRow("authz", "越权/IDOR", "implemented", tools=("authz", "chain"), note="矩阵 + 归属链"),
    CoverageRow("auth_session", "会话/JWT", "implemented", ("cookie_flags", "jwt_decode", "jwt_weak_secret")),
    CoverageRow("auth_flow", "OAuth/多步登录", "partial", note="authflow CLI：流程 runner，OAuth/SAML 适配待补"),
    CoverageRow("graphql", "GraphQL", "missing"),
    CoverageRow("websocket", "WebSocket", "partial", tools=("raw",), note="握手 + 单帧，业务鉴权待补"),
    CoverageRow("components", "组件/CVE", "partial", ("components",), ("nuclei",), "版本现象 + 模板外部复核"),
    CoverageRow("sensitive_files", "敏感文件/配置", "implemented", ("sensitive_files",)),
    CoverageRow("pii", "PII 暴露", "implemented", ("pii_exposure",)),
    CoverageRow("admin_panel", "管理面暴露", "implemented", ("admin_panel",)),
    CoverageRow("js_secrets", "JS 密钥/端点", "partial", tools=("js",), note="静态候选，需确认"),
    CoverageRow("subdomain", "子域/云资产", "missing"),
)


def matrix() -> list[CoverageRow]:
    return list(ROWS)


def summary() -> dict:
    counts: dict[str, int] = {}
    for row in ROWS:
        counts[row.status] = counts.get(row.status, 0) + 1
    return {
        "total": len(ROWS),
        "counts": counts,
        "rows": [row.as_dict() for row in ROWS],
    }


def validate_against_registry() -> list[str]:
    """检查矩阵里引用的 check 是否真实存在；防止文档/清单漂移。"""
    messages: list[str] = []
    ids = {effective_id(spec) for spec in check_registry.all()}
    for row in ROWS:
        for check in row.checks:
            if check not in ids:
                messages.append(f"ERROR: {row.key} 引用了不存在的检查 {check}")
    return messages
