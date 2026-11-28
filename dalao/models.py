"""黑板原语：Fact / Intent / Hint，以及 Action 四元组。

三类原语形成闭环：

    Fact 产生 Intent -> Intent 被认领执行 -> 执行产生新 Fact -> 再衍生新 Intent

所有模型都用 pydantic v2，好处是：落库是 JSON、过 HTTP 是 JSON、
Worker 崩了重启后能原样还原，不依赖任何进程内状态。
"""

from __future__ import annotations

import hashlib
import time
import uuid
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


def now() -> float:
    return time.time()


# --------------------------------------------------------------------------
# 枚举
# --------------------------------------------------------------------------

class FactCategory(str, Enum):
    """十维攻击面，对应文档里的十维表（已替换为 Web 场景）。

    文档维度            本项目维度
    ① 本地通道      ->  entry          入口与路由
    ② 网络监听      ->  service        暴露服务与端口
    ③ 提权路径      ->  authz          越权路径
    ④ 文件/路径信任 ->  file_trust     文件与路径
    ⑤ Electron/Web  ->  client_sink    前端与浏览器层
    ⑥ 协议/解析器   ->  parser         协议与解析器
    ⑦ 供应链        ->  supply         供应链与组件
    ⑧ 凭证/密钥     ->  credential     凭证与会话
    ⑨ 设备能力/隐私 ->  data_exposure  数据暴露与隐私
    ⑩ 生命周期      ->  lifecycle      业务逻辑与生命周期
    """

    ENTRY = "entry"
    SERVICE = "service"
    AUTHZ = "authz"
    FILE_TRUST = "file_trust"
    CLIENT_SINK = "client_sink"
    PARSER = "parser"
    SUPPLY = "supply"
    CREDENTIAL = "credential"
    DATA_EXPOSURE = "data_exposure"
    LIFECYCLE = "lifecycle"


class FactStatus(str, Enum):
    # 现象：被观察到了，但没通过外部验证。允许长期留在黑板上。
    PHENOMENON = "phenomenon"
    # 漏洞：通过 Guardian 八层检测，带可复核证据。
    VULNERABILITY = "vulnerability"
    # 被拒：投机措辞或描述过短，不进入报告，但保留以便追溯。
    REJECTED = "rejected"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IntentStatus(str, Enum):
    OPEN = "open"
    CLAIMED = "claimed"
    DONE = "done"
    FAILED = "failed"
    DROPPED = "dropped"


# 动作动词白名单。Metacog 的四元组 verb 必须落在这个集合里，否则直接丢弃。
VERBS: tuple[str, ...] = (
    "recon",    # 信息收集
    "crawl",    # 爬取
    "scan",     # 端口/服务扫描（外部工具）
    "probe",    # 单点探测
    "mutate",   # 变异参数/方法
    "fuzz",     # 批量变体
    "replay",   # 重放
    "inject",   # 注入 payload
    "forge",    # 伪造请求/身份
    "bypass",   # 绕过校验
    "verify",   # 复核已有现象
)


# --------------------------------------------------------------------------
# 证据
# --------------------------------------------------------------------------

class Evidence(BaseModel):
    """一条可复核的证据。

    文档第 ③ 条检查要求「我做了 X，观察到 Y」，所以拆成 action / observed
    两个必填语义字段，Guardian 会分别做正则匹配。
    """

    model_config = ConfigDict(extra="forbid")

    action: str = ""          # 我做了什么：发送 / 注入 / 遍历 ...
    target: str = ""          # 对谁做的：URL、参数名、接口路径
    observed: str = ""        # 观察到什么：状态码、回显、延时、报错
    request: str = ""         # 原始请求（脱敏后），供人工复核
    response: str = ""        # 响应片段，供人工复核
    identity: str = ""        # 用哪个身份做的（只记名字，绝不记凭证）

    def is_complete(self) -> bool:
        return bool(self.action.strip() and self.observed.strip())


# --------------------------------------------------------------------------
# 动作四元组
# --------------------------------------------------------------------------

class Action(BaseModel):
    """Metacog 输出必须满足的结构：缺字段即丢弃。"""

    model_config = ConfigDict(extra="forbid")

    verb: str = ""
    target: str = ""
    evidence_sink: str = ""
    success_criteria: str = ""

    def missing_fields(self) -> list[str]:
        missing: list[str] = []
        if self.verb not in VERBS:
            missing.append("verb")
        if not self.target.strip():
            missing.append("target")
        if not self.evidence_sink.strip():
            missing.append("evidence_sink")
        if not self.success_criteria.strip():
            missing.append("success_criteria")
        return missing

    @property
    def key(self) -> str:
        """用于去重：同一动作不应被反复投放。"""
        raw = "|".join(
            [self.verb, self.target.strip(), self.success_criteria.strip()]
        )
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


# --------------------------------------------------------------------------
# 原语
# --------------------------------------------------------------------------

class Fact(BaseModel):
    """客观观察。board 上最重要的一类数据。"""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("f"))
    category: FactCategory = FactCategory.ENTRY

    title: str = ""
    detail: str = ""

    severity: Severity = Severity.INFO
    status: FactStatus = FactStatus.PHENOMENON

    evidence: list[Evidence] = Field(default_factory=list)
    # 自由文本的验证步骤，例如 ["发送 q=<script>alert(1)</script> 后响应原样回显"]
    verification: list[str] = Field(default_factory=list)

    # 结构化元信息（E2）：content_type / status / length / headers 摘要 / JSON 键。
    # 只放「能帮人/模型判断这是什么」的字段，凭证与响应体原文永远不进这里。
    meta: dict[str, Any] = Field(default_factory=dict)

    # 自称需要主机侧才能验证 —— Guardian 第 ② 层直接降级
    requires_host: bool = False

    author: str = ""
    chain_id: str = ""          # 编号串联多步 Intent，支持长链路
    parent_intent: str = ""

    guardian_layer: int = 0
    guardian_reason: str = ""
    dedupe_key: str = ""

    created_at: float = Field(default_factory=now)
    updated_at: float = Field(default_factory=now)

    def computed_dedupe(self) -> str:
        target = self.evidence[0].target if self.evidence else ""
        raw = "|".join(
            [self.category.value, self.title.strip().lower(), target.strip()]
        )
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]


class Intent(BaseModel):
    """待验证的方向。谁都可以提，认领后由单个 Worker 执行。"""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("i"))
    action: Action

    status: IntentStatus = IntentStatus.OPEN
    owner: str = ""
    lease_until: float = 0.0
    heartbeat_at: float = 0.0
    attempts: int = 0

    dimension: str = ""        # 归属的十维维度 key，用于覆盖率统计
    chain_id: str = ""
    parent_fact: str = ""
    # 这条方向是从哪些事实推出来的（攻击链的边）。空表示没有来源。
    from_facts: list[str] = Field(default_factory=list)
    created_by: str = ""

    result_note: str = ""
    result_facts: list[str] = Field(default_factory=list)

    created_at: float = Field(default_factory=now)
    updated_at: float = Field(default_factory=now)


class Hint(BaseModel):
    """人工干预。人类介入黑板的唯一通道。"""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: new_id("h"))
    kind: str = "steer"        # steer（给方向）| stop（叫停）
    text: str = ""
    target: str = ""

    consumed: bool = False
    consumed_by: str = ""
    consumed_at: float = 0.0
    created_at: float = Field(default_factory=now)
