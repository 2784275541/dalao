"""工作挡位：standard / strong / custom。

边界先于能力：挡位只调整并发、速率、预算与外部工具速率，
**不改变 scope、deny_path、方法白名单、强度档上限的语义**。
strong 不会自动打开 nuclei/dirb/params/chain 等能力，开关仍归 scope。
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .egress import Scope

GEARS = ("standard", "strong", "custom")
MAX_WORKERS = 8


class GearError(RuntimeError):
    """工作挡位配置不合法。"""


@dataclass(frozen=True, slots=True)
class GearSummary:
    gear: str
    workers: int
    rate_per_host_rps: float
    max_requests: int
    max_tier: str
    tool_rps: dict[str, float] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "gear": self.gear,
            "workers": self.workers,
            "rate_per_host_rps": self.rate_per_host_rps,
            "max_requests": self.max_requests,
            "max_tier": self.max_tier,
            "tool_rps": dict(self.tool_rps),
        }


# strong 的工具级默认；显式 scope.tool_rps 优先
STRONG_TOOL_RPS: dict[str, float] = {
    "inspect": 8.0,
    "xss": 8.0,
    "sqli": 8.0,
    "traversal": 8.0,
    "ssrf": 8.0,
    "authz": 6.0,
    "dirb": 4.0,
    "params": 4.0,
}


def resolve_gear(
    scope: Scope,
    *,
    gear: str = "",
    workers: int | None = None,
) -> tuple[Scope, GearSummary]:
    """返回应用挡位后的 Scope 与摘要。

    只提升、不降低：strong 用 max() 合并显式值，避免把操作者刻意调低的
    速率/预算"顶回去"。需要精确控制时用 gear=custom。
    """
    name = (gear or scope.gear or "standard").strip().lower()
    if name not in GEARS:
        raise GearError(f"未知工作挡位: {name}（可选 {', '.join(GEARS)}）")

    updates: dict = {"gear": name}
    if name == "strong":
        updates["workers"] = max(int(scope.workers), 3)
        updates["rate_per_host_rps"] = max(float(scope.rate_per_host_rps), 10.0)
        updates["max_requests"] = max(int(scope.max_requests), 2000)
        updates["max_tier"] = "intrusive"
        merged = dict(STRONG_TOOL_RPS)
        merged.update(
            {str(k): float(v) for k, v in (scope.tool_rps or {}).items()}
        )
        updates["tool_rps"] = merged
        updates["nmap_max_rate"] = max(int(scope.nmap_max_rate), 400)
        updates["nuclei_rate_limit"] = max(int(scope.nuclei_rate_limit), 100)

    if workers is not None:
        updates["workers"] = int(workers)

    effective = Scope.model_validate({**scope.model_dump(), **updates})

    if not 1 <= int(effective.workers) <= MAX_WORKERS:
        raise GearError(f"workers 必须在 1..{MAX_WORKERS}，当前 {effective.workers}")
    if float(effective.rate_per_host_rps) <= 0:
        raise GearError("rate_per_host_rps 必须大于 0")
    if int(effective.max_requests) <= 0:
        raise GearError("max_requests 必须大于 0")
    for tag, rate in (effective.tool_rps or {}).items():
        if float(rate) <= 0:
            raise GearError(f"tool_rps[{tag}] 必须大于 0")

    summary = GearSummary(
        gear=name,
        workers=int(effective.workers),
        rate_per_host_rps=float(effective.rate_per_host_rps),
        max_requests=int(effective.max_requests),
        max_tier=str(effective.max_tier),
        tool_rps={str(k): float(v) for k, v in (effective.tool_rps or {}).items()},
    )
    return effective, summary
