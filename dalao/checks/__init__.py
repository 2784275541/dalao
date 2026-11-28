"""检查注册表：参数级判定逻辑也是插件。

约定：在 `dalao/checks/` 下新建一个模块，导出：

    CHECK = CheckSpec(name="ssti", run=run, order=50, description="...")
    async def run(ctx, url, param_name) -> list[Fact]

`order` 决定同一个参数上多个检查的执行顺序（小在前）。

区别：
    工具（dalao/tools/）  起进程 / 发一批请求，有成本和强度
    检查（dalao/checks/） 在同一个参数上做一次判定，几乎零成本
"""

from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass
from typing import Any, Awaitable, Callable


@dataclass(frozen=True, slots=True)
class CheckSpec:
    name: str
    run: Callable[..., Awaitable[Any]]
    applies: Callable[[str], bool] | None = None   # 按参数名判断要不要跑
    order: int = 100
    description: str = ""
    # "param"：对查询串的每个参数跑一次（run(ctx, url, name)）
    # "url"  ：对整个响应跑一次（run(ctx, url, result)）
    target: str = "param"
    # 规则库元数据（统一清单用）
    rule_id: str = ""          # 唯一 ID；空则用 name
    category: str = ""         # FactCategory value
    severity: str = "info"     # Severity value
    pack: str = "core"         # 规则包
    tags: tuple[str, ...] = ()
    status: str = "stable"     # stable / experimental / deprecated
    docs: str = ""
    test: str = ""             # 关联的验证脚本/用例

    def matches(self, param_name: str) -> bool:
        if self.applies is None:
            return True
        try:
            return bool(self.applies(param_name))
        except Exception:  # noqa: BLE001 - 插件判断出错就当不适用
            return False


def effective_id(spec: CheckSpec) -> str:
    return (spec.rule_id or spec.name).strip()


class CheckRegistry:
    def __init__(self) -> None:
        self._checks: list[CheckSpec] | None = None
        self._enabled: set[str] | None = None
        self.errors: list[str] = []

    def _load(self) -> None:
        if self._checks is not None:
            return
        self._checks = []
        self.errors = []
        try:
            package = importlib.import_module("dalao.checks")
        except Exception as exc:  # noqa: BLE001
            self.errors.append(f"无法导入 dalao.checks: {exc}")
            return

        for info in pkgutil.iter_modules(package.__path__):
            full = f"dalao.checks.{info.name}"
            try:
                module = importlib.import_module(full)
            except Exception as exc:  # noqa: BLE001 - 坏检查只停用它自己
                self.errors.append(f"{full}: {type(exc).__name__}: {exc}")
                continue
            spec = getattr(module, "CHECK", None)
            if isinstance(spec, CheckSpec):
                self._checks.append(spec)
            elif spec is not None:
                self.errors.append(f"{full}: CHECK 不是 CheckSpec")

        self._checks.sort(key=lambda item: (item.order, item.name))

    def all(self) -> list[CheckSpec]:
        self._load()
        return list(self._checks or [])

    # ---- 策略：开关规则 ------------------------------------------------
    def set_enabled(self, ids: set[str] | None) -> None:
        """None = 全部启用；否则只启用给定 rule_id。"""
        self._load()
        self._enabled = None if ids is None else set(ids)

    def reset_policy(self) -> None:
        self._enabled = None

    def enabled_ids(self) -> set[str]:
        self._load()
        if self._enabled is None:
            return {effective_id(spec) for spec in self._checks or []}
        return set(self._enabled)

    def is_enabled(self, spec: CheckSpec) -> bool:
        return self._enabled is None or effective_id(spec) in self._enabled

    def applicable(self, param_name: str) -> list[CheckSpec]:
        return [
            spec
            for spec in self.all()
            if spec.target == "param" and spec.matches(param_name) and self.is_enabled(spec)
        ]

    def applicable_url(self) -> list[CheckSpec]:
        return [
            spec for spec in self.all()
            if spec.target == "url" and self.is_enabled(spec)
        ]

    def names(self) -> list[str]:
        return [spec.name for spec in self.all()]

    def active_names(self) -> list[str]:
        return [effective_id(spec) for spec in self.all() if self.is_enabled(spec)]


check_registry = CheckRegistry()
