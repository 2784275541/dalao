"""工具注册表。

加一个工具 = 在 `dalao/tools/` 下新建一个模块，导出：

    TOOL = ToolSpec(name="ffuf", prefixes=("ffuf:",), tier="intrusive", ...)
    async def run(ctx, target, verb) -> tuple[list[Fact], str]

注册表在第一次需要时扫描该目录，自动发现并登记。**核心文件不用改**。

`worker/tools.py::execute()` 只负责三件事：
    1. 路由（registry.match）
    2. 强度校验（tier <= scope.max_tier）
    3. 调用（spec.run）

它不认识任何具体工具。
"""

from __future__ import annotations

import importlib
import pkgutil
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

TIER_ORDER = {"passive": 0, "safe": 1, "intrusive": 2}


def tier_rank(name: str) -> int:
    return TIER_ORDER.get((name or "safe").lower(), 1)


@dataclass(frozen=True, slots=True)
class ToolSpec:
    name: str
    run: Callable[..., Awaitable[Any]]
    prefixes: tuple[str, ...] = ()
    is_default: bool = False          # 没有任何前缀命中时兜底
    tier: str = "safe"                # passive / safe / intrusive
    description: str = ""
    requires: str = ""                # 依赖的外部二进制（仅展示用）

    def matches(self, target: str) -> bool:
        if self.is_default:
            return True
        lowered = (target or "").lower()
        return any(lowered.startswith(prefix.lower()) for prefix in self.prefixes)


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: list[ToolSpec] | None = None
        self.errors: list[str] = []

    def _load(self) -> None:
        if self._tools is not None:
            return
        self._tools = []
        self.errors = []
        try:
            package = importlib.import_module("dalao.tools")
        except Exception as exc:  # noqa: BLE001
            self.errors.append(f"无法导入 dalao.tools: {exc}")
            return

        for info in pkgutil.iter_modules(package.__path__):
            full = f"dalao.tools.{info.name}"
            try:
                module = importlib.import_module(full)
            except Exception as exc:  # noqa: BLE001 - 坏插件只停用它自己
                self.errors.append(f"{full}: {type(exc).__name__}: {exc}")
                continue
            spec = getattr(module, "TOOL", None)
            if isinstance(spec, ToolSpec):
                self._tools.append(spec)
            elif spec is not None:
                self.errors.append(f"{full}: TOOL 不是 ToolSpec")

        self._tools.sort(key=lambda item: (item.is_default, item.name))

    def all(self) -> list[ToolSpec]:
        self._load()
        return list(self._tools or [])

    def match(self, target: str) -> ToolSpec | None:
        self._load()
        tools = self._tools or []
        for spec in tools:
            if spec.is_default:
                continue
            if spec.matches(target):
                return spec
        for spec in tools:
            if spec.is_default:
                return spec
        return None

    def names(self) -> list[str]:
        return [spec.name for spec in self.all()]


registry = ToolRegistry()
