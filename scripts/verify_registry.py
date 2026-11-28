"""验证插件化：新增工具/检查文件即注册，核心文件一行不改。

同时验证：
    1. 往 dalao/tools/ 或 dalao/checks/ 丢一个文件，注册表自动发现
    2. 坏插件只停用它自己，不影响其它
    3. 强度档对工具生效
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dalao.checks import check_registry  # noqa: E402
from dalao.egress import Scope  # noqa: E402
from dalao.registry import registry, tier_rank  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = ROOT / "dalao" / "tools"
CHECKS_DIR = ROOT / "dalao" / "checks"

GOOD_TOOL = '''
from ..registry import ToolSpec


async def run(ctx, target, verb):
    return [], f"demo 处理了 {target}"


TOOL = ToolSpec(
    name="zz_demo",
    run=run,
    prefixes=("demo:",),
    tier="safe",
    description="用于验证插件自动注册的临时工具",
)
'''

GOOD_CHECK = '''
from ..checks import CheckSpec


async def run(ctx, url, name):
    return []


def applies(name):
    return name == "zzz"


CHECK = CheckSpec(
    name="zz_demo_check",
    run=run,
    applies=applies,
    order=999,
    description="临时检查",
)
'''

BROKEN = "this is not python at all(((\n"


def main() -> int:
    files = {
        TOOLS_DIR / "zz_demo_tool.py": GOOD_TOOL,
        TOOLS_DIR / "zz_broken_tool.py": BROKEN,
        CHECKS_DIR / "zz_demo_check.py": GOOD_CHECK,
        CHECKS_DIR / "zz_broken_check.py": BROKEN,
    }
    failures: list[str] = []

    try:
        for path, source in files.items():
            path.write_text(source, encoding="utf-8")

        print("== 工具 ==")
        print(f"  注册: {registry.names()}")
        print(f"  错误: {registry.errors}")
        if "zz_demo" not in registry.names():
            failures.append("新工具文件没有被自动注册")
        if not registry.errors:
            failures.append("坏工具插件没有产生加载错误")
        if "web" not in registry.names():
            failures.append("坏工具插件影响到了其它工具")

        spec = registry.match("demo:/anything")
        if spec is None or spec.name != "zz_demo":
            failures.append("demo: 前缀没有路由到新工具")

        print()
        print("== 检查 ==")
        print(f"  注册: {check_registry.names()}")
        print(f"  错误: {check_registry.errors}")
        if "zz_demo_check" not in check_registry.names():
            failures.append("新检查文件没有被自动注册")
        if not check_registry.errors:
            failures.append("坏检查插件没有产生加载错误")
        if "reflect" not in check_registry.names():
            failures.append("坏检查插件影响到了其它检查")

        applicable = [item.name for item in check_registry.applicable("zzz")]
        skipped = [item.name for item in check_registry.applicable("other")]
        print(f"  applicable('zzz')   -> {applicable}")
        print(f"  applicable('other') -> {skipped}")
        if "zz_demo_check" not in applicable:
            failures.append("applies() 没有生效")
        if "zz_demo_check" in skipped:
            failures.append("不该适用的参数也命中了")

        print()
        print("== 强度档 ==")
        nmap = registry.match("scan:auto")
        safe_ok = tier_rank(nmap.tier) <= tier_rank(Scope(max_tier="safe").max_tier)
        open_ok = tier_rank(nmap.tier) <= tier_rank(Scope(max_tier="intrusive").max_tier)
        print(f"  nmap tier={nmap.tier}  max_tier=safe -> 允许={safe_ok}")
        print(f"  nmap tier={nmap.tier}  max_tier=intrusive -> 允许={open_ok}")
        if safe_ok:
            failures.append("max_tier=safe 时不应允许 intrusive 工具")
        if not open_ok:
            failures.append("max_tier=intrusive 时应允许 nmap")
    finally:
        for path in files:
            if path.exists():
                path.unlink()

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 工具与检查都能自动注册；坏插件被隔离；强度档生效")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
