"""参数名发现：给已知接口追加参数，响应有差异的才交给注入检查。

为什么需要它：现在只测 URL 里**已经出现**的参数。真实接口里大量参数是隐藏的，
例如 `/search?q=` 之外还接受 `query=`、`keyword=`。
"""

from __future__ import annotations

from pathlib import Path

from ..authz import signature
from ..checks import check_registry
from ..egress import BudgetExhausted, OutOfScope
from ..identity import IdentityError
from ..models import FactCategory, FactStatus, Severity
from ..registry import ToolSpec
from ..worker.tools import _fact
from ..wordlists import Progress, load_dir

MAX_HITS = 5


def _append_param(url: str, name: str) -> str:
    joiner = "&" if "?" in url else "?"
    return f"{url}{joiner}{name}=1"


def _differs(baseline, result) -> bool:
    if not result.ok or not baseline.ok:
        return False
    if result.status != baseline.status:
        return True
    if abs(len(result.text) - len(baseline.text)) > 20:
        return True
    return signature(result.text) != signature(baseline.text)


async def run(ctx, target: str, verb: str):
    scope = ctx.egress.scope
    if not scope.params_enabled:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.ENTRY,
                    "参数发现未启用",
                    "scope 里 params_enabled 为 false，参数名字典没有跑。"
                    "这不是「没有隐藏参数」，而是「没扫」。",
                    action="检查 scope.params_enabled",
                    target=ctx.base_url,
                    observed="params_enabled=false",
                )
            ],
            "参数发现未启用",
        )

    path = target.split(":", 1)[1].strip() or "/"
    url = ctx.url(path)
    directory = Path(scope.params_dir or scope.dirb_dir)
    lists = [name for name in scope.params_lists if (directory / name).exists()]
    if not lists:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.ENTRY,
                    "参数名字典缺失",
                    f"在 {directory} 下找不到 {', '.join(scope.params_lists)}，"
                    f"参数发现没有执行。",
                    action="检查参数名字典路径",
                    target=str(directory),
                    observed="没有可用字典",
                )
            ],
            "参数名字典缺失",
        )

    baseline = await ctx.request("GET", url, tag="params-baseline")
    if not baseline.ok:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.ENTRY,
                    f"参数发现未执行，基线请求失败: {path}",
                    f"对 {url} 的基线请求失败（{baseline.error or baseline.status}），"
                    f"无法判断参数是否有效。",
                    action=f"GET {url}",
                    target=url,
                    observed=baseline.error or f"status={baseline.status}",
                )
            ],
            "基线请求失败",
        )

    progress = Progress(ctx.evidence_dir.parent / "params-progress.json")
    remaining = max(0, scope.params_budget)
    facts = []
    notes: list[str] = []
    hits = 0

    try:
        for name in lists:
            if remaining <= 0 or hits >= MAX_HITS:
                break
            key = Progress.key(url, name)
            start = progress.get(key)
            words, total = load_dir(directory, name, start=start, size=remaining)
            if total and start >= total:
                start = 0
                words, total = load_dir(directory, name, start=0, size=remaining)

            for word in words:
                if remaining <= 0 or hits >= MAX_HITS:
                    break
                probe = _append_param(url, word)
                try:
                    result = await ctx.request("GET", probe, tag="params")
                except BudgetExhausted:
                    notes.append("预算用尽")
                    remaining = 0
                    break
                except (OutOfScope, IdentityError) as exc:
                    notes.append(f"跳过 {word}: {exc}")
                    continue
                finally:
                    remaining -= 1

                if not _differs(baseline, result):
                    continue

                hits += 1
                facts.append(
                    _fact(
                        ctx,
                        FactCategory.ENTRY,
                        f"发现有效参数: {word}",
                        f"给 {path} 追加 ?{word}=1 后响应发生变化"
                        f"（{baseline.status}/{len(baseline.text)} → "
                        f"{result.status}/{len(result.text)}），说明该参数被后端使用。",
                        action=f"GET {probe}",
                        target=probe,
                        observed=f"响应 {result.status}，长度 {len(result.text)}",
                    )
                )

                # 有效参数立刻交给针对性检查（反射 / SQLi / 穿越 / SSRF）
                for spec in check_registry.applicable(word):
                    try:
                        facts.extend(await spec.run(ctx, url, word))
                    except (OutOfScope, IdentityError):
                        continue

            cursor = start + len(words)
            if total and cursor >= total:
                cursor = 0
            progress.set(key, cursor)
            notes.append(f"{name} {min(start + len(words), total)}/{total}")
    finally:
        progress.save()

    used = scope.params_budget - remaining
    if hits == 0:
        facts.append(
            _fact(
                ctx,
                FactCategory.ENTRY,
                f"参数发现无命中（{used} 条）: {path}",
                f"给 {path} 试了 {used} 个参数名，响应都没有变化。"
                f"进度：{'; '.join(notes)}。",
                action=f"对 {url} 追加参数名试探",
                target=url,
                observed=f"{used} 个参数名无差异",
            )
        )

    return facts, f"参数试探 {used} 条，命中 {hits}；{'; '.join(notes)}"


TOOL = ToolSpec(
    name="params",
    run=run,
    prefixes=("params:",),
    tier="intrusive",
    requires="wordlists",
    description="参数名发现（差异检测 + 立刻注入）",
)
