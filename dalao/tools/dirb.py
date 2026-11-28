"""字典路径发现：按游标分批跑，先建通配符基线再比。

为什么要通配符基线：很多站点对任意路径都返回 200（SPA 回退、软 404）。
不先探一个随机路径建基线，字典扫完会得到「所有路径都存在」的假象。
"""

from __future__ import annotations

import secrets
from pathlib import Path

from ..authz import signature
from ..egress import BudgetExhausted, OutOfScope
from ..identity import IdentityError
from ..models import FactCategory, FactStatus, Severity
from ..registry import ToolSpec
from ..worker.tools import _fact
from ..wordlists import Progress, load_dir

SENSITIVE_MARKERS = (
    ("DB_PASSWORD", "配置里有数据库口令"),
    ("SECRET_KEY", "配置里有密钥"),
    ("API_TOKEN", "配置里有 API token"),
    ("[core]", "git 配置文件"),
    ("root:x:0", "系统账号文件"),
)

MAX_FACTS = 20


async def _baseline(ctx):
    probe = ctx.url("/__dalao_" + secrets.token_hex(4))
    result = await ctx.request("GET", probe, tag="dirb-baseline")
    if not result.ok:
        return None
    return (result.status, len(result.text), signature(result.text))


def _same_as_baseline(result, baseline) -> bool:
    if baseline is None:
        return False
    if result.status != baseline[0]:
        return False
    if abs(len(result.text) - baseline[1]) > 8:
        return False
    return signature(result.text) == baseline[2]


async def run(ctx, target: str, verb: str):
    scope = ctx.egress.scope
    if not scope.dirb_enabled:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.ENTRY,
                    "字典发现未启用",
                    "scope 里 dirb_enabled 为 false，路径字典没有跑。"
                    "这不是「没有隐藏路径」，而是「没扫」。",
                    action="检查 scope.dirb_enabled",
                    target=ctx.base_url,
                    observed="dirb_enabled=false",
                )
            ],
            "字典发现未启用",
        )

    directory = Path(scope.dirb_dir)
    lists = [name for name in scope.dirb_lists if (directory / name).exists()]
    if not lists:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.ENTRY,
                    "字典目录为空",
                    f"在 {directory} 下找不到 scope.dirb_lists 指定的任何文件，"
                    f"实际查找：{', '.join(scope.dirb_lists) or '（空）'}。",
                    action="检查字典目录",
                    target=str(directory),
                    observed="没有可用字典文件",
                )
            ],
            "字典目录为空",
        )

    progress = Progress(ctx.evidence_dir.parent / "dirb-progress.json")
    baseline = await _baseline(ctx)
    remaining = max(0, scope.dirb_budget)
    facts = []
    notes: list[str] = []
    total_hits = 0

    try:
        for name in lists:
            if remaining <= 0:
                break
            key = Progress.key(ctx.base_url, name)
            start = progress.get(key)
            words, total = load_dir(directory, name, start=start, size=remaining)
            if total and start >= total:
                start = 0
                words, total = load_dir(directory, name, start=0, size=remaining)

            for word in words:
                if remaining <= 0:
                    break
                url = ctx.url("/" + word)
                try:
                    result = await ctx.request("GET", url, tag="dirb")
                except BudgetExhausted:
                    notes.append("总预算用尽")
                    remaining = 0
                    break
                except (OutOfScope, IdentityError) as exc:
                    notes.append(f"跳过 {word}: {exc}")
                    continue
                finally:
                    remaining -= 1

                if not result.ok or result.status in (404, 410):
                    continue
                if _same_as_baseline(result, baseline):
                    continue

                text = result.text or ""
                marker = next((m for m, _why in SENSITIVE_MARKERS if m in text), "")
                path = f"/{word}"

                if marker and result.status == 200:
                    total_hits += 1
                    if len(facts) < MAX_FACTS:
                        facts.append(
                            _fact(
                                ctx,
                                FactCategory.DATA_EXPOSURE,
                                f"敏感文件可未授权读取: {path}",
                                f"字典命中 {path}，响应 200 且包含标记 {marker}，"
                                f"说明敏感内容可直接下载。",
                                Severity.HIGH,
                                FactStatus.VULNERABILITY,
                                action=f"GET {url}",
                                target=url,
                                observed=f"响应 200，body 含 {marker}",
                                request=f"GET {url}",
                                response=result.snippet(200),
                            )
                        )
                elif result.status in (401, 403):
                    total_hits += 1
                    if len(facts) < MAX_FACTS:
                        facts.append(
                            _fact(
                                ctx,
                                FactCategory.ENTRY,
                                f"路径存在但被拒绝: {path}",
                                f"字典命中 {path}，返回 {result.status}，"
                                f"说明路径存在、只是当前身份无权访问。",
                                action=f"GET {url}",
                                target=url,
                                observed=f"响应 {result.status}",
                            )
                        )
                elif result.status == 200:
                    total_hits += 1
                    if len(facts) < MAX_FACTS:
                        facts.append(
                            _fact(
                                ctx,
                                FactCategory.ENTRY,
                                f"发现隐藏路径: {path}",
                                f"字典命中 {path}，返回 200，页面里没有链接指向它。",
                                action=f"GET {url}",
                                target=url,
                                observed=f"响应 200，长度 {len(text)}",
                            )
                        )

            cursor = start + len(words)
            if total and cursor >= total:
                cursor = 0
            progress.set(key, cursor)
            notes.append(f"{name} {min(start + len(words), total)}/{total}")
    finally:
        progress.save()

    used = scope.dirb_budget - remaining
    if not facts:
        facts.append(
            _fact(
                ctx,
                FactCategory.ENTRY,
                f"字典扫描无命中（{used} 条）",
                f"按 {', '.join(lists)} 跑了 {used} 条路径，没有发现可访问的新入口。"
                f"进度：{'; '.join(notes)}。",
                action="运行路径字典扫描",
                target=ctx.base_url,
                observed=f"{used} 条路径无命中",
            )
        )

    return facts, f"字典 {used} 条，命中 {total_hits}；{'; '.join(notes)}"


TOOL = ToolSpec(
    name="dirb",
    run=run,
    prefixes=("dirb:",),
    tier="intrusive",
    requires="wordlists",
    description="路径字典发现（游标分批 + 通配符基线）",
)
