"""组件指纹与已知受影响版本（⑦ 供应链维度）。

只做两件事：
    1. 从响应头 / HTML / 脚本名里识别组件与版本
    2. 与一张小的已知修复版本表比对，低版本记为「需人工确认」

为什么不直接判漏洞：版本号低不等于可利用（补丁回移、配置缓解、代码未触发都会让
CVE 不成立）。所以这里只产出可复核现象，且写明「需人工确认」——猜的部分留给人工。
"""

from __future__ import annotations

import re

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact

PATTERNS = (
    ("jQuery", re.compile(r"jquery[.\-@]?v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Bootstrap", re.compile(r"bootstrap[.\-@]?v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("Vue", re.compile(r"\bvue[.\-@]?v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("AngularJS", re.compile(r"angular(?:\.min)?[.\-]v?(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("PHP", re.compile(r"php/(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("nginx", re.compile(r"nginx/(\d+\.\d+(?:\.\d+)?)", re.I)),
    ("WordPress", re.compile(r"wordpress[ /](\d+\.\d+(?:\.\d+)?)", re.I)),
)

# (组件, 修复版本, 说明)
KNOWN_ISSUES = (
    ("jQuery", "3.5.0", "CVE-2020-11022 / 11023：htmlPrefilter 未净化，存在 XSS"),
    ("Bootstrap", "4.3.1", "CVE-2019-8331：tooltip / popover 的 data-template 未净化"),
    ("AngularJS", "1.8.0", "1.x 已停止维护（EOL），不再出安全补丁"),
)


def _version_tuple(text: str) -> tuple[int, ...]:
    parts = []
    for chunk in text.split("."):
        if not chunk.isdigit():
            break
        parts.append(int(chunk))
    return tuple(parts)


def _hits(result) -> dict[str, str]:
    blobs = [result.text or ""]
    blobs.extend(f"{k}: {v}" for k, v in (result.headers or {}).items())
    blob = "\n".join(blobs)

    found: dict[str, str] = {}
    for name, pattern in PATTERNS:
        match = pattern.search(blob)
        if match:
            found.setdefault(name, match.group(1))
    return found


async def run(ctx, url: str, result):
    components = _hits(result)
    if not components:
        return []

    facts = []
    for name, version in components.items():
        facts.append(
            _fact(
                ctx,
                FactCategory.SUPPLY,
                f"组件指纹: {name} {version}",
                f"在 {url} 的响应里识别到 {name} {version}。"
                f"版本号来自响应头或脚本引用，可以据此查对应组件的已知问题。",
                action=f"GET {url} 并提取组件版本",
                target=url,
                observed=f"识别到 {name} {version}",
            )
        )

        for component, fixed, note in KNOWN_ISSUES:
            if component != name:
                continue
            if not _version_tuple(version):
                continue
            if _version_tuple(version) >= _version_tuple(fixed):
                continue
            facts.append(
                _fact(
                    ctx,
                    FactCategory.SUPPLY,
                    f"组件版本低于修复版本: {name} {version} < {fixed}",
                    f"{url} 使用的 {name} 版本为 {version}，低于官方修复版本 {fixed}。"
                    f"{note}。版本号低不等于可利用（补丁回移或配置缓解都可能让该问题"
                    f"不成立），需要人工确认。",
                    Severity.MEDIUM,
                    FactStatus.PHENOMENON,
                    action=f"比对 {name} {version} 与已知修复版本",
                    target=url,
                    observed=f"{version} < {fixed}（{note}）",
                )
            )
    return facts


CHECK = CheckSpec(
    name="components",
    run=run,
    target="url",
    order=55,
    description="组件指纹与已知受影响版本（供应链）",
    rule_id="components",
    category="supply",
    severity="low",
    pack="supply",
    tags=("fingerprint", "cve"),
    docs="7 类组件指纹 + 已知修复版本比对，只出现象",
    test="verify_supply.py",
)
