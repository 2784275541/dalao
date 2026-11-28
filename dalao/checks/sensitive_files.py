"""敏感文件暴露：.env / .git/config / config.json 可直接读取。

从 worker/tools.py 的内联判定迁出，统一走检查注册表与规则清单。
"""

from __future__ import annotations

from urllib.parse import urlsplit

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact

SENSITIVE_PATHS = ("/.env", "/.git/config", "/config.json")


async def run(ctx, url: str, result):
    path = urlsplit(url).path or "/"
    if path not in SENSITIVE_PATHS:
        return []
    if result.status != 200 or not (result.text or "").strip():
        return []
    return [
        _fact(
            ctx,
            FactCategory.DATA_EXPOSURE,
            f"敏感文件可未授权读取: {path}",
            f"直接请求 {path} 返回 {result.status}，响应体包含配置内容"
            f"（{len(result.text)} 字节），未做任何访问控制。",
            Severity.HIGH,
            FactStatus.VULNERABILITY,
            action=f"GET {url}",
            target=url,
            observed=f"响应 {result.status}，body 前 80 字: {result.snippet(80)}",
            request=f"GET {url}",
            response=result.snippet(200),
        )
    ]


CHECK = CheckSpec(
    name="sensitive_files",
    run=run,
    target="url",
    order=5,
    description="敏感文件可未授权读取（.env / .git/config / config.json）",
    rule_id="sensitive_files",
    category="data_exposure",
    severity="high",
    pack="exposure",
    tags=("file", "exposure"),
    docs="直接请求常见敏感文件，200 且响应体非空即判漏洞",
    test="verify.py",
)
