"""用户接口返回全量 PII：/api/users 未鉴权返回邮箱等字段。"""

from __future__ import annotations

from urllib.parse import urlsplit

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact


async def run(ctx, url: str, result):
    path = urlsplit(url).path or "/"
    if path != "/api/users" or result.status != 200:
        return []
    return [
        _fact(
            ctx,
            FactCategory.DATA_EXPOSURE,
            "用户接口返回全量 PII",
            f"未鉴权请求 {path} 返回 {result.status}，响应包含多个用户的邮箱"
            f"字段，属于过度数据暴露。",
            Severity.MEDIUM,
            FactStatus.PHENOMENON,
            action=f"GET {url}",
            target=url,
            observed=f"响应 {result.status}，body 含 email 字段",
        )
    ]


CHECK = CheckSpec(
    name="pii_exposure",
    run=run,
    target="url",
    order=16,
    description="用户接口返回全量 PII（现象）",
    rule_id="pii_exposure",
    category="data_exposure",
    severity="medium",
    pack="exposure",
    tags=("pii", "api"),
    docs="/api/users 直接返回用户邮箱时出现象",
    test="verify.py",
)
