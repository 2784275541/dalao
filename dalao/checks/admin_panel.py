"""管理路径未鉴权：/admin 直接返回管理面板内容。"""

from __future__ import annotations

from urllib.parse import urlsplit

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact


async def run(ctx, url: str, result):
    path = urlsplit(url).path or "/"
    if result.status != 200 or not path.lower().startswith("/admin"):
        return []
    if "admin" not in (result.text or "").lower():
        return []
    return [
        _fact(
            ctx,
            FactCategory.AUTHZ,
            f"管理路径未鉴权可访问: {path}",
            f"不携带任何凭证直接请求 {path} 返回 {result.status}，页面包含管理"
            f"面板内容，说明缺少服务端鉴权。",
            Severity.HIGH,
            FactStatus.PHENOMENON,
            action=f"GET {url}",
            target=url,
            observed=f"响应 {result.status}，body 含 Admin panel",
        )
    ]


CHECK = CheckSpec(
    name="admin_panel",
    run=run,
    target="url",
    order=15,
    description="管理路径未鉴权可访问（现象）",
    rule_id="admin_panel",
    category="authz",
    severity="high",
    pack="exposure",
    tags=("admin", "authz"),
    docs="/admin 返回 200 且页面包含 admin 内容时出现象",
    test="verify.py",
)
