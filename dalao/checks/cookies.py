"""Cookie 安全属性：会话 cookie 是否缺 HttpOnly / Secure / SameSite。"""

from __future__ import annotations

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact

SESSION_HINTS = ("sid", "session", "sess", "token", "auth", "jwt", "remember")


async def run(ctx, url: str, result):
    facts = []
    for raw in getattr(result, "set_cookies", []) or []:
        head = raw.split(";", 1)[0].strip()
        name = head.split("=", 1)[0].strip()
        if not name or not any(hint in name.lower() for hint in SESSION_HINTS):
            continue
        lowered = raw.lower()
        missing = [
            flag for flag in ("httponly", "secure", "samesite") if flag not in lowered
        ]
        if not missing:
            continue
        facts.append(
            _fact(
                ctx,
                FactCategory.CREDENTIAL,
                f"会话 Cookie 缺少安全属性: {name}",
                f"响应在 {url} 下发了会话 Cookie {name}，但缺少 "
                f"{'、'.join(missing)}。缺 HttpOnly 时可被页面脚本读取，"
                f"缺 Secure 时可能经明文链路传输。",
                Severity.LOW,
                FactStatus.PHENOMENON,
                action=f"GET {url} 并检查 Set-Cookie",
                target=url,
                observed=f"Set-Cookie: {name}=…；缺少 {', '.join(missing)}",
            )
        )
    return facts


CHECK = CheckSpec(
    name="cookie_flags",
    run=run,
    target="url",
    order=50,
    description="会话 Cookie 的 HttpOnly / Secure / SameSite",
    rule_id="cookie_flags",
    category="credential",
    severity="low",
    pack="auth",
    tags=("cookie", "session"),
    docs="检查会话 Cookie 是否缺少安全属性",
    test="verify_coverage.py",
)
