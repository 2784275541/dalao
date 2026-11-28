"""表单字段注入：把 HTML 表单的字段用 POST 打一遍。

这是「只测查询串」那个盲区的直接补丁——现实里大量注入点在后端表单。
"""

from __future__ import annotations

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact

from .sqli import SQL_ERROR_SIGNATURES


async def run(ctx, url: str, result):
    forms = getattr(ctx, "forms", []) or []
    facts = []

    for form in forms[:3]:
        fields = form.get("fields") or {}
        if not fields:
            continue
        action = form.get("action") or url
        base_data = {name: (value or "1") for name, value in fields.items()}

        for name in list(fields)[:5]:
            marker = f"<{ctx.marker}fx>"
            data = dict(base_data)
            data[name] = marker
            res = await ctx.request("POST", action, data=data, tag="form-xss")
            if res.ok and marker in (res.text or ""):
                content_type = (res.headers.get("content-type") or "").lower()
                if "text/html" in content_type:
                    facts.append(
                        _fact(
                            ctx,
                            FactCategory.CLIENT_SINK,
                            f"表单参数反射型 XSS: {name}",
                            f"向表单字段 {name} 提交 {marker}，响应体中原样回显且"
                            f"未做 HTML 实体编码，构成 POST 型反射 XSS。",
                            Severity.MEDIUM,
                            FactStatus.VULNERABILITY,
                            action=f"POST {marker} 到表单字段 {name}",
                            target=action,
                            observed=f"响应 {res.status}，body 原样包含 {marker}",
                            request=f"POST {action}",
                            response=res.snippet(200),
                        )
                    )
                    continue

            data = dict(base_data)
            data[name] = "'"
            res = await ctx.request("POST", action, data=data, tag="form-sqli")
            hit = next(
                (
                    sig
                    for sig in SQL_ERROR_SIGNATURES
                    if sig in (res.text or "").lower()
                ),
                "",
            )
            if hit:
                facts.append(
                    _fact(
                        ctx,
                        FactCategory.PARSER,
                        f"表单参数 SQL 注入: {name}",
                        f"向表单字段 {name} 提交单引号后返回数据库报错"
                        f"（命中特征 {hit}），说明输入被直接拼进 SQL 查询。",
                        Severity.HIGH,
                        FactStatus.VULNERABILITY,
                        action=f"POST 单引号到表单字段 {name}",
                        target=action,
                        observed=f"响应 {res.status}，body 含 {hit}",
                        request=f"POST {action}",
                        response=res.snippet(200),
                    )
                )
    return facts


CHECK = CheckSpec(
    name="forms",
    run=run,
    target="url",
    order=70,
    description="表单字段注入（POST 型 XSS / SQLi）",
    rule_id="form_injection",
    category="client_sink",
    severity="medium",
    pack="injection",
    tags=("xss", "forms", "post"),
    docs="抽 <form> 字段，逐字段打 XSS / SQLi",
    test="verify_coverage.py",
)
