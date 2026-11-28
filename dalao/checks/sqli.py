"""报错型 SQL 注入：单引号触发数据库报错。"""

from __future__ import annotations

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact, with_param

SQL_ERROR_SIGNATURES = (
    "sql syntax",
    "sqlite error",
    "sql error",
    "unrecognized token",
    "syntax error",
    "unclosed quotation",
    "quoted string not properly terminated",
    "sqlstate",
    "ora-0",
    "pg_query",
    "warning: mysql",
    "microsoft ole db provider for sql server",
    "you have an error in your sql",
)


async def run(ctx, url: str, name: str):
    probe = with_param(url, name, "'")
    result = await ctx.request("GET", probe, tag="sqli")
    if not result.ok:
        return []

    body = result.text.lower()
    hit = next((sig for sig in SQL_ERROR_SIGNATURES if sig in body), "")
    if not hit:
        return []

    detail = (
        f"向 {name} 参数注入单引号后，服务端返回数据库报错信息（命中特征 "
        f"{hit}），说明输入被直接拼接进 SQL 查询，属于报错型注入。"
    )
    return [
        _fact(
            ctx,
            FactCategory.PARSER,
            f"报错型 SQL 注入: {name} 参数",
            detail,
            Severity.HIGH,
            FactStatus.VULNERABILITY,
            action=f"注入单引号到 {name} 参数",
            target=probe,
            observed=f"响应 {result.status}，body 含数据库错误特征 {hit}",
            request=f"GET {probe}",
            response=result.snippet(200),
        )
    ]


CHECK = CheckSpec(
    name="sqli",
    run=run,
    order=20,
    description="报错型 SQL 注入（单引号 + 错误签名）",
    rule_id="sqli_error",
    category="parser",
    severity="high",
    pack="injection",
    tags=("sqli", "error"),
    docs="单引号触发数据库错误签名；不覆盖盲注/时间/Union",
    test="verify_coverage.py",
)
