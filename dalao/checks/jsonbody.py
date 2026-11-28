"""JSON body 注入：对接受 JSON 的接口，用少量常见字段名探一次。

为什么要猜字段名：JSON 接口没有 HTML 表单，字段名无法从页面里读出来。
这里用「上一条响应的键 + 常见字段名」的组合，属于**参数发现**的轻量形态。
"""

from __future__ import annotations

from ..checks import CheckSpec
from ..models import FactCategory, FactStatus, Severity
from ..worker.tools import _fact

from .sqli import SQL_ERROR_SIGNATURES

COMMON_KEYS = (
    "q",
    "query",
    "search",
    "keyword",
    "name",
    "id",
    "user",
    "username",
    "email",
    "cmd",
    "url",
    "file",
)


async def run(ctx, url: str, result):
    content_type = (result.headers.get("content-type") or "").lower()
    if "json" not in content_type:
        return []
    if result.status not in (200, 201, 400, 422):
        return []

    keys: list[str] = []
    for key in list(getattr(ctx, "json_keys", []) or []) + list(COMMON_KEYS):
        if key not in keys:
            keys.append(key)

    # 先探一次：不接受 POST 的接口直接放弃，别浪费后续请求
    probe = await ctx.request(
        "POST", url, json_body={keys[0]: "1"}, tag="json-probe"
    )
    if not probe.ok or probe.status in (404, 405, 501):
        return []

    for key in keys[:4]:
        res = await ctx.request(
            "POST", url, json_body={key: "'"}, tag="json-sqli"
        )
        hit = next(
            (sig for sig in SQL_ERROR_SIGNATURES if sig in (res.text or "").lower()),
            "",
        )
        if not hit:
            continue
        return [
            _fact(
                ctx,
                FactCategory.PARSER,
                f"JSON body SQL 注入: {key} 字段",
                f"向接口 {url} 提交 JSON 字段 {key} 的单引号后，服务端返回数据库"
                f"报错（命中特征 {hit}），说明该字段被直接拼进 SQL 查询。",
                Severity.HIGH,
                FactStatus.VULNERABILITY,
                action=f"POST JSON {key} 字段单引号到 {url}",
                target=url,
                observed=f"响应 {res.status}，body 含 {hit}",
                request=f"POST {url} (json)",
                response=res.snippet(200),
            )
        ]
    return []


CHECK = CheckSpec(
    name="jsonbody",
    run=run,
    target="url",
    order=80,
    description="JSON body 注入（字段名探测 + 报错判定）",
    rule_id="json_body_injection",
    category="parser",
    severity="high",
    pack="injection",
    tags=("sqli", "json"),
    docs="用响应键 + 常见字段名探测 JSON body 注入，报错判定",
    test="verify_coverage.py",
)
