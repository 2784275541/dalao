"""多步链：A 创建、B 读取。

这是把「水平越权」从现象升级为漏洞的唯一办法：
    phenomenon  → 两个身份都能读到同一份内容，但无法证明归属
    vulnerability → 用 A 造一条带标记的记录，再用 B 去读，读到了就有归属证明

本轮增强（越权可证明）：
    1. 写入后先用 A 自己回读，确认「写成功且归属 A」
    2. 从创建响应里提取对象 ID（JSON id / Location），按 `/path/{id}`、
       `?id={id}` 两种形式验证对象级读取
    3. 所有身份对读取；匿名也读一次，作为「是否公开」的对照
    4. 证据拆成 POST / A 回读 / B 读取 / 匿名读取 多条，报告逐条可复核
    5. 身份重复（同一 cookie 配两次）时直接拒绝执行，避免假链

依赖：至少两个非匿名身份（config/identities.json）。
"""

from __future__ import annotations

import re
import secrets

from ..authz import object_ids
from ..egress import BudgetExhausted, OutOfScope
from ..identity import IdentityError
from ..meta import meta_from_result
from ..models import Evidence, FactCategory, FactStatus, Severity
from ..registry import ToolSpec
from ..worker.tools import _fact, check_identity_uniqueness


def _object_urls(path: str, ids: list[str], *, limit: int = 2) -> list[str]:
    """由创建响应里的对象 ID 推出候选读取 URL。"""
    base = (path or "/").split("?", 1)[0]
    urls: list[str] = []
    for object_id in ids[:limit]:
        item = f"{base.rstrip('/')}/{object_id}"
        sep = "&" if "?" in path else "?"
        query = f"{path}{sep}id={object_id}"
        for candidate in (item, query):
            if candidate and candidate not in urls:
                urls.append(candidate)
    return urls


def _location_id(location: str) -> str:
    match = re.search(r"/([0-9]+|[0-9a-fA-F-]{8,})/?$", location or "")
    return match.group(1) if match else ""


async def _write(ctx, url: str, writer: str, marker: str):
    """先 urlencoded，失败再 JSON；返回 (结果, 说明)。"""
    created = await ctx.request(
        "POST",
        url,
        data={"text": marker, "content": marker, "title": marker},
        identity=writer,
        tag="chain-write",
    )
    if created.ok and created.status < 400:
        return created, "urlencoded"

    fallback = await ctx.request(
        "POST",
        url,
        json_body={"text": marker, "content": marker, "title": marker},
        identity=writer,
        tag="chain-write-json",
    )
    if fallback.ok and fallback.status < 400:
        return fallback, "json"
    return fallback, "urlencoded+json 均失败"


async def run(ctx, target: str, verb: str):
    scope = ctx.egress.scope
    if not scope.chain_enabled:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.LIFECYCLE,
                    "多步链未启用",
                    "scope 里 chain_enabled 为 false，跨用户写入/读取链没有执行。",
                    action="检查 scope.chain_enabled",
                    target=ctx.base_url,
                    observed="chain_enabled=false",
                )
            ],
            "多步链未启用",
        )

    real = ctx.egress.identities.real()
    if len(real) < 2:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.LIFECYCLE,
                    "多步链未执行：身份不足两个",
                    "跨用户读写需要至少两个非匿名身份，当前 identities 里只有 "
                    f"{len(real)} 个。这不是「没有越权」，而是「没法测」。",
                    action="检查 identities 配置",
                    target=ctx.base_url,
                    observed=f"非匿名身份数={len(real)}",
                )
            ],
            "身份不足",
        )

    path = target.split(":", 1)[1].strip() or "/"
    url = ctx.url(path)
    writer = real[0]
    readers = real[1:]
    marker = "dalao-" + secrets.token_hex(4)

    duplicates = await check_identity_uniqueness(ctx)
    blocked = [
        reader.name
        for reader in readers
        if tuple(sorted((writer.name, reader.name))) in set(duplicates)
    ]
    if blocked:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.LIFECYCLE,
                    "多步链未执行：身份重复",
                    f"写者 {writer.name} 与读取者 {', '.join(blocked)} 的响应指纹一致，"
                    f"可能是同一个会话。此时「B 能读到 A 的记录」只是自己读自己，"
                    f"不能构成越权；已跳过写入，避免污染数据。",
                    action="检查 identities 配置",
                    target=ctx.base_url,
                    observed=f"重复身份: {writer.name} / {', '.join(blocked)}",
                )
            ],
            "身份重复",
        )

    try:
        created, write_mode = await _write(ctx, url, writer.name, marker)
    except (OutOfScope, IdentityError, BudgetExhausted) as exc:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.LIFECYCLE,
                    f"多步链未执行：写入失败 {path}",
                    f"用 {writer.name} 向 {url} 写入标记时出错：{exc}",
                    action=f"POST {url}",
                    target=url,
                    observed=str(exc),
                )
            ],
            "写入失败",
        )

    if not created.ok or created.status >= 400:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.LIFECYCLE,
                    f"多步链未执行：写入被拒 {path}",
                    f"用 {writer.name} 向 {url} 写入标记返回 {created.status}，"
                    f"（{write_mode}）无法继续验证跨用户读取。",
                    action=f"POST {url}",
                    target=url,
                    observed=f"响应 {created.status}（{write_mode}）",
                    meta=meta_from_result(created),
                )
            ],
            "写入被拒",
        )

    ids = object_ids(created.text or "")
    location_id = _location_id(created.headers.get("location", ""))
    if location_id and location_id not in ids:
        ids.insert(0, location_id)
    candidates = _object_urls(path, ids)

    # ① A 自己回读：写成功不等于写对，先证明「这条记录确实存在且归 A」
    own_hit = None
    own_checked: list[str] = []
    for candidate in [url] + candidates:
        try:
            own = await ctx.request(
                "GET", ctx.url(candidate), identity=writer.name, tag="chain-read-own"
            )
        except (OutOfScope, IdentityError, BudgetExhausted):
            continue
        own_checked.append(f"{candidate}={own.status}")
        if own.ok and marker in (own.text or ""):
            own_hit = (candidate, own)
            break

    if own_hit is None:
        return (
            [
                _fact(
                    ctx,
                    FactCategory.LIFECYCLE,
                    f"多步链未执行：写入未回读 {path}",
                    f"{writer.name} 写入标记 {marker} 返回 {created.status}，但自己回读"
                    f"没有看到该标记（{'; '.join(own_checked) or '无可用读取路径'}）。"
                    f"无法证明写入成功，跨用户读取结论不成立。",
                    action=f"POST {url} 后以 {writer.name} GET 回读",
                    target=url,
                    observed=f"回读结果: {'; '.join(own_checked) or '无'}",
                    meta=meta_from_result(created),
                )
            ],
            "写入未回读",
        )

    own_path, own_result = own_hit
    read_targets = [own_path] + [
        item for item in candidates if item != own_path
    ]
    if not read_targets:
        read_targets = [path]

    # ② 逐个读取者验证；匿名作为「公开/非公开」对照
    reader_hits: list[tuple[str, str, object]] = []
    reader_checked: list[str] = []
    for reader in readers:
        for candidate in read_targets:
            try:
                result = await ctx.request(
                    "GET",
                    ctx.url(candidate),
                    identity=reader.name,
                    tag="chain-read",
                )
            except (OutOfScope, IdentityError, BudgetExhausted) as exc:
                reader_checked.append(f"{reader.name}:{candidate}={exc}")
                continue
            reader_checked.append(f"{reader.name}:{candidate}={result.status}")
            if result.ok and marker in (result.text or ""):
                reader_hits.append((reader.name, candidate, result))
                break

    anon_status = "未测"
    anon_target = read_targets[0]
    try:
        anon = await ctx.request(
            "GET", ctx.url(anon_target), identity="anon", tag="chain-read-anon"
        )
        anon_status = str(anon.status)
    except (OutOfScope, IdentityError, BudgetExhausted) as exc:
        anon_status = str(exc)

    object_note = (
        f"对象 id={', '.join(ids[:3])}" if ids else "列表读取"
    )

    if reader_hits:
        reader_name, reader_path, reader_result = reader_hits[0]
        evidence = [
            Evidence(
                action=f"以 {writer.name} POST {url} 写入标记",
                target=url,
                observed=f"响应 {created.status}，{object_note}",
                request=f"POST {url} (as {writer.name})",
                response=created.snippet(160),
                identity=writer.name,
            ),
            Evidence(
                action=f"以 {writer.name} GET {own_path} 回读",
                target=ctx.url(own_path),
                observed=f"响应 {own_result.status}，body 含标记 {marker}",
                request=f"GET {own_path} (as {writer.name})",
                response=own_result.snippet(160),
                identity=writer.name,
            ),
            Evidence(
                action=f"以 {reader_name} GET {reader_path} 读取",
                target=ctx.url(reader_path),
                observed=f"响应 {reader_result.status}，body 含标记 {marker}",
                request=f"GET {reader_path} (as {reader_name})",
                response=reader_result.snippet(160),
                identity=reader_name,
            ),
            Evidence(
                action="以匿名身份 GET 同一目标作对照",
                target=ctx.url(anon_target),
                observed=f"匿名响应 {anon_status}",
                request=f"GET {anon_target} (as anon)",
                identity="anon",
            ),
        ]
        fact = _fact(
            ctx,
            FactCategory.LIFECYCLE,
            f"跨用户读取: {path}",
            f"{writer.name} 通过 POST 写入标记 {marker} 并自己回读到；"
            f"{reader_name} 用 GET {reader_path} 读到同一条记录（{object_note}）。"
            f"有「写入 → 归属回读 → 他人读取」三步证据，构成水平越权；"
            f"匿名读取对照为 {anon_status}。",
            Severity.HIGH,
            FactStatus.VULNERABILITY,
            action="",
            target=ctx.url(reader_path),
            observed="",
            meta=meta_from_result(reader_result),
            extra_evidence=evidence,
            verification=[
                f"1. {writer.name} POST {url} → {created.status}",
                f"2. {writer.name} GET {own_path} → {own_result.status}，含标记",
                f"3. {reader_name} GET {reader_path} → {reader_result.status}，含同一标记",
                f"4. 匿名 GET {anon_target} → {anon_status}",
                "5. 判定：A 创建的对象可被 B 读取，归属可证明",
            ],
        )
        fact.chain_id = f"chain:{marker}"
        return [fact], "跨用户读取成立"

    return (
        [
            _fact(
                ctx,
                FactCategory.LIFECYCLE,
                f"多步链未复现: {path}",
                f"{writer.name} 写入 {marker} 并回读成功，但读取者没有看到该标记"
                f"（{'; '.join(reader_checked) or '无读取记录'}）。"
                f"未构成跨用户读取；匿名对照 {anon_status}。",
                action=f"以 {writer.name} 写入、读取者读取",
                target=url,
                observed=f"读取结果: {'; '.join(reader_checked) or '无'}",
                meta=meta_from_result(own_result),
            )
        ],
        "跨用户读取未复现",
    )


TOOL = ToolSpec(
    name="chain",
    run=run,
    prefixes=("chain:",),
    tier="safe",
    requires="identities",
    description="多步链：A 写入 → A 回读 → B 读取（归属证明）",
)
