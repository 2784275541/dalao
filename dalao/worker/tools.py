"""Worker 侧工具：爬取、探测、注入检查。

两条硬约束：

    1. 所有出站请求只经过 ToolContext.egress，没有第二个 httpx client；
    2. target 字符串只接受一种约定（见 surfaces.py 顶部注释），
       规划器（Reason / Metacog）产出的方向必须能被这里解析。

检查以「证明存在性」为限：只发一次探测请求，拿到可复核的回显就收手，
不写文件、不连 shell、不做任何破坏性动作。
"""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import (
    parse_qsl,
    urlencode,
    urljoin,
    urlsplit,
    urlunsplit,
)

from ..authz import (
    IdentityConsistency,
    Probe,
    pii_fields,
    shared_object_ids,
    signature,
    similar,
)
from ..checks import check_registry
from ..egress import Egress, EgressResult, OutOfScope
from ..external import nmap_scan, nuclei_scan
from ..identity import IdentityError
from ..meta import (  # meta 的白名单与提取规则只有一份
    json_keys as _json_keys,
    meta_from_result,
    sanitize_meta,
)
from ..models import Evidence, Fact, FactCategory, FactStatus, Intent, Severity
from ..registry import registry, tier_rank

METHOD_RE = re.compile(r"^(GET|HEAD|POST|OPTIONS)\s+(.+)$", re.IGNORECASE)
JS_ENDPOINT_RE = re.compile(
    r"""['"](/(?:api|v\d|graphql)[A-Za-z0-9_\-/{}.]*)['"]"""
)


# 具体检查的 payload / 签名由 dalao/checks/ 下的插件自己维护，
# 这里只保留「参数级检查怎么跑」的调度逻辑。


# --------------------------------------------------------------------------
# 上下文
# --------------------------------------------------------------------------

@dataclass
class ToolContext:
    egress: Egress
    base_url: str
    evidence_dir: Path
    worker_id: str = "w1"
    # 当前方向使用的身份。Worker 一次只执行一个 Intent，所以用上下文变量安全。
    identity: str = ""
    # 人工下发的禁测路径（来自 deny 类 hint），工具层强制生效
    deny_paths: list[str] = field(default_factory=list)
    # 执行过程中已产出的事实：软超时/租约丢失时用它抢救部分结果
    collected: list[Fact] = field(default_factory=list)
    # 当前 URL 上发现的表单与 JSON 键（供 URL 级检查使用）
    forms: list[dict] = field(default_factory=list)
    json_keys: list[str] = field(default_factory=list)
    # 最近一次请求的响应。`_fact()` 用它自动填 meta（E2），
    # 这样每个工具不用各自手写 content_type / 状态码 / 指纹头。
    last_result: EgressResult | None = None
    # 身份响应指纹：识别「两个身份其实是同一会话」，避免假越权
    authz: IdentityConsistency = field(default_factory=IdentityConsistency)
    marker: str = field(
        default_factory=lambda: "dalao" + secrets.token_hex(3)
    )
    # 可选能力：OOB 回连服务与浏览器引擎（由 orchestrator 注入，可在测试中替身）
    oob: Any = None
    browser: Any = None

    async def request(self, method: str, url: str, **kwargs):
        """所有检查统一从这里发请求，身份自动带上。"""
        kwargs.setdefault("identity", self.identity)
        kwargs.setdefault("worker", self.worker_id)
        result = await self.egress.request(method, url, **kwargs)
        self.last_result = result
        return result

    def url(self, path: str) -> str:
        path = (path or "").strip()
        if path.startswith(("http://", "https://")):
            return path
        if not path.startswith("/"):
            path = "/" + path
        base = self.base_url.rstrip("/") + "/"
        return urljoin(base, path.lstrip("/"))

    def save(self, name: str, text: str) -> str:
        """证据落盘。返回相对路径，写失败就返回空串（不阻断扫描）。"""
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:60] or "evidence"
        target = self.evidence_dir / f"{safe}.txt"
        try:
            target.write_text(text[:20000], encoding="utf-8", errors="replace")
        except OSError:
            return ""
        return str(target)


@dataclass
class ToolOutcome:
    facts: list[Fact] = field(default_factory=list)
    note: str = ""


# --------------------------------------------------------------------------
# 解析与构造
# --------------------------------------------------------------------------

def parse_target(raw: str) -> tuple[str, list[str]]:
    match = METHOD_RE.match((raw or "").strip())
    if not match:
        return "", []
    method = match.group(1).upper()
    paths = [p for p in re.split(r"\s+", match.group(2).strip()) if p]
    return method, paths


def with_param(url: str, name: str, value: str) -> str:
    """把 url 上的参数 name 设成 value；不存在就新增。

    早期版本只会「替换已存在的参数」，导致参数发现拿到一个没有查询串的
    路由时，注入 payload 根本没进请求——检查跑完永远是空结果。
    """
    parts = urlsplit(url)
    pairs: list[tuple[str, str]] = []
    replaced = False
    for key, old in parse_qsl(parts.query, keep_blank_values=True):
        if key == name:
            pairs.append((key, value))
            replaced = True
        else:
            pairs.append((key, old))
    if not replaced:
        pairs.append((name, value))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment)
    )


def _fact(
    ctx: ToolContext,
    category: FactCategory,
    title: str,
    detail: str = "",
    severity: Severity = Severity.INFO,
    status: FactStatus = FactStatus.PHENOMENON,
    *,
    action: str = "",
    target: str = "",
    observed: str = "",
    request: str = "",
    response: str = "",
    meta: dict[str, Any] | None = None,
    verification: list[str] | None = None,
    extra_evidence: list[Evidence] | None = None,
    evidence_identity: str = "",
) -> Fact:
    evidence: list[Evidence] = []
    if action or observed:
        evidence.append(
            Evidence(
                action=action,
                target=target,
                observed=observed,
                request=request,
                response=response,
                identity=evidence_identity or ctx.identity,
            )
        )
    if extra_evidence:
        evidence.extend(extra_evidence)
    fact_meta = _resolve_meta(ctx, meta, target)
    fact = Fact(
        category=category,
        title=title,
        detail=detail,
        severity=severity,
        status=status,
        evidence=evidence,
        verification=list(verification or []),
        meta=fact_meta,
        author=ctx.worker_id,
    )
    # 顺手登记到上下文：万一执行被超时打断，已产出的事实不会全丢
    if len(ctx.collected) < 500:
        ctx.collected.append(fact)
    return fact


# meta 的白名单与提取逻辑放在 dalao/meta.py：
# 调度器写入黑板前会再调一次同一个 sanitize_meta，两条路径共用一份规则。
def _resolve_meta(
    ctx: ToolContext, meta: dict[str, Any] | None, target: str
) -> dict[str, Any]:
    """meta 的收口点。

    显式传入的 meta 直接过白名单；没传时，只有「这条事实的 target
    恰好就是最近一次请求的 URL」才自动填充——否则一条「未执行」的事实
    会莫名其妙带上别的请求的状态码，黑板上就会出现假信号。
    """
    if meta is not None:
        return sanitize_meta(meta)
    last = ctx.last_result
    if last is not None and target and last.url == target:
        return meta_from_result(last)
    return {}


class _LinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):  # noqa: D102
        if tag not in ("a", "link", "script", "img", "form"):
            return
        pairs = dict(attrs)
        for key in ("href", "src", "action"):
            value = pairs.get(key)
            if value:
                self.links.append(value)


def extract_links(base_url: str, page: str) -> list[str]:
    parser = _LinkExtractor()
    try:
        parser.feed(page)
    except Exception:  # noqa: BLE001 - 脏 HTML 不该打断扫描
        return []

    origin = urlsplit(base_url)
    found: list[str] = []
    for raw in parser.links:
        if raw.startswith(("javascript:", "mailto:", "#", "data:")):
            continue
        absolute = urljoin(base_url, raw)
        parts = urlsplit(absolute)
        if parts.scheme not in ("http", "https"):
            continue
        if parts.hostname != origin.hostname:
            continue
        found.append(absolute)
    # 上限放宽到 20：之前 10 条会把首页靠后的链接（inbox、admin/stats）截掉，
    # 表现为「这两个接口明明在页面上，却从来没被测过」。
    return list(dict.fromkeys(found))[:20]


def extract_js_endpoints(page: str) -> list[str]:
    return list(dict.fromkeys(JS_ENDPOINT_RE.findall(page)))[:10]


class _FormExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag, attrs):  # noqa: D102
        pairs = dict(attrs)
        if tag == "form":
            self._current = {
                "action": pairs.get("action") or "",
                "method": (pairs.get("method") or "get").lower(),
                "fields": {},
            }
        elif tag in ("input", "textarea", "select") and self._current is not None:
            name = pairs.get("name")
            if name:
                self._current["fields"][name] = pairs.get("value") or ""

    def handle_endtag(self, tag):  # noqa: D102
        if tag == "form" and self._current is not None:
            self.forms.append(self._current)
            self._current = None


def extract_forms(base_url: str, page: str) -> list[dict]:
    """从 HTML 里抽表单与字段——这是 POST 注入与参数发现的入口。"""
    parser = _FormExtractor()
    try:
        parser.feed(page or "")
    except Exception:  # noqa: BLE001 - 脏 HTML 不该打断扫描
        return []

    origin = urlsplit(base_url).hostname
    forms: list[dict] = []
    for form in parser.forms[:3]:
        action = urljoin(base_url, form.get("action") or base_url)
        if urlsplit(action).hostname != origin:
            continue
        fields = dict(list(form["fields"].items())[:5])
        if not fields:
            continue
        forms.append({"action": action, "method": form["method"], "fields": fields})
    return forms


# --------------------------------------------------------------------------
# 参数级检查：调度由 dalao/checks/ 的注册表决定
# --------------------------------------------------------------------------

async def _param_checks(ctx: ToolContext, url: str) -> list[Fact]:
    parts = urlsplit(url)
    params = parse_qsl(parts.query, keep_blank_values=True)
    if not params:
        return []

    facts: list[Fact] = []
    limit = max(1, int(getattr(ctx.egress.scope, "max_params_per_url", 10)))
    for name, _ in params[:limit]:
        for spec in check_registry.applicable(name):
            try:
                facts.extend(await spec.run(ctx, url, name))
            except (OutOfScope, IdentityError):
                continue
    return facts


async def inspect(ctx: ToolContext, method: str, url: str) -> list[Fact]:
    """对一个 URL 做一次基线请求，再按路径与参数决定跑哪些检查。"""
    result = await ctx.request(method, url, tag="inspect")
    path = urlsplit(url).path or "/"

    if not result.ok:
        return [
            _fact(
                ctx,
                FactCategory.SERVICE,
                f"{method} {path} 请求失败",
                result.error,
                action=f"{method} {url}",
                target=url,
                observed=f"请求失败: {result.error}",
            )
        ]

    facts = [
        _fact(
            ctx,
            FactCategory.ENTRY,
            f"{method} {path} -> {result.status}",
            f"{method} {path} 返回 {result.status}，长度 {len(result.text)}。",
            action=f"{method} {url}",
            target=url,
            observed=f"响应 {result.status}，长度 {len(result.text)}",
        )
    ]

    param_facts = await _param_checks(ctx, url)
    facts.extend(param_facts)

    # 负样本：参数检查跑完了但什么都没打出来，留一条痕。
    # 没有它，下一轮 Reason 看到这条入口仍然「未验证」，会重复推。
    if not param_facts and "?" in url and len(facts) == 1:
        checks = ", ".join(check_registry.active_names())
        facts.append(
            _fact(
                ctx,
                FactCategory.ENTRY,
                f"探测无发现: {path}",
                f"对 {path} 的参数执行了 {checks} 检查，未命中。"
                f"该入口不需要重复探测。",
                action=f"检查 {url}",
                target=url,
                observed=f"执行的检查: {checks}；命中 0 条",
            )
        )

    # URL 级检查：Cookie 属性 / JWT / 表单注入 / JSON body 注入
    content_type = (result.headers.get("content-type") or "").lower()
    ctx.forms = extract_forms(url, result.text) if "text/html" in content_type else []
    ctx.json_keys = _json_keys(result.text, content_type)
    for spec in check_registry.applicable_url():
        try:
            facts.extend(await spec.run(ctx, url, result))
        except (OutOfScope, IdentityError):
            continue

    return facts


async def crawl(ctx: ToolContext, url: str) -> list[Fact]:
    result = await ctx.request("GET", url, tag="crawl")
    if not result.ok:
        return [
            _fact(
                ctx,
                FactCategory.ENTRY,
                f"GET {url} 失败",
                result.error,
                action=f"GET {url}",
                target=url,
                observed=f"请求失败: {result.error}",
            )
        ]

    facts = [
        _fact(
            ctx,
            FactCategory.ENTRY,
            f"入口页面 {urlsplit(url).path or '/'}",
            f"{url} 返回 {result.status}，长度 {len(result.text)}。",
            action=f"GET {url}",
            target=url,
            observed=f"响应 {result.status}，长度 {len(result.text)}",
        )
    ]
    for link in extract_links(url, result.text):
        facts.append(
            _fact(
                ctx,
                FactCategory.ENTRY,
                f"发现入口 {urlsplit(link).path or '/'}",
                f"从页面 {url} 解析到链接 {link}，其行为尚未验证。",
                action=f"GET {link}",
                target=link,
                observed="从 HTML 中解析出的链接",
            )
        )
    return facts


async def js_recon(ctx: ToolContext) -> list[Fact]:
    url = ctx.url("/")
    result = await ctx.request("GET", url, tag="js")
    if not result.ok:
        return []

    endpoints = extract_js_endpoints(result.text)
    if not endpoints:
        return [
            _fact(
                ctx,
                FactCategory.SUPPLY,
                "首页未发现硬编码 JS 端点",
                "首页 HTML 与内联脚本中未匹配到 /api 或 /graphql 形式的路径，"
                "该方向暂时没有可继续的入口。",
                action=f"GET {url}",
                target=url,
                observed=f"响应 {result.status}，未匹配到端点",
            )
        ]

    return [
        _fact(
            ctx,
            FactCategory.ENTRY,
            f"JS 中发现的端点 {endpoint}",
            f"首页脚本中出现路径 {endpoint}，可能是后端接口，待验证。",
            action=f"GET {endpoint}",
            target=ctx.url(endpoint),
            observed="从 JS 文本中提取",
        )
        for endpoint in endpoints
    ]


async def port_scan(ctx: ToolContext) -> list[Fact]:
    """端口扫描。

    nmap 是子进程，不经过 EgressGuard；边界由 external.nmap_scan() 里的
    Scope.check_host_port() 在启动进程前兜住。这里只负责把结果写成事实。
    """
    host = urlsplit(ctx.base_url).hostname or ""
    run, ports = await nmap_scan(ctx.egress.scope, host)

    if not run.ok:
        return [
            _fact(
                ctx,
                FactCategory.SERVICE,
                f"端口扫描未执行: {host}",
                f"尝试对 {host} 做端口扫描时中止：{run.note}。"
                f"该维度按「已尝试、无可得结论」记录，不当成扫过了。",
                action=f"运行 nmap 扫描 {host}",
                target=host,
                observed=run.note,
            )
        ]

    if not ports:
        return [
            _fact(
                ctx,
                FactCategory.SERVICE,
                f"端口扫描未发现开放端口: {host}",
                f"在 scope.scan_ports 允许的端口范围内扫描 {host}，没有 open 状态的端口。",
                action=f"运行 nmap 扫描 {host}",
                target=host,
                observed="nmap 返回的 open 端口数为 0",
            )
        ]

    facts: list[Fact] = []
    for item in ports:
        banner = " ".join(
            value
            for value in (item["service"], item["product"], item["version"])
            if value
        )
        facts.append(
            _fact(
                ctx,
                FactCategory.SERVICE,
                f"开放端口 {item['port']}/{item['protocol']} {banner}".strip(),
                f"{host}:{item['port']}/{item['protocol']} 处于开放状态，"
                f"识别为 {banner or '未知服务'}。",
                action=f"nmap -p {item['port']} {host}",
                target=f"{host}:{item['port']}",
                observed=f"端口状态 open，服务 {banner or '未知'}",
            )
        )
    return facts


# --------------------------------------------------------------------------
# 鉴权对比
# --------------------------------------------------------------------------

IDENTITY_PREFIX_RE = re.compile(r"^@([A-Za-z0-9_.\-]+)\s+(.*)$")


def split_identity(raw: str) -> tuple[str, str]:
    """拆出 `@userA GET /x` 里的身份前缀。没有前缀就是匿名。"""
    text = (raw or "").strip()
    match = IDENTITY_PREFIX_RE.match(text)
    if not match:
        return "", text
    return match.group(1), match.group(2).strip()


PRIVILEGED_HINTS = ("admin", "manage", "internal", "debug", "console", "system")


def _looks_privileged(path: str) -> bool:
    lowered = (path or "").lower()
    return any(hint in lowered for hint in PRIVILEGED_HINTS)


async def check_identity_uniqueness(ctx: ToolContext) -> list[tuple[str, str]]:
    """身份自检：确认两个身份不是同一个会话。

    优先用 scope.identity_probe_path（如 /api/me）一次请求确认；没配就退回
    「两条业务路径指纹一致」的启发式。结果记在 ctx.authz 里，整轮只探一次。
    """
    scope = ctx.egress.scope
    probe_path = (scope.identity_probe_path or "").strip()
    if not ctx.authz.probed and probe_path:
        for item in ctx.egress.identities.real():
            try:
                result = await ctx.request(
                    "GET", ctx.url(probe_path), identity=item.name, tag="authz-me"
                )
            except (OutOfScope, IdentityError):
                continue
            if result.ok and result.status == 200:
                ctx.authz.observe_probe(item.name, result.text)
        ctx.authz.probed = True
    return ctx.authz.duplicate_pairs()


def _duplicate_fact(ctx: ToolContext, left: str, right: str, path: str) -> Fact:
    probe_path = (ctx.egress.scope.identity_probe_path or "").strip()
    where = probe_path or "至少两条业务路径"
    detail = (
        f"身份 {left} 与 {right} 在 {where} 上返回完全一致的响应指纹，"
        f"说明它们可能是同一个会话。此时「两个身份内容相同」既不能证明水平越权，"
        f"也不能证明垂直越权；本次已跳过这一身份对的权限判定。"
        f"请检查 config/identities.json 是否把同一份 cookie 配给了两个身份。"
    )
    target = ctx.url(probe_path) if probe_path else ctx.url(path)
    return _fact(
        ctx,
        FactCategory.AUTHZ,
        f"身份可能重复: {left} / {right}",
        detail,
        Severity.INFO,
        FactStatus.PHENOMENON,
        action=f"分别以 {left}、{right} GET {target}",
        target=target,
        observed=f"{left} 与 {right} 的响应指纹一致",
        extra_evidence=[
            Evidence(
                action=f"以 {left} GET {target}",
                target=target,
                observed="响应指纹 A",
                identity=left,
            ),
            Evidence(
                action=f"以 {right} GET {target}",
                target=target,
                observed="响应指纹 A（与左侧一致）",
                identity=right,
            ),
        ],
        verification=[
            f"1. 以 {left} 请求 {target}，记录响应指纹",
            f"2. 以 {right} 请求 {target}，指纹与 {left} 完全一致",
            "3. 判定：两个身份可能是同一会话，跳过权限对比",
        ],
        evidence_identity=left,
    )


async def check_authz(ctx: ToolContext, path: str) -> list[Fact]:
    """同一路径，多个身份各打一次，比差异。

    判两级：拿不到归属证明的只给现象；匿名直接拿到 PII 的才升级为漏洞。
    """
    book = ctx.egress.identities
    real = book.real()
    if not real:
        return [
            _fact(
                ctx,
                FactCategory.AUTHZ,
                "鉴权检查未执行：没有配置身份",
                "黑板上只有匿名身份，无法做跨身份对比。这不是「没有越权」，"
                "而是「没法测」——需要 config/identities.json。",
                action=f"GET {path}",
                target=path,
                observed="identities 里没有非匿名身份",
            )
        ]

    url = ctx.url(path)
    duplicate_pairs = await check_identity_uniqueness(ctx)
    probes: dict[str, Probe] = {}
    failures: list[str] = []
    for name in ["anon"] + [item.name for item in real]:
        try:
            result = await ctx.request("GET", url, identity=name, tag="authz")
        except (OutOfScope, IdentityError) as exc:
            failures.append(f"{name}: {exc}")
            continue
        probes[name] = Probe(name, result, signature(result.text))

    if len(probes) < 2:
        return [
            _fact(
                ctx,
                FactCategory.AUTHZ,
                f"鉴权检查未执行: {path}",
                "可用身份不足两个，或请求全部被拒：" + ("; ".join(failures) or "未知原因"),
                action=f"GET {url}",
                target=url,
                observed="; ".join(failures) or "可用身份不足两个",
            )
        ]

    facts: list[Fact] = []
    for left, right in duplicate_pairs:
        if ctx.authz.report_once(left, right):
            facts.append(_duplicate_fact(ctx, left, right, path))

    # 过期身份先摘出来：它们的 401 不是「权限差异」，是「这次根本没测成」。
    expired: list[tuple[str, int]] = [
        (name, probes[name].result.status)
        for name in probes
        if name != "anon" and ctx.egress.health.is_expired(name)
    ]
    if expired:
        names = "、".join(f"{name}（{status}）" for name, status in expired)
        first = probes[expired[0][0]]
        facts.append(
            _fact(
                ctx,
                FactCategory.AUTHZ,
                f"身份已失效，鉴权对比未成立: {path}",
                f"身份 {names} 的会话返回 401 或跳转登录页，说明凭证已过期。"
                f"本次跨身份对比无法判定越权——这不是「没有差异」，而是「没测成」。"
                f"请重新登录后更新 identities 文件再跑，或先执行 "
                f"`python -m dalao identity check` 确认身份可用。",
                Severity.INFO,
                FactStatus.PHENOMENON,
                action=f"以 {'、'.join(name for name, _ in expired)} GET {url}",
                target=url,
                observed=f"{names} 的响应状态码",
                meta=meta_from_result(first.result),
                evidence_identity=expired[0][0],
            )
        )
        probes = {
            name: probe
            for name, probe in probes.items()
            if all(name != bad for bad, _ in expired)
        }
        real = [item for item in real if all(item.name != bad for bad, _ in expired)]
        if len(probes) < 2:
            return facts

    anon = probes.get("anon")
    highs = [item for item in real if item.role == "high"]
    lows = [item for item in real if item.role != "high"]

    # ① 匿名 vs 已登录：内容一致 = 未授权
    if anon is not None and anon.result.status == 200:
        for item in real:
            probe = probes.get(item.name)
            if probe is None or probe.result.status != 200:
                continue
            if not similar(anon.sig, probe.sig):
                continue
            hits = pii_fields(anon.sig)
            shared = shared_object_ids(anon.result.text, probe.result.text)
            shared_note = f"；同一对象 id={', '.join(shared)}" if shared else ""
            if hits:
                facts.append(
                    _fact(
                        ctx,
                        FactCategory.AUTHZ,
                        f"未授权访问敏感数据: {path}",
                        f"未携带任何凭证请求 {path} 返回 200，响应包含 "
                        f"{', '.join(hits)} 等结构化字段，与已登录身份 {item.name} "
                        f"得到的内容一致{shared_note}，属于未授权访问敏感数据。",
                        Severity.HIGH,
                        FactStatus.VULNERABILITY,
                        action=f"以匿名身份 GET {url}",
                        target=url,
                        observed=f"响应 200，body 含字段 {', '.join(hits)}{shared_note}",
                        request=f"GET {url}",
                        response=anon.result.snippet(200),
                        meta=meta_from_result(anon.result),
                        evidence_identity="anon",
                        extra_evidence=[
                            Evidence(
                                action=f"以 {item.name} GET {url}",
                                target=url,
                                observed=f"响应 {probe.result.status}，body 含字段 "
                                f"{', '.join(hits)}",
                                request=f"GET {url}",
                                response=probe.result.snippet(160),
                                identity=item.name,
                            )
                        ],
                        verification=[
                            f"1. 匿名 GET {url} → {anon.result.status}，"
                            f"body 含 {', '.join(hits)}",
                            f"2. 以 {item.name} GET {url} → "
                            f"{probe.result.status}，结构一致{shared_note}",
                            f"3. 判定：未授权即可读取敏感字段",
                        ],
                    )
                )
            elif _looks_privileged(path):
                # 公开页面（搜索、静态文件）本来就人人一样，不落现象，否则全是噪音
                facts.append(
                    _fact(
                        ctx,
                        FactCategory.AUTHZ,
                        f"匿名与登录身份返回相同内容: {path}",
                        f"匿名请求与 {item.name} 请求的响应结构一致，但响应里没有"
                        f"可强判的敏感字段，先按现象记录。",
                        Severity.MEDIUM,
                        FactStatus.PHENOMENON,
                        action=f"以匿名身份 GET {url}",
                        target=url,
                        observed=f"响应 200，与 {item.name} 的响应结构相似{shared_note}",
                        meta=meta_from_result(anon.result),
                        evidence_identity="anon",
                        extra_evidence=[
                            Evidence(
                                action=f"以 {item.name} GET {url}",
                                target=url,
                                observed=f"响应 {probe.result.status}，结构相似",
                                identity=item.name,
                            )
                        ],
                        verification=[
                            f"1. 匿名 GET {url} → {anon.result.status}",
                            f"2. 以 {item.name} GET {url} → {probe.result.status}",
                            "3. 结构一致但无可强判字段，留作现象",
                        ],
                    )
                )
            break

    # ② 垂直越权：低权与高权拿到同样内容。
    #    只有「匿名被拒 + 路径看起来是特权功能」才成立——
    #    公开页面上所有人看到的都一样，那不叫垂直越权。
    if (
        anon is not None
        and anon.result.status != 200
        and _looks_privileged(path)
    ):
        for high in highs:
            high_probe = probes.get(high.name)
            if high_probe is None or high_probe.result.status != 200:
                continue
            for low in lows:
                low_probe = probes.get(low.name)
                if low_probe is None or low_probe.result.status != 200:
                    continue
                if ctx.authz.is_duplicate(high.name, low.name):
                    continue
                if not similar(high_probe.sig, low_probe.sig):
                    continue
                shared = shared_object_ids(high_probe.result.text, low_probe.result.text)
                shared_note = f"；同一对象 id={', '.join(shared)}" if shared else ""
                facts.append(
                    _fact(
                        ctx,
                        FactCategory.AUTHZ,
                        f"低权身份与高权身份内容一致: {path}",
                        f"{low.name}（role={low.role}）与 {high.name}（role=high）在同一路径"
                        f"返回结构一致的内容，且匿名访问被拒（{anon.result.status}）"
                        f"{shared_note}，说明该路径只校验了登录、未校验角色，先按现象记录。",
                        Severity.MEDIUM,
                        FactStatus.PHENOMENON,
                        action=f"以 {low.name} GET {url}",
                        target=url,
                        observed=f"响应 200，与 {high.name} 的响应结构相似，"
                        f"匿名响应 {anon.result.status}{shared_note}",
                        meta=meta_from_result(low_probe.result),
                        evidence_identity=low.name,
                        extra_evidence=[
                            Evidence(
                                action=f"以 {high.name} GET {url}",
                                target=url,
                                observed=f"响应 {high_probe.result.status}，结构相似",
                                request=f"GET {url}",
                                response=high_probe.result.snippet(160),
                                identity=high.name,
                            )
                        ],
                        verification=[
                            f"1. 匿名 GET {url} → {anon.result.status}（被拒）",
                            f"2. {low.name} GET {url} → {low_probe.result.status}",
                            f"3. {high.name} GET {url} → {high_probe.result.status}，"
                            f"结构一致{shared_note}",
                            "4. 判定：只校验登录、未校验角色，留作现象",
                        ],
                    )
                )
                break

    # ③ 水平越权：两个低权身份看到同一份内容，而匿名被拒。
    #    特权路径交给垂直越权判，这里跳过，避免同一个点报两次。
    if (
        anon is not None
        and anon.result.status != 200
        and not _looks_privileged(path)
    ):
        for index, left in enumerate(lows):
            for right in lows[index + 1 :]:
                a = probes.get(left.name)
                b = probes.get(right.name)
                if a is None or b is None:
                    continue
                if a.result.status != 200 or b.result.status != 200:
                    continue
                if ctx.authz.is_duplicate(left.name, right.name):
                    continue
                if not similar(a.sig, b.sig):
                    continue
                shared = shared_object_ids(a.result.text, b.result.text)
                shared_note = f"；同一对象 id={', '.join(shared)}" if shared else ""
                facts.append(
                    _fact(
                        ctx,
                        FactCategory.AUTHZ,
                        f"两个低权身份返回相同内容: {path}",
                        f"{left.name} 与 {right.name} 在同一资源上返回结构一致的内容，"
                        f"匿名访问被拒（{anon.result.status}）{shared_note}，提示该资源"
                        f"只校验了登录、未校验归属，先按现象记录。",
                        Severity.MEDIUM,
                        FactStatus.PHENOMENON,
                        action=f"以 {left.name} 和 {right.name} GET {url}",
                        target=url,
                        observed=f"两者响应 200 且结构相似，匿名响应 "
                        f"{anon.result.status}{shared_note}",
                        meta=meta_from_result(a.result),
                        evidence_identity=left.name,
                        extra_evidence=[
                            Evidence(
                                action=f"以 {right.name} GET {url}",
                                target=url,
                                observed=f"响应 {b.result.status}，结构相似",
                                request=f"GET {url}",
                                response=b.result.snippet(160),
                                identity=right.name,
                            )
                        ],
                        verification=[
                            f"1. 匿名 GET {url} → {anon.result.status}（被拒）",
                            f"2. {left.name} GET {url} → {a.result.status}，"
                            f"响应含对象 {', '.join(shared) or '结构指纹'}",
                            f"3. {right.name} GET {url} → {b.result.status}，"
                            f"结构一致{shared_note}",
                            "4. 判定：只校验登录、未校验归属；归属证明需走 chain",
                        ],
                    )
                )

    # ④ 负样本：测过没差异也要留痕，否则下一轮会重复推同一个方向
    if not facts:
        baseline = probes.get("anon") or next(iter(probes.values()))
        matrix = "；".join(
            f"{name}={probes[name].result.status}" for name in sorted(probes)
        )
        facts.append(
            _fact(
                ctx,
                FactCategory.AUTHZ,
                f"鉴权对比无差异: {path}",
                f"用 {', '.join(sorted(probes))} 分别请求 {path}，"
                f"未发现可判定的越权差异。矩阵：{matrix}。",
                action=f"跨身份请求 {url}",
                target=url,
                observed=f"身份矩阵 {matrix}，无可判定差异",
                meta=meta_from_result(baseline.result),
                evidence_identity=baseline.identity,
                verification=[
                    f"1. 逐身份 GET {url}：{matrix}",
                    "2. 对比响应指纹与 PII 字段",
                    "3. 未命中未授权/水平/垂直条件，留作负样本",
                ],
            )
        )

    return facts


# --------------------------------------------------------------------------
# nuclei：模板命中一律先落现象
# --------------------------------------------------------------------------

_NUCLEI_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}

_TEMPLATE_TAG_CATEGORY = (
    ("xss", FactCategory.CLIENT_SINK),
    ("sqli", FactCategory.PARSER),
    ("sql", FactCategory.PARSER),
    ("ssrf", FactCategory.PARSER),
    ("rce", FactCategory.PARSER),
    ("command", FactCategory.PARSER),
    ("lfi", FactCategory.FILE_TRUST),
    ("traversal", FactCategory.FILE_TRUST),
    ("upload", FactCategory.FILE_TRUST),
    ("exposure", FactCategory.DATA_EXPOSURE),
    ("disclosure", FactCategory.DATA_EXPOSURE),
    ("default-login", FactCategory.CREDENTIAL),
    ("auth", FactCategory.AUTHZ),
    ("cve", FactCategory.SUPPLY),
)


def _category_for_template(match: dict) -> FactCategory:
    tags = " ".join(match.get("tags") or []).lower()
    for key, category in _TEMPLATE_TAG_CATEGORY:
        if key in tags:
            return category
    return FactCategory.SERVICE


async def nuclei_probe(ctx: ToolContext, path: str) -> list[Fact]:
    """跑一遍 nuclei（按标签裁剪），命中落成现象。

    为什么一律给现象：模板命中只说明「某个公开 POC 的特征对上了」，
    不等于我们复核过。要升级为漏洞，得走第二步的二次验证。
    """
    scope = ctx.egress.scope
    url = ctx.url(path or "/")

    if not scope.nuclei_enabled:
        return [
            _fact(
                ctx,
                FactCategory.SERVICE,
                "nuclei 未启用",
                "scope 里 nuclei_enabled 为 false，模板扫描没有执行。"
                "这不是「没发现漏洞」，而是「没扫」。",
                action=f"尝试对 {url} 运行 nuclei",
                target=url,
                observed="nuclei_enabled=false",
            )
        ]

    remaining = scope.max_requests - ctx.egress.used
    budget = min(scope.nuclei_budget, max(0, remaining))
    if budget <= 0:
        return [
            _fact(
                ctx,
                FactCategory.SERVICE,
                "nuclei 未执行：预算不足",
                f"剩余请求预算 {remaining}，不足以覆盖 nuclei 块预算 "
                f"{scope.nuclei_budget}，已跳过。",
                action=f"尝试对 {url} 运行 nuclei",
                target=url,
                observed="请求预算不足",
            )
        ]

    # nuclei 自己的请求无法逐条审计，按块扣预算并在审计里留痕
    ctx.egress.charge(budget, note=f"nuclei {url}", worker=ctx.worker_id)
    run, matches = await nuclei_scan(scope, url)

    if not run.ok:
        return [
            _fact(
                ctx,
                FactCategory.SERVICE,
                f"nuclei 未执行: {run.note or '未知原因'}",
                f"尝试对 {url} 运行 nuclei，未能完成：{run.note}。"
                f"该结果不能当成「没漏洞」。",
                action=f"运行 nuclei 扫描 {url}",
                target=url,
                observed=run.note or "执行失败",
            )
        ]

    if not matches:
        return [
            _fact(
                ctx,
                FactCategory.SERVICE,
                f"nuclei 未命中: {path or '/'}",
                f"按标签 {scope.nuclei_tags or '默认'}、严重度 "
                f"{','.join(scope.nuclei_severity)} 跑完模板，没有命中。",
                action=f"运行 nuclei 扫描 {url}",
                target=url,
                observed="模板命中数 0",
            )
        ]

    facts: list[Fact] = []
    verified_urls: set[str] = set()
    verify_budget = scope.nuclei_verify_limit if scope.nuclei_verify else 0
    verified_count = 0

    for match in matches:
        category = _category_for_template(match)
        name = match.get("name") or match.get("template") or "未命名模板"
        tags = ",".join(match.get("tags") or []) or "无标签"
        severity = _NUCLEI_SEVERITY.get(match.get("severity", "info"), Severity.INFO)
        target_url = match.get("matched_at") or url

        confirmed: list[Fact] = []
        verify_note = "未复核"
        if verify_budget and verified_count < verify_budget:
            key = target_url.split("#", 1)[0]
            if key not in verified_urls:
                verified_urls.add(key)
                verified_count += 1
                allowed, reason = scope.check("GET", target_url)
                if not allowed:
                    verify_note = f"跳过复核（{reason}）"
                else:
                    try:
                        local_facts = await inspect(ctx, "GET", target_url)
                    except (OutOfScope, IdentityError) as exc:
                        local_facts = []
                        verify_note = f"复核失败（{exc}）"
                    else:
                        confirmed = [
                            item
                            for item in local_facts
                            if item.status is FactStatus.VULNERABILITY
                        ]
                        verify_note = (
                            "已由本地检查独立复现"
                            if confirmed
                            else "本地检查未复现"
                        )
            else:
                verify_note = "同一地址已复核过，不再重复"

        if confirmed:
            # 用自己的检查结果作为事实：证据、判定、标题都来自我们，
            # 模板只负责「提示去这里看」。
            for item in confirmed:
                item.detail += (
                    f"（nuclei 模板 {match.get('template')} 命中该地址后，"
                    f"本地检查独立复现）"
                )
                item.verification.append(
                    f"模板 {match.get('template')} 命中 {target_url}，"
                    f"本地 {item.title} 复核通过"
                )
                facts.append(item)
            continue

        facts.append(
            _fact(
                ctx,
                category,
                f"模板命中: {name}（{match.get('severity')}）",
                f"nuclei 模板 {match.get('template')} 在 {target_url} 命中，"
                f"severity={match.get('severity')}，tags={tags}。"
                f"二次验证结论：{verify_note}。",
                severity,
                FactStatus.PHENOMENON,
                action=f"运行 nuclei 扫描 {url}",
                target=target_url,
                observed=f"模板 {match.get('template')} 命中；{verify_note}",
            )
        )

    return facts


# --------------------------------------------------------------------------
# 分发
# --------------------------------------------------------------------------

def _path_of(target: str) -> str:
    text = (target or "").strip()
    if text.lower().startswith("authz:"):
        text = text.split(":", 1)[1].strip()
    match = re.match(r"^(?:GET|HEAD|POST|OPTIONS)\s+(\S+)", text, re.IGNORECASE)
    path = match.group(1) if match else text
    return path if path.startswith("/") else ""


def _denied_reason(ctx: ToolContext, target: str) -> dict | None:
    """人工 denylist 命中就不发任何请求。约束优先于任何规划器。"""
    path = _path_of(target)
    if not path:
        return None
    for deny in ctx.deny_paths:
        if deny and path.startswith(deny):
            return {"path": path, "hint": deny}
    return None


async def execute(ctx: ToolContext, intent: Intent) -> ToolOutcome:
    raw = (intent.action.target or "").strip()
    identity, target = split_identity(raw)
    previous = ctx.identity
    ctx.identity = identity

    try:
        denied = _denied_reason(ctx, target)
        if denied is not None:
            return ToolOutcome(
                facts=[
                    _fact(
                        ctx,
                        FactCategory.ENTRY,
                        f"人工禁测跳过: {denied['path']}",
                        f"该路径命中人工 denylist（{denied['hint']}），本次未发送任何请求。",
                        action=f"按人工约束跳过 {target}",
                        target=denied["path"],
                        observed="deny 约束生效，未发请求",
                    )
                ],
                note=f"人工禁测跳过: {denied['path']}",
            )

        spec = registry.match(target)
        if spec is None:
            return ToolOutcome(
                facts=[
                    _fact(
                        ctx,
                        FactCategory.ENTRY,
                        f"没有匹配的工具: {target[:60]}",
                        f"target 没有命中任何已注册工具的路由规则，本次未执行。"
                        f"已注册工具：{', '.join(registry.names()) or '无'}。",
                        action=f"按 target 路由 {target[:60]}",
                        target=target,
                        observed="registry.match 返回 None",
                    )
                ],
                note=f"无匹配工具: {target[:60]}",
            )

        max_tier = ctx.egress.scope.max_tier
        if tier_rank(spec.tier) > tier_rank(max_tier):
            return ToolOutcome(
                facts=[
                    _fact(
                        ctx,
                        FactCategory.ENTRY,
                        f"强度档不允许: {spec.name}",
                        f"工具 {spec.name} 属于 {spec.tier} 档，当前 scope.max_tier="
                        f"{max_tier}，本次未执行。",
                        action=f"按 target 路由 {target[:60]}",
                        target=target,
                        observed=f"tier={spec.tier} > max_tier={max_tier}",
                    )
                ],
                note=f"强度档拒绝: {spec.name}",
            )

        facts, note = await spec.run(ctx, target, intent.action.verb)
        return ToolOutcome(facts=facts, note=note)
    finally:
        ctx.identity = previous
