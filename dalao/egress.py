"""EgressGuard：唯一的出站通道。

所有工具（爬虫、探测、注入）都不允许自己 new 一个 httpx client，
必须走这里。它同时承担四件事：

    1. 授权边界：目标不在 scope 里，直接拒绝并记录
    2. 限速：按 host 令牌桶，避免打挂业务
    3. 预算：全局请求上限，防止 Agent 跑飞
    4. 审计：每条请求落 JSONL，敏感头/参数脱敏

这不是「额外的安全功能」，而是本来就必须集中做的工程点。
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx
from pydantic import BaseModel, ConfigDict, Field

from .identity import IdentityBook, IdentityError, IdentityHealth

METADATA_HOST = "169.254.169.254"

_PRIVATE_NETS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "0.0.0.0/8",
        "100.64.0.0/10",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)

# 敏感字段：审计日志里必须打码，报告里也不该出现明文。
_SENSITIVE_KEY = re.compile(
    r"(token|secret|password|passwd|pwd|api[_-]?key|authorization|"
    r"session|cookie|sid|signature|jwt)",
    re.IGNORECASE,
)
_MASK = "***"


class OutOfScope(RuntimeError):
    """目标不在授权范围。调用方不应吞掉这个异常，要记审计。"""


class BudgetExhausted(RuntimeError):
    """全局请求预算用尽。"""


# --------------------------------------------------------------------------
# scope
# --------------------------------------------------------------------------

class Scope(BaseModel):
    """授权范围声明。没有这个文件，任何扫描都不能启动。"""

    model_config = ConfigDict(extra="forbid")

    engagement: str = ""
    authorized_by: str = ""
    note: str = ""

    allow_hosts: list[str] = Field(default_factory=list)
    allow_ports: list[int] = Field(default_factory=list)
    allow_schemes: list[str] = Field(default_factory=lambda: ["http", "https"])
    allow_private_ranges: bool = False

    max_requests: int = 1000
    rate_per_host_rps: float = 4.0
    methods: list[str] = Field(
        default_factory=lambda: ["GET", "HEAD", "POST", "OPTIONS"]
    )
    deny_path_regex: list[str] = Field(default_factory=list)

    # 端口扫描的独立白名单。
    # 默认空 = 外部扫描工具能力关闭；它不是 allow_ports 的子集关系，
    # 因为「允许访问 8000 端口」和「允许扫 8000 端口」是两回事。
    scan_ports: list[int] = Field(default_factory=list)

    # nuclei：默认关闭。开启前先确认目标授权与扫描窗口。
    nuclei_enabled: bool = False
    nuclei_bin: str = "nuclei"
    nuclei_severity: list[str] = Field(
        default_factory=lambda: ["medium", "high", "critical"]
    )
    nuclei_tags: list[str] = Field(default_factory=list)
    nuclei_exclude_tags: list[str] = Field(
        default_factory=lambda: ["dos", "fuzz", "brute-force", "intrusive"]
    )
    nuclei_rate_limit: int = 50
    nuclei_timeout: int = 10
    nuclei_budget: int = 300
    # 模板命中后用本地检查二次验证（命中只是线索，不是结论）
    nuclei_verify: bool = True
    nuclei_verify_limit: int = 10

    # 强度档上限：passive < safe < intrusive
    # 默认 intrusive 保持既有行为；收紧到 safe 会整体禁用 nmap/nuclei。
    max_tier: str = "intrusive"

    # 单条方向的软超时：到点先收结果，不整条丢掉
    intent_soft_timeout: int = 120

    # 身份自检路径（如 /api/me）：配了就先请求一次，确认两个身份不是同一会话；
    # 留空则退回「两条业务路径指纹一致」的启发式。
    identity_probe_path: str = ""

    # 观察-反思 Agent：默认关闭。开启后按间隔综合事实，空转时也会补一轮。
    analyst_enabled: bool = False
    analyst_interval: int = 20

    # 规则策略：空列表 = 使用 manifest 默认；
    # 条目可以是规则 ID，也可以是规则包名（injection/auth/...）。
    rules_enabled: list[str] = Field(default_factory=list)
    rules_disabled: list[str] = Field(default_factory=list)

    # 工作挡位与并发：standard 保持保守默认；strong 提高并发与预算；
    # custom 完全使用显式字段。工具级限速按 Egress tag 覆盖。
    gear: str = "standard"
    workers: int = 1
    tool_rps: dict[str, float] = Field(default_factory=dict)
    nmap_max_rate: int = 200

    # 带外回连：默认关闭；配置 base_url 后由外部 OOB 进程接收 hit
    oob_enabled: bool = False
    oob_base_url: str = ""
    oob_ttl: int = 300

    # JS 分析（AST/taint/source map）默认关闭，避免改变既有事实数量
    js_analysis_enabled: bool = False

    # 遇到 429/5xx 自适应降速
    adaptive_rate: bool = False
    adaptive_min_rps: float = 1.0

    # 单个 URL 上最多测几个参数（原来是硬编码 3）
    max_params_per_url: int = 10

    # 字典发现：默认关闭。开启后每轮最多消耗 dirb_budget 次请求
    dirb_enabled: bool = False
    dirb_dir: str = "wordlists"
    dirb_lists: list[str] = Field(default_factory=lambda: ["quickhits.txt", "common.txt"])
    dirb_budget: int = 300

    # 参数名发现：给已知接口追加参数，看响应是否变化
    params_enabled: bool = False
    params_dir: str = ""            # 空则复用 dirb_dir
    params_lists: list[str] = Field(default_factory=lambda: ["params.txt"])
    params_budget: int = 100

    # JWT 弱密钥：离线用字典重算签名
    jwt_secret_enabled: bool = True
    jwt_secret_dir: str = ""        # 空则复用 dirb_dir
    jwt_secret_list: str = "jwt-secrets.txt"
    jwt_secret_limit: int = 50000

    # 多步链：A 写入、B 读取（至少两个身份）
    chain_enabled: bool = False
    chain_paths: list[str] = Field(default_factory=list)

    # 出口代理：设置后所有请求经代理出去（网络层兜底边界）
    proxy_url: str = ""

    # 浏览器渲染（可选，依赖 playwright）
    browser_enabled: bool = False

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.model_validate(raw)

    # ---- 判定 ----------------------------------------------------------
    def check(self, method: str, url: str) -> tuple[bool, str]:
        method = method.upper()
        if method not in self.methods:
            return False, f"METHOD 未授权: {method}"

        try:
            parts = urlsplit(url)
        except ValueError:
            return False, "URL 无法解析"

        scheme = (parts.scheme or "").lower()
        if scheme not in self.allow_schemes:
            return False, f"SCHEME 未授权: {scheme}"

        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return False, "URL 缺少 host"

        if host == METADATA_HOST:
            return False, "云元数据地址一律拒绝"

        if not self._host_allowed(host):
            return False, f"HOST 不在 scope.allow_hosts: {host}"

        try:
            port = parts.port
        except ValueError:
            return False, "URL 端口非法"

        if port is None:
            port = 443 if scheme == "https" else 80
        if self.allow_ports and port not in self.allow_ports:
            return False, f"PORT 未授权: {port}"

        if not self.allow_private_ranges and _is_private_host(host):
            return False, f"内网/回环地址未授权: {host}"

        path = parts.path or "/"
        query = f"?{parts.query}" if parts.query else ""
        for pattern in self.deny_path_regex:
            try:
                if re.search(pattern, path + query):
                    return False, f"路径命中 deny_path_regex: {pattern}"
            except re.error:
                continue

        return True, ""

    def check_host_port(self, host: str, port: int) -> tuple[bool, str]:
        """外部工具（nmap 等）的边界校验。

        这些工具是子进程，不经过 EgressGuard，所以必须在启动进程之前
        用同一套 scope 规则挡一次：host 是否在 allow_hosts、端口是否在
        scan_ports、内网地址是否授权。
        """
        host = (host or "").lower().rstrip(".")
        if not host:
            return False, "缺少 host"
        if host == METADATA_HOST:
            return False, "云元数据地址一律拒绝"
        if not self._host_allowed(host):
            return False, f"HOST 不在 scope.allow_hosts: {host}"
        if port not in self.scan_ports:
            return False, f"PORT 不在 scope.scan_ports: {port}"
        if not self.allow_private_ranges and _is_private_host(host):
            return False, f"内网/回环地址未授权: {host}"
        return True, ""

    def _host_allowed(self, host: str) -> bool:
        for pattern in self.allow_hosts:
            candidate = pattern.lower().rstrip(".")
            if candidate.startswith("*."):
                suffix = candidate[1:]          # ".example.com"
                if host == candidate[2:] or host.endswith(suffix):
                    return True
            elif host == candidate:
                return True
        return False


def _is_private_host(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        # 域名不做 DNS 解析判断：解析结果不可信，且会在 Guard 里引入网络 IO。
        return False
    for net in _PRIVATE_NETS:
        if net.version == ip.version and ip in net:
            return True
    return False


# --------------------------------------------------------------------------
# 脱敏
# --------------------------------------------------------------------------

def redact_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.query:
        return url
    pairs = [
        (key, _MASK if _SENSITIVE_KEY.search(key) else value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
    ]
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(pairs), parts.fragment)
    )


def redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        key: (_MASK if _SENSITIVE_KEY.search(key) else value)
        for key, value in headers.items()
    }


def redact_text(text: str, limit: int = 400) -> str:
    """响应片段落库前截断，避免把整页 HTML 塞进黑板；顺带把密钥类值打码。"""
    if not text:
        return ""
    trimmed = text[:limit]
    return re.sub(
        r"(?i)((?:token|secret|password|passwd|session|jwt|api[_-]?key|"
        r"secret[_-]?key|db[_-]?password)[\"'\s:=]+)([^\s\"'&,;}]+)",
        r"\1" + _MASK,
        trimmed,
    )


# --------------------------------------------------------------------------
# 限速 / 审计 / 结果
# --------------------------------------------------------------------------

class _RateLimiter:
    """按 host 的最小间隔限速，比令牌桶更好实现且足够用。"""

    def __init__(self, rps: float) -> None:
        self.min_interval = 1.0 / max(rps, 0.1)
        self._next_at: dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def acquire(self, key: str) -> None:
        async with self._lock:
            current = time.monotonic()
            next_at = self._next_at.get(key, 0.0)
            wait = max(0.0, next_at - current)
            self._next_at[key] = max(current, next_at) + self.min_interval
        if wait > 0:
            await asyncio.sleep(wait)


class AuditLog:
    """JSONL 审计。同时留在内存里，供报告直接引用。"""

    def __init__(self, path: str | Path | None) -> None:
        self.path = Path(path) if path else None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def write(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False)
        if self.path is None:
            return
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")


@dataclass(slots=True)
class EgressResult:
    ok: bool
    status: int
    url: str
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    elapsed: float = 0.0
    size: int = 0
    error: str = ""
    identity: str = ""
    # 原始 Set-Cookie 行（headers 字典会把多条合并，这里单独留）
    set_cookies: list[str] = field(default_factory=list)

    def snippet(self, limit: int = 200) -> str:
        return redact_text(self.text, limit)


# --------------------------------------------------------------------------
# Egress
# --------------------------------------------------------------------------

class Egress:
    def __init__(
        self,
        scope: Scope,
        audit_path: str | Path | None = None,
        *,
        timeout: float = 10.0,
        max_body: int = 200_000,
        client: httpx.AsyncClient | None = None,
        identities: IdentityBook | None = None,
    ) -> None:
        self.scope = scope
        self.audit = AuditLog(audit_path)
        self.timeout = timeout
        self.max_body = max_body
        self._client = client
        self._owns_client = client is None
        self._limiter = _RateLimiter(scope.rate_per_host_rps)
        self._tool_limiters: dict[str, _RateLimiter] = {}
        self._host_penalty: dict[str, float] = {}
        # 多 Worker 共享预算：预算检查和占位必须是原子的，否则并发会超发
        self._budget_lock = threading.Lock()
        self.identities = identities or IdentityBook.empty()
        # 会话健康表：401 / 跳登录页就把身份标失效，报告据此提示「不是没差异，是没测成」
        self.health = IdentityHealth()
        self.used = 0
        self.denied = 0
        self.records: list[dict] = []

    # ---- 生命周期 ------------------------------------------------------
    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=httpx.Timeout(self.timeout),
                follow_redirects=False,
                proxy=self.scope.proxy_url or None,
                limits=httpx.Limits(
                    max_connections=16, max_keepalive_connections=8
                ),
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and self._owns_client:
            await self._client.aclose()
        self._client = None

    def _tool_limiter(self, tag: str) -> "_RateLimiter | None":
        """按 tag 的额外限速；未配置就不额外限速（仍受 host 限速）。"""
        if not tag:
            return None
        rate = float(self.scope.tool_rps.get(tag, 0) or 0)
        if rate <= 0:
            return None
        limiter = self._tool_limiters.get(tag)
        if limiter is None:
            limiter = _RateLimiter(rate)
            self._tool_limiters[tag] = limiter
        return limiter

    def _adapt(self, host: str, status: int) -> None:
        """429/5xx 时降速，2xx/3xx 时缓慢恢复；只在 adaptive_rate=true 时启用。"""
        current = self._host_penalty.get(host, 0.0)
        min_rps = max(float(self.scope.adaptive_min_rps), 0.1)
        max_penalty = min(10.0, 1.0 / min_rps)
        if status in (429, 502, 503, 504):
            base = 1.0 / max(float(self.scope.rate_per_host_rps), 0.1)
            self._host_penalty[host] = min(max_penalty, max(0.25, current * 2 or base))
        elif 200 <= status < 400 and current > 0:
            reduced = current * 0.5
            if reduced < 0.05:
                self._host_penalty.pop(host, None)
            else:
                self._host_penalty[host] = reduced

    # ---- 请求 ----------------------------------------------------------
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        data: dict | None = None,
        json_body: dict | None = None,
        content: bytes | None = None,
        worker: str = "",
        tag: str = "",
        identity: str = "",
    ) -> EgressResult:
        method = method.upper()
        client = await self._get_client()

        # 身份：只影响请求头，不影响边界判定
        merged_headers = dict(headers or {})
        identity_name = ""
        if self.identities is not None:
            ident = self.identities.get(identity)
            if ident is None:
                raise IdentityError(f"未知身份: {identity!r}")
            identity_name = ident.name
            for key, value in ident.request_headers().items():
                merged_headers.setdefault(key, value)

        try:
            request = client.build_request(
                method,
                url,
                headers=merged_headers,
                params=params,
                data=data,
                json=json_body,
                content=content,
            )
        except Exception as exc:  # noqa: BLE001 - 构造失败也要返回结构化结果
            return EgressResult(
                ok=False,
                status=0,
                url=url,
                error=f"构造请求失败: {type(exc).__name__}: {exc}",
            )

        final_url = str(request.url)
        allowed, reason = self.scope.check(method, final_url)
        if not allowed:
            with self._budget_lock:
                self.denied += 1
            self._record(
                worker=worker,
                tag=tag,
                method=method,
                url=final_url,
                status=0,
                note=reason,
                denied=True,
                identity=identity_name,
            )
            raise OutOfScope(reason)

        with self._budget_lock:
            if self.used >= self.scope.max_requests:
                raise BudgetExhausted(
                    f"请求预算已用尽（{self.scope.max_requests}），请调高 scope.max_requests"
                )
            self.used += 1

        host_key = (urlsplit(final_url).hostname or "").lower()
        if self.scope.adaptive_rate:
            penalty = self._host_penalty.get(host_key, 0.0)
            if penalty > 0:
                await asyncio.sleep(penalty)
        await self._limiter.acquire(host_key)
        tool_limiter = self._tool_limiter(tag)
        if tool_limiter is not None:
            await tool_limiter.acquire(tag)

        started = time.monotonic()
        try:
            response = await client.send(request)
            raw = await response.aread()
        except httpx.HTTPError as exc:
            elapsed = time.monotonic() - started
            error = f"{type(exc).__name__}: {exc}"
            self._record(
                worker=worker,
                tag=tag,
                method=method,
                url=final_url,
                status=0,
                note=error,
                elapsed=elapsed,
                identity=identity_name,
            )
            return EgressResult(
                ok=False,
                status=0,
                url=final_url,
                error=error,
                elapsed=elapsed,
                identity=identity_name,
            )

        elapsed = time.monotonic() - started
        if self.scope.adaptive_rate:
            self._adapt(host_key, response.status_code)
        body = raw[: self.max_body].decode(
            response.encoding or "utf-8", errors="replace"
        )
        self._note_identity_state(
            identity_name,
            status=response.status_code,
            location=response.headers.get("location", ""),
        )
        self._record(
            worker=worker,
            tag=tag,
            method=method,
            url=final_url,
            status=response.status_code,
            elapsed=elapsed,
            size=len(raw),
            identity=identity_name,
        )
        return EgressResult(
            ok=True,
            status=response.status_code,
            url=final_url,
            headers=dict(response.headers),
            text=body,
            elapsed=elapsed,
            size=len(raw),
            identity=identity_name,
            set_cookies=response.headers.get_list("set-cookie"),
        )

    async def authorize_raw(
        self, method: str, url: str, *, tag: str = "raw", worker: str = ""
    ) -> str:
        """给原始 TCP/WebSocket 客户端用的边界检查 + 预算/限速占位。

        真正发包由 rawhttp 完成；发完必须调用 note_raw() 补审计。
        """
        allowed, reason = self.scope.check(method, url)
        if not allowed:
            with self._budget_lock:
                self.denied += 1
            self._record(
                worker=worker,
                tag=tag,
                method=method,
                url=url,
                status=0,
                note=reason,
                denied=True,
            )
            raise OutOfScope(reason)
        with self._budget_lock:
            if self.used >= self.scope.max_requests:
                raise BudgetExhausted(
                    f"请求预算已用尽（{self.scope.max_requests}），请调高 scope.max_requests"
                )
            self.used += 1
        host_key = (urlsplit(url).hostname or "").lower()
        await self._limiter.acquire(host_key)
        tool_limiter = self._tool_limiter(tag)
        if tool_limiter is not None:
            await tool_limiter.acquire(tag)
        return url

    def note_raw(
        self,
        *,
        worker: str,
        tag: str,
        method: str,
        url: str,
        status: int,
        note: str = "",
        elapsed: float = 0.0,
    ) -> None:
        self._record(
            worker=worker,
            tag=tag,
            method=method,
            url=url,
            status=status,
            note=note,
            elapsed=elapsed,
        )

    async def get(self, url: str, **kwargs) -> EgressResult:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs) -> EgressResult:
        return await self.request("POST", url, **kwargs)

    def _note_identity_state(
        self, identity: str, *, status: int, location: str
    ) -> None:
        """把响应喂给会话健康表；刚失效时在审计里留一条 IDENTITY 记录。

        只记身份名与状态码，不记 cookie / token。审计的读者是事后追责的人，
        不是攻击者，没必要也不应该看到凭证。
        """
        newly_expired = self.health.observe(
            identity, status=status, location=location
        )
        if not newly_expired:
            return
        self._record(
            worker="",
            tag="identity",
            method="IDENTITY",
            url=f"identity:{identity}",
            status=status,
            note=self.health.state_of(identity),
            identity=identity,
        )
        # _record 只写审计；这里不需要额外落盘，报告直接读 health

    def charge(self, amount: int, *, note: str = "", worker: str = "") -> None:
        """给外部工具整块扣预算。

        nuclei/nmap 自己的请求不经过这里，逐条审计做不到；
        但预算不能因此失控，所以按块记账，并在审计里留一条 EXTERNAL 记录。
        """
        amount = max(0, int(amount))
        if amount <= 0:
            return
        with self._budget_lock:
            self.used += amount
        self._record(
            worker=worker,
            tag="external",
            method="EXTERNAL",
            url=note or "external",
            status=0,
            size=0,
            note=f"charge {amount} 次请求预算",
        )

    # ---- 审计 ----------------------------------------------------------
    def _record(
        self,
        *,
        worker: str,
        tag: str,
        method: str,
        url: str,
        status: int,
        note: str = "",
        elapsed: float = 0.0,
        size: int = 0,
        denied: bool = False,
        identity: str = "",
    ) -> None:
        record = {
            "ts": round(time.time(), 3),
            "worker": worker,
            "tag": tag,
            "method": method,
            "url": redact_url(url),
            "status": status,
            "bytes": size,
            "elapsed_ms": round(elapsed * 1000),
            "denied": denied,
            "identity": identity,
            "note": note[:300],
        }
        self.records.append(record)
        self.audit.write(record)
