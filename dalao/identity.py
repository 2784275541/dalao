"""身份：让「谁在发请求」成为一等公民。

没有身份，系统只能问「这个 URL 有没有问题」；
有了身份，才能问「A 能不能看 B 的东西」。

凭证来源只有一种模式（static）：
    人先在浏览器/Burp 里登录好，把 cookie 或 token 粘进
    config/identities.json（该文件不进版本库）。

三条硬约束：

    1. 凭证只从独立文件读，绝不写进 scope.json
    2. 黑板上只出现身份名，绝不出现凭证
    3. 审计日志里 Cookie / Authorization 一律打码

支持 `env:VAR_NAME` 间接引用，便于 CI 里注入而不落盘。
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

# 匿名基线永远存在，且不可被配置覆盖
ANON_NAME = "anon"

_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_\-]+$")
_JWT_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
_COOKIE_EXCLUDE = {
    "path", "domain", "expires", "max-age", "secure", "httponly",
    "samesite", "priority", "partitioned",
}
_LOGIN_HINT_RE = re.compile(
    r"(?i)(?:^|[/?&=_.-])(?:login|log-in|signin|sign-in|sign_in|auth|sso|"
    r"passport|session/new)(?:$|[/?&=_.-])"
)


class IdentityError(RuntimeError):
    """身份配置有问题。宁可启动失败，也不要带着错误身份去扫。"""


@dataclass(frozen=True, slots=True)
class Identity:
    name: str
    role: str = "anon"                      # anon | low | high
    headers: Mapping[str, str] = field(default_factory=dict)
    cookies: Mapping[str, str] = field(default_factory=dict)

    @property
    def is_anonymous(self) -> bool:
        return self.role == "anon"

    def cookie_header(self) -> str:
        if not self.cookies:
            return ""
        return "; ".join(f"{key}={value}" for key, value in self.cookies.items())

    def request_headers(self) -> dict[str, str]:
        merged = dict(self.headers)
        cookie = self.cookie_header()
        if cookie:
            merged.setdefault("Cookie", cookie)
        return merged

    def __repr__(self) -> str:  # 刻意不含任何凭证
        return f"Identity(name={self.name!r}, role={self.role!r})"


class IdentityBook:
    """身份簿。空簿 = 只有匿名，鉴权类检查全部记「未执行」。"""

    def __init__(self, identities: list[Identity] | None = None) -> None:
        self._items: dict[str, Identity] = {}
        for identity in identities or []:
            self._items[identity.name] = identity
        if ANON_NAME not in self._items:
            self._items[ANON_NAME] = Identity(name=ANON_NAME, role="anon")

    # ---- 构造 ----------------------------------------------------------
    @classmethod
    def load(cls, path: str | Path) -> "IdentityBook":
        file = Path(path)
        if not file.exists():
            raise IdentityError(f"身份文件不存在: {file}")
        try:
            raw = json.loads(file.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise IdentityError(f"身份文件不是合法 JSON: {exc}") from exc

        entries = raw.get("identities") if isinstance(raw, dict) else None
        if not isinstance(entries, list) or not entries:
            raise IdentityError("身份文件需要 {\"identities\": [...]} 且至少一条")

        identities: list[Identity] = []
        seen: set[str] = set()
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise IdentityError(f"第 {index} 条身份不是对象")
            name = str(entry.get("name", "")).strip()
            if not name:
                raise IdentityError(f"第 {index} 条身份缺少 name")
            if name in seen:
                raise IdentityError(f"身份名重复: {name}")
            seen.add(name)
            if name == ANON_NAME:
                continue  # 匿名由系统内置，忽略配置
            role = str(entry.get("role", "low")).strip() or "low"
            identities.append(
                Identity(
                    name=name,
                    role=role,
                    headers=_resolve(entry.get("headers")),
                    cookies=_resolve(entry.get("cookies")),
                )
            )

        return cls(identities)

    @classmethod
    def empty(cls) -> "IdentityBook":
        return cls([])

    # ---- 查询 ----------------------------------------------------------
    def get(self, name: str = "") -> Identity | None:
        if not name:
            return self._items.get(ANON_NAME)
        return self._items.get(name)

    def require(self, name: str) -> Identity:
        identity = self.get(name)
        if identity is None:
            raise IdentityError(f"未知身份: {name!r}")
        return identity

    def names(self) -> list[str]:
        return list(self._items.keys())

    def real(self) -> list[Identity]:
        return [item for item in self._items.values() if not item.is_anonymous]

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name in self._items

    def summary(self) -> dict:
        """给报告/快照用：只露名字与角色。"""
        return {
            "count": len(self._items),
            "identities": [
                {"name": item.name, "role": item.role}
                for item in self._items.values()
            ],
            "real": len(self.real()),
        }


def _resolve(raw) -> dict[str, str]:
    """把 {"sid": "abc"} 或 {"sid": "env:DALAO_SID"} 解析成真实值。"""
    if not raw:
        return {}
    if not isinstance(raw, dict):
        raise IdentityError("headers / cookies 必须是对象")
    resolved: dict[str, str] = {}
    for key, value in raw.items():
        text = str(value)
        if text.startswith("env:"):
            var = text[4:].strip()
            resolved[str(key)] = os.environ.get(var, "")
        else:
            resolved[str(key)] = text
    return resolved


def example_payload() -> dict:
    return {
        "identities": [
            {"name": "anon"},
            {
                "name": "userA",
                "role": "low",
                "cookies": {"sid": "把浏览器里 userA 的 sid 粘到这里"},
            },
            {
                "name": "admin",
                "role": "high",
                "cookies": {"sid": "env:DALAO_SID_ADMIN"},
            },
        ]
    }


# --------------------------------------------------------------------------
# 整行凭证解析（E1）：从 DevTools / Burp 直接复制的一行变成结构化身份
# --------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class ParsedCredential:
    kind: str                       # cookie | header
    cookies: Mapping[str, str] = field(default_factory=dict)
    headers: Mapping[str, str] = field(default_factory=dict)

    def describe(self) -> str:
        """给终端看的摘要：只说种类和键名，值一个字都不露。"""
        if self.kind == "cookie":
            return "cookies(" + ", ".join(self.cookies) + ")"
        return "headers(" + ", ".join(self.headers) + ")"


def parse_credential_line(text: str) -> ParsedCredential:
    """把一行粘贴内容解析成 Cookie 或 Authorization 头。

    接受的输入（来自 DevTools / Burp / curl 的常见复制形态）：

        Cookie: sid=abc; theme=dark
        Set-Cookie: sid=abc; Path=/; HttpOnly
        Authorization: Bearer eyJ...
        sid=abc; theme=dark
        eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig      （裸 JWT）
        Bearer eyJ...

    解析失败抛 IdentityError，绝不猜。
    """
    raw = (text or "").strip().strip("\r\n")
    if not raw:
        raise IdentityError("凭证内容为空")

    marker = raw.find(":")
    if marker > 0:
        prefix = raw[:marker].strip().lower()
        rest = raw[marker + 1 :].strip()
        if prefix in ("cookie", "set-cookie"):
            cookies = _parse_cookies(rest)
            if not cookies:
                raise IdentityError("Cookie 行里没有可用的 name=value")
            return ParsedCredential(kind="cookie", cookies=cookies)
        if prefix in ("authorization", "proxy-authorization"):
            if not rest:
                raise IdentityError("Authorization 行为空")
            return ParsedCredential(kind="header", headers={"Authorization": rest})

    lowered = raw.lower()
    if lowered.startswith("bearer "):
        return ParsedCredential(
            kind="header", headers={"Authorization": raw}
        )
    if _JWT_RE.match(raw):
        return ParsedCredential(
            kind="header", headers={"Authorization": f"Bearer {raw}"}
        )

    cookies = _parse_cookies(raw)
    if cookies:
        return ParsedCredential(kind="cookie", cookies=cookies)
    raise IdentityError(
        "无法识别的凭证格式：需要 `Cookie: a=1; b=2`、`Authorization: Bearer x` "
        "或裸 JWT / cookie 串"
    )


def _parse_cookies(text: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in (text or "").split(";"):
        item = part.strip()
        if not item or "=" not in item:
            continue
        key, value = item.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"')
        if not key or not _COOKIE_NAME_RE.match(key):
            continue
        if key.lower() in _COOKIE_EXCLUDE:
            continue
        if not value:
            continue
        cookies[key] = value
    return cookies


# --------------------------------------------------------------------------
# 身份文件写入（E1）：add / remove 都走这里，原子替换，不动别的条目
# --------------------------------------------------------------------------

def read_identity_file(path: str | Path) -> dict:
    file = Path(path)
    if not file.exists():
        return {"identities": [{"name": ANON_NAME, "role": "anon"}]}
    try:
        raw = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise IdentityError(f"身份文件不是合法 JSON: {exc}") from exc
    if not isinstance(raw, dict) or not isinstance(raw.get("identities"), list):
        raise IdentityError('身份文件需要 {"identities": [...]}')
    return raw


def write_identity_file(path: str | Path, payload: dict) -> None:
    file = Path(path)
    file.parent.mkdir(parents=True, exist_ok=True)
    temp = file.with_suffix(file.suffix + ".tmp")
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    temp.write_text(text, encoding="utf-8")
    try:
        os.chmod(temp, 0o600)
    except OSError:
        pass
    temp.replace(file)


def upsert_identity(
    path: str | Path,
    *,
    name: str,
    role: str,
    credential: ParsedCredential,
) -> dict:
    name = (name or "").strip()
    if not name:
        raise IdentityError("身份名不能为空")
    if name == ANON_NAME:
        raise IdentityError("anon 是系统内置身份，不能覆盖")
    role = (role or "low").strip() or "low"

    payload = read_identity_file(path)
    entries = list(payload["identities"])
    entry: dict[str, Any] = {"name": name, "role": role}
    if credential.cookies:
        entry["cookies"] = dict(credential.cookies)
    if credential.headers:
        entry["headers"] = dict(credential.headers)

    replaced = False
    for index, item in enumerate(entries):
        if isinstance(item, dict) and item.get("name") == name:
            entries[index] = entry
            replaced = True
            break
    if not replaced:
        entries.append(entry)

    payload["identities"] = entries
    write_identity_file(path, payload)
    return entry


def remove_identity(path: str | Path, name: str) -> bool:
    payload = read_identity_file(path)
    entries = payload["identities"]
    kept = [
        item for item in entries
        if not (isinstance(item, dict) and item.get("name") == name)
    ]
    if len(kept) == len(entries):
        return False
    payload["identities"] = kept
    write_identity_file(path, payload)
    return True


# --------------------------------------------------------------------------
# 过期检测（E1）：401 或跳登录页就把该身份标成失效
# --------------------------------------------------------------------------

@dataclass
class IdentityState:
    name: str
    state: str = "unknown"          # unknown | alive | expired
    status: int = 0
    reason: str = ""
    at: float = 0.0
    probes: int = 0

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "state": self.state,
            "status": self.status,
            "reason": self.reason,
            "at": round(self.at, 3),
            "probes": self.probes,
        }


class IdentityHealth:
    """会话健康表。只记状态与原因，永不记录凭证。

    判定刻意保守：
        401                    -> 失效
        3xx + Location 含登录   -> 失效
        403                    -> 不算失效（可能是权限不足，不是会话没了）
        其它 2xx               -> 存活
    """

    def __init__(self) -> None:
        self._items: dict[str, IdentityState] = {}

    def observe(
        self,
        name: str,
        *,
        status: int,
        location: str = "",
    ) -> str | None:
        """记录一次响应。返回「刚刚从未失效变成失效」的身份名。"""
        if not name or name == ANON_NAME:
            return None
        state = self._items.get(name)
        if state is None:
            state = IdentityState(name=name)
            self._items[name] = state
        state.probes += 1
        state.status = int(status)
        state.at = time.time()

        expired, reason = looks_expired(status, location)
        if expired and state.state != "expired":
            state.state = "expired"
            state.reason = reason
            return name
        if state.state == "expired":
            return None
        if 200 <= int(status) < 300:
            state.state = "alive"
            state.reason = ""
        return None

    def state_of(self, name: str) -> str:
        item = self._items.get(name)
        return item.state if item else "unknown"

    def is_expired(self, name: str) -> bool:
        return self.state_of(name) == "expired"

    def expired(self) -> list[dict]:
        return [
            item.as_dict()
            for item in self._items.values()
            if item.state == "expired"
        ]

    def alive(self) -> list[dict]:
        return [
            item.as_dict()
            for item in self._items.values()
            if item.state == "alive"
        ]

    def summary(self) -> dict:
        return {
            "expired": self.expired(),
            "alive": self.alive(),
            "unknown": [
                item.as_dict()
                for item in self._items.values()
                if item.state == "unknown"
            ],
        }


def looks_expired(status: int, location: str = "") -> tuple[bool, str]:
    if int(status) == 401:
        return True, "HTTP 401"
    if 300 <= int(status) < 400 and location:
        try:
            path = str(location)
        except Exception:  # noqa: BLE001 - Location 是响应数据，坏值不该炸
            path = ""
        if _LOGIN_HINT_RE.search(path):
            return True, f"HTTP {int(status)} 跳转登录页"
    return False, ""
