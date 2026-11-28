"""鉴权判定的比较原语。

这里只放「怎么比」，不放「怎么判」——判定逻辑留在 worker/tools.py，
因为判定要写黑板、要过质量门，那是工具层的事。

判定的两级（产品决策 B）：

    粗判 -> 现象：两个身份拿到同样内容，但无法证明归属
    强判 -> 漏洞：匿名身份直接拿到含 PII 的结构化数据

为什么不直接把「两个身份都能读」判成漏洞：
    公开页面也会这样。没有归属证明，就只能是现象。
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

from .egress import EgressResult

# 强证据：出现这些字段，说明响应里确实有个人数据
STRONG_FIELD_HINTS = (
    "email",
    "mail",
    "phone",
    "mobile",
    "idcard",
    "id_card",
    "address",
    "password",
    "passwd",
    "balance",
    "salary",
    "realname",
)

# 弱证据：可能是敏感数据，但也可能是公开接口的正常字段（如公开的 token 端点）
WEAK_FIELD_HINTS = ("token", "secret", "key", "session")

_HEX_RE = re.compile(r"\b[0-9a-fA-F]{8,}\b")
_LONG_NUM_RE = re.compile(r"\d{3,}")
_SPACE_RE = re.compile(r"\s+")


@dataclass(slots=True)
class Probe:
    identity: str
    result: EgressResult
    sig: dict


def signature(text: str) -> dict:
    """把响应压成一个可比较的指纹。

    JSON 比键集合（值会变，键不会）；纯文本比归一化后的开头
    （把随机 id、长数字抹掉，否则每个页面都「不同」，等于没比）。
    """
    body = (text or "")[:20000]
    if not body.strip():
        return {"kind": "empty", "keys": [], "size": 0}

    parsed = None
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        parsed = None
    if isinstance(parsed, (dict, list)):
        return {
            "kind": "json",
            "keys": sorted(_flatten_keys(parsed))[:120],
            "size": len(body),
        }

    cleaned = _SPACE_RE.sub(" ", body)
    cleaned = _HEX_RE.sub("#", cleaned)
    cleaned = _LONG_NUM_RE.sub("#", cleaned)
    return {"kind": "text", "keys": [], "head": cleaned[:300], "size": len(body)}


def _flatten_keys(value, prefix: str = "", out: list[str] | None = None) -> list[str]:
    out = out if out is not None else []
    if isinstance(value, dict):
        for key, item in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            out.append(path)
            _flatten_keys(item, path, out)
    elif isinstance(value, list):
        for item in value[:3]:
            _flatten_keys(item, prefix, out)
    return out


def similar(left: dict, right: dict, *, threshold: float = 0.8) -> bool:
    if left["kind"] != right["kind"]:
        return False
    if left["kind"] == "json":
        a, b = set(left["keys"]), set(right["keys"])
        if not a or not b:
            return False
        return len(a & b) / len(a | b) >= threshold
    if left["kind"] == "text":
        return left.get("head", "") == right.get("head", "")
    return False


def pii_fields(sig: dict) -> list[str]:
    """强证据命中：可以直接判「未授权访问敏感数据」。"""
    return _match_fields(sig, STRONG_FIELD_HINTS)


def weak_fields(sig: dict) -> list[str]:
    """弱证据命中：字段名敏感，但不够强判。"""
    return _match_fields(sig, WEAK_FIELD_HINTS)


def _match_fields(sig: dict, hints: tuple[str, ...]) -> list[str]:
    hits: list[str] = []
    for key in sig.get("keys", []):
        lowered = key.lower()
        for hint in hints:
            if hint in lowered:
                hits.append(key)
                break
    return hits[:5]


def describe_side(probe: Probe) -> str:
    return (
        f"{probe.identity} -> {probe.result.status}"
        f"（{len(probe.result.text)} 字节）"
    )


# --------------------------------------------------------------------------
# 身份一致性：防止「两个身份其实是同一个会话」造成假越权
# --------------------------------------------------------------------------

def _text_digest(text: str) -> str:
    """身份一致性用原始响应体指纹：值不同即不同身份。

    不能用 signature()——它按设计抹掉值（JSON 只比键），两个不同用户
    同结构的响应会被误判成同一会话。
    """
    return hashlib.sha1((text or "").encode("utf-8", "replace")).hexdigest()[:16]


class IdentityConsistency:
    """身份自检结果。只信「身份专用探针」，不做跨路径的相似推断。

    为什么不做「两条业务路径指纹一致就判重复」：
        越权本身就会让两个不同用户看到同一份内容。用业务响应推断身份重复，
        会把真实的 IDOR 误杀。这里只接受 scope.identity_probe_path（如
        /api/me）这种明确返回「当前登录者是谁」的端点。
    """

    def __init__(self) -> None:
        self._probe: dict[str, str] = {}
        self._reported: set[tuple[str, str]] = set()
        self.probed = False

    def observe_probe(self, name: str, text: str) -> None:
        if not name or name == "anon":
            return
        self.probed = True
        self._probe[name] = _text_digest(text)

    def duplicate_pairs(self) -> list[tuple[str, str]]:
        pairs: set[tuple[str, str]] = set()
        by_digest: dict[str, list[str]] = {}
        for name, digest in self._probe.items():
            by_digest.setdefault(digest, []).append(name)
        for names in by_digest.values():
            for index, left in enumerate(names):
                for right in names[index + 1 :]:
                    pairs.add(tuple(sorted((left, right))))
        return sorted(pairs)

    def is_duplicate(self, left: str, right: str) -> bool:
        return tuple(sorted((left, right))) in set(self.duplicate_pairs())

    def report_once(self, left: str, right: str) -> bool:
        pair = tuple(sorted((left, right)))
        if pair in self._reported:
            return False
        self._reported.add(pair)
        return True


# --------------------------------------------------------------------------
# 对象 ID 提取：给越权结论补「同一对象」证据
# --------------------------------------------------------------------------

_ID_KEY_EXACT = {
    "id", "uid", "uuid", "owner", "user", "userid", "user_id", "account_id",
    "object_id", "record_id", "note_id", "item_id", "order_id", "doc_id",
    "message_id", "inbox_id", "profile_id",
}
_MAX_IDS = 8


def object_ids(text: str) -> list[str]:
    """从 JSON 响应里提取可作为对象标识的标量值。

    只取键名像 ID 的字段，不猜自由文本；解析失败返回空列表。
    """
    body = (text or "").strip()
    if not body or not body.startswith(("{", "[")):
        return []
    try:
        parsed = json.loads(body[:20000])
    except (json.JSONDecodeError, ValueError):
        return []

    found: list[str] = []

    def walk(value, depth: int = 0) -> None:
        if depth > 3 or len(found) >= _MAX_IDS:
            return
        if isinstance(value, dict):
            for key, item in value.items():
                key_text = str(key).lower()
                is_id_key = (
                    key_text in _ID_KEY_EXACT or key_text.endswith("_id")
                )
                if is_id_key and isinstance(item, (int, str)) and not isinstance(item, bool):
                    text_item = str(item).strip()
                    if text_item and len(text_item) <= 64 and text_item not in found:
                        found.append(text_item)
                walk(item, depth + 1)
        elif isinstance(value, list):
            for item in value[:5]:
                walk(item, depth + 1)

    walk(parsed)
    return found[:_MAX_IDS]


def shared_object_ids(left_text: str, right_text: str) -> list[str]:
    """两个响应里同时出现的对象 ID。用于「同一对象」证据，不单独判漏洞。"""
    left = set(object_ids(left_text))
    if not left:
        return []
    return [item for item in object_ids(right_text) if item in left][:3]
