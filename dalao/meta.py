"""Fact.meta 的提取与白名单（E2）。

这一层刻意独立成模块，因为它被两个边界共用：

    Worker 产出事实  -> worker/tools.py::_fact() 调 sanitize_meta
    调度器接收事实  -> scheduler/api.py 在写黑板前再收一次

两条路径都过同一个函数，凭证就不会因为「某个调用点忘了过滤」漏进黑板/报告。
"""

from __future__ import annotations

import json
import re

from .egress import EgressResult, redact_text

# meta 只接受固定的一小组字段：工具想额外塞东西也塞不进来。
META_HEADER_ALLOW = ("Server", "X-Powered-By")
META_TOP_KEYS = ("status", "length", "content_type", "headers", "json_keys")
META_MAX_HEADERS = 4
META_MAX_KEYS = 20

COOKIE_ATTRS = {
    "path", "domain", "expires", "max-age", "secure", "httponly",
    "samesite", "priority", "partitioned",
}


def sanitize_meta(raw) -> dict:
    """把任意 meta 压到白名单结构里。

    约束：
        只保留 status / length / content_type / headers / json_keys
        headers 只留 Server / X-Powered-By / Set-Cookie 的名字
        Set-Cookie 只留 cookie 名，值一律丢弃
        字符串截断，避免响应片段被塞进黑板
    """
    if not isinstance(raw, dict):
        return {}

    out: dict = {}
    status = raw.get("status")
    if isinstance(status, int) and 0 <= status <= 999:
        out["status"] = status
    length = raw.get("length")
    if isinstance(length, int) and length >= 0:
        out["length"] = length
    content_type = raw.get("content_type")
    if isinstance(content_type, str) and content_type.strip():
        out["content_type"] = content_type.strip()[:120]

    headers_raw = raw.get("headers")
    if isinstance(headers_raw, dict):
        headers: dict[str, str] = {}
        for key, value in headers_raw.items():
            key_text = str(key).strip()
            if key_text not in META_HEADER_ALLOW + ("Set-Cookie",):
                continue
            if len(headers) >= META_MAX_HEADERS:
                break
            if key_text == "Set-Cookie":
                headers[key_text] = _cookie_names(str(value))
            else:
                headers[key_text] = redact_text(str(value), 80)
        if headers:
            out["headers"] = headers

    keys_raw = raw.get("json_keys")
    if isinstance(keys_raw, list):
        keys: list[str] = []
        for item in keys_raw[:META_MAX_KEYS]:
            text = str(item).strip()
            if text and text not in keys:
                keys.append(text[:60])
        if keys:
            out["json_keys"] = keys

    return {key: out[key] for key in META_TOP_KEYS if key in out}


def meta_from_result(result: EgressResult | None) -> dict:
    """从一次响应里提取结构化摘要。响应体本身不进 meta。"""
    if result is None:
        return {}
    content_type = (result.headers.get("content-type") or "").split(";")[0]
    content_type = content_type.strip().lower()
    meta: dict = {
        "status": int(result.status),
        "length": len(result.text or ""),
    }
    if content_type:
        meta["content_type"] = content_type

    headers: dict[str, str] = {}
    for key in META_HEADER_ALLOW:
        value = result.headers.get(key) or result.headers.get(key.lower())
        if value:
            headers[key] = str(value)
    if result.set_cookies:
        headers["Set-Cookie"] = ",".join(result.set_cookies)
    if headers:
        meta["headers"] = headers

    keys = json_keys(result.text or "", content_type)
    if keys:
        meta["json_keys"] = keys
    return sanitize_meta(meta)


def json_keys(page: str, content_type: str) -> list[str]:
    """从 JSON 响应里取字段名（只取键，不取值）。"""
    if "json" not in (content_type or "").lower():
        return []
    try:
        data = json.loads(page)
    except (json.JSONDecodeError, ValueError):
        return []

    keys: list[str] = []
    if isinstance(data, dict):
        keys.extend(str(key) for key in data)
        for value in data.values():
            if isinstance(value, dict):
                keys.extend(str(key) for key in value)
    elif isinstance(data, list) and data and isinstance(data[0], dict):
        keys.extend(str(key) for key in data[0])
    return list(dict.fromkeys(keys))[:12]


def _cookie_names(value: str) -> str:
    """把一条或多条 Set-Cookie 压成 cookie 名字列表，属性与值全部丢弃。"""
    names: list[str] = []
    for line in re.split(r"[,;]", value or ""):
        item = line.strip()
        if not item or "=" not in item:
            continue
        name = item.split("=", 1)[0].strip()
        if not name or name.lower() in COOKIE_ATTRS:
            continue
        if name not in names:
            names.append(name[:40])
    return ",".join(names[:8])
