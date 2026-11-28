"""JS 轻量分析：端点、source→sink 候选、硬编码密钥、source map。

不是完整的 JS 解析器；用词法边界 + 语句窗口降低误报，目标是给浏览器/
DOM 检查提供候选，而不是替代运行时验证。
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin

URL_RE = re.compile(r"""["']((?:https?://|/)[^"'\\\s<>]{2,200})["']""")
SOURCE_RE = re.compile(
    r"(location\s*\.\s*(?:hash|search|href)|document\s*\.\s*(?:URL|referrer)|window\s*\.\s*name)"
)
SINK_RE = re.compile(
    r"(\.\s*innerHTML\s*=|\.\s*outerHTML\s*=|document\s*\.\s*write\s*\(|"
    r"\beval\s*\(|new\s+Function\s*\(|setTimeout\s*\(\s*[\"']|"
    r"location\s*\.\s*href\s*=)"
)
SECRET_PATTERNS = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{0,}")),
    ("generic_secret", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*[\"']([^\"']{8,})[\"']"
    )),
)
SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")


@dataclass(slots=True)
class TaintFinding:
    source: str
    sink: str
    window: str

    def as_dict(self) -> dict:
        return {"source": self.source, "sink": self.sink, "window": self.window[:200]}


@dataclass(slots=True)
class SecretFinding:
    kind: str
    value: str
    context: str

    def as_dict(self) -> dict:
        return {"kind": self.kind, "value": self.value[:12] + "…", "context": self.context[:120]}


@dataclass(slots=True)
class JSReport:
    endpoints: list[str] = field(default_factory=list)
    taints: list[TaintFinding] = field(default_factory=list)
    secrets: list[SecretFinding] = field(default_factory=list)
    source_maps: list[str] = field(default_factory=list)
    map_contents: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "endpoints": self.endpoints[:100],
            "taints": [item.as_dict() for item in self.taints[:30]],
            "secrets": [item.as_dict() for item in self.secrets[:30]],
            "source_maps": self.source_maps[:20],
            "map_bytes": sum(len(item) for item in self.map_contents),
        }


def _line_window(text: str, start: int, end: int, radius: int = 220) -> str:
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return text[left:right]


def _decode_inline_map(value: str) -> str:
    if not value.startswith("data:"):
        return ""
    if ";base64," not in value:
        return ""
    payload = value.split(";base64,", 1)[1]
    try:
        raw = base64.b64decode(payload + "=" * (-len(payload) % 4))
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        return ""
    contents = data.get("sourcesContent") or []
    if isinstance(contents, list):
        return "\n".join(str(item) for item in contents if item)
    return ""


def analyze_js(text: str, base_url: str = "") -> JSReport:
    report = JSReport()
    endpoints: set[str] = set()
    for match in URL_RE.finditer(text):
        value = match.group(1)
        if value.startswith("//"):
            continue
        endpoints.add(urljoin(base_url, value) if value.startswith("/") else value)

    for match in SOURCE_RE.finditer(text):
        source = match.group(1)
        window_start = max(0, match.start() - 600)
        window_end = min(len(text), match.end() + 600)
        window = text[window_start:window_end]
        sink = SINK_RE.search(window)
        if sink:
            report.taints.append(
                TaintFinding(source=source, sink=sink.group(1), window=window)
            )

    for kind, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(1) if match.groups() else match.group(0)
            report.secrets.append(
                SecretFinding(
                    kind=kind,
                    value=value,
                    context=_line_window(text, match.start(), match.end()),
                )
            )

    for match in SOURCE_MAP_RE.finditer(text):
        value = match.group(1)
        report.source_maps.append(value)
        decoded = _decode_inline_map(value)
        if decoded:
            report.map_contents.append(decoded)

    # source map 里的 sourcesContent 也参与端点/密钥扫描
    for content in report.map_contents:
        for match in URL_RE.finditer(content):
            value = match.group(1)
            if value.startswith("//"):
                continue
            endpoints.add(urljoin(base_url, value) if value.startswith("/") else value)
        for kind, pattern in SECRET_PATTERNS:
            for match in pattern.finditer(content):
                value = match.group(1) if match.groups() else match.group(0)
                report.secrets.append(
                    SecretFinding(kind=kind, value=value, context="sourceMap")
                )

    report.endpoints = sorted(endpoints)
    return report
