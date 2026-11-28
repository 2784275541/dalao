"""模型接入层。

刻意做得很薄：只负责「把 messages 发出去、把文本拿回来」。
不判定、不接触目标、不写黑板 —— 判定仍然归 Guardian，执行仍然归 Worker。

三个实现：

    OpenAICompatClient  兼容 POST /chat/completions 的任何端点
                        （DeepSeek / Qwen / vLLM / Ollama / 自建网关）
    ScriptedClient      测试用，按队列返回预设文本
    NullClient          没有配置时使用，直接抛错，让上层明确降级

密钥只从环境变量或参数读，不落盘、不写日志。
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx


class LLMError(RuntimeError):
    """模型调用失败。调用方应降级，而不是继续用空结果推进。"""


@dataclass(slots=True)
class LLMReply:
    text: str
    model: str = ""
    usage: dict[str, Any] = field(default_factory=dict)
    latency: float = 0.0


@dataclass(slots=True)
class UsageTracker:
    """进程内 token 计数：只统计成功返回的模型调用。"""

    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    by_model: dict[str, int] = field(default_factory=dict)

    def record(self, reply: LLMReply) -> None:
        usage = reply.usage or {}
        prompt = int(usage.get("prompt_tokens") or 0)
        completion = int(usage.get("completion_tokens") or 0)
        total = int(usage.get("total_tokens") or prompt + completion)
        self.calls += 1
        self.prompt_tokens += prompt
        self.completion_tokens += completion
        self.total_tokens += total
        model = reply.model or "(unknown)"
        self.by_model[model] = self.by_model.get(model, 0) + total

    def snapshot(self) -> dict[str, Any]:
        return {
            "calls": self.calls,
            "prompt_tokens": self.prompt_tokens,
            "completion_tokens": self.completion_tokens,
            "total_tokens": self.total_tokens,
            "by_model": dict(self.by_model),
        }

    def reset(self) -> None:
        self.calls = 0
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0
        self.by_model.clear()


usage_tracker = UsageTracker()


class LLMClient(Protocol):
    async def complete(
        self, messages: list[dict[str, str]], *, temperature: float = 0.2
    ) -> LLMReply: ...

    async def aclose(self) -> None: ...


# --------------------------------------------------------------------------
# JSON 提取：模型经常带围栏或前言，先宽容提取，再严格校验
# --------------------------------------------------------------------------

def extract_json_object(text: str) -> dict:
    """从一段模型输出里取出第一个合法 JSON 对象。取不到就抛 ValueError。"""
    if not text:
        raise ValueError("模型返回空文本")

    candidates = [text.strip()]
    candidates.extend(_fenced_blocks(text))

    decoder = json.JSONDecoder()
    for candidate in candidates:
        for piece in _candidate_slices(candidate):
            try:
                parsed = json.loads(piece)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed

        # 兜底：从每个 '{' 开始尝试 raw_decode，能吃掉尾部噪声
        for index, char in enumerate(candidate):
            if char != "{":
                continue
            try:
                parsed, _end = decoder.raw_decode(candidate[index:])
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed

    raise ValueError("模型输出里找不到 JSON 对象")


def _fenced_blocks(text: str) -> list[str]:
    blocks: list[str] = []
    in_block = False
    buffer: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            if in_block:
                blocks.append("\n".join(buffer))
                buffer = []
                in_block = False
            else:
                in_block = True
            continue
        if in_block:
            buffer.append(line)
    if buffer:
        blocks.append("\n".join(buffer))
    return blocks


def _candidate_slices(text: str) -> list[str]:
    return [text]


# --------------------------------------------------------------------------
# OpenAI 兼容客户端
# --------------------------------------------------------------------------

class OpenAICompatClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str,
        *,
        timeout: float = 90.0,
        max_retries: int = 2,
        json_mode: bool = True,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout = timeout
        self.max_retries = max_retries
        self.json_mode = json_mode
        self._client = client or httpx.AsyncClient(timeout=httpx.Timeout(timeout))
        self._owns_client = client is None

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def complete(
        self, messages: list[dict[str, str]], *, temperature: float = 0.2
    ) -> LLMReply:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "stream": False,
        }
        if self.json_mode:
            payload["response_format"] = {"type": "json_object"}

        started = time.monotonic()
        last_error = ""

        for attempt in range(self.max_retries + 1):
            try:
                response = await self._client.post(
                    f"{self.base_url}/chat/completions",
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
            except httpx.HTTPError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < self.max_retries:
                    await asyncio.sleep(1.5 * (attempt + 1))
                    continue
                raise LLMError(f"请求失败: {last_error}") from exc

            if response.status_code == 400 and "response_format" in payload:
                # 有些端点不支持 json_object，去掉重试一次
                payload.pop("response_format", None)
                continue

            if response.status_code in (429, 500, 502, 503, 504):
                last_error = f"HTTP {response.status_code}: {response.text[:200]}"
                if attempt < self.max_retries:
                    await asyncio.sleep(1.5 * (attempt + 1))
                    continue
                raise LLMError(last_error)

            if response.status_code >= 400:
                raise LLMError(
                    f"HTTP {response.status_code}: {response.text[:300]}"
                )

            data = response.json()
            text = _extract_content(data)
            reply = LLMReply(
                text=text,
                model=data.get("model", self.model),
                usage=data.get("usage", {}) or {},
                latency=time.monotonic() - started,
            )
            usage_tracker.record(reply)
            return reply

        raise LLMError(last_error or "未知失败")


def _extract_content(data: dict) -> str:
    try:
        message = data["choices"][0]["message"]
    except (KeyError, IndexError, TypeError) as exc:
        raise LLMError(f"响应结构不符合预期: {str(data)[:300]}") from exc

    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        # 少数端点返回分段内容
        parts = [
            item.get("text", "")
            for item in content
            if isinstance(item, dict)
        ]
        return "".join(parts)
    raise LLMError("message.content 类型不支持")


# --------------------------------------------------------------------------
# 测试与降级
# --------------------------------------------------------------------------

class ScriptedClient:
    """按队列返回预设文本，用于离线验证规划链路。"""

    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)
        self.calls: list[list[dict[str, str]]] = []

    async def complete(
        self, messages: list[dict[str, str]], *, temperature: float = 0.2
    ) -> LLMReply:
        self.calls.append(messages)
        if not self._responses:
            raise LLMError("脚本已用尽")
        return LLMReply(text=self._responses.pop(0), model="scripted")

    async def aclose(self) -> None:
        return None


class NullClient:
    async def complete(self, messages, *, temperature: float = 0.2) -> LLMReply:
        raise LLMError("未配置模型：请设置 DALAO_LLM_BASE_URL / _API_KEY / _MODEL")

    async def aclose(self) -> None:
        return None


def build_client_from_env() -> LLMClient | None:
    """从环境变量构造客户端；缺任意一项就返回 None（由上层决定降级）。"""
    base_url = os.environ.get("DALAO_LLM_BASE_URL", "").strip()
    api_key = os.environ.get("DALAO_LLM_API_KEY", "").strip()
    model = os.environ.get("DALAO_LLM_MODEL", "").strip()
    if not (base_url and api_key and model):
        return None
    return OpenAICompatClient(base_url, api_key, model)


def llm_status() -> dict:
    """给 CLI 显示用：只暴露是否配好，不暴露密钥。"""
    base_url = os.environ.get("DALAO_LLM_BASE_URL", "").strip()
    model = os.environ.get("DALAO_LLM_MODEL", "").strip()
    has_key = bool(os.environ.get("DALAO_LLM_API_KEY", "").strip())
    return {
        "configured": bool(base_url and model and has_key),
        "base_url": base_url or "(未设置)",
        "model": model or "(未设置)",
        "api_key": "已设置" if has_key else "(未设置)",
    }
