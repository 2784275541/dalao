"""登录流程录制：把「静态 cookie」升级为「可执行的多步登录」。

流程只描述步骤，不保存明文密码到黑板的任何地方；执行时由 Egress
统一发请求，scope / 限速 / 审计仍然生效。产物是一个 Identity，
可以交给 identity add 或写入身份文件。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from .egress import Egress, EgressResult
from .identity import Identity


class AuthFlowError(RuntimeError):
    pass


@dataclass(slots=True)
class AuthFlowStep:
    method: str
    path: str
    headers: dict[str, str] = field(default_factory=dict)
    params: dict[str, str] = field(default_factory=dict)
    data: dict[str, str] = field(default_factory=dict)
    json_body: dict | None = None
    content: str = ""

    def as_dict(self) -> dict:
        return {
            "method": self.method,
            "path": self.path,
            "headers": list(self.headers),
            "params_keys": list(self.params),
            "data_keys": list(self.data),
            "json": bool(self.json_body),
        }


@dataclass(slots=True)
class AuthFlow:
    name: str
    role: str = "low"
    steps: list[AuthFlowStep] = field(default_factory=list)
    token_json_path: str = ""
    token_regex: str = ""
    token_header: str = ""
    token_prefix: str = ""
    success_status: tuple[int, ...] = (200, 201, 204, 302)

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "role": self.role,
            "steps": [step.as_dict() for step in self.steps],
            "token_json_path": self.token_json_path,
            "token_regex": self.token_regex,
            "token_header": self.token_header,
            "token_prefix": self.token_prefix,
        }


def load_flows(path: str | Path) -> list[AuthFlow]:
    file = Path(path)
    if not file.exists():
        raise AuthFlowError(f"登录流程文件不存在: {file}")
    try:
        raw = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise AuthFlowError(f"登录流程不是合法 JSON: {exc}") from exc
    entries = raw.get("flows") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        raise AuthFlowError("登录流程文件需要 {\"flows\": [...]}")
    flows: list[AuthFlow] = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or not entry.get("name"):
            raise AuthFlowError(f"第 {index} 个流程缺少 name")
        steps = []
        for step in entry.get("steps") or []:
            if not isinstance(step, dict) or not step.get("path"):
                raise AuthFlowError(f"{entry['name']} 的步骤缺少 path")
            steps.append(
                AuthFlowStep(
                    method=str(step.get("method", "GET")).upper(),
                    path=str(step["path"]),
                    headers={str(k): str(v) for k, v in (step.get("headers") or {}).items()},
                    params={str(k): str(v) for k, v in (step.get("params") or {}).items()},
                    data={str(k): str(v) for k, v in (step.get("data") or {}).items()},
                    json_body=step.get("json_body"),
                    content=str(step.get("content", "")),
                )
            )
        if not steps:
            raise AuthFlowError(f"{entry['name']} 没有步骤")
        flows.append(
            AuthFlow(
                name=str(entry["name"]),
                role=str(entry.get("role", "low")),
                steps=steps,
                token_json_path=str(entry.get("token_json_path", "")),
                token_regex=str(entry.get("token_regex", "")),
                token_header=str(entry.get("token_header", "")),
                token_prefix=str(entry.get("token_prefix", "")),
                success_status=tuple(entry.get("success_status") or (200, 201, 204, 302)),
            )
        )
    return flows


def _cookies_from(result: EgressResult) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for line in result.set_cookies:
        jar = SimpleCookie()
        try:
            jar.load(line)
        except Exception:  # noqa: BLE001
            continue
        for name, morsel in jar.items():
            cookies[name] = morsel.value
    return cookies


def _json_path(payload: Any, path: str) -> str:
    current = payload
    for part in path.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            try:
                current = current[int(part)]
            except IndexError:
                return ""
        else:
            return ""
    return "" if current is None else str(current)


def _extract_token(flow: AuthFlow, result: EgressResult) -> str:
    if flow.token_json_path:
        try:
            payload = json.loads(result.text)
        except json.JSONDecodeError:
            payload = None
        token = _json_path(payload, flow.token_json_path)
        if token:
            return token
    if flow.token_regex:
        match = re.search(flow.token_regex, result.text)
        if match:
            return match.group(1) if match.groups() else match.group(0)
    return ""


class AuthFlowRunner:
    def __init__(self, egress: Egress, *, worker: str = "authflow") -> None:
        self.egress = egress
        self.worker = worker

    async def run(self, flow: AuthFlow, base_url: str) -> Identity:
        cookies: dict[str, str] = {}
        headers: dict[str, str] = {}
        token = ""
        last: EgressResult | None = None
        for step in flow.steps:
            url = urljoin(base_url.rstrip("/") + "/", step.path.lstrip("/"))
            last = await self.egress.request(
                step.method,
                url,
                headers={**step.headers, **headers},
                params=step.params or None,
                data=step.data or None,
                json_body=step.json_body,
                content=step.content.encode() if step.content else None,
                worker=self.worker,
                tag="authflow",
                identity="anon",
            )
            if last.status not in flow.success_status:
                raise AuthFlowError(
                    f"流程 {flow.name} 在 {step.method} {url} 返回 {last.status}，"
                    f"未达到成功状态 {flow.success_status}"
                )
            cookies.update(_cookies_from(last))
            if cookies:
                headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            token = _extract_token(flow, last) or token
            if token and flow.token_header:
                headers[flow.token_header] = f"{flow.token_prefix}{token}"
        if not cookies and not token:
            raise AuthFlowError(f"流程 {flow.name} 没有拿到 cookie 或 token")
        if token and flow.token_header:
            headers[flow.token_header] = f"{flow.token_prefix}{token}"
        return Identity(name=flow.name, role=flow.role, headers=headers, cookies=cookies)
