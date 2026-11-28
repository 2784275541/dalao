"""外部 CLI 工具适配层（nmap 及同类）。

这里必须先讲清一个架构事实：

    nmap 不经过 EgressGuard。它是子进程，自己开 socket，
    httpx 那层 scope 校验、限速、审计统统管不到它。

所以这一层要**在进程边界上重建同等的边界**，规则只有三条：

    1. argv 由代码拼装，永远不经过 shell —— create_subprocess_exec，
       没有 shell=True，不接受任何拼接进来的字符串
    2. 目标 host / port 先过 Scope.check_host_port()，越界就不启动进程
    3. 端口清单来自 scope.scan_ports，默认空 = 外部工具能力关闭

另外两条工程约定：

    * 输出只解析结构化格式（nmap 用 -oX - 出 XML），不抓文本
    * 一定带超时，超时杀进程，不留下孤儿

要加新工具（nuclei / ffuf / whatweb），照 nmap 这一份抄：
一个 build_xxx_argv() + 一个 parse_xxx_output()，边界校验复用同一个函数。
"""

from __future__ import annotations

import asyncio
import json
import shutil
import xml.etree.ElementTree as ET
from contextlib import suppress
from dataclasses import dataclass, field

from .egress import Scope


@dataclass(slots=True)
class ToolRun:
    ok: bool
    argv: list[str] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    code: int = 0
    note: str = ""


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


async def run_tool(
    argv: list[str],
    *,
    timeout: float = 120.0,
    max_output: int = 2_000_000,
) -> ToolRun:
    """执行外部命令。无 shell、有超时、失败返回结构化结果而不是抛异常。"""
    if not argv:
        return ToolRun(ok=False, note="空命令")

    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (FileNotFoundError, PermissionError, OSError) as exc:
        return ToolRun(
            ok=False, argv=argv, note=f"无法启动进程: {type(exc).__name__}: {exc}"
        )

    try:
        stdout, stderr = await asyncio.wait_for(
            process.communicate(), timeout=timeout
        )
    except asyncio.TimeoutError:
        with suppress(ProcessLookupError):
            process.kill()
        await process.wait()
        return ToolRun(ok=False, argv=argv, note=f"执行超时 {timeout:.0f}s，已终止")

    return ToolRun(
        ok=process.returncode == 0,
        argv=argv,
        stdout=stdout[:max_output].decode("utf-8", errors="replace"),
        stderr=stderr[:max_output].decode("utf-8", errors="replace"),
        code=process.returncode or 0,
        note="" if process.returncode == 0 else f"退出码 {process.returncode}",
    )


# --------------------------------------------------------------------------
# nmap
# --------------------------------------------------------------------------

def build_nmap_argv(
    host: str,
    ports: list[int],
    *,
    version: bool = False,
    max_rate: int = 200,
) -> list[str]:
    """拼 nmap 命令行。

    默认用 -sT（TCP connect）而不是 -sS：不要求管理员权限，
    对目标也更温和。速率和超时都显式给死，不让 nmap 自己发挥。
    """
    argv = [
        "nmap",
        "-Pn",                       # 跳过主机发现，目标是我们已知的
        "-sT",                       # TCP connect，不需要 root
        "-p", ",".join(str(port) for port in ports),
        "-T3",
        "--max-rate", str(max_rate),
        "--host-timeout", "60s",
        "--max-retries", "1",
        "-oX", "-",                  # XML 输出到 stdout，便于结构化解析
    ]
    if version:
        argv += ["-sV", "--version-light"]
    argv.append(host)
    return argv


def parse_nmap_xml(xml_text: str) -> list[dict]:
    """只取 open 端口。解析失败返回空列表，不抛异常。"""
    if not xml_text or "<nmaprun" not in xml_text:
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []

    results: list[dict] = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        service = port.find("service")
        results.append(
            {
                "port": int(port.get("portid", "0")),
                "protocol": port.get("protocol", "tcp"),
                "service": service.get("name", "") if service is not None else "",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
            }
        )
    return results


async def nmap_scan(
    scope: Scope,
    host: str,
    *,
    ports: list[int] | None = None,
    version: bool = False,
    timeout: float = 150.0,
) -> tuple[ToolRun, list[dict]]:
    """对 host 做端口扫描。

    返回 (执行结果, 端口列表)。任何一步不满足边界，都返回 ok=False 且
    不启动进程 —— 调用方据此写一条「未执行」的现象，而不是假装扫过了。
    """
    requested = ports if ports is not None else scope.scan_ports
    allowed: list[int] = []
    for port in requested:
        permitted, _reason = scope.check_host_port(host, port)
        if permitted:
            allowed.append(port)

    if not allowed:
        return (
            ToolRun(
                ok=False,
                note=f"没有通过 scope 校验的可扫端口（host={host}），未启动进程",
            ),
            [],
        )

    if not tool_available("nmap"):
        return ToolRun(ok=False, note="nmap 未安装或不在 PATH 中"), []

    argv = build_nmap_argv(
        host, allowed, version=version, max_rate=scope.nmap_max_rate
    )
    run = await run_tool(argv, timeout=timeout)
    if not run.ok:
        return run, []

    return run, parse_nmap_xml(run.stdout)


# --------------------------------------------------------------------------
# nuclei
# --------------------------------------------------------------------------

NUCLEI_SEVERITIES = ("info", "low", "medium", "high", "critical")


def build_nuclei_argv(
    url: str,
    *,
    binary: str = "nuclei",
    severity: list[str] | None = None,
    tags: list[str] | None = None,
    exclude_tags: list[str] | None = None,
    rate_limit: int = 50,
    timeout: int = 10,
) -> list[str]:
    """拼 nuclei 命令行。

    三条刻意的选择：
        -jsonl   结构化输出，一行一个 JSON，不解析彩色文本
        -no-interactsh  默认关闭带外回连，避免把流量打到第三方平台
        -severity/-tags  按标签裁剪，绝不默认全量跑（全量 = 上万请求）
    """
    argv = [
        binary,
        "-u", url,
        "-jsonl",
        "-silent",
        "-no-color",
        "-disable-update-check",
        "-no-interactsh",
        "-rate-limit", str(rate_limit),
        "-timeout", str(timeout),
    ]
    if severity:
        argv += ["-severity", ",".join(severity)]
    if tags:
        argv += ["-tags", ",".join(tags)]
    if exclude_tags:
        argv += ["-exclude-tags", ",".join(exclude_tags)]
    return argv


def parse_nuclei_jsonl(text: str) -> list[dict]:
    """解析 nuclei 的 JSONL 输出。坏行跳过，不抛异常。"""
    results: list[dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        info = data.get("info") or {}
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [item.strip() for item in tags.split(",") if item.strip()]
        results.append(
            {
                "template": str(data.get("template-id") or data.get("templateID") or ""),
                "name": str(info.get("name") or ""),
                "severity": str(info.get("severity") or "info").lower(),
                "tags": list(tags),
                "matched_at": str(data.get("matched-at") or data.get("host") or ""),
                "type": str(data.get("type") or ""),
                "matcher": str(data.get("matcher-name") or ""),
            }
        )
    return results


async def nuclei_scan(
    scope: Scope,
    target_url: str,
    *,
    runner=None,
    timeout: float = 300.0,
) -> tuple[ToolRun, list[dict]]:
    """对单个 URL 跑 nuclei（按标签裁剪）。

    runner 可注入（测试用），默认走 run_tool。
    """
    allowed, reason = scope.check("GET", target_url)
    if not allowed:
        return ToolRun(ok=False, note=f"目标不在 scope 内: {reason}"), []

    binary = scope.nuclei_bin or "nuclei"
    if not tool_available(binary):
        return ToolRun(ok=False, note=f"未找到 nuclei 可执行文件: {binary}"), []

    argv = build_nuclei_argv(
        target_url,
        binary=binary,
        severity=scope.nuclei_severity,
        tags=scope.nuclei_tags or None,
        exclude_tags=scope.nuclei_exclude_tags or None,
        rate_limit=scope.nuclei_rate_limit,
        timeout=scope.nuclei_timeout,
    )
    run = await (runner or run_tool)(argv, timeout=timeout)
    if not run.ok:
        return run, []
    return run, parse_nuclei_jsonl(run.stdout)
