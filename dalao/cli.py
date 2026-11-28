"""CLI 入口：init / serve / scope-check / summary / selftest。

设计上刻意不引入 typer / rich —— 依赖越少，在 Anaconda 环境里越不容易炸。
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path

from . import __version__

DEFAULT_SCOPE: dict = {
    "engagement": "local-lab-demo",
    "authorized_by": "请填写授权方与授权凭据（授权书编号 / 邮件 / 工单号）",
    "note": "仅允许本文件列出的主机与端口；未列出的目标会被 EgressGuard 拒绝并写入审计日志",
    "allow_hosts": ["127.0.0.1", "localhost"],
    "allow_ports": [8000, 8777],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "scan_ports": [8000],
    "nuclei_enabled": False,
    "nuclei_severity": ["medium", "high", "critical"],
    "nuclei_tags": [],
    "nuclei_exclude_tags": ["dos", "fuzz", "brute-force", "intrusive"],
    "nuclei_rate_limit": 50,
    "nuclei_budget": 300,
    "nuclei_verify": True,
    "nuclei_verify_limit": 10,
    "dirb_enabled": False,
    "dirb_dir": "wordlists",
    "dirb_lists": ["quickhits.txt", "common.txt"],
    "dirb_budget": 300,
    "params_enabled": False,
    "params_lists": ["params.txt"],
    "params_budget": 100,
    "jwt_secret_enabled": True,
    "jwt_secret_list": "jwt-secrets.txt",
    "jwt_secret_limit": 50000,
    "max_params_per_url": 10,
    "identity_probe_path": "",
    "analyst_enabled": False,
    "analyst_interval": 20,
    "rules_enabled": [],
    "rules_disabled": [],
    "gear": "standard",
    "workers": 1,
    "tool_rps": {},
    "nmap_max_rate": 200,
    "oob_enabled": False,
    "oob_base_url": "",
    "oob_ttl": 300,
    "js_analysis_enabled": False,
    "adaptive_rate": False,
    "adaptive_min_rps": 1.0,
    "max_requests": 800,
    "rate_per_host_rps": 5.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": ["(?i)/(logout|delete-account|shutdown)"],
}

DEFAULT_SETTINGS: dict = {
    "database": ".dalao/board.db",
    "audit_log": ".dalao/audit.jsonl",
    "evidence_dir": ".dalao/evidence",
    "lease_seconds": 90,
    "heartbeat_seconds": 20,
    "reason_model": "mock",
    "metacog_model": "mock",
}


# --------------------------------------------------------------------------
# 子命令
# --------------------------------------------------------------------------

def cmd_init(args: argparse.Namespace) -> int:
    root = Path(args.dir)
    scope_path = root / "config" / "scope.example.json"
    settings_path = root / "config" / "settings.example.json"
    scope_path.parent.mkdir(parents=True, exist_ok=True)
    (root / ".dalao").mkdir(parents=True, exist_ok=True)

    created: list[str] = []
    if not scope_path.exists():
        scope_path.write_text(
            json.dumps(DEFAULT_SCOPE, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        created.append(str(scope_path))
    if not settings_path.exists():
        settings_path.write_text(
            json.dumps(DEFAULT_SETTINGS, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        created.append(str(settings_path))

    if created:
        print("已生成：")
        for item in created:
            print(f"  - {item}")
    else:
        print("配置文件已存在，未覆盖。")

    print()
    print("下一步：")
    print("  1. 复制 config/scope.example.json 为 config/scope.json，填 authorized_by 与目标")
    print("  2. python -m dalao scope-check --scope config/scope.json http://127.0.0.1:8000/")
    print("  3. python -m dalao serve --db .dalao/board.db")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .scheduler.api import create_app
    from .store import BlackboardStore

    store = BlackboardStore(args.db)
    app = create_app(store)
    print(f"黑板数据库: {Path(args.db).resolve()}")
    print(f"调度器监听: http://{args.host}:{args.port}  (Ctrl+C 退出)")
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        store.close()
    return 0


def cmd_scope_check(args: argparse.Namespace) -> int:
    from .egress import Scope

    scope = Scope.load(args.scope)
    print(f"engagement   : {scope.engagement}")
    print(f"authorized_by: {scope.authorized_by}")
    print(f"allow_hosts  : {scope.allow_hosts}")
    print(f"allow_ports  : {scope.allow_ports}")
    print()

    denied = 0
    for url in args.urls:
        allowed, reason = scope.check("GET", url)
        if allowed:
            print(f"[ALLOW] {url}")
        else:
            print(f"[DENY ] {url}  <- {reason}")
            denied += 1
    return 0 if denied == 0 else 2


def cmd_summary(args: argparse.Namespace) -> int:
    from .store import BlackboardStore
    from .surfaces import DIMENSIONS

    if not Path(args.db).exists():
        print(f"数据库不存在: {args.db}", file=sys.stderr)
        return 1

    store = BlackboardStore(args.db)
    try:
        summary = store.summary()
        facts = store.list_facts(None, None, 100000)
        intents = store.list_intents(None, 100000)

        print("== 黑板汇总 ==")
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        print()
        print("== 十维覆盖 ==")
        covered = 0
        for dimension in DIMENSIONS:
            dim_facts = [f for f in facts if f.category == dimension.category]
            dim_intents = [i for i in intents if i.dimension == dimension.key]
            done = [i for i in dim_intents if i.status.value == "done"]
            flag = "COVERED" if done else "MISSING"
            if flag == "COVERED":
                covered += 1
            vulns = sum(1 for f in dim_facts if f.status.value == "vulnerability")
            print(
                f"  [{flag:7}] {dimension.label:14} facts={len(dim_facts):<3} "
                f"vulns={vulns:<3} intents={len(dim_intents):<3} done={len(done)}"
            )
        print(f"\n覆盖 {covered}/{len(DIMENSIONS)} 维")
    finally:
        store.close()
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    from .selftest import run_selftest

    return run_selftest()


def cmd_lab(args: argparse.Namespace) -> int:
    import uvicorn

    from .lab import create_lab_app

    print(f"靶场: http://{args.host}:{args.port}  （故意脆弱，仅监听本机）")
    print("Ctrl+C 退出。这个应用里的漏洞都是教学用例，不要放到公网。")
    uvicorn.run(create_lab_app(), host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    from .gear import GearError
    from .orchestrator import ScopeViolation, run_scan
    from .rulebook import RuleConfigError

    llm = None
    if args.planner == "llm":
        from .llm import OpenAICompatClient, build_client_from_env

        if args.llm_base_url and args.llm_model:
            key = args.llm_api_key or os.environ.get("DALAO_LLM_API_KEY", "")
            llm = OpenAICompatClient(args.llm_base_url, key, args.llm_model)
        else:
            llm = build_client_from_env()
        if llm is None:
            print(
                "[错误] --planner llm 需要模型配置，三种方式任选：\n"
                "  1) set DALAO_LLM_BASE_URL=https://api.deepseek.com/v1\n"
                "     set DALAO_LLM_API_KEY=sk-...\n"
                "     set DALAO_LLM_MODEL=deepseek-chat\n"
                "  2) --llm-base-url ... --llm-model ... --llm-api-key ...\n"
                "  3) python -m dalao model   # 查看当前配置状态",
                file=sys.stderr,
            )
            return 2

    try:
        report = asyncio.run(
            run_scan(
                scope_path=args.scope,
                target=args.target,
                database=args.db,
                audit_log=args.audit,
                evidence_dir=args.evidence,
                out_dir=args.out,
                rounds=args.rounds,
                owner=args.owner,
                identities_path=args.identities,
                planner=args.planner,
                llm=llm,
                workers=args.workers,
                gear=args.gear,
                interactive=(
                    args.interactive
                    if args.interactive is not None
                    else bool(sys.stdin and sys.stdin.isatty())
                ),
            )
        )
    except ScopeViolation as exc:
        print(f"[拒绝] {exc}", file=sys.stderr)
        return 2
    except RuleConfigError as exc:
        print(f"[规则配置错误] {exc}", file=sys.stderr)
        return 2
    except GearError as exc:
        print(f"[挡位配置错误] {exc}", file=sys.stderr)
        return 2

    counts = report["counts"]
    print()
    print("== 结果 ==")
    print(f"  确认漏洞 : {counts['vulnerabilities']}")
    print(f"  现象     : {counts['phenomena']}")
    print(f"  被质量门拒 : {counts['rejected']}")
    print(
        f"  请求     : {report['traffic']['requests_sent']} 次"
        f"（越界拒绝 {report['traffic']['requests_denied']}）"
    )
    print(f"  Markdown : {report['paths']['markdown']}")
    print(f"  JSON     : {report['paths']['json']}")
    return 0


def cmd_tools(args: argparse.Namespace) -> int:
    """列出注册表里的工具与检查——由插件自动汇总，不是手写的清单。"""
    from .checks import check_registry
    from .registry import registry

    specs = registry.all()
    print(f"已注册工具: {len(specs)}")
    print()
    for spec in specs:
        route = "（兜底）" if spec.is_default else ",".join(spec.prefixes)
        requires = f" 需 {spec.requires}" if spec.requires else ""
        print(f"  {spec.name:10} tier={spec.tier:10} 路由={route:14}{requires}")
        print(f"  {'':10} {spec.description}")
    if registry.errors:
        print()
        print("加载失败的工具插件:")
        for error in registry.errors:
            print(f"  - {error}")

    checks = check_registry.all()
    print()
    print(f"已注册检查: {len(checks)}")
    print()
    for check in checks:
        if check.target == "url":
            gate = "整页响应"
        elif check.applies is None:
            gate = "全部参数"
        else:
            gate = "按参数名筛选"
        print(f"  {check.name:12} order={check.order:<4} {gate:12} {check.description}")
    if check_registry.errors:
        print()
        print("加载失败的检查插件:")
        for error in check_registry.errors:
            print(f"  - {error}")
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """检查外部工具与环境，回答「接了没有、通不通」。"""
    import platform
    import shutil
    import subprocess

    from . import __version__

    print("== 运行环境 ==")
    print(f"  大佬   : {__version__}")
    print(f"  python   : {sys.version.split()[0]}")
    print(f"  platform : {platform.platform()}")
    print(f"  cwd      : {os.getcwd()}")

    print()
    print("== 外部工具（在本机 PATH 中查找）==")
    for name, flag in (("nuclei", "--version"), ("nmap", "--version")):
        path = shutil.which(name)
        if not path:
            print(f"  {name:8}: 未安装（或不在 PATH）")
            continue
        line = ""
        try:
            result = subprocess.run(
                [path, flag],
                capture_output=True,
                text=True,
                timeout=15,
            )
            lines = (result.stdout or result.stderr or "").strip().splitlines()
            line = lines[0][:80] if lines else ""
        except Exception as exc:  # noqa: BLE001
            line = f"(版本查询失败: {type(exc).__name__})"
        print(f"  {name:8}: {path}")
        print(f"           {line}")

    print()
    print("== 配置 ==")
    scope_path = Path(args.scope)
    if scope_path.exists():
        try:
            from .egress import Scope

            scope = Scope.load(scope_path)
            print(f"  scope    : {scope_path}  (hosts={scope.allow_hosts})")
            print(
                f"             nuclei_enabled={scope.nuclei_enabled}"
                f"  scan_ports={scope.scan_ports or '[]'}"
                f"  max_requests={scope.max_requests}"
            )
            print(
                f"             identity_probe_path="
                f"{scope.identity_probe_path or '（未配置，不做身份重复检测）'}"
            )
            print(
                f"             analyst_enabled={scope.analyst_enabled}"
                f"  analyst_interval={scope.analyst_interval}"
            )
            print(
                f"             gear={scope.gear}  workers={scope.workers}"
                f"  tool_rps={scope.tool_rps or '{}'}"
                f"  nmap_max_rate={scope.nmap_max_rate}"
            )
        except Exception as exc:  # noqa: BLE001
            print(f"  scope    : {scope_path} 解析失败: {exc}")
    else:
        print(f"  scope    : {scope_path} 不存在")

    identity_path = Path(args.identities or "config/identities.json")
    if identity_path.exists():
        try:
            from .identity import IdentityBook

            book = IdentityBook.load(identity_path)
            names = [item.name for item in book.real()]
            print(f"  identity : {identity_path}  (非匿名身份: {names or '无'})")
        except Exception as exc:  # noqa: BLE001
            print(f"  identity : {identity_path} 解析失败: {exc}")
    else:
        print(f"  identity : {identity_path} 不存在（只用匿名）")

    print()
    from .llm import llm_status

    status = llm_status()
    print(f"== 模型 ==\n  {'已配置' if status['configured'] else '未配置'}"
          f"  base_url={status['base_url']}  model={status['model']}")
    return 0


def cmd_hint(args: argparse.Namespace) -> int:
    import httpx as _httpx

    text = " ".join(args.text).strip()
    kind = args.kind
    if text.lower().startswith("deny:"):
        kind = "deny"
        text = text[5:].strip()
    elif text.lower() in ("stop", "quit"):
        kind = "stop"

    if not text:
        print("[错误] 内容不能为空", file=sys.stderr)
        return 2

    base = args.scheduler.rstrip("/")
    try:
        response = _httpx.post(
            f"{base}/api/hints",
            json={"kind": kind, "text": text},
            timeout=5.0,
        )
    except _httpx.HTTPError as exc:
        print(f"[错误] 连不上调度器 {base}：{exc}", file=sys.stderr)
        print("       调度器没起？用 python -m dalao serve 启动，或直接用 run 的交互模式。",
              file=sys.stderr)
        return 2
    if response.status_code >= 400:
        print(f"[错误] HTTP {response.status_code}: {response.text[:200]}", file=sys.stderr)
        return 2

    data = response.json()
    print(f"[OK] 已投递 {data.get('kind')} -> {data.get('id')}")
    if data.get("kind") == "deny":
        print(f"     禁测路径: {text}")
    return 0


def cmd_identity_add(args: argparse.Namespace) -> int:
    """整行粘贴：Cookie / Authorization / 裸 JWT，一条命令写进身份文件。"""
    from .identity import IdentityError, parse_credential_line, upsert_identity

    raw = args.value
    if raw is None:
        if sys.stdin is None or sys.stdin.isatty():
            print(
                "[错误] 需要凭证内容：--value \"Cookie: sid=...\" 或从管道/重定向输入一行",
                file=sys.stderr,
            )
            return 2
        raw = sys.stdin.readline()
        if not raw.strip():
            print("[错误] 标准输入里没有内容", file=sys.stderr)
            return 2

    try:
        credential = parse_credential_line(raw)
        upsert_identity(
            args.file, name=args.name, role=args.role, credential=credential
        )
    except IdentityError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 2

    print(
        f"[OK] 身份 {args.name}（role={args.role}）已写入 {args.file}："
        f"{credential.describe()}"
    )
    print("     凭证值不会回显；写入文件已被 .gitignore 排除。")
    print(
        "     下一步：python -m dalao identity check --scope config/scope.json "
        "--target http://127.0.0.1:8000 --path /me"
    )
    return 0


def cmd_identity_list(args: argparse.Namespace) -> int:
    from .identity import IdentityBook, IdentityError

    try:
        book = IdentityBook.load(args.file)
    except IdentityError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 2

    print(f"== 身份文件 {args.file} ==")
    for name in book.names():
        item = book.get(name)
        if item is None:
            continue
        if item.is_anonymous:
            print(f"  {name:12} role={item.role:5} （内置匿名基线）")
            continue
        kinds: list[str] = []
        if item.cookies:
            kinds.append("cookies(" + ", ".join(item.cookies) + ")")
        if item.headers:
            kinds.append("headers(" + ", ".join(item.headers) + ")")
        print(f"  {name:12} role={item.role:5} " + ("，".join(kinds) or "（无凭证）"))
    print()
    print("会话是否仍然有效需要联网判断：python -m dalao identity check ...")
    return 0


def cmd_identity_remove(args: argparse.Namespace) -> int:
    from .identity import IdentityError, remove_identity

    try:
        removed = remove_identity(args.file, args.name)
    except IdentityError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 2
    if not removed:
        print(f"[跳过] {args.file} 里没有身份 {args.name}")
        return 1
    print(f"[OK] 已从 {args.file} 移除身份 {args.name}")
    return 0


def cmd_identity_check(args: argparse.Namespace) -> int:
    """对每个身份发一次 GET，看会话是否还活着。

    走的是正常 EgressGuard：scope / 限速 / 审计 / 身份全部生效。
    """
    from .egress import Egress, OutOfScope, Scope
    from .identity import IdentityBook, IdentityError

    scope = Scope.load(args.scope)
    try:
        book = IdentityBook.load(args.file)
    except IdentityError as exc:
        print(f"[错误] {exc}", file=sys.stderr)
        return 2
    if not book.real():
        print(f"[跳过] {args.file} 里没有非匿名身份")
        return 0

    base = args.target.rstrip("/")
    path = args.path or "/"
    url = base + "/" + path.lstrip("/")

    allowed, reason = scope.check("GET", url)
    if not allowed:
        print(f"[拒绝] 目标不在授权范围：{reason}", file=sys.stderr)
        return 2

    async def run() -> int:
        egress = Egress(scope, args.audit or None, identities=book)
        try:
            for item in book.real():
                try:
                    result = await egress.request(
                        "GET", url, identity=item.name, tag="identity-check"
                    )
                except OutOfScope as exc:
                    print(f"  {item.name:12} role={item.role:5} DENY   {exc}")
                    continue
                state = egress.health.state_of(item.name)
                detail = f"HTTP {result.status}"
                if state == "expired":
                    detail += "  会话已失效，请重新登录后更新身份文件"
                print(f"  {item.name:12} role={item.role:5} {state.upper():7} {detail}")
        finally:
            await egress.aclose()
        expired = egress.health.expired()
        return 0 if not expired else 1

    print(f"== 会话健康检查 {url} ==")
    return asyncio.run(run())


def cmd_oob(args: argparse.Namespace) -> int:
    """启动 OOB HTTP 回连服务（独立进程）。"""
    import uvicorn

    from .oob import OOBService

    service = OOBService(base_url=args.base_url, ttl=args.ttl)
    print(
        f"OOB HTTP 回连: http://{args.host}:{args.port}/oob/<token>  "
        f"(ttl={service.ttl}s)"
    )
    if args.base_url:
        print(f"scope.oob_base_url = {args.base_url}")
    uvicorn.run(service.app(), host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_web(args: argparse.Namespace) -> int:
    """启动可视化 Web 前端（默认只监听 127.0.0.1）。"""
    import uvicorn

    from .webui import create_web_app

    print(f"大佬 UI: http://{args.host}:{args.port}/")
    uvicorn.run(create_web_app(), host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_worker(args: argparse.Namespace) -> int:
    """远程 Worker：连接独立 Scheduler，认领并执行方向。"""
    from .remote_worker import run_worker

    result = asyncio.run(
        run_worker(
            scheduler=args.scheduler,
            target=args.target,
            scope_path=args.scope,
            evidence_dir=args.evidence,
            identities_path=args.identities,
            owner=args.owner,
            polls=args.polls,
            interval=args.interval,
            verbose=True,
        )
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_authflow(args: argparse.Namespace) -> int:
    """执行一次登录流程，产出可用的身份（凭证只写入 --out 文件）。"""
    from .authflow import AuthFlowError, AuthFlowRunner, load_flows
    from .egress import Egress, Scope

    async def _run():
        scope = Scope.load(args.scope)
        egress = Egress(scope, args.audit)
        try:
            flows = load_flows(args.flows)
            flow = next((item for item in flows if item.name == args.name), None)
            if flow is None:
                raise AuthFlowError(f"流程里没有 {args.name}")
            return await AuthFlowRunner(egress).run(flow, args.base_url)
        finally:
            await egress.aclose()

    try:
        identity = asyncio.run(_run())
    except Exception as exc:  # noqa: BLE001
        print(f"[登录失败] {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if args.out:
        payload = {
            "identities": [
                {
                    "name": identity.name,
                    "role": identity.role,
                    "headers": dict(identity.headers),
                    "cookies": dict(identity.cookies),
                }
            ]
        }
        path = Path(args.out)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        print(f"[OK] {identity.name} -> {path}（凭证文件，勿提交）")
    else:
        print(
            f"[OK] {identity.name} role={identity.role} "
            f"cookies={list(identity.cookies)} headers={list(identity.headers)}"
        )
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    """回放报告中的确认漏洞请求，检查是否还能复现。"""
    from .egress import Egress, Scope
    from .replay import replay_report

    async def _run():
        scope = Scope.load(args.scope)
        egress = Egress(scope, args.audit)
        try:
            return await replay_report(
                args.report, egress, limit=args.limit, identity=args.identity
            )
        finally:
            await egress.aclose()

    results = asyncio.run(_run())
    ok = 0
    for item in results:
        flag = "OK " if item.ok else "ERR"
        print(
            f"[{flag}] {item.fact_id} {item.method} {item.url} -> "
            f"{item.status} ({item.length}B) {item.error}"
        )
        ok += 1 if item.ok else 0
    print(f"回放: {ok}/{len(results)} 成功")
    return 0 if results and ok == len(results) else 1


def cmd_coverage(args: argparse.Namespace) -> int:
    """按漏洞类展示覆盖矩阵。"""
    from .coverage_matrix import summary, validate_against_registry

    data = summary()
    issues = validate_against_registry()
    if args.format == "json":
        print(json.dumps({**data, "issues": issues}, ensure_ascii=False, indent=2))
        return 1 if issues else 0
    print(
        f"漏洞类覆盖: {data['total']} 类  "
        + " / ".join(f"{key}={value}" for key, value in sorted(data["counts"].items()))
    )
    print()
    for row in data["rows"]:
        checks = ", ".join(row["checks"]) or "-"
        tools = ", ".join(row["tools"]) or "-"
        print(
            f"  [{row['status']:11}] {row['key']:18} {row['label']:16} "
            f"checks={checks:32} tools={tools}"
        )
        if row["note"]:
            print(f"                  {row['note']}")
    for issue in issues:
        print(f"  {issue}")
    return 1 if issues else 0


def cmd_rules(args: argparse.Namespace) -> int:
    """规则库管理：list / show / validate / enable / disable。"""
    from .rulebook import (
        RuleConfigError,
        catalog,
        load_manifest,
        set_rule_enabled,
        validate_catalog,
    )

    command = getattr(args, "rules_command", "list")
    manifest_file = getattr(args, "manifest", "") or None

    try:
        manifest = load_manifest(manifest_file)
    except RuleConfigError as exc:
        print(f"[规则配置错误] {exc}", file=sys.stderr)
        return 2

    if command == "validate":
        messages = validate_catalog(manifest=manifest)
        errors = [item for item in messages if item.startswith("ERROR:")]
        warnings = [item for item in messages if item.startswith("WARN:")]
        print(f"规则清单: {manifest_file or 'dalao/rules/manifest.json'}")
        print(f"规则数: {len(manifest.get('rules') or [])}，包: {len(manifest.get('packs') or {})}")
        for item in errors + warnings:
            print(f"  {item}")
        if not messages:
            print("  OK：清单与实现一致")
        return 1 if errors else 0

    infos = catalog(manifest=manifest)
    if command == "list":
        if getattr(args, "enabled_only", False):
            infos = [item for item in infos if item.enabled]
        fmt = getattr(args, "format", "table")
        if fmt == "json":
            print(json.dumps([item.as_dict() for item in infos], ensure_ascii=False, indent=2))
            return 0
        if fmt == "markdown":
            print("| ID | 名称 | 包 | 默认 | 顺序 | 类别 | 严重度 | 测试 |")
            print("|---|---|---|---|---|---|---|---|")
            for item in infos:
                print(
                    f"| `{item.id}` | {item.name} | {item.pack} | "
                    f"{'开' if item.enabled else '关'} | {item.order} | "
                    f"{item.category} | {item.severity} | {item.test or '-'} |"
                )
            return 0
        print(f"已登记规则: {len(infos)}")
        print()
        for item in infos:
            flag = "ON " if item.enabled else "OFF"
            implemented = "" if item.implemented else " [实现缺失]"
            print(
                f"  [{flag}] {item.id:22} pack={item.pack:9} "
                f"order={item.order:<4} {item.category:14} {item.severity:7} "
                f"{item.test or '-'}{implemented}"
            )
            print(f"         {item.description}")
        return 0

    if command == "show":
        rule_id = args.rule_id
        match = [item for item in infos if item.id == rule_id]
        if not match:
            print(f"[未找到] 规则 {rule_id}", file=sys.stderr)
            return 1
        item = match[0]
        print(json.dumps(item.as_dict(), ensure_ascii=False, indent=2))
        return 0

    if command in ("enable", "disable"):
        try:
            set_rule_enabled(args.rule_id, command == "enable", manifest_file)
        except RuleConfigError as exc:
            print(f"[规则配置错误] {exc}", file=sys.stderr)
            return 2
        print(
            f"[OK] {args.rule_id} 已{'启用' if command == 'enable' else '禁用'}；"
            f"清单: {manifest_file or 'dalao/rules/manifest.json'}"
        )
        return 0

    print(f"[错误] 未知 rules 子命令: {command}", file=sys.stderr)
    return 2


def cmd_model(args: argparse.Namespace) -> int:
    from .llm import llm_status

    status = llm_status()
    print("== 模型接入状态 ==")
    print(f"  状态    : {'已配置' if status['configured'] else '未配置'}")
    print(f"  base_url: {status['base_url']}")
    print(f"  model   : {status['model']}")
    print(f"  api_key : {status['api_key']}")
    print()
    if not status["configured"]:
        print("设置方式（cmd）:")
        print("  set DALAO_LLM_BASE_URL=https://api.deepseek.com/v1")
        print("  set DALAO_LLM_API_KEY=sk-...")
        print("  set DALAO_LLM_MODEL=deepseek-chat")
        print()
    print("启用模型规划:")
    print("  python -m dalao run --planner llm --scope config\\scope.json --target http://...")
    return 0


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dalao",
        description="大佬：面向 Web 黑盒的漏洞挖掘 Agent",
    )
    parser.add_argument(
        "--version", action="version", version=f"大佬 {__version__}"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="写出 scope / settings 示例与数据目录")
    p_init.add_argument("--dir", default=".")
    p_init.set_defaults(func=cmd_init)

    p_serve = sub.add_parser("serve", help="启动调度器（黑板 HTTP API）")
    p_serve.add_argument("--db", default=".dalao/board.db")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8777)
    p_serve.set_defaults(func=cmd_serve)

    p_scope = sub.add_parser("scope-check", help="校验 URL 是否在授权范围内")
    p_scope.add_argument("--scope", required=True)
    p_scope.add_argument("urls", nargs="+")
    p_scope.set_defaults(func=cmd_scope_check)

    p_sum = sub.add_parser("summary", help="打印黑板汇总与覆盖率")
    p_sum.add_argument("--db", default=".dalao/board.db")
    p_sum.set_defaults(func=cmd_summary)

    p_self = sub.add_parser("selftest", help="离线自检：质量门 / 边界 / 存储")
    p_self.set_defaults(func=cmd_selftest)

    p_lab = sub.add_parser("lab", help="启动本地靶场（故意脆弱，仅 127.0.0.1）")
    p_lab.add_argument("--host", default="127.0.0.1")
    p_lab.add_argument("--port", type=int, default=8000)
    p_lab.set_defaults(func=cmd_lab)

    p_run = sub.add_parser("run", help="对授权目标跑一次完整挖掘")
    p_run.add_argument("--scope", required=True)
    p_run.add_argument("--target", required=True)
    p_run.add_argument("--db", default=".dalao/board.db")
    p_run.add_argument("--audit", default=".dalao/audit.jsonl")
    p_run.add_argument("--evidence", default=".dalao/evidence")
    p_run.add_argument("--out", default=".dalao")
    p_run.add_argument("--rounds", type=int, default=60)
    p_run.add_argument(
        "--workers",
        type=int,
        default=None,
        help="并发 Worker 数（1-8；默认取 scope.workers，standard 为 1）",
    )
    p_run.add_argument(
        "--gear",
        choices=["standard", "strong", "custom"],
        default="",
        help="工作挡位：standard（保守）/ strong（3 Worker、高预算）/ custom（显式字段）",
    )
    p_run.add_argument("--owner", default="worker-1")
    p_run.add_argument(
        "--planner",
        choices=["heuristic", "llm"],
        default="heuristic",
        help="规划器：heuristic（默认，确定性）或 llm（需要模型配置）",
    )
    p_run.add_argument("--llm-base-url", default="")
    p_run.add_argument("--llm-model", default="")
    p_run.add_argument("--llm-api-key", default="")
    p_run.add_argument(
        "--interactive",
        dest="interactive",
        action="store_true",
        default=None,
        help="运行时从 stdin 读取人工指引（默认：终端下自动开启）",
    )
    p_run.add_argument(
        "--no-interactive",
        dest="interactive",
        action="store_false",
        help="关闭 stdin 交互",
    )
    p_run.add_argument(
        "--identities",
        default="",
        help="身份文件路径，默认读 config/identities.json（不存在则只用匿名）",
    )
    p_run.set_defaults(func=cmd_run)

    p_model = sub.add_parser("model", help="查看模型接入状态（不显示密钥）")
    p_model.set_defaults(func=cmd_model)

    p_identity = sub.add_parser(
        "identity",
        help="管理静态身份：整行粘贴 Cookie/Token，检测会话是否失效",
    )
    identity_sub = p_identity.add_subparsers(
        dest="identity_command", required=True
    )

    p_id_add = identity_sub.add_parser(
        "add", help="整行粘贴 Cookie / Authorization / JWT，自动解析写文件"
    )
    p_id_add.add_argument("--name", required=True, help="身份名，如 userA")
    p_id_add.add_argument(
        "--role", default="low", choices=["low", "high"], help="低权或高权"
    )
    p_id_add.add_argument(
        "--value",
        default=None,
        help='一行原文，如 "Cookie: sid=abc; theme=dark" 或 "Authorization: Bearer x"',
    )
    p_id_add.add_argument(
        "--file", default="config/identities.json", help="身份文件路径"
    )
    p_id_add.set_defaults(func=cmd_identity_add)

    p_id_list = identity_sub.add_parser("list", help="列出身份（只显示键名）")
    p_id_list.add_argument(
        "--file", default="config/identities.json", help="身份文件路径"
    )
    p_id_list.set_defaults(func=cmd_identity_list)

    p_id_rm = identity_sub.add_parser("remove", help="删除一个身份")
    p_id_rm.add_argument("--name", required=True)
    p_id_rm.add_argument(
        "--file", default="config/identities.json", help="身份文件路径"
    )
    p_id_rm.set_defaults(func=cmd_identity_remove)

    p_id_check = identity_sub.add_parser(
        "check", help="对每个身份发一次 GET，判断会话是否已失效"
    )
    p_id_check.add_argument("--scope", required=True)
    p_id_check.add_argument("--target", required=True)
    p_id_check.add_argument(
        "--path", default="/me", help="需要登录才能访问的路径（默认 /me）"
    )
    p_id_check.add_argument(
        "--file", default="config/identities.json", help="身份文件路径"
    )
    p_id_check.add_argument(
        "--audit", default="", help="审计文件（默认不写，避免污染正式 run 的审计）"
    )
    p_id_check.set_defaults(func=cmd_identity_check)

    p_hint = sub.add_parser("hint", help="给运行中的调度器投递人工指引")
    p_hint.add_argument("--scheduler", default="http://127.0.0.1:8777")
    p_hint.add_argument(
        "--kind", choices=["steer", "stop", "deny"], default="steer"
    )
    p_hint.add_argument("text", nargs="+", help="指引内容，如 /api/v2 或 deny:/upload")
    p_hint.set_defaults(func=cmd_hint)

    p_doctor = sub.add_parser("doctor", help="检查外部工具、scope 与模型配置")
    p_doctor.add_argument("--scope", default="config/scope.json")
    p_doctor.add_argument("--identities", default="")
    p_doctor.set_defaults(func=cmd_doctor)

    p_tools = sub.add_parser("tools", help="列出已注册的工具（插件自动汇总）")
    p_tools.set_defaults(func=cmd_tools)

    p_coverage = sub.add_parser("coverage", help="按漏洞类查看覆盖矩阵")
    p_coverage.add_argument("--format", choices=["table", "json"], default="table")
    p_coverage.set_defaults(func=cmd_coverage)

    p_web = sub.add_parser("web", help="启动可视化 Web 前端")
    p_web.add_argument("--host", default="127.0.0.1")
    p_web.add_argument("--port", type=int, default=8788)
    p_web.set_defaults(func=cmd_web)

    p_worker = sub.add_parser("worker", help="远程 Worker：连接独立 Scheduler")
    p_worker.add_argument("--scheduler", required=True)
    p_worker.add_argument("--target", required=True)
    p_worker.add_argument("--scope", required=True)
    p_worker.add_argument("--identities", default="")
    p_worker.add_argument("--evidence", default=".dalao/evidence")
    p_worker.add_argument("--owner", default="remote-1")
    p_worker.add_argument("--polls", type=int, default=120)
    p_worker.add_argument("--interval", type=float, default=1.0)
    p_worker.set_defaults(func=cmd_worker)

    p_authflow = sub.add_parser("authflow", help="执行登录流程，产出身份文件")
    p_authflow.add_argument("--scope", required=True)
    p_authflow.add_argument("--flows", required=True)
    p_authflow.add_argument("--name", required=True)
    p_authflow.add_argument("--base-url", required=True)
    p_authflow.add_argument("--out", default="")
    p_authflow.add_argument("--audit", default=".dalao/audit.jsonl")
    p_authflow.set_defaults(func=cmd_authflow)

    p_replay = sub.add_parser("replay", help="回放报告中的确认漏洞请求")
    p_replay.add_argument("--scope", required=True)
    p_replay.add_argument("--report", default=".dalao/report.json")
    p_replay.add_argument("--audit", default=".dalao/audit.jsonl")
    p_replay.add_argument("--limit", type=int, default=50)
    p_replay.add_argument("--identity", default="")
    p_replay.set_defaults(func=cmd_replay)

    p_oob = sub.add_parser("oob", help="启动 OOB HTTP 回连服务（盲 SSRF/XXE 用）")
    p_oob.add_argument("--host", default="127.0.0.1")
    p_oob.add_argument("--port", type=int, default=9999)
    p_oob.add_argument(
        "--base-url",
        default="",
        help="外部可达地址，例如 http://10.0.0.5:9999；写入 scope.oob_base_url",
    )
    p_oob.add_argument("--ttl", type=int, default=300)
    p_oob.set_defaults(func=cmd_oob)

    p_rules = sub.add_parser("rules", help="规则库：清单、校验、启用/禁用")
    rules_sub = p_rules.add_subparsers(dest="rules_command", required=True)

    p_rules_list = rules_sub.add_parser("list", help="列出规则（默认全部）")
    p_rules_list.add_argument(
        "--format", choices=["table", "markdown", "json"], default="table"
    )
    p_rules_list.add_argument("--enabled", dest="enabled_only", action="store_true")
    p_rules_list.add_argument("--manifest", default="")
    p_rules_list.set_defaults(func=cmd_rules)

    p_rules_show = rules_sub.add_parser("show", help="查看单条规则元数据")
    p_rules_show.add_argument("rule_id")
    p_rules_show.add_argument("--manifest", default="")
    p_rules_show.set_defaults(func=cmd_rules)

    p_rules_validate = rules_sub.add_parser("validate", help="校验清单与实现一致性")
    p_rules_validate.add_argument("--manifest", default="")
    p_rules_validate.set_defaults(func=cmd_rules)

    p_rules_enable = rules_sub.add_parser("enable", help="在清单里启用规则")
    p_rules_enable.add_argument("rule_id")
    p_rules_enable.add_argument("--manifest", default="")
    p_rules_enable.set_defaults(func=cmd_rules)

    p_rules_disable = rules_sub.add_parser("disable", help="在清单里禁用规则")
    p_rules_disable.add_argument("rule_id")
    p_rules_disable.add_argument("--manifest", default="")
    p_rules_disable.set_defaults(func=cmd_rules)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        print(f"文件不存在: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n已中断", file=sys.stderr)
        return 130
