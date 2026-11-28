"""验证规则库统一管理：清单、校验、策略、CLI、运行时生效。

    1. manifest 与 14 条实现一致，validate 无错误
    2. scope rules_disabled / rules_enabled（包或 ID）能正确收窄
    3. rules enable/disable 只改清单，不改代码
    4. 运行时禁用一条规则后，报告里不再出现该类漏洞

跑法：python scripts/verify_rules.py
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.checks import check_registry  # noqa: E402
from dalao.cli import main as cli_main  # noqa: E402
from dalao.egress import Scope  # noqa: E402
from dalao.lab import create_lab_app  # noqa: E402
from dalao.orchestrator import run_scan  # noqa: E402
from dalao.rulebook import (  # noqa: E402
    RuleConfigError,
    apply_scope,
    catalog,
    has_errors,
    load_manifest,
    resolve_policy,
    set_rule_enabled,
    validate_catalog,
)

BASE_SCOPE = {
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 600,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}


def _scope(**extra) -> Scope:
    data = dict(BASE_SCOPE)
    data.update(extra)
    return Scope.model_validate(data)


def _catalog_checks() -> list[str]:
    failures: list[str] = []
    manifest = load_manifest()
    specs = check_registry.all()
    infos = catalog(specs, manifest)
    ids = {item.id for item in infos}
    print(f"  清单: rules={len(manifest['rules'])} packs={len(manifest['packs'])}")
    print(f"  目录: {len(infos)} 条，已实现 {sum(1 for i in infos if i.implemented)} 条")
    if len(infos) != 14:
        failures.append(f"规则目录应为 14 条，实际 {len(infos)}")
    for required in (
        "sensitive_files", "admin_panel", "pii_exposure",
        "xss_reflect", "sqli_error", "path_traversal", "ssrf_canary",
        "form_injection", "json_body_injection", "dom_xss_static",
        "cookie_flags", "components", "jwt_decode", "jwt_weak_secret",
    ):
        if required not in ids:
            failures.append(f"规则目录缺少 {required}")
    messages = validate_catalog(specs, manifest)
    if has_errors(messages):
        failures.append("validate 报告错误: " + "; ".join(messages))
    return failures


def _policy_checks() -> list[str]:
    failures: list[str] = []
    try:
        # 禁用单条
        policy = resolve_policy(_scope(rules_disabled=["sqli_error"]))
        if "sqli_error" in policy.enabled or "sqli_error" not in policy.disabled:
            failures.append("rules_disabled 没有禁用 sqli_error")

        # 只启用 auth 包
        policy = resolve_policy(_scope(rules_enabled=["auth"]))
        if "jwt_weak_secret" not in policy.enabled:
            failures.append("rules_enabled=auth 没有启用 jwt_weak_secret")
        if "xss_reflect" in policy.enabled:
            failures.append("rules_enabled=auth 仍启用了 injection 规则")

        # 包 + 单条禁用
        policy = resolve_policy(
            _scope(rules_enabled=["injection", "auth"], rules_disabled=["sqli_error"])
        )
        if "sqli_error" in policy.enabled or "xss_reflect" not in policy.enabled:
            failures.append("rules_enabled + rules_disabled 组合不正确")

        # 未知 ID / 包
        for bad in (
            _scope(rules_enabled=["nope"]),
            _scope(rules_disabled=["nope"]),
        ):
            try:
                resolve_policy(bad)
            except RuleConfigError:
                pass
            else:
                failures.append("未知规则/包没有报错")
    finally:
        check_registry.reset_policy()
    return failures


def _toggle_checks(root: Path) -> list[str]:
    failures: list[str] = []
    root.mkdir(parents=True, exist_ok=True)
    temp = root / "manifest.json"
    shutil.copyfile("dalao/rules/manifest.json", temp)

    set_rule_enabled("components", False, temp)
    data = json.loads(temp.read_text(encoding="utf-8"))
    entry = next(item for item in data["rules"] if item["id"] == "components")
    if entry["enabled"] is not False:
        failures.append("disable 没有把 enabled 写成 false")

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = cli_main(["rules", "list", "--manifest", str(temp), "--format", "json"])
    output = buffer.getvalue()
    if code != 0:
        failures.append("rules list 返回非 0")
    try:
        rows = json.loads(output)
    except json.JSONDecodeError:
        rows = []
        failures.append("rules list --format json 不是合法 JSON")
    row = next((item for item in rows if item.get("id") == "components"), {})
    if row.get("enabled") is not False:
        failures.append("rules list 没有反映禁用状态")

    set_rule_enabled("components", True, temp)
    data = json.loads(temp.read_text(encoding="utf-8"))
    entry = next(item for item in data["rules"] if item["id"] == "components")
    if entry["enabled"] is not True:
        failures.append("enable 没有把 enabled 写回 true")
    return failures


async def _runtime_checks(root: Path) -> list[str]:
    failures: list[str] = []
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()

    scope = dict(BASE_SCOPE)
    scope.update(
        {
            "engagement": "verify-rules",
            "authorized_by": "自动化验证脚本",
            "rules_disabled": ["sqli_error"],
        }
    )
    scope_path = root / "scope.json"
    scope_path.write_text(json.dumps(scope, ensure_ascii=False), encoding="utf-8")
    identities_path = root / "identities.json"
    identities_path.write_text(
        json.dumps(
            {
                "identities": [
                    {"name": "anon"},
                    {"name": "userA", "role": "low", "cookies": {"sid": "sess-alice"}},
                    {"name": "userB", "role": "low", "cookies": {"sid": "sess-bob"}},
                    {"name": "admin", "role": "high", "cookies": {"sid": "sess-root"}},
                ]
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    lab = create_lab_app()
    lab.state.sessions.update(
        {"sess-alice": "alice", "sess-bob": "bob", "sess-root": "root"}
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    try:
        report = await run_scan(
            scope_path=str(scope_path),
            target="http://127.0.0.1:8000",
            database=str(root / "board.db"),
            audit_log=str(root / "audit.jsonl"),
            evidence_dir=str(root / "evidence"),
            out_dir=str(root),
            rounds=60,
            owner="verify-rules",
            verbose=False,
            egress_client=client,
            identities_path=str(identities_path),
        )
    finally:
        await client.aclose()

    titles = [v["title"] for v in report["vulnerabilities"]]
    rules = report.get("rules") or {}
    print(f"  运行时: disabled={rules.get('disabled')} 漏洞={len(titles)}")
    if "报错型 SQL 注入: id 参数" in titles:
        failures.append("禁用 sqli_error 后仍报出报错型 SQLi")
    if "sqli_error" not in (rules.get("disabled") or []):
        failures.append("报告 rules.disabled 没有记录 sqli_error")
    return failures


async def main() -> int:
    base = Path(__file__).resolve().parents[1] / ".dalao" / "verify-rules"
    failures = _catalog_checks()
    failures.extend(_policy_checks())
    failures.extend(_toggle_checks(base / "toggle"))
    failures.extend(await _runtime_checks(base / "runtime"))

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print("[PASS] 清单校验、策略收窄、CLI 开关与运行时禁用均生效")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
