"""验证 E1：整行粘贴写身份 + 会话过期检测。

三块，全部离线（靶场走 ASGI，不监听端口）：

    1. 解析：Cookie / Authorization / 裸 JWT / 裸 cookie 串
    2. 写入：identity add 不覆盖别的身份，list 不回显凭证
    3. 过期：401 身份被标记失效，越权检查明确写「未成立」，报告有提示

跑法：python scripts/verify_identity.py
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from dalao.cli import main as cli_main  # noqa: E402
from dalao.egress import Egress, Scope  # noqa: E402
from dalao.identity import (  # noqa: E402
    IdentityBook,
    parse_credential_line,
)
from dalao.lab import create_lab_app  # noqa: E402
from dalao.report import build_report, render_markdown  # noqa: E402
from dalao.store import BlackboardStore  # noqa: E402
from dalao.worker.tools import ToolContext, check_authz  # noqa: E402

BASE_SCOPE = {
    "allow_hosts": ["127.0.0.1"],
    "allow_ports": [8000],
    "allow_schemes": ["http"],
    "allow_private_ranges": True,
    "max_requests": 80,
    "rate_per_host_rps": 200.0,
    "methods": ["GET", "HEAD", "POST", "OPTIONS"],
    "deny_path_regex": [],
}


def _root() -> Path:
    root = Path(__file__).resolve().parents[1] / ".dalao" / "verify-identity"
    root.mkdir(parents=True, exist_ok=True)
    for stale in ("board.db", "board.db-wal", "board.db-shm", "audit.jsonl", "ids.json"):
        leftover = root / stale
        if leftover.exists():
            leftover.unlink()
    return root


def _parse_checks() -> list[str]:
    failures: list[str] = []

    cookie = parse_credential_line("Cookie: sid=abc; theme=dark")
    if cookie.kind != "cookie" or cookie.cookies != {"sid": "abc", "theme": "dark"}:
        failures.append("Cookie 行解析错误")

    set_cookie = parse_credential_line("Set-Cookie: sid=abc; Path=/; HttpOnly")
    if set_cookie.cookies != {"sid": "abc"}:
        failures.append("Set-Cookie 行没有剔除属性")

    auth = parse_credential_line("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig")
    if auth.kind != "header" or not auth.headers["Authorization"].startswith("Bearer "):
        failures.append("Authorization 行解析错误")

    bare = parse_credential_line("sid=abc; theme=dark")
    if bare.cookies.get("sid") != "abc":
        failures.append("裸 cookie 串解析错误")

    jwt = parse_credential_line("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig")
    if jwt.headers.get("Authorization") != (
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
    ):
        failures.append("裸 JWT 没自动补 Bearer")

    try:
        parse_credential_line("这不是凭证")
    except Exception:  # noqa: BLE001
        pass
    else:
        failures.append("无法识别的输入没有报错")

    return failures


def _cli_checks(root: Path) -> list[str]:
    failures: list[str] = []
    ids = root / "ids.json"

    code = cli_main(
        [
            "identity", "add", "--name", "userA", "--role", "low",
            "--value", "Cookie: sid=abc; theme=dark",
            "--file", str(ids),
        ]
    )
    if code != 0:
        failures.append("identity add (Cookie) 返回非 0")

    code = cli_main(
        [
            "identity", "add", "--name", "admin", "--role", "high",
            "--value", "Authorization: Bearer SECRET-TOKEN",
            "--file", str(ids),
        ]
    )
    if code != 0:
        failures.append("identity add (Authorization) 返回非 0")

    book = IdentityBook.load(ids)
    if book.require("userA").cookies.get("sid") != "abc":
        failures.append("写文件后 userA 的 cookie 丢失")
    if "userA" not in book.names() or "admin" not in book.names():
        failures.append("第二次 add 覆盖了第一条身份")
    if book.require("admin").headers.get("Authorization") != "Bearer SECRET-TOKEN":
        failures.append("Authorization 没有写进 headers")

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        code = cli_main(["identity", "list", "--file", str(ids)])
    output = buffer.getvalue()
    if code != 0:
        failures.append("identity list 返回非 0")
    if "userA" not in output or "admin" not in output:
        failures.append("identity list 没有列出身份名")
    if "SECRET-TOKEN" in output or "abc" in output:
        failures.append("identity list 回显了凭证值")

    code = cli_main(["identity", "remove", "--name", "userA", "--file", str(ids)])
    if code != 0:
        failures.append("identity remove 返回非 0")
    if "userA" in IdentityBook.load(ids).names():
        failures.append("identity remove 没有删掉身份")

    return failures


async def _expiry_checks(root: Path) -> tuple[list[str], dict]:
    failures: list[str] = []
    ids = root / "ids-expired.json"
    ids.write_text(
        json.dumps(
            {
                "identities": [
                    {"name": "anon"},
                    {
                        "name": "userA",
                        "role": "low",
                        "cookies": {"sid": "sess-dead"},
                    },
                    {
                        "name": "userB",
                        "role": "low",
                        "cookies": {"sid": "sess-bob"},
                    },
                ]
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    book = IdentityBook.load(ids)

    scope_data = dict(BASE_SCOPE)
    scope_data.update({"engagement": "verify-identity", "authorized_by": "自动化验证脚本"})
    (root / "scope.json").write_text(
        json.dumps(scope_data, ensure_ascii=False), encoding="utf-8"
    )
    scope = Scope.load(root / "scope.json")

    lab_app = create_lab_app()
    lab_app.state.sessions.update({"sess-bob": "bob", "sess-alice": "alice"})
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=lab_app),
        base_url="http://127.0.0.1:8000",
        timeout=10.0,
    )
    audit = root / "audit.jsonl"
    egress = Egress(scope, audit, client=client, identities=book)
    ctx = ToolContext(
        egress=egress,
        base_url="http://127.0.0.1:8000",
        evidence_dir=root / "evidence",
        worker_id="verify-identity",
    )

    try:
        facts = await check_authz(ctx, "/inbox?id=1")
        titles = [fact.title for fact in facts]
        expired_facts = [fact for fact in facts if "已失效" in fact.title]
        print("  越权检查产出:")
        for title in titles:
            print(f"    - {title}")

        if not expired_facts:
            failures.append("过期身份没有产出「身份已失效」事实")
        elif "userA" not in expired_facts[0].detail:
            failures.append("失效事实里没有点名 userA")
        if any(title.startswith("鉴权对比无差异") for title in titles):
            failures.append("过期时仍然落了「鉴权对比无差异」负样本")
        if not egress.health.is_expired("userA"):
            failures.append("userA 的 401 没有被标成失效")
        if egress.health.is_expired("userB"):
            failures.append("有效身份 userB 被误标失效")

        audit_text = audit.read_text(encoding="utf-8") if audit.exists() else ""
        if "sess-dead" in audit_text:
            failures.append("审计里出现了 cookie 原文")
        if "userA" not in audit_text:
            failures.append("审计里没有身份名")

        store = BlackboardStore(root / "board.db")
        try:
            report = build_report(store, scope=scope, egress=egress)
        finally:
            store.close()

        health = report["identities"]["health"]
        if [item["name"] for item in health["expired"]] != ["userA"]:
            failures.append("报告 identities.health 没有列出失效身份")
        markdown = render_markdown(report)
        if "身份失效" not in markdown or "userA" not in markdown:
            failures.append("Markdown 报告没有失效提示")
        return failures, report
    finally:
        await egress.aclose()
        await client.aclose()


async def main() -> int:
    root = _root()
    failures: list[str] = []
    failures.extend(_parse_checks())
    failures.extend(_cli_checks(root))
    expiry_failures, _report = await _expiry_checks(root)
    failures.extend(expiry_failures)

    print()
    if failures:
        print("[FAIL] " + "; ".join(failures))
        return 1
    print(
        "[PASS] 整行粘贴可直接写身份；401 身份被标记失效，越权检查与报告都会明说"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
