"""离线自检。

不联网、不起服务，只验证几条不能破的内核不变量：

    1. Guardian 八层按顺序命中，降级不删除
    2. EgressGuard 在 URL 层面就拒绝越界目标
    3. 黑板幂等写入、租约抢占、续租归属
    4. Action 四元组缺字段即拒绝

跑法：python -m dalao selftest
"""

from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Callable

from . import guardian
from .egress import Scope
from .external import build_nmap_argv, parse_nmap_xml
from .identity import Identity, IdentityBook
from .models import (
    Action,
    Evidence,
    Fact,
    FactCategory,
    FactStatus,
    Intent,
    IntentStatus,
    Severity,
)
from .store import BlackboardStore


def _good_fact() -> Fact:
    return Fact(
        category=FactCategory.ENTRY,
        title="搜索参数存在反射型 XSS",
        detail=(
            "向 /search 的 q 参数发送标记串 <dalao-xss-1>，响应体中原样回显且未做 "
            "HTML 实体编码；随后在浏览器中执行 document.cookie 被弹出。"
        ),
        severity=Severity.MEDIUM,
        status=FactStatus.VULNERABILITY,
        evidence=[
            Evidence(
                action="发送 q=<dalao-xss-1> 到 /search",
                target="http://127.0.0.1:8000/search?q=...",
                observed="响应 200，body 原样包含 <dalao-xss-1>",
            )
        ],
    )


def _check_guardian_accept() -> None:
    fact = guardian.apply(_good_fact())
    assert fact.status is FactStatus.VULNERABILITY, fact.guardian_reason
    assert fact.guardian_layer == 8


def _check_guardian_junk() -> None:
    fact = _good_fact()
    fact.title = "加固评分偏低，建议升级依赖版本"
    fact = guardian.apply(fact)
    assert fact.status is FactStatus.PHENOMENON
    assert fact.guardian_layer == 1


def _check_guardian_requires_host() -> None:
    fact = _good_fact()
    fact.requires_host = True
    fact = guardian.apply(fact)
    assert fact.status is FactStatus.PHENOMENON
    assert fact.guardian_layer == 2


def _check_guardian_no_predicate() -> None:
    fact = _good_fact()
    fact.evidence = []
    fact.verification = []
    fact = guardian.apply(fact)
    assert fact.status is FactStatus.PHENOMENON
    assert fact.guardian_layer == 3


def _check_guardian_speculation() -> None:
    fact = _good_fact()
    fact.detail = fact.detail + " 该参数疑似还可以造成 SQL 注入。"
    fact = guardian.apply(fact)
    assert fact.status is FactStatus.REJECTED
    assert fact.guardian_layer == 4


def _check_guardian_short() -> None:
    fact = _good_fact()
    fact.detail = "发送 q=x，返回 200"
    fact = guardian.apply(fact)
    assert fact.status is FactStatus.REJECTED
    assert fact.guardian_layer == 6


def _check_scope_allow() -> None:
    scope = Scope(
        allow_hosts=["127.0.0.1"],
        allow_ports=[8000],
        allow_schemes=["http"],
        allow_private_ranges=True,
    )
    ok, reason = scope.check("GET", "http://127.0.0.1:8000/search?q=1")
    assert ok, reason


def _check_scope_deny_host() -> None:
    scope = Scope(
        allow_hosts=["127.0.0.1"],
        allow_ports=[8000],
        allow_schemes=["http"],
        allow_private_ranges=True,
    )
    ok, reason = scope.check("GET", "http://example.com/")
    assert not ok and "HOST" in reason


def _check_scope_deny_port() -> None:
    scope = Scope(
        allow_hosts=["127.0.0.1"],
        allow_ports=[8000],
        allow_schemes=["http"],
        allow_private_ranges=True,
    )
    ok, reason = scope.check("GET", "http://127.0.0.1:9999/")
    assert not ok and "PORT" in reason


def _check_scope_deny_method() -> None:
    scope = Scope(
        allow_hosts=["127.0.0.1"],
        allow_ports=[8000],
        allow_schemes=["http"],
        allow_private_ranges=True,
        methods=["GET", "HEAD"],
    )
    ok, reason = scope.check("DELETE", "http://127.0.0.1:8000/x")
    assert not ok and "METHOD" in reason


def _check_scope_deny_metadata() -> None:
    scope = Scope(
        allow_hosts=["169.254.169.254"],
        allow_private_ranges=True,
        allow_schemes=["http"],
    )
    ok, reason = scope.check("GET", "http://169.254.169.254/latest/meta-data/")
    assert not ok and "元数据" in reason


def _check_scope_scan_port_allowed() -> None:
    scope = Scope(
        allow_hosts=["127.0.0.1"],
        allow_schemes=["http"],
        allow_private_ranges=True,
        scan_ports=[8000],
    )
    ok, reason = scope.check_host_port("127.0.0.1", 8000)
    assert ok, reason


def _check_scope_scan_port_denied() -> None:
    scope = Scope(
        allow_hosts=["127.0.0.1"],
        allow_schemes=["http"],
        allow_private_ranges=True,
        scan_ports=[8000],
    )
    ok, reason = scope.check_host_port("127.0.0.1", 22)
    assert not ok and "scan_ports" in reason


def _check_scope_scan_disabled_by_default() -> None:
    scope = Scope(
        allow_hosts=["127.0.0.1"],
        allow_schemes=["http"],
        allow_private_ranges=True,
    )
    ok, reason = scope.check_host_port("127.0.0.1", 8000)
    assert not ok and "scan_ports" in reason


def _check_nmap_argv() -> None:
    argv = build_nmap_argv("127.0.0.1", [8000, 8777])
    assert argv[0] == "nmap"
    assert argv[-1] == "127.0.0.1"
    assert "8000,8777" in argv
    assert "-oX" in argv and "-" in argv
    # argv 里不允许出现任何会被 shell 解释的字符
    for part in argv:
        assert not any(ch in part for ch in (";", "|", "&", "`", "$("))


def _check_nmap_xml() -> None:
    sample = (
        "<nmaprun><host><ports>"
        '<port protocol="tcp" portid="8000"><state state="open"/>'
        '<service name="http" product="uvicorn" version="0.49"/></port>'
        '<port protocol="tcp" portid="22"><state state="closed"/>'
        '<service name="ssh"/></port>'
        "</ports></host></nmaprun>"
    )
    rows = parse_nmap_xml(sample)
    assert len(rows) == 1
    assert rows[0]["port"] == 8000
    assert rows[0]["product"] == "uvicorn"
    assert parse_nmap_xml("not xml") == []


def _check_identity_no_secret_in_repr() -> None:
    identity = Identity(name="userA", role="low", cookies={"sid": "abc123"})
    assert identity.request_headers()["Cookie"] == "sid=abc123"
    # repr 里绝不能出现凭证，它会被写进日志和报告
    assert "abc123" not in repr(identity)


def _check_identity_env_indirection() -> None:
    import json as _json
    import os

    os.environ["DALAO_SELFTEST_SID"] = "from-env"
    try:
        root = _scratch("identity")
        path = root / "identities.json"
        path.write_text(
            _json.dumps(
                {
                    "identities": [
                        {"name": "anon"},
                        {"name": "u1", "cookies": {"sid": "env:DALAO_SELFTEST_SID"}},
                    ]
                }
            ),
            encoding="utf-8",
        )
        book = IdentityBook.load(path)
        assert book.require("u1").cookies["sid"] == "from-env"
        assert len(book.real()) == 1
        assert book.get("") is not None  # 匿名恒存在
    finally:
        os.environ.pop("DALAO_SELFTEST_SID", None)


def _check_egress_identity_audit() -> None:
    """身份名要进审计，凭证一个字都不能进。"""
    import asyncio

    from .egress import Egress

    root = _scratch("egress-identity")
    audit = root / "audit.jsonl"
    scope = Scope(
        allow_hosts=["127.0.0.1"],
        allow_ports=[8777],
        allow_schemes=["http"],
        allow_private_ranges=True,
        max_requests=10,
    )
    book = IdentityBook(
        [Identity(name="userA", role="low", cookies={"sid": "SECRET123"})]
    )
    egress = Egress(scope, audit, identities=book)

    async def run() -> None:
        try:
            # 没有服务也无所谓：连接失败同样会写审计
            await egress.request(
                "GET", "http://127.0.0.1:8777/health", identity="userA"
            )
        finally:
            await egress.aclose()

    asyncio.run(run())
    text = audit.read_text(encoding="utf-8")
    assert "userA" in text
    assert "SECRET123" not in text


def _check_identity_parse_line() -> None:
    """E1：整行粘贴必须能直接变成结构化凭证。"""
    from .identity import parse_credential_line

    cookie = parse_credential_line("Cookie: sid=abc; theme=dark")
    assert cookie.kind == "cookie"
    assert cookie.cookies == {"sid": "abc", "theme": "dark"}

    auth = parse_credential_line("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.")
    assert auth.kind == "header"
    assert auth.headers["Authorization"].startswith("Bearer ")

    raw = parse_credential_line("sid=abc; theme=dark")
    assert raw.cookies == {"sid": "abc", "theme": "dark"}

    jwt = parse_credential_line("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig")
    assert jwt.headers["Authorization"] == (
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"
    )

    try:
        parse_credential_line("这不是凭证")
    except Exception:  # noqa: BLE001 - 解析失败必须显式报错，不能猜
        pass
    else:
        raise AssertionError("无法识别的输入应当报错")


def _check_identity_expiry() -> None:
    """E1：401 与跳登录页都判失效；403 不误判。"""
    from .identity import IdentityHealth

    health = IdentityHealth()
    assert health.observe("userA", status=200) is None
    assert health.state_of("userA") == "alive"
    assert health.observe("userA", status=401) == "userA"
    assert health.is_expired("userA")

    other = IdentityHealth()
    assert (
        other.observe(
            "admin", status=302, location="https://x.test/login?next=/admin"
        )
        == "admin"
    )
    assert other.is_expired("admin")

    forbidden = IdentityHealth()
    forbidden.observe("userB", status=403)
    assert not forbidden.is_expired("userB")

    assert IdentityHealth().observe("anon", status=401) is None


def _check_meta_no_credentials() -> None:
    """E2：meta 只留指纹头与 JSON 键，Set-Cookie 只留名字。"""
    from .egress import EgressResult
    from .meta import meta_from_result, sanitize_meta

    result = EgressResult(
        ok=True,
        status=200,
        url="http://127.0.0.1:8000/api/users",
        headers={
            "content-type": "application/json; charset=utf-8",
            "Server": "uvicorn",
            "Authorization": "Bearer SECRET_TOKEN",
            "Set-Cookie": "sid=SECRET_COOKIE; Path=/",
        },
        text='{"data":[{"id":1,"email":"a@example.test"}],"token":"SECRET_TOKEN"}',
        set_cookies=["sid=SECRET_COOKIE; Path=/; HttpOnly"],
    )
    meta = meta_from_result(result)
    dumped = str(meta)
    assert meta["status"] == 200
    assert meta["content_type"] == "application/json"
    assert "json_keys" in meta and "data" in meta["json_keys"]
    assert "SECRET" not in dumped
    assert "Authorization" not in dumped

    nasty = sanitize_meta(
        {
            "status": 200,
            "evil": "x",
            "headers": {"Authorization": "Bearer SECRET", "Server": "nginx"},
            "json_keys": ["id", "token"],
        }
    )
    assert "evil" not in nasty
    assert nasty["headers"] == {"Server": "nginx"}
    assert nasty["json_keys"] == ["id", "token"]


def _check_authz_identity_consistency() -> None:
    """同一 cookie 配两个身份要能识别；不同用户看到同一份数据不算重复。"""
    from .authz import IdentityConsistency

    same = IdentityConsistency()
    same.observe_probe("userA", '{"id":1,"user":"alice"}')
    same.observe_probe("userB", '{"id":1,"user":"alice"}')
    same.observe_probe("userC", '{"id":3,"user":"root"}')
    assert ("userA", "userB") in same.duplicate_pairs()
    assert ("userA", "userC") not in same.duplicate_pairs()

    # 越权场景下两个不同用户的响应也会「同结构」，不能据此判重复
    shape = IdentityConsistency()
    shape.observe_probe("userA", '{"id":1,"msg":"alice"}')
    shape.observe_probe("userB", '{"id":2,"msg":"bob"}')
    assert shape.duplicate_pairs() == []


def _check_authz_object_ids() -> None:
    from .authz import object_ids, shared_object_ids

    ids = object_ids(
        '{"id":1,"owner":7,"data":{"record_id":"abc"},"name":"x"}'
    )
    assert ids[:3] == ["1", "7", "abc"], ids
    assert shared_object_ids('{"id":1,"owner":7}', '{"owner":7,"id":2}') == ["7"]
    assert object_ids("not-json") == []


def _scratch(name: str) -> Path:
    """自检产物落在工作区里：不依赖系统临时目录（受限环境可能不可写）。"""
    root = Path.cwd() / ".dalao" / "selftest" / name
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True, exist_ok=True)
    return root


def _check_store_roundtrip() -> None:
    store = BlackboardStore(_scratch("roundtrip") / "board.db")
    try:
        first = store.add_fact(guardian.apply(_good_fact()))
        assert first.status is FactStatus.VULNERABILITY

        # 同一 dedupe_key 再次提交：应返回同一条，不产生重复漏洞
        second = store.add_fact(guardian.apply(_good_fact()))
        assert second.id == first.id
        assert len(store.list_facts()) == 1
    finally:
        store.close()


def _check_store_lease() -> None:
    store = BlackboardStore(_scratch("lease") / "board.db")
    try:
        intent = Intent(
            action=Action(
                verb="probe",
                target="GET /admin",
                evidence_sink="evidence/probe",
                success_criteria="记录 /admin 的状态码",
            ),
            dimension="authz",
        )
        created = store.add_intent(intent)

        claimed = store.claim_intent(created.id, "worker-1", 60)
        assert claimed is not None and claimed.owner == "worker-1"

        # 别人抢不走未过期的租约
        assert store.claim_intent(created.id, "worker-2", 60) is None
        # 非持有者续租失败
        assert store.heartbeat_intent(created.id, "worker-2", 60) is False
        # 持有者续租成功
        assert store.heartbeat_intent(created.id, "worker-1", 60) is True
    finally:
        store.close()


def _check_store_expiry() -> None:
    store = BlackboardStore(_scratch("expiry") / "board.db")
    try:
        intent = Intent(
            action=Action(
                verb="probe",
                target="GET /debug",
                evidence_sink="evidence/probe",
                success_criteria="记录 /debug 的状态码",
            ),
            dimension="service",
        )
        created = store.add_intent(intent)
        store.claim_intent(created.id, "worker-1", 0)
        time.sleep(0.01)
        released = store.release_expired()
        assert created.id in released
        assert store.claim_intent(created.id, "worker-2", 60) is not None
    finally:
        store.close()


def _check_action_schema() -> None:
    assert Action(verb="inject", target="", evidence_sink="x", success_criteria="y").missing_fields() == ["target"]
    assert Action(verb="nope", target="x", evidence_sink="y", success_criteria="z").missing_fields() == ["verb"]
    assert Action(verb="probe", target="x", evidence_sink="y", success_criteria="z").missing_fields() == []


def run_selftest() -> int:
    cases: list[tuple[str, Callable[[], None]]] = [
        ("guardian: 合法漏洞通过八层", _check_guardian_accept),
        ("guardian: 垃圾关键词降级", _check_guardian_junk),
        ("guardian: requires_host 降级", _check_guardian_requires_host),
        ("guardian: 缺验证谓词降级", _check_guardian_no_predicate),
        ("guardian: 投机措辞拒绝", _check_guardian_speculation),
        ("guardian: 描述过短拒绝", _check_guardian_short),
        ("scope: 授权目标放行", _check_scope_allow),
        ("scope: 越界 host 拒绝", _check_scope_deny_host),
        ("scope: 越界端口拒绝", _check_scope_deny_port),
        ("scope: 越界方法拒绝", _check_scope_deny_method),
        ("scope: 云元数据地址拒绝", _check_scope_deny_metadata),
        ("scope: 端口扫描白名单放行", _check_scope_scan_port_allowed),
        ("scope: 端口扫描白名单拒绝", _check_scope_scan_port_denied),
        ("scope: 未配置 scan_ports 时扫描能力关闭", _check_scope_scan_disabled_by_default),
        ("external: nmap argv 无 shell 元字符", _check_nmap_argv),
        ("external: nmap XML 只取 open 端口", _check_nmap_xml),
        ("identity: 凭证不进 repr", _check_identity_no_secret_in_repr),
        ("identity: env 间接引用可用", _check_identity_env_indirection),
        ("identity: 审计只记身份名不记凭证", _check_egress_identity_audit),
        ("identity: 整行 Cookie/Authorization 解析", _check_identity_parse_line),
        ("identity: 401 与跳登录页判失效", _check_identity_expiry),
        ("meta: 只留指纹头与 JSON 键，凭证不落板", _check_meta_no_credentials),
        ("authz: 同一会话的身份重复识别", _check_authz_identity_consistency),
        ("authz: 对象 ID 提取与共享判定", _check_authz_object_ids),
        ("store: 幂等写入不产生重复漏洞", _check_store_roundtrip),
        ("store: 租约认领与续租归属", _check_store_lease),
        ("store: 租约过期可被抢占", _check_store_expiry),
        ("action: 四元组缺字段即拒绝", _check_action_schema),
    ]

    failures = 0
    for name, case in cases:
        try:
            case()
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"[FAIL] {name}")
            print(f"       {type(exc).__name__}: {exc}")
        else:
            print(f"[PASS] {name}")

    print()
    print(f"{len(cases) - failures}/{len(cases)} 通过")
    return 0 if failures == 0 else 1
