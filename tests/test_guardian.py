from dalao import guardian
from dalao.models import Evidence, Fact, FactCategory, FactStatus, Severity


def make_fact(**overrides) -> Fact:
    base = dict(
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
    base.update(overrides)
    return Fact(**base)


def test_valid_vulnerability_passes_all_eight_layers():
    fact = guardian.apply(make_fact())
    assert fact.status is FactStatus.VULNERABILITY
    assert fact.guardian_layer == 8


def test_junk_keyword_downgrades():
    fact = guardian.apply(make_fact(title="加固评分偏低，建议升级依赖版本"))
    assert fact.status is FactStatus.PHENOMENON
    assert fact.guardian_layer == 1


def test_requires_host_downgrades():
    fact = guardian.apply(make_fact(requires_host=True))
    assert fact.status is FactStatus.PHENOMENON
    assert fact.guardian_layer == 2


def test_missing_verification_predicate_downgrades():
    fact = guardian.apply(make_fact(evidence=[], verification=[]))
    assert fact.status is FactStatus.PHENOMENON
    assert fact.guardian_layer == 3


def test_speculation_is_rejected():
    fact = make_fact()
    fact.detail += " 该参数疑似还能造成 SQL 注入。"
    fact = guardian.apply(fact)
    assert fact.status is FactStatus.REJECTED
    assert fact.guardian_layer == 4


def test_conditional_overclaim_downgrades():
    fact = make_fact()
    fact.detail += " 任意用户都能通过该参数写入任意文件。"
    fact = guardian.apply(fact)
    assert fact.status is FactStatus.PHENOMENON
    assert fact.guardian_layer == 5


def test_short_description_rejected():
    fact = guardian.apply(make_fact(detail="发送 q=x，返回 200"))
    assert fact.status is FactStatus.REJECTED
    assert fact.guardian_layer == 6


def test_missing_evidence_target_downgrades():
    fact = guardian.apply(
        make_fact(
            evidence=[
                Evidence(action="发送 payload", target="", observed="响应 200 异常")
            ]
        )
    )
    assert fact.status is FactStatus.PHENOMENON
    assert fact.guardian_layer == 7


def test_phenomenon_submission_is_not_gated():
    fact = guardian.apply(make_fact(status=FactStatus.PHENOMENON, evidence=[]))
    assert fact.status is FactStatus.PHENOMENON
    assert fact.guardian_layer == 0
