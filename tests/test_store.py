import time

from dalao.models import (
    Action,
    Evidence,
    Fact,
    FactCategory,
    FactStatus,
    Intent,
    IntentStatus,
    Severity,
)
from dalao.store import BlackboardStore


def make_fact() -> Fact:
    return Fact(
        category=FactCategory.ENTRY,
        title="反射型 XSS",
        detail=(
            "向 /search 的 q 参数发送标记串，响应体原样回显且未做实体编码，"
            "浏览器确认脚本被执行。"
        ),
        severity=Severity.MEDIUM,
        status=FactStatus.VULNERABILITY,
        evidence=[
            Evidence(
                action="发送 q=<script>alert(1)</script>",
                target="http://127.0.0.1:8000/search",
                observed="响应 200，body 含未编码的 script 标签",
            )
        ],
    )


def make_intent(target: str = "GET /admin") -> Intent:
    return Intent(
        action=Action(
            verb="probe",
            target=target,
            evidence_sink="evidence/probe",
            success_criteria="记录状态码",
        ),
        dimension="authz",
    )


def test_fact_dedupe_returns_same_row(tmp_path):
    store = BlackboardStore(tmp_path / "board.db")
    try:
        first = store.add_fact(make_fact())
        second = store.add_fact(make_fact())
        assert first.id == second.id
        assert len(store.list_facts()) == 1
    finally:
        store.close()


def test_phenomenon_can_be_upgraded_in_place(tmp_path):
    store = BlackboardStore(tmp_path / "board.db")
    try:
        phenomenon = make_fact()
        phenomenon.status = FactStatus.PHENOMENON
        saved = store.add_fact(phenomenon)

        upgraded = make_fact()
        upgraded.status = FactStatus.VULNERABILITY
        saved2 = store.add_fact(upgraded)

        assert saved2.id == saved.id
        assert saved2.status is FactStatus.VULNERABILITY
        assert len(store.list_facts()) == 1
    finally:
        store.close()


def test_intent_claim_excludes_others(tmp_path):
    store = BlackboardStore(tmp_path / "board.db")
    try:
        intent = store.add_intent(make_intent())
        assert store.claim_intent(intent.id, "w1", 60) is not None
        assert store.claim_intent(intent.id, "w2", 60) is None
        assert store.heartbeat_intent(intent.id, "w2", 60) is False
        assert store.heartbeat_intent(intent.id, "w1", 60) is True
    finally:
        store.close()


def test_expired_lease_can_be_taken_over(tmp_path):
    store = BlackboardStore(tmp_path / "board.db")
    try:
        intent = store.add_intent(make_intent())
        store.claim_intent(intent.id, "w1", 0)
        time.sleep(0.01)
        released = store.release_expired()
        assert intent.id in released
        assert store.claim_intent(intent.id, "w2", 60) is not None
    finally:
        store.close()


def test_intent_dedupe_by_action_key(tmp_path):
    store = BlackboardStore(tmp_path / "board.db")
    try:
        first = store.add_intent(make_intent("GET /admin"))
        second = store.add_intent(make_intent("GET /admin"))
        assert first.id == second.id
    finally:
        store.close()


def test_finish_intent_marks_done(tmp_path):
    store = BlackboardStore(tmp_path / "board.db")
    try:
        intent = store.add_intent(make_intent())
        store.claim_intent(intent.id, "w1", 60)
        done = store.finish_intent(intent.id, IntentStatus.DONE, "ok", ["f_1"])
        assert done is not None
        assert done.status is IntentStatus.DONE
        assert done.result_facts == ["f_1"]
    finally:
        store.close()
