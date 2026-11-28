from fastapi.testclient import TestClient

from dalao.scheduler.api import create_app
from dalao.store import BlackboardStore


def make_client(tmp_path):
    store = BlackboardStore(tmp_path / "board.db")
    return TestClient(create_app(store)), store


def test_health(tmp_path):
    client, store = make_client(tmp_path)
    try:
        assert client.get("/api/health").json()["ok"] is True
    finally:
        store.close()


def test_claim_without_evidence_is_downgraded(tmp_path):
    client, store = make_client(tmp_path)
    try:
        response = client.post(
            "/api/facts",
            json={
                "category": "entry",
                "title": "首页存在 XSS",
                "detail": "访问首页时观察到了异常输出，具体表现未进一步确认。",
                "severity": "high",
                "status": "vulnerability",
            },
        )
        assert response.status_code == 200
        body = response.json()
        assert body["status"] == "phenomenon"
        assert body["guardian_layer"] == 3
    finally:
        store.close()


def test_intent_requires_complete_quadruple(tmp_path):
    client, store = make_client(tmp_path)
    try:
        response = client.post(
            "/api/intents", json={"verb": "probe", "target": "GET /admin"}
        )
        assert response.status_code == 422
    finally:
        store.close()


def test_intent_claim_and_complete(tmp_path):
    client, store = make_client(tmp_path)
    try:
        created = client.post(
            "/api/intents",
            json={
                "verb": "probe",
                "target": "GET /admin",
                "evidence_sink": "evidence/probe",
                "success_criteria": "记录状态码",
                "created_by": "reason",
                "dimension": "authz",
            },
        )
        assert created.status_code == 200
        intent_id = created.json()["id"]

        claimed = client.post(
            f"/api/intents/{intent_id}/claim", json={"owner": "w1", "lease_seconds": 60}
        )
        assert claimed.status_code == 200
        assert claimed.json()["owner"] == "w1"

        conflict = client.post(
            f"/api/intents/{intent_id}/claim", json={"owner": "w2", "lease_seconds": 60}
        )
        assert conflict.status_code == 409

        done = client.post(
            f"/api/intents/{intent_id}/complete",
            json={"status": "done", "note": "ok"},
        )
        assert done.status_code == 200
        assert done.json()["status"] == "done"
    finally:
        store.close()


def test_coverage_lists_ten_dimensions(tmp_path):
    client, store = make_client(tmp_path)
    try:
        body = client.get("/api/state/coverage").json()
        assert body["total"] == 10
        assert len(body["dimensions"]) == 10
        assert body["covered"] == 0
    finally:
        store.close()


def test_hint_kind_validated(tmp_path):
    client, store = make_client(tmp_path)
    try:
        bad = client.post("/api/hints", json={"kind": "whatever", "text": "x"})
        assert bad.status_code == 422

        good = client.post("/api/hints", json={"kind": "steer", "text": "试试 /api/users"})
        assert good.status_code == 200
        assert good.json()["consumed"] is False
    finally:
        store.close()
