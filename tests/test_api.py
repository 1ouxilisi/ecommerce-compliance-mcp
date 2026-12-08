import pytest
from fastapi.testclient import TestClient

from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client


def test_check_success(client: TestClient) -> None:
    resp = client.post(CHECK_URL, json={"text": "这款面霜七天根治皱纹，全网最低价，央视推荐"})
    body = resp.json()

    assert resp.status_code == 200
    assert body["code"] == 0
    assert body["msg"] == "success"
    assert body["data"]["risk_level"] == "high"
    assert body["data"]["hit_count"] == 3
    assert body["data"]["suggestion"]


def test_empty_text(client: TestClient) -> None:
    body = client.post(CHECK_URL, json={"text": ""}).json()

    assert body["code"] == 1001
    assert body["data"] is None


def test_whitespace_only(client: TestClient) -> None:
    body = client.post(CHECK_URL, json={"text": "   \n  "}).json()

    assert body["code"] == 1001


def test_text_too_long(client: TestClient) -> None:
    body = client.post(CHECK_URL, json={"text": "a" * 5001}).json()

    assert body["code"] == 1001


def test_missing_text(client: TestClient) -> None:
    body = client.post(CHECK_URL, json={}).json()

    assert body["code"] == 1002


def test_wrong_field_type(client: TestClient) -> None:
    body = client.post(CHECK_URL, json={"text": 123}).json()

    assert body["code"] == 1002


def test_return_suggestion_false(client: TestClient) -> None:
    body = client.post(
        CHECK_URL,
        json={"text": "全网最低价", "options": {"return_suggestion": False}},
    ).json()

    assert body["code"] == 0
    assert body["data"]["suggestion"] == ""


def test_healthz(client: TestClient) -> None:
    body = client.get("/healthz").json()

    assert body["status"] == "ok"
    assert body["rule_version"] == "v0.1.1"
    assert body["groups"] == 5


def test_rate_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    with TestClient(app) as limited:
        assert limited.post(CHECK_URL, json={"text": "测试"}).status_code == 200
        assert limited.post(CHECK_URL, json={"text": "测试"}).status_code == 200
        resp = limited.post(CHECK_URL, json={"text": "测试"})
        assert resp.status_code == 429
        assert resp.json()["code"] == 1003
        assert "Retry-After" in resp.headers


def test_api_key_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEY", "secret-key")
    with TestClient(app) as guarded:
        assert guarded.post(CHECK_URL, json={"text": "测试"}).status_code == 401
        ok = guarded.post(CHECK_URL, json={"text": "测试"}, headers={"X-API-Key": "secret-key"})
        assert ok.status_code == 200
