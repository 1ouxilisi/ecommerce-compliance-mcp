import pytest
from fastapi.testclient import TestClient

from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
BATCH_URL = "/api/v1/ecommerce/compliance/check/batch"
RULES_URL = "/api/v1/ecommerce/rules"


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
    assert body["data"]["hit_count"] == 2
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
    assert body["service_version"] == "0.13.0"
    assert body["rule_version"] == "v1.7"
    assert body["groups"] == 24
    assert body["keywords"] == 385
    assert body["patterns"] == 34


def test_metrics_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEY", "test-key")
    with TestClient(app) as secured:
        assert secured.get("/metrics").status_code == 401

        resp = secured.get("/metrics", headers={"X-API-Key": "test-key"})
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/plain")
        assert "ecommerce_compliance_info" in resp.text
        assert "ecommerce_compliance_rules" in resp.text


def test_batch_success(client: TestClient) -> None:
    body = client.post(
        BATCH_URL,
        json={"texts": ["这款面霜七天根治皱纹", "这款杯子容量 500 毫升"]},
    ).json()

    assert body["code"] == 0
    data = body["data"]
    assert data["total"] == 2
    assert data["compliant_count"] == 1
    assert data["non_compliant_count"] == 1
    assert data["risk_level"] == "high"
    assert data["total_hits"] == 1
    assert [item["index"] for item in data["results"]] == [0, 1]
    assert data["results"][0]["hit_rules"][0]["keyword"] == "根治"


def test_batch_empty(client: TestClient) -> None:
    body = client.post(BATCH_URL, json={"texts": []}).json()

    assert body["code"] == 1001


def test_batch_empty_item(client: TestClient) -> None:
    body = client.post(BATCH_URL, json={"texts": ["正常文本", "   "]}).json()

    assert body["code"] == 1001
    assert "texts[1]" in body["msg"]


def test_batch_too_many(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAX_BATCH_SIZE", "2")
    with TestClient(app) as limited:
        body = limited.post(BATCH_URL, json={"texts": ["a", "b", "c"]}).json()

    assert body["code"] == 1001
    assert "2 items" in body["msg"]


def test_batch_item_too_long(client: TestClient) -> None:
    body = client.post(BATCH_URL, json={"texts": ["a" * 5001]}).json()

    assert body["code"] == 1001
    assert "texts[0]" in body["msg"]


def test_batch_suggestion_disabled(client: TestClient) -> None:
    body = client.post(
        BATCH_URL,
        json={"texts": ["全网最低价"], "options": {"return_suggestion": False}},
    ).json()

    assert body["code"] == 0
    assert body["data"]["results"][0]["suggestion"] == ""


def test_rules_endpoint(client: TestClient) -> None:
    body = client.get(RULES_URL).json()

    assert body["code"] == 0
    data = body["data"]
    assert data["rule_version"] == "v1.7"
    assert data["group_count"] == 24
    assert data["keyword_count"] == 385
    assert data["pattern_count"] == 34
    assert len(data["groups"]) == 24
    assert all(
        group["keyword_count"] > 0 or group["pattern_count"] > 0
        for group in data["groups"]
    )


def test_industry_option(client: TestClient) -> None:
    text = "天然翡翠A货吊坠，配鉴定证书，支持复检"

    general = client.post(CHECK_URL, json={"text": text}).json()
    jadeite = client.post(
        CHECK_URL, json={"text": text, "options": {"industry": "jadeite"}}
    ).json()

    assert general["data"]["risk_level"] == "none"
    assert jadeite["data"]["risk_level"] == "low"


def test_invalid_industry(client: TestClient) -> None:
    body = client.post(
        CHECK_URL, json={"text": "测试", "options": {"industry": "unknown"}}
    ).json()

    assert body["code"] == 1002


def test_platform_option(client: TestClient) -> None:
    text = "支付宝直转，私下转账"

    taobao = client.post(
        CHECK_URL, json={"text": text, "options": {"platform": "taobao"}}
    ).json()

    assert taobao["data"]["risk_level"] == "high"
    assert any(
        hit["type"] == "offsite_taobao" for hit in taobao["data"]["hit_rules"]
    )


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
