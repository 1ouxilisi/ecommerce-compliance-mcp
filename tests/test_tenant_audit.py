"""多租户密钥、分租户限流与审计留痕测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.auth import ApiKeyStore
from app.main import app
from app.ratelimit import RateLimiterPool

CHECK_URL = "/api/v1/ecommerce/compliance/check"
BATCH_URL = "/api/v1/ecommerce/compliance/check/batch"
SUMMARY_URL = "/api/v1/audit/summary"


@pytest.fixture(autouse=True)
def _clean_upgrade_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "AUDIT_LOG_PATH",
        "AUDIT_SIGNING_PRIVATE_KEY_PATH",
        "AUDIT_SIGNING_PRIVATE_KEY",
        "AUDIT_SIGNING_KEY_ID",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH",
        "AUDIT_SIGNING_REVOKED_KEY_IDS",
        "AUDIT_SIGNING_REVOCATION_LIST_PATH",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH",
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)


def _write_keys(monkeypatch: pytest.MonkeyPatch, entries: list[dict]) -> None:
    monkeypatch.setenv("API_KEYS", json.dumps(entries))


def test_api_keys_multi_tenant_rate_limit_and_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "10")
    _write_keys(
        monkeypatch,
        [
            {"key": "key-acme", "tenant": "acme", "rate_limit": 2},
            {"key": "key-beta", "tenant": "beta", "rate_limit": 3},
            {"key": "key-ops", "tenant": "ops", "role": "admin", "rate_limit": 10},
        ],
    )

    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "测试"}).status_code == 401
        assert (
            client.post(CHECK_URL, json={"text": "测试"}, headers={"X-API-Key": "wrong"}).status_code
            == 401
        )

        acme_headers = {"X-API-Key": "key-acme"}
        assert client.post(CHECK_URL, json={"text": "全网最低价"}, headers=acme_headers).status_code == 200
        assert client.post(CHECK_URL, json={"text": "这款杯子 500 毫升"}, headers=acme_headers).status_code == 200
        limited = client.post(CHECK_URL, json={"text": "第三条"}, headers=acme_headers)
        assert limited.status_code == 429
        assert limited.json()["code"] == 1003

        beta_headers = {"X-API-Key": "key-beta"}
        for _ in range(3):
            assert client.post(CHECK_URL, json={"text": "测试"}, headers=beta_headers).status_code == 200
        assert client.post(CHECK_URL, json={"text": "测试"}, headers=beta_headers).status_code == 429

        ops_headers = {"X-API-Key": "key-ops"}
        acme_metrics = client.get("/metrics", headers=acme_headers)
        assert acme_metrics.status_code == 403
        assert acme_metrics.json()["code"] == 1005
        assert client.post(CHECK_URL, json={"text": "测试"}, headers=ops_headers).status_code == 200
        assert client.get("/metrics", headers=ops_headers).status_code == 200

        acme_summary = client.get(SUMMARY_URL, headers=acme_headers).json()
        assert acme_summary["code"] == 0
        assert acme_summary["data"]["scope"] == "acme"
        assert acme_summary["data"]["total"] == 2
        assert acme_summary["data"]["by_tenant"] == {"acme": 2}
        assert acme_summary["data"]["by_risk_level"].get("high") == 1

        forbidden = client.get(f"{SUMMARY_URL}?tenant=beta", headers=acme_headers)
        assert forbidden.status_code == 403
        assert forbidden.json()["code"] == 1005

        all_summary = client.get(f"{SUMMARY_URL}?tenant=all", headers=ops_headers).json()["data"]
        assert all_summary["scope"] == "all"
        assert all_summary["total"] == 6
        assert all_summary["by_tenant"] == {"acme": 2, "beta": 3, "ops": 1}

        beta_summary = client.get(f"{SUMMARY_URL}?tenant=beta", headers=ops_headers).json()["data"]
        assert beta_summary["total"] == 3
        assert beta_summary["by_tenant"] == {"beta": 3}

    lines = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 6
    assert all(len(entry["text_sha256"]) == 64 for entry in lines)
    assert all(len(entry["key_id"]) == 8 for entry in lines)
    assert all("全网最低价" not in json.dumps(entry, ensure_ascii=False) for entry in lines)
    assert {entry["tenant"] for entry in lines} == {"acme", "beta", "ops"}
    assert all(entry["rule_version"] == "v1.7" for entry in lines)


def test_audit_batch_summary_hours_and_request_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "1")
    _write_keys(monkeypatch, [{"key": "adm", "tenant": "ops", "role": "admin", "rate_limit": 0}])
    headers = {"X-API-Key": "adm"}

    with TestClient(app) as client:
        first = client.post(
            CHECK_URL,
            json={"text": "这款面霜七天根治皱纹，全网最低价"},
            headers={**headers, "X-Request-ID": "req-abc-123"},
        )
        assert first.status_code == 200
        assert client.post(CHECK_URL, json={"text": "这款杯子 500 毫升"}, headers=headers).status_code == 200
        batch = client.post(
            BATCH_URL,
            json={"texts": ["全网最低价", "正常描述"], "options": {"industry": "general"}},
            headers=headers,
        )
        assert batch.status_code == 200

        summary = client.get(SUMMARY_URL, headers=headers).json()["data"]
        assert summary["enabled"] is True
        assert summary["total"] == 3
        assert summary["by_endpoint"] == {"check": 2, "batch": 1}
        assert summary["by_status_code"] == {"200": 3}
        assert summary["by_risk_level"] == {"high": 2, "none": 1}
        assert summary["by_tenant"] == {"ops": 3}
        assert isinstance(summary["avg_latency_ms"], float)
        assert summary["latest_ts"].endswith("Z")

        assert client.get(f"{SUMMARY_URL}?hours=0", headers=headers).json()["code"] == 1002
        assert client.get(f"{SUMMARY_URL}?hours=169", headers=headers).json()["code"] == 1002

    raw = audit_path.read_text(encoding="utf-8")
    assert "根治" not in raw
    assert "全网最低价" not in raw
    entries = [json.loads(line) for line in raw.splitlines()]
    assert any(entry["request_id"] == "req-abc-123" for entry in entries)
    batch_entry = next(entry for entry in entries if entry["endpoint"] == "batch")
    assert batch_entry["text_count"] == 2
    assert batch_entry["hit_count"] == 1
    assert batch_entry["code"] == 0


def test_legacy_api_key_remains_compatible(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEY", "legacy-secret")
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "测试"}).status_code == 401
        headers = {"X-API-Key": "legacy-secret"}
        assert client.post(CHECK_URL, json={"text": "测试"}, headers=headers).status_code == 200
        assert client.get("/metrics").status_code == 401
        assert client.get("/metrics", headers=headers).status_code == 200
        summary = client.get(SUMMARY_URL, headers=headers).json()["data"]
        assert summary["enabled"] is False
        assert summary["total"] == 0


def test_audit_disabled_returns_empty_summary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_LOG_PATH", "")
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "测试"}).status_code == 200
        data = client.get(SUMMARY_URL).json()["data"]
        assert data["enabled"] is False
        assert data["total"] == 0
        assert data["by_risk_level"] == {}


def test_api_key_store_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("API_KEYS", "not-json")
    with pytest.raises(ValueError, match="valid JSON"):
        ApiKeyStore.from_env()

    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "a", "tenant": "t1"},
                {"key": "b", "tenant": "t1", "rate_limit": 3},
            ]
        ),
    )
    with pytest.raises(ValueError, match="tenant is duplicated"):
        ApiKeyStore.from_env()

    monkeypatch.setenv("API_KEYS", json.dumps([{"key": "a", "tenant": "t1", "role": "root"}]))
    with pytest.raises(ValueError, match="role"):
        ApiKeyStore.from_env()

    monkeypatch.setenv("API_KEYS", json.dumps([{"key": "a", "tenant": "t1", "rate_limit": -1}]))
    with pytest.raises(ValueError, match="rate_limit"):
        ApiKeyStore.from_env()

    monkeypatch.setenv("API_KEYS", json.dumps([{"key": "a", "tenant": "t1", "rate_limit": 5}]))
    monkeypatch.setenv("API_KEY", "legacy")
    store = ApiKeyStore.from_env()
    assert store.enabled
    assert store.authenticate("a").tenant == "t1"
    assert store.authenticate("legacy").tenant == "default"


def test_rate_limiter_pool_override() -> None:
    pool = RateLimiterPool(default_limit=1)
    assert pool.hit("tenant:a") == (True, 0)
    assert pool.hit("tenant:a")[0] is False
    assert pool.hit("tenant:a", 2) == (True, 0)
    assert pool.hit("tenant:a", 2) == (True, 0)
    assert pool.hit("tenant:a", 2)[0] is False
    assert pool.hit("tenant:b", 2) == (True, 0)
    assert pool.hit("tenant:a", 0) == (True, 0)