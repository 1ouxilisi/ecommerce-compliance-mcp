"""审计明细检索接口（GET /api/v1/audit/entries）与 AuditLog.query() 测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
ENTRIES_URL = "/api/v1/audit/entries"


@pytest.fixture(autouse=True)
def _clean_query_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "AUDIT_LOG_PATH",
        "AUDIT_HMAC_KEY",
        "AUDIT_SIGNING_PRIVATE_KEY_PATH",
        "AUDIT_SIGNING_PRIVATE_KEY",
        "AUDIT_SIGNING_KEY_ID",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH",
        "AUDIT_SIGNING_REVOKED_KEY_IDS",
        "AUDIT_SIGNING_REVOCATION_LIST_PATH",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH",
        "AUDIT_MAX_BYTES",
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)


def _record(index: int, **overrides: object) -> dict:
    entry = {
        "ts": utc_now(),
        "request_id": f"q-{index}",
        "tenant": "acme",
        "key_id": "12345678",
        "role": "tenant",
        "client_ip": "127.0.0.1",
        "transport": "http",
        "endpoint": "check",
        "status": 200,
        "code": 0,
        "risk_level": "none",
        "hit_count": 0,
        "rule_version": "v1.7",
        "text_count": 1,
        "text_length": 4,
        "text_sha256": "a" * 64,
        "latency_ms": 1.0,
    }
    entry.update(overrides)
    return entry


def test_audit_query_across_segments_filters_and_pagination(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path), max_bytes=1)  # 每条记录独立成段，验证跨归档读取
    records = [
        _record(1, request_id="req-1", tenant="acme", endpoint="check", risk_level="high", status=200),
        _record(2, request_id="req-2", tenant="acme", endpoint="batch", risk_level="none", status=200),
        _record(3, request_id="req-3", tenant="ops", endpoint="check", risk_level="high", status=200),
        _record(4, request_id="req-4", tenant="ops", endpoint="mcp:check", risk_level="none", status=200),
        _record(5, request_id="req-5", tenant="acme", endpoint="check", risk_level="none", status=200),
        _record(6, request_id="req-6", tenant="acme", endpoint="mcp:check", risk_level="none", status=401),
    ]
    for entry in records:
        audit.record(entry)
    # 超出时间窗的历史记录不参与检索
    audit.record(_record(7, request_id="req-old", tenant="acme", ts="2020-01-01T00:00:00.000Z"))

    assert len(list(tmp_path.glob("audit.jsonl.*"))) == 7

    acme = audit.query(tenant="acme")
    assert acme["total"] == 4
    assert acme["scope"] == "acme"
    assert acme["limit"] == 50
    assert acme["returned"] == 4
    assert acme["has_more"] is False
    assert [item["request_id"] for item in acme["items"]] == ["req-6", "req-5", "req-2", "req-1"]
    assert all(item["tenant"] == "acme" for item in acme["items"])
    assert all("seq" in item and "entry_hash" in item for item in acme["items"])

    page = audit.query(tenant="acme", offset=1, limit=2)
    assert page["total"] == 4
    assert page["returned"] == 2
    assert page["has_more"] is True
    assert [item["request_id"] for item in page["items"]] == ["req-5", "req-2"]

    last_page = audit.query(tenant="acme", offset=3, limit=2)
    assert last_page["returned"] == 1
    assert last_page["has_more"] is False
    assert last_page["items"][0]["request_id"] == "req-1"

    combined = audit.query(
        tenant="acme", endpoint="check", risk_level="none", status=200
    )
    assert combined["total"] == 1
    assert combined["items"][0]["request_id"] == "req-5"

    by_request = audit.query(request_id="req-4")
    assert by_request["total"] == 1
    assert by_request["items"][0]["tenant"] == "ops"
    assert by_request["items"][0]["endpoint"] == "mcp:check"

    by_status = audit.query(status=401)
    assert by_status["total"] == 1
    assert by_status["items"][0]["request_id"] == "req-6"

    assert audit.query()["total"] == 6


def test_audit_entries_api_permissions_filters_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "key-acme", "tenant": "acme", "rate_limit": 100},
                {"key": "key-ops", "tenant": "ops", "role": "admin", "rate_limit": 100},
            ]
        ),
    )
    acme = {"X-API-Key": "key-acme"}
    admin = {"X-API-Key": "key-ops"}

    with TestClient(app) as client:
        assert (
            client.post(
                CHECK_URL,
                json={"text": "全网最低价"},
                headers={**acme, "X-Request-ID": "acme-q-1"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                CHECK_URL,
                json={"text": "普通商品描述"},
                headers={**acme, "X-Request-ID": "acme-q-2"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                CHECK_URL,
                json={"text": "最后一天"},
                headers={**admin, "X-Request-ID": "ops-q-1"},
            ).status_code
            == 200
        )

        acme_body = client.get(ENTRIES_URL, headers=acme).json()
        assert acme_body["code"] == 0
        acme_data = acme_body["data"]
        assert acme_data["scope"] == "acme"
        assert acme_data["total"] == 2
        assert acme_data["returned"] == 2
        assert acme_data["has_more"] is False
        assert [i["request_id"] for i in acme_data["items"]] == ["acme-q-2", "acme-q-1"]
        assert all(i["tenant"] == "acme" for i in acme_data["items"])
        assert all("text" not in i and "text_sha256" in i for i in acme_data["items"])

        forbidden = client.get(f"{ENTRIES_URL}?tenant=ops", headers=acme)
        assert forbidden.status_code == 403
        assert forbidden.json()["code"] == 1005

        high = client.get(f"{ENTRIES_URL}?risk_level=high", headers=acme).json()["data"]
        assert high["total"] == 1
        assert high["items"][0]["request_id"] == "acme-q-1"

        admin_all = client.get(ENTRIES_URL, headers=admin).json()["data"]
        assert admin_all["scope"] == "all"
        assert admin_all["total"] == 3
        assert [i["request_id"] for i in admin_all["items"]] == [
            "ops-q-1",
            "acme-q-2",
            "acme-q-1",
        ]

        admin_filtered = client.get(f"{ENTRIES_URL}?tenant=acme&endpoint=check", headers=admin)
        assert admin_filtered.status_code == 200
        assert admin_filtered.json()["data"]["total"] == 2

        paged = client.get(f"{ENTRIES_URL}?offset=1&limit=1", headers=admin).json()["data"]
        assert paged["total"] == 3
        assert paged["returned"] == 1
        assert paged["has_more"] is True
        assert paged["items"][0]["request_id"] == "acme-q-2"

        by_request = client.get(f"{ENTRIES_URL}?request_id=ops-q-1", headers=admin).json()["data"]
        assert by_request["total"] == 1
        assert by_request["items"][0]["status"] == 200

        invalid_limit = client.get(f"{ENTRIES_URL}?limit=201", headers=admin)
        assert invalid_limit.status_code == 200
        assert invalid_limit.json()["code"] == 1002

        invalid_hours = client.get(f"{ENTRIES_URL}?hours=721", headers=admin).json()
        assert invalid_hours["code"] == 1002


def test_audit_query_disabled_and_unauthenticated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert AuditLog("").query()["enabled"] is False

    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "测试"}).status_code == 200
        body = client.get(ENTRIES_URL).json()
        assert body["code"] == 0
        assert body["data"]["total"] == 1
        assert body["data"]["items"][0]["endpoint"] == "check"