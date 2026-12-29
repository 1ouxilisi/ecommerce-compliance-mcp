"""v0.5.7 审计运行时状态、写入计数、可观测性与失败关闭测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
BATCH_URL = "/api/v1/ecommerce/compliance/check/batch"
STATUS_URL = "/api/v1/audit/status"
HEALTH_URL = "/healthz"
METRICS_URL = "/metrics"


@pytest.fixture(autouse=True)
def _clean_health_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "AUDIT_LOG_PATH",
        "AUDIT_HMAC_KEY",
        "AUDIT_MAX_BYTES",
        "AUDIT_ANCHOR_PATH",
        "AUDIT_FAIL_CLOSED",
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


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"health-{index}",
        "tenant": "ops",
        "key_id": "12345678",
        "role": "admin",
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


def test_audit_status_counters_and_disabled_modes(tmp_path: Path) -> None:
    disabled = AuditLog("")
    assert disabled.record(_entry(1)) is True
    status = disabled.status()
    assert status["enabled"] is False
    assert status["configured"] is False
    assert status["healthy"] is True
    assert status["fail_closed"] is False
    assert status["records_written"] == 0
    assert status["last_error"] is None

    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    audit = AuditLog(
        str(path),
        hmac_key="health-secret",
        anchor_path=str(anchor_path),
        fail_closed=True,
    )
    before = audit.status()
    assert before["enabled"] is True and before["configured"] is True
    assert before["healthy"] is True and before["fail_closed"] is True
    assert before["algorithm"] == "hmac-sha256"
    assert before["hmac_configured"] is True
    assert before["anchor_configured"] is True
    assert before["records_written"] == 0 and before["anchor_writes"] == 0

    assert audit.record(_entry(1)) is True
    assert audit.record(_entry(2)) is True
    after = audit.status()
    assert after["records_written"] == 2
    assert after["anchor_writes"] == 2
    assert after["write_failures"] == 0 and after["anchor_failures"] == 0
    assert after["consecutive_failures"] == 0
    assert after["healthy"] is True
    assert after["last_error"] is None
    assert audit.verify()["valid"] is True

    misconfigured = AuditLog("", fail_closed=True)
    bad = misconfigured.status()
    assert bad["configured"] is False and bad["enabled"] is False
    assert bad["fail_closed"] is True and bad["healthy"] is False
    assert "AUDIT_FAIL_CLOSED requires AUDIT_LOG_PATH" in (bad["last_error"] or "")
    assert misconfigured.record(_entry(3)) is False
    assert misconfigured.status()["write_failures"] == 1
    assert misconfigured.status()["consecutive_failures"] == 1

    collision_path = tmp_path / "same.jsonl"
    collision = AuditLog(str(collision_path), anchor_path=str(collision_path))
    collision_status = collision.status()
    assert collision_status["anchor_configured"] is False
    assert collision_status["healthy"] is False
    assert "must differ" in (collision_status["last_error"] or "")


def test_anchor_failure_counts_and_recovers(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_dir = tmp_path / "anchor.json"
    anchor_dir.mkdir()
    audit = AuditLog(str(path), anchor_path=str(anchor_dir), fail_closed=True)

    assert audit.record(_entry(1)) is False
    failed = audit.status()
    assert failed["records_written"] == 1
    assert failed["anchor_writes"] == 0
    assert failed["anchor_failures"] == 1
    assert failed["write_failures"] == 0
    assert failed["consecutive_failures"] == 1
    assert failed["healthy"] is False
    assert failed["last_error"] and failed["last_error_at"]
    assert len(path.read_text(encoding="utf-8").splitlines()) == 1

    anchor_dir.rmdir()
    assert audit.record(_entry(2)) is True
    recovered = audit.status()
    assert recovered["records_written"] == 2
    assert recovered["anchor_writes"] == 1
    assert recovered["anchor_failures"] == 1
    assert recovered["consecutive_failures"] == 0
    assert recovered["healthy"] is True
    assert recovered["last_error"] == failed["last_error"]
    report = audit.verify()
    assert report["valid"] is True
    assert report["anchor"]["seq"] == 2


def test_fail_closed_rest_returns_503_and_exposes_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken_path = tmp_path / "audit.jsonl"
    broken_path.mkdir()
    monkeypatch.setenv("AUDIT_LOG_PATH", str(broken_path))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "0")

    with TestClient(app) as client:
        health = client.get(HEALTH_URL).json()
        assert health["status"] == "ok"
        assert health["audit"]["enabled"] is True
        assert health["audit"]["healthy"] is True
        assert health["audit"]["fail_closed"] is True

        single = client.post(CHECK_URL, json={"text": "全网最低价"})
        assert single.status_code == 503
        assert single.json()["code"] == 1006
        assert single.json()["msg"] == "audit unavailable"

        batch = client.post(BATCH_URL, json={"texts": ["全网最低价", "正常描述"]})
        assert batch.status_code == 503
        assert batch.json()["code"] == 1006

        status_resp = client.get(STATUS_URL)
        assert status_resp.status_code == 200
        data = status_resp.json()["data"]
        assert data["enabled"] is True
        assert data["healthy"] is False
        assert data["fail_closed"] is True
        assert data["records_written"] == 0
        assert data["write_failures"] == 2
        assert data["consecutive_failures"] == 2
        assert data["last_error"]
        assert data["last_error_at"]

        degraded = client.get(HEALTH_URL).json()
        assert degraded["status"] == "degraded"
        assert degraded["audit"]["healthy"] is False
        assert "last_error" not in degraded["audit"]

        metrics = client.get(METRICS_URL).text
        assert "ecommerce_compliance_audit_healthy 0" in metrics
        assert "ecommerce_compliance_audit_fail_closed 1" in metrics
        assert "ecommerce_compliance_audit_write_failures_total 2" in metrics
        assert "ecommerce_compliance_audit_consecutive_failures 2" in metrics


def test_audit_write_failure_observable_without_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken_path = tmp_path / "audit.jsonl"
    broken_path.mkdir()
    monkeypatch.setenv("AUDIT_LOG_PATH", str(broken_path))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "0")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "0")

    with TestClient(app) as client:
        resp = client.post(CHECK_URL, json={"text": "正常描述"})
        assert resp.status_code == 200
        assert resp.json()["code"] == 0

        status = client.get(STATUS_URL).json()["data"]
        assert status["healthy"] is False
        assert status["fail_closed"] is False
        assert status["write_failures"] == 1
        assert client.get(HEALTH_URL).json()["status"] == "degraded"


def test_fail_closed_requires_audit_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    with TestClient(app) as client:
        resp = client.post(CHECK_URL, json={"text": "正常描述"})
        assert resp.status_code == 503
        assert resp.json()["code"] == 1006
        status = client.get(STATUS_URL).json()["data"]
        assert status["configured"] is False
        assert status["healthy"] is False
        assert status["write_failures"] == 1
        assert "AUDIT_FAIL_CLOSED requires AUDIT_LOG_PATH" in status["last_error"]
        assert client.get(HEALTH_URL).json()["status"] == "degraded"


def test_audit_status_permissions_and_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "acme-secret", "tenant": "acme", "role": "tenant", "rate_limit": 0},
                {"key": "ops-secret", "tenant": "ops", "role": "admin", "rate_limit": 0},
            ]
        ),
    )
    tenant_headers = {"X-API-Key": "acme-secret"}
    admin_headers = {"X-API-Key": "ops-secret"}

    with TestClient(app) as client:
        assert client.get(STATUS_URL).status_code == 401
        assert client.get(STATUS_URL, headers=tenant_headers).status_code == 403
        admin_status = client.get(STATUS_URL, headers=admin_headers)
        assert admin_status.status_code == 200
        assert admin_status.json()["data"]["records_written"] == 0

        check = client.post(CHECK_URL, json={"text": "全网最低价"}, headers=admin_headers)
        assert check.status_code == 200 and check.json()["code"] == 0

        after = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert after["records_written"] == 1
        assert after["anchor_writes"] == 0
        assert after["healthy"] is True

        assert client.get(METRICS_URL, headers=tenant_headers).status_code == 403
        metrics_resp = client.get(METRICS_URL, headers=admin_headers)
        assert metrics_resp.status_code == 200
        assert "ecommerce_compliance_audit_records_written_total 1" in metrics_resp.text
        assert "ecommerce_compliance_audit_enabled 1" in metrics_resp.text
        assert "ecommerce_compliance_audit_fail_closed 0" in metrics_resp.text

        health = client.get(HEALTH_URL).json()
        assert health["status"] == "ok"
        assert health["audit"]["enabled"] is True
        assert health["audit"]["healthy"] is True
        assert "last_error" not in health["audit"]