"""v0.25.0 自动对账调度运行历史与失败恢复观测测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, AuditRetentionError, utc_now
from app.main import app

STATUS_URL = "/api/v1/audit/status"
READY_URL = "/readyz"
HMAC_KEY = "retention-history-secret"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "API_KEYS_FILE",
        "APP_ENV",
        "AUDIT_LOG_PATH",
        "AUDIT_HMAC_KEY",
        "AUDIT_MAX_BYTES",
        "AUDIT_MIN_FREE_BYTES",
        "AUDIT_FSYNC",
        "AUDIT_ANCHOR_PATH",
        "AUDIT_ANCHOR_HISTORY_PATH",
        "AUDIT_FAIL_CLOSED",
        "AUDIT_VERIFY_ON_START",
        "AUDIT_RETENTION_SEGMENTS",
        "AUDIT_RETENTION_MAX_BYTES",
        "AUDIT_RETENTION_MAX_AGE_SECONDS",
        "AUDIT_RETENTION_AUTO_INTERVAL_SECONDS",
        "AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS",
        "AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS",
        "AUDIT_RETENTION_AUTO_JITTER_SECONDS",
        "AUDIT_RETENTION_AUTO_BACKOFF_MAX_SECONDS",
        "AUDIT_RETENTION_AUTO_HISTORY_SIZE",
        "AUDIT_SIGNING_PRIVATE_KEY_PATH",
        "AUDIT_SIGNING_PRIVATE_KEY",
        "AUDIT_SIGNING_KEY_ID",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH",
        "AUDIT_SIGNING_REVOKED_KEY_IDS",
        "AUDIT_SIGNING_REVOCATION_LIST_PATH",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH",
        "DOCS_ENABLED",
        "MCP_AUTH_REQUIRED",
        "MCP_RATE_LIMIT_PER_MINUTE",
        "RATE_LIMIT_PER_MINUTE",
        "RATE_LIMIT_BACKEND",
        "RATE_LIMIT_DB_PATH",
        "ACCESS_LOG_ENABLED",
    ):
        monkeypatch.delenv(name, raising=False)


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"retention-history-{index}",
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
        "receipt": "x" * 200,
    }


def _make_audit(
    directory: Path,
    *,
    retention_segments: int = 2,
    auto_interval: int = 0,
    jitter: int = 0,
    backoff_max: int = 0,
    history_size: int = 20,
    max_bytes: int = 260,
) -> AuditLog:
    return AuditLog(
        path=str(directory / "audit.jsonl"),
        hmac_key=HMAC_KEY,
        max_bytes=max_bytes,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=retention_segments,
        retention_max_bytes=0,
        retention_max_age_seconds=0,
        retention_auto_interval_seconds=auto_interval,
        retention_auto_overdue_grace_seconds=30,
        retention_auto_jitter_seconds=jitter,
        retention_auto_backoff_max_seconds=backoff_max,
        retention_auto_history_size=history_size,
    )


def _seed_segments(directory: Path, count: int = 6) -> Path:
    audit = _make_audit(directory, retention_segments=8)
    for index in range(count):
        assert audit.record(_entry(index)) is True
    return directory / "audit.jsonl"


def test_history_defaults_env_parsing_and_clamp(monkeypatch: pytest.MonkeyPatch) -> None:
    audit = AuditLog(hmac_key=HMAC_KEY)
    status = audit.status()
    assert status["auto_retention_history_size"] == 20
    assert status["auto_retention_recent_runs"] == []
    assert status["auto_retention_recoveries"] == 0
    assert status["auto_retention_last_failure_at"] is None
    assert status["auto_retention_last_failure_error"] is None

    monkeypatch.setenv("AUDIT_RETENTION_AUTO_HISTORY_SIZE", "7")
    assert AuditLog(hmac_key=HMAC_KEY).auto_retention_history_size == 7

    monkeypatch.setenv("AUDIT_RETENTION_AUTO_HISTORY_SIZE", "")
    assert AuditLog(hmac_key=HMAC_KEY).auto_retention_history_size == 20

    monkeypatch.setenv("AUDIT_RETENTION_AUTO_HISTORY_SIZE", "not-a-number")
    assert AuditLog(hmac_key=HMAC_KEY).auto_retention_history_size == 0

    monkeypatch.setenv("AUDIT_RETENTION_AUTO_HISTORY_SIZE", "9999")
    assert AuditLog(hmac_key=HMAC_KEY).auto_retention_history_size == 200

    override = AuditLog(
        hmac_key=HMAC_KEY,
        retention_auto_history_size=3,
    )
    assert override.auto_retention_history_size == 3


def test_auto_reconcile_success_records_history_and_status_snapshot(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, history_size=5)
    result = audit.auto_reconcile_retention()
    assert result["available"] is True
    assert result["changed"] is True
    assert result["manifest_updated"] is True
    assert result["pruned_segments"] >= 1
    assert result["pruned_bytes"] > 0

    status = audit.status()
    assert status["auto_retention_runs"] == 1
    assert status["auto_retention_failures"] == 0
    assert status["auto_retention_consecutive_failures"] == 0
    assert status["auto_retention_recoveries"] == 0
    assert status["auto_retention_last_failure_at"] is None
    assert status["auto_retention_last_failure_error"] is None
    assert status["auto_retention_history_size"] == 5
    assert len(status["auto_retention_recent_runs"]) == 1
    run = status["auto_retention_recent_runs"][0]
    assert run["run"] == 1
    assert run["outcome"] == "success"
    assert run["changed"] is True
    assert run["pruned_segments"] == result["pruned_segments"]
    assert run["pruned_bytes"] == result["pruned_bytes"]
    assert run["manifest_updated"] is True
    assert run["lock_timed_out"] is False
    assert run["consecutive_failures"] == 0
    assert run["error"] is None
    assert run["started_at"]
    assert run["finished_at"]
    assert isinstance(run["duration_seconds"], float)
    assert run["duration_seconds"] >= 0.0
    assert run["lock_wait_seconds"] is not None
    assert run["lock_wait_seconds"] >= 0.0

    run["outcome"] = "tampered"
    fresh = audit.status()
    assert fresh["auto_retention_recent_runs"][0]["outcome"] == "success"
    assert audit.verify()["valid"] is True


def test_failure_then_success_records_recovery_and_keeps_last_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, history_size=5)
    original = audit._reconcile_retention_locked

    def _boom() -> bool:
        raise AuditRetentionError("forced auto retention failure")

    monkeypatch.setattr(audit, "_reconcile_retention_locked", _boom)
    with pytest.raises(AuditRetentionError, match="forced auto retention failure"):
        audit.auto_reconcile_retention()

    failed = audit.status()
    assert failed["auto_retention_runs"] == 1
    assert failed["auto_retention_failures"] == 1
    assert failed["auto_retention_consecutive_failures"] == 1
    assert failed["auto_retention_recoveries"] == 0
    assert failed["auto_retention_error"] == "forced auto retention failure"
    assert failed["auto_retention_last_failure_error"] == "forced auto retention failure"
    assert failed["auto_retention_last_failure_at"]
    assert failed["healthy"] is False
    assert len(failed["auto_retention_recent_runs"]) == 1
    failure_run = failed["auto_retention_recent_runs"][0]
    assert failure_run["run"] == 1
    assert failure_run["outcome"] == "failure"
    assert failure_run["consecutive_failures"] == 1
    assert failure_run["lock_timed_out"] is False
    assert failure_run["error"] == "forced auto retention failure"
    assert failure_run["lock_wait_seconds"] is not None

    monkeypatch.setattr(audit, "_reconcile_retention_locked", original)
    audit.auto_reconcile_retention()
    recovered = audit.status()
    assert recovered["auto_retention_runs"] == 2
    assert recovered["auto_retention_failures"] == 1
    assert recovered["auto_retention_consecutive_failures"] == 0
    assert recovered["auto_retention_recoveries"] == 1
    assert recovered["auto_retention_error"] is None
    assert recovered["auto_retention_last_failure_error"] == "forced auto retention failure"
    assert recovered["auto_retention_last_failure_at"] == failed["auto_retention_last_failure_at"]
    assert recovered["healthy"] is True
    assert [item["outcome"] for item in recovered["auto_retention_recent_runs"]] == [
        "success",
        "failure",
    ]
    assert [item["run"] for item in recovered["auto_retention_recent_runs"]] == [2, 1]
    assert recovered["auto_retention_recent_runs"][0]["consecutive_failures"] == 0
    assert recovered["auto_retention_recent_runs"][0]["error"] is None
    assert recovered["auto_retention_recent_runs"][1]["consecutive_failures"] == 1
    assert audit.verify()["valid"] is True


def test_history_size_zero_disables_recording_but_keeps_recovery_counter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, history_size=0)
    original = audit._reconcile_retention_locked

    def _boom() -> bool:
        raise AuditRetentionError("zero-history failure")

    monkeypatch.setattr(audit, "_reconcile_retention_locked", _boom)
    with pytest.raises(AuditRetentionError):
        audit.auto_reconcile_retention()
    failed = audit.status()
    assert failed["auto_retention_history_size"] == 0
    assert failed["auto_retention_recent_runs"] == []
    assert failed["auto_retention_consecutive_failures"] == 1
    assert failed["auto_retention_last_failure_error"] == "zero-history failure"

    monkeypatch.setattr(audit, "_reconcile_retention_locked", original)
    audit.auto_reconcile_retention()
    recovered = audit.status()
    assert recovered["auto_retention_runs"] == 2
    assert recovered["auto_retention_recoveries"] == 1
    assert recovered["auto_retention_recent_runs"] == []
    assert recovered["auto_retention_last_failure_error"] == "zero-history failure"


def test_history_ring_bounds_entries_newest_first_and_does_not_double_count_recovery(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, history_size=2)
    original = audit._reconcile_retention_locked

    def _boom() -> bool:
        raise AuditRetentionError("ring failure")

    monkeypatch.setattr(audit, "_reconcile_retention_locked", _boom)
    for _ in range(2):
        with pytest.raises(AuditRetentionError):
            audit.auto_reconcile_retention()
    monkeypatch.setattr(audit, "_reconcile_retention_locked", original)
    audit.auto_reconcile_retention()
    audit.auto_reconcile_retention()

    status = audit.status()
    assert status["auto_retention_runs"] == 4
    assert status["auto_retention_failures"] == 2
    assert status["auto_retention_recoveries"] == 1
    assert status["auto_retention_consecutive_failures"] == 0
    runs = status["auto_retention_recent_runs"]
    assert len(runs) == 2
    assert [item["run"] for item in runs] == [4, 3]
    assert [item["outcome"] for item in runs] == ["success", "success"]


def test_api_history_status_and_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "2")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_INTERVAL_SECONDS", "60")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_HISTORY_SIZE", "3")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "admin-key", "tenant": "ops", "role": "admin"}]),
    )
    headers = {"X-API-Key": "admin-key"}

    with TestClient(app) as client:
        status = client.get(STATUS_URL, headers=headers).json()["data"]
        assert status["auto_retention_history_size"] == 3
        assert status["auto_retention_recent_runs"] == []
        assert status["auto_retention_recoveries"] == 0
        assert status["auto_retention_last_failure_at"] is None
        assert status["auto_retention_last_failure_error"] is None
        assert status["healthy"] is True
        assert client.get(READY_URL).status_code == 200

        metrics = client.get("/metrics", headers=headers).text
        assert "ecommerce_compliance_audit_auto_retention_history_size 3" in metrics
        assert "ecommerce_compliance_audit_auto_retention_history_entries 0" in metrics
        assert "ecommerce_compliance_audit_auto_retention_recoveries_total 0" in metrics

        audit: AuditLog = client.app.state.audit
        audit.retention_error = "forced api history failure"
        with pytest.raises(AuditRetentionError):
            audit.auto_reconcile_retention()
        failed = client.get(STATUS_URL, headers=headers).json()["data"]
        assert failed["auto_retention_runs"] == 1
        assert failed["auto_retention_last_failure_error"] == "forced api history failure"
        assert failed["healthy"] is False
        assert len(failed["auto_retention_recent_runs"]) == 1
        assert failed["auto_retention_recent_runs"][0]["outcome"] == "failure"
        assert client.get(READY_URL).status_code == 503
        failed_metrics = client.get("/metrics", headers=headers).text
        assert "ecommerce_compliance_audit_auto_retention_history_entries 1" in failed_metrics
        assert "ecommerce_compliance_audit_auto_retention_recoveries_total 0" in failed_metrics

        audit.retention_error = None
        audit.auto_reconcile_retention()
        recovered = client.get(STATUS_URL, headers=headers).json()["data"]
        assert recovered["auto_retention_runs"] == 2
        assert recovered["auto_retention_recoveries"] == 1
        assert recovered["auto_retention_error"] is None
        assert recovered["auto_retention_last_failure_error"] == "forced api history failure"
        assert [item["outcome"] for item in recovered["auto_retention_recent_runs"]] == [
            "success",
            "failure",
        ]
        assert recovered["healthy"] is True
        assert client.get(READY_URL).status_code == 200
        recovered_metrics = client.get("/metrics", headers=headers).text
        assert "ecommerce_compliance_audit_auto_retention_history_size 3" in recovered_metrics
        assert "ecommerce_compliance_audit_auto_retention_history_entries 2" in recovered_metrics
        assert "ecommerce_compliance_audit_auto_retention_recoveries_total 1" in recovered_metrics