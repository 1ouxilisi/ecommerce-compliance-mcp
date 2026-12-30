"""v0.21.0 审计保留自动调度健康看门狗与运行时观测测试。"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import (
    DEFAULT_AUTO_RETENTION_OVERDUE_GRACE_SECONDS,
    AuditLog,
    utc_now,
)
from app.main import app

STATUS_URL = "/api/v1/audit/status"
READY_URL = "/readyz"
HMAC_KEY = "retention-watchdog-secret"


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
        "request_id": f"retention-watchdog-{index}",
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
    retention_segments: int = 8,
    auto_interval: int = 1,
    overdue_grace: int = 5,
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
        retention_auto_overdue_grace_seconds=overdue_grace,
    )


def _seed_segments(directory: Path, count: int = 6) -> Path:
    audit = _make_audit(directory, retention_segments=8, auto_interval=0, overdue_grace=5)
    for index in range(count):
        assert audit.record(_entry(index)) is True
    return directory / "audit.jsonl"


def _wait_for(predicate, timeout: float = 6.0) -> dict:
    deadline = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < deadline:
        status = predicate()
        if status:
            return status
        time.sleep(0.05)
    return status


def test_watchdog_defaults_and_grace_env_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    audit = AuditLog(hmac_key=HMAC_KEY)
    status = audit.status()
    assert status["auto_retention_scheduler_expected"] is False
    assert status["auto_retention_scheduler_degraded"] is False
    assert status["auto_retention_scheduler_started_at"] is None
    assert status["auto_retention_overdue"] is False
    assert (
        status["auto_retention_overdue_grace_seconds"]
        == DEFAULT_AUTO_RETENTION_OVERDUE_GRACE_SECONDS
    )
    assert status["auto_retention_last_started_at"] is None
    assert status["auto_retention_last_duration_seconds"] is None
    assert status["auto_retention_next_run_at"] is None
    assert status["healthy"] is True

    monkeypatch.setenv("AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS", "7")
    assert AuditLog(hmac_key=HMAC_KEY).auto_retention_overdue_grace_seconds == 7
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS", "")
    assert (
        AuditLog(hmac_key=HMAC_KEY).auto_retention_overdue_grace_seconds
        == DEFAULT_AUTO_RETENTION_OVERDUE_GRACE_SECONDS
    )
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS", "not-a-number")
    assert AuditLog(hmac_key=HMAC_KEY).auto_retention_overdue_grace_seconds == 0


def test_scheduler_lifecycle_observability_and_stop_degradation(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, auto_interval=1, overdue_grace=5)
    before = audit.status()
    assert before["auto_retention_scheduler_expected"] is True
    assert before["auto_retention_scheduler_running"] is False
    assert before["auto_retention_scheduler_degraded"] is False
    assert before["auto_retention_scheduler_started_at"] is None
    assert before["auto_retention_next_run_at"] is None
    assert before["healthy"] is True

    assert audit.start_auto_retention_scheduler() is True
    try:
        started = audit.status()
        assert started["auto_retention_scheduler_running"] is True
        assert started["auto_retention_scheduler_degraded"] is False
        assert started["auto_retention_scheduler_started_at"]
        assert started["auto_retention_next_run_at"]
        assert started["auto_retention_overdue"] is False
        assert started["healthy"] is True

        finished = _wait_for(
            lambda: audit.status()
            if audit.status()["auto_retention_runs"] >= 1
            else {}
        )
        assert finished, "automatic retention scheduler did not complete a cycle"
        assert finished["auto_retention_runs"] == 1
        assert finished["auto_retention_failures"] == 0
        assert finished["auto_retention_last_started_at"]
        assert isinstance(finished["auto_retention_last_duration_seconds"], float)
        assert finished["auto_retention_last_duration_seconds"] >= 0.0
        assert finished["auto_retention_next_run_at"]
        assert finished["auto_retention_overdue"] is False
        assert finished["auto_retention_scheduler_degraded"] is False
        assert finished["healthy"] is True
        assert audit.verify()["valid"] is True
    finally:
        assert audit.stop_auto_retention_scheduler() is True

    stopped = audit.status()
    assert stopped["auto_retention_scheduler_running"] is False
    assert stopped["auto_retention_next_run_at"] is None
    assert stopped["auto_retention_scheduler_degraded"] is True
    assert stopped["auto_retention_overdue"] is False
    assert stopped["healthy"] is False


def test_scheduler_overdue_watchdog_degrades_then_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, auto_interval=1, overdue_grace=0)
    entered = threading.Event()
    release = threading.Event()
    calls: list[int] = []

    def _blocking_reconcile() -> dict:
        calls.append(1)
        entered.set()
        release.wait(10.0)
        return {}

    monkeypatch.setattr(audit, "auto_reconcile_retention", _blocking_reconcile)
    assert audit.start_auto_retention_scheduler() is True
    try:
        assert entered.wait(4.0), "scheduler cycle did not start"
        overdue = _wait_for(
            lambda: audit.status() if audit.status()["auto_retention_overdue"] else {}
        )
        assert overdue, "scheduler did not become overdue while cycle was blocked"
        assert overdue["auto_retention_scheduler_running"] is True
        assert overdue["auto_retention_scheduler_degraded"] is True
        assert overdue["healthy"] is False
        assert overdue["auto_retention_next_run_at"]
        assert overdue["auto_retention_last_started_at"]
        assert overdue["auto_retention_last_duration_seconds"] is None
        assert calls == [1]

        release.set()
        recovered = _wait_for(
            lambda: audit.status()
            if not audit.status()["auto_retention_overdue"]
            and audit.status()["auto_retention_scheduler_degraded"] is False
            else {}
        )
        assert recovered, "scheduler did not recover after the blocked cycle finished"
        assert recovered["auto_retention_scheduler_running"] is True
        assert recovered["healthy"] is True
        assert isinstance(recovered["auto_retention_last_duration_seconds"], float)
        assert recovered["auto_retention_last_duration_seconds"] >= 0.0
        assert recovered["auto_retention_next_run_at"]
    finally:
        release.set()
        assert audit.stop_auto_retention_scheduler() is True


def test_scheduler_grace_prevents_transient_overdue_during_slow_cycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, auto_interval=1, overdue_grace=60)
    entered = threading.Event()
    release = threading.Event()

    def _blocking_reconcile() -> dict:
        entered.set()
        release.wait(10.0)
        return {}

    monkeypatch.setattr(audit, "auto_reconcile_retention", _blocking_reconcile)
    assert audit.start_auto_retention_scheduler() is True
    try:
        assert entered.wait(4.0), "scheduler cycle did not start"
        time.sleep(0.2)
        status = audit.status()
        assert status["auto_retention_overdue"] is False
        assert status["auto_retention_scheduler_degraded"] is False
        assert status["healthy"] is True
    finally:
        release.set()
        assert audit.stop_auto_retention_scheduler() is True


def test_scheduler_thread_exit_degrades_without_auto_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, auto_interval=1, overdue_grace=30)
    monkeypatch.setattr(audit, "_auto_retention_loop", lambda stop_event: None)
    assert audit.start_auto_retention_scheduler() is True
    try:
        dead = _wait_for(
            lambda: audit.status()
            if not audit.status()["auto_retention_scheduler_running"]
            else {}
        )
        assert dead, "scheduler thread did not exit"
        assert dead["auto_retention_scheduler_expected"] is True
        assert dead["auto_retention_scheduler_degraded"] is True
        assert dead["auto_retention_overdue"] is False
        assert dead["auto_retention_error"] is None
        assert dead["healthy"] is False
        assert dead["auto_retention_scheduler_started_at"]
    finally:
        assert audit.stop_auto_retention_scheduler() is True
    assert audit.status()["auto_retention_next_run_at"] is None


def test_api_watchdog_status_and_metrics(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "2")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_INTERVAL_SECONDS", "60")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS", "7")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "admin-key", "tenant": "ops", "role": "admin"}]),
    )
    headers = {"X-API-Key": "admin-key"}

    with TestClient(app) as client:
        status = client.get(STATUS_URL, headers=headers).json()["data"]
        assert status["auto_retention_enabled"] is True
        assert status["auto_retention_interval_seconds"] == 60
        assert status["auto_retention_scheduler_expected"] is True
        assert status["auto_retention_scheduler_running"] is True
        assert status["auto_retention_scheduler_degraded"] is False
        assert status["auto_retention_scheduler_started_at"]
        assert status["auto_retention_overdue"] is False
        assert status["auto_retention_overdue_grace_seconds"] == 7
        assert status["auto_retention_next_run_at"]
        assert status["auto_retention_last_started_at"] is None
        assert status["auto_retention_last_duration_seconds"] is None
        assert status["healthy"] is True
        assert client.get(READY_URL).status_code == 200

        metrics = client.get("/metrics", headers=headers).text
        assert "ecommerce_compliance_audit_auto_retention_scheduler_degraded 0" in metrics
        assert "ecommerce_compliance_audit_auto_retention_overdue 0" in metrics
        assert "ecommerce_compliance_audit_auto_retention_overdue_grace_seconds 7" in metrics
        assert "ecommerce_compliance_audit_auto_retention_last_duration_seconds 0.000000" in metrics


def test_watchdog_status_stays_responsive_when_audit_crypto_lock_is_busy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """真实阻塞路径会持有 _crypto_lock：status/health 不能被它卡住而看不到 overdue。"""
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, auto_interval=1, overdue_grace=0)
    # 模拟配置了 CRL 的场景，确保 status 真正走到非阻塞刷新分支。
    audit.revocation_list_path = tmp_path / "revocation-list.json"
    audit.revocation_authority_public_key = object()
    entered = threading.Event()
    release = threading.Event()

    def _blocking_reconcile() -> dict:
        with audit._crypto_lock:
            entered.set()
            release.wait(10.0)
        return {}

    monkeypatch.setattr(audit, "auto_reconcile_retention", _blocking_reconcile)
    assert audit.start_auto_retention_scheduler() is True
    try:
        assert entered.wait(4.0), "scheduler cycle did not enter blocked section"
        time.sleep(0.05)
        result: dict = {}

        def _read_status() -> None:
            result["status"] = audit.status()
            result["health"] = audit.health()

        reader = threading.Thread(target=_read_status, daemon=True)
        reader.start()
        reader.join(2.0)
        assert not reader.is_alive(), "status/health blocked on busy _crypto_lock"
        status = result["status"]
        assert status["auto_retention_scheduler_running"] is True
        assert status["auto_retention_overdue"] is True
        assert status["auto_retention_scheduler_degraded"] is True
        assert status["healthy"] is False
        assert result["health"]["healthy"] is False
    finally:
        release.set()
        assert audit.stop_auto_retention_scheduler() is True