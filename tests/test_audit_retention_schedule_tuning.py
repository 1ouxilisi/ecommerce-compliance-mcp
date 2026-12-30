"""v0.24.0 自动对账调度抖动与连续失败指数退避测试。"""

from __future__ import annotations

import json
import random
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, utc_now
from app.main import app

STATUS_URL = "/api/v1/audit/status"
READY_URL = "/readyz"
HMAC_KEY = "retention-schedule-tuning-secret"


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
        "request_id": f"retention-schedule-{index}",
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
    auto_interval: int = 0,
    overdue_grace: int = 30,
    jitter: int = 0,
    backoff_max: int = 0,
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
        retention_auto_jitter_seconds=jitter,
        retention_auto_backoff_max_seconds=backoff_max,
    )


def _seed_segments(directory: Path, count: int = 6) -> Path:
    audit = _make_audit(directory, retention_segments=8)
    for index in range(count):
        assert audit.record(_entry(index)) is True
    return directory / "audit.jsonl"


def _wait_for(predicate, timeout: float = 8.0) -> dict:
    deadline = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < deadline:
        status = predicate()
        if status:
            return status
        time.sleep(0.05)
    return status


def test_schedule_tuning_defaults_and_env_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    audit = AuditLog(hmac_key=HMAC_KEY)
    status = audit.status()
    assert status["auto_retention_jitter_seconds"] == 0
    assert status["auto_retention_backoff_max_seconds"] == 0
    assert status["auto_retention_next_delay_seconds"] is None
    assert status["auto_retention_last_jitter_seconds"] is None
    assert status["auto_retention_backoff_active"] is False

    monkeypatch.setenv("AUDIT_RETENTION_AUTO_JITTER_SECONDS", "9")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_BACKOFF_MAX_SECONDS", "180")
    from_env = AuditLog(hmac_key=HMAC_KEY)
    assert from_env.auto_retention_jitter_seconds == 9
    assert from_env.auto_retention_backoff_max_seconds == 180

    monkeypatch.setenv("AUDIT_RETENTION_AUTO_JITTER_SECONDS", "")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_BACKOFF_MAX_SECONDS", "not-a-number")
    invalid = AuditLog(hmac_key=HMAC_KEY)
    assert invalid.auto_retention_jitter_seconds == 0
    assert invalid.auto_retention_backoff_max_seconds == 0

    override = AuditLog(
        hmac_key=HMAC_KEY,
        retention_auto_jitter_seconds=7,
        retention_auto_backoff_max_seconds=90,
    )
    assert override.auto_retention_jitter_seconds == 7
    assert override.auto_retention_backoff_max_seconds == 90


def test_schedule_delay_formula_backoff_cap_and_jitter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit = _make_audit(
        tmp_path, auto_interval=2, jitter=0, backoff_max=10
    )
    assert audit._compute_auto_retention_delay() == (2.0, 0.0, False)

    expected = {
        1: 4.0,
        2: 8.0,
        3: 10.0,
        4: 10.0,
        10000: 10.0,
    }
    for failures, delay in expected.items():
        with audit._stats_lock:
            audit.auto_retention_consecutive_failures = failures
        assert audit._compute_auto_retention_delay() == (delay, 0.0, True)

    capped_below_interval = _make_audit(
        tmp_path, auto_interval=2, jitter=0, backoff_max=1
    )
    with capped_below_interval._stats_lock:
        capped_below_interval.auto_retention_consecutive_failures = 3
    assert capped_below_interval._compute_auto_retention_delay() == (
        2.0,
        0.0,
        True,
    )

    backoff_disabled = _make_audit(
        tmp_path, auto_interval=2, jitter=0, backoff_max=0
    )
    with backoff_disabled._stats_lock:
        backoff_disabled.auto_retention_consecutive_failures = 3
    assert backoff_disabled._compute_auto_retention_delay() == (
        2.0,
        0.0,
        False,
    )

    calls: list[tuple[float, float]] = []

    def _fake_uniform(low: float, high: float) -> float:
        calls.append((low, high))
        return 2.5

    monkeypatch.setattr(random, "uniform", _fake_uniform)
    jittered = _make_audit(tmp_path, auto_interval=2, jitter=4, backoff_max=10)
    assert jittered._compute_auto_retention_delay() == (4.5, 2.5, False)
    with jittered._stats_lock:
        jittered.auto_retention_consecutive_failures = 2
    assert jittered._compute_auto_retention_delay() == (10.5, 2.5, True)
    assert calls == [(0.0, 4.0), (0.0, 4.0)]

    disabled = _make_audit(
        tmp_path, auto_interval=0, jitter=4, backoff_max=10
    )
    assert disabled._compute_auto_retention_delay() == (0.0, 0.0, False)


def test_scheduler_start_applies_jitter_and_stop_clears_delay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(
        tmp_path,
        retention_segments=2,
        auto_interval=30,
        overdue_grace=5,
        jitter=5,
        backoff_max=120,
    )
    calls: list[tuple[float, float]] = []

    def _fake_uniform(low: float, high: float) -> float:
        calls.append((low, high))
        return 3.25

    monkeypatch.setattr(random, "uniform", _fake_uniform)
    assert audit.start_auto_retention_scheduler() is True
    try:
        started = audit.status()
        assert started["auto_retention_jitter_seconds"] == 5
        assert started["auto_retention_backoff_max_seconds"] == 120
        assert started["auto_retention_next_run_at"]
        assert started["auto_retention_next_delay_seconds"] == 33.25
        assert started["auto_retention_last_jitter_seconds"] == 3.25
        assert started["auto_retention_backoff_active"] is False
        assert started["auto_retention_overdue"] is False
        assert calls == [(0.0, 5.0)]
    finally:
        assert audit.stop_auto_retention_scheduler() is True
    stopped = audit.status()
    assert stopped["auto_retention_next_run_at"] is None
    assert stopped["auto_retention_next_delay_seconds"] is None
    assert stopped["auto_retention_backoff_active"] is False
    assert stopped["auto_retention_last_jitter_seconds"] == 3.25


def test_scheduler_backoff_after_failure_and_reset_on_success(tmp_path: Path) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(
        tmp_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=30,
        jitter=0,
        backoff_max=8,
    )
    audit.retention_error = "forced retention error"
    assert audit.start_auto_retention_scheduler() is True
    try:
        failed = _wait_for(
            lambda: audit.status()
            if audit.status()["auto_retention_failures"] >= 1
            and audit.status()["auto_retention_backoff_active"]
            else {}
        )
        assert failed, "scheduler did not apply backoff after failure"
        assert failed["auto_retention_runs"] == 1
        assert failed["auto_retention_failures"] == 1
        assert failed["auto_retention_consecutive_failures"] == 1
        assert failed["auto_retention_next_delay_seconds"] == 2.0
        assert failed["auto_retention_last_jitter_seconds"] == 0.0
        assert failed["auto_retention_backoff_active"] is True
        assert failed["auto_retention_overdue"] is False
        assert failed["healthy"] is False

        audit.retention_error = None
        recovered = _wait_for(
            lambda: audit.status()
            if audit.status()["auto_retention_runs"] >= 2
            and audit.status()["auto_retention_consecutive_failures"] == 0
            else {}
        )
        assert recovered, "scheduler did not recover after failure cleared"
        assert recovered["auto_retention_failures"] == 1
        assert recovered["auto_retention_next_delay_seconds"] == 1.0
        assert recovered["auto_retention_backoff_active"] is False
        assert recovered["auto_retention_overdue"] is False
        assert recovered["healthy"] is True
        assert audit.verify()["valid"] is True
    finally:
        assert audit.stop_auto_retention_scheduler() is True


def test_schedule_next_run_records_delay_and_backoff(
    tmp_path: Path,
) -> None:
    audit = _make_audit(tmp_path, auto_interval=1, jitter=5, backoff_max=8)
    audit._schedule_auto_retention_next_run(
        8.0, jitter_seconds=4.1234567, backoff_active=True
    )
    status = audit.status()
    assert status["auto_retention_next_delay_seconds"] == 8.0
    assert status["auto_retention_last_jitter_seconds"] == 4.123457
    assert status["auto_retention_backoff_active"] is True
    assert status["auto_retention_next_run_at"]
    audit._clear_auto_retention_next_run()
    cleared = audit.status()
    assert cleared["auto_retention_next_delay_seconds"] is None
    assert cleared["auto_retention_backoff_active"] is False
    assert cleared["auto_retention_last_jitter_seconds"] == 4.123457


def test_api_schedule_tuning_status_and_metrics(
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
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS", "7")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_JITTER_SECONDS", "5")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_BACKOFF_MAX_SECONDS", "120")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "admin-key", "tenant": "ops", "role": "admin"}]),
    )
    monkeypatch.setattr(random, "uniform", lambda low, high: 2.5)
    headers = {"X-API-Key": "admin-key"}

    with TestClient(app) as client:
        status = client.get(STATUS_URL, headers=headers).json()["data"]
        assert status["auto_retention_interval_seconds"] == 60
        assert status["auto_retention_jitter_seconds"] == 5
        assert status["auto_retention_backoff_max_seconds"] == 120
        assert status["auto_retention_next_delay_seconds"] == 62.5
        assert status["auto_retention_last_jitter_seconds"] == 2.5
        assert status["auto_retention_backoff_active"] is False
        assert status["auto_retention_next_run_at"]
        assert status["auto_retention_overdue"] is False
        assert status["healthy"] is True
        assert client.get(READY_URL).status_code == 200

        metrics = client.get("/metrics", headers=headers).text
        assert "ecommerce_compliance_audit_auto_retention_jitter_seconds 5" in metrics
        assert "ecommerce_compliance_audit_auto_retention_backoff_max_seconds 120" in metrics
        assert "ecommerce_compliance_audit_auto_retention_next_delay_seconds 62.500000" in metrics
        assert "ecommerce_compliance_audit_auto_retention_last_jitter_seconds 2.500000" in metrics
        assert "ecommerce_compliance_audit_auto_retention_backoff_active 0" in metrics