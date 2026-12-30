"""v0.26.0 自动对账调度运行时暂停/恢复控制测试。"""

from __future__ import annotations

import json
import random
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, utc_now
from app.main import app

STATUS_URL = "/api/v1/audit/status"
READY_URL = "/readyz"
PAUSE_URL = "/api/v1/audit/retention/auto/pause"
RESUME_URL = "/api/v1/audit/retention/auto/resume"
HMAC_KEY = "retention-control-secret"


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
        "request_id": f"retention-control-{index}",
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


def test_control_defaults_and_unavailable_without_scheduler(tmp_path: Path) -> None:
    audit = AuditLog(hmac_key=HMAC_KEY)
    status = audit.status()
    assert status["auto_retention_paused"] is False
    assert status["auto_retention_paused_at"] is None
    assert status["auto_retention_last_resumed_at"] is None
    assert status["auto_retention_pauses"] == 0
    assert status["auto_retention_resumes"] == 0

    paused = audit.pause_auto_retention_scheduler()
    assert paused["available"] is False
    assert paused["changed"] is False
    assert paused["paused"] is False
    assert paused["reason"] == "automatic retention scheduler not enabled"

    disabled = _make_audit(tmp_path, auto_interval=0)
    assert disabled.pause_auto_retention_scheduler()["available"] is False
    assert disabled.resume_auto_retention_scheduler()["available"] is False

    configured = _make_audit(tmp_path, auto_interval=30)
    not_running = configured.pause_auto_retention_scheduler()
    assert not_running["available"] is False
    assert not_running["reason"] == "automatic retention scheduler not running"
    assert configured.status()["auto_retention_pauses"] == 0


def test_pause_resume_lifecycle_metrics_idempotency_and_backoff(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(
        tmp_path,
        retention_segments=2,
        auto_interval=2,
        overdue_grace=5,
        jitter=0,
        backoff_max=10,
    )
    with audit._stats_lock:
        audit.auto_retention_consecutive_failures = 2
    assert audit.start_auto_retention_scheduler() is True
    try:
        started = audit.status()
        assert started["auto_retention_paused"] is False
        assert started["auto_retention_next_delay_seconds"] == 8.0
        assert started["auto_retention_backoff_active"] is True

        paused = audit.pause_auto_retention_scheduler()
        assert paused["available"] is True
        assert paused["changed"] is True
        assert paused["paused"] is True
        assert paused["reason"] == "paused"
        assert paused["scheduler_running"] is True
        assert paused["paused_at"]
        assert paused["last_resumed_at"] is None
        assert paused["pauses"] == 1
        assert paused["resumes"] == 0
        assert paused["next_run_at"] is None
        assert paused["next_delay_seconds"] is None
        assert paused["backoff_active"] is False
        status = audit.status()
        assert status["auto_retention_paused"] is True
        assert status["auto_retention_scheduler_running"] is True
        assert status["auto_retention_scheduler_expected"] is True
        assert status["auto_retention_scheduler_degraded"] is False
        assert status["auto_retention_overdue"] is False
        assert status["healthy"] is True
        assert status["auto_retention_next_run_at"] is None
        assert status["auto_retention_next_delay_seconds"] is None
        assert status["auto_retention_backoff_active"] is False

        paused_again = audit.pause_auto_retention_scheduler()
        assert paused_again["available"] is True
        assert paused_again["changed"] is False
        assert paused_again["reason"] == "already paused"
        assert paused_again["pauses"] == 1
        assert paused_again["paused_at"] == paused["paused_at"]

        resumed = audit.resume_auto_retention_scheduler()
        assert resumed["available"] is True
        assert resumed["changed"] is True
        assert resumed["paused"] is False
        assert resumed["reason"] == "resumed"
        assert resumed["paused_at"] is None
        assert resumed["last_resumed_at"]
        assert resumed["pauses"] == 1
        assert resumed["resumes"] == 1
        assert resumed["next_run_at"]
        assert resumed["next_delay_seconds"] == 8.0
        assert resumed["backoff_active"] is True
        status = audit.status()
        assert status["auto_retention_paused"] is False
        assert status["auto_retention_paused_at"] is None
        assert status["auto_retention_last_resumed_at"] == resumed["last_resumed_at"]
        assert status["auto_retention_next_delay_seconds"] == 8.0
        assert status["auto_retention_backoff_active"] is True
        assert status["healthy"] is True

        resumed_again = audit.resume_auto_retention_scheduler()
        assert resumed_again["available"] is True
        assert resumed_again["changed"] is False
        assert resumed_again["reason"] == "not paused"
        assert resumed_again["resumes"] == 1
    finally:
        assert audit.stop_auto_retention_scheduler() is True
    stopped = audit.status()
    assert stopped["auto_retention_paused"] is False
    assert stopped["auto_retention_paused_at"] is None
    assert stopped["auto_retention_next_run_at"] is None
    assert stopped["auto_retention_next_delay_seconds"] is None
    assert stopped["auto_retention_pauses"] == 1
    assert stopped["auto_retention_resumes"] == 1


def test_pause_interrupts_wait_and_prevents_overdue_or_execution(tmp_path: Path) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(
        tmp_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=0,
        jitter=0,
        backoff_max=0,
    )
    assert audit.start_auto_retention_scheduler() is True
    try:
        paused = audit.pause_auto_retention_scheduler()
        assert paused["available"] is True
        assert paused["changed"] is True
        assert paused["next_run_at"] is None
        time.sleep(1.6)
        status = audit.status()
        assert status["auto_retention_paused"] is True
        assert status["auto_retention_scheduler_running"] is True
        assert status["auto_retention_scheduler_degraded"] is False
        assert status["auto_retention_overdue"] is False
        assert status["healthy"] is True
        assert status["auto_retention_runs"] == 0

        resumed = audit.resume_auto_retention_scheduler()
        assert resumed["available"] is True
        assert resumed["changed"] is True
        assert resumed["next_delay_seconds"] == 1.0
        ran = _wait_for(
            lambda: audit.status() if audit.status()["auto_retention_runs"] >= 1 else {}
        )
        assert ran, "scheduler did not resume execution after resume"
        assert ran["auto_retention_paused"] is False
        assert ran["auto_retention_overdue"] is False
        assert ran["healthy"] is True
    finally:
        assert audit.stop_auto_retention_scheduler() is True


def test_pause_during_active_cycle_skips_next_schedule_until_resume(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(
        tmp_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=5,
        jitter=0,
        backoff_max=0,
    )
    entered = threading.Event()
    release = threading.Event()
    original = audit.auto_reconcile_retention

    def _blocking_reconcile():
        entered.set()
        assert release.wait(timeout=5.0)
        return original()

    audit.auto_reconcile_retention = _blocking_reconcile  # type: ignore[method-assign]
    assert audit.start_auto_retention_scheduler() is True
    try:
        assert entered.wait(timeout=5.0), "automatic cycle did not start"
        paused = audit.pause_auto_retention_scheduler()
        assert paused["available"] is True
        assert paused["changed"] is True
        assert paused["paused"] is True
        release.set()
        finished = _wait_for(
            lambda: audit.status() if audit.status()["auto_retention_runs"] >= 1 else {}
        )
        assert finished, "in-flight automatic cycle did not finish"
        time.sleep(0.3)
        time.sleep(1.2)
        held = audit.status()
        assert held["auto_retention_paused"] is True
        assert held["auto_retention_runs"] == 1
        assert held["auto_retention_next_run_at"] is None
        assert held["auto_retention_next_delay_seconds"] is None
        assert held["auto_retention_overdue"] is False
        assert held["healthy"] is True

        resumed = audit.resume_auto_retention_scheduler()
        assert resumed["available"] is True
        assert resumed["changed"] is True
        rerun = _wait_for(
            lambda: audit.status() if audit.status()["auto_retention_runs"] >= 2 else {}
        )
        assert rerun, "scheduler did not run again after resuming"
    finally:
        release.set()
        assert audit.stop_auto_retention_scheduler() is True


def test_api_pause_resume_admin_only_and_metrics(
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
        json.dumps(
            [
                {"key": "admin-key", "tenant": "ops", "role": "admin"},
                {"key": "tenant-key", "tenant": "shop", "role": "tenant"},
            ]
        ),
    )
    calls: list[tuple[float, float]] = []
    monkeypatch.setattr(
        random,
        "uniform",
        lambda low, high: (calls.append((low, high)), 2.5)[1],
    )
    admin_headers = {"X-API-Key": "admin-key"}
    tenant_headers = {"X-API-Key": "tenant-key"}

    with TestClient(app) as client:
        initial = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert initial["auto_retention_paused"] is False
        assert initial["auto_retention_pauses"] == 0
        assert initial["auto_retention_resumes"] == 0
        assert initial["auto_retention_next_delay_seconds"] == 62.5
        assert initial["auto_retention_scheduler_degraded"] is False
        assert initial["healthy"] is True

        denied = client.post(PAUSE_URL, headers=tenant_headers)
        assert denied.status_code == 403
        assert denied.json()["code"] == 1005
        assert client.post(RESUME_URL, headers=tenant_headers).status_code == 403

        paused_resp = client.post(PAUSE_URL, headers=admin_headers)
        assert paused_resp.status_code == 200
        paused = paused_resp.json()["data"]
        assert paused["available"] is True
        assert paused["changed"] is True
        assert paused["paused"] is True
        assert paused["pauses"] == 1
        assert paused["resumes"] == 0
        assert paused["paused_at"]
        assert paused["next_run_at"] is None
        assert paused["next_delay_seconds"] is None
        assert paused["backoff_active"] is False

        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_paused"] is True
        assert status["auto_retention_scheduler_running"] is True
        assert status["auto_retention_scheduler_degraded"] is False
        assert status["auto_retention_overdue"] is False
        assert status["healthy"] is True
        assert client.get(READY_URL).status_code == 200
        metrics = client.get("/metrics", headers=admin_headers).text
        assert "ecommerce_compliance_audit_auto_retention_paused 1" in metrics
        assert "ecommerce_compliance_audit_auto_retention_pauses_total 1" in metrics
        assert "ecommerce_compliance_audit_auto_retention_resumes_total 0" in metrics

        paused_again = client.post(PAUSE_URL, headers=admin_headers)
        assert paused_again.status_code == 200
        assert paused_again.json()["data"]["changed"] is False
        assert paused_again.json()["data"]["pauses"] == 1

        resumed_resp = client.post(RESUME_URL, headers=admin_headers)
        assert resumed_resp.status_code == 200
        resumed = resumed_resp.json()["data"]
        assert resumed["available"] is True
        assert resumed["changed"] is True
        assert resumed["paused"] is False
        assert resumed["paused_at"] is None
        assert resumed["last_resumed_at"]
        assert resumed["pauses"] == 1
        assert resumed["resumes"] == 1
        assert resumed["next_run_at"]
        assert resumed["next_delay_seconds"] == 62.5
        assert resumed["backoff_active"] is False
        assert len(calls) == 2
        assert calls == [(0.0, 5.0), (0.0, 5.0)]

        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_paused"] is False
        assert status["auto_retention_last_resumed_at"] == resumed["last_resumed_at"]
        assert status["auto_retention_next_delay_seconds"] == 62.5
        assert status["healthy"] is True
        metrics = client.get("/metrics", headers=admin_headers).text
        assert "ecommerce_compliance_audit_auto_retention_paused 0" in metrics
        assert "ecommerce_compliance_audit_auto_retention_pauses_total 1" in metrics
        assert "ecommerce_compliance_audit_auto_retention_resumes_total 1" in metrics

        resumed_again = client.post(RESUME_URL, headers=admin_headers)
        assert resumed_again.status_code == 200
        assert resumed_again.json()["data"]["changed"] is False
        assert resumed_again.json()["data"]["resumes"] == 1
        assert client.get("/api/v1/audit/status", headers=admin_headers).json()[
            "data"
        ]["records_written"] == 0


def test_api_pause_resume_conflict_when_auto_disabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_INTERVAL_SECONDS", "0")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "admin-key", "tenant": "ops", "role": "admin"},
                {"key": "tenant-key", "tenant": "shop", "role": "tenant"},
            ]
        ),
    )
    admin_headers = {"X-API-Key": "admin-key"}
    tenant_headers = {"X-API-Key": "tenant-key"}
    with TestClient(app) as client:
        denied = client.post(PAUSE_URL, headers=tenant_headers)
        assert denied.status_code == 403
        assert denied.json()["code"] == 1005
        for method, url in (
            ("post", PAUSE_URL),
            ("post", RESUME_URL),
        ):
            response = getattr(client, method)(url, headers=admin_headers)
            assert response.status_code == 409
            body = response.json()
            assert body["code"] == 1011
            assert "not enabled" in body["msg"]
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_scheduler_expected"] is False
        assert status["auto_retention_paused"] is False
        assert status["healthy"] is True