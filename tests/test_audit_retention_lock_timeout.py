"""v0.22.0 自动保留对账有界锁等待与锁竞争观测测试。"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import (
    DEFAULT_AUTO_RETENTION_LOCK_TIMEOUT_SECONDS,
    AuditLockTimeoutError,
    AuditLog,
    _interprocess_lock,
    utc_now,
)
from app.main import app

STATUS_URL = "/api/v1/audit/status"
READY_URL = "/readyz"
HMAC_KEY = "retention-lock-timeout-secret"
REPO_ROOT = Path(__file__).resolve().parents[1]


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
        "request_id": f"retention-lock-{index}",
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
    overdue_grace: int = 60,
    lock_timeout: int = 1,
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
        retention_auto_lock_timeout_seconds=lock_timeout,
    )


def _seed_segments(directory: Path, count: int = 6) -> Path:
    audit = _make_audit(directory, retention_segments=8, auto_interval=0, lock_timeout=1)
    for index in range(count):
        assert audit.record(_entry(index)) is True
    return directory / "audit.jsonl"


def _wait_for(predicate, timeout: float = 7.0) -> dict:
    deadline = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < deadline:
        status = predicate()
        if status:
            return status
        time.sleep(0.05)
    return status


def _hold_lock_in_subprocess(lock_path: Path) -> subprocess.Popen[str]:
    script = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from app.audit import _interprocess_lock\n"
        "with _interprocess_lock(Path(sys.argv[1])):\n"
        "    print('LOCKED', flush=True)\n"
        "    time.sleep(60)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script, str(lock_path)],
        cwd=str(REPO_ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    line = proc.stdout.readline().strip()
    if line != "LOCKED":
        stderr = proc.stderr.read() if proc.stderr else ""
        _stop_holder(proc)
        raise AssertionError(f"lock holder failed: stdout={line!r} stderr={stderr[-500:]}")
    return proc


def _stop_holder(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass


def test_lock_timeout_defaults_and_env_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    audit = AuditLog(hmac_key=HMAC_KEY)
    status = audit.status()
    assert (
        status["auto_retention_lock_timeout_seconds"]
        == DEFAULT_AUTO_RETENTION_LOCK_TIMEOUT_SECONDS
        == 30
    )
    assert status["auto_retention_lock_timeouts"] == 0
    assert status["auto_retention_last_lock_wait_seconds"] is None
    assert status["healthy"] is True

    monkeypatch.setenv("AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS", "7")
    assert AuditLog(hmac_key=HMAC_KEY).auto_retention_lock_timeout_seconds == 7
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS", "")
    assert (
        AuditLog(hmac_key=HMAC_KEY).auto_retention_lock_timeout_seconds
        == DEFAULT_AUTO_RETENTION_LOCK_TIMEOUT_SECONDS
    )
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS", "not-a-number")
    assert AuditLog(hmac_key=HMAC_KEY).auto_retention_lock_timeout_seconds == 0
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS", "0")
    disabled = AuditLog(hmac_key=HMAC_KEY)
    assert disabled.auto_retention_lock_timeout_seconds == 0
    assert disabled.status()["auto_retention_lock_timeout_seconds"] == 0


def test_interprocess_lock_zero_attempt_timeout(tmp_path: Path) -> None:
    lock_path = tmp_path / "audit.jsonl.lock"
    holder = _hold_lock_in_subprocess(lock_path)
    try:
        started = time.monotonic()
        with pytest.raises(AuditLockTimeoutError, match="lock wait timed out after 0s"):
            with _interprocess_lock(lock_path, timeout_seconds=0):
                pass
        assert time.monotonic() - started < 1.0
    finally:
        _stop_holder(holder)


def test_lock_wait_timeout_records_failure_then_recovers(tmp_path: Path) -> None:
    log_path = _seed_segments(tmp_path)
    manifest_path = tmp_path / "audit.jsonl.retention.json"
    manifest_before = manifest_path.read_bytes() if manifest_path.exists() else None
    audit = _make_audit(tmp_path, retention_segments=2, lock_timeout=1)
    lock_path = log_path.with_name(log_path.name + ".lock")
    holder = _hold_lock_in_subprocess(lock_path)
    try:
        started = time.monotonic()
        with pytest.raises(AuditLockTimeoutError, match="lock wait timed out after 1s"):
            audit.auto_reconcile_retention()
        elapsed = time.monotonic() - started
        assert 0.8 <= elapsed < 4.0

        failed = audit.status()
        assert failed["healthy"] is False
        assert failed["auto_retention_lock_timeout_seconds"] == 1
        assert failed["auto_retention_lock_timeouts"] == 1
        assert failed["auto_retention_runs"] == 1
        assert failed["auto_retention_failures"] == 1
        assert failed["auto_retention_consecutive_failures"] == 1
        assert failed["auto_retention_checked"] is True
        assert "lock wait timed out after 1s" in failed["auto_retention_error"]
        assert failed["auto_retention_last_lock_wait_seconds"] is not None
        assert 0.8 <= failed["auto_retention_last_lock_wait_seconds"] < 4.0
        assert audit.health()["healthy"] is False
        assert (manifest_path.read_bytes() if manifest_path.exists() else None) == manifest_before
    finally:
        _stop_holder(holder)

    result = audit.auto_reconcile_retention()
    recovered = audit.status()
    assert result["available"] is True
    assert result["reason"] == "ok"
    assert result["lock_wait_seconds"] is not None
    assert result["lock_wait_seconds"] < 1.0
    assert recovered["healthy"] is True
    assert recovered["auto_retention_lock_timeouts"] == 1
    assert recovered["auto_retention_runs"] == 2
    assert recovered["auto_retention_failures"] == 1
    assert recovered["auto_retention_consecutive_failures"] == 0
    assert recovered["auto_retention_error"] is None
    assert recovered["auto_retention_last_lock_wait_seconds"] is not None
    assert recovered["auto_retention_last_lock_wait_seconds"] < 1.0
    assert manifest_path.exists()
    assert audit.verify()["valid"] is True


def test_zero_lock_timeout_disables_timeout_and_waits(tmp_path: Path) -> None:
    log_path = _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, lock_timeout=0)
    assert audit.auto_retention_lock_timeout_seconds == 0
    lock_path = log_path.with_name(log_path.name + ".lock")
    holder = _hold_lock_in_subprocess(lock_path)
    timer = threading.Timer(0.4, lambda: _stop_holder(holder))
    timer.start()
    try:
        result = audit.auto_reconcile_retention()
        wait_seconds = result["lock_wait_seconds"]
        assert wait_seconds is not None
        assert 0.25 <= wait_seconds < 3.0
        status = audit.status()
        assert status["healthy"] is True
        assert status["auto_retention_runs"] == 1
        assert status["auto_retention_failures"] == 0
        assert status["auto_retention_lock_timeouts"] == 0
        assert status["auto_retention_error"] is None
        assert status["auto_retention_last_lock_wait_seconds"] == wait_seconds
        assert audit.verify()["valid"] is True
    finally:
        timer.cancel()
        _stop_holder(holder)


def test_lock_wait_within_timeout_records_wait_and_succeeds(tmp_path: Path) -> None:
    log_path = _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, lock_timeout=3)
    lock_path = log_path.with_name(log_path.name + ".lock")
    holder = _hold_lock_in_subprocess(lock_path)
    timer = threading.Timer(0.4, lambda: _stop_holder(holder))
    timer.start()
    try:
        result = audit.auto_reconcile_retention()
        wait_seconds = result["lock_wait_seconds"]
        assert wait_seconds is not None
        assert 0.25 <= wait_seconds < 3.0
        status = audit.status()
        assert status["healthy"] is True
        assert status["auto_retention_runs"] == 1
        assert status["auto_retention_failures"] == 0
        assert status["auto_retention_consecutive_failures"] == 0
        assert status["auto_retention_lock_timeouts"] == 0
        assert status["auto_retention_error"] is None
        assert status["auto_retention_last_lock_wait_seconds"] == wait_seconds
    finally:
        timer.cancel()
        _stop_holder(holder)


def test_scheduler_times_out_lock_then_recovers_on_next_cycle(tmp_path: Path) -> None:
    log_path = _seed_segments(tmp_path)
    audit = _make_audit(
        tmp_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=60,
        lock_timeout=1,
    )
    lock_path = log_path.with_name(log_path.name + ".lock")
    holder = _hold_lock_in_subprocess(lock_path)
    assert audit.start_auto_retention_scheduler() is True
    try:
        failed = _wait_for(
            lambda: audit.status()
            if audit.status()["auto_retention_lock_timeouts"] >= 1
            and audit.status()["auto_retention_failures"] >= 1
            else {},
            timeout=7.0,
        )
        assert failed, "scheduler did not record a lock wait timeout"
        assert failed["auto_retention_lock_timeout_seconds"] == 1
        assert failed["auto_retention_scheduler_running"] is True
        assert failed["auto_retention_scheduler_expected"] is True
        assert failed["auto_retention_scheduler_degraded"] is False
        assert failed["auto_retention_overdue"] is False
        assert failed["auto_retention_consecutive_failures"] >= 1
        assert "lock wait timed out after 1s" in failed["auto_retention_error"]
        assert failed["auto_retention_last_duration_seconds"] is not None
        assert failed["auto_retention_last_duration_seconds"] >= 0.8
        assert failed["auto_retention_last_lock_wait_seconds"] is not None
        assert failed["auto_retention_last_lock_wait_seconds"] >= 0.8
        assert failed["healthy"] is False

        _stop_holder(holder)
        recovered = _wait_for(
            lambda: audit.status()
            if audit.status()["healthy"] is True
            and audit.status()["auto_retention_consecutive_failures"] == 0
            and audit.status()["auto_retention_error"] is None
            else {},
            timeout=8.0,
        )
        assert recovered, "scheduler did not recover after lock release"
        assert recovered["auto_retention_lock_timeouts"] >= 1
        assert recovered["auto_retention_failures"] >= 1
        assert recovered["auto_retention_scheduler_running"] is True
        assert recovered["auto_retention_last_lock_wait_seconds"] is not None
        assert recovered["auto_retention_last_lock_wait_seconds"] < 1.0
        assert recovered["auto_retention_error"] is None
        assert audit.verify()["valid"] is True
        assert (tmp_path / "audit.jsonl.retention.json").exists()
    finally:
        _stop_holder(holder)
        assert audit.stop_auto_retention_scheduler() is True


def test_api_lock_timeout_status_and_metrics(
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
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS", "9")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "admin-key", "tenant": "ops", "role": "admin"}]),
    )
    headers = {"X-API-Key": "admin-key"}

    with TestClient(app) as client:
        status = client.get(STATUS_URL, headers=headers).json()["data"]
        assert status["auto_retention_scheduler_running"] is True
        assert status["auto_retention_lock_timeout_seconds"] == 9
        assert status["auto_retention_lock_timeouts"] == 0
        assert status["auto_retention_last_lock_wait_seconds"] is None
        assert status["healthy"] is True
        assert client.get(READY_URL).status_code == 200

        metrics = client.get("/metrics", headers=headers).text
        assert "ecommerce_compliance_audit_auto_retention_lock_timeout_seconds 9" in metrics
        assert "ecommerce_compliance_audit_auto_retention_lock_timeouts_total 0" in metrics
        assert "ecommerce_compliance_audit_auto_retention_last_lock_wait_seconds 0.000000" in metrics