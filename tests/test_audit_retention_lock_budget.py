"""v0.23.0 自动保留对账统一锁超时预算与分阶段锁等待观测测试。"""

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
    AuditLockTimeoutError,
    AuditLog,
    _interprocess_lock,
    utc_now,
)
from app.main import app

STATUS_URL = "/api/v1/audit/status"
READY_URL = "/readyz"
HMAC_KEY = "retention-lock-budget-secret"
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
        "request_id": f"retention-budget-{index}",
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


def _hold_lock_for(lock, duration: float) -> threading.Thread:
    acquired = threading.Event()

    def worker() -> None:
        with lock:
            acquired.set()
            time.sleep(duration)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    assert acquired.wait(2.0), "helper thread did not acquire lock"
    return thread


def _hold_lock_until_release(lock) -> tuple[threading.Event, threading.Thread]:
    acquired = threading.Event()
    release = threading.Event()

    def worker() -> None:
        with lock:
            acquired.set()
            release.wait(15.0)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    assert acquired.wait(2.0), "helper thread did not acquire lock"
    return release, thread


def _hold_file_lock_in_subprocess(lock_path: Path) -> subprocess.Popen[str]:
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


def _wait_for(predicate, timeout: float = 8.0) -> dict:
    deadline = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < deadline:
        status = predicate()
        if status:
            return status
        time.sleep(0.05)
    return status


def test_crypto_lock_timeout_records_stage_and_recovers(tmp_path: Path) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, lock_timeout=1)
    holder = _hold_lock_for(audit._crypto_lock, 1.5)
    try:
        started = time.monotonic()
        with pytest.raises(AuditLockTimeoutError, match="lock wait timed out after 1s"):
            audit.auto_reconcile_retention()
        elapsed = time.monotonic() - started
        assert 0.8 <= elapsed < 3.0
        failed = audit.status()
        assert failed["healthy"] is False
        assert failed["auto_retention_lock_timeouts"] == 1
        assert failed["auto_retention_failures"] == 1
        assert failed["auto_retention_consecutive_failures"] == 1
        assert "lock wait timed out after 1s" in failed["auto_retention_error"]
        crypto_wait = failed["auto_retention_last_crypto_lock_wait_seconds"]
        assert crypto_wait is not None
        assert 0.8 <= crypto_wait < 3.0
        assert failed["auto_retention_last_instance_lock_wait_seconds"] is None
        assert failed["auto_retention_last_file_lock_wait_seconds"] is None
        total_wait = failed["auto_retention_last_lock_wait_seconds"]
        assert total_wait is not None
        assert crypto_wait <= total_wait + 0.05
    finally:
        holder.join(3.0)

    result = audit.auto_reconcile_retention()
    assert result["available"] is True
    assert result["lock_wait_seconds"] is not None
    recovered = audit.status()
    assert recovered["healthy"] is True
    assert recovered["auto_retention_lock_timeouts"] == 1
    assert recovered["auto_retention_runs"] == 2
    assert recovered["auto_retention_failures"] == 1
    assert recovered["auto_retention_consecutive_failures"] == 0
    assert recovered["auto_retention_error"] is None
    stages = [
        recovered["auto_retention_last_crypto_lock_wait_seconds"],
        recovered["auto_retention_last_instance_lock_wait_seconds"],
        recovered["auto_retention_last_file_lock_wait_seconds"],
    ]
    assert all(isinstance(value, float) and value >= 0.0 for value in stages)
    assert sum(stages) <= recovered["auto_retention_last_lock_wait_seconds"] + 0.05
    assert audit.verify()["valid"] is True


def test_instance_lock_timeout_uses_remaining_budget(tmp_path: Path) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, lock_timeout=1)
    holder = _hold_lock_for(audit._lock, 1.5)
    try:
        started = time.monotonic()
        with pytest.raises(AuditLockTimeoutError, match="lock wait timed out after 1s"):
            audit.auto_reconcile_retention()
        elapsed = time.monotonic() - started
        assert 0.8 <= elapsed < 3.0
        failed = audit.status()
        assert failed["auto_retention_lock_timeouts"] == 1
        assert failed["auto_retention_failures"] == 1
        crypto_wait = failed["auto_retention_last_crypto_lock_wait_seconds"]
        instance_wait = failed["auto_retention_last_instance_lock_wait_seconds"]
        assert crypto_wait is not None and crypto_wait < 0.5
        assert instance_wait is not None
        assert 0.7 <= instance_wait < 3.0
        assert failed["auto_retention_last_file_lock_wait_seconds"] is None
        total_wait = failed["auto_retention_last_lock_wait_seconds"]
        assert total_wait is not None
        assert instance_wait <= total_wait + 0.05
    finally:
        holder.join(3.0)


def test_shared_budget_limits_file_lock_wait_after_crypto_wait(tmp_path: Path) -> None:
    log_path = _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, lock_timeout=1)
    lock_path = log_path.with_name(log_path.name + ".lock")
    holder = _hold_file_lock_in_subprocess(lock_path)
    crypto_thread = _hold_lock_for(audit._crypto_lock, 0.5)
    try:
        started = time.monotonic()
        with pytest.raises(AuditLockTimeoutError, match="lock wait timed out after 1s"):
            audit.auto_reconcile_retention()
        elapsed = time.monotonic() - started
        assert 0.8 <= elapsed < 2.5
        failed = audit.status()
        assert failed["auto_retention_lock_timeouts"] == 1
        crypto_wait = failed["auto_retention_last_crypto_lock_wait_seconds"]
        file_wait = failed["auto_retention_last_file_lock_wait_seconds"]
        assert crypto_wait is not None and crypto_wait >= 0.35
        assert file_wait is not None and file_wait < 0.8
        assert failed["auto_retention_last_lock_wait_seconds"] < 1.8
    finally:
        crypto_thread.join(3.0)
        _stop_holder(holder)
    recovered = audit.auto_reconcile_retention()
    assert recovered["available"] is True
    assert audit.status()["healthy"] is True


def test_zero_lock_timeout_disables_timeout_for_in_process_locks(tmp_path: Path) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, lock_timeout=0)
    release, holder = _hold_lock_until_release(audit._crypto_lock)
    timer = threading.Timer(0.4, release.set)
    timer.start()
    try:
        result = audit.auto_reconcile_retention()
        assert result["available"] is True
        status = audit.status()
        assert status["healthy"] is True
        assert status["auto_retention_lock_timeouts"] == 0
        assert status["auto_retention_failures"] == 0
        assert status["auto_retention_last_crypto_lock_wait_seconds"] >= 0.3
        assert status["auto_retention_last_lock_wait_seconds"] >= 0.3
    finally:
        timer.cancel()
        release.set()
        holder.join(3.0)

    release, holder = _hold_lock_until_release(audit._lock)
    timer = threading.Timer(0.4, release.set)
    timer.start()
    try:
        result = audit.auto_reconcile_retention()
        assert result["available"] is True
        status = audit.status()
        assert status["healthy"] is True
        assert status["auto_retention_lock_timeouts"] == 0
        assert status["auto_retention_last_instance_lock_wait_seconds"] >= 0.3
        assert status["auto_retention_last_lock_wait_seconds"] >= 0.3
    finally:
        timer.cancel()
        release.set()
        holder.join(3.0)
    assert audit.verify()["valid"] is True


def test_scheduler_times_out_crypto_lock_then_recovers(tmp_path: Path) -> None:
    _seed_segments(tmp_path)
    audit = _make_audit(
        tmp_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=60,
        lock_timeout=1,
    )
    release, holder = _hold_lock_until_release(audit._crypto_lock)
    assert audit.start_auto_retention_scheduler() is True
    try:
        failed = _wait_for(
            lambda: audit.status()
            if audit.status()["auto_retention_lock_timeouts"] >= 1
            and audit.status()["auto_retention_failures"] >= 1
            else {},
            timeout=7.0,
        )
        assert failed, "scheduler did not record an in-process lock timeout"
        assert failed["healthy"] is False
        assert failed["auto_retention_scheduler_running"] is True
        assert failed["auto_retention_scheduler_degraded"] is False
        assert failed["auto_retention_overdue"] is False
        assert failed["auto_retention_last_crypto_lock_wait_seconds"] >= 0.8
        assert failed["auto_retention_last_instance_lock_wait_seconds"] is None
        assert failed["auto_retention_last_file_lock_wait_seconds"] is None
        assert failed["auto_retention_consecutive_failures"] >= 1

        release.set()
        recovered = _wait_for(
            lambda: audit.status()
            if audit.status()["healthy"] is True
            and audit.status()["auto_retention_consecutive_failures"] == 0
            and audit.status()["auto_retention_error"] is None
            else {},
            timeout=8.0,
        )
        assert recovered, "scheduler did not recover after crypto lock release"
        assert recovered["auto_retention_lock_timeouts"] >= 1
        assert recovered["auto_retention_last_crypto_lock_wait_seconds"] is not None
        assert recovered["auto_retention_last_instance_lock_wait_seconds"] is not None
        assert recovered["auto_retention_last_file_lock_wait_seconds"] is not None
        assert recovered["auto_retention_last_lock_wait_seconds"] < 1.0
        assert audit.verify()["valid"] is True
    finally:
        release.set()
        holder.join(3.0)
        assert audit.stop_auto_retention_scheduler() is True


def test_api_stage_wait_status_and_metrics(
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
        assert status["auto_retention_lock_timeout_seconds"] == 9
        assert status["auto_retention_last_crypto_lock_wait_seconds"] is None
        assert status["auto_retention_last_instance_lock_wait_seconds"] is None
        assert status["auto_retention_last_file_lock_wait_seconds"] is None
        assert status["healthy"] is True
        assert client.get(READY_URL).status_code == 200

        metrics = client.get("/metrics", headers=headers).text
        assert (
            "ecommerce_compliance_audit_auto_retention_last_crypto_lock_wait_seconds 0.000000"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_last_instance_lock_wait_seconds 0.000000"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_last_file_lock_wait_seconds 0.000000"
            in metrics
        )

        result = client.app.state.audit.auto_reconcile_retention()
        assert result["available"] is True
        after = client.get(STATUS_URL, headers=headers).json()["data"]
        assert after["healthy"] is True
        assert after["auto_retention_last_crypto_lock_wait_seconds"] is not None
        assert after["auto_retention_last_instance_lock_wait_seconds"] is not None
        assert after["auto_retention_last_file_lock_wait_seconds"] is not None
        metrics_after = client.get("/metrics", headers=headers).text
        for metric_name in (
            "ecommerce_compliance_audit_auto_retention_last_crypto_lock_wait_seconds",
            "ecommerce_compliance_audit_auto_retention_last_instance_lock_wait_seconds",
            "ecommerce_compliance_audit_auto_retention_last_file_lock_wait_seconds",
        ):
            line = next(
                line
                for line in metrics_after.splitlines()
                if line.startswith(metric_name + " ")
            )
            assert float(line.rsplit(" ", 1)[1]) >= 0.0