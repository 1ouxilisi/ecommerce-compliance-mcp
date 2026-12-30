"""v0.27.0 自动对账控制状态持久化与跨进程同步测试。"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, AuditRetentionError, utc_now
from app.main import app

STATUS_URL = "/api/v1/audit/status"
PAUSE_URL = "/api/v1/audit/retention/auto/pause"
RESUME_URL = "/api/v1/audit/retention/auto/resume"
HMAC_KEY = "retention-shared-control-secret"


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
        "AUDIT_RETENTION_AUTO_CONTROL_PATH",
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
        "request_id": f"retention-shared-{index}",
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
    control_path: Path | None = None,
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
        retention_auto_control_path=(
            str(control_path) if control_path is not None else ""
        ),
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


def _read_control(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_control(path: Path, payload: dict | str) -> None:
    if isinstance(payload, str):
        path.write_text(payload, encoding="utf-8")
    else:
        path.write_text(json.dumps(payload), encoding="utf-8")


def test_shared_control_config_defaults_validation_and_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default = AuditLog(hmac_key=HMAC_KEY)
    default_status = default.status()
    assert default_status["auto_retention_control_shared"] is False
    assert default_status["auto_retention_control_sequence"] == 0
    assert default_status["auto_retention_control_sync_errors"] == 0
    assert default_status["auto_retention_control_last_sync_error"] is None

    control_path = tmp_path / "audit-auto-control.json"
    configured = _make_audit(tmp_path, control_path=control_path)
    configured_status = configured.status()
    assert configured_status["auto_retention_control_shared"] is True
    assert configured_status["auto_retention_control_sequence"] == 0
    assert control_path.exists() is False
    assert (tmp_path / "audit-auto-control.json.lock").exists() is False

    monkeypatch.setenv("AUDIT_RETENTION_AUTO_CONTROL_PATH", f"  {control_path}  ")
    from_env = AuditLog(
        path=str(tmp_path / "env-audit.jsonl"),
        hmac_key=HMAC_KEY,
    )
    assert from_env.status()["auto_retention_control_shared"] is True
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_CONTROL_PATH", "   ")
    disabled_env = AuditLog(
        path=str(tmp_path / "env-audit-2.jsonl"),
        hmac_key=HMAC_KEY,
    )
    assert disabled_env.status()["auto_retention_control_shared"] is False

    for conflicting in ("audit.jsonl", "audit.jsonl.retention.json"):
        with pytest.raises(ValueError, match="AUDIT_RETENTION_AUTO_CONTROL_PATH"):
            AuditLog(
                path=str(tmp_path / "audit.jsonl"),
                hmac_key=HMAC_KEY,
                retention_auto_control_path=str(tmp_path / conflicting),
            )


def test_shared_pause_persists_across_restart_and_resumes(tmp_path: Path) -> None:
    _seed_segments(tmp_path)
    control_path = tmp_path / "audit-auto-control.json"
    first = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=0,
    )
    assert first.start_auto_retention_scheduler() is True
    try:
        paused = first.pause_auto_retention_scheduler()
        assert paused["available"] is True
        assert paused["changed"] is True
        assert paused["control_shared"] is True
        assert paused["control_sequence"] == 1
        state = _read_control(control_path)
        assert state["version"] == 1
        assert state["sequence"] == 1
        assert state["paused"] is True
        assert state["paused_at"] == paused["paused_at"]
        assert state["last_resumed_at"] is None
        assert state["updated_at"]
        assert (tmp_path / "audit-auto-control.json.lock").exists() is True

        again = first.pause_auto_retention_scheduler()
        assert again["changed"] is False
        assert again["reason"] == "already paused"
        assert again["control_sequence"] == 1
        assert _read_control(control_path)["sequence"] == 1
    finally:
        assert first.stop_auto_retention_scheduler() is True
    assert first.status()["auto_retention_paused"] is False
    assert _read_control(control_path)["paused"] is True

    second = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=0,
    )
    # 启动期 run_startup_retention() 会在调度启动前调用 status()；此时恢复共享
    # 暂停态不得计为运行时 pause/resume 转换。
    pre_start = second.status()
    assert pre_start["auto_retention_paused"] is True
    assert pre_start["auto_retention_control_sequence"] == 1
    assert pre_start["auto_retention_pauses"] == 0
    assert pre_start["auto_retention_resumes"] == 0
    assert second.start_auto_retention_scheduler() is True
    try:
        restored = second.status()
        assert restored["auto_retention_control_shared"] is True
        assert restored["auto_retention_control_sequence"] == 1
        assert restored["auto_retention_paused"] is True
        assert restored["auto_retention_paused_at"] == paused["paused_at"]
        assert restored["auto_retention_pauses"] == 0
        assert restored["auto_retention_scheduler_running"] is True
        assert restored["auto_retention_next_run_at"] is None
        assert restored["auto_retention_next_delay_seconds"] is None
        assert restored["healthy"] is True
        time.sleep(1.4)
        held = second.status()
        assert held["auto_retention_runs"] == 0
        assert held["auto_retention_paused"] is True
        assert held["auto_retention_overdue"] is False

        resumed = second.resume_auto_retention_scheduler()
        assert resumed["available"] is True
        assert resumed["changed"] is True
        assert resumed["reason"] == "resumed"
        assert resumed["control_shared"] is True
        assert resumed["control_sequence"] == 2
        assert resumed["pauses"] == 0
        assert resumed["resumes"] == 1
        assert resumed["paused"] is False
        assert resumed["paused_at"] is None
        assert resumed["last_resumed_at"]
        state = _read_control(control_path)
        assert state["sequence"] == 2
        assert state["paused"] is False
        assert state["paused_at"] is None
        assert state["last_resumed_at"] == resumed["last_resumed_at"]
        ran = _wait_for(
            lambda: second.status()
            if second.status()["auto_retention_runs"] >= 1
            else {}
        )
        assert ran, "restarted scheduler did not execute after persisted resume"
        assert ran["auto_retention_paused"] is False
        assert ran["healthy"] is True
    finally:
        assert second.stop_auto_retention_scheduler() is True


def test_two_audits_sync_pause_resume_through_shared_control_file(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    control_path = tmp_path / "audit-auto-control.json"
    audit_a = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=0,
    )
    audit_b = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=0,
    )
    assert audit_a.start_auto_retention_scheduler() is True
    assert audit_b.start_auto_retention_scheduler() is True
    try:
        paused = audit_a.pause_auto_retention_scheduler()
        assert paused["changed"] is True
        assert paused["control_sequence"] == 1
        synced_b = _wait_for(
            lambda: audit_b.status()
            if audit_b.status()["auto_retention_paused"] is True
            else {}
        )
        assert synced_b, "second process did not observe shared pause state"
        assert synced_b["auto_retention_control_shared"] is True
        assert synced_b["auto_retention_control_sequence"] == 1
        assert synced_b["auto_retention_pauses"] == 1
        assert synced_b["auto_retention_resumes"] == 0
        assert synced_b["auto_retention_next_run_at"] is None
        assert synced_b["healthy"] is True
        again_b = audit_b.pause_auto_retention_scheduler()
        assert again_b["changed"] is False
        assert again_b["reason"] == "already paused"
        assert again_b["control_sequence"] == 1
        time.sleep(1.4)
        held_b = audit_b.status()
        assert held_b["auto_retention_runs"] == 0
        assert held_b["auto_retention_overdue"] is False

        resumed = audit_b.resume_auto_retention_scheduler()
        assert resumed["changed"] is True
        assert resumed["reason"] == "resumed"
        assert resumed["control_sequence"] == 2
        assert resumed["pauses"] == 1
        assert resumed["resumes"] == 1
        synced_a = _wait_for(
            lambda: audit_a.status()
            if audit_a.status()["auto_retention_paused"] is False
            and audit_a.status()["auto_retention_control_sequence"] == 2
            else {}
        )
        assert synced_a, "first process did not observe shared resume state"
        assert synced_a["auto_retention_last_resumed_at"] == resumed["last_resumed_at"]
        assert synced_a["auto_retention_pauses"] == 1
        assert synced_a["auto_retention_resumes"] == 1
        assert synced_a["auto_retention_next_run_at"]
        assert synced_a["healthy"] is True
        ran_a = _wait_for(
            lambda: audit_a.status() if audit_a.status()["auto_retention_runs"] >= 1 else {}
        )
        ran_b = _wait_for(
            lambda: audit_b.status() if audit_b.status()["auto_retention_runs"] >= 1 else {}
        )
        assert ran_a and ran_b, "schedulers did not run after shared resume"
    finally:
        assert audit_a.stop_auto_retention_scheduler() is True
        assert audit_b.stop_auto_retention_scheduler() is True


def test_shared_control_corrupt_missing_and_rollback_fail_closed(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    control_path = tmp_path / "audit-auto-control.json"
    first = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=5,
    )
    assert first.start_auto_retention_scheduler() is True
    try:
        paused = first.pause_auto_retention_scheduler()
        assert paused["changed"] is True
        assert paused["control_sequence"] == 1
    finally:
        assert first.stop_auto_retention_scheduler() is True
    valid_state = _read_control(control_path)

    _write_control(control_path, "{broken-json")
    corrupt = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=5,
    )
    with pytest.raises(AuditRetentionError, match="control state invalid"):
        corrupt.start_auto_retention_scheduler()
    corrupt_status = corrupt.status()
    assert corrupt_status["auto_retention_scheduler_running"] is False
    assert corrupt_status["auto_retention_control_sequence"] == 0
    assert corrupt_status["auto_retention_control_sync_errors"] >= 1
    assert "invalid" in corrupt_status["auto_retention_control_last_sync_error"]

    malformed = dict(valid_state)
    malformed["paused"] = True
    malformed["paused_at"] = None
    _write_control(control_path, malformed)
    with pytest.raises(AuditRetentionError, match="missing paused_at"):
        corrupt.start_auto_retention_scheduler()

    _write_control(control_path, valid_state)
    restored = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=5,
    )
    assert restored.start_auto_retention_scheduler() is True
    try:
        assert restored.status()["auto_retention_paused"] is True
        assert restored.status()["auto_retention_control_sequence"] == 1

        rollback = dict(valid_state)
        rollback["sequence"] = 0
        rollback["paused"] = False
        rollback["paused_at"] = None
        _write_control(control_path, rollback)
        rolled = restored.status()
        assert rolled["auto_retention_paused"] is True
        assert rolled["auto_retention_control_sequence"] == 1
        assert rolled["auto_retention_control_sync_errors"] == 1
        assert "rollback" in rolled["auto_retention_control_last_sync_error"]
        with pytest.raises(AuditRetentionError, match="rollback"):
            restored.resume_auto_retention_scheduler()
        after_failed_resume = restored.status()
        assert after_failed_resume["auto_retention_paused"] is True
        assert after_failed_resume["auto_retention_control_sync_errors"] == 2

        _write_control(control_path, valid_state)
        assert restored.status()["auto_retention_control_sync_errors"] == 2
        control_path.unlink()
        missing = restored.status()
        assert missing["auto_retention_paused"] is True
        assert missing["auto_retention_control_sync_errors"] == 3
        assert "missing" in missing["auto_retention_control_last_sync_error"]
        with pytest.raises(AuditRetentionError, match="missing"):
            restored.pause_auto_retention_scheduler()
        assert restored.status()["auto_retention_control_sync_errors"] == 3

        _write_control(
            control_path,
            {
                "version": 1,
                "sequence": 2,
                "paused": False,
                "paused_at": None,
                "last_resumed_at": utc_now(),
                "updated_at": utc_now(),
            },
        )
        recovered = _wait_for(
            lambda: restored.status()
            if restored.status()["auto_retention_paused"] is False
            else {}
        )
        assert recovered, "scheduler did not recover after control state repair"
        assert recovered["auto_retention_control_sequence"] == 2
        assert recovered["auto_retention_control_sync_errors"] == 3
        assert recovered["auto_retention_control_last_sync_error"] is None
        assert recovered["healthy"] is True
    finally:
        assert restored.stop_auto_retention_scheduler() is True


def test_shared_control_commands_are_serialized_and_sequence_monotonic(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    control_path = tmp_path / "audit-auto-control.json"
    audit_a = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=5,
        overdue_grace=30,
    )
    audit_b = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=5,
        overdue_grace=30,
    )
    assert audit_a.start_auto_retention_scheduler() is True
    assert audit_b.start_auto_retention_scheduler() is True
    responses: list[tuple[str, dict]] = []
    errors: list[Exception] = []

    def _toggle(audit: AuditLog, name: str) -> None:
        try:
            for _ in range(4):
                responses.append((name, audit.pause_auto_retention_scheduler()))
                responses.append((name, audit.resume_auto_retention_scheduler()))
        except Exception as exc:  # pragma: no cover - 失败时由断言报告
            errors.append(exc)

    threads = [
        threading.Thread(target=_toggle, args=(audit_a, "a")),
        threading.Thread(target=_toggle, args=(audit_b, "b")),
    ]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15.0)
            assert not thread.is_alive()
        assert errors == []
        assert len(responses) == 16
        assert all(data["available"] is True for _, data in responses)
        state = _read_control(control_path)
        assert state["version"] == 1
        changed = sum(1 for _, data in responses if data["changed"] is True)
        assert changed >= 2
        assert state["sequence"] == changed
        max_seen_sequence = max(data["control_sequence"] for _, data in responses)
        assert max_seen_sequence == state["sequence"]
        final_a = _wait_for(
            lambda: audit_a.status()
            if audit_a.status()["auto_retention_control_sequence"] == state["sequence"]
            else {}
        )
        final_b = _wait_for(
            lambda: audit_b.status()
            if audit_b.status()["auto_retention_control_sequence"] == state["sequence"]
            else {}
        )
        assert final_a and final_b
        assert final_a["auto_retention_paused"] == state["paused"]
        assert final_b["auto_retention_paused"] == state["paused"]
        assert final_a["healthy"] is True
        assert final_b["healthy"] is True
    finally:
        assert audit_a.stop_auto_retention_scheduler() is True
        assert audit_b.stop_auto_retention_scheduler() is True


def test_api_shared_control_pause_resume_metrics_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "audit.jsonl"
    control_path = tmp_path / "audit-auto-control.json"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "2")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_INTERVAL_SECONDS", "60")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS", "7")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_CONTROL_PATH", str(control_path))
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
        initial = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert initial["auto_retention_control_shared"] is True
        assert initial["auto_retention_control_sequence"] == 0
        assert initial["auto_retention_control_sync_errors"] == 0
        assert initial["auto_retention_control_last_sync_error"] is None
        metrics = client.get("/metrics", headers=admin_headers).text
        assert "ecommerce_compliance_audit_auto_retention_control_shared 1" in metrics
        assert "ecommerce_compliance_audit_auto_retention_control_sequence 0" in metrics
        assert (
            "ecommerce_compliance_audit_auto_retention_control_sync_errors_total 0"
            in metrics
        )

        denied = client.post(PAUSE_URL, headers=tenant_headers)
        assert denied.status_code == 403
        assert denied.json()["code"] == 1005
        assert control_path.exists() is False

        paused_resp = client.post(PAUSE_URL, headers=admin_headers)
        assert paused_resp.status_code == 200
        paused = paused_resp.json()["data"]
        assert paused["available"] is True
        assert paused["changed"] is True
        assert paused["paused"] is True
        assert paused["control_shared"] is True
        assert paused["control_sequence"] == 1
        state = _read_control(control_path)
        assert state["sequence"] == 1
        assert state["paused"] is True
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_paused"] is True
        assert status["auto_retention_control_sequence"] == 1
        metrics = client.get("/metrics", headers=admin_headers).text
        assert "ecommerce_compliance_audit_auto_retention_paused 1" in metrics
        assert "ecommerce_compliance_audit_auto_retention_control_sequence 1" in metrics

        resumed_resp = client.post(RESUME_URL, headers=admin_headers)
        assert resumed_resp.status_code == 200
        resumed = resumed_resp.json()["data"]
        assert resumed["changed"] is True
        assert resumed["paused"] is False
        assert resumed["control_sequence"] == 2
        state = _read_control(control_path)
        assert state["sequence"] == 2
        assert state["paused"] is False
        metrics = client.get("/metrics", headers=admin_headers).text
        assert "ecommerce_compliance_audit_auto_retention_control_sequence 2" in metrics

        _write_control(control_path, "{corrupt")
        failed = client.post(PAUSE_URL, headers=admin_headers)
        assert failed.status_code == 503
        body = failed.json()
        assert body["code"] == 1010
        assert "invalid" in body["msg"]
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_paused"] is False
        assert status["auto_retention_control_sequence"] == 2
        assert status["auto_retention_control_sync_errors"] == 1
        assert "invalid" in status["auto_retention_control_last_sync_error"]
        metrics = client.get("/metrics", headers=admin_headers).text
        assert (
            "ecommerce_compliance_audit_auto_retention_control_sync_errors_total 1"
            in metrics
        )

        _write_control(
            control_path,
            {
                "version": 1,
                "sequence": 3,
                "paused": False,
                "paused_at": None,
                "last_resumed_at": resumed["last_resumed_at"],
                "updated_at": utc_now(),
            },
        )
        recovered = client.post(PAUSE_URL, headers=admin_headers)
        assert recovered.status_code == 200
        recovered_data = recovered.json()["data"]
        assert recovered_data["changed"] is True
        assert recovered_data["paused"] is True
        assert recovered_data["control_sequence"] == 4
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_sequence"] == 4
        assert status["auto_retention_control_last_sync_error"] is None
        assert status["auto_retention_control_sync_errors"] == 1
        assert status["healthy"] is True
        assert client.get("/api/v1/audit/status", headers=admin_headers).json()[
            "data"
        ]["records_written"] == 0