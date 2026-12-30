"""v0.21.0 审计保留周期自动对账（AUDIT_RETENTION_AUTO_INTERVAL_SECONDS）测试。"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, AuditRetentionError, utc_now
from app.main import app

STATUS_URL = "/api/v1/audit/status"
VERIFY_URL = "/api/v1/audit/verify"
READY_URL = "/readyz"
HMAC_KEY = "retention-auto-secret"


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
        "request_id": f"retention-auto-{index}",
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


def _manifest_path(log_path: Path) -> Path:
    return log_path.with_name(log_path.name + ".retention.json")


def _archive_paths(directory: Path) -> list[Path]:
    prefix = "audit.jsonl."
    items: list[tuple[int, Path]] = []
    for path in directory.iterdir():
        if not path.is_file() or not path.name.startswith(prefix):
            continue
        suffix = path.name[len(prefix) :]
        if suffix.isdigit() and len(suffix) == 8:
            items.append((int(suffix), path))
    return [path for _, path in sorted(items)]


def _make_audit(
    directory: Path,
    *,
    retention_segments: int = 8,
    auto_interval: int = 0,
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
    )


def _seed_segments(directory: Path, count: int = 6) -> tuple[AuditLog, Path]:
    audit = _make_audit(directory, retention_segments=8)
    for index in range(count):
        assert audit.record(_entry(index)) is True
    assert len(_archive_paths(directory)) >= 3
    return audit, directory / "audit.jsonl"


def test_auto_retention_defaults_disabled_and_unconfigured_path() -> None:
    audit = AuditLog(hmac_key=HMAC_KEY)
    status = audit.status()
    assert status["auto_retention_enabled"] is False
    assert status["auto_retention_interval_seconds"] == 0
    assert status["auto_retention_scheduler_running"] is False
    assert status["auto_retention_runs"] == 0
    assert status["auto_retention_failures"] == 0
    assert status["auto_retention_consecutive_failures"] == 0
    assert status["auto_retention_error"] is None
    assert audit.start_auto_retention_scheduler() is False
    assert audit.stop_auto_retention_scheduler() is True

    unconfigured = AuditLog(hmac_key=HMAC_KEY, retention_auto_interval_seconds=1)
    assert unconfigured.start_auto_retention_scheduler() is False
    result = unconfigured.auto_reconcile_retention()
    assert result["available"] is False
    assert result["reason"] == "audit path not configured"
    assert result["before_plan"] is None
    assert result["after_plan"] is None
    unconfigured_status = unconfigured.status()
    assert unconfigured_status["auto_retention_checked"] is False
    assert unconfigured_status["auto_retention_runs"] == 0
    assert unconfigured_status["auto_retention_error"] is None


def test_auto_reconcile_prunes_and_is_idempotent_without_touching_manual_stats(
    tmp_path: Path,
) -> None:
    seed, log_path = _seed_segments(tmp_path)
    archives_before = _archive_paths(tmp_path)
    last_seq_before = seed.verify()["last_seq"]
    audit = _make_audit(tmp_path, retention_segments=2, auto_interval=5)
    manifest_path = _manifest_path(log_path)

    result = audit.auto_reconcile_retention()
    assert result["available"] is True
    assert result["reason"] == "ok"
    assert result["changed"] is True
    assert result["manifest_updated"] is True
    assert result["pruned_segments"] == len(archives_before) - 2
    assert result["pruned_segment_names"] == [p.name for p in archives_before[:-2]]
    assert result["after_plan"]["keep_segments"] == [
        p.name for p in archives_before[-2:]
    ]
    assert [p.name for p in _archive_paths(tmp_path)] == [
        p.name for p in archives_before[-2:]
    ]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["policy_segments"] == 2
    assert audit.verify()["valid"] is True
    assert audit.verify()["last_seq"] == last_seq_before

    status = audit.status()
    assert status["healthy"] is True
    assert status["auto_retention_enabled"] is True
    assert status["auto_retention_interval_seconds"] == 5
    assert status["auto_retention_runs"] == 1
    assert status["auto_retention_failures"] == 0
    assert status["auto_retention_consecutive_failures"] == 0
    assert status["auto_retention_checked"] is True
    assert status["auto_retention_checked_at"]
    assert status["auto_retention_succeeded_at"]
    assert status["auto_retention_changed"] is True
    assert status["auto_retention_pruned_segments"] == result["pruned_segments"]
    assert status["auto_retention_pruned_bytes"] == result["pruned_bytes"]
    assert status["auto_retention_manifest_updated"] is True
    assert status["auto_retention_manifest_updates"] == 1
    assert status["auto_retention_error"] is None
    assert status["manual_retention_checked"] is False
    assert status["manual_retention_pruned_segments"] == 0
    assert status["manual_retention_error"] is None
    assert status["records_written"] == 0

    manifest_bytes = manifest_path.read_bytes()
    manifest_mtime = manifest_path.stat().st_mtime_ns
    second = audit.auto_reconcile_retention()
    assert second["available"] is True
    assert second["changed"] is False
    assert second["manifest_updated"] is False
    assert second["pruned_segments"] == 0
    assert second["pruned_bytes"] == 0
    assert manifest_path.read_bytes() == manifest_bytes
    assert manifest_path.stat().st_mtime_ns == manifest_mtime
    second_status = audit.status()
    assert second_status["auto_retention_runs"] == 2
    assert second_status["auto_retention_changed"] is False
    assert second_status["auto_retention_pruned_segments"] == 0
    assert second_status["auto_retention_manifest_updated"] is False
    assert second_status["auto_retention_manifest_updates"] == 1
    assert second_status["manual_retention_checked"] is False


def test_auto_reconcile_corrupt_manifest_fails_closed_then_recovers(tmp_path: Path) -> None:
    _, log_path = _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, auto_interval=5)
    manifest_path = _manifest_path(log_path)
    # 首次自动对账建立合法签名清单，再注入损坏清单。
    first = audit.auto_reconcile_retention()
    assert first["changed"] is True
    original = manifest_path.read_bytes()

    manifest_path.write_text("not-json\n", encoding="utf-8")
    with pytest.raises(AuditRetentionError, match="retention manifest invalid"):
        audit.auto_reconcile_retention()
    degraded = audit.status()
    assert degraded["healthy"] is False
    assert degraded["auto_retention_checked"] is True
    assert degraded["auto_retention_runs"] == 2
    assert degraded["auto_retention_failures"] == 1
    assert degraded["auto_retention_consecutive_failures"] == 1
    assert "retention manifest invalid" in (degraded["auto_retention_error"] or "")
    assert degraded["manual_retention_checked"] is False
    assert degraded["manual_retention_error"] is None
    assert manifest_path.read_text(encoding="utf-8") == "not-json\n"

    with pytest.raises(AuditRetentionError, match="retention manifest invalid"):
        audit.auto_reconcile_retention()
    still_bad = audit.status()
    assert still_bad["healthy"] is False
    assert still_bad["auto_retention_runs"] == 3
    assert still_bad["auto_retention_failures"] == 2
    assert still_bad["auto_retention_consecutive_failures"] == 2

    manifest_path.write_bytes(original)
    recovered = audit.auto_reconcile_retention()
    assert recovered["available"] is True
    assert recovered["changed"] is False
    status = audit.status()
    assert status["healthy"] is True
    assert status["auto_retention_error"] is None
    assert status["auto_retention_runs"] == 4
    assert status["auto_retention_failures"] == 2
    assert status["auto_retention_consecutive_failures"] == 0
    assert status["auto_retention_succeeded_at"]
    assert status["manual_retention_checked"] is False
    assert audit.verify()["valid"] is True


def test_auto_reconcile_invalid_config_fails_closed(tmp_path: Path) -> None:
    audit = AuditLog(
        path=str(tmp_path / "audit.jsonl"),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=2,
        retention_max_bytes=100,
        retention_auto_interval_seconds=5,
    )
    with pytest.raises(AuditRetentionError, match="must be at least AUDIT_MAX_BYTES"):
        audit.auto_reconcile_retention()
    status = audit.status()
    assert status["healthy"] is False
    assert status["auto_retention_failures"] == 1
    assert status["auto_retention_consecutive_failures"] == 1
    assert "must be at least AUDIT_MAX_BYTES" in (status["auto_retention_error"] or "")
    assert status["manual_retention_checked"] is False
    assert status["manual_retention_error"] is None


def test_auto_retention_scheduler_runs_and_stops(tmp_path: Path) -> None:
    _, log_path = _seed_segments(tmp_path)
    audit = _make_audit(tmp_path, retention_segments=2, auto_interval=1)
    assert audit.start_auto_retention_scheduler() is True
    try:
        assert audit.start_auto_retention_scheduler() is False
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            if audit.status()["auto_retention_runs"] >= 1:
                break
            time.sleep(0.05)
        status = audit.status()
        assert status["auto_retention_runs"] == 1
        assert status["auto_retention_failures"] == 0
        assert status["auto_retention_changed"] is True
        assert status["auto_retention_manifest_updated"] is True
        assert status["auto_retention_scheduler_running"] is True
        assert len(_archive_paths(tmp_path)) == 2
        assert audit.verify()["valid"] is True
        manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
        assert manifest["policy_segments"] == 2
    finally:
        assert audit.stop_auto_retention_scheduler() is True
    after_stop = audit.status()
    assert after_stop["auto_retention_scheduler_running"] is False
    runs_after_stop = after_stop["auto_retention_runs"]
    time.sleep(1.2)
    assert audit.status()["auto_retention_runs"] == runs_after_stop


def test_api_auto_retention_scheduler_prunes_residue_and_exposes_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "2")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_INTERVAL_SECONDS", "1")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "admin-key", "tenant": "ops", "role": "admin"}]),
    )
    seed = AuditLog(str(log_path))
    for index in range(6):
        assert seed.record(_entry(index)) is True
    headers = {"X-API-Key": "admin-key"}

    with TestClient(app) as client:
        status = client.get(STATUS_URL, headers=headers).json()["data"]
        assert status["auto_retention_enabled"] is True
        assert status["auto_retention_interval_seconds"] == 1
        assert status["auto_retention_scheduler_running"] is True
        # 启动期已收敛到 2 段；注入未登记孤儿段，等待周期自动对账清理。
        assert len(_archive_paths(tmp_path)) == 2
        residue = tmp_path / "audit.jsonl.00000000"
        residue.write_bytes(_archive_paths(tmp_path)[0].read_bytes())
        residue_size = residue.stat().st_size
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            status = client.get(STATUS_URL, headers=headers).json()["data"]
            if status["auto_retention_runs"] >= 1:
                break
            time.sleep(0.05)
        status = client.get(STATUS_URL, headers=headers).json()["data"]
        assert status["auto_retention_runs"] == 1
        assert status["auto_retention_failures"] == 0
        assert status["auto_retention_pruned_segments"] == 1
        assert status["auto_retention_pruned_bytes"] == residue_size
        assert status["auto_retention_manifest_updated"] is True
        assert status["auto_retention_error"] is None
        assert status["manual_retention_checked"] is False
        assert not residue.exists()
        metrics = client.get("/metrics", headers=headers).text
        assert "ecommerce_compliance_audit_auto_retention_enabled 1" in metrics
        assert "ecommerce_compliance_audit_auto_retention_interval_seconds 1" in metrics
        assert "ecommerce_compliance_audit_auto_retention_scheduler_running 1" in metrics
        assert "ecommerce_compliance_audit_auto_retention_runs_total 1" in metrics
        assert "ecommerce_compliance_audit_auto_retention_failures_total 0" in metrics
        assert "ecommerce_compliance_audit_auto_retention_pruned_segments 1" in metrics
        assert (
            f"ecommerce_compliance_audit_auto_retention_pruned_bytes {residue_size}"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_manifest_updates_total 1"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_last_manifest_updated 1"
            in metrics
        )
        assert client.get(READY_URL).status_code == 200
        verified = client.get(VERIFY_URL, headers=headers).json()["data"]
        assert verified["valid"] is True
        assert verified["retention"]["manifest_policy_segments"] == 2
    assert app.state.audit.status()["auto_retention_scheduler_running"] is False