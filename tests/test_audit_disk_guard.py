"""v0.12.0 审计存储空间保护测试。"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import audit as audit_module
from app import mcp_server
from app.audit import (
    DEFAULT_AUDIT_MIN_FREE_BYTES,
    AuditLog,
    AuditStorageSpaceError,
    utc_now,
)
from app.main import app
from app.runtime import production_config_errors

CHECK_URL = "/api/v1/ecommerce/compliance/check"
STATUS_URL = "/api/v1/audit/status"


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
        "AUDIT_ANCHOR_PATH",
        "AUDIT_ANCHOR_HISTORY_PATH",
        "AUDIT_FAIL_CLOSED",
        "AUDIT_VERIFY_ON_START",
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


class _FakeDisk:
    def __init__(self, free: int) -> None:
        self.free = free
        self.error: OSError | None = None

    def usage(self, _path: Path) -> SimpleNamespace:
        if self.error is not None:
            raise self.error
        return SimpleNamespace(total=10**12, used=10**12 - self.free, free=self.free)


def _patch_disk(monkeypatch: pytest.MonkeyPatch, free: int) -> _FakeDisk:
    disk = _FakeDisk(free)
    monkeypatch.setattr(audit_module.shutil, "disk_usage", disk.usage)
    return disk


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"disk-{index}",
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


def _line_count(path: Path) -> int:
    if not path.exists():
        return 0
    return len([line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()])


def test_disk_guard_config_default_and_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default_audit = AuditLog(str(tmp_path / "default.jsonl"))
    assert DEFAULT_AUDIT_MIN_FREE_BYTES == 64 * 1024 * 1024
    assert default_audit.min_free_bytes == DEFAULT_AUDIT_MIN_FREE_BYTES

    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "0")
    assert AuditLog(str(tmp_path / "off.jsonl")).min_free_bytes == 0
    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "12345")
    assert AuditLog(str(tmp_path / "custom.jsonl")).min_free_bytes == 12345
    assert AuditLog(str(tmp_path / "override.jsonl"), min_free_bytes=9).min_free_bytes == 9
    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "not-a-number")
    assert AuditLog(str(tmp_path / "invalid.jsonl")).min_free_bytes == 0


def test_disk_guard_status_and_startup_check_snapshot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disk = _patch_disk(monkeypatch, 2 * 1024 * 1024 * 1024)
    audit = AuditLog(str(tmp_path / "audit.jsonl"), min_free_bytes=1024)
    assert audit.run_startup_storage_check() == disk.free
    status = audit.status()
    assert status["min_free_bytes"] == 1024
    assert status["disk_free_bytes"] == disk.free
    assert status["disk_low"] is False
    assert status["startup_disk_checked"] is True
    assert status["startup_disk_free_bytes"] == disk.free
    assert status["startup_disk_low"] is False
    assert status["healthy"] is True
    assert audit.record(_entry(1)) is True
    assert set(audit.health()) == {"enabled", "configured", "healthy", "fail_closed"}


def test_disk_guard_skips_when_disabled_or_unconfigured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disk = _patch_disk(monkeypatch, 1)
    configured = AuditLog(str(tmp_path / "off.jsonl"), min_free_bytes=0)
    assert configured.run_startup_storage_check() is None
    assert configured.record(_entry(1)) is True
    assert configured.status()["disk_low"] is False
    assert configured.status()["startup_disk_checked"] is False

    unconfigured = AuditLog("", min_free_bytes=1024)
    assert unconfigured.run_startup_storage_check() is None
    assert unconfigured.status()["disk_free_bytes"] is None
    assert unconfigured.record(_entry(2)) is True
    assert disk.free == 1


def test_disk_guard_refuses_write_preserves_chain_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    disk = _patch_disk(monkeypatch, 10**9)
    audit = AuditLog(str(path), max_bytes=1, min_free_bytes=1024)
    assert audit.record(_entry(1)) is True
    line_before = path.read_text(encoding="utf-8")

    # 剩余空间低于阈值：拒绝写入，不轮转、不产生归档段。
    disk.free = 100
    assert audit.record(_entry(2)) is False
    assert path.read_text(encoding="utf-8") == line_before
    assert not (tmp_path / "audit.jsonl.00000001").exists()
    status = audit.status()
    assert status["disk_low"] is True
    assert status["healthy"] is False
    assert status["write_failures"] == 1
    assert status["records_written"] == 1
    assert "below minimum reserve 1024" in status["last_error"]

    # 剩余空间高于阈值但不足以容纳保留阈值 + 本条记录：同样拒绝写入。
    disk.free = 1024 + 1
    assert audit.record(_entry(3)) is False
    assert path.read_text(encoding="utf-8") == line_before
    status = audit.status()
    assert status["disk_low"] is False
    assert status["healthy"] is False
    assert status["write_failures"] == 2
    assert "plus record" in status["last_error"]

    # 无法读取剩余空间：拒绝写入并附带通用错误。
    disk.error = OSError("statvfs failed")
    assert audit.record(_entry(4)) is False
    status = audit.status()
    assert status["disk_free_bytes"] is None
    assert status["disk_low"] is True
    assert status["healthy"] is False
    assert status["write_failures"] == 3
    assert "unable to determine free disk space" in status["last_error"]

    # 空间恢复后自动恢复写入，序号连续且哈希链完整。
    disk.error = None
    disk.free = 10**9
    assert audit.record(_entry(5)) is True
    assert (tmp_path / "audit.jsonl.00000001").exists()
    entries = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [entry["seq"] for entry in entries] == [2]
    archived = [
        json.loads(line)
        for line in (tmp_path / "audit.jsonl.00000001").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [entry["seq"] for entry in archived] == [1]
    report = audit.verify()
    assert report["valid"] is True
    assert report["first_seq"] == 1
    assert report["last_seq"] == 2
    status = audit.status()
    assert status["disk_low"] is False
    assert status["healthy"] is True
    assert status["consecutive_failures"] == 0
    assert status["write_failures"] == 3
    assert status["records_written"] == 2


def test_disk_guard_startup_rejects_low_space_and_stat_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    disk = _patch_disk(monkeypatch, 1023)
    audit = AuditLog(str(tmp_path / "low.jsonl"), min_free_bytes=1024)
    with pytest.raises(AuditStorageSpaceError, match="below minimum reserve 1024") as exc_info:
        audit.run_startup_storage_check()
    assert str(tmp_path) not in str(exc_info.value)
    status = audit.status()
    assert status["startup_disk_checked"] is True
    assert status["startup_disk_free_bytes"] == 1023
    assert status["startup_disk_low"] is True

    disk.error = OSError("statvfs failed")
    failed = AuditLog(str(tmp_path / "stat-error.jsonl"), min_free_bytes=1024)
    with pytest.raises(AuditStorageSpaceError, match="unable to determine free disk space"):
        failed.run_startup_storage_check()
    status = failed.status()
    assert status["startup_disk_checked"] is True
    assert status["startup_disk_free_bytes"] is None
    assert status["startup_disk_low"] is True


def test_api_startup_rejects_low_disk_and_requires_enabled_in_production(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _patch_disk(monkeypatch, 100)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "1024")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    with pytest.raises(AuditStorageSpaceError, match="below minimum reserve 1024"):
        with TestClient(app):
            pass

    # 生产模式即使剩余空间充足，也不允许用 0 关闭存储空间保护。
    _patch_disk(monkeypatch, 10**9)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_MAX_BYTES", "10485760")
    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "0")
    with pytest.raises(RuntimeError, match="AUDIT_MIN_FREE_BYTES"):
        with TestClient(app):
            pass


def test_api_runtime_low_disk_fails_closed_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    disk = _patch_disk(monkeypatch, 2 * 1024 * 1024 * 1024)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "1024")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")

    with TestClient(app) as client:
        health = client.get("/healthz").json()
        assert health["status"] == "ok"
        assert health["audit"]["healthy"] is True
        assert set(health["audit"]) == {"enabled", "configured", "healthy", "fail_closed"}
        startup_status = client.get(STATUS_URL).json()["data"]
        assert startup_status["min_free_bytes"] == 1024
        assert startup_status["startup_disk_checked"] is True
        assert startup_status["startup_disk_free_bytes"] == disk.free
        assert startup_status["startup_disk_low"] is False
        metrics = client.get("/metrics").text
        assert f"ecommerce_compliance_audit_disk_free_bytes {disk.free}" in metrics
        assert "ecommerce_compliance_audit_disk_min_free_bytes 1024" in metrics
        assert "ecommerce_compliance_audit_disk_low 0" in metrics
        assert client.post(CHECK_URL, json={"text": "正常商品描述"}).status_code == 200
        assert _line_count(path) == 1

        disk.free = 100
        degraded = client.get("/healthz").json()
        assert degraded["status"] == "degraded"
        assert degraded["audit"]["healthy"] is False
        ready = client.get("/readyz")
        assert ready.status_code == 503
        assert ready.json()["checks"]["audit"] == "failed"
        rejected = client.post(CHECK_URL, json={"text": "正常商品描述"})
        assert rejected.status_code == 503
        assert rejected.json() == {"code": 1006, "msg": "audit unavailable", "data": None}
        assert _line_count(path) == 1
        low_status = client.get(STATUS_URL).json()["data"]
        assert low_status["disk_low"] is True
        assert low_status["disk_free_bytes"] == 100
        assert low_status["write_failures"] == 1
        assert low_status["records_written"] == 1
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_disk_free_bytes 100" in metrics
        assert "ecommerce_compliance_audit_disk_low 1" in metrics
        assert "ecommerce_compliance_audit_healthy 0" in metrics

        disk.free = 2 * 1024 * 1024 * 1024
        assert client.post(CHECK_URL, json={"text": "正常商品描述"}).status_code == 200
        assert client.get("/healthz").json()["status"] == "ok"
        assert client.get("/readyz").status_code == 200
        recovered = client.get(STATUS_URL).json()["data"]
        assert recovered["disk_low"] is False
        assert recovered["healthy"] is True
        assert recovered["write_failures"] == 1
        assert recovered["consecutive_failures"] == 0
        assert recovered["records_written"] == 2
        assert recovered["startup_disk_free_bytes"] == 2 * 1024 * 1024 * 1024
        verified = client.get("/api/v1/audit/verify").json()["data"]
        assert verified["valid"] is True
        assert verified["checked_lines"] == 2


def test_mcp_runtime_low_disk_rejects_start_and_production_requires_enabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    disk = _patch_disk(monkeypatch, 100)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "1024")
    mcp_server._reset_runtime_state()
    try:
        with pytest.raises(AuditStorageSpaceError, match="below minimum reserve 1024"):
            mcp_server._initialize_runtime()
    finally:
        mcp_server._reset_runtime_state()

    disk.free = 10**9
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_MAX_BYTES", "10485760")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "0")
    mcp_server._reset_runtime_state()
    try:
        with pytest.raises(RuntimeError, match="AUDIT_MIN_FREE_BYTES"):
            mcp_server._initialize_runtime()
    finally:
        mcp_server._reset_runtime_state()

    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "1024")
    mcp_server._reset_runtime_state()
    try:
        mcp_server._initialize_runtime()
        assert mcp_server._audit is not None
        status = mcp_server._audit.status()
        assert status["startup_disk_checked"] is True
        assert status["startup_disk_free_bytes"] == disk.free
        assert status["startup_disk_low"] is False
    finally:
        mcp_server._reset_runtime_state()


def test_production_config_errors_require_min_free_bytes(tmp_path: Path) -> None:
    audit = AuditLog(
        str(tmp_path / "audit.jsonl"),
        max_bytes=10485760,
        fail_closed=True,
        verify_on_start=True,
    )
    state = SimpleNamespace(
        key_store=SimpleNamespace(enabled=True),
        docs_enabled=False,
        audit=audit,
        max_request_bytes=1048576,
        max_text_length=5000,
        max_batch_size=50,
        limiters=SimpleNamespace(default_limit=60),
    )
    assert production_config_errors(state, cors_origins=[]) == []
    audit.min_free_bytes = 0
    errors = production_config_errors(state, cors_origins=[])
    assert any("AUDIT_MIN_FREE_BYTES" in error for error in errors)
