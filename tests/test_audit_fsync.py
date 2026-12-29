"""v0.17.0 审计写入落盘耐久（AUDIT_FSYNC）测试。"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import audit as audit_module
from app import mcp_server
from app.audit import AuditLog, utc_now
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
        "AUDIT_FSYNC",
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


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"fsync-{index}",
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


def _patch_fsync(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    state = SimpleNamespace(fail=False, calls=0)

    def fake_fsync(_fd: int) -> None:
        state.calls += 1
        if state.fail:
            raise OSError("simulated sync failure")

    monkeypatch.setattr(audit_module.os, "fsync", fake_fsync)
    return state


def test_fsync_config_default_and_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default_audit = AuditLog(str(tmp_path / "default.jsonl"))
    assert default_audit.fsync is True
    assert default_audit.status()["fsync_enabled"] is True

    monkeypatch.setenv("AUDIT_FSYNC", "0")
    assert AuditLog(str(tmp_path / "off.jsonl")).fsync is False
    monkeypatch.setenv("AUDIT_FSYNC", "off")
    assert AuditLog(str(tmp_path / "off-word.jsonl")).fsync is False
    monkeypatch.setenv("AUDIT_FSYNC", "1")
    assert AuditLog(str(tmp_path / "on.jsonl")).fsync is True
    monkeypatch.setenv("AUDIT_FSYNC", "true")
    assert AuditLog(str(tmp_path / "on-word.jsonl")).fsync is True

    monkeypatch.setenv("AUDIT_FSYNC", "0")
    assert AuditLog(str(tmp_path / "override.jsonl"), fsync=True).fsync is True
    monkeypatch.setenv("AUDIT_FSYNC", "1")
    assert AuditLog(str(tmp_path / "override-off.jsonl"), fsync=False).fsync is False


def test_fsync_called_for_each_record_and_can_be_disabled(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _patch_fsync(monkeypatch)
    durable = AuditLog(str(tmp_path / "durable.jsonl"), fsync=True)
    assert durable.record(_entry(1)) is True
    assert durable.record(_entry(2)) is True
    # 每条记录先 fsync 文件；POSIX 平台还会 fsync 审计父目录固化目录项
    assert state.calls == 2 * (2 if durable.dir_fsync_enabled else 1)
    assert durable.status()["fsync_enabled"] is True

    disabled_calls_before = state.calls
    fast = AuditLog(str(tmp_path / "fast.jsonl"), fsync=False)
    assert fast.record(_entry(3)) is True
    assert fast.record(_entry(4)) is True
    assert state.calls == disabled_calls_before
    assert fast.status()["fsync_enabled"] is False
    assert fast.verify()["valid"] is True


def test_fsync_failure_rolls_back_append_keeps_anchor_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _patch_fsync(monkeypatch)
    path = tmp_path / "audit.jsonl"
    anchor = tmp_path / "anchor.json"
    audit = AuditLog(str(path), anchor_path=str(anchor), fsync=True, fail_closed=True)
    anchor_calls: list[int] = []
    original_write_anchor = audit._write_anchor

    def tracking_write_anchor(seq: int, head_hash: str) -> bool:
        anchor_calls.append(seq)
        return original_write_anchor(seq, head_hash)

    monkeypatch.setattr(audit, "_write_anchor", tracking_write_anchor)
    assert audit.record(_entry(1)) is True
    before = path.read_text(encoding="utf-8")
    anchor_before = anchor.read_text(encoding="utf-8")
    assert anchor_calls == [1]

    state.fail = True
    assert audit.record(_entry(2)) is False
    assert path.read_text(encoding="utf-8") == before
    assert _line_count(path) == 1
    assert anchor.read_text(encoding="utf-8") == anchor_before
    assert anchor_calls == [1]
    status = audit.status()
    assert status["healthy"] is False
    assert status["fsync_enabled"] is True
    assert status["write_failures"] == 1
    assert status["consecutive_failures"] == 1
    assert status["records_written"] == 1
    assert "audit fsync failed: simulated sync failure" in status["last_error"]

    state.fail = False
    assert audit.record(_entry(3)) is True
    status = audit.status()
    assert status["healthy"] is True
    assert status["write_failures"] == 1
    assert status["consecutive_failures"] == 0
    assert status["records_written"] == 2
    assert anchor_calls == [1, 2]
    entries = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [entry["seq"] for entry in entries] == [1, 2]
    assert json.loads(anchor.read_text(encoding="utf-8"))["seq"] == 2
    report = audit.verify()
    assert report["valid"] is True
    assert report["checked_lines"] == 2
    assert report["first_seq"] == 1
    assert report["last_seq"] == 2


def test_fsync_disabled_write_ignores_os_fsync_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _patch_fsync(monkeypatch)
    state.fail = True
    audit = AuditLog(str(tmp_path / "audit.jsonl"), fsync=False, fail_closed=True)
    assert audit.record(_entry(1)) is True
    status = audit.status()
    assert status["healthy"] is True
    assert status["fsync_enabled"] is False
    assert status["records_written"] == 1
    assert status["write_failures"] == 0


def test_api_startup_and_status_metrics_expose_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    with TestClient(app) as client:
        status = client.get(STATUS_URL).json()["data"]
        assert status["fsync_enabled"] is True
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_fsync_enabled 1" in metrics

    monkeypatch.setenv("AUDIT_FSYNC", "0")
    with TestClient(app) as client:
        status = client.get(STATUS_URL).json()["data"]
        assert status["fsync_enabled"] is False
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_fsync_enabled 0" in metrics


def test_api_runtime_fsync_failure_fails_closed_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _patch_fsync(monkeypatch)
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    monkeypatch.setenv("AUDIT_FSYNC", "1")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")

    with TestClient(app) as client:
        assert client.get("/healthz").json()["status"] == "ok"
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_fsync_enabled 1" in metrics

        state.fail = True
        rejected = client.post(CHECK_URL, json={"text": "正常商品描述"})
        assert rejected.status_code == 503
        assert rejected.json() == {"code": 1006, "msg": "audit unavailable", "data": None}
        assert _line_count(path) == 0
        degraded = client.get("/healthz").json()
        assert degraded["status"] == "degraded"
        assert degraded["audit"]["healthy"] is False
        ready = client.get("/readyz")
        assert ready.status_code == 503
        assert ready.json()["checks"]["audit"] == "failed"
        status = client.get(STATUS_URL).json()["data"]
        assert status["fsync_enabled"] is True
        assert status["write_failures"] == 1
        assert status["records_written"] == 0
        assert "audit fsync failed: simulated sync failure" in status["last_error"]
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_healthy 0" in metrics
        assert "ecommerce_compliance_audit_write_failures_total 1" in metrics

        state.fail = False
        assert client.post(CHECK_URL, json={"text": "正常商品描述"}).status_code == 200
        assert client.get("/healthz").json()["status"] == "ok"
        assert client.get("/readyz").status_code == 200
        recovered = client.get(STATUS_URL).json()["data"]
        assert recovered["healthy"] is True
        assert recovered["write_failures"] == 1
        assert recovered["consecutive_failures"] == 0
        assert recovered["records_written"] == 1
        verified = client.get("/api/v1/audit/verify").json()["data"]
        assert verified["valid"] is True
        assert verified["checked_lines"] == 1


def test_production_config_errors_require_fsync(tmp_path: Path) -> None:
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
    audit.fsync = False
    errors = production_config_errors(state, cors_origins=[])
    assert any("AUDIT_FSYNC" in error for error in errors)


def test_api_and_mcp_production_reject_disabled_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_MAX_BYTES", "10485760")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_FSYNC", "0")

    with pytest.raises(RuntimeError, match="AUDIT_FSYNC"):
        with TestClient(app):
            pass

    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    mcp_server._reset_runtime_state()
    try:
        with pytest.raises(RuntimeError, match="AUDIT_FSYNC"):
            mcp_server._initialize_runtime()
    finally:
        mcp_server._reset_runtime_state()

    monkeypatch.setenv("AUDIT_FSYNC", "1")
    mcp_server._reset_runtime_state()
    try:
        mcp_server._initialize_runtime()
        assert mcp_server._audit is not None
        assert mcp_server._audit.status()["fsync_enabled"] is True
    finally:
        mcp_server._reset_runtime_state()
