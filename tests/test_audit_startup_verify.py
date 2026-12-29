"""v0.17.0 启动期审计链完整性预检测试。"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import mcp_server
from app.audit import AuditLog, AuditStartupVerificationError, utc_now
from app.main import app
from app.runtime import production_config_errors


@pytest.fixture(autouse=True)
def _clean_runtime_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "API_KEYS_FILE",
        "APP_ENV",
        "AUDIT_LOG_PATH",
        "AUDIT_HMAC_KEY",
        "AUDIT_MAX_BYTES",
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
        "request_id": f"startup-{index}",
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


def _write_log(path: Path, count: int = 3, *, max_bytes: int = 0, **kwargs: object) -> AuditLog:
    audit = AuditLog(str(path), max_bytes=max_bytes, **kwargs)
    for index in range(1, count + 1):
        assert audit.record(_entry(index)) is True
    return audit


def _tamper_first_data_line(path: Path) -> None:
    lines = path.read_text(encoding="utf-8").splitlines()
    for index, line in enumerate(lines):
        if not line.strip():
            continue
        entry = json.loads(line)
        if "seq" in entry:
            entry["risk_level"] = "high"
            lines[index] = json.dumps(entry, ensure_ascii=False, separators=(",", ":"))
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return
    raise AssertionError("no chained entry found")


def test_startup_verify_config_defaults_and_opt_out(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert AuditLog(str(tmp_path / "a.jsonl")).verify_on_start is True
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "0")
    assert AuditLog(str(tmp_path / "b.jsonl")).verify_on_start is False
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "true")
    assert AuditLog(str(tmp_path / "c.jsonl")).verify_on_start is True
    assert AuditLog(str(tmp_path / "d.jsonl"), verify_on_start=False).verify_on_start is False


def test_startup_verify_empty_log_passes(tmp_path: Path) -> None:
    audit = AuditLog(str(tmp_path / "empty.jsonl"), verify_on_start=True)
    report = audit.run_startup_verification()
    assert report is not None
    assert report["valid"] is True
    assert report["checked_lines"] == 0
    status = audit.status()
    assert status["startup_verify_enabled"] is True
    assert status["startup_verify_performed"] is True
    assert status["startup_verify_valid"] is True
    assert status["startup_verify_checked_lines"] == 0
    assert status["startup_verify_first_seq"] is None
    assert status["startup_verify_last_seq"] is None
    assert status["startup_verify_checked_at"]
    assert status["startup_verify_error"] is None


def test_startup_verify_valid_chain_and_rotated_segments(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=4, max_bytes=200)
    audit = AuditLog(str(path), max_bytes=200, verify_on_start=True)
    report = audit.run_startup_verification()
    assert report is not None and report["valid"] is True
    assert report["checked_lines"] == 4
    assert report["segment_count"] >= 3
    status = audit.status()
    assert status["startup_verify_valid"] is True
    assert status["startup_verify_checked_lines"] == 4
    assert status["startup_verify_segments"] >= 3
    assert status["startup_verify_first_seq"] == 1
    assert status["startup_verify_last_seq"] == 4
    # 启动预检是一次性快照：启动后新增记录不改变启动时统计，日常完整性由 verify 接口负责。
    assert audit.record(_entry(5)) is True
    assert audit.status()["startup_verify_checked_lines"] == 4


def test_startup_verify_tampered_entry_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=3)
    _tamper_first_data_line(path)
    audit = AuditLog(str(path), verify_on_start=True)
    with pytest.raises(AuditStartupVerificationError, match="entry_hash mismatch"):
        audit.run_startup_verification()
    status = audit.status()
    assert status["startup_verify_performed"] is True
    assert status["startup_verify_valid"] is False
    assert status["startup_verify_checked_lines"] == 3
    assert status["startup_verify_first_seq"] == 1
    assert status["startup_verify_last_seq"] == 3
    assert "entry_hash mismatch" in status["startup_verify_error"]
    assert str(tmp_path) not in status["startup_verify_error"]


def test_startup_verify_missing_oldest_segment_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=4, max_bytes=200)
    oldest = sorted(tmp_path.glob("audit.jsonl.*"))[0]
    oldest.unlink()
    audit = AuditLog(str(path), max_bytes=200, verify_on_start=True)
    with pytest.raises(AuditStartupVerificationError, match="chain does not start at seq 1"):
        audit.run_startup_verification()


def test_startup_verify_invalid_json_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=2)
    with path.open("a", encoding="utf-8") as handle:
        handle.write("{not-json}\n")
    audit = AuditLog(str(path), verify_on_start=True)
    with pytest.raises(AuditStartupVerificationError, match="invalid JSON"):
        audit.run_startup_verification()
    assert audit.status()["startup_verify_valid"] is False


def test_startup_verify_wrong_hmac_key_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=2, hmac_key="key-a")
    audit = AuditLog(str(path), hmac_key="key-b", verify_on_start=True)
    with pytest.raises(AuditStartupVerificationError, match="entry_hash mismatch"):
        audit.run_startup_verification()


def test_startup_verify_anchor_mismatch_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor = tmp_path / "anchor.json"
    _write_log(path, count=2, anchor_path=str(anchor))
    payload = json.loads(anchor.read_text(encoding="utf-8"))
    payload["head_hash"] = "f" * 64
    anchor.write_text(json.dumps(payload), encoding="utf-8")
    audit = AuditLog(str(path), anchor_path=str(anchor), verify_on_start=True)
    with pytest.raises(AuditStartupVerificationError, match="anchor"):
        audit.run_startup_verification()
    status = audit.status()
    assert status["startup_verify_valid"] is False
    assert "anchor" in status["startup_verify_error"]


def test_startup_verify_missing_anchor_history_fails_closed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor = tmp_path / "anchor.json"
    history = tmp_path / "anchor_history.jsonl"
    _write_log(path, count=2, anchor_path=str(anchor), anchor_history_path=str(history))
    history.unlink()
    audit = AuditLog(
        str(path),
        anchor_path=str(anchor),
        anchor_history_path=str(history),
        verify_on_start=True,
    )
    with pytest.raises(AuditStartupVerificationError, match="anchor_history"):
        audit.run_startup_verification()


def test_startup_verify_can_be_disabled_for_legacy_files(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=2)
    _tamper_first_data_line(path)
    audit = AuditLog(str(path), verify_on_start=False)
    assert audit.run_startup_verification() is None
    status = audit.status()
    assert status["startup_verify_enabled"] is False
    assert status["startup_verify_performed"] is False
    assert status["startup_verify_valid"] is None


def test_production_config_requires_startup_verification(tmp_path: Path) -> None:
    audit = AuditLog(str(tmp_path / "audit.jsonl"), fail_closed=True, verify_on_start=False)
    state = SimpleNamespace(
        key_store=SimpleNamespace(enabled=True),
        docs_enabled=False,
        audit=audit,
        max_request_bytes=1048576,
        max_text_length=5000,
        max_batch_size=50,
        limiters=SimpleNamespace(default_limit=60),
    )
    errors = production_config_errors(state, cors_origins=[])
    assert any("AUDIT_VERIFY_ON_START" in error for error in errors)


def test_api_startup_rejects_tampered_audit_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=2)
    _tamper_first_data_line(path)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    with pytest.raises(AuditStartupVerificationError, match="entry_hash mismatch"):
        with TestClient(app):
            pass


def test_api_startup_verifies_existing_log_and_exposes_status_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=3)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    with TestClient(app) as client:
        status = client.get("/api/v1/audit/status")
        assert status.status_code == 200
        data = status.json()["data"]
        assert data["startup_verify_enabled"] is True
        assert data["startup_verify_performed"] is True
        assert data["startup_verify_valid"] is True
        assert data["startup_verify_checked_lines"] == 3
        assert data["startup_verify_first_seq"] == 1
        assert data["startup_verify_last_seq"] == 3
        assert data["records_written"] == 0
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_startup_verify_enabled 1" in metrics
        assert "ecommerce_compliance_audit_startup_verify_valid 1" in metrics
        # 正常请求继续追加到已通过预检的链上，verify 仍整体有效。
        checked = client.post(
            "/api/v1/ecommerce/compliance/check", json={"text": "正常商品描述"}
        )
        assert checked.status_code == 200
        verified = client.get("/api/v1/audit/verify").json()["data"]
        assert verified["valid"] is True
        assert verified["checked_lines"] == 4


def test_mcp_startup_rejects_tampered_audit_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=2)
    _tamper_first_data_line(path)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    mcp_server._reset_runtime_state()
    try:
        with pytest.raises(AuditStartupVerificationError, match="entry_hash mismatch"):
            mcp_server._initialize_runtime()
    finally:
        mcp_server._reset_runtime_state()


def test_mcp_startup_verifies_valid_log_and_production_requires_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    _write_log(path, count=2)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    mcp_server._reset_runtime_state()
    try:
        mcp_server._initialize_runtime()
        assert mcp_server._audit is not None
        status = mcp_server._audit.status()
        assert status["startup_verify_valid"] is True
        assert status["startup_verify_checked_lines"] == 2
    finally:
        mcp_server._reset_runtime_state()

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_MAX_BYTES", "10485760")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "0")
    mcp_server._reset_runtime_state()
    try:
        with pytest.raises(RuntimeError, match="AUDIT_VERIFY_ON_START"):
            mcp_server._initialize_runtime()
    finally:
        mcp_server._reset_runtime_state()