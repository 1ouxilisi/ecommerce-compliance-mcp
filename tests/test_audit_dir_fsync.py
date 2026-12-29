"""v0.14.0 审计目录项落盘耐久（父目录 fsync）测试。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import audit as audit_module
from app.audit import AuditLog, utc_now
from app.main import app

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
        "request_id": f"dir-fsync-{index}",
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


def _patch_dir_fsync(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    state = SimpleNamespace(fail_paths=set(), calls=[])

    def fake_fsync_directory(path: Path) -> None:
        state.calls.append(Path(path))
        if Path(path) in state.fail_paths:
            raise OSError("simulated directory sync failure")

    monkeypatch.setattr(audit_module, "_fsync_directory", fake_fsync_directory)
    return state


def _paths(tmp_path: Path) -> tuple[Path, Path, Path, Path, Path, Path]:
    audit_dir = tmp_path / "audit"
    anchor_dir = tmp_path / "anchor"
    history_dir = tmp_path / "history"
    return (
        audit_dir,
        anchor_dir,
        history_dir,
        audit_dir / "audit.jsonl",
        anchor_dir / "anchor.json",
        history_dir / "anchor_history.jsonl",
    )


def test_dir_fsync_status_and_platform_support(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default_audit = AuditLog(str(tmp_path / "default.jsonl"))
    assert default_audit.fsync is True
    assert default_audit.dir_fsync_enabled is (os.name != "nt")
    assert default_audit.status()["dir_fsync_enabled"] is (os.name != "nt")

    disabled = AuditLog(str(tmp_path / "disabled.jsonl"), fsync=False)
    assert disabled.dir_fsync_enabled is False
    assert disabled.status()["dir_fsync_enabled"] is False

    monkeypatch.setattr(audit_module, "_directory_fsync_supported", lambda: True)
    assert AuditLog(str(tmp_path / "posix.jsonl"), fsync=True).dir_fsync_enabled is True
    assert AuditLog(str(tmp_path / "posix-off.jsonl"), fsync=False).dir_fsync_enabled is False

    monkeypatch.setattr(audit_module, "_directory_fsync_supported", lambda: False)
    assert AuditLog(str(tmp_path / "windows.jsonl"), fsync=True).dir_fsync_enabled is False


def test_dir_fsync_called_for_audit_anchor_history_and_disabled_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _patch_dir_fsync(monkeypatch)
    audit_dir, anchor_dir, history_dir, path, anchor, history = _paths(tmp_path)
    audit = AuditLog(
        str(path),
        anchor_path=str(anchor),
        anchor_history_path=str(history),
        fsync=True,
        fail_closed=True,
    )
    assert audit.record(_entry(1)) is True
    assert state.calls == [audit_dir, anchor_dir, history_dir]
    assert audit.record(_entry(2)) is True
    assert state.calls == [audit_dir, anchor_dir, history_dir, audit_dir, anchor_dir, history_dir]

    fast_audit_dir = tmp_path / "fast-audit"
    fast_anchor_dir = tmp_path / "fast-anchor"
    fast = AuditLog(
        str(fast_audit_dir / "audit.jsonl"),
        anchor_path=str(fast_anchor_dir / "anchor.json"),
        fsync=False,
    )
    assert fast.record(_entry(3)) is True
    assert fast_audit_dir not in state.calls
    assert state.calls[-1] == fast_anchor_dir
    assert fast.verify()["valid"] is True


def test_audit_dir_fsync_failure_rolls_back_append_keeps_anchor_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _patch_dir_fsync(monkeypatch)
    audit_dir, anchor_dir, _history_dir, path, anchor, _history = _paths(tmp_path)
    audit = AuditLog(str(path), anchor_path=str(anchor), fsync=True, fail_closed=True)
    assert audit.record(_entry(1)) is True
    before = path.read_text(encoding="utf-8")
    anchor_before = anchor.read_text(encoding="utf-8")

    state.fail_paths.add(audit_dir)
    assert audit.record(_entry(2)) is False
    assert path.read_text(encoding="utf-8") == before
    assert _line_count(path) == 1
    assert anchor.read_text(encoding="utf-8") == anchor_before
    status = audit.status()
    assert status["healthy"] is False
    assert status["dir_fsync_enabled"] is (os.name != "nt")
    assert status["write_failures"] == 1
    assert status["consecutive_failures"] == 1
    assert status["records_written"] == 1
    assert status["anchor_failures"] == 0
    assert "audit directory fsync failed: simulated directory sync failure" in status["last_error"]

    state.fail_paths.clear()
    assert audit.record(_entry(3)) is True
    status = audit.status()
    assert status["healthy"] is True
    assert status["write_failures"] == 1
    assert status["consecutive_failures"] == 0
    assert status["records_written"] == 2
    assert json.loads(anchor.read_text(encoding="utf-8"))["seq"] == 2
    report = audit.verify()
    assert report["valid"] is True
    assert report["checked_lines"] == 2
    assert report["last_seq"] == 2
    assert anchor_dir in state.calls


def test_rotation_dir_fsync_failure_keeps_segment_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _patch_dir_fsync(monkeypatch)
    audit_dir, _anchor_dir, _history_dir, path, anchor, _history = _paths(tmp_path)
    audit = AuditLog(
        str(path),
        max_bytes=1,
        anchor_path=str(anchor),
        fsync=True,
        fail_closed=True,
    )
    assert audit.record(_entry(1)) is True
    anchor_before = anchor.read_text(encoding="utf-8")

    state.fail_paths.add(audit_dir)
    assert audit.record(_entry(2)) is False
    assert path.exists() is False
    assert len([item for item in audit_dir.glob("audit.jsonl.*") if item.suffix != ".lock"]) == 1
    assert anchor.read_text(encoding="utf-8") == anchor_before
    status = audit.status()
    assert status["healthy"] is False
    assert status["write_failures"] == 1
    assert status["records_written"] == 1
    assert "audit directory fsync failed: simulated directory sync failure" in status["last_error"]

    state.fail_paths.clear()
    assert audit.record(_entry(3)) is True
    status = audit.status()
    assert status["healthy"] is True
    assert status["write_failures"] == 1
    assert status["consecutive_failures"] == 0
    assert status["records_written"] == 2
    assert json.loads(anchor.read_text(encoding="utf-8"))["seq"] == 2
    report = audit.verify()
    assert report["valid"] is True
    assert report["checked_lines"] == 2
    assert report["first_seq"] == 1
    assert report["last_seq"] == 2


def test_anchor_dir_fsync_failure_fails_closed_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _patch_dir_fsync(monkeypatch)
    _audit_dir, anchor_dir, _history_dir, path, anchor, history = _paths(tmp_path)
    audit = AuditLog(
        str(path),
        anchor_path=str(anchor),
        anchor_history_path=str(history),
        fsync=True,
        fail_closed=True,
    )
    state.fail_paths.add(anchor_dir)
    assert audit.record(_entry(1)) is False
    assert _line_count(path) == 1
    assert json.loads(anchor.read_text(encoding="utf-8"))["seq"] == 1
    assert _line_count(history) == 1
    status = audit.status()
    assert status["healthy"] is False
    assert status["write_failures"] == 0
    assert status["anchor_failures"] == 1
    assert status["consecutive_failures"] == 1
    assert status["records_written"] == 1
    assert status["anchor_writes"] == 0
    assert "audit anchor directory fsync failed: simulated directory sync failure" in status["last_error"]

    state.fail_paths.clear()
    assert audit.record(_entry(2)) is True
    status = audit.status()
    assert status["healthy"] is True
    assert status["anchor_failures"] == 1
    assert status["consecutive_failures"] == 0
    assert status["anchor_writes"] == 1
    assert status["records_written"] == 2
    assert json.loads(anchor.read_text(encoding="utf-8"))["seq"] == 2
    assert _line_count(history) == 2
    report = audit.verify()
    assert report["valid"] is True
    assert report["checked_lines"] == 2
    assert report["last_seq"] == 2
    assert report["anchor_history"]["valid"] is True
    assert report["anchor_history"]["entries"] == 2


def test_anchor_history_dir_fsync_failure_fails_closed_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = _patch_dir_fsync(monkeypatch)
    _audit_dir, _anchor_dir, history_dir, path, anchor, history = _paths(tmp_path)
    audit = AuditLog(
        str(path),
        anchor_path=str(anchor),
        anchor_history_path=str(history),
        fsync=True,
        fail_closed=True,
    )
    state.fail_paths.add(history_dir)
    assert audit.record(_entry(1)) is False
    assert _line_count(path) == 1
    assert json.loads(anchor.read_text(encoding="utf-8"))["seq"] == 1
    assert _line_count(history) == 1
    status = audit.status()
    assert status["healthy"] is False
    assert status["write_failures"] == 0
    assert status["anchor_failures"] == 1
    assert status["consecutive_failures"] == 1
    assert status["records_written"] == 1
    assert "anchor history directory fsync failed: simulated directory sync failure" in status["last_error"]
    assert "anchor history write failed" in status["last_error"]

    state.fail_paths.clear()
    assert audit.record(_entry(2)) is True
    status = audit.status()
    assert status["healthy"] is True
    assert status["anchor_failures"] == 1
    assert status["consecutive_failures"] == 0
    assert status["anchor_writes"] == 1
    assert status["records_written"] == 2
    assert json.loads(anchor.read_text(encoding="utf-8"))["seq"] == 2
    assert _line_count(history) == 2
    last_history = json.loads(history.read_text(encoding="utf-8").splitlines()[-1])
    assert last_history["history_seq"] == 2
    assert last_history["anchor"]["seq"] == 2
    report = audit.verify()
    assert report["valid"] is True
    assert report["checked_lines"] == 2
    assert report["last_seq"] == 2
    assert report["anchor_history"]["valid"] is True
    assert report["anchor_history"]["entries"] == 2


def test_api_startup_and_status_metrics_expose_dir_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    expected = "1" if os.name != "nt" else "0"
    with TestClient(app) as client:
        status = client.get(STATUS_URL).json()["data"]
        assert status["fsync_enabled"] is True
        assert status["dir_fsync_enabled"] is (os.name != "nt")
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_fsync_enabled 1" in metrics
        assert f"ecommerce_compliance_audit_dir_fsync_enabled {expected}" in metrics

    monkeypatch.setenv("AUDIT_FSYNC", "0")
    with TestClient(app) as client:
        status = client.get(STATUS_URL).json()["data"]
        assert status["fsync_enabled"] is False
        assert status["dir_fsync_enabled"] is False
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_fsync_enabled 0" in metrics
        assert "ecommerce_compliance_audit_dir_fsync_enabled 0" in metrics


def test_api_runtime_dir_fsync_failure_fails_closed_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_dir = tmp_path / "api-audit"
    path = audit_dir / "audit.jsonl"
    state = _patch_dir_fsync(monkeypatch)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    monkeypatch.setenv("AUDIT_FSYNC", "1")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")

    with TestClient(app) as client:
        assert client.get("/healthz").json()["status"] == "ok"
        state.fail_paths.add(audit_dir)
        rejected = client.post(CHECK_URL, json={"text": "正常商品描述"})
        assert rejected.status_code == 503
        assert rejected.json() == {"code": 1006, "msg": "audit unavailable", "data": None}
        assert _line_count(path) == 0
        degraded = client.get("/healthz").json()
        assert degraded["status"] == "degraded"
        assert degraded["audit"]["healthy"] is False
        assert client.get("/readyz").status_code == 503
        status = client.get(STATUS_URL).json()["data"]
        assert status["dir_fsync_enabled"] is (os.name != "nt")
        assert status["write_failures"] == 1
        assert status["records_written"] == 0
        assert "audit directory fsync failed: simulated directory sync failure" in status["last_error"]

        state.fail_paths.clear()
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