"""v0.30.0 共享控制状态外部见证检查点与整链回滚检出测试。"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.audit import (
    AuditLog,
    AuditRetentionError,
    _compute_control_state_sha256,
    utc_now,
)
from app.main import app

STATUS_URL = "/api/v1/audit/status"
PAUSE_URL = "/api/v1/audit/retention/auto/pause"
RESUME_URL = "/api/v1/audit/retention/auto/resume"
HMAC_KEY = "retention-control-witness-secret"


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
        "AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH",
        "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH",
        "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH",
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


def _keys() -> tuple[str, str, str, str]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_key = private_key.public_key()
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    raw = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    public_b64 = base64.b64encode(raw).decode("ascii")
    key_id = f"ed25519:{hashlib.sha256(raw).hexdigest()[:16]}"
    return private_pem, public_pem, public_b64, key_id


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"retention-witness-{index}",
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
    anchor_path: Path | None = None,
    witness_path: Path | None = None,
    retention_segments: int = 8,
    auto_interval: int = 0,
    overdue_grace: int = 30,
    max_bytes: int = 260,
    signing_private_key_pem: str | None = None,
    signing_key_id: str | None = None,
    signing_trusted_public_keys: str | None = None,
    signing_revoked_key_ids: str | None = None,
    hmac_key: str | None = HMAC_KEY,
) -> AuditLog:
    return AuditLog(
        path=str(directory / "audit.jsonl"),
        hmac_key=hmac_key,
        max_bytes=max_bytes,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=retention_segments,
        retention_max_bytes=0,
        retention_max_age_seconds=0,
        retention_auto_interval_seconds=auto_interval,
        retention_auto_overdue_grace_seconds=overdue_grace,
        retention_auto_jitter_seconds=0,
        retention_auto_backoff_max_seconds=0,
        retention_auto_control_path=(
            str(control_path) if control_path is not None else ""
        ),
        retention_auto_control_anchor_path=(
            str(anchor_path) if anchor_path is not None else ""
        ),
        retention_auto_control_witness_path=(
            str(witness_path) if witness_path is not None else ""
        ),
        signing_private_key_pem=signing_private_key_pem,
        signing_key_id=signing_key_id,
        signing_trusted_public_keys=signing_trusted_public_keys,
        signing_revoked_key_ids=signing_revoked_key_ids,
    )


def _seed_segments(directory: Path) -> Path:
    audit = _make_audit(directory, retention_segments=8)
    for index in range(6):
        assert audit.record(_entry(index)) is True
    return directory / "audit.jsonl"


def _read_control(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write_control(path: Path, payload: dict | str) -> None:
    if isinstance(payload, str):
        path.write_text(payload, encoding="utf-8")
    else:
        path.write_text(json.dumps(payload), encoding="utf-8")


def _read_entries(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _write_entries(path: Path, entries: list[dict]) -> None:
    path.write_text(
        "".join(
            json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
            for entry in entries
        ),
        encoding="utf-8",
    )


def _wait_for(predicate, timeout: float = 8.0) -> dict:
    deadline = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < deadline:
        status = predicate()
        if status:
            return status
        time.sleep(0.05)
    return status


def test_control_witness_lag_combined_rollback_tamper_and_missing(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    control_path = tmp_path / "audit-auto-control.json"
    anchor_path = tmp_path / "audit-auto-control.anchor.jsonl"
    witness_path = tmp_path / "audit-auto-control.witness.jsonl"
    priv1, pub1, b64_1, kid1 = _keys()
    priv2, pub2, b64_2, kid2 = _keys()
    trust2 = json.dumps([{"key_id": kid2, "public_key": pub2}])
    trust1 = json.dumps([{"key_id": kid1, "public_key": pub1}])

    # 配置校验：见证路径必须搭配控制状态与锚链，且不得与审计日志路径冲突。
    orphan = AuditLog(
        path=str(tmp_path / "witness-orphan-audit.jsonl"),
        hmac_key=HMAC_KEY,
        retention_auto_control_witness_path=str(witness_path),
    )
    orphan_status = orphan.status()
    assert orphan_status["healthy"] is False
    assert orphan_status["auto_retention_control_witness_configured"] is False
    assert "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH requires" in orphan_status[
        "last_error"
    ]
    witness_conflict_path = tmp_path / "witness-conflict-audit.jsonl"
    conflicting = AuditLog(
        path=str(witness_conflict_path),
        hmac_key=HMAC_KEY,
        retention_auto_control_path=str(tmp_path / "witness-conflict-control.json"),
        retention_auto_control_anchor_path=str(
            tmp_path / "witness-conflict-anchor.jsonl"
        ),
        retention_auto_control_witness_path=str(witness_conflict_path),
    )
    conflict_status = conflicting.status()
    assert conflict_status["healthy"] is False
    assert conflict_status["auto_retention_control_witness_configured"] is False
    assert "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH conflicts with audit log path" in (
        conflict_status["last_error"]
    )

    audit1 = _make_audit(
        tmp_path,
        control_path=control_path,
        anchor_path=anchor_path,
        witness_path=witness_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=0,
        signing_private_key_pem=priv1,
        signing_trusted_public_keys=trust2,
    )
    audit2 = _make_audit(
        tmp_path,
        control_path=control_path,
        anchor_path=anchor_path,
        witness_path=witness_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=0,
        signing_private_key_pem=priv2,
        signing_trusted_public_keys=trust1,
    )
    assert audit1.start_auto_retention_scheduler() is True
    assert audit2.start_auto_retention_scheduler() is True
    try:
        initial = audit1.status()
        assert initial["auto_retention_control_witness_configured"] is True
        assert initial["auto_retention_control_witness_sequence"] == 0
        assert initial["auto_retention_control_witness_hash"] is None
        assert initial["auto_retention_control_witness_entries"] == 0

        paused = audit1.pause_auto_retention_scheduler()
        assert paused["changed"] is True
        assert paused["control_sequence"] == 1
        assert paused["control_witness_configured"] is True
        assert paused["control_witness_sequence"] == 1
        assert paused["control_witness_entries"] == 1
        assert len(paused) == 29
        assert paused["control_witness_pin_configured"] is False
        assert paused["control_witness_pin_sequence"] == 0
        assert paused["control_witness_pin_hash"] is None
        assert paused["control_witness_pin_entries"] == 0
        assert paused["control_witness_pin_lag_entries"] == 0
        state1_text = control_path.read_text(encoding="utf-8")
        state1 = json.loads(state1_text)
        anchor1 = _read_entries(anchor_path)
        witness1 = _read_entries(witness_path)
        assert witness1 == anchor1
        assert witness1[0]["sequence"] == 1
        assert witness1[0]["key_id"] == kid1
        assert witness1[0]["public_key"] == b64_1
        assert witness1[0]["state_sha256"] == _compute_control_state_sha256(state1)
        assert paused["control_witness_hash"] == anchor1[0]["entry_hash"]
        anchor1_text = anchor_path.read_text(encoding="utf-8")
        witness1_text = witness_path.read_text(encoding="utf-8")

        synced = _wait_for(
            lambda: audit2.status()
            if audit2.status()["auto_retention_control_sequence"] == 1
            else {}
        )
        assert synced
        assert synced["auto_retention_control_witness_sequence"] == 1
        assert synced["auto_retention_control_witness_entries"] == 1

        resumed = audit2.resume_auto_retention_scheduler()
        assert resumed["changed"] is True
        assert resumed["control_sequence"] == 2
        assert resumed["control_witness_sequence"] == 2
        assert resumed["control_witness_entries"] == 2
        state2_text = control_path.read_text(encoding="utf-8")
        state2 = json.loads(state2_text)
        anchor2 = _read_entries(anchor_path)
        witness2 = _read_entries(witness_path)
        assert len(anchor2) == 2
        assert witness2 == anchor2
        assert witness2[1]["key_id"] == kid2
        assert witness2[1]["public_key"] == b64_2
        assert witness2[1]["prev_hash"] == anchor1[0]["entry_hash"]
        assert witness2[1]["state_sha256"] == _compute_control_state_sha256(state2)
        assert resumed["control_witness_hash"] == anchor2[1]["entry_hash"]
        anchor2_text = anchor_path.read_text(encoding="utf-8")
        witness2_text = witness_path.read_text(encoding="utf-8")

        synced1 = _wait_for(
            lambda: audit1.status()
            if audit1.status()["auto_retention_control_sequence"] == 2
            else {}
        )
        assert synced1
        assert synced1["auto_retention_control_witness_sequence"] == 2
        assert synced1["auto_retention_control_witness_entries"] == 2
        assert synced1["auto_retention_control_witness_hash"] == anchor2[1]["entry_hash"]

        # 模拟崩溃造成的见证滞后：见证仅为锚链合法前缀时可读，下一次写入补齐见证。
        _write_entries(witness_path, [witness2[0]])
        lagged = audit1.status()
        assert lagged["auto_retention_control_last_sync_error"] is None
        assert lagged["auto_retention_control_witness_sequence"] == 1
        assert lagged["auto_retention_control_witness_entries"] == 1
        assert lagged["auto_retention_control_witness_hash"] == anchor1[0]["entry_hash"]
        assert lagged["auto_retention_control_anchor_entries"] == 2

        paused3 = audit1.pause_auto_retention_scheduler()
        assert paused3["changed"] is True
        assert paused3["control_sequence"] == 3
        assert paused3["control_witness_sequence"] == 3
        assert paused3["control_witness_entries"] == 3
        state3_text = control_path.read_text(encoding="utf-8")
        anchor3 = _read_entries(anchor_path)
        witness3 = _read_entries(witness_path)
        assert len(anchor3) == 3
        assert witness3 == anchor3
        assert witness3[1]["entry_hash"] == anchor2[1]["entry_hash"]
        assert witness3[2]["prev_hash"] == anchor2[1]["entry_hash"]
        anchor3_text = anchor_path.read_text(encoding="utf-8")
        witness3_text = witness_path.read_text(encoding="utf-8")

        # 状态与整份锚链一起回滚到同一旧前缀（seq2），外部见证仍保留 seq3：
        # v0.29 本地锚链无法发现，外部见证必须检出并失败关闭。
        _write_control(control_path, state2_text)
        _write_entries(anchor_path, anchor2)
        combined = audit1.status()
        assert "shorter than witness" in combined[
            "auto_retention_control_last_sync_error"
        ]
        assert combined["auto_retention_paused"] is True
        assert combined["auto_retention_control_sequence"] == 3
        assert combined["auto_retention_control_witness_sequence"] == 3
        with pytest.raises(AuditRetentionError, match="shorter than witness"):
            audit1.resume_auto_retention_scheduler()
        assert control_path.read_text(encoding="utf-8") == state2_text
        assert anchor_path.read_text(encoding="utf-8") == anchor2_text
        assert witness_path.read_text(encoding="utf-8") == witness3_text
        _write_control(control_path, state3_text)
        _write_entries(anchor_path, anchor3)
        recovered = audit1.status()
        assert recovered["auto_retention_control_last_sync_error"] is None
        assert recovered["auto_retention_control_witness_entries"] == 3

        # 篡改见证条目字段：与锚链对应条目不一致即失败关闭。
        tampered_witness = [dict(entry) for entry in witness3]
        tampered_witness[1]["recorded_at"] = utc_now()
        _write_entries(witness_path, tampered_witness)
        tampered = audit1.status()
        assert "witness mismatch: entry 2 differs from anchor chain" in tampered[
            "auto_retention_control_last_sync_error"
        ]
        with pytest.raises(AuditRetentionError, match="witness mismatch"):
            audit1.resume_auto_retention_scheduler()
        assert control_path.read_text(encoding="utf-8") == state3_text
        witness_path.write_text(witness3_text, encoding="utf-8")
        assert audit1.status()["auto_retention_control_last_sync_error"] is None

        # 见证缺失但锚链存在：必须失败关闭，不能退化为无见证运行。
        witness_path.unlink()
        missing_witness = audit1.status()
        assert "witness invalid: witness missing" in missing_witness[
            "auto_retention_control_last_sync_error"
        ]
        with pytest.raises(AuditRetentionError, match="witness missing"):
            audit1.resume_auto_retention_scheduler()
        witness_path.write_text(witness3_text, encoding="utf-8")
        assert audit1.status()["auto_retention_control_last_sync_error"] is None

        # 锚链缺失但见证仍在：同样失败关闭，恢复后自动清错。
        anchor_path.unlink()
        missing_anchor = audit1.status()
        assert "anchor missing while witness present" in missing_anchor[
            "auto_retention_control_last_sync_error"
        ]
        anchor_path.write_text(anchor3_text, encoding="utf-8")
        assert audit1.status()["auto_retention_control_last_sync_error"] is None

        # 只读验证进程也能验证见证；缺少签名私钥时写命令失败关闭且三文件字节不变。
        verifier = _make_audit(
            tmp_path,
            control_path=control_path,
            anchor_path=anchor_path,
            witness_path=witness_path,
            retention_segments=2,
            auto_interval=1,
            overdue_grace=0,
            signing_trusted_public_keys=json.dumps(
                [
                    {"key_id": kid1, "public_key": pub1},
                    {"key_id": kid2, "public_key": pub2},
                ]
            ),
        )
        assert verifier.start_auto_retention_scheduler() is True
        try:
            verifier_status = verifier.status()
            assert verifier_status["auto_retention_control_witness_entries"] == 3
            assert verifier_status["auto_retention_control_witness_sequence"] == 3
            before_state = control_path.read_bytes()
            before_anchor = anchor_path.read_bytes()
            before_witness = witness_path.read_bytes()
            with pytest.raises(
                AuditRetentionError,
                match="control state signing key unavailable",
            ):
                verifier.resume_auto_retention_scheduler()
            assert control_path.read_bytes() == before_state
            assert anchor_path.read_bytes() == before_anchor
            assert witness_path.read_bytes() == before_witness
        finally:
            assert verifier.stop_auto_retention_scheduler() is True
    finally:
        assert audit1.stop_auto_retention_scheduler() is True
        assert audit2.stop_auto_retention_scheduler() is True


def test_control_witness_config_api_metrics_rollback_and_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    control_path = tmp_path / "audit-auto-control.json"
    anchor_path = tmp_path / "audit-auto-control.anchor.jsonl"
    witness_path = tmp_path / "separate-witness-volume" / "audit-auto-control.witness.jsonl"

    priv, _, _, kid = _keys()
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "2")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_INTERVAL_SECONDS", "60")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS", "7")
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_CONTROL_PATH", str(control_path))
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH", str(anchor_path))
    monkeypatch.setenv(
        "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH", str(witness_path)
    )
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY", priv)
    monkeypatch.setenv("AUDIT_SIGNING_KEY_ID", "control-witness-k1")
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
        assert initial["auto_retention_control_witness_configured"] is True
        assert initial["auto_retention_control_witness_sequence"] == 0
        assert initial["auto_retention_control_witness_hash"] is None
        assert initial["auto_retention_control_witness_entries"] == 0
        metrics = client.get("/metrics", headers=admin_headers).text
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_configured 1"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_sequence 0"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_entries 0"
            in metrics
        )
        assert control_path.exists() is False
        assert anchor_path.exists() is False
        assert witness_path.exists() is False

        denied = client.post(PAUSE_URL, headers=tenant_headers)
        assert denied.status_code == 403
        assert denied.json()["code"] == 1005

        paused_resp = client.post(PAUSE_URL, headers=admin_headers)
        assert paused_resp.status_code == 200
        paused = paused_resp.json()["data"]
        assert len(paused) == 29
        assert paused["control_anchor_configured"] is True
        assert paused["control_witness_configured"] is True
        assert paused["control_witness_sequence"] == 1
        assert paused["control_witness_entries"] == 1
        state1_text = control_path.read_text(encoding="utf-8")
        anchor1_text = anchor_path.read_text(encoding="utf-8")
        witness1_text = witness_path.read_text(encoding="utf-8")
        anchor1 = _read_entries(anchor_path)
        witness1 = _read_entries(witness_path)
        assert witness1 == anchor1
        assert witness1[0]["signature_algorithm"] == "ed25519"
        assert witness1[0]["key_id"] == "control-witness-k1"
        assert witness1[0]["state_sha256"] == _compute_control_state_sha256(
            json.loads(state1_text)
        )
        assert paused["control_witness_hash"] == anchor1[0]["entry_hash"]

        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_witness_sequence"] == 1
        assert status["auto_retention_control_witness_entries"] == 1
        assert status["auto_retention_control_witness_hash"] == anchor1[0]["entry_hash"]
        metrics = client.get("/metrics", headers=admin_headers).text
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_sequence 1"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_entries 1"
            in metrics
        )

        resumed_resp = client.post(RESUME_URL, headers=admin_headers)
        assert resumed_resp.status_code == 200
        resumed = resumed_resp.json()["data"]
        assert len(resumed) == 29
        assert resumed["control_sequence"] == 2
        assert resumed["control_witness_sequence"] == 2
        assert resumed["control_witness_entries"] == 2
        state2_text = control_path.read_text(encoding="utf-8")
        anchor2_text = anchor_path.read_text(encoding="utf-8")
        witness2_text = witness_path.read_text(encoding="utf-8")
        anchor2 = _read_entries(anchor_path)
        witness2 = _read_entries(witness_path)
        assert len(anchor2) == 2
        assert witness2 == anchor2
        assert witness2[1]["prev_hash"] == anchor1[0]["entry_hash"]
        assert resumed["control_witness_hash"] == anchor2[1]["entry_hash"]

        # 状态与锚链一起回滚到旧前缀：外部见证仍为 seq2，API 状态与写命令失败关闭。
        _write_control(control_path, state1_text)
        anchor_path.write_text(anchor1_text, encoding="utf-8")
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert "shorter than witness" in status[
            "auto_retention_control_last_sync_error"
        ]
        assert status["auto_retention_control_witness_entries"] == 2
        rolled_back = client.post(PAUSE_URL, headers=admin_headers)
        assert rolled_back.status_code == 503
        assert rolled_back.json()["code"] == 1010
        assert "shorter than witness" in rolled_back.json()["msg"]
        assert control_path.read_text(encoding="utf-8") == state1_text
        assert anchor_path.read_text(encoding="utf-8") == anchor1_text
        control_path.write_text(state2_text, encoding="utf-8")
        anchor_path.write_text(anchor2_text, encoding="utf-8")
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_last_sync_error"] is None
        assert status["auto_retention_control_witness_entries"] == 2

        # 篡改见证条目：失败关闭且不覆盖状态/锚链/见证文件。
        tampered_witness = [dict(entry) for entry in witness2]
        tampered_witness[1]["recorded_at"] = utc_now()
        _write_entries(witness_path, tampered_witness)
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert "witness mismatch" in status["auto_retention_control_last_sync_error"]
        failed = client.post(RESUME_URL, headers=admin_headers)
        assert failed.status_code == 503
        assert failed.json()["code"] == 1010
        assert "witness mismatch" in failed.json()["msg"]
        witness_path.write_text(witness2_text, encoding="utf-8")
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_last_sync_error"] is None

        # 见证缺失但锚链存在：失败关闭。
        witness_path.unlink()
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert "witness missing" in status["auto_retention_control_last_sync_error"]
        missing = client.post(RESUME_URL, headers=admin_headers)
        assert missing.status_code == 503
        assert missing.json()["code"] == 1010
        assert "witness missing" in missing.json()["msg"]
        witness_path.write_text(witness2_text, encoding="utf-8")
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_last_sync_error"] is None

        # 见证落后于锚链的合法前缀：可读，下一次写入自动补齐全部见证条目。
        witness_lag_text = "".join(
            json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
            for entry in witness2[:1]
        )
        witness_path.write_text(witness_lag_text, encoding="utf-8")
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_last_sync_error"] is None
        assert status["auto_retention_control_witness_entries"] == 1
        assert status["auto_retention_control_anchor_entries"] == 2

        # 模拟见证追加 IO 失败：状态/锚链/见证全部回退到写入前字节，命令失败关闭。
        real_open = Path.open

        def flaky_open(self_path: Path, mode: str = "r", *args, **kwargs):
            if self_path.resolve() == witness_path.resolve() and "a" in mode:
                raise OSError("simulated control state witness append failure")
            return real_open(self_path, mode, *args, **kwargs)

        with monkeypatch.context() as patch_ctx:
            patch_ctx.setattr(Path, "open", flaky_open)
            failed_write = client.post(PAUSE_URL, headers=admin_headers)
        assert failed_write.status_code == 503
        assert failed_write.json()["code"] == 1010
        assert "control state witness write failed" in failed_write.json()["msg"]
        assert control_path.read_text(encoding="utf-8") == state2_text
        assert anchor_path.read_text(encoding="utf-8") == anchor2_text
        assert witness_path.read_text(encoding="utf-8") == witness_lag_text
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_sequence"] == 2
        assert status["auto_retention_control_witness_sequence"] == 1
        assert status["auto_retention_control_witness_entries"] == 1
        assert status["auto_retention_paused"] is False
        assert status["auto_retention_control_sync_errors"] >= 1
        assert status["auto_retention_control_last_sync_error"] is None

        # 重试成功：补齐 lag 条目并追加新条目，见证与锚链再次逐条一致。
        retried = client.post(PAUSE_URL, headers=admin_headers)
        assert retried.status_code == 200
        retried_data = retried.json()["data"]
        assert retried_data["control_sequence"] == 3
        assert retried_data["control_witness_sequence"] == 3
        assert retried_data["control_witness_entries"] == 3
        final_anchor = _read_entries(anchor_path)
        final_witness = _read_entries(witness_path)
        assert len(final_anchor) == 3
        assert final_witness == final_anchor
        assert final_witness[2]["prev_hash"] == anchor2[1]["entry_hash"]
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_witness_entries"] == 3
        assert status["auto_retention_control_witness_sequence"] == 3
        assert status["auto_retention_control_witness_hash"] == final_witness[2][
            "entry_hash"
        ]
        assert status["auto_retention_control_last_sync_error"] is None
        metrics = client.get("/metrics", headers=admin_headers).text
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_sequence 3"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_entries 3"
            in metrics
        )
        assert status["records_written"] == 0