"""v0.28.0 自动对账共享控制状态 Ed25519 签名、轮换与吊销测试。"""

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

from app.audit import AuditLog, AuditRetentionError, utc_now
from app.main import app

STATUS_URL = "/api/v1/audit/status"
PAUSE_URL = "/api/v1/audit/retention/auto/pause"
RESUME_URL = "/api/v1/audit/retention/auto/resume"
HMAC_KEY = "retention-signed-control-secret"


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


def _keys() -> tuple[str, str, str, str]:
    """生成 Ed25519 密钥；返回 (private_pem, public_pem, public_b64, key_id)。"""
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
        "request_id": f"retention-signed-{index}",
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


def _wait_for(predicate, timeout: float = 8.0) -> dict:
    deadline = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < deadline:
        status = predicate()
        if status:
            return status
        time.sleep(0.05)
    return status


def test_signed_control_state_rotation_verification_and_revocation(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    control_path = tmp_path / "audit-auto-control.json"
    priv1, pub1, b64_1, kid1 = _keys()
    priv2, pub2, _, kid2 = _keys()
    assert kid1 != kid2
    trust2 = json.dumps([{"key_id": kid2, "public_key": pub2}])
    trust1 = json.dumps([{"key_id": kid1, "public_key": pub1}])

    audit1 = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=0,
        signing_private_key_pem=priv1,
        signing_trusted_public_keys=trust2,
    )
    audit2 = _make_audit(
        tmp_path,
        control_path=control_path,
        retention_segments=2,
        auto_interval=1,
        overdue_grace=0,
        signing_private_key_pem=priv2,
        signing_trusted_public_keys=trust1,
    )
    assert audit1.start_auto_retention_scheduler() is True
    assert audit2.start_auto_retention_scheduler() is True
    try:
        initial_status = audit1.status()
        assert initial_status["auto_retention_control_signature_required"] is True
        assert initial_status["auto_retention_control_signed"] is False
        assert initial_status["auto_retention_control_signature_key_id"] is None

        paused = audit1.pause_auto_retention_scheduler()
        assert paused["changed"] is True
        assert paused["control_sequence"] == 1
        assert paused["control_signature_required"] is True
        assert paused["control_signed"] is True
        assert paused["control_signature_key_id"] == kid1
        state = _read_control(control_path)
        assert state["sequence"] == 1
        assert state["paused"] is True
        assert state["signature_algorithm"] == "ed25519"
        assert state["key_id"] == kid1
        assert state["public_key"] == b64_1
        assert isinstance(state["signature"], str) and len(state["signature"]) > 40
        saved_seq1 = dict(state)

        synced = _wait_for(
            lambda: audit2.status()
            if audit2.status()["auto_retention_control_sequence"] == 1
            else {}
        )
        assert synced
        assert synced["auto_retention_paused"] is True
        assert synced["auto_retention_control_signed"] is True
        assert synced["auto_retention_control_signature_key_id"] == kid1
        assert synced["healthy"] is True

        # 只有信任公钥、没有私钥的只读验证进程可以加载状态，但写入命令必须失败关闭。
        verifier = _make_audit(
            tmp_path,
            control_path=control_path,
            retention_segments=2,
            auto_interval=1,
            overdue_grace=0,
            signing_trusted_public_keys=trust1,
        )
        assert verifier.start_auto_retention_scheduler() is True
        try:
            verifier_status = verifier.status()
            assert verifier_status["auto_retention_paused"] is True
            assert verifier_status["auto_retention_control_signed"] is True
            assert verifier_status["auto_retention_control_signature_key_id"] == kid1
            with pytest.raises(AuditRetentionError, match="signing key unavailable"):
                verifier.resume_auto_retention_scheduler()
            assert _read_control(control_path) == saved_seq1
        finally:
            assert verifier.stop_auto_retention_scheduler() is True

        resumed = audit2.resume_auto_retention_scheduler()
        assert resumed["changed"] is True
        assert resumed["reason"] == "resumed"
        assert resumed["control_sequence"] == 2
        assert resumed["control_signed"] is True
        assert resumed["control_signature_key_id"] == kid2
        state2 = _read_control(control_path)
        assert state2["sequence"] == 2
        assert state2["paused"] is False
        assert state2["key_id"] == kid2

        synced1 = _wait_for(
            lambda: audit1.status()
            if audit1.status()["auto_retention_control_sequence"] == 2
            else {}
        )
        assert synced1
        assert synced1["auto_retention_paused"] is False
        assert synced1["auto_retention_control_signed"] is True
        assert synced1["auto_retention_control_signature_key_id"] == kid2
        assert synced1["auto_retention_control_last_sync_error"] is None
        assert synced1["healthy"] is True

        # 篡改签名覆盖字段但保留旧签名：必须报 signature invalid。
        tampered = dict(state2)
        tampered["updated_at"] = utc_now()
        _write_control(control_path, tampered)
        failed = audit1.status()
        assert failed["auto_retention_control_sequence"] == 2
        assert failed["auto_retention_control_sync_errors"] >= 1
        assert "signature invalid" in failed[
            "auto_retention_control_last_sync_error"
        ]
        with pytest.raises(AuditRetentionError, match="signature invalid"):
            audit1.pause_auto_retention_scheduler()

        # 去掉签名字段：签名必需模式必须拒绝无签名状态。
        unsigned = {
            key: value
            for key, value in state2.items()
            if key not in ("signature_algorithm", "key_id", "public_key", "signature")
        }
        _write_control(control_path, unsigned)
        missing = audit1.status()
        assert "signature missing" in missing["auto_retention_control_last_sync_error"]

        # 未被信任/当前密钥覆盖的有效签名同样失败关闭。
        foreign_dir = tmp_path / "foreign"
        foreign_dir.mkdir()
        priv3, _, _, kid3 = _keys()
        assert kid3 not in (kid1, kid2)
        foreign_control = tmp_path / "foreign-control.json"
        foreign = _make_audit(
            foreign_dir,
            control_path=foreign_control,
            retention_segments=2,
            auto_interval=5,
            overdue_grace=30,
            signing_private_key_pem=priv3,
        )
        assert foreign.start_auto_retention_scheduler() is True
        try:
            foreign_paused = foreign.pause_auto_retention_scheduler()
            assert foreign_paused["control_signature_key_id"] == kid3
        finally:
            assert foreign.stop_auto_retention_scheduler() is True
        untrusted = _make_audit(
            tmp_path,
            control_path=foreign_control,
            retention_segments=2,
            auto_interval=1,
            overdue_grace=0,
            signing_private_key_pem=priv2,
            signing_trusted_public_keys=trust1,
        )
        with pytest.raises(AuditRetentionError, match="signing key mismatch"):
            untrusted.start_auto_retention_scheduler()

        _write_control(control_path, saved_seq1)
        revoked = _make_audit(
            tmp_path,
            control_path=control_path,
            retention_segments=2,
            auto_interval=1,
            overdue_grace=0,
            signing_private_key_pem=priv2,
            signing_trusted_public_keys=trust1,
            signing_revoked_key_ids=json.dumps([kid1]),
        )
        with pytest.raises(AuditRetentionError, match="signing key revoked"):
            revoked.start_auto_retention_scheduler()
        unconfigured = _make_audit(
            tmp_path,
            control_path=control_path,
            retention_segments=2,
            auto_interval=1,
            overdue_grace=0,
        )
        with pytest.raises(AuditRetentionError, match="signature verification unavailable"):
            unconfigured.start_auto_retention_scheduler()
    finally:
        assert audit1.stop_auto_retention_scheduler() is True
        assert audit2.stop_auto_retention_scheduler() is True


def test_signed_control_api_status_metrics_and_tamper_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, _, _, kid = _keys()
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
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY", priv)
    monkeypatch.setenv("AUDIT_SIGNING_KEY_ID", "control-signing-k1")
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
        assert initial["auto_retention_control_signature_required"] is True
        assert initial["auto_retention_control_signed"] is False
        assert initial["auto_retention_control_signature_key_id"] is None
        metrics = client.get("/metrics", headers=admin_headers).text
        assert (
            "ecommerce_compliance_audit_auto_retention_control_signature_required 1"
            in metrics
        )
        assert "ecommerce_compliance_audit_auto_retention_control_signed 0" in metrics

        denied = client.post(PAUSE_URL, headers=tenant_headers)
        assert denied.status_code == 403
        assert denied.json()["code"] == 1005
        assert control_path.exists() is False

        paused_resp = client.post(PAUSE_URL, headers=admin_headers)
        assert paused_resp.status_code == 200
        paused = paused_resp.json()["data"]
        assert paused["control_signature_required"] is True
        assert paused["control_signed"] is True
        assert paused["control_signature_key_id"] == "control-signing-k1"
        signed_state = _read_control(control_path)
        assert signed_state["signature_algorithm"] == "ed25519"
        assert signed_state["key_id"] == "control-signing-k1"
        assert signed_state["signature"]
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_signed"] is True
        assert (
            status["auto_retention_control_signature_key_id"]
            == "control-signing-k1"
        )
        metrics = client.get("/metrics", headers=admin_headers).text
        assert "ecommerce_compliance_audit_auto_retention_control_signed 1" in metrics

        tampered = dict(signed_state)
        tampered["updated_at"] = utc_now()
        _write_control(control_path, tampered)
        failed = client.post(RESUME_URL, headers=admin_headers)
        assert failed.status_code == 503
        body = failed.json()
        assert body["code"] == 1010
        assert "signature invalid" in body["msg"]
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_paused"] is True
        assert status["auto_retention_control_sequence"] == 1
        assert status["auto_retention_control_sync_errors"] >= 1
        assert "signature invalid" in status["auto_retention_control_last_sync_error"]

        unsigned = {
            key: value
            for key, value in signed_state.items()
            if key not in ("signature_algorithm", "key_id", "public_key", "signature")
        }
        _write_control(control_path, unsigned)
        failed_missing = client.post(RESUME_URL, headers=admin_headers)
        assert failed_missing.status_code == 503
        assert "signature missing" in failed_missing.json()["msg"]

        _write_control(control_path, signed_state)
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_last_sync_error"] is None
        assert status["healthy"] is True
        resumed_resp = client.post(RESUME_URL, headers=admin_headers)
        assert resumed_resp.status_code == 200
        resumed = resumed_resp.json()["data"]
        assert resumed["changed"] is True
        assert resumed["control_sequence"] == 2
        assert resumed["control_signed"] is True
        assert resumed["control_signature_key_id"] == "control-signing-k1"
        final_state = _read_control(control_path)
        assert final_state["sequence"] == 2
        assert final_state["paused"] is False
        assert final_state["key_id"] == "control-signing-k1"
        assert client.get(STATUS_URL, headers=admin_headers).json()["data"][
            "records_written"
        ] == 0