"""v0.29.0 自动对账共享控制状态追加式单调锚链与回滚检出测试。"""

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
    GENESIS_HASH,
    AuditLog,
    AuditRetentionError,
    _compute_control_state_sha256,
    utc_now,
)
from app.main import app

STATUS_URL = "/api/v1/audit/status"
PAUSE_URL = "/api/v1/audit/retention/auto/pause"
RESUME_URL = "/api/v1/audit/retention/auto/resume"
HMAC_KEY = "retention-control-anchor-secret"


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
        "request_id": f"retention-anchor-{index}",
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


def _read_anchor_entries(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _write_anchor_entries(path: Path, entries: list[dict]) -> None:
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


def test_control_state_monotonic_anchor_rotation_rollback_and_revocation(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    control_path = tmp_path / "audit-auto-control.json"
    anchor_path = tmp_path / "audit-auto-control.anchor.jsonl"
    priv1, pub1, b64_1, kid1 = _keys()
    priv2, pub2, b64_2, kid2 = _keys()
    assert kid1 != kid2
    trust2 = json.dumps([{"key_id": kid2, "public_key": pub2}])
    trust1 = json.dumps([{"key_id": kid1, "public_key": pub1}])
    trust_both = json.dumps(
        [
            {"key_id": kid1, "public_key": pub1},
            {"key_id": kid2, "public_key": pub2},
        ]
    )

    audit1 = _make_audit(
        tmp_path,
        control_path=control_path,
        anchor_path=anchor_path,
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
        assert initial["auto_retention_control_anchor_configured"] is True
        assert initial["auto_retention_control_anchor_sequence"] == 0
        assert initial["auto_retention_control_anchor_hash"] is None
        assert initial["auto_retention_control_anchor_entries"] == 0

        paused = audit1.pause_auto_retention_scheduler()
        assert paused["changed"] is True
        assert paused["control_sequence"] == 1
        assert paused["control_anchor_configured"] is True
        assert paused["control_anchor_sequence"] == 1
        assert isinstance(paused["control_anchor_hash"], str)
        assert len(paused["control_anchor_hash"]) == 64
        state1 = _read_control(control_path)
        assert _compute_control_state_sha256(state1) == (
            _read_anchor_entries(anchor_path)[0]["state_sha256"]
        )
        anchor1 = _read_anchor_entries(anchor_path)
        assert len(anchor1) == 1
        assert anchor1[0]["version"] == 1
        assert anchor1[0]["history_seq"] == 1
        assert anchor1[0]["prev_hash"] == GENESIS_HASH
        assert anchor1[0]["sequence"] == 1
        assert anchor1[0]["signature_algorithm"] == "ed25519"
        assert anchor1[0]["key_id"] == kid1
        assert anchor1[0]["public_key"] == b64_1
        assert anchor1[0]["entry_hash"] == paused["control_anchor_hash"]

        synced = _wait_for(
            lambda: audit2.status()
            if audit2.status()["auto_retention_control_sequence"] == 1
            else {}
        )
        assert synced
        assert synced["auto_retention_paused"] is True
        assert synced["auto_retention_control_anchor_sequence"] == 1
        assert synced["auto_retention_control_anchor_entries"] == 1
        assert synced["auto_retention_control_anchor_hash"] == anchor1[0]["entry_hash"]

        resumed = audit2.resume_auto_retention_scheduler()
        assert resumed["changed"] is True
        assert resumed["control_sequence"] == 2
        assert resumed["control_anchor_sequence"] == 2
        state2 = _read_control(control_path)
        anchor2 = _read_anchor_entries(anchor_path)
        assert len(anchor2) == 2
        assert anchor2[1]["history_seq"] == 2
        assert anchor2[1]["prev_hash"] == anchor1[0]["entry_hash"]
        assert anchor2[1]["sequence"] == 2
        assert anchor2[1]["key_id"] == kid2
        assert anchor2[1]["public_key"] == b64_2
        assert anchor2[1]["state_sha256"] == _compute_control_state_sha256(state2)
        assert anchor2[1]["entry_hash"] == resumed["control_anchor_hash"]
        saved_anchor_text = anchor_path.read_text(encoding="utf-8")

        synced1 = _wait_for(
            lambda: audit1.status()
            if audit1.status()["auto_retention_control_sequence"] == 2
            else {}
        )
        assert synced1
        assert synced1["auto_retention_control_anchor_sequence"] == 2
        assert synced1["auto_retention_control_anchor_entries"] == 2
        assert synced1["auto_retention_control_anchor_hash"] == anchor2[1]["entry_hash"]

        # 仅回滚状态文件到旧的合法签名状态：锚链最新序号更高，必须拒绝且不改本地状态。
        _write_control(control_path, state1)
        rolled_back = audit1.status()
        assert rolled_back["auto_retention_control_sequence"] == 2
        assert rolled_back["auto_retention_paused"] is False
        assert "anchor mismatch" in rolled_back["auto_retention_control_last_sync_error"]
        with pytest.raises(AuditRetentionError, match="anchor mismatch"):
            audit1.pause_auto_retention_scheduler()
        assert _read_control(control_path)["sequence"] == 1
        _write_control(control_path, state2)
        recovered = audit1.status()
        assert recovered["auto_retention_control_last_sync_error"] is None
        assert recovered["auto_retention_control_anchor_sequence"] == 2

        # 仅回滚锚链到旧的合法前缀：状态文件序号更高，同样必须失败关闭。
        _write_anchor_entries(anchor_path, [anchor1[0]])
        short_anchor = audit1.status()
        assert "anchor mismatch" in short_anchor[
            "auto_retention_control_last_sync_error"
        ]
        assert short_anchor["auto_retention_control_anchor_sequence"] == 2
        anchor_path.write_text(saved_anchor_text, encoding="utf-8")
        repaired = audit1.status()
        assert repaired["auto_retention_control_last_sync_error"] is None
        assert repaired["auto_retention_control_anchor_entries"] == 2

        # 篡改锚链条目字段：入口哈希校验失败并保留上一次已验证锚点观测值。
        tampered_anchor = [dict(entry) for entry in anchor2]
        tampered_anchor[1]["recorded_at"] = utc_now()
        _write_anchor_entries(anchor_path, tampered_anchor)
        tampered_status = audit1.status()
        assert "entry hash mismatch" in tampered_status[
            "auto_retention_control_last_sync_error"
        ]
        assert tampered_status["auto_retention_control_anchor_entries"] == 2
        anchor_path.write_text(saved_anchor_text, encoding="utf-8")
        assert audit1.status()["auto_retention_control_last_sync_error"] is None

        # 锚链缺失或状态缺失任一文件：读取、轮询与启动均失败关闭。
        anchor_path.unlink()
        missing_anchor = audit1.status()
        assert "anchor missing" in missing_anchor[
            "auto_retention_control_last_sync_error"
        ]
        with pytest.raises(AuditRetentionError, match="anchor missing"):
            audit1.resume_auto_retention_scheduler()
        anchor_path.write_text(saved_anchor_text, encoding="utf-8")
        assert audit1.status()["auto_retention_control_last_sync_error"] is None

        control_path.unlink()
        missing_state = audit1.status()
        assert "state file missing while anchor present" in missing_state[
            "auto_retention_control_last_sync_error"
        ]
        restart = _make_audit(
            tmp_path,
            control_path=control_path,
            anchor_path=anchor_path,
            retention_segments=2,
            auto_interval=1,
            overdue_grace=0,
            signing_private_key_pem=priv2,
            signing_trusted_public_keys=trust1,
        )
        with pytest.raises(
            AuditRetentionError, match="state file missing while anchor present"
        ):
            restart.start_auto_retention_scheduler()
        _write_control(control_path, state2)
        assert audit1.status()["auto_retention_control_last_sync_error"] is None

        # 只读验证进程可验证状态与整条锚链，但写入命令失败关闭且文件字节不变。
        verifier = _make_audit(
            tmp_path,
            control_path=control_path,
            anchor_path=anchor_path,
            retention_segments=2,
            auto_interval=1,
            overdue_grace=0,
            signing_trusted_public_keys=trust_both,
        )
        assert verifier.start_auto_retention_scheduler() is True
        try:
            verifier_status = verifier.status()
            assert verifier_status["auto_retention_control_anchor_sequence"] == 2
            assert verifier_status["auto_retention_control_anchor_entries"] == 2
            assert verifier_status["auto_retention_control_signed"] is True
            before_state = control_path.read_bytes()
            before_anchor = anchor_path.read_bytes()
            with pytest.raises(
                AuditRetentionError,
                match="control state signing key unavailable",
            ):
                verifier.pause_auto_retention_scheduler()
            assert control_path.read_bytes() == before_state
            assert anchor_path.read_bytes() == before_anchor
        finally:
            assert verifier.stop_auto_retention_scheduler() is True

        # 已吊销的旧密钥即使只出现在锚链历史第一条，也要被拒绝。
        revoked = _make_audit(
            tmp_path,
            control_path=control_path,
            anchor_path=anchor_path,
            retention_segments=2,
            auto_interval=1,
            overdue_grace=0,
            signing_private_key_pem=priv2,
            signing_trusted_public_keys=trust1,
            signing_revoked_key_ids=json.dumps([kid1]),
        )
        with pytest.raises(
            AuditRetentionError,
            match="control state anchor invalid: signing key revoked",
        ):
            revoked.start_auto_retention_scheduler()
    finally:
        assert audit1.stop_auto_retention_scheduler() is True
        assert audit2.stop_auto_retention_scheduler() is True


def test_control_anchor_config_api_metrics_rollback_and_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    control_path = tmp_path / "audit-auto-control.json"
    anchor_path = tmp_path / "audit-auto-control.anchor.jsonl"

    # 配置校验：锚路径必须搭配控制状态路径、不得与其他持久文件冲突。
    orphan = AuditLog(
        path=str(tmp_path / "orphan-audit.jsonl"),
        hmac_key=HMAC_KEY,
        retention_auto_control_anchor_path=str(anchor_path),
    )
    orphan_status = orphan.status()
    assert orphan_status["healthy"] is False
    assert orphan_status["auto_retention_control_anchor_configured"] is False
    assert "requires AUDIT_RETENTION_AUTO_CONTROL_PATH" in orphan_status["last_error"]
    with pytest.raises(ValueError, match="conflicts with control state anchor path"):
        AuditLog(
            path=str(tmp_path / "conflict-audit.jsonl"),
            hmac_key=HMAC_KEY,
            retention_auto_control_path=str(control_path),
            retention_auto_control_anchor_path=str(control_path),
        )
    conflicting = AuditLog(
        path=str(tmp_path / "conflict-audit-2.jsonl"),
        hmac_key=HMAC_KEY,
        retention_auto_control_path=str(control_path),
        retention_auto_control_anchor_path=str(tmp_path / "conflict-audit-2.jsonl"),
    )
    conflict_status = conflicting.status()
    assert conflict_status["healthy"] is False
    assert "AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH conflicts" in conflict_status[
        "last_error"
    ]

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
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY", priv)
    monkeypatch.setenv("AUDIT_SIGNING_KEY_ID", "control-anchor-k1")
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
        assert initial["auto_retention_control_anchor_configured"] is True
        assert initial["auto_retention_control_anchor_sequence"] == 0
        assert initial["auto_retention_control_anchor_hash"] is None
        assert initial["auto_retention_control_anchor_entries"] == 0
        metrics = client.get("/metrics", headers=admin_headers).text
        assert (
            "ecommerce_compliance_audit_auto_retention_control_anchor_configured 1"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_anchor_sequence 0"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_anchor_entries 0"
            in metrics
        )

        denied = client.post(PAUSE_URL, headers=tenant_headers)
        assert denied.status_code == 403
        assert denied.json()["code"] == 1005
        assert control_path.exists() is False
        assert anchor_path.exists() is False

        paused_resp = client.post(PAUSE_URL, headers=admin_headers)
        assert paused_resp.status_code == 200
        paused = paused_resp.json()["data"]
        assert paused["control_anchor_configured"] is True
        assert paused["control_anchor_sequence"] == 1
        assert isinstance(paused["control_anchor_hash"], str)
        state1 = _read_control(control_path)
        anchor1 = _read_anchor_entries(anchor_path)
        assert len(anchor1) == 1
        assert anchor1[0]["signature_algorithm"] == "ed25519"
        assert anchor1[0]["key_id"] == "control-anchor-k1"
        assert anchor1[0]["state_sha256"] == _compute_control_state_sha256(state1)
        saved_state1_text = control_path.read_text(encoding="utf-8")
        saved_anchor1_text = anchor_path.read_text(encoding="utf-8")

        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_anchor_sequence"] == 1
        assert status["auto_retention_control_anchor_entries"] == 1
        assert status["auto_retention_control_anchor_hash"] == anchor1[0]["entry_hash"]
        metrics = client.get("/metrics", headers=admin_headers).text
        assert (
            "ecommerce_compliance_audit_auto_retention_control_anchor_sequence 1"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_anchor_entries 1"
            in metrics
        )

        # 篡改锚链条目：状态查询与写命令都必须失败关闭，恢复后自动清错。
        tampered_anchor = dict(anchor1[0])
        tampered_anchor["recorded_at"] = utc_now()
        _write_anchor_entries(anchor_path, [tampered_anchor])
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert "entry hash mismatch" in status[
            "auto_retention_control_last_sync_error"
        ]
        assert status["auto_retention_paused"] is True
        assert status["auto_retention_control_sequence"] == 1
        failed = client.post(RESUME_URL, headers=admin_headers)
        assert failed.status_code == 503
        assert failed.json()["code"] == 1010
        assert "entry hash mismatch" in failed.json()["msg"]
        anchor_path.write_text(saved_anchor1_text, encoding="utf-8")
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_last_sync_error"] is None
        assert status["auto_retention_control_anchor_entries"] == 1

        resumed_resp = client.post(RESUME_URL, headers=admin_headers)
        assert resumed_resp.status_code == 200
        resumed = resumed_resp.json()["data"]
        assert resumed["control_sequence"] == 2
        assert resumed["control_anchor_sequence"] == 2
        state2_text = control_path.read_text(encoding="utf-8")
        anchor2_text = anchor_path.read_text(encoding="utf-8")
        anchor2 = _read_anchor_entries(anchor_path)
        assert len(anchor2) == 2
        assert anchor2[1]["prev_hash"] == anchor1[0]["entry_hash"]
        assert anchor2[1]["state_sha256"] == _compute_control_state_sha256(
            json.loads(state2_text)
        )

        # 状态回滚到旧的合法签名状态：API 写命令 503/1010，状态文件不被覆盖。
        _write_control(control_path, saved_state1_text)
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert "anchor mismatch" in status["auto_retention_control_last_sync_error"]
        assert status["auto_retention_control_sequence"] == 2
        assert status["auto_retention_paused"] is False
        rolled_back = client.post(PAUSE_URL, headers=admin_headers)
        assert rolled_back.status_code == 503
        assert rolled_back.json()["code"] == 1010
        assert "anchor mismatch" in rolled_back.json()["msg"]
        assert control_path.read_text(encoding="utf-8") == saved_state1_text
        control_path.write_text(state2_text, encoding="utf-8")
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_last_sync_error"] is None
        assert status["auto_retention_control_anchor_sequence"] == 2

        # 锚链文件缺失：状态查询与写命令失败关闭，恢复锚链后继续工作。
        anchor_path.unlink()
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert "anchor missing" in status["auto_retention_control_last_sync_error"]
        missing = client.post(PAUSE_URL, headers=admin_headers)
        assert missing.status_code == 503
        assert missing.json()["code"] == 1010
        assert "anchor missing" in missing.json()["msg"]
        anchor_path.write_text(anchor2_text, encoding="utf-8")
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_last_sync_error"] is None
        assert status["auto_retention_control_anchor_entries"] == 2

        # 模拟锚链追加 IO 失败：状态文件与锚链都回退到写入前字节，命令失败关闭。
        real_open = Path.open

        def flaky_open(self_path: Path, mode: str = "r", *args, **kwargs):
            if (
                self_path.resolve() == anchor_path.resolve()
                and "a" in mode
            ):
                raise OSError("simulated control state anchor append failure")
            return real_open(self_path, mode, *args, **kwargs)

        with monkeypatch.context() as patch_ctx:
            patch_ctx.setattr(Path, "open", flaky_open)
            failed_write = client.post(PAUSE_URL, headers=admin_headers)
        assert failed_write.status_code == 503
        assert failed_write.json()["code"] == 1010
        assert "control state anchor write failed" in failed_write.json()["msg"]
        assert control_path.read_text(encoding="utf-8") == state2_text
        assert anchor_path.read_text(encoding="utf-8") == anchor2_text
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_sequence"] == 2
        assert status["auto_retention_control_anchor_sequence"] == 2
        assert status["auto_retention_paused"] is False
        assert status["auto_retention_control_sync_errors"] >= 1
        assert status["auto_retention_control_last_sync_error"] is None

        retried = client.post(PAUSE_URL, headers=admin_headers)
        assert retried.status_code == 200
        retried_data = retried.json()["data"]
        assert retried_data["control_sequence"] == 3
        assert retried_data["control_anchor_sequence"] == 3
        final_anchor = _read_anchor_entries(anchor_path)
        assert len(final_anchor) == 3
        assert final_anchor[2]["prev_hash"] == anchor2[1]["entry_hash"]
        status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert status["auto_retention_control_anchor_entries"] == 3
        assert status["auto_retention_control_last_sync_error"] is None
        assert status["records_written"] == 0