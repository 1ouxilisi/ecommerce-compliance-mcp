"""v0.31.0–v0.32.0 只读见证钉住检查点、整链回滚检出、单调推进与滞后观测测试。"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.audit import AuditLog, AuditRetentionError
from app.main import app

STATUS_URL = "/api/v1/audit/status"
PAUSE_URL = "/api/v1/audit/retention/auto/pause"
RESUME_URL = "/api/v1/audit/retention/auto/resume"
HMAC_KEY = "retention-control-witness-pin-secret"
REPO_ROOT = Path(__file__).resolve().parents[1]
EXPORT_SCRIPT = REPO_ROOT / "scripts" / "export_control_witness_pin.py"
ADVANCE_SCRIPT = REPO_ROOT / "scripts" / "advance_control_witness_pin.py"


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


def _private_pem() -> str:
    private_key = Ed25519PrivateKey.generate()
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _entry(index: int) -> dict:
    return {
        "ts": "2026-12-30T00:00:00Z",
        "request_id": f"retention-witness-pin-{index}",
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
        "receipt": "x" * 120,
    }


def _make_audit(
    directory: Path,
    *,
    control_path: Path | None = None,
    anchor_path: Path | None = None,
    witness_path: Path | None = None,
    pin_path: Path | None = None,
    retention_segments: int = 8,
    auto_interval: int = 0,
    signing_private_key_pem: str | None = None,
) -> AuditLog:
    return AuditLog(
        path=str(directory / "audit.jsonl"),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=retention_segments,
        retention_max_bytes=0,
        retention_max_age_seconds=0,
        retention_auto_interval_seconds=auto_interval,
        retention_auto_overdue_grace_seconds=0,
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
        retention_auto_control_witness_pin_path=(
            str(pin_path) if pin_path is not None else ""
        ),
        signing_private_key_pem=signing_private_key_pem,
    )


def _seed_segments(directory: Path) -> None:
    audit = _make_audit(directory)
    for index in range(6):
        assert audit.record(_entry(index)) is True


def _export_pin(witness_path: Path, pin_path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(EXPORT_SCRIPT),
            "--witness",
            str(witness_path),
            "--out",
            str(pin_path),
        ],
        cwd=str(REPO_ROOT),
        text=True,
        capture_output=True,
        check=False,
    )


def _advance_pin(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ADVANCE_SCRIPT), *args],
        cwd=str(REPO_ROOT),
        text=True,
        capture_output=True,
        check=False,
    )


def _read_entries(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _snapshot(path: Path) -> bytes:
    return path.read_bytes()


def _wait_for(predicate, timeout: float = 8.0) -> dict:
    deadline = time.monotonic() + timeout
    status: dict = {}
    while time.monotonic() < deadline:
        status = predicate()
        if status:
            return status
        time.sleep(0.05)
    return status


def test_control_witness_pin_config_helper_and_rollback(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    control_path = tmp_path / "audit-auto-control.json"
    anchor_path = tmp_path / "audit-auto-control.anchor.jsonl"
    witness_path = tmp_path / "separate-witness" / "audit-auto-control.witness.jsonl"
    pin_path = tmp_path / "protected-pin" / "audit-auto-control.witness.pin.json"

    # 配置校验：钉住路径必须搭配控制状态/锚链/见证，且不得与审计日志路径冲突。
    orphan = AuditLog(
        path=str(tmp_path / "pin-orphan-audit.jsonl"),
        hmac_key=HMAC_KEY,
        retention_auto_control_witness_pin_path=str(pin_path),
    )
    orphan_status = orphan.status()
    assert orphan_status["healthy"] is False
    assert orphan_status["auto_retention_control_witness_pin_configured"] is False
    assert "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH requires" in (
        orphan_status["last_error"]
    )
    conflict_log = tmp_path / "pin-conflict-audit.jsonl"
    conflicting = AuditLog(
        path=str(conflict_log),
        hmac_key=HMAC_KEY,
        retention_auto_control_path=str(tmp_path / "pin-conflict-control.json"),
        retention_auto_control_anchor_path=str(tmp_path / "pin-conflict-anchor.jsonl"),
        retention_auto_control_witness_path=str(tmp_path / "pin-conflict-witness.jsonl"),
        retention_auto_control_witness_pin_path=str(conflict_log),
    )
    conflict_status = conflicting.status()
    assert conflict_status["healthy"] is False
    assert conflict_status["auto_retention_control_witness_pin_configured"] is False
    assert (
        "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH conflicts with audit log path"
        in conflict_status["last_error"]
    )

    priv = _private_pem()
    bootstrap = _make_audit(
        tmp_path,
        control_path=control_path,
        anchor_path=anchor_path,
        witness_path=witness_path,
        retention_segments=2,
        auto_interval=1,
        signing_private_key_pem=priv,
    )
    assert bootstrap.start_auto_retention_scheduler() is True
    try:
        paused = bootstrap.pause_auto_retention_scheduler()
        assert paused["changed"] is True
        assert paused["control_sequence"] == 1
        assert paused["control_witness_entries"] == 1
        assert len(paused) == 29
        assert paused["control_witness_pin_configured"] is False
        assert paused["control_witness_pin_sequence"] == 0
        assert paused["control_witness_pin_hash"] is None
        assert paused["control_witness_pin_entries"] == 0
        assert paused["control_witness_pin_lag_entries"] == 0
        state1 = _snapshot(control_path)
        anchor1 = _snapshot(anchor_path)
        witness1 = _snapshot(witness_path)
        entry1 = _read_entries(witness_path)[0]

        resumed = bootstrap.resume_auto_retention_scheduler()
        assert resumed["changed"] is True
        assert resumed["control_sequence"] == 2
        assert resumed["control_witness_entries"] == 2
        entry2 = _read_entries(witness_path)[1]
    finally:
        assert bootstrap.stop_auto_retention_scheduler() is True

    exported = _export_pin(witness_path, pin_path)
    assert exported.returncode == 0, exported.stderr
    pin = json.loads(pin_path.read_text(encoding="utf-8"))
    assert pin["version"] == 1
    assert pin["history_seq"] == 2
    assert pin["sequence"] == 2
    assert pin["entry_hash"] == entry2["entry_hash"]
    assert pin["pinned_at"].endswith("Z")
    pin_bytes = pin_path.read_bytes()

    # 篡改见证时导出脚本拒绝写出检查点。
    bad_witness = tmp_path / "tampered.witness.jsonl"
    tampered = _read_entries(witness_path)
    tampered[1]["sequence"] = 99
    bad_witness.write_text(
        "".join(json.dumps(item) + "\n" for item in tampered), encoding="utf-8"
    )
    refused = _export_pin(bad_witness, tmp_path / "refused-pin.json")
    assert refused.returncode != 0
    assert "malformed control sequence" in refused.stderr
    assert (tmp_path / "refused-pin.json").exists() is False

    verifier = _make_audit(
        tmp_path,
        control_path=control_path,
        anchor_path=anchor_path,
        witness_path=witness_path,
        pin_path=pin_path,
        retention_segments=2,
        auto_interval=1,
        signing_private_key_pem=priv,
    )
    assert verifier.start_auto_retention_scheduler() is True
    try:
        initial = verifier.status()
        assert initial["auto_retention_control_witness_pin_configured"] is True
        assert initial["auto_retention_control_witness_pin_sequence"] == 2
        assert initial["auto_retention_control_witness_pin_hash"] == entry2["entry_hash"]
        assert initial["auto_retention_control_witness_pin_entries"] == 2
        assert initial["auto_retention_control_witness_pin_lag_entries"] == 0
        assert initial["auto_retention_control_last_sync_error"] is None
        assert pin_path.read_bytes() == pin_bytes

        paused3 = verifier.pause_auto_retention_scheduler()
        assert paused3["changed"] is True
        assert paused3["control_sequence"] == 3
        assert paused3["control_witness_entries"] == 3
        assert paused3["control_witness_pin_configured"] is True
        assert paused3["control_witness_pin_sequence"] == 2
        assert paused3["control_witness_pin_hash"] == entry2["entry_hash"]
        assert paused3["control_witness_pin_entries"] == 2
        assert paused3["control_witness_pin_lag_entries"] == 1
        assert len(paused3) == 29
        assert pin_path.read_bytes() == pin_bytes
        state3 = _snapshot(control_path)
        anchor3 = _snapshot(anchor_path)
        witness3 = _snapshot(witness_path)

        # 状态、整份锚链与见证一起回滚到 seq1：钉住检查点为 seq2，必须失败关闭。
        control_path.write_bytes(state1)
        anchor_path.write_bytes(anchor1)
        witness_path.write_bytes(witness1)
        rolled = verifier.status()
        assert "shorter than pinned checkpoint (2 entries)" in rolled[
            "auto_retention_control_last_sync_error"
        ]
        assert rolled["auto_retention_control_witness_pin_entries"] == 2
        before = (control_path.read_bytes(), anchor_path.read_bytes(), witness_path.read_bytes())
        with pytest.raises(
            AuditRetentionError, match="shorter than pinned checkpoint"
        ):
            verifier.resume_auto_retention_scheduler()
        after = (control_path.read_bytes(), anchor_path.read_bytes(), witness_path.read_bytes())
        assert after == before
        assert pin_path.read_bytes() == pin_bytes

        # 恢复三文件后自动清错。
        control_path.write_bytes(state3)
        anchor_path.write_bytes(anchor3)
        witness_path.write_bytes(witness3)
        recovered = verifier.status()
        assert recovered["auto_retention_control_last_sync_error"] is None
        assert recovered["auto_retention_control_witness_pin_entries"] == 2

        # 钉住检查点字段不匹配：失败关闭并保留上次已验证统计。
        bad_pin = dict(pin)
        bad_pin["entry_hash"] = "0" * 64
        pin_path.write_text(json.dumps(bad_pin), encoding="utf-8")
        mismatch = verifier.status()
        assert "pinned checkpoint mismatch at entry 2" in mismatch[
            "auto_retention_control_last_sync_error"
        ]
        assert mismatch["auto_retention_control_witness_pin_entries"] == 2
        with pytest.raises(
            AuditRetentionError, match="pinned checkpoint mismatch at entry 2"
        ):
            verifier.resume_auto_retention_scheduler()

        # 钉住检查点超前于锚链：失败关闭。
        ahead_pin = dict(pin)
        ahead_pin["history_seq"] = 4
        ahead_pin["sequence"] = 4
        pin_path.write_text(json.dumps(ahead_pin), encoding="utf-8")
        ahead = verifier.status()
        assert "shorter than pinned checkpoint (4 entries)" in ahead[
            "auto_retention_control_last_sync_error"
        ]

        # 缺失/语法/结构错误均失败关闭。
        pin_path.unlink()
        missing = verifier.status()
        assert "witness pin invalid: pin missing" in missing[
            "auto_retention_control_last_sync_error"
        ]
        pin_path.write_text("{bad json", encoding="utf-8")
        malformed = verifier.status()
        assert "witness pin invalid: malformed JSON" in malformed[
            "auto_retention_control_last_sync_error"
        ]
        pin_path.write_text(
            json.dumps({**pin, "history_seq": True}), encoding="utf-8"
        )
        malformed_seq = verifier.status()
        assert "witness pin invalid: malformed history_seq" in malformed_seq[
            "auto_retention_control_last_sync_error"
        ]

        # 恢复检查点并推进到 seq1（合法前缀）：钉住统计随文件更新而变化。
        pin_path.write_bytes(pin_bytes)
        assert verifier.status()["auto_retention_control_last_sync_error"] is None
        prefix_witness = tmp_path / "prefix.witness.jsonl"
        prefix_witness.write_bytes(witness1)
        exported_prefix = _export_pin(prefix_witness, pin_path)
        assert exported_prefix.returncode == 0, exported_prefix.stderr
        prefix_pin = json.loads(pin_path.read_text(encoding="utf-8"))
        assert prefix_pin["history_seq"] == 1
        assert prefix_pin["entry_hash"] == entry1["entry_hash"]
        # pin 已配置后删掉锚链与见证：同样失败关闭。
        anchor_path.unlink()
        witness_path.unlink()
        absent = verifier.status()
        assert "anchor chain missing while pin present" in absent[
            "auto_retention_control_last_sync_error"
        ]
        anchor_path.write_bytes(anchor3)
        witness_path.write_bytes(witness3)
        final = verifier.status()
        assert final["auto_retention_control_last_sync_error"] is None
        assert final["auto_retention_control_witness_pin_entries"] == 1
        assert final["auto_retention_control_witness_pin_sequence"] == 1
        assert final["auto_retention_control_witness_pin_hash"] == entry1["entry_hash"]
        assert final["auto_retention_control_witness_pin_lag_entries"] == 2
    finally:
        assert verifier.stop_auto_retention_scheduler() is True


def test_control_witness_pin_api_metrics_three_file_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    control_path = tmp_path / "audit-auto-control.json"
    anchor_path = tmp_path / "audit-auto-control.anchor.jsonl"
    witness_path = tmp_path / "separate-witness" / "audit-auto-control.witness.jsonl"
    pin_path = tmp_path / "protected-pin" / "audit-auto-control.witness.pin.json"
    log_path = tmp_path / "audit.jsonl"
    priv = _private_pem()

    bootstrap = _make_audit(
        tmp_path,
        control_path=control_path,
        anchor_path=anchor_path,
        witness_path=witness_path,
        retention_segments=2,
        auto_interval=1,
        signing_private_key_pem=priv,
    )
    assert bootstrap.start_auto_retention_scheduler() is True
    try:
        assert bootstrap.pause_auto_retention_scheduler()["changed"] is True
        state1 = _snapshot(control_path)
        anchor1 = _snapshot(anchor_path)
        witness1 = _snapshot(witness_path)
        assert bootstrap.resume_auto_retention_scheduler()["changed"] is True
        state2 = _snapshot(control_path)
        anchor2 = _snapshot(anchor_path)
        witness2 = _snapshot(witness_path)
        entry2 = _read_entries(witness_path)[1]
    finally:
        assert bootstrap.stop_auto_retention_scheduler() is True
    exported = _export_pin(witness_path, pin_path)
    assert exported.returncode == 0, exported.stderr
    original_pin = pin_path.read_bytes()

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
    monkeypatch.setenv("AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH", str(witness_path))
    monkeypatch.setenv(
        "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH", str(pin_path)
    )
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY", priv)
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "admin-key", "tenant": "ops", "role": "admin"}]),
    )
    admin_headers = {"X-API-Key": "admin-key"}

    with TestClient(app) as client:
        initial = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert initial["auto_retention_control_witness_pin_configured"] is True
        assert initial["auto_retention_control_witness_pin_sequence"] == 2
        assert initial["auto_retention_control_witness_pin_hash"] == entry2["entry_hash"]
        assert initial["auto_retention_control_witness_pin_entries"] == 2
        assert initial["auto_retention_control_witness_pin_lag_entries"] == 0
        assert initial["auto_retention_control_last_sync_error"] is None
        metrics = client.get("/metrics", headers=admin_headers).text
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_pin_configured 1"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_pin_sequence 2"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_pin_entries 2"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_auto_retention_control_witness_pin_lag_entries 0"
            in metrics
        )
        assert pin_path.read_bytes() == original_pin

        paused_resp = client.post(PAUSE_URL, headers=admin_headers)
        assert paused_resp.status_code == 200
        paused = paused_resp.json()["data"]
        assert len(paused) == 29
        assert paused["control_sequence"] == 3
        assert paused["control_witness_sequence"] == 3
        assert paused["control_witness_entries"] == 3
        assert paused["control_witness_pin_configured"] is True
        assert paused["control_witness_pin_sequence"] == 2
        assert paused["control_witness_pin_hash"] == entry2["entry_hash"]
        assert paused["control_witness_pin_entries"] == 2
        assert paused["control_witness_pin_lag_entries"] == 1
        assert pin_path.read_bytes() == original_pin
        state3 = _snapshot(control_path)
        anchor3 = _snapshot(anchor_path)
        witness3 = _snapshot(witness_path)

        # 状态、锚链与见证一起回滚到 seq1（低于钉住 seq2）：命令失败关闭且不覆盖文件。
        control_path.write_bytes(state1)
        anchor_path.write_bytes(anchor1)
        witness_path.write_bytes(witness1)
        rolled_status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert "shorter than pinned checkpoint (2 entries)" in rolled_status[
            "auto_retention_control_last_sync_error"
        ]
        rolled_cmd = client.post(RESUME_URL, headers=admin_headers)
        assert rolled_cmd.status_code == 503
        assert rolled_cmd.json()["code"] == 1010
        assert "shorter than pinned checkpoint (2 entries)" in rolled_cmd.json()["msg"]
        assert control_path.read_bytes() == state1
        assert anchor_path.read_bytes() == anchor1
        assert witness_path.read_bytes() == witness1
        assert pin_path.read_bytes() == original_pin

        # 恢复三文件后同步错误自动清空。
        control_path.write_bytes(state3)
        anchor_path.write_bytes(anchor3)
        witness_path.write_bytes(witness3)
        restored = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert restored["auto_retention_control_last_sync_error"] is None
        assert restored["auto_retention_control_witness_pin_entries"] == 2

        # 钉住检查点被篡改：失败关闭并保留上次已验证钉住统计。
        pin_payload = json.loads(original_pin.decode("utf-8"))
        tampered_pin = dict(pin_payload)
        tampered_pin["sequence"] = 99
        pin_path.write_text(json.dumps(tampered_pin), encoding="utf-8")
        tampered_status = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert "pinned checkpoint mismatch at entry 2" in tampered_status[
            "auto_retention_control_last_sync_error"
        ]
        assert tampered_status["auto_retention_control_witness_pin_sequence"] == 2
        failed = client.post(RESUME_URL, headers=admin_headers)
        assert failed.status_code == 503
        assert failed.json()["code"] == 1010
        assert "pinned checkpoint mismatch at entry 2" in failed.json()["msg"]

        pin_path.write_bytes(original_pin)
        recovered = client.get(STATUS_URL, headers=admin_headers).json()["data"]
        assert recovered["auto_retention_control_last_sync_error"] is None
        assert recovered["records_written"] == 0


def test_advance_control_witness_pin_monotonic_idempotent_and_lag_hot_reload(
    tmp_path: Path,
) -> None:
    _seed_segments(tmp_path)
    control_path = tmp_path / "audit-auto-control.json"
    anchor_path = tmp_path / "audit-auto-control.anchor.jsonl"
    witness_path = tmp_path / "separate-witness" / "audit-auto-control.witness.jsonl"
    pin_path = tmp_path / "protected-pin" / "audit-auto-control.witness.pin.json"
    priv = _private_pem()
    bootstrap = _make_audit(
        tmp_path,
        control_path=control_path,
        anchor_path=anchor_path,
        witness_path=witness_path,
        retention_segments=2,
        auto_interval=1,
        signing_private_key_pem=priv,
    )
    assert bootstrap.start_auto_retention_scheduler() is True
    try:
        assert bootstrap.pause_auto_retention_scheduler()["changed"] is True
        assert bootstrap.resume_auto_retention_scheduler()["changed"] is True
        entries = _read_entries(witness_path)
        assert len(entries) == 2
        entry1, entry2 = entries
    finally:
        assert bootstrap.stop_auto_retention_scheduler() is True

    # 首次创建必须显式 --allow-create。
    missing = _advance_pin("--witness", str(witness_path), "--pin", str(pin_path))
    assert missing.returncode == 1
    assert "pass --allow-create" in missing.stderr
    assert pin_path.exists() is False

    # 可选前缀导出（--history-seq 1），并验证同目标幂等不改写字节。
    created = _advance_pin(
        "--witness",
        str(witness_path),
        "--pin",
        str(pin_path),
        "--allow-create",
        "--history-seq",
        "1",
    )
    assert created.returncode == 0, created.stderr
    pin1 = json.loads(pin_path.read_text(encoding="utf-8"))
    assert pin1["history_seq"] == 1
    assert pin1["sequence"] == 1
    assert pin1["entry_hash"] == entry1["entry_hash"]
    assert pin1["pinned_at"].endswith("Z")
    bytes1 = pin_path.read_bytes()
    same = _advance_pin(
        "--witness", str(witness_path), "--pin", str(pin_path), "--history-seq", "1"
    )
    assert same.returncode == 0, same.stderr
    assert pin_path.read_bytes() == bytes1

    # 推进会替换检查点到更新条目。
    advanced = _advance_pin("--witness", str(witness_path), "--pin", str(pin_path))
    assert advanced.returncode == 0, advanced.stderr
    pin2 = json.loads(pin_path.read_text(encoding="utf-8"))
    assert pin2["history_seq"] == 2
    assert pin2["sequence"] == 2
    assert pin2["entry_hash"] == entry2["entry_hash"]
    bytes2 = pin_path.read_bytes()
    assert bytes2 != bytes1

    # 回退到更早历史、min-history-seq 超目标、负锁超时均拒绝且不改写文件。
    regressed = _advance_pin(
        "--witness", str(witness_path), "--pin", str(pin_path), "--history-seq", "1"
    )
    assert regressed.returncode == 1
    assert "refusing to regress pin" in regressed.stderr
    assert pin_path.read_bytes() == bytes2
    too_new = _advance_pin(
        "--witness", str(witness_path), "--pin", str(pin_path), "--min-history-seq", "3"
    )
    assert too_new.returncode == 1
    assert "--min-history-seq 3 exceeds witness entries 2" in too_new.stderr
    assert pin_path.read_bytes() == bytes2
    below_min_missing = tmp_path / "below-min-pin.json"
    below_min = _advance_pin(
        "--witness",
        str(witness_path),
        "--pin",
        str(below_min_missing),
        "--allow-create",
        "--history-seq",
        "1",
        "--min-history-seq",
        "2",
    )
    assert below_min.returncode == 1
    assert "is lower than --min-history-seq 2" in below_min.stderr
    assert below_min_missing.exists() is False
    bad_timeout = _advance_pin(
        "--witness",
        str(witness_path),
        "--pin",
        str(pin_path),
        "--lock-timeout",
        "-1",
    )
    assert bad_timeout.returncode == 1
    assert "lock timeout must be a non-negative finite number" in bad_timeout.stderr
    assert pin_path.read_bytes() == bytes2

    # 既有检查点损坏或不匹配见证前缀时拒绝覆盖。
    malformed = tmp_path / "malformed-pin.json"
    malformed.write_text("{bad json", encoding="utf-8")
    malformed_before = malformed.read_bytes()
    bad = _advance_pin(
        "--witness", str(witness_path), "--pin", str(malformed), "--allow-create"
    )
    assert bad.returncode == 1
    assert "existing pin malformed JSON" in bad.stderr
    assert malformed.read_bytes() == malformed_before
    mismatched = tmp_path / "mismatched-pin.json"
    mismatched.write_text(
        json.dumps(
            {
                "version": 1,
                "history_seq": 1,
                "sequence": 1,
                "entry_hash": "0" * 64,
                "pinned_at": "2026-12-30T00:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    mismatched_before = mismatched.read_bytes()
    mismatch = _advance_pin(
        "--witness", str(witness_path), "--pin", str(mismatched), "--allow-create"
    )
    assert mismatch.returncode == 1
    assert "existing pin does not match witness at entry 1" in mismatch.stderr
    assert mismatched.read_bytes() == mismatched_before

    # 服务加载 pin2 后推进到 seq3 产生滞后 1；原子推进 pin 到 seq3 后热更新归零。
    verifier = _make_audit(
        tmp_path,
        control_path=control_path,
        anchor_path=anchor_path,
        witness_path=witness_path,
        pin_path=pin_path,
        retention_segments=2,
        auto_interval=1,
        signing_private_key_pem=priv,
    )
    assert verifier.start_auto_retention_scheduler() is True
    try:
        initial = verifier.status()
        assert initial["auto_retention_control_witness_pin_sequence"] == 2
        assert initial["auto_retention_control_witness_pin_lag_entries"] == 0
        paused3 = verifier.pause_auto_retention_scheduler()
        assert len(paused3) == 29
        assert paused3["control_sequence"] == 3
        assert paused3["control_witness_pin_entries"] == 2
        assert paused3["control_witness_pin_lag_entries"] == 1
        lagging = verifier.status()
        assert lagging["auto_retention_control_witness_pin_lag_entries"] == 1
        assert lagging["auto_retention_control_last_sync_error"] is None

        advanced3 = _advance_pin(
            "--witness", str(witness_path), "--pin", str(pin_path)
        )
        assert advanced3.returncode == 0, advanced3.stderr
        pin3 = json.loads(pin_path.read_text(encoding="utf-8"))
        assert pin3["history_seq"] == 3
        assert pin3["sequence"] == 3
        assert pin_path.read_bytes() != bytes2
        hot = verifier.status()
        assert hot["auto_retention_control_last_sync_error"] is None
        assert hot["auto_retention_control_witness_pin_sequence"] == 3
        assert hot["auto_retention_control_witness_pin_entries"] == 3
        assert hot["auto_retention_control_witness_pin_lag_entries"] == 0
    finally:
        assert verifier.stop_auto_retention_scheduler() is True