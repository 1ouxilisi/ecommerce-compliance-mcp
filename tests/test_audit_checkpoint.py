"""v0.5.14 审计链头检查点（GET /api/v1/audit/checkpoint）与离线防完整回滚测试。"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.audit import AuditLog, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
EXPORT_URL = "/api/v1/audit/export"
CHECKPOINT_URL = "/api/v1/audit/checkpoint"
SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
_spec = importlib.util.spec_from_file_location("verify_audit_bundle_v514", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle


@pytest.fixture(autouse=True)
def _clean_checkpoint_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "AUDIT_LOG_PATH",
        "AUDIT_HMAC_KEY",
        "AUDIT_SIGNING_PRIVATE_KEY_PATH",
        "AUDIT_SIGNING_PRIVATE_KEY",
        "AUDIT_SIGNING_KEY_ID",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH",
        "AUDIT_SIGNING_REVOKED_KEY_IDS",
        "AUDIT_SIGNING_REVOCATION_LIST_PATH",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH",
        "AUDIT_MAX_BYTES",
        "AUDIT_ANCHOR_PATH",
        "AUDIT_ANCHOR_HISTORY_PATH",
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)


def _key() -> tuple[str, str, str]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    public_b64 = base64.b64encode(raw).decode("ascii")
    return private_pem, public_pem, public_b64


def _key_id(public_b64: str) -> str:
    return f"ed25519:{hashlib.sha256(base64.b64decode(public_b64)).hexdigest()[:16]}"


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"checkpoint-{index}",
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


def _checkpoint_failed(report: dict) -> bool:
    return any(err.startswith("checkpoint:") for err in report["errors"])


def test_checkpoint_hmac_newer_bundle_and_rollback_detection(tmp_path: Path) -> None:
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key="shared-secret")
    for i in range(1, 4):
        assert audit.record(_entry(i)) is True
    cp3 = audit.export_checkpoint("tester")
    assert cp3["checkpoint_version"] == 1
    assert cp3["generated_by"] == "tester"
    assert cp3["algorithm"] == "hmac-sha256"
    assert cp3["last_seq"] == 3
    assert cp3["checked_lines"] == 3
    assert cp3["chained_entries"] == 3
    assert cp3["legacy_entries"] == 0
    assert cp3["invalid_entries"] == 0
    assert cp3["signature_algorithm"] == "hmac-sha256"
    assert len(cp3["signature"]) == 64
    assert "shared-secret" not in json.dumps(cp3)

    for i in range(4, 6):
        assert audit.record(_entry(i)) is True
    cp5 = audit.export_checkpoint("tester")
    bundle5 = audit.export_bundle("tester")

    # 未传 checkpoint：保持旧行为，checkpoint_check 为未提供占位
    plain = verify_bundle(bundle5, hmac_key="shared-secret")
    assert plain["valid"] is True
    assert plain["checkpoint_check"]["provided"] is False
    assert plain["checkpoint_check"]["valid"] is None

    # 较新的证据包对比旧检查点：通过，并核对检查点 seq 处的 entry_hash 一致
    newer = verify_bundle(
        bundle5, hmac_key="shared-secret", checkpoint={"code": 0, "data": cp3}
    )
    assert newer["valid"] is True
    assert newer["errors"] == []
    check = newer["checkpoint_check"]
    assert check["provided"] is True
    assert check["valid"] is True
    assert check["reason"] == "ok"
    assert check["signature_algorithm"] == "hmac-sha256"
    assert check["signature_valid"] is True
    assert check["checkpoint_last_seq"] == 3
    assert check["checkpoint_head_hash"] == cp3["head_hash"]
    assert check["checkpoint_checked_lines"] == 3
    assert check["bundle_last_seq"] == 5
    assert check["bundle_ahead"] is True
    assert check["behind_checkpoint"] is False
    assert check["matched_head_hash"] == cp3["head_hash"]

    # 同一 seq：通过
    same = verify_bundle(bundle5, hmac_key="shared-secret", checkpoint=cp5)
    assert same["valid"] is True
    assert same["checkpoint_check"]["valid"] is True
    assert same["checkpoint_check"]["bundle_ahead"] is False
    assert same["checkpoint_check"]["matched_head_hash"] == cp5["head_hash"]

    # 联合回滚：审计链截回 3 条，外部留存的 seq5 检查点直接判失败
    audit_path = tmp_path / "audit.jsonl"
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    audit_path.write_text("\n".join(lines[:3]) + "\n", encoding="utf-8")
    rolled_back_bundle = audit.export_bundle("tester")
    rollback = verify_bundle(
        rolled_back_bundle,
        hmac_key="shared-secret",
        checkpoint=cp5,
        public_key="",
    )
    assert rollback["valid"] is False
    assert _checkpoint_failed(rollback)
    check = rollback["checkpoint_check"]
    assert check["valid"] is False
    assert check["behind_checkpoint"] is True
    assert check["reason"] == "bundle behind checkpoint: seq 3 < 5"
    assert check["bundle_last_seq"] == 3
    assert check["checkpoint_last_seq"] == 5
    assert check["matched_head_hash"] is None

    # CLI 支持原始/API 包装检查点文件
    bundle_file = tmp_path / "bundle.json"
    checkpoint_file = tmp_path / "checkpoint.json"
    bundle_file.write_text(json.dumps(rolled_back_bundle), encoding="utf-8")
    checkpoint_file.write_text(
        json.dumps({"code": 0, "msg": "success", "data": cp5}), encoding="utf-8"
    )
    rc = verify_script.main(
        [
            "--bundle",
            str(bundle_file),
            "--checkpoint",
            str(checkpoint_file),
            "--hmac-key",
            "shared-secret",
        ]
    )
    assert rc == 1


def test_checkpoint_detects_head_tamper_and_legacy_line_rollback(tmp_path: Path) -> None:
    # 重写最后一条链式记录并重算 entry_hash：证据包自身仍自洽，但链头偏离外部检查点
    audit_path = tmp_path / "audit-rechain.jsonl"
    audit = AuditLog(str(audit_path), hmac_key="shared-secret")
    for i in range(1, 4):
        assert audit.record(_entry(i)) is True
    cp3 = audit.export_checkpoint("tester")
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    entries = [json.loads(line) for line in lines]
    entries[-1]["request_id"] = "tampered-tail"
    entries[-1]["entry_hash"] = verify_script._compute_entry_hash(
        entries[-1], "hmac-sha256", "shared-secret"
    )
    audit_path.write_text(
        "\n".join(json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in entries)
        + "\n",
        encoding="utf-8",
    )
    tampered_bundle = audit.export_bundle("tester")
    assert verify_bundle(tampered_bundle, hmac_key="shared-secret")["valid"] is True
    tampered = verify_bundle(
        tampered_bundle, hmac_key="shared-secret", checkpoint=cp3
    )
    assert tampered["valid"] is False
    assert tampered["checkpoint_check"]["valid"] is False
    assert tampered["checkpoint_check"]["reason"] == "checkpoint head mismatch at seq 3"
    assert _checkpoint_failed(tampered)

    # 少一个 legacy 行：seq/head 不变但 checked_lines/legacy_entries 落后检查点
    legacy_path = tmp_path / "audit-legacy.jsonl"
    legacy_rows = [_entry(90), _entry(91)]
    legacy_path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in legacy_rows) + "\n",
        encoding="utf-8",
    )
    legacy_audit = AuditLog(str(legacy_path), hmac_key="shared-secret")
    for i in range(1, 4):
        assert legacy_audit.record(_entry(i)) is True
    legacy_cp = legacy_audit.export_checkpoint("tester")
    assert legacy_cp["legacy_entries"] == 2
    assert legacy_cp["checked_lines"] == 5
    legacy_lines = legacy_path.read_text(encoding="utf-8").splitlines()
    legacy_path.write_text("\n".join(legacy_lines[1:]) + "\n", encoding="utf-8")
    legacy_bundle = legacy_audit.export_bundle("tester")
    legacy_report = verify_bundle(
        legacy_bundle, hmac_key="shared-secret", checkpoint=legacy_cp
    )
    assert legacy_report["valid"] is False
    check = legacy_report["checkpoint_check"]
    assert check["valid"] is False
    assert check["behind_checkpoint"] is True
    assert check["reason"] == "bundle behind checkpoint: checked_lines 4 < 5"
    assert check["bundle_last_seq"] == 3
    assert check["checkpoint_last_seq"] == 3


def test_checkpoint_ed25519_trust_revocation_and_unsigned_policy(tmp_path: Path) -> None:
    private_pem, public_pem, public_b64 = _key()
    _, other_public_pem, _ = _key()
    key_id = _key_id(public_b64)
    audit = AuditLog(
        str(tmp_path / "audit.jsonl"),
        hmac_key="shared-secret",
        signing_private_key_pem=private_pem,
        signing_key_id=key_id,
    )
    for i in range(1, 3):
        assert audit.record(_entry(i)) is True
    checkpoint = audit.export_checkpoint("tester")
    bundle = audit.export_bundle("tester")
    assert checkpoint["signature_algorithm"] == "ed25519"
    assert checkpoint["key_id"] == key_id
    assert checkpoint["public_key"] == public_b64
    assert "PRIVATE KEY" not in json.dumps(checkpoint)

    ok = verify_bundle(
        bundle,
        hmac_key="shared-secret",
        public_key=public_pem,
        checkpoint=checkpoint,
        require_signed_checkpoint=True,
    )
    assert ok["valid"] is True
    assert ok["checkpoint_check"]["signature_valid"] is True
    assert ok["checkpoint_check"]["key_id"] == key_id
    assert ok["checkpoint_check"]["matched_head_hash"] == checkpoint["head_hash"]

    # 非信任公钥
    wrong = verify_bundle(
        bundle,
        hmac_key="shared-secret",
        public_key=other_public_pem,
        checkpoint=checkpoint,
    )
    assert wrong["valid"] is False
    assert wrong["checkpoint_check"]["signature_valid"] is False
    assert wrong["checkpoint_check"]["reason"] == "checkpoint signing key mismatch"

    # 吊销签名密钥
    revoked = verify_bundle(
        bundle,
        hmac_key="shared-secret",
        public_key=public_pem,
        checkpoint=checkpoint,
        revoked_key_ids=[key_id],
    )
    assert revoked["valid"] is False
    assert revoked["checkpoint_check"]["signature_valid"] is False
    assert revoked["checkpoint_check"]["reason"] == "checkpoint signing key revoked"

    # 篡改检查点字段（保留旧签名）→ 验签失败
    tampered = copy.deepcopy(checkpoint)
    tampered["last_seq"] = 1
    tampered["head_hash"] = "f" * 64
    tampered_report = verify_bundle(
        bundle,
        hmac_key="shared-secret",
        public_key=public_pem,
        checkpoint=tampered,
    )
    assert tampered_report["valid"] is False
    assert tampered_report["checkpoint_check"]["signature_valid"] is False
    assert tampered_report["checkpoint_check"]["reason"] == "checkpoint signature invalid"

    # 未签名检查点：默认可用，--require-signed-checkpoint 时拒绝
    plain = AuditLog(str(tmp_path / "plain.jsonl"))
    assert plain.record(_entry(1)) is True
    plain_bundle = plain.export_bundle("tester")
    plain_cp = plain.export_checkpoint("tester")
    assert plain_cp["signature_algorithm"] == "none"
    assert plain_cp["signature"] is None
    allowed = verify_bundle(plain_bundle, checkpoint=plain_cp)
    assert allowed["valid"] is True
    assert allowed["checkpoint_check"]["signature_valid"] is None
    required = verify_bundle(
        plain_bundle, checkpoint=plain_cp, require_signed_checkpoint=True
    )
    assert required["valid"] is False
    assert required["checkpoint_check"]["reason"] == "checkpoint signature required"


def test_audit_checkpoint_api_permissions_and_offline_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "api-checkpoint-secret")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "key-acme", "tenant": "acme", "rate_limit": 100},
                {"key": "key-ops", "tenant": "ops", "role": "admin", "rate_limit": 100},
            ]
        ),
    )
    acme = {"X-API-Key": "key-acme"}
    admin = {"X-API-Key": "key-ops"}

    with TestClient(app) as client:
        resp = client.post(
            CHECK_URL,
            json={"text": "最后一天"},
            headers={**acme, "X-Request-ID": "checkpoint-acme-1"},
        )
        assert resp.status_code == 200

        forbidden = client.get(CHECKPOINT_URL, headers=acme)
        assert forbidden.status_code == 403
        assert forbidden.json()["code"] == 1005

        body = client.get(CHECKPOINT_URL, headers=admin).json()
        assert body["code"] == 0
        cp = body["data"]
        assert cp["checkpoint_version"] == 1
        assert cp["generated_by"] == "ops"
        assert cp["algorithm"] == "hmac-sha256"
        assert cp["last_seq"] == 1
        assert cp["checked_lines"] == 1
        assert cp["chained_entries"] == 1
        assert cp["invalid_entries"] == 0
        assert cp["signature_algorithm"] == "hmac-sha256"
        assert len(cp["signature"]) == 64
        assert "api-checkpoint-secret" not in json.dumps(cp)

        bundle = client.get(EXPORT_URL, headers=admin).json()["data"]
        report = verify_bundle(
            bundle,
            hmac_key="api-checkpoint-secret",
            checkpoint=cp,
            require_signed_checkpoint=True,
        )
        assert report["valid"] is True
        assert report["checkpoint_check"]["valid"] is True
        assert report["checkpoint_check"]["signature_valid"] is True
        assert report["checkpoint_check"]["matched_head_hash"] == cp["head_hash"]