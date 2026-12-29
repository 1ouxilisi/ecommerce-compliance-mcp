"""v0.5.13 证据包离线锚点原始证据与锚点历史回滚校验测试。"""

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

from app.audit import AuditLog, utc_now

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
_spec = importlib.util.spec_from_file_location("verify_audit_bundle_v513", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle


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
        "request_id": f"offline-anchor-{index}",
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


def test_offline_anchor_evidence_hmac_pass_and_legacy_bundle_compat(tmp_path: Path) -> None:
    audit = AuditLog(
        str(tmp_path / "audit.jsonl"),
        hmac_key="shared-secret",
        anchor_path=str(tmp_path / "anchor.json"),
        anchor_history_path=str(tmp_path / "anchor_history.jsonl"),
    )
    for i in range(1, 4):
        assert audit.record(_entry(i)) is True
    bundle = audit.export_bundle("tester")
    evidence = bundle["anchor_evidence"]
    assert evidence["anchor_configured"] is True
    assert evidence["anchor_exists"] is True
    assert evidence["anchor"]["seq"] == 3
    assert evidence["history_configured"] is True
    assert evidence["history_exists"] is True
    assert len(evidence["history"]) == 3
    assert "shared-secret" not in json.dumps(bundle)

    verified = verify_bundle(bundle, hmac_key="shared-secret")
    assert verified["valid"] is True
    assert verified["errors"] == []
    check = verified["anchor_check"]
    assert check["provided"] is True
    assert check["anchor_valid"] is True
    assert check["anchor_reason"] == "ok"
    assert check["anchor_seq"] == 3
    assert check["anchor_head_hash"] == evidence["anchor"]["head_hash"]
    assert check["history_valid"] is True
    assert check["history_reason"] == "ok"
    assert check["history_entries"] == 3
    assert check["history_first_seq"] == 1
    assert check["history_last_seq"] == 3
    assert check["history_head_hash"] == evidence["history"][-1]["anchor"]["head_hash"]
    assert check["rollback_detected"] is False

    # 旧包（v0.5.12 及更早导出）没有 anchor_evidence：保持兼容，不影响 valid
    legacy = copy.deepcopy(bundle)
    legacy.pop("anchor_evidence")
    legacy_verified = verify_bundle(legacy, hmac_key="shared-secret")
    assert legacy_verified["valid"] is True
    assert legacy_verified["anchor_check"]["provided"] is False
    assert legacy_verified["anchor_check"]["anchor_valid"] is None
    assert legacy_verified["anchor_check"]["history_valid"] is None


def test_offline_anchor_evidence_detects_tampered_anchor_and_history(tmp_path: Path) -> None:
    audit = AuditLog(
        str(tmp_path / "audit.jsonl"),
        hmac_key="shared-secret",
        anchor_path=str(tmp_path / "anchor.json"),
        anchor_history_path=str(tmp_path / "anchor_history.jsonl"),
    )
    for i in range(1, 4):
        assert audit.record(_entry(i)) is True
    bundle = audit.export_bundle("tester")

    # 篡改原始锚点头哈希：验签失败且 manifest 交叉核对不一致
    tampered_anchor = copy.deepcopy(bundle)
    tampered_anchor["anchor_evidence"]["anchor"]["head_hash"] = "f" * 64
    report = verify_bundle(tampered_anchor, hmac_key="shared-secret")
    assert report["valid"] is False
    assert report["anchor_check"]["anchor_valid"] is False
    assert report["anchor_check"]["anchor_reason"] == "anchor signature invalid"
    assert report["anchor_check"]["history_valid"] is False
    assert report["anchor_check"]["history_reason"] == "anchor history head mismatch"
    assert any("manifest anchor mismatch" in err for err in report["errors"])

    # 篡改历史第 2 行：离线重放 entry_hash 失败
    tampered_history = copy.deepcopy(bundle)
    tampered_history["anchor_evidence"]["history"][1]["anchor"]["head_hash"] = "e" * 64
    report = verify_bundle(tampered_history, hmac_key="shared-secret")
    assert report["valid"] is False
    assert report["anchor_check"]["anchor_valid"] is True
    assert report["anchor_check"]["history_valid"] is False
    assert (
        report["anchor_check"]["history_reason"]
        == "anchor history entry_hash mismatch at line 2"
    )

    # 历史行被重算哈希但改掉尾锚点头哈希：历史链自洽但头不一致
    rewritten = copy.deepcopy(bundle)
    row = rewritten["anchor_evidence"]["history"][-1]
    row["anchor"]["head_hash"] = "d" * 64
    row["entry_hash"] = verify_script._compute_entry_hash(row, "hmac-sha256", "shared-secret")
    report = verify_bundle(rewritten, hmac_key="shared-secret")
    assert report["valid"] is False
    assert report["anchor_check"]["history_valid"] is False
    assert report["anchor_check"]["history_reason"] in {
        "anchor history head mismatch",
        "anchor history tail mismatch",
    }
    assert any("manifest anchor_history head_hash mismatch" in err for err in report["errors"])


def test_offline_anchor_evidence_detects_joint_rollback(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    history_path = tmp_path / "anchor_history.jsonl"
    private_pem, public_pem, public_b64 = _key()
    audit = AuditLog(
        str(path),
        hmac_key="shared-secret",
        anchor_path=str(anchor_path),
        anchor_history_path=str(history_path),
        signing_private_key_pem=private_pem,
        signing_key_id=_key_id(public_b64),
    )
    for i in range(1, 6):
        assert audit.record(_entry(i)) is True

    audit_lines = path.read_text(encoding="utf-8").splitlines()
    history_rows = [
        json.loads(line)
        for line in history_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    # 联合回滚：审计链与当前锚点回到 seq 3，但追加式历史保留 5 条
    path.write_text("\n".join(audit_lines[:3]) + "\n", encoding="utf-8")
    anchor_path.write_text(
        json.dumps(history_rows[2]["anchor"], ensure_ascii=False, separators=(",", ":")),
        encoding="utf-8",
    )

    bundle = audit.export_bundle("tester")
    assert bundle["manifest"]["anchor"]["valid"] is True
    assert bundle["manifest"]["anchor_history"]["valid"] is False
    assert bundle["manifest"]["anchor_history"]["entries"] == 5
    report = verify_bundle(bundle, hmac_key="shared-secret", public_key=public_pem)
    assert report["valid"] is False
    check = report["anchor_check"]
    assert check["provided"] is True
    assert check["anchor_valid"] is True
    assert check["anchor_seq"] == 3
    assert check["history_valid"] is False
    assert check["history_reason"] == "anchor rollback detected"
    assert check["history_entries"] == 5
    assert check["history_last_seq"] == 5
    assert check["rollback_detected"] is True
    assert any("manifest anchor_history reports invalid" in err for err in report["errors"])


def test_offline_anchor_evidence_ed25519_trust_and_revocation(tmp_path: Path) -> None:
    private_pem, public_pem, public_b64 = _key()
    _, other_public_pem, _ = _key()
    audit = AuditLog(
        str(tmp_path / "audit.jsonl"),
        hmac_key="shared-secret",
        anchor_path=str(tmp_path / "anchor.json"),
        anchor_history_path=str(tmp_path / "anchor_history.jsonl"),
        signing_private_key_pem=private_pem,
        signing_key_id=_key_id(public_b64),
    )
    for i in range(1, 3):
        assert audit.record(_entry(i)) is True
    bundle = audit.export_bundle("tester")
    evidence = bundle["anchor_evidence"]
    assert evidence["anchor"]["signature_algorithm"] == "ed25519"
    assert evidence["anchor"]["key_id"] == _key_id(public_b64)
    assert "PRIVATE KEY" not in json.dumps(bundle)

    verified = verify_bundle(bundle, hmac_key="shared-secret", public_key=public_pem)
    assert verified["valid"] is True
    assert verified["anchor_check"]["anchor_valid"] is True
    assert verified["anchor_check"]["history_valid"] is True
    assert verified["anchor_check"]["history_entries"] == 2
    assert verified["anchor_check"]["rollback_detected"] is False

    # 非信任公钥：manifest 与锚点验签均失败
    wrong_key = verify_bundle(bundle, hmac_key="shared-secret", public_key=other_public_pem)
    assert wrong_key["valid"] is False
    assert wrong_key["anchor_check"]["anchor_valid"] is False
    assert wrong_key["anchor_check"]["anchor_reason"] == "anchor signing key mismatch"

    # 吊销当前签名密钥：manifest 与锚点都被拒绝
    revoked = verify_bundle(
        bundle,
        hmac_key="shared-secret",
        public_key=public_pem,
        revoked_key_ids=[_key_id(public_b64)],
    )
    assert revoked["valid"] is False
    assert revoked["anchor_check"]["anchor_valid"] is False
    assert revoked["anchor_check"]["anchor_reason"] == "anchor signing key revoked"
    assert "manifest key revoked" in " ".join(revoked["errors"])


def test_offline_anchor_evidence_missing_and_unconfigured_semantics(tmp_path: Path) -> None:
    # 未配置锚点/历史：证据包仍包含 disabled 占位，离线通过
    plain = AuditLog(str(tmp_path / "plain.jsonl"), hmac_key="shared-secret")
    assert plain.record(_entry(1)) is True
    plain_bundle = plain.export_bundle("tester")
    evidence = plain_bundle["anchor_evidence"]
    assert evidence["anchor_configured"] is False
    assert evidence["history_configured"] is False
    plain_report = verify_bundle(plain_bundle, hmac_key="shared-secret")
    assert plain_report["valid"] is True
    assert plain_report["anchor_check"]["provided"] is True
    assert plain_report["anchor_check"]["anchor_valid"] is None
    assert plain_report["anchor_check"]["history_valid"] is None

    # 有审计记录但锚点文件缺失：服务端 manifest 判无效，离线也拒绝
    audit = AuditLog(
        str(tmp_path / "audit.jsonl"),
        hmac_key="shared-secret",
        anchor_path=str(tmp_path / "anchor.json"),
        anchor_history_path=str(tmp_path / "anchor_history.jsonl"),
    )
    assert audit.record(_entry(1)) is True
    (tmp_path / "anchor.json").unlink()
    missing_bundle = audit.export_bundle("tester")
    assert missing_bundle["anchor_evidence"]["anchor_exists"] is False
    assert missing_bundle["manifest"]["anchor"]["valid"] is False
    missing_report = verify_bundle(missing_bundle, hmac_key="shared-secret")
    assert missing_report["valid"] is False
    assert missing_report["anchor_check"]["anchor_valid"] is False
    assert missing_report["anchor_check"]["anchor_reason"] == "anchor missing"
    assert missing_report["anchor_check"]["history_valid"] is False
    assert missing_report["anchor_check"]["history_reason"] == "anchor missing"

    # 坏历史 JSON：服务端导出保留 parse_error，离线验证直接判无效
    audit2 = AuditLog(
        str(tmp_path / "audit2.jsonl"),
        hmac_key="shared-secret",
        anchor_path=str(tmp_path / "anchor2.json"),
        anchor_history_path=str(tmp_path / "anchor_history2.jsonl"),
    )
    for i in range(1, 3):
        assert audit2.record(_entry(i)) is True
    history_path = tmp_path / "anchor_history2.jsonl"
    lines = history_path.read_text(encoding="utf-8").splitlines()
    history_path.write_text("\n".join([lines[0], "{bad json", lines[1]]) + "\n", encoding="utf-8")
    bad_bundle = audit2.export_bundle("tester")
    assert bad_bundle["anchor_evidence"]["history"] is None
    assert (
        bad_bundle["anchor_evidence"]["history_parse_error"]
        == "anchor history invalid JSON at line 2"
    )
    bad_report = verify_bundle(bad_bundle, hmac_key="shared-secret")
    assert bad_report["valid"] is False
    assert bad_report["anchor_check"]["history_valid"] is False
    assert (
        bad_report["anchor_check"]["history_reason"]
        == "anchor history invalid JSON at line 2"
    )