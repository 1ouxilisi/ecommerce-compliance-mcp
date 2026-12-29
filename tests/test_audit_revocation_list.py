"""v0.5.11 签名吊销列表（CRL）热加载、版本防回滚与离线校验测试。"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.audit import AuditLog, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
EXPORT_URL = "/api/v1/audit/export"
STATUS_URL = "/api/v1/audit/status"
VERIFY_URL = "/api/v1/audit/verify"
HEALTH_URL = "/healthz"
METRICS_URL = "/metrics"
VERIFY_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
SIGN_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "sign_revocation_list.py"

_spec = importlib.util.spec_from_file_location("verify_audit_bundle_crl", VERIFY_SCRIPT)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "AUDIT_LOG_PATH",
        "AUDIT_HMAC_KEY",
        "AUDIT_MAX_BYTES",
        "AUDIT_ANCHOR_PATH",
        "AUDIT_FAIL_CLOSED",
        "AUDIT_SIGNING_PRIVATE_KEY_PATH",
        "AUDIT_SIGNING_PRIVATE_KEY",
        "AUDIT_SIGNING_KEY_ID",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH",
        "AUDIT_SIGNING_REVOKED_KEY_IDS",
        "AUDIT_SIGNING_REVOCATION_LIST_PATH",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH",
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)


def _keys() -> tuple[Ed25519PrivateKey, str, str, str, str]:
    """返回 (私钥对象, 私钥 PEM, 公钥 PEM, 公钥 base64, key_id)。"""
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
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    public_b64 = base64.b64encode(raw).decode("ascii")
    key_id = f"ed25519:{hashlib.sha256(raw).hexdigest()[:16]}"
    return private_key, private_pem, public_pem, public_b64, key_id


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _signed_crl(
    private_key: Ed25519PrivateKey,
    crl_version: int,
    revoked: list[str],
    *,
    issued_at: datetime | None = None,
    next_update: datetime | None = None,
    authority_key_id: str | None = None,
) -> dict:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued = issued_at or (now - timedelta(hours=1))
    next_dt = next_update or (now + timedelta(days=7))
    raw_public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    derived_id = f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"
    payload = {
        "version": 1,
        "crl_version": crl_version,
        "issued_at": _iso(issued),
        "next_update": _iso(next_dt),
        "authority_key_id": authority_key_id or derived_id,
        "revoked_key_ids": sorted(revoked),
        "signature_algorithm": "ed25519",
    }
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    payload["signature"] = base64.b64encode(
        private_key.sign(canonical.encode("utf-8"))
    ).decode("ascii")
    return payload


def _write_crl(path: Path, doc: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _entry(index: int, **overrides: object) -> dict:
    entry = {
        "ts": utc_now(),
        "request_id": f"crl-{index}",
        "tenant": "ops",
        "key_id": "12345678",
        "role": "admin",
        "client_ip": "127.0.0.1",
        "transport": "http",
        "endpoint": "check",
        "status": 200,
        "code": 0,
        "risk_level": "high",
        "hit_count": 1,
        "rule_version": "v1.7",
        "text_count": 1,
        "text_length": 5,
        "text_sha256": "e" * 64,
        "latency_ms": 2.0,
    }
    entry.update(overrides)
    return entry


def test_signed_revocation_list_loads_and_merges_static_revoked_ids(tmp_path: Path) -> None:
    _, priv1, _, _, kid1 = _keys()
    _, _, _, _, kid_static = _keys()
    _, _, _, _, kid_other = _keys()
    auth_key, _, auth_pub_pem, _, auth_kid = _keys()
    crl_path = tmp_path / "revocation-list.json"
    crl_doc = _signed_crl(auth_key, 1, [kid_other])
    _write_crl(crl_path, crl_doc)
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"

    audit = AuditLog(
        str(audit_path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv1,
        signing_revoked_key_ids=kid_static,
        signing_revocation_list_path=str(crl_path),
        signing_revocation_public_key=auth_pub_pem,
    )
    status = audit.status()
    assert status["healthy"] is True
    assert status["signing_key_id"] == kid1
    assert status["revoked_key_ids"] == sorted([kid_static, kid_other])
    assert status["revoked_key_count"] == 2
    assert status["revocation_list_configured"] is True
    assert status["revocation_list_version"] == 1
    assert status["revocation_list_issued_at"] == crl_doc["issued_at"]
    assert status["revocation_list_next_update"] == crl_doc["next_update"]
    assert len(status["revocation_list_sha256"]) == 64
    assert status["revocation_list_authority_key_id"] == auth_kid
    assert status["revocation_list_load_count"] == 1
    assert status["revocation_list_error"] is None
    assert "PRIVATE KEY" not in json.dumps(status)

    assert audit.record(_entry(1)) is True
    report = audit.verify()
    assert report["valid"] is True
    assert report["anchor"]["key_id"] == kid1


def test_revocation_list_hot_reloads_current_key_revoke_and_recover(tmp_path: Path) -> None:
    _, priv1, _, _, kid1 = _keys()
    _, _, _, _, kid_other = _keys()
    auth_key, _, auth_pub_pem, _, auth_kid = _keys()
    crl_path = tmp_path / "revocation-list.json"
    _write_crl(crl_path, _signed_crl(auth_key, 1, [kid_other]))
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"

    audit = AuditLog(
        str(audit_path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv1,
        signing_revocation_list_path=str(crl_path),
        signing_revocation_public_key=auth_pub_pem,
    )
    assert audit.record(_entry(1)) is True
    first = audit.status()
    assert first["healthy"] is True
    assert first["revocation_list_version"] == 1
    assert first["revocation_list_load_count"] == 1
    assert first["revoked_key_ids"] == [kid_other]
    assert audit.verify()["valid"] is True

    # 运行期更新 CRL：当前签名密钥被吊销，无需重启即停签并失败关闭
    v2 = _signed_crl(auth_key, 2, [kid_other, kid1])
    _write_crl(crl_path, v2)
    revoked = audit.status()
    assert revoked["healthy"] is False
    assert revoked["signing_configured"] is False
    assert revoked["signing_key_id"] is None
    assert revoked["signature_algorithm"] == "ed25519"
    assert revoked["revocation_list_version"] == 2
    assert revoked["revocation_list_load_count"] == 2
    assert revoked["revoked_key_ids"] == sorted([kid_other, kid1])
    assert revoked["revoked_key_count"] == 2
    assert revoked["revocation_list_error"] and "current signing key_id is revoked" in revoked["revocation_list_error"]
    assert revoked["last_error"] and "invalid audit revocation list" in revoked["last_error"]

    assert audit.record(_entry(2)) is False
    after_fail = audit.status()
    assert after_fail["write_failures"] == 1
    assert after_fail["last_error"] and "audit signing key revoked" in after_fail["last_error"]
    assert len(audit_path.read_text(encoding="utf-8").splitlines()) == 1
    assert json.loads(anchor_path.read_text(encoding="utf-8"))["key_id"] == kid1

    bundle = audit.export_bundle(generated_by="crl-test")
    manifest = bundle["manifest"]
    assert manifest["signature_algorithm"] == "ed25519"
    assert manifest["signature"] is None
    assert "key_id" not in manifest
    assert "public_key" not in manifest
    report = audit.verify()
    assert report["valid"] is False
    assert report["anchor"]["valid"] is False
    assert report["anchor"]["key_id"] == kid1
    assert report["anchor"]["reason"] == "anchor signing key revoked"

    # 吊销签发方发布更高版本撤销误吊销后，运行期恢复签名（无需重启）
    _write_crl(crl_path, _signed_crl(auth_key, 3, [kid_other]))
    restored = audit.status()
    assert restored["signing_configured"] is True
    assert restored["signing_key_id"] == kid1
    assert restored["revocation_list_version"] == 3
    assert restored["revocation_list_load_count"] == 3
    assert restored["revocation_list_error"] is None
    assert restored["revoked_key_ids"] == [kid_other]
    assert restored["revocation_list_authority_key_id"] == auth_kid
    # 失败关闭期间累计的 consecutive_failures 需由下一次成功写入清零
    assert restored["healthy"] is False
    assert restored["consecutive_failures"] == 1

    assert audit.record(_entry(3)) is True
    restored_healthy = audit.status()
    assert restored_healthy["healthy"] is True
    assert restored_healthy["consecutive_failures"] == 0
    assert len(audit_path.read_text(encoding="utf-8").splitlines()) == 2
    fresh = audit.verify()
    assert fresh["valid"] is True
    assert fresh["anchor"]["key_id"] == kid1
    assert fresh["anchor"]["reason"] == "ok"


def test_revocation_list_hot_reload_revokes_trusted_old_key_anchor(tmp_path: Path) -> None:
    _, priv1, pub1, _, kid1 = _keys()
    _, priv2, _, _, kid2 = _keys()
    auth_key, _, auth_pub_pem, _, _ = _keys()
    crl_path = tmp_path / "revocation-list.json"
    _write_crl(crl_path, _signed_crl(auth_key, 1, []))
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"

    audit1 = AuditLog(
        str(audit_path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv1,
        signing_revocation_list_path=str(crl_path),
        signing_revocation_public_key=auth_pub_pem,
    )
    assert audit1.record(_entry(1)) is True
    assert json.loads(anchor_path.read_text(encoding="utf-8"))["key_id"] == kid1

    audit2 = AuditLog(
        str(audit_path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv2,
        signing_trusted_public_keys=json.dumps([{"key_id": kid1, "public_key": pub1}]),
        signing_revocation_list_path=str(crl_path),
        signing_revocation_public_key=auth_pub_pem,
    )
    before = audit2.verify()
    assert before["valid"] is True
    assert before["anchor"]["valid"] is True
    assert before["anchor"]["key_id"] == kid1
    assert audit2.status()["healthy"] is True

    # 热加载吊销旧密钥：旧公钥仍在信任库中，也必须立即拒绝其锚点
    _write_crl(crl_path, _signed_crl(auth_key, 2, [kid1]))
    revoked = audit2.verify()
    assert revoked["valid"] is False
    assert revoked["anchor"]["valid"] is False
    assert revoked["anchor"]["key_id"] == kid1
    assert revoked["anchor"]["reason"] == "anchor signing key revoked"
    status = audit2.status()
    assert status["healthy"] is True
    assert status["signing_key_id"] == kid2
    assert status["trusted_key_ids"] == [kid1]
    assert status["revocation_list_version"] == 2
    assert status["revocation_list_load_count"] == 2
    assert status["revoked_key_ids"] == [kid1]

    # k2 写入新锚点后恢复有效
    assert audit2.record(_entry(2)) is True
    fresh = audit2.verify()
    assert fresh["valid"] is True
    assert fresh["anchor"]["key_id"] == kid2
    assert fresh["anchor"]["reason"] == "ok"


def test_revocation_list_validation_expiry_rollback_and_fail_closed(tmp_path: Path) -> None:
    _, priv1, _, _, kid1 = _keys()
    _, _, _, _, kid_other = _keys()
    auth_key, _, auth_pub_pem, _, _ = _keys()
    now = datetime.now(timezone.utc).replace(microsecond=0)

    def _make(name: str, **kwargs: object) -> AuditLog:
        return AuditLog(str(tmp_path / f"{name}.jsonl"), signing_private_key_pem=priv1, **kwargs)

    valid_path = tmp_path / "valid.json"
    _write_crl(valid_path, _signed_crl(auth_key, 5, []))
    valid = _make(
        "ok",
        signing_revocation_list_path=str(valid_path),
        signing_revocation_public_key=auth_pub_pem,
    )
    assert valid.status()["healthy"] is True
    assert valid.status()["revocation_list_version"] == 5
    assert valid.status()["revocation_list_load_count"] == 1

    # 列表路径未配签发公钥：失败关闭
    no_key = _make("nokey", signing_revocation_list_path=str(valid_path))
    no_key_status = no_key.status()
    assert no_key_status["healthy"] is False
    assert no_key_status["revocation_list_configured"] is True
    assert no_key_status["revocation_list_error"] and "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY" in no_key_status["revocation_list_error"]
    assert no_key.record(_entry(1)) is False
    assert not (tmp_path / "nokey.jsonl").exists()

    # 签发公钥文件不存在
    bad_key_path = _make(
        "badkeypath",
        signing_revocation_list_path=str(valid_path),
        signing_revocation_public_key_path=str(tmp_path / "missing-pub.pem"),
    )
    assert bad_key_path.status()["healthy"] is False
    assert "invalid audit revocation list" in (bad_key_path.status()["revocation_list_error"] or "")

    # 签名被篡改（改吊销 ID 但沿用旧签名）
    tampered = _signed_crl(auth_key, 1, [])
    tampered["revoked_key_ids"] = [kid_other]
    tampered_path = tmp_path / "tampered.json"
    _write_crl(tampered_path, tampered)
    tampered_audit = _make(
        "tampered",
        signing_revocation_list_path=str(tampered_path),
        signing_revocation_public_key=auth_pub_pem,
    )
    tampered_status = tampered_audit.status()
    assert tampered_status["healthy"] is False
    assert "revocation list signature invalid" in (tampered_status["revocation_list_error"] or "")
    assert tampered_audit.record(_entry(1)) is False
    assert not (tmp_path / "tampered.jsonl").exists()

    # 非 JSON / 非法字段
    bad_json_path = tmp_path / "bad.json"
    bad_json_path.write_text("{not-json", encoding="utf-8")
    bad_json = _make(
        "badjson",
        signing_revocation_list_path=str(bad_json_path),
        signing_revocation_public_key=auth_pub_pem,
    )
    assert bad_json.status()["healthy"] is False
    assert "not valid JSON" in (bad_json.status()["revocation_list_error"] or "")
    bad_json.record(_entry(1))
    assert bad_json.status()["write_failures"] == 1

    # 过期列表：即使签名有效也失败关闭
    expired_doc = _signed_crl(
        auth_key,
        1,
        [],
        issued_at=now - timedelta(days=2),
        next_update=now - timedelta(days=1),
    )
    expired_path = tmp_path / "expired.json"
    _write_crl(expired_path, expired_doc)
    expired = _make(
        "expired",
        signing_revocation_list_path=str(expired_path),
        signing_revocation_public_key=auth_pub_pem,
    )
    expired_status = expired.status()
    assert expired_status["healthy"] is False
    assert "revocation list expired at" in (expired_status["revocation_list_error"] or "")
    assert expired_status["revocation_list_version"] == 1
    assert expired.record(_entry(1)) is False
    assert not (tmp_path / "expired.jsonl").exists()

    # 版本回滚与同版本不同内容均拒绝，保留已加载版本；更高版本可恢复
    _write_crl(valid_path, _signed_crl(auth_key, 4, [kid_other]))
    rollback = valid.status()
    assert rollback["healthy"] is False
    assert rollback["revocation_list_version"] == 5
    assert "version rollback: 4 < 5" in (rollback["revocation_list_error"] or "")
    assert valid.record(_entry(1)) is False
    assert not (tmp_path / "ok.jsonl").exists()

    _write_crl(valid_path, _signed_crl(auth_key, 5, [kid_other]))
    conflict = valid.status()
    assert conflict["healthy"] is False
    assert conflict["revocation_list_version"] == 5
    assert "version conflict" in (conflict["revocation_list_error"] or "")
    assert conflict["revocation_list_load_count"] == 1

    _write_crl(valid_path, _signed_crl(auth_key, 6, [kid_other]))
    recovered = valid.status()
    assert recovered["revocation_list_version"] == 6
    assert recovered["revocation_list_load_count"] == 2
    assert recovered["revocation_list_error"] is None
    assert recovered["revoked_key_ids"] == [kid_other]
    assert valid.record(_entry(2)) is True
    assert valid.status()["healthy"] is True
    assert (tmp_path / "ok.jsonl").exists()

    # 公钥文件优先于内联公钥；文件内容有效时内联坏值被忽略
    pub_path = tmp_path / "auth_pub.pem"
    pub_path.write_text(auth_pub_pem, encoding="utf-8")
    prio = _make(
        "prio",
        signing_revocation_list_path=str(valid_path),
        signing_revocation_public_key="not-a-valid-public-key",
        signing_revocation_public_key_path=str(pub_path),
    )
    assert prio.status()["healthy"] is True
    assert prio.status()["revocation_list_authority_key_id"] == valid.status()["revocation_list_authority_key_id"]
    assert kid1 not in prio.status()["revoked_key_ids"]


def test_revocation_list_api_metrics_offline_verifier_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, priv1, pub1, _, kid1 = _keys()
    priv_key2, priv2, _, _, kid2 = _keys()
    _, _, _, _, kid_other = _keys()
    auth_key, _, auth_pub_pem, _, auth_kid = _keys()
    crl_path = tmp_path / "revocation-list.json"
    _write_crl(crl_path, _signed_crl(auth_key, 1, []))
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    priv1_path = tmp_path / "k1.pem"
    priv1_path.write_text(priv1, encoding="utf-8")
    auth_pub_path = tmp_path / "auth_pub.pem"
    auth_pub_path.write_text(auth_pub_pem, encoding="utf-8")
    pub1_path = tmp_path / "pub1.pem"
    pub1_path.write_text(pub1, encoding="utf-8")

    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(anchor_path))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY_PATH", str(priv1_path))
    monkeypatch.setenv("AUDIT_SIGNING_REVOCATION_LIST_PATH", str(crl_path))
    monkeypatch.setenv("AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH", str(auth_pub_path))

    with TestClient(app) as client:
        health = client.get(HEALTH_URL).json()
        assert health["status"] == "ok"
        status = client.get(STATUS_URL).json()["data"]
        assert status["healthy"] is True
        assert status["signing_key_id"] == kid1
        assert status["revocation_list_configured"] is True
        assert status["revocation_list_version"] == 1
        assert status["revocation_list_load_count"] == 1
        assert status["revocation_list_authority_key_id"] == auth_kid
        metrics = client.get(METRICS_URL).text
        assert "ecommerce_compliance_audit_revocation_list_configured 1" in metrics
        assert "ecommerce_compliance_audit_revocation_list_version 1" in metrics
        assert "ecommerce_compliance_audit_revocation_list_loads_total 1" in metrics

        first = client.post(CHECK_URL, json={"text": "全网最低价"})
        assert first.status_code == 200 and first.json()["code"] == 0
        verify_ok = client.get(VERIFY_URL).json()["data"]
        assert verify_ok["valid"] is True and verify_ok["anchor"]["key_id"] == kid1

        # 热加载吊销无关密钥：status/metrics 立即更新，仍可写入
        _write_crl(crl_path, _signed_crl(auth_key, 2, [kid_other]))
        status2 = client.get(STATUS_URL).json()["data"]
        assert status2["healthy"] is True
        assert status2["revocation_list_version"] == 2
        assert status2["revocation_list_load_count"] == 2
        assert status2["revoked_key_count"] == 1
        assert status2["revoked_key_ids"] == [kid_other]
        metrics2 = client.get(METRICS_URL).text
        assert "ecommerce_compliance_audit_revocation_list_version 2" in metrics2
        assert "ecommerce_compliance_audit_revocation_list_loads_total 2" in metrics2
        assert "ecommerce_compliance_audit_revoked_keys 1" in metrics2
        second = client.post(CHECK_URL, json={"text": "全网最低价"})
        assert second.status_code == 200 and second.json()["code"] == 0
        assert len(audit_path.read_text(encoding="utf-8").splitlines()) == 2

        # 热加载吊销当前密钥：health degraded、REST 503/1006、不落盘、导出不降级
        _write_crl(crl_path, _signed_crl(auth_key, 3, [kid1]))
        degraded = client.get(HEALTH_URL).json()
        assert degraded["status"] == "degraded"
        assert degraded["audit"]["healthy"] is False
        revoked_status = client.get(STATUS_URL).json()["data"]
        assert revoked_status["healthy"] is False
        assert revoked_status["fail_closed"] is True
        assert revoked_status["signing_configured"] is False
        assert revoked_status["signing_key_id"] is None
        assert revoked_status["signature_algorithm"] == "ed25519"
        assert revoked_status["revocation_list_version"] == 3
        assert revoked_status["revocation_list_load_count"] == 3
        assert revoked_status["revoked_key_ids"] == [kid1]
        assert "current signing key_id is revoked" in (revoked_status["revocation_list_error"] or "")
        metrics3 = client.get(METRICS_URL).text
        assert "ecommerce_compliance_audit_revocation_list_version 3" in metrics3
        assert "ecommerce_compliance_audit_revocation_list_loads_total 3" in metrics3
        assert "ecommerce_compliance_audit_revoked_keys 1" in metrics3
        assert "ecommerce_compliance_audit_signing_configured 0" in metrics3
        blocked = client.post(CHECK_URL, json={"text": "全网最低价"})
        assert blocked.status_code == 503
        assert blocked.json()["code"] == 1006
        assert blocked.json()["msg"] == "audit unavailable"
        assert len(audit_path.read_text(encoding="utf-8").splitlines()) == 2
        export_revoked = client.get(EXPORT_URL).json()["data"]
        assert export_revoked["manifest"]["signature_algorithm"] == "ed25519"
        assert export_revoked["manifest"]["signature"] is None
        assert "key_id" not in export_revoked["manifest"]
        verify_revoked = client.get(VERIFY_URL).json()["data"]
        assert verify_revoked["valid"] is False
        assert verify_revoked["anchor"]["reason"] == "anchor signing key revoked"

        # 更高版本 CRL 撤销误吊销：无需重启恢复健康并可继续写链
        _write_crl(crl_path, _signed_crl(auth_key, 4, []))
        recovered = client.get(STATUS_URL).json()["data"]
        assert recovered["signing_configured"] is True
        assert recovered["signing_key_id"] == kid1
        assert recovered["revocation_list_version"] == 4
        assert recovered["revocation_list_load_count"] == 4
        assert recovered["revocation_list_error"] is None
        assert recovered["revoked_key_count"] == 0
        # 之前 503 累积的 consecutive_failures 需由下一次成功写入清零
        assert recovered["healthy"] is False
        third = client.post(CHECK_URL, json={"text": "全网最低价"})
        assert third.status_code == 200 and third.json()["code"] == 0
        recovered_healthy = client.get(STATUS_URL).json()["data"]
        assert recovered_healthy["healthy"] is True
        assert client.get(HEALTH_URL).json()["status"] == "ok"
        assert len(audit_path.read_text(encoding="utf-8").splitlines()) == 3
        verify_final = client.get(VERIFY_URL).json()["data"]
        assert verify_final["valid"] is True and verify_final["anchor"]["key_id"] == kid1
        bundle_k1 = client.get(EXPORT_URL).json()["data"]

    # 离线：独立 k2 证据包（由同一信任域外的另一把密钥签发，仅用于 CRL 未命中场景）
    audit_k2 = AuditLog(
        str(tmp_path / "k2.jsonl"),
        anchor_path="",
        fail_closed=False,
        signing_private_key_path="",
        signing_private_key_pem=priv2,
        signing_trusted_public_keys="",
        signing_trusted_public_keys_path="",
        signing_revoked_key_ids="",
        signing_revocation_list_path="",
        signing_revocation_public_key="",
        signing_revocation_public_key_path="",
    )
    assert audit_k2.record(_entry(99)) is True
    bundle_k2 = audit_k2.export_bundle(generated_by="k2")
    crl_revoke_k1 = _signed_crl(auth_key, 5, [kid1])
    crl_revoke_k1_path = tmp_path / "revoke-k1.json"
    _write_crl(crl_revoke_k1_path, crl_revoke_k1)

    offline_k1 = verify_bundle(
        bundle_k1,
        public_key=pub1,
        revocation_list=crl_revoke_k1,
        revocation_public_key=auth_pub_pem,
    )
    assert offline_k1["valid"] is False
    assert offline_k1["manifest_signature"] == "revoked"
    assert offline_k1["key_revoked"] is True
    assert offline_k1["revoked_key_count"] == 1
    assert offline_k1["revocation_list_version"] == 5
    assert offline_k1["revocation_list_valid"] is True
    assert offline_k1["revocation_list_expired"] is False
    assert any("manifest key revoked" in err for err in offline_k1["errors"])

    k2_pub = priv_key2.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    offline_k2 = verify_bundle(
        bundle_k2,
        public_key=k2_pub,
        revocation_list=crl_revoke_k1,
        revocation_public_key=auth_pub_pem,
        revoked_key_ids=[kid_other],
    )
    assert offline_k2["valid"] is True
    assert offline_k2["manifest_signature"] == "valid"
    assert offline_k2["key_revoked"] is False
    assert offline_k2["revoked_key_count"] == 2
    assert offline_k2["revocation_list_version"] == 5
    assert offline_k2["revocation_list_valid"] is True

    # 离线异常路径：缺少签发公钥 / 列表签名被改 / 过期
    missing_key = verify_bundle(bundle_k2, public_key=k2_pub, revocation_list=crl_revoke_k1)
    assert missing_key["valid"] is False
    assert missing_key["revocation_list_valid"] is False
    assert any("revocation public key required" in err for err in missing_key["errors"])
    tampered = json.loads(json.dumps(crl_revoke_k1))
    tampered["revoked_key_ids"] = [kid_other]
    bad_sig = verify_bundle(
        bundle_k2,
        public_key=k2_pub,
        revocation_list=tampered,
        revocation_public_key=auth_pub_pem,
    )
    assert bad_sig["valid"] is False
    assert bad_sig["revocation_list_valid"] is False
    assert any("revocation list signature invalid" in err for err in bad_sig["errors"])
    now = datetime.now(timezone.utc).replace(microsecond=0)
    expired_crl = _signed_crl(
        auth_key,
        6,
        [],
        issued_at=now - timedelta(days=2),
        next_update=now - timedelta(days=1),
    )
    expired = verify_bundle(
        bundle_k2,
        public_key=k2_pub,
        revocation_list=expired_crl,
        revocation_public_key=auth_pub_pem,
    )
    assert expired["valid"] is False
    assert expired["revocation_list_valid"] is False
    assert expired["revocation_list_expired"] is True
    assert expired["revocation_list_version"] == 6
    assert any("revocation list expired at" in err for err in expired["errors"])

    # CLI：命中 k1 退出 1，k2 通过退出 0，缺参/坏文件退出 2，过期退出 1
    k1_bundle_path = tmp_path / "bundle-k1.json"
    k1_bundle_path.write_text(json.dumps(bundle_k1), encoding="utf-8")
    k2_bundle_path = tmp_path / "bundle-k2.json"
    k2_bundle_path.write_text(json.dumps(bundle_k2), encoding="utf-8")

    def _run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(VERIFY_SCRIPT), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )

    hit = _run(
        "--bundle", str(k1_bundle_path),
        "--public-key", str(pub1_path),
        "--revocation-list", str(crl_revoke_k1_path),
        "--revocation-public-key", str(auth_pub_path),
    )
    assert hit.returncode == 1, hit.stderr
    hit_report = json.loads(hit.stdout)
    assert hit_report["valid"] is False
    assert hit_report["manifest_signature"] == "revoked"
    assert hit_report["key_revoked"] is True
    assert hit_report["revoked_key_count"] == 1
    assert hit_report["revocation_list_version"] == 5
    assert hit_report["revocation_list_valid"] is True

    k2_pub_path = tmp_path / "pub2.pem"
    k2_pub_path.write_text(k2_pub, encoding="utf-8")
    pass_cli = _run(
        "--bundle", str(k2_bundle_path),
        "--public-key", str(k2_pub_path),
        "--revocation-list", str(crl_revoke_k1_path),
        "--revocation-public-key", str(auth_pub_path),
    )
    assert pass_cli.returncode == 0, pass_cli.stdout + pass_cli.stderr
    pass_report = json.loads(pass_cli.stdout)
    assert pass_report["valid"] is True
    assert pass_report["manifest_signature"] == "valid"
    assert pass_report["revocation_list_version"] == 5
    assert pass_report["revoked_key_count"] == 1

    missing_arg = _run("--bundle", str(k2_bundle_path), "--revocation-list", str(crl_revoke_k1_path))
    assert missing_arg.returncode == 2
    assert "--revocation-public-key is required" in missing_arg.stderr

    bad_list_path = tmp_path / "bad-list.json"
    bad_list_path.write_text("{not-json", encoding="utf-8")
    bad_file = _run(
        "--bundle", str(k2_bundle_path),
        "--revocation-list", str(bad_list_path),
        "--revocation-public-key", str(auth_pub_path),
    )
    assert bad_file.returncode == 2
    assert "failed to load revocation list" in bad_file.stderr

    expired_path = tmp_path / "expired-list.json"
    _write_crl(expired_path, expired_crl)
    expired_cli = _run(
        "--bundle", str(k2_bundle_path),
        "--public-key", str(k2_pub_path),
        "--revocation-list", str(expired_path),
        "--revocation-public-key", str(auth_pub_path),
    )
    assert expired_cli.returncode == 1
    expired_report = json.loads(expired_cli.stdout)
    assert expired_report["revocation_list_expired"] is True
    assert expired_report["revocation_list_version"] == 6


def test_sign_revocation_list_cli(tmp_path: Path) -> None:
    auth_key, auth_priv, auth_pub, _, auth_kid = _keys()
    _, _, _, _, kid1 = _keys()
    _, _, _, _, kid2 = _keys()
    _, _, _, _, kid3 = _keys()
    auth_priv_path = tmp_path / "auth_private.pem"
    auth_priv_path.write_text(auth_priv, encoding="utf-8")
    out_path = tmp_path / "crl.json"
    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued = _iso(now - timedelta(minutes=5))
    next_update = _iso(now + timedelta(days=3))

    result = subprocess.run(
        [
            sys.executable,
            str(SIGN_SCRIPT),
            "--private-key", str(auth_priv_path),
            "--crl-version", "7",
            "--revoked-key-id", f"{kid2},{kid1}",
            "--revoked-key-id", kid3,
            "--issued-at", issued,
            "--next-update", next_update,
            "--out", str(out_path),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert result.returncode == 0, result.stderr
    summary = json.loads(result.stdout)
    assert summary["written"] is True
    assert summary["crl_version"] == 7
    assert summary["authority_key_id"] == auth_kid
    assert summary["revoked_key_count"] == 3
    assert "PRIVATE KEY" not in result.stdout

    doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert doc["version"] == 1
    assert doc["crl_version"] == 7
    assert doc["issued_at"] == issued
    assert doc["next_update"] == next_update
    assert doc["authority_key_id"] == auth_kid
    assert doc["signature_algorithm"] == "ed25519"
    assert doc["revoked_key_ids"] == sorted([kid1, kid2, kid3])
    assert len(base64.b64decode(doc["signature"])) == 64

    # 生成的列表可被服务端直接加载
    _, priv, _, _, _ = _keys()
    audit = AuditLog(
        str(tmp_path / "audit.jsonl"),
        signing_private_key_pem=priv,
        signing_revocation_list_path=str(out_path),
        signing_revocation_public_key=auth_pub,
    )
    status = audit.status()
    assert status["healthy"] is True
    assert status["revocation_list_version"] == 7
    assert status["revocation_list_issued_at"] == issued
    assert status["revocation_list_next_update"] == next_update
    assert status["revoked_key_ids"] == sorted([kid1, kid2, kid3])
    assert status["revocation_list_load_count"] == 1

    bad_version = subprocess.run(
        [
            sys.executable,
            str(SIGN_SCRIPT),
            "--private-key", str(auth_priv_path),
            "--crl-version", "0",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert bad_version.returncode == 2
    bad_id = subprocess.run(
        [
            sys.executable,
            str(SIGN_SCRIPT),
            "--private-key", str(auth_priv_path),
            "--crl-version", "1",
            "--revoked-key-id", "bad id",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    assert bad_id.returncode == 2
    assert "invalid revoked key id" in bad_id.stderr
    # 生成器确由传入的 auth_key 签发
    assert auth_pub.startswith("-----BEGIN PUBLIC KEY-----")
    assert isinstance(auth_key, Ed25519PrivateKey)