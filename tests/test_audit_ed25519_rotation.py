"""v0.5.9 审计 Ed25519 签名密钥轮换与多公钥信任库测试。"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.audit import AuditLog, _compute_ed25519_signature, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
EXPORT_URL = "/api/v1/audit/export"
STATUS_URL = "/api/v1/audit/status"
VERIFY_URL = "/api/v1/audit/verify"
HEALTH_URL = "/healthz"
METRICS_URL = "/metrics"
SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"

_spec = importlib.util.spec_from_file_location("verify_audit_bundle_rot", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle


@pytest.fixture(autouse=True)
def _clean_rotation_env(monkeypatch: pytest.MonkeyPatch) -> None:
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


def _entry(index: int, **overrides: object) -> dict:
    entry = {
        "ts": utc_now(),
        "request_id": f"rot-{index}",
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
        "text_sha256": "c" * 64,
        "latency_ms": 2.0,
    }
    entry.update(overrides)
    return entry


def _assert_healthy_with_trusted(audit: AuditLog, expected_ids: list[str]) -> None:
    status = audit.status()
    assert status["healthy"] is True
    assert status["trusted_public_key_count"] == len(expected_ids)
    assert status["trusted_key_ids"] == expected_ids


def test_ed25519_rotation_old_anchor_and_old_export_remain_verifiable(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    priv1, pub1, pub1_b64, kid1 = _keys()
    priv2, pub2, pub2_b64, kid2 = _keys()
    assert kid1 != kid2

    audit1 = AuditLog(str(path), anchor_path=str(anchor_path), signing_private_key_pem=priv1)
    _assert_healthy_with_trusted(audit1, [])
    assert audit1.record(_entry(1)) is True
    assert audit1.record(_entry(2)) is True
    anchor1 = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert anchor1["key_id"] == kid1
    assert anchor1["public_key"] == pub1_b64
    old_bundle = audit1.export_bundle(generated_by="old-key")
    assert old_bundle["manifest"]["key_id"] == kid1
    assert old_bundle["manifest"]["public_key"] == pub1_b64

    # 轮换到 k2，同时在信任库保留 k1 用于验证旧的轮换窗口锚点
    audit2 = AuditLog(
        str(path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv2,
        signing_trusted_public_keys=json.dumps(
            [{"key_id": kid1, "public_key": pub1}], ensure_ascii=False
        ),
    )
    _assert_healthy_with_trusted(audit2, [kid1])
    in_window = audit2.verify()
    assert in_window["valid"] is True
    assert in_window["anchor"]["valid"] is True
    assert in_window["anchor"]["key_id"] == kid1
    assert in_window["anchor"]["reason"] == "ok"

    assert audit2.record(_entry(3)) is True
    anchor2 = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert anchor2["key_id"] == kid2
    assert anchor2["public_key"] == pub2_b64
    after_rotation = audit2.verify()
    assert after_rotation["valid"] is True
    assert after_rotation["anchor"]["valid"] is True
    assert after_rotation["anchor"]["key_id"] == kid2
    assert after_rotation["checked_lines"] == 3
    new_bundle = audit2.export_bundle(generated_by="new-key")
    assert new_bundle["manifest"]["key_id"] == kid2

    # 多公钥验签：新旧两个包都可用同一份信任集合离线验证
    for bundle in (old_bundle, new_bundle):
        multi = verify_bundle(bundle, public_key=[pub1, pub2])
        assert multi["valid"] is True, multi["errors"]
        assert multi["manifest_signature"] == "valid"
        assert multi["trusted_key_count"] == 2
        assert multi["errors"] == []
    assert verify_bundle(old_bundle, public_key=[pub1_b64, pub2_b64])["valid"] is True

    # 旧包只能被旧公钥验证，新包只能被新公钥验证
    old_with_new = verify_bundle(old_bundle, public_key=[pub2])
    assert old_with_new["valid"] is False
    assert old_with_new["manifest_signature"] == "invalid"
    assert any("manifest public_key mismatch" in err for err in old_with_new["errors"])
    new_with_old = verify_bundle(new_bundle, public_key=[pub1])
    assert new_with_old["valid"] is False
    assert any("manifest public_key mismatch" in err for err in new_with_old["errors"])
    assert verify_bundle(old_bundle, public_key=[pub1])["valid"] is True
    assert verify_bundle(new_bundle, public_key=[pub2])["valid"] is True


def test_trust_store_input_forms_skip_current_and_ignore_duplicates(tmp_path: Path) -> None:
    priv1, pub1, pub1_b64, kid1 = _keys()
    _, pub2, pub2_b64, kid2 = _keys()
    _, pub3, pub3_b64, kid3 = _keys()
    assert len({kid1, kid2, kid3}) == 3

    def _make(label: str, inline: str | None = None, path: str | None = None) -> AuditLog:
        return AuditLog(
            str(tmp_path / f"{label}.jsonl"),
            signing_private_key_pem=priv1,
            signing_trusted_public_keys=inline,
            signing_trusted_public_keys_path=path,
        )

    _assert_healthy_with_trusted(_make("b64-list", json.dumps([pub2_b64])), [kid2])
    _assert_healthy_with_trusted(_make("json-string", json.dumps(pub2_b64)), [kid2])
    _assert_healthy_with_trusted(_make("raw-b64", pub2_b64), [kid2])
    _assert_healthy_with_trusted(
        _make("object-custom-id", json.dumps({"key_id": "legacy-2026", "public_key": pub2})),
        ["legacy-2026"],
    )
    _assert_healthy_with_trusted(_make("escaped-pem", pub2.replace("\n", "\\n")), [kid2])
    _assert_healthy_with_trusted(_make("raw-pem", pub2), [kid2])

    # 与当前签名公钥相同的可信项自动跳过，不计数
    _assert_healthy_with_trusted(_make("skip-current", json.dumps([pub1, pub2_b64])), [kid2])
    # 同一 key_id 重复给出相同公钥（幂等）不报错、不重复计数
    _assert_healthy_with_trusted(
        _make("same-key-twice", json.dumps([{"key_id": "k-old", "public_key": pub2}, {"key_id": "k-old", "public_key": pub2_b64}])),
        ["k-old"],
    )

    # 路径优先于内联：内联故意写坏，但文件有效时应成功
    trust_file = tmp_path / "trusted.json"
    trust_file.write_text(json.dumps([pub2_b64, pub3]), encoding="utf-8")
    _assert_healthy_with_trusted(
        _make("path-priority", "not-a-key", str(trust_file)), sorted([kid2, kid3])
    )
    _assert_healthy_with_trusted(
        _make("path-with-current", json.dumps([pub1, pub2, pub3]), str(trust_file)),
        sorted([kid2, kid3]),
    )


def test_trust_store_invalid_config_is_unhealthy_and_fail_closed(tmp_path: Path) -> None:
    priv1, _, _, kid1 = _keys()
    _, pub2, pub2_b64, _ = _keys()
    _, pub3, _, _ = _keys()
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_public_pem = rsa_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")

    cases: dict[str, str] = {
        "garbage": "not-a-valid-key",
        "json-number": "123",
        "missing-field": json.dumps([{"key_id": "old"}]),
        "wrong-entry-type": json.dumps([42]),
        "rsa-public": rsa_public_pem,
        "duplicate-conflict": json.dumps(
            [{"key_id": "dup", "public_key": pub2}, {"key_id": "dup", "public_key": pub3}]
        ),
        "conflict-current-id": json.dumps([{"key_id": kid1, "public_key": pub2}]),
        "bad-key-id": json.dumps([{"key_id": "bad id", "public_key": pub2_b64}]),
    }
    for label, value in cases.items():
        path = tmp_path / f"{label}.jsonl"
        audit = AuditLog(
            str(path),
            signing_private_key_pem=priv1,
            signing_trusted_public_keys=value,
        )
        status = audit.status()
        assert status["signing_configured"] is True, label
        assert status["healthy"] is False, label
        assert status["trusted_public_key_count"] == 0, label
        assert status["trusted_key_ids"] == [], label
        assert "invalid audit trusted public keys" in (status["last_error"] or ""), label
        assert audit.record(_entry(1)) is False, label
        assert audit.status()["write_failures"] == 1, label
        assert not path.exists(), label

    # 信任库文件不存在同样失败关闭
    missing = AuditLog(
        str(tmp_path / "missing-store.jsonl"),
        signing_private_key_pem=priv1,
        signing_trusted_public_keys_path=str(tmp_path / "no-such-trust.json"),
    )
    missing_status = missing.status()
    assert missing_status["healthy"] is False
    assert "invalid audit trusted public keys" in (missing_status["last_error"] or "")
    assert missing.record(_entry(1)) is False
    assert not (tmp_path / "missing-store.jsonl").exists()


def test_legacy_anchor_without_public_key_and_anchor_public_key_tamper(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    priv1, pub1, _, kid1 = _keys()
    priv2, _, pub2_b64, kid2 = _keys()
    _, pub3, _, _ = _keys()

    audit1 = AuditLog(str(path), anchor_path=str(anchor_path), signing_private_key_pem=priv1)
    assert audit1.record(_entry(1)) is True
    modern_anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert modern_anchor["public_key"]

    # 模拟 v0.5.8 锚点：没有 public_key 字段，签名覆盖剩余字段
    legacy_anchor = copy.deepcopy(modern_anchor)
    legacy_anchor.pop("public_key")
    private_key = serialization.load_pem_private_key(priv1.encode("ascii"), password=None)
    assert isinstance(private_key, Ed25519PrivateKey)
    legacy_anchor["signature"] = _compute_ed25519_signature(legacy_anchor, private_key)
    anchor_path.write_text(json.dumps(legacy_anchor), encoding="utf-8")

    rotated = AuditLog(
        str(path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv2,
        signing_trusted_public_keys=json.dumps([{"key_id": kid1, "public_key": pub1}]),
    )
    legacy_report = rotated.verify()
    assert legacy_report["valid"] is True
    assert legacy_report["anchor"]["valid"] is True
    assert legacy_report["anchor"]["key_id"] == kid1
    assert legacy_report["anchor"]["reason"] == "ok"

    # 锚点声明的 public_key 与 key_id 对应公钥不一致：在验签前即拒绝
    tampered_anchor = copy.deepcopy(modern_anchor)
    tampered_anchor["public_key"] = pub2_b64
    anchor_path.write_text(json.dumps(tampered_anchor), encoding="utf-8")
    mismatch = rotated.verify()
    assert mismatch["valid"] is False
    assert mismatch["anchor"]["valid"] is False
    assert mismatch["anchor"]["reason"] == "anchor public key mismatch"
    current = AuditLog(str(path), anchor_path=str(anchor_path), signing_private_key_pem=priv1)
    current_mismatch = current.verify()
    assert current_mismatch["anchor"]["valid"] is False
    assert current_mismatch["anchor"]["reason"] == "anchor public key mismatch"

    # 恢复合法旧锚点；key_id 不在当前密钥也不在信任库时明确拒绝
    anchor_path.write_text(json.dumps(legacy_anchor), encoding="utf-8")
    unknown = AuditLog(
        str(path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv2,
        signing_trusted_public_keys=json.dumps([pub3]),
    )
    unknown_report = unknown.verify()
    assert unknown_report["valid"] is False
    assert unknown_report["anchor"]["reason"] == "anchor signing key mismatch"

    no_private = AuditLog(
        str(path),
        anchor_path=str(anchor_path),
        signing_trusted_public_keys=json.dumps([pub3]),
    )
    unavailable = no_private.verify()
    assert unavailable["valid"] is False
    assert unavailable["anchor"]["reason"] == "anchor signing key unavailable"
    # 注：kid2 仅用于明确 k2 与 k1 不同
    assert kid1 != kid2


def test_rotation_api_status_metrics_export_and_bad_trust_store_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv1, pub1, _, kid1 = _keys()
    priv2, pub2, _, kid2 = _keys()
    _, pub3, _, _ = _keys()

    audit_path = tmp_path / "api-audit.jsonl"
    anchor_path = tmp_path / "api-anchor.json"
    priv2_file = tmp_path / "k2-private.pem"
    priv2_file.write_text(priv2, encoding="utf-8")

    # 先由 k1 写入一条记录与锚点，模拟升级/轮换前的历史状态
    seed = AuditLog(str(audit_path), anchor_path=str(anchor_path), signing_private_key_pem=priv1)
    assert seed.record(_entry(1)) is True
    assert json.loads(anchor_path.read_text(encoding="utf-8"))["key_id"] == kid1

    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(anchor_path))
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY_PATH", str(priv2_file))
    monkeypatch.setenv(
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS",
        json.dumps([{"key_id": kid1, "public_key": pub1}], ensure_ascii=False),
    )
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "rot-admin", "tenant": "ops", "role": "admin", "rate_limit": 100},
                {"key": "rot-tenant", "tenant": "acme", "role": "tenant", "rate_limit": 100},
            ]
        ),
    )
    admin = {"X-API-Key": "rot-admin"}

    with TestClient(app) as client:
        health = client.get(HEALTH_URL).json()
        assert health["status"] == "ok"
        assert health["audit"]["healthy"] is True

        status = client.get(STATUS_URL, headers=admin).json()["data"]
        assert status["healthy"] is True
        assert status["signing_configured"] is True
        assert status["signing_key_id"] == kid2
        assert status["trusted_public_key_count"] == 1
        assert status["trusted_key_ids"] == [kid1]
        assert status["last_error"] is None

        metrics = client.get(METRICS_URL, headers=admin).text
        assert "ecommerce_compliance_audit_signing_configured 1" in metrics
        assert "ecommerce_compliance_audit_trusted_public_keys 1" in metrics
        assert "ecommerce_compliance_audit_healthy 1" in metrics

        window_verify = client.get(VERIFY_URL, headers=admin).json()["data"]
        assert window_verify["valid"] is True
        assert window_verify["anchor"]["valid"] is True
        assert window_verify["anchor"]["key_id"] == kid1

        check = client.post(
            CHECK_URL, json={"text": "正常描述"}, headers={**admin, "X-Request-ID": "rot-api-1"}
        )
        assert check.status_code == 200 and check.json()["code"] == 0
        rotated_verify = client.get(VERIFY_URL, headers=admin).json()["data"]
        assert rotated_verify["valid"] is True
        assert rotated_verify["anchor"]["valid"] is True
        assert rotated_verify["anchor"]["key_id"] == kid2

        export_resp = client.get(EXPORT_URL, headers=admin)
        assert export_resp.status_code == 200
        export_text = export_resp.text
        assert "BEGIN PRIVATE KEY" not in export_text
        assert priv2 not in export_text
        export_data = export_resp.json()["data"]
        assert export_data["manifest"]["key_id"] == kid2
        offline = verify_bundle(export_data, public_key=[pub1, pub2])
        assert offline["valid"] is True, offline["errors"]
        assert offline["trusted_key_count"] == 2
        assert offline["manifest_signature"] == "valid"

        assert priv2 not in client.get(STATUS_URL, headers=admin).text
        assert "BEGIN PRIVATE KEY" not in client.get(METRICS_URL, headers=admin).text

    # 信任库配置错误：API 必须 unhealthy、失败关闭（503/1006）且不落盘
    bad_path = tmp_path / "bad-trust.jsonl"
    bad_anchor = tmp_path / "bad-trust-anchor.json"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(bad_path))
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(bad_anchor))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv(
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS",
        json.dumps(
            [{"key_id": "dup", "public_key": pub1}, {"key_id": "dup", "public_key": pub3}]
        ),
    )
    with TestClient(app) as client:
        health = client.get(HEALTH_URL).json()
        assert health["status"] == "degraded"
        assert health["audit"]["healthy"] is False
        assert health["audit"]["fail_closed"] is True

        status = client.get(STATUS_URL, headers=admin).json()["data"]
        assert status["healthy"] is False
        assert status["signing_configured"] is True
        assert status["trusted_public_key_count"] == 0
        assert status["trusted_key_ids"] == []
        assert "invalid audit trusted public keys" in (status["last_error"] or "")
        assert status["write_failures"] == 0

        metrics = client.get(METRICS_URL, headers=admin).text
        assert "ecommerce_compliance_audit_signing_configured 1" in metrics
        assert "ecommerce_compliance_audit_trusted_public_keys 0" in metrics
        assert "ecommerce_compliance_audit_healthy 0" in metrics

        check = client.post(CHECK_URL, json={"text": "正常描述"}, headers=admin)
        assert check.status_code == 503
        assert check.json()["code"] == 1006
        after = client.get(STATUS_URL, headers=admin).json()["data"]
        assert after["write_failures"] == 1
        assert after["trusted_public_key_count"] == 0
        assert not bad_path.exists()


def test_verify_cli_multiple_public_keys_and_directory(tmp_path: Path) -> None:
    priv1, pub1, _, _ = _keys()
    priv2, pub2, _, _ = _keys()
    _, wrong_pub, _, _ = _keys()

    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    audit1 = AuditLog(str(path), anchor_path=str(anchor_path), signing_private_key_pem=priv1)
    assert audit1.record(_entry(1)) is True
    bundle1_path = tmp_path / "bundle-k1.json"
    bundle1_path.write_text(json.dumps(audit1.export_bundle(), ensure_ascii=False), encoding="utf-8")

    audit2 = AuditLog(
        str(path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv2,
        signing_trusted_public_keys=json.dumps([pub1]),
    )
    assert audit2.record(_entry(2)) is True
    bundle2_path = tmp_path / "bundle-k2.json"
    bundle2_path.write_text(json.dumps(audit2.export_bundle(), ensure_ascii=False), encoding="utf-8")

    pub1_file = tmp_path / "pub1.pem"
    pub1_file.write_text(pub1, encoding="utf-8")
    pub2_file = tmp_path / "pub2.pem"
    pub2_file.write_text(pub2, encoding="utf-8")
    wrong_file = tmp_path / "wrong.pem"
    wrong_file.write_text(wrong_pub, encoding="utf-8")

    def _run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )

    # 多次 --public-key 同时验证新旧两个历史包
    for bundle_path in (bundle1_path, bundle2_path):
        proc = _run("--bundle", str(bundle_path), "--public-key", str(pub1_file), "--public-key", str(pub2_file))
        assert proc.returncode == 0, proc.stderr + proc.stdout
        payload = json.loads(proc.stdout)
        assert payload["valid"] is True
        assert payload["manifest_signature"] == "valid"
        assert payload["trusted_key_count"] == 2

    # 公钥目录：读取非隐藏普通文件，忽略子目录与隐藏文件
    good_dir = tmp_path / "trusted-good"
    good_dir.mkdir()
    (good_dir / "new.pem").write_text(pub2, encoding="utf-8")
    (good_dir / "old.pem").write_text(pub1, encoding="utf-8")
    (good_dir / ".hidden-junk").write_text("not-a-key", encoding="utf-8")
    (good_dir / "nested").mkdir()
    for bundle_path in (bundle1_path, bundle2_path):
        proc = _run("--bundle", str(bundle_path), "--public-key-dir", str(good_dir))
        assert proc.returncode == 0, proc.stderr + proc.stdout
        assert json.loads(proc.stdout)["trusted_key_count"] == 2

    # 只有错误公钥：验签失败退出码 1
    wrong_dir = tmp_path / "trusted-wrong"
    wrong_dir.mkdir()
    (wrong_dir / "wrong.pem").write_text(wrong_pub, encoding="utf-8")
    rejected = _run("--bundle", str(bundle1_path), "--public-key-dir", str(wrong_dir))
    assert rejected.returncode == 1
    rejected_payload = json.loads(rejected.stdout)
    assert rejected_payload["valid"] is False
    assert rejected_payload["manifest_signature"] == "invalid"
    assert any("manifest public_key mismatch" in err for err in rejected_payload["errors"])

    # 信任目录里混入畸形公钥：失败关闭，不静默跳过
    mixed_dir = tmp_path / "trusted-mixed"
    mixed_dir.mkdir()
    (mixed_dir / "good.pem").write_text(pub1, encoding="utf-8")
    (mixed_dir / "junk.txt").write_text("not-a-key", encoding="utf-8")
    mixed = _run("--bundle", str(bundle1_path), "--public-key-dir", str(mixed_dir))
    assert mixed.returncode == 1
    mixed_payload = json.loads(mixed.stdout)
    assert mixed_payload["valid"] is False
    assert mixed_payload["manifest_signature"] == "invalid"
    assert any("invalid ed25519 public key" in err for err in mixed_payload["errors"])

    # 显式 --public-key 中有畸形项 + 有效项：同样失败关闭
    explicit_mixed2 = _run(
        "--bundle", str(bundle1_path), "--public-key", str(pub1_file), "--public-key", str(wrong_file)
    )
    assert explicit_mixed2.returncode == 0  # 两个合法公钥，其中一个匹配即可
    bad_file = tmp_path / "bad-key.txt"
    bad_file.write_text("not-a-key", encoding="utf-8")
    explicit_bad = _run(
        "--bundle", str(bundle1_path), "--public-key", str(pub1_file), "--public-key", str(bad_file)
    )
    assert explicit_bad.returncode == 1
    assert any("invalid ed25519 public key" in err for err in json.loads(explicit_bad.stdout)["errors"])

    # 输入错误：目录不存在 / 传入的是文件而非目录 → 退出码 2
    missing_dir = _run("--bundle", str(bundle1_path), "--public-key-dir", str(tmp_path / "no-dir"))
    assert missing_dir.returncode == 2
    file_as_dir = _run("--bundle", str(bundle1_path), "--public-key-dir", str(pub1_file))
    assert file_as_dir.returncode == 2