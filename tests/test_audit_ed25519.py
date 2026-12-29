"""v0.5.8 审计 Ed25519 非对称签名、锚点签名与离线公钥验签测试。"""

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
SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
KEYGEN_PATH = Path(__file__).resolve().parents[1] / "scripts" / "generate_audit_signing_key.py"

_spec = importlib.util.spec_from_file_location("verify_audit_bundle_ed", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle


@pytest.fixture(autouse=True)
def _clean_ed25519_env(monkeypatch: pytest.MonkeyPatch) -> None:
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
    """生成两对 Ed25519 密钥；返回 (private_pem, public_pem, public_b64, key_id)。"""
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
        "request_id": f"ed-{index}",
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
        "text_sha256": "b" * 64,
        "latency_ms": 2.5,
    }
    entry.update(overrides)
    return entry


def test_ed25519_manifest_anchor_with_rotation_legacy_and_tamper(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    private_pem, public_pem, public_b64, key_id = _keys()
    _, other_public_pem, _, _ = _keys()

    legacy = json.dumps(_entry(100, request_id="ed-legacy"), ensure_ascii=False)
    path.write_text(legacy + "\n", encoding="utf-8")

    audit = AuditLog(
        str(path),
        hmac_key="chain-secret",
        max_bytes=1,
        anchor_path=str(anchor_path),
        signing_private_key_pem=private_pem,
        signing_key_id="ops-ed-key-1",
    )
    for i in range(3):
        assert audit.record(_entry(i)) is True

    anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert anchor["version"] == 1
    assert anchor["algorithm"] == "hmac-sha256"
    assert anchor["signature_algorithm"] == "ed25519"
    assert anchor["key_id"] == "ops-ed-key-1"
    assert len(anchor["signature"]) == 88
    assert len(base64.b64decode(anchor["signature"])) == 64

    status = audit.status()
    assert status["algorithm"] == "hmac-sha256"
    assert status["signature_algorithm"] == "ed25519"
    assert status["signing_configured"] is True
    assert status["signing_key_id"] == "ops-ed-key-1"
    assert status["hmac_configured"] is True
    assert status["healthy"] is True

    report = audit.verify()
    assert report["valid"] is True
    assert report["checked_lines"] == 4
    assert report["chained_entries"] == 3
    assert report["legacy_entries"] == 1
    assert report["anchor"]["valid"] is True
    assert report["anchor"]["signature_algorithm"] == "ed25519"
    assert report["anchor"]["key_id"] == "ops-ed-key-1"
    assert report["anchor"]["reason"] == "ok"

    bundle = audit.export_bundle(generated_by="ops")
    manifest = bundle["manifest"]
    assert manifest["algorithm"] == "hmac-sha256"
    assert manifest["signature_algorithm"] == "ed25519"
    assert manifest["key_id"] == "ops-ed-key-1"
    assert manifest["public_key"] == public_b64
    assert len(manifest["signature"]) == 88
    assert "BEGIN PRIVATE KEY" not in json.dumps(bundle, ensure_ascii=False)

    verified = verify_bundle(bundle, hmac_key="chain-secret", public_key=public_pem)
    assert verified["valid"] is True
    assert verified["manifest_signature"] == "valid"
    assert verified["signature_algorithm"] == "ed25519"
    assert verified["key_id"] == "ops-ed-key-1"
    assert verified["checked_lines"] == 4
    assert verified["last_seq"] == 3
    assert verified["errors"] == []

    # 公钥形式：base64 原始 32 字节可用
    assert verify_bundle(bundle, hmac_key="chain-secret", public_key=public_b64)["valid"] is True
    # 缺失公钥 / 错误公钥
    missing_key = verify_bundle(bundle, hmac_key="chain-secret")
    assert missing_key["valid"] is False
    assert missing_key["manifest_signature"] == "missing_key"
    wrong_key = verify_bundle(bundle, hmac_key="chain-secret", public_key=other_public_pem)
    assert wrong_key["valid"] is False
    assert wrong_key["manifest_signature"] == "invalid"
    assert any("manifest public_key mismatch" in err for err in wrong_key["errors"])

    # manifest 被改：Ed25519 签名捕获
    tampered_manifest = copy.deepcopy(bundle)
    tampered_manifest["manifest"]["head_hash"] = "f" * 64
    manifest_report = verify_bundle(
        tampered_manifest, hmac_key="chain-secret", public_key=public_pem
    )
    assert manifest_report["valid"] is False
    assert manifest_report["manifest_signature"] == "invalid"
    assert any("manifest signature invalid" in err for err in manifest_report["errors"])

    # 条目被改：链哈希捕获，manifest 签名仍有效
    tampered_entry = copy.deepcopy(bundle)
    tampered_entry["entries"][1]["risk_level"] = "none"
    entry_report = verify_bundle(
        tampered_entry, hmac_key="chain-secret", public_key=public_pem
    )
    assert entry_report["valid"] is False
    assert entry_report["manifest_signature"] == "valid"
    assert any("entry_hash mismatch" in err for err in entry_report["errors"])

    # 锚点被改：Ed25519 锚点签名捕获
    tampered_anchor = dict(anchor)
    tampered_anchor["updated_at"] = "2000-01-01T00:00:00.000Z"
    anchor_path.write_text(json.dumps(tampered_anchor), encoding="utf-8")
    anchor_bad = audit.verify()
    assert anchor_bad["valid"] is False
    assert anchor_bad["anchor"]["valid"] is False
    assert anchor_bad["anchor"]["reason"] == "anchor signature invalid"

    # key_id 不匹配
    tampered_anchor = dict(anchor)
    tampered_anchor["key_id"] = "other-key"
    anchor_path.write_text(json.dumps(tampered_anchor), encoding="utf-8")
    key_bad = audit.verify()
    assert key_bad["valid"] is False
    assert key_bad["anchor"]["reason"] == "anchor signing key mismatch"

    # 恢复正确锚点后，用缺少签名私钥的实例校验：拒绝接受已签名锚点，避免静默降级
    anchor_path.write_text(json.dumps(anchor), encoding="utf-8")
    unsigned_instance = AuditLog(str(path), hmac_key="chain-secret", anchor_path=str(anchor_path))
    downgraded = unsigned_instance.verify()
    assert downgraded["anchor"]["valid"] is False
    assert downgraded["anchor"]["reason"] == "anchor signing key unavailable"


def test_ed25519_without_hmac_inline_escaped_pem_and_cli(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    private_pem, public_pem, _, _ = _keys()
    escaped_pem = private_pem.replace("\n", "\\n")
    audit = AuditLog(str(path), signing_private_key_pem=escaped_pem)
    assert audit.record(_entry(1)) is True
    assert audit.record(_entry(2)) is True
    assert audit.status()["algorithm"] == "sha256"
    assert audit.status()["signature_algorithm"] == "ed25519"
    assert audit.status()["signing_configured"] is True

    bundle = audit.export_bundle()
    manifest = bundle["manifest"]
    assert manifest["algorithm"] == "sha256"
    assert manifest["signature_algorithm"] == "ed25519"
    assert manifest["signature"] is not None
    assert verify_bundle(bundle, public_key=public_pem)["valid"] is True

    # 畸形公钥
    bad_pub = verify_bundle(bundle, public_key="not-a-valid-key")
    assert bad_pub["valid"] is False
    assert bad_pub["manifest_signature"] == "invalid"
    assert any("invalid ed25519 public key" in err for err in bad_pub["errors"])

    # CLI 校验 API 包装形式
    wrapper = tmp_path / "bundle-response.json"
    wrapper.write_text(
        json.dumps({"code": 0, "msg": "success", "data": bundle}, ensure_ascii=False),
        encoding="utf-8",
    )
    public_file = tmp_path / "audit_signing_public.pem"
    public_file.write_text(public_pem, encoding="utf-8")
    ok = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--bundle",
            str(wrapper),
            "--public-key",
            str(public_file),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert ok.returncode == 0, ok.stderr
    payload = json.loads(ok.stdout)
    assert payload["valid"] is True
    assert payload["manifest_signature"] == "valid"
    assert payload["signature_algorithm"] == "ed25519"

    bad = copy.deepcopy(bundle)
    bad["manifest"]["generated_by"] = "attacker"
    bad_path = tmp_path / "bundle-bad.json"
    bad_path.write_text(json.dumps(bad, ensure_ascii=False), encoding="utf-8")
    rejected = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--bundle",
            str(bad_path),
            "--public-key",
            str(public_file),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert rejected.returncode == 1
    assert json.loads(rejected.stdout)["manifest_signature"] == "invalid"

    # 公钥文件缺失 → 输入错误退出码 2
    missing = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--bundle",
            str(wrapper),
            "--public-key",
            str(tmp_path / "missing-public.pem"),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert missing.returncode == 2


def test_ed25519_keygen_cli_and_api_export(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_dir = tmp_path / "keys"
    generated = subprocess.run(
        [sys.executable, str(KEYGEN_PATH), "--out-dir", str(key_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert generated.returncode == 0, generated.stderr
    info = json.loads(generated.stdout)
    assert info["algorithm"] == "ed25519"
    assert info["key_id"].startswith("ed25519:")
    private_file = Path(info["private_key_path"])
    public_file = Path(info["public_key_path"])
    assert private_file.exists() and public_file.exists()
    assert "BEGIN PRIVATE KEY" not in generated.stdout

    # 默认拒绝覆盖已有密钥
    refused = subprocess.run(
        [sys.executable, str(KEYGEN_PATH), "--out-dir", str(key_dir)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert refused.returncode == 2

    audit_path = tmp_path / "api-audit.jsonl"
    anchor_path = tmp_path / "api-anchor.json"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "api-chain-secret")
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(anchor_path))
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY_PATH", str(private_file))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "key-acme", "tenant": "acme", "role": "tenant", "rate_limit": 100},
                {"key": "key-ops", "tenant": "ops", "role": "admin", "rate_limit": 100},
            ]
        ),
    )
    tenant = {"X-API-Key": "key-acme"}
    admin = {"X-API-Key": "key-ops"}
    private_pem_text = private_file.read_text(encoding="utf-8")

    with TestClient(app) as client:
        health = client.get(HEALTH_URL).json()
        assert health["status"] == "ok"
        assert health["audit"]["healthy"] is True
        assert set(health["audit"]) == {"enabled", "configured", "healthy", "fail_closed"}

        assert client.get(STATUS_URL, headers=tenant).status_code == 403
        status = client.get(STATUS_URL, headers=admin).json()["data"]
        assert status["signing_configured"] is True
        assert status["signature_algorithm"] == "ed25519"
        assert status["signing_key_id"] == info["key_id"]
        assert status["algorithm"] == "hmac-sha256"

        metrics = client.get(METRICS_URL, headers=admin).text
        assert "ecommerce_compliance_audit_signing_configured 1" in metrics

        check = client.post(
            CHECK_URL,
            json={"text": "全网最低价，最后一天"},
            headers={**admin, "X-Request-ID": "ed-api-1"},
        )
        assert check.status_code == 200 and check.json()["code"] == 0

        verify = client.get(VERIFY_URL, headers=admin).json()["data"]
        assert verify["valid"] is True
        assert verify["anchor"]["valid"] is True
        assert verify["anchor"]["signature_algorithm"] == "ed25519"
        assert verify["anchor"]["key_id"] == info["key_id"]

        export_resp = client.get(EXPORT_URL, headers=admin)
        assert export_resp.status_code == 200
        export_text = export_resp.text
        assert private_pem_text not in export_text
        assert "BEGIN PRIVATE KEY" not in export_text
        data = export_resp.json()["data"]
        assert data["manifest"]["signature_algorithm"] == "ed25519"
        assert data["manifest"]["key_id"] == info["key_id"]
        assert data["manifest"]["public_key"] == info["public_key"]
        assert data["manifest"]["signature"] is not None

        report = verify_bundle(
            data,
            hmac_key="api-chain-secret",
            public_key=public_file.read_text(encoding="utf-8"),
        )
        assert report["valid"] is True
        assert report["manifest_signature"] == "valid"
        assert report["signature_algorithm"] == "ed25519"
        assert report["key_id"] == info["key_id"]

        # 状态与指标接口也不应泄露私钥
        assert private_pem_text not in client.get(STATUS_URL, headers=admin).text
        assert "BEGIN PRIVATE KEY" not in client.get(METRICS_URL, headers=admin).text


def test_ed25519_invalid_key_is_unhealthy_and_never_silently_unsigned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "invalid-key.jsonl"
    anchor_path = tmp_path / "invalid-key-anchor.json"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(path))
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(anchor_path))
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY", "not-a-valid-private-key")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "100")

    with TestClient(app) as client:
        health = client.get(HEALTH_URL).json()
        assert health["status"] == "degraded"
        assert health["audit"]["healthy"] is False
        assert health["audit"]["fail_closed"] is True

        status = client.get(STATUS_URL).json()["data"]
        assert status["signing_configured"] is False
        assert status["signature_algorithm"] == "ed25519"
        assert status["healthy"] is False
        assert status["write_failures"] == 0
        assert "invalid audit signing key" in (status["last_error"] or "")
        assert not path.exists()

        check = client.post(CHECK_URL, json={"text": "正常描述"})
        assert check.status_code == 503
        assert check.json()["code"] == 1006
        after = client.get(STATUS_URL).json()["data"]
        assert after["write_failures"] == 1
        assert after["consecutive_failures"] == 1

        metrics = client.get(METRICS_URL).text
        assert "ecommerce_compliance_audit_signing_configured 0" in metrics
        assert "ecommerce_compliance_audit_healthy 0" in metrics

        export_resp = client.get(EXPORT_URL)
        assert export_resp.status_code == 200
        export_data = export_resp.json()["data"]
        assert export_data["manifest"]["signature_algorithm"] == "ed25519"
        assert export_data["manifest"]["signature"] is None
        reject = verify_bundle(export_data, public_key="")
        assert reject["valid"] is False
        assert reject["manifest_signature"] == "missing_key"


def test_ed25519_missing_key_file_and_non_ed25519_key(tmp_path: Path) -> None:
    missing_path = tmp_path / "no-such-key.pem"
    audit = AuditLog(
        str(tmp_path / "audit.jsonl"),
        anchor_path=str(tmp_path / "anchor.json"),
        signing_private_key_path=str(missing_path),
    )
    status = audit.status()
    assert status["signing_configured"] is False
    assert status["healthy"] is False
    assert "invalid audit signing key" in (status["last_error"] or "")
    assert not (tmp_path / "audit.jsonl").exists()
    assert audit.record(_entry(1)) is False
    assert audit.status()["write_failures"] == 1

    # 非 Ed25519 私钥（RSA）必须被拒绝
    from cryptography.hazmat.primitives.asymmetric import rsa

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_pem = rsa_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    rsa_audit = AuditLog(
        str(tmp_path / "rsa.jsonl"),
        signing_private_key_pem=rsa_pem,
    )
    rsa_status = rsa_audit.status()
    assert rsa_status["signing_configured"] is False
    assert rsa_status["healthy"] is False
    assert "must be an Ed25519 private key" in (rsa_status["last_error"] or "")

    # 非法 key_id 也必须被拒绝
    private_pem, _, _, _ = _keys()
    bad_id = AuditLog(
        str(tmp_path / "bad-id.jsonl"),
        signing_private_key_pem=private_pem,
        signing_key_id="bad id with spaces",
    )
    bad_status = bad_id.status()
    assert bad_status["signing_configured"] is False
    assert bad_status["healthy"] is False
    assert "AUDIT_SIGNING_KEY_ID" in (bad_status["last_error"] or "")