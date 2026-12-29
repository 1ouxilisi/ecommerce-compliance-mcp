"""v0.5.10 审计 Ed25519 签名密钥吊销与离线吊销列表校验测试。"""

from __future__ import annotations

import base64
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

_spec = importlib.util.spec_from_file_location("verify_audit_bundle_rev", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle


@pytest.fixture(autouse=True)
def _clean_revocation_env(monkeypatch: pytest.MonkeyPatch) -> None:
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
        "request_id": f"rev-{index}",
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
        "text_sha256": "d" * 64,
        "latency_ms": 2.0,
    }
    entry.update(overrides)
    return entry


def test_revoked_old_key_rejects_anchor_even_when_still_trusted(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    priv1, pub1, _, kid1 = _keys()
    priv2, _, _, kid2 = _keys()
    assert kid1 != kid2

    audit1 = AuditLog(str(path), anchor_path=str(anchor_path), signing_private_key_pem=priv1)
    assert audit1.record(_entry(1)) is True
    assert json.loads(anchor_path.read_text(encoding="utf-8"))["key_id"] == kid1

    # k1 同时还在信任库里，但一旦进入吊销列表，其旧锚点必须失败
    audit2 = AuditLog(
        str(path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv2,
        signing_trusted_public_keys=json.dumps([{"key_id": kid1, "public_key": pub1}]),
        signing_revoked_key_ids=json.dumps([kid1]),
    )
    status = audit2.status()
    assert status["healthy"] is True
    assert status["signing_configured"] is True
    assert status["signing_key_id"] == kid2
    assert status["trusted_public_key_count"] == 1
    assert status["trusted_key_ids"] == [kid1]
    assert status["revoked_key_count"] == 1
    assert status["revoked_key_ids"] == [kid1]

    revoked_report = audit2.verify()
    assert revoked_report["valid"] is False
    assert revoked_report["anchor"]["valid"] is False
    assert revoked_report["anchor"]["key_id"] == kid1
    assert revoked_report["anchor"]["reason"] == "anchor signing key revoked"

    # k2 写入新锚点后链与锚点恢复有效
    assert audit2.record(_entry(2)) is True
    fresh = audit2.verify()
    assert fresh["valid"] is True
    assert fresh["anchor"]["valid"] is True
    assert fresh["anchor"]["key_id"] == kid2
    assert fresh["anchor"]["reason"] == "ok"


def test_revoked_current_signing_key_is_unhealthy_and_fail_closed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    priv1, _, _, kid1 = _keys()

    audit = AuditLog(
        str(path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv1,
        signing_revoked_key_ids=kid1,
    )
    status = audit.status()
    assert status["healthy"] is False
    assert status["signing_configured"] is False
    assert status["signing_key_id"] is None
    assert status["signature_algorithm"] == "ed25519"
    assert status["revoked_key_count"] == 1
    assert status["revoked_key_ids"] == [kid1]
    assert "invalid audit revoked key ids" in (status["last_error"] or "")
    assert "current signing key_id is revoked" in (status["last_error"] or "")

    assert audit.record(_entry(1)) is False
    after = audit.status()
    assert after["write_failures"] == 1
    assert "audit signing key revoked" in (after["last_error"] or "")
    assert not path.exists()
    assert not anchor_path.exists()

    # 导出不得静默降级成未签名包：仍标记 ed25519，但签名为空
    bundle = audit.export_bundle(generated_by="revoked-key")
    manifest = bundle["manifest"]
    assert manifest["signature_algorithm"] == "ed25519"
    assert manifest["signature"] is None
    assert "key_id" not in manifest
    assert "public_key" not in manifest


def test_revocation_config_forms_and_invalid_config_fail_closed(tmp_path: Path) -> None:
    priv1, _, _, kid1 = _keys()
    _, _, _, kid2 = _keys()
    _, _, _, kid3 = _keys()
    assert len({kid1, kid2, kid3}) == 3

    def _make(label: str, raw: str) -> AuditLog:
        return AuditLog(
            str(tmp_path / f"{label}.jsonl"),
            signing_private_key_pem=priv1,
            signing_revoked_key_ids=raw,
        )

    json_list = _make("json-list", json.dumps([kid2, kid3]))
    assert json_list.status()["healthy"] is True
    assert json_list.status()["revoked_key_ids"] == sorted([kid2, kid3])
    assert json_list.status()["revoked_key_count"] == 2

    json_string = _make("json-string", json.dumps(kid2))
    assert json_string.status()["revoked_key_ids"] == [kid2]

    comma = _make("comma", f"{kid3}, {kid2}")
    assert comma.status()["revoked_key_ids"] == sorted([kid2, kid3])

    deduped = _make("dedupe", json.dumps([kid2, kid2, f" {kid2} "]))
    assert deduped.status()["revoked_key_count"] == 1
    assert deduped.status()["revoked_key_ids"] == [kid2]

    # 当前签名密钥被吊销的逗号形式同样失败关闭
    current_comma = _make("current-comma", f"{kid2},{kid1}")
    assert current_comma.status()["healthy"] is False
    assert current_comma.status()["signing_configured"] is False
    assert current_comma.status()["revoked_key_ids"] == sorted([kid1, kid2])

    bad_cases: dict[str, str] = {
        "json-number": "123",
        "json-object": json.dumps({"revoked": [kid1]}),
        "list-non-string": json.dumps([123]),
        "bad-key-id": "bad id",
        "malformed-list": "[[[",
    }
    for label, raw in bad_cases.items():
        path = tmp_path / f"{label}.jsonl"
        audit = AuditLog(
            str(path),
            signing_private_key_pem=priv1,
            signing_revoked_key_ids=raw,
        )
        status = audit.status()
        assert status["healthy"] is False, label
        assert status["signing_configured"] is True, label
        assert status["revoked_key_count"] == 0, label
        assert status["revoked_key_ids"] == [], label
        assert "invalid audit revoked key ids" in (status["last_error"] or ""), label
        assert audit.record(_entry(1)) is False, label
        assert audit.status()["write_failures"] == 1, label
        assert not path.exists(), label


def test_offline_verifier_revocation_library_and_cli(tmp_path: Path) -> None:
    priv1, pub1, _, kid1 = _keys()
    priv2, pub2, _, kid2 = _keys()
    _, wrong_pub, _, _ = _keys()
    _, _, _, other_kid = _keys()
    assert len({kid1, kid2, other_kid}) == 3

    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    audit1 = AuditLog(str(path), anchor_path=str(anchor_path), signing_private_key_pem=priv1)
    assert audit1.record(_entry(1)) is True
    bundle1 = audit1.export_bundle(generated_by="k1")
    bundle1_path = tmp_path / "bundle-k1.json"
    bundle1_path.write_text(json.dumps(bundle1, ensure_ascii=False), encoding="utf-8")

    audit2 = AuditLog(
        str(path),
        anchor_path=str(anchor_path),
        signing_private_key_pem=priv2,
        signing_trusted_public_keys=json.dumps([pub1]),
    )
    assert audit2.record(_entry(2)) is True
    bundle2 = audit2.export_bundle(generated_by="k2")
    bundle2_path = tmp_path / "bundle-k2.json"
    bundle2_path.write_text(json.dumps(bundle2, ensure_ascii=False), encoding="utf-8")

    # 库调用：吊销 k1 后旧包拒绝、新包仍通过
    revoked_old = verify_bundle(bundle1, public_key=[pub1, pub2], revoked_key_ids=[kid1])
    assert revoked_old["valid"] is False
    assert revoked_old["manifest_signature"] == "revoked"
    assert revoked_old["key_revoked"] is True
    assert revoked_old["revoked_key_count"] == 1
    assert revoked_old["key_id"] == kid1
    assert any(f"manifest key revoked: {kid1}" in err for err in revoked_old["errors"])

    revoked_new = verify_bundle(bundle2, public_key=[pub1, pub2], revoked_key_ids=[kid1])
    assert revoked_new["valid"] is True, revoked_new["errors"]
    assert revoked_new["manifest_signature"] == "valid"
    assert revoked_new["key_revoked"] is False
    assert revoked_new["revoked_key_count"] == 1

    # 吊销其他 key 不影响 k1；字符串/逗号形式等价
    assert verify_bundle(bundle1, public_key=[pub1], revoked_key_ids=[other_kid])["valid"] is True
    comma_revoked = verify_bundle(
        bundle1, public_key=[pub1], revoked_key_ids=f"{other_kid}, {kid1}"
    )
    assert comma_revoked["valid"] is False
    assert comma_revoked["manifest_signature"] == "revoked"
    assert comma_revoked["revoked_key_count"] == 2

    # 吊销检查优先于公钥匹配：即使没有提供任何公钥也明确报 revoked
    no_key_revoked = verify_bundle(bundle1, revoked_key_ids=[kid1])
    assert no_key_revoked["valid"] is False
    assert no_key_revoked["manifest_signature"] == "revoked"
    assert no_key_revoked["key_revoked"] is True

    # 未签名包/HMAC 包不受吊销参数影响
    unsigned_audit = AuditLog(str(tmp_path / "unsigned.jsonl"))
    assert unsigned_audit.record(_entry(1)) is True
    unsigned_bundle = unsigned_audit.export_bundle()
    unsigned_report = verify_bundle(unsigned_bundle, revoked_key_ids=[kid1])
    assert unsigned_report["valid"] is True
    assert unsigned_report["key_revoked"] is False
    assert unsigned_report["revoked_key_count"] == 1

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

    # CLI：吊销旧 key 后旧包退出 1 / manifest_signature=revoked，新包退出 0
    old_cli = _run(
        "--bundle", str(bundle1_path),
        "--public-key", str(pub1_file), "--public-key", str(pub2_file),
        "--revoked-key-id", kid1,
    )
    assert old_cli.returncode == 1, old_cli.stderr + old_cli.stdout
    old_payload = json.loads(old_cli.stdout)
    assert old_payload["valid"] is False
    assert old_payload["manifest_signature"] == "revoked"
    assert old_payload["key_revoked"] is True
    assert any(f"manifest key revoked: {kid1}" in err for err in old_payload["errors"])

    new_cli = _run(
        "--bundle", str(bundle2_path),
        "--public-key", str(pub1_file), "--public-key", str(pub2_file),
        "--revoked-key-id", kid1,
    )
    assert new_cli.returncode == 0, new_cli.stderr + new_cli.stdout
    new_payload = json.loads(new_cli.stdout)
    assert new_payload["valid"] is True
    assert new_payload["manifest_signature"] == "valid"

    # 逗号分隔与重复参数形式
    comma_cli = _run(
        "--bundle", str(bundle1_path), "--public-key", str(pub1_file),
        "--revoked-key-id", f"{other_kid},{kid1}",
    )
    assert comma_cli.returncode == 1
    assert json.loads(comma_cli.stdout)["manifest_signature"] == "revoked"

    repeated_cli = _run(
        "--bundle", str(bundle1_path), "--public-key", str(pub1_file),
        "--revoked-key-id", other_kid, "--revoked-key-id", kid1,
    )
    assert repeated_cli.returncode == 1
    assert json.loads(repeated_cli.stdout)["revoked_key_count"] == 2

    # 未吊销的普通验签仍通过
    plain_cli = _run(
        "--bundle", str(bundle1_path),
        "--public-key", str(pub1_file), "--public-key", str(wrong_file),
    )
    assert plain_cli.returncode == 0, plain_cli.stderr + plain_cli.stdout

    # 非法吊销 key_id：参数错误退出码 2
    bad_id_cli = _run(
        "--bundle", str(bundle1_path), "--public-key", str(pub1_file),
        "--revoked-key-id", "bad id",
    )
    assert bad_id_cli.returncode == 2
    assert "invalid revoked key id" in bad_id_cli.stderr


def test_revocation_api_status_metrics_verify_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv1, pub1, _, kid1 = _keys()
    priv2, pub2, _, kid2 = _keys()
    assert kid1 != kid2

    audit_path = tmp_path / "api-audit.jsonl"
    anchor_path = tmp_path / "api-anchor.json"
    priv2_file = tmp_path / "k2-private.pem"
    priv2_file.write_text(priv2, encoding="utf-8")

    seed = AuditLog(str(audit_path), anchor_path=str(anchor_path), signing_private_key_pem=priv1)
    assert seed.record(_entry(1)) is True
    old_bundle = seed.export_bundle(generated_by="k1")
    assert json.loads(anchor_path.read_text(encoding="utf-8"))["key_id"] == kid1

    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(anchor_path))
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY_PATH", str(priv2_file))
    monkeypatch.setenv(
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS",
        json.dumps([{"key_id": kid1, "public_key": pub1}], ensure_ascii=False),
    )
    monkeypatch.setenv("AUDIT_SIGNING_REVOKED_KEY_IDS", json.dumps([kid1]))
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "rev-admin", "tenant": "ops", "role": "admin", "rate_limit": 100},
                {"key": "rev-tenant", "tenant": "acme", "role": "tenant", "rate_limit": 100},
            ]
        ),
    )
    admin = {"X-API-Key": "rev-admin"}

    # 本用例验证运行期“旧锚点被吊销后由下一次写入重签新锚点”的恢复/降级行为，
    # 属于轮换过渡窗口；v0.11.0 默认启动预检会在发现旧锚点签名密钥已吊销时直接拒绝启动，
    # 此处显式关闭启动预检以单独覆盖运行期语义。
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "0")

    with TestClient(app) as client:
        health = client.get(HEALTH_URL).json()
        assert health["status"] == "ok"
        assert health["audit"]["healthy"] is True

        status = client.get(STATUS_URL, headers=admin).json()["data"]
        assert status["healthy"] is True
        assert status["signing_configured"] is True
        assert status["signing_key_id"] == kid2
        assert status["trusted_public_key_count"] == 1
        assert status["revoked_key_count"] == 1
        assert status["revoked_key_ids"] == [kid1]
        assert status["last_error"] is None

        metrics = client.get(METRICS_URL, headers=admin).text
        assert "ecommerce_compliance_audit_signing_configured 1" in metrics
        assert "ecommerce_compliance_audit_trusted_public_keys 1" in metrics
        assert "ecommerce_compliance_audit_revoked_keys 1" in metrics
        assert "ecommerce_compliance_audit_healthy 1" in metrics

        revoked_verify = client.get(VERIFY_URL, headers=admin).json()["data"]
        assert revoked_verify["valid"] is False
        assert revoked_verify["anchor"]["valid"] is False
        assert revoked_verify["anchor"]["key_id"] == kid1
        assert revoked_verify["anchor"]["reason"] == "anchor signing key revoked"

        check = client.post(
            CHECK_URL, json={"text": "正常描述"}, headers={**admin, "X-Request-ID": "rev-api-1"}
        )
        assert check.status_code == 200 and check.json()["code"] == 0
        rotated_verify = client.get(VERIFY_URL, headers=admin).json()["data"]
        assert rotated_verify["valid"] is True
        assert rotated_verify["anchor"]["valid"] is True
        assert rotated_verify["anchor"]["key_id"] == kid2

        export_resp = client.get(EXPORT_URL, headers=admin)
        assert export_resp.status_code == 200
        export_data = export_resp.json()["data"]
        assert export_data["manifest"]["key_id"] == kid2
        offline = verify_bundle(
            export_data, public_key=[pub1, pub2], revoked_key_ids=[kid1]
        )
        assert offline["valid"] is True, offline["errors"]
        offline_old = verify_bundle(
            old_bundle, public_key=[pub1, pub2], revoked_key_ids=[kid1]
        )
        assert offline_old["valid"] is False
        assert offline_old["manifest_signature"] == "revoked"
        assert priv2 not in client.get(STATUS_URL, headers=admin).text

    # 当前签名密钥被吊销：API 必须 unhealthy、失败关闭（503/1006）且不落盘
    bad_path = tmp_path / "revoked-current.jsonl"
    bad_anchor = tmp_path / "revoked-current-anchor.json"
    monkeypatch.delenv("AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS", raising=False)
    monkeypatch.setenv("AUDIT_LOG_PATH", str(bad_path))
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(bad_anchor))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_SIGNING_REVOKED_KEY_IDS", kid2)
    with TestClient(app) as client:
        health = client.get(HEALTH_URL).json()
        assert health["status"] == "degraded"
        assert health["audit"]["healthy"] is False
        assert health["audit"]["fail_closed"] is True

        status = client.get(STATUS_URL, headers=admin).json()["data"]
        assert status["healthy"] is False
        assert status["signing_configured"] is False
        assert status["signing_key_id"] is None
        assert status["revoked_key_count"] == 1
        assert status["revoked_key_ids"] == [kid2]
        assert "current signing key_id is revoked" in (status["last_error"] or "")
        assert status["write_failures"] == 0

        metrics = client.get(METRICS_URL, headers=admin).text
        assert "ecommerce_compliance_audit_signing_configured 0" in metrics
        assert "ecommerce_compliance_audit_revoked_keys 1" in metrics
        assert "ecommerce_compliance_audit_healthy 0" in metrics

        check = client.post(CHECK_URL, json={"text": "正常描述"}, headers=admin)
        assert check.status_code == 503
        assert check.json()["code"] == 1006
        after = client.get(STATUS_URL, headers=admin).json()["data"]
        assert after["write_failures"] == 1
        assert "audit signing key revoked" in (after["last_error"] or "")
        assert not bad_path.exists()

    # 吊销列表配置错误：同样 unhealthy + 失败关闭
    invalid_path = tmp_path / "bad-revoked-config.jsonl"
    invalid_anchor = tmp_path / "bad-revoked-config-anchor.json"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(invalid_path))
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(invalid_anchor))
    monkeypatch.setenv("AUDIT_SIGNING_REVOKED_KEY_IDS", "bad id")
    with TestClient(app) as client:
        health = client.get(HEALTH_URL).json()
        assert health["status"] == "degraded"
        assert health["audit"]["healthy"] is False
        status = client.get(STATUS_URL, headers=admin).json()["data"]
        assert status["healthy"] is False
        assert status["signing_configured"] is True
        assert status["revoked_key_ids"] == []
        assert "invalid audit revoked key ids" in (status["last_error"] or "")
        check = client.post(CHECK_URL, json={"text": "正常描述"}, headers=admin)
        assert check.status_code == 503
        assert check.json()["code"] == 1006
        assert client.get(STATUS_URL, headers=admin).json()["data"]["write_failures"] == 1
        assert not invalid_path.exists()