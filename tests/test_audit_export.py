"""v0.5.6 审计证据包导出（GET /api/v1/audit/export）与离线验签测试。"""

from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
EXPORT_URL = "/api/v1/audit/export"
SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"

_spec = importlib.util.spec_from_file_location("verify_audit_bundle", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle


@pytest.fixture(autouse=True)
def _clean_export_env(monkeypatch: pytest.MonkeyPatch) -> None:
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
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)


def _entry(index: int, **overrides: object) -> dict:
    entry = {
        "ts": utc_now(),
        "request_id": f"export-{index}",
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


def test_export_bundle_with_rotation_legacy_hmac_and_offline_verify(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    legacy = [
        json.dumps(_entry(100, request_id="legacy-1"), ensure_ascii=False),
        json.dumps(_entry(101, request_id="legacy-2"), ensure_ascii=False),
    ]
    path.write_text("\n".join(legacy) + "\n", encoding="utf-8")

    audit = AuditLog(
        str(path),
        hmac_key="export-secret",
        max_bytes=1,
        anchor_path=str(anchor_path),
    )
    for i in range(3):
        audit.record(_entry(i))

    bundle = audit.export_bundle(generated_by="ops")
    assert bundle["bundle_version"] == 1
    assert bundle["generated_by"] == "ops"
    manifest = bundle["manifest"]
    assert manifest["version"] == 1
    assert manifest["enabled"] is True
    assert manifest["algorithm"] == "hmac-sha256"
    assert manifest["first_seq"] == 1
    assert manifest["last_seq"] == 3
    assert manifest["checked_lines"] == 5
    assert manifest["chained_entries"] == 3
    assert manifest["legacy_entries"] == 2
    assert manifest["invalid_entries"] == 0
    assert manifest["segment_count"] == 4
    assert len(manifest["segments"]) == 4
    assert sum(seg["size"] for seg in manifest["segments"]) > 0
    assert all(len(seg["sha256"]) == 64 for seg in manifest["segments"])
    assert manifest["anchor"]["configured"] is True
    assert manifest["anchor"]["valid"] is True
    assert manifest["anchor"]["reason"] == "ok"
    assert len(manifest["signature"]) == 64
    assert [e["request_id"] for e in bundle["entries"]] == [
        "legacy-1",
        "legacy-2",
        "export-0",
        "export-1",
        "export-2",
    ]
    assert "seq" not in bundle["entries"][0]
    assert [e["seq"] for e in bundle["entries"][2:]] == [1, 2, 3]
    assert manifest["head_hash"] == audit.verify()["head_hash"]

    report = verify_bundle(bundle, hmac_key="export-secret")
    assert report["valid"] is True
    assert report["manifest_signature"] == "valid"
    assert report["checked_lines"] == 5
    assert report["chained_entries"] == 3
    assert report["legacy_entries"] == 2
    assert report["first_seq"] == 1
    assert report["last_seq"] == 3
    assert report["head_hash"] == manifest["head_hash"]
    assert report["errors"] == []

    # 只篡改条目：链哈希校验捕获，manifest 签名仍通过
    tampered_entry = copy.deepcopy(bundle)
    tampered_entry["entries"][3]["risk_level"] = "none"
    entry_report = verify_bundle(tampered_entry, hmac_key="export-secret")
    assert entry_report["valid"] is False
    assert entry_report["manifest_signature"] == "valid"
    assert any("entry_hash mismatch" in err for err in entry_report["errors"])

    # 篡改 manifest：HMAC 签名捕获
    tampered_manifest = copy.deepcopy(bundle)
    tampered_manifest["manifest"]["head_hash"] = "0" * 64
    manifest_report = verify_bundle(tampered_manifest, hmac_key="export-secret")
    assert manifest_report["valid"] is False
    assert manifest_report["manifest_signature"] == "invalid"
    assert any("manifest signature invalid" in err for err in manifest_report["errors"])

    # 错误密钥与缺失密钥
    wrong_key = verify_bundle(bundle, hmac_key="wrong-secret")
    assert wrong_key["valid"] is False
    assert wrong_key["manifest_signature"] == "invalid"
    missing_key = verify_bundle(bundle)
    assert missing_key["valid"] is False
    assert missing_key["manifest_signature"] == "missing_key"

    # CLI 可校验 API 响应包装形式，且篡改包返回非零退出码
    wrapper_path = tmp_path / "bundle-response.json"
    wrapper_path.write_text(
        json.dumps({"code": 0, "msg": "success", "data": bundle}, ensure_ascii=False),
        encoding="utf-8",
    )
    ok = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--bundle", str(wrapper_path), "--hmac-key", "export-secret"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert ok.returncode == 0, ok.stderr
    assert json.loads(ok.stdout)["valid"] is True
    bad_path = tmp_path / "tampered-response.json"
    bad_path.write_text(
        json.dumps({"code": 0, "msg": "success", "data": tampered_manifest}, ensure_ascii=False),
        encoding="utf-8",
    )
    bad = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--bundle", str(bad_path), "--hmac-key", "export-secret"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    assert bad.returncode == 1
    assert json.loads(bad.stdout)["valid"] is False


def test_export_bundle_sha256_unsigned_and_disabled(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path), max_bytes=1)
    audit.record(_entry(1))
    audit.record(_entry(2))

    bundle = audit.export_bundle(generated_by="anonymous")
    manifest = bundle["manifest"]
    assert manifest["algorithm"] == "sha256"
    assert manifest["signature"] is None
    report = verify_bundle(bundle)
    assert report["valid"] is True
    assert report["manifest_signature"] == "unsigned"
    assert report["chained_entries"] == 2
    assert report["last_seq"] == 2
    # 未签名包被改头后仍会被链头一致性检查捕获
    tampered = copy.deepcopy(bundle)
    tampered["manifest"]["head_hash"] = "f" * 64
    tampered_report = verify_bundle(tampered)
    assert tampered_report["valid"] is False
    assert any("manifest head_hash mismatch" in err for err in tampered_report["errors"])

    disabled = AuditLog("")
    empty_bundle = disabled.export_bundle()
    assert empty_bundle["manifest"]["enabled"] is False
    assert empty_bundle["manifest"]["checked_lines"] == 0
    assert empty_bundle["manifest"]["head_hash"] is None
    assert empty_bundle["entries"] == []
    assert verify_bundle(empty_bundle)["valid"] is True


def test_audit_export_api_permissions_and_bundle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "api-export-secret")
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
        assert (
            client.post(
                CHECK_URL,
                json={"text": "全网最低价"},
                headers={**acme, "X-Request-ID": "export-acme-1"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                CHECK_URL,
                json={"text": "最后一天"},
                headers={**admin, "X-Request-ID": "export-ops-1"},
            ).status_code
            == 200
        )

        forbidden = client.get(EXPORT_URL, headers=acme)
        assert forbidden.status_code == 403
        assert forbidden.json()["code"] == 1005

        body = client.get(EXPORT_URL, headers=admin).json()
        assert body["code"] == 0
        data = body["data"]
        assert data["generated_by"] == "ops"
        assert data["manifest"]["algorithm"] == "hmac-sha256"
        assert data["manifest"]["checked_lines"] == 2
        assert data["manifest"]["chained_entries"] == 2
        assert len(data["manifest"]["signature"]) == 64
        assert [entry["request_id"] for entry in data["entries"]] == [
            "export-acme-1",
            "export-ops-1",
        ]
        assert all("text" not in entry and "text_sha256" in entry for entry in data["entries"])

        report = verify_bundle(data, hmac_key="api-export-secret")
        assert report["valid"] is True
        assert report["manifest_signature"] == "valid"


def test_audit_export_unauthenticated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "100")
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "普通商品描述"}).status_code == 200
        body = client.get(EXPORT_URL).json()
        assert body["code"] == 0
        data = body["data"]
        assert data["generated_by"] == "anonymous"
        assert data["manifest"]["algorithm"] == "sha256"
        assert data["manifest"]["signature"] is None
        assert data["manifest"]["checked_lines"] == 1
        report = verify_bundle(data)
        assert report["valid"] is True
        assert report["manifest_signature"] == "unsigned"