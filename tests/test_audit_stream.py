"""v0.5.17 流式审计导出（GET /api/v1/audit/export/stream）与流式离线校验测试。"""

from __future__ import annotations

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
STREAM_URL = "/api/v1/audit/export/stream"
CHECKPOINT_URL = "/api/v1/audit/checkpoint"
SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
_spec = importlib.util.spec_from_file_location("verify_audit_bundle_v517", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle
verify_bundle_stream = verify_script.verify_bundle_stream


@pytest.fixture(autouse=True)
def _clean_stream_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "AUDIT_LOG_PATH",
        "AUDIT_HMAC_KEY",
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
        "AUDIT_MAX_BYTES",
        "AUDIT_ANCHOR_PATH",
        "AUDIT_ANCHOR_HISTORY_PATH",
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"stream-{index}",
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


def _write_lines(path: Path, records: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n" for record in records),
        encoding="utf-8",
    )


def test_stream_export_hmac_permissions_offline_verify_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "stream-secret")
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
        for index in range(1, 4):
            resp = client.post(
                CHECK_URL,
                json={"text": "最后一天"},
                headers={**acme, "X-Request-ID": f"stream-check-{index}"},
            )
            assert resp.status_code == 200

        forbidden = client.get(STREAM_URL, headers=acme)
        assert forbidden.status_code == 403
        assert forbidden.json()["code"] == 1005

        stream_resp = client.get(STREAM_URL, headers=admin)
        assert stream_resp.status_code == 200
        assert stream_resp.headers["content-type"].startswith("application/x-ndjson")
        assert stream_resp.headers["cache-control"] == "no-store"
        assert stream_resp.headers["x-audit-stream-version"] == "1"
        assert "attachment" in stream_resp.headers["content-disposition"]
        assert "stream-secret" not in stream_resp.text

        records = [json.loads(line) for line in stream_resp.text.splitlines() if line.strip()]
        assert [record["type"] for record in records] == [
            "header",
            "entry",
            "entry",
            "entry",
            "manifest",
            "anchor_evidence",
            "end",
        ]
        header = records[0]
        assert header["stream_version"] == 1
        assert header["generated_by"] == "ops"
        assert header["algorithm"] == "hmac-sha256"
        assert header["generated_at"] == records[4]["manifest"]["generated_at"]
        entries = records[1:4]
        assert [item["entry"]["seq"] for item in entries] == [1, 2, 3]
        manifest = records[4]["manifest"]
        assert manifest["checked_lines"] == 3 and manifest["last_seq"] == 3
        assert manifest["algorithm"] == "hmac-sha256"
        assert manifest.get("signature_algorithm", "hmac-sha256") == "hmac-sha256"
        assert records[6] == {"type": "end", "complete": True, "entry_count": 3}

        stream_path = tmp_path / "audit-stream.ndjson"
        stream_path.write_text(stream_resp.text, encoding="utf-8")
        cp_response = client.get(CHECKPOINT_URL, headers=admin)
        assert cp_response.status_code == 200
        checkpoint_wrapper = cp_response.json()
        checkpoint = checkpoint_wrapper["data"]
        cp_file = tmp_path / "checkpoint.json"
        cp_file.write_text(json.dumps(checkpoint_wrapper, ensure_ascii=False), encoding="utf-8")

        stream_report = verify_bundle_stream(
            stream_path,
            hmac_key="stream-secret",
            checkpoint=checkpoint_wrapper,
            require_signed_checkpoint=True,
        )
        assert stream_report["valid"] is True
        assert stream_report["errors"] == []
        assert stream_report["stream_version"] == 1
        assert stream_report["stream_complete"] is True
        assert stream_report["entry_count"] == 3
        assert stream_report["checked_lines"] == 3
        assert stream_report["chained_entries"] == 3
        assert stream_report["last_seq"] == 3
        assert stream_report["head_hash"] == checkpoint["head_hash"]
        assert stream_report["manifest_signature"] == "valid"
        assert stream_report["signature_algorithm"] == "hmac-sha256"
        assert stream_report["checkpoint_check"]["valid"] is True
        assert stream_report["checkpoint_check"]["signature_valid"] is True
        assert stream_report["checkpoint_check"]["matched_head_hash"] == checkpoint["head_hash"]

        bundle = client.get(EXPORT_URL, headers=admin).json()["data"]
        bundle_report = verify_bundle(
            bundle,
            hmac_key="stream-secret",
            checkpoint=checkpoint_wrapper,
            require_signed_checkpoint=True,
        )
        assert bundle_report["valid"] is True
        for field in (
            "checked_lines",
            "chained_entries",
            "legacy_entries",
            "first_seq",
            "last_seq",
            "head_hash",
            "manifest_signature",
            "signature_algorithm",
        ):
            assert stream_report[field] == bundle_report[field]
        assert stream_report["anchor_check"] == bundle_report["anchor_check"]

    rc = verify_script.main(
        [
            "--bundle-stream",
            str(stream_path),
            "--checkpoint",
            str(cp_file),
            "--require-signed-checkpoint",
            "--hmac-key",
            "stream-secret",
        ]
    )
    assert rc == 0
    with pytest.raises(SystemExit) as excinfo:
        verify_script.main(["--bundle", str(stream_path), "--bundle-stream", str(stream_path)])
    assert excinfo.value.code == 2


def test_stream_export_ed25519_and_tamper_truncate_reorder_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    private_path = tmp_path / "signing.pem"
    private_path.write_text(private_pem, encoding="utf-8")

    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AUDIT_SIGNING_PRIVATE_KEY_PATH", str(private_path))
    monkeypatch.setenv("AUDIT_SIGNING_KEY_ID", "stream-key-1")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "key-ops", "tenant": "ops", "role": "admin", "rate_limit": 100}]),
    )
    admin = {"X-API-Key": "key-ops"}

    with TestClient(app) as client:
        for index in range(1, 3):
            resp = client.post(
                CHECK_URL,
                json={"text": "原价999现价99"},
                headers={**admin, "X-Request-ID": f"stream-ed-{index}"},
            )
            assert resp.status_code == 200
        stream_resp = client.get(STREAM_URL, headers=admin)
        assert stream_resp.status_code == 200
        assert "PRIVATE KEY" not in stream_resp.text
        checkpoint = client.get(CHECKPOINT_URL, headers=admin).json()["data"]
        bundle = client.get(EXPORT_URL, headers=admin).json()["data"]

    valid_path = tmp_path / "valid.ndjson"
    valid_path.write_text(stream_resp.text, encoding="utf-8")
    report = verify_bundle_stream(
        valid_path,
        public_key=public_pem,
        checkpoint=checkpoint,
        require_signed_checkpoint=True,
    )
    assert report["valid"] is True
    assert report["manifest_signature"] == "valid"
    assert report["signature_algorithm"] == "ed25519"
    assert report["trusted_key_count"] == 1
    assert report["entry_count"] == 2
    assert report["checkpoint_check"]["signature_valid"] is True
    bundle_report = verify_bundle(
        bundle,
        public_key=public_pem,
        checkpoint=checkpoint,
        require_signed_checkpoint=True,
    )
    assert bundle_report["valid"] is True
    assert report["head_hash"] == bundle_report["head_hash"]
    assert report["anchor_check"] == bundle_report["anchor_check"]

    records = [json.loads(line) for line in stream_resp.text.splitlines() if line.strip()]

    # 截断：缺 end 标记
    truncated_path = tmp_path / "truncated.ndjson"
    _write_lines(truncated_path, records[:-1])
    truncated = verify_bundle_stream(truncated_path, public_key=public_pem)
    assert truncated["valid"] is False
    assert truncated["stream_complete"] is False
    assert "stream end marker missing" in truncated["errors"]

    # 篡改 entry 字段：链哈希与 manifest 计数/链头同时暴露
    tampered_records = json.loads(json.dumps(records))
    tampered_records[1]["entry"]["risk_level"] = "none"
    tampered_path = tmp_path / "tampered.ndjson"
    _write_lines(tampered_path, tampered_records)
    tampered = verify_bundle_stream(tampered_path, public_key=public_pem)
    assert tampered["valid"] is False
    assert any("entry 1: entry_hash mismatch" in err for err in tampered["errors"])
    assert tampered["manifest_signature"] == "valid"

    # reorder：manifest 之后追加 entry 被拒绝
    reordered = [records[0], records[1], records[3], records[2], records[4], records[5]]
    reordered_path = tmp_path / "reordered.ndjson"
    _write_lines(reordered_path, reordered)
    reorder_report = verify_bundle_stream(reordered_path, public_key=public_pem)
    assert reorder_report["valid"] is False
    assert any("stream entry after manifest" in err for err in reorder_report["errors"])

    # end 后尾随数据被拒绝
    trailing_path = tmp_path / "trailing.ndjson"
    _write_lines(trailing_path, records + [records[-3]])
    trailing = verify_bundle_stream(trailing_path, public_key=public_pem)
    assert trailing["valid"] is False
    assert any("trailing data after end" in err for err in trailing["errors"])


def test_stream_export_rotated_segments_and_checkpoint(tmp_path: Path) -> None:
    audit = AuditLog(str(tmp_path / "rotated.jsonl"), hmac_key="rotate-secret", max_bytes=700)
    for index in range(1, 11):
        assert audit.record(_entry(index)) is True
    cp = audit.export_checkpoint("tester")
    assert cp["segment_count"] >= 2
    assert cp["last_seq"] == 10

    stream_path = tmp_path / "rotated.ndjson"
    summary = audit.spool_export_stream(stream_path, generated_by="tester")
    assert summary["stream_version"] == 1
    assert summary["entry_count"] == 10
    assert summary["generated_by"] == "tester"
    assert summary["manifest"]["segment_count"] == cp["segment_count"]
    assert summary["manifest"]["head_hash"] == cp["head_hash"]
    assert summary["size_bytes"] == stream_path.stat().st_size

    report = verify_bundle_stream(
        stream_path,
        hmac_key="rotate-secret",
        checkpoint=cp,
        require_signed_checkpoint=True,
    )
    assert report["valid"] is True
    assert report["stream_complete"] is True
    assert report["entry_count"] == 10
    assert report["checked_lines"] == 10
    assert report["chained_entries"] == 10
    assert report["first_seq"] == 1
    assert report["last_seq"] == 10
    assert report["head_hash"] == cp["head_hash"]
    assert report["checkpoint_check"]["valid"] is True
    assert report["checkpoint_check"]["matched_head_hash"] == cp["head_hash"]

    bundle = audit.export_bundle("tester")
    bundle_report = verify_bundle(
        bundle, hmac_key="rotate-secret", checkpoint=cp, require_signed_checkpoint=True
    )
    assert bundle_report["valid"] is True
    for field in (
        "checked_lines",
        "chained_entries",
        "legacy_entries",
        "first_seq",
        "last_seq",
        "head_hash",
        "manifest_signature",
        "signature_algorithm",
    ):
        assert report[field] == bundle_report[field]
    assert report["anchor_check"] == bundle_report["anchor_check"]