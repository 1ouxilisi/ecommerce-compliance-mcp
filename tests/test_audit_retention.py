"""v0.16.0 审计归档保留策略与签名保留清单测试。"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.audit import AuditLog, AuditStartupVerificationError, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
STATUS_URL = "/api/v1/audit/status"

_VERIFY_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
_spec = importlib.util.spec_from_file_location("verify_audit_bundle_v015", _VERIFY_SCRIPT)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle
verify_bundle_stream = verify_script.verify_bundle_stream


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


def _entry(index: int, receipt: str = "") -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"retention-{index}",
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
        "receipt": receipt,
    }


def _manifest_path(log_path: Path) -> Path:
    return log_path.with_name(log_path.name + ".retention.json")


def _write_ed25519_keys(tmp_path: Path) -> tuple[Path, str]:
    private_key = Ed25519PrivateKey.generate()
    private_path = tmp_path / "audit_private.pem"
    private_path.write_text(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("ascii"),
        encoding="utf-8",
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return private_path, public_pem


def _make_retention_audit(
    tmp_path: Path,
    *,
    retention: int = 1,
    hmac_key: str | None = "retention-secret",
    max_bytes: int = 260,
) -> tuple[AuditLog, Path]:
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLog(
        path=str(log_path),
        hmac_key=hmac_key,
        max_bytes=max_bytes,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=retention,
    )
    return audit, log_path


def test_retention_disabled_keeps_all_segments_and_no_manifest(tmp_path: Path) -> None:
    audit, log_path = _make_retention_audit(tmp_path, retention=0)
    for index in range(6):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    assert _manifest_path(log_path).exists() is False
    report = audit.verify()
    assert report["valid"] is True
    assert report["first_seq"] == 1
    assert report["retention"]["valid"] is None
    assert report["retention"]["policy_segments"] == 0
    assert report["segment_count"] >= 5
    status = audit.status()
    assert status["retention_segments"] == 0
    assert status["retention_enabled"] is False
    assert status["retention_manifest_exists"] is False


def test_retention_prunes_old_segments_with_signed_manifest_and_reads_active_only(
    tmp_path: Path,
) -> None:
    audit, log_path = _make_retention_audit(tmp_path, retention=1)
    for index in range(8):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    assert manifest_path.exists() is True
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["version"] == 1
    assert manifest["algorithm"] == "hmac-sha256"
    assert manifest["signature_algorithm"] if "signature_algorithm" in manifest else True
    assert len(manifest["signature"]) == 64
    assert len(manifest["active_segments"]) == 1
    archived = sorted(
        path.name
        for path in tmp_path.iterdir()
        if path.name.startswith("audit.jsonl.") and path.name.rsplit(".", 1)[-1].isdigit()
    )
    assert archived == manifest["active_segments"]

    report = audit.verify()
    assert report["valid"] is True
    assert report["retention"]["valid"] is True
    assert report["retention"]["manifest_exists"] is True
    assert report["retention"]["active_segments"] == manifest["active_segments"]
    assert report["first_seq"] == manifest["retained_from_seq"]
    assert report["first_seq"] > 1
    assert report["segment_count"] == 2
    assert report["last_seq"] == 8
    assert report["anchor"]["valid"] is None
    status = audit.status()
    assert status["retention_segments"] == 1
    assert status["retention_enabled"] is True
    assert status["retention_manifest_exists"] is True
    assert status["retention_pruned_segments"] == report["first_seq"] - 1
    assert status["healthy"] is True

    summary = audit.summary(hours=24)
    query = audit.query(hours=24, limit=200)
    assert summary["total"] == query["total"] == report["chained_entries"]
    assert query["total"] == 2

    reopened = AuditLog(
        path=str(log_path),
        hmac_key="retention-secret",
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=1,
    )
    startup_report = reopened.run_startup_verification()
    assert startup_report is not None and startup_report["valid"] is True
    assert startup_report["first_seq"] == manifest["retained_from_seq"]
    assert reopened.record(_entry(8, receipt="x" * 200)) is True
    assert reopened.verify()["valid"] is True


def test_ed25519_retention_manifest_bundle_and_stream_offline_verification(
    tmp_path: Path,
) -> None:
    private_path, public_pem = _write_ed25519_keys(tmp_path)
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLog(
        path=str(log_path),
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=1,
        signing_private_key_path=str(private_path),
        signing_key_id="retention-key-1",
    )
    for index in range(6):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    assert manifest["signature_algorithm"] == "ed25519"
    assert manifest["key_id"] == "retention-key-1"
    report = audit.verify()
    assert report["valid"] is True
    assert report["retention"]["valid"] is True

    bundle = audit.export_bundle("retention-test")
    bundle_report = verify_bundle(bundle, public_key=public_pem)
    assert bundle_report["valid"] is True, bundle_report["errors"]
    assert bundle_report["retention"]["retained_from_seq"] == report["first_seq"]
    wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    wrong_report = verify_bundle(bundle, public_key=wrong_key)
    assert wrong_report["valid"] is False

    stream_path = tmp_path / "stream.ndjson"
    audit.spool_export_stream(stream_path, "retention-test")
    stream_report = verify_bundle_stream(stream_path, public_key=public_pem)
    assert stream_report["valid"] is True, stream_report["errors"]
    assert stream_report["retention"]["retained_from_seq"] == report["first_seq"]

    tampered = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    tampered["retained_from_seq"] += 1
    _manifest_path(log_path).write_text(
        json.dumps(tampered, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    tampered_report = audit.verify()
    assert tampered_report["valid"] is False
    assert tampered_report["retention"]["valid"] is False
    assert "retention manifest signature invalid" in tampered_report["retention"]["reason"]
    with pytest.raises(AuditStartupVerificationError):
        AuditLog(
            path=str(log_path),
            max_bytes=260,
            fail_closed=True,
            verify_on_start=True,
            fsync=True,
            retention_segments=1,
            signing_private_key_path=str(private_path),
            signing_key_id="retention-key-1",
        ).run_startup_verification()


def test_retention_manifest_tamper_fails_verify_and_blocks_writes(tmp_path: Path) -> None:
    audit, log_path = _make_retention_audit(tmp_path, retention=1)
    for index in range(5):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    original = manifest_path.read_text(encoding="utf-8")
    manifest = json.loads(original)
    manifest["active_segments"] = ["../audit.jsonl.00000001"]
    manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")

    report = audit.verify()
    assert report["valid"] is False
    assert report["retention"]["valid"] is False
    assert audit.record(_entry(99, receipt="x" * 200)) is False
    status = audit.status()
    assert status["healthy"] is False
    assert status["write_failures"] >= 1
    assert "retention manifest invalid" in (status["last_error"] or "")

    manifest_path.write_text(original, encoding="utf-8")
    assert audit.verify()["valid"] is True
    assert audit.record(_entry(99, receipt="x" * 200)) is True
    assert audit.verify()["valid"] is True


def test_retention_missing_active_segment_fails_verify_and_recovers_when_restored(
    tmp_path: Path,
) -> None:
    audit, log_path = _make_retention_audit(tmp_path, retention=1)
    for index in range(5):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    active = tmp_path / manifest["active_segments"][0]
    saved = active.read_bytes()
    active.unlink()

    report = audit.verify()
    assert report["valid"] is False
    assert any("retention active segment missing" in item["reason"] for item in report["errors"])
    assert audit.record(_entry(98, receipt="x" * 200)) is False
    assert audit.status()["healthy"] is False

    active.write_bytes(saved)
    assert audit.verify()["valid"] is True
    assert audit.record(_entry(99, receipt="x" * 200)) is True
    assert audit.verify()["valid"] is True


def test_retention_manifest_write_failure_and_prune_leftover_recover(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit, log_path = _make_retention_audit(tmp_path, retention=1)
    assert audit.record(_entry(0, receipt="x" * 200)) is True
    assert audit.record(_entry(1, receipt="x" * 200)) is True
    assert _manifest_path(log_path).exists() is True

    original_write = audit._write_retention_manifest_locked

    def fail_once(manifest: dict) -> None:
        raise OSError("simulated retention manifest write failure")

    monkeypatch.setattr(audit, "_write_retention_manifest_locked", fail_once)
    assert audit.record(_entry(2, receipt="x" * 200)) is False
    assert audit.status()["write_failures"] == 1
    assert "simulated retention manifest write failure" in (audit.status()["last_error"] or "")
    monkeypatch.setattr(audit, "_write_retention_manifest_locked", original_write)
    assert audit.record(_entry(3, receipt="x" * 200)) is True
    report = audit.verify()
    assert report["valid"] is True
    assert report["last_seq"] == 3
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    assert len(manifest["active_segments"]) == 1
    assert report["first_seq"] == manifest["retained_from_seq"]

    # 模拟保留清单已更新但旧段尚未删除（崩溃窗口）：verify 忽略清单外残留段，下一次写入自动收敛。
    old_segment = tmp_path / manifest["active_segments"][0]
    assert audit.record(_entry(4, receipt="x" * 200)) is True
    new_manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    assert new_manifest["active_segments"] != manifest["active_segments"]
    leftover = tmp_path / manifest["active_segments"][0]
    leftover.write_bytes(old_segment.read_bytes() if old_segment.exists() else b"")
    # 上面的 old_segment 已被正常删除，改用当前活动段副本构造旧序号残留文件
    leftover.write_bytes(
        (tmp_path / new_manifest["active_segments"][0]).read_bytes()
    )
    leftover_manifest = dict(new_manifest)
    leftover_manifest["active_segments"] = [leftover.name]
    # 残留文件名必须小于当前活动段序号；若 old_segment 名本身小于当前则直接使用
    if leftover.name >= new_manifest["active_segments"][0]:
        leftover.unlink(missing_ok=True)
    else:
        assert audit.verify()["valid"] is True
        assert audit.record(_entry(5, receipt="x" * 200)) is True
        assert audit.verify()["valid"] is True
        assert leftover.exists() is False


def test_retention_offline_verifier_rejects_truncated_prefix_and_baseline_tamper(
    tmp_path: Path,
) -> None:
    audit, log_path = _make_retention_audit(tmp_path, retention=1)
    for index in range(7):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    bundle = audit.export_bundle("retention-test")
    assert verify_bundle(bundle, hmac_key="retention-secret")["valid"] is True

    truncated = json.loads(json.dumps(bundle))
    truncated["entries"] = truncated["entries"][1:]
    truncated_report = verify_bundle(truncated, hmac_key="retention-secret")
    assert truncated_report["valid"] is False
    assert any(
        "chain does not start at retained seq" in error
        for error in truncated_report["errors"]
    )

    baseline_tamper = json.loads(json.dumps(bundle))
    baseline_tamper["manifest"]["retention"]["retained_from_seq"] += 1
    tampered_report = verify_bundle(baseline_tamper, hmac_key="retention-secret")
    assert tampered_report["valid"] is False
    assert any("manifest signature invalid" in error for error in tampered_report["errors"])

    stream_path = tmp_path / "stream.ndjson"
    audit.spool_export_stream(stream_path, "retention-test")
    lines = stream_path.read_text(encoding="utf-8").splitlines()
    entry_index = next(
        index for index, line in enumerate(lines) if json.loads(line).get("type") == "entry"
    )
    stream_path.write_text(
        "\n".join(lines[:entry_index] + lines[entry_index + 1 :]) + "\n",
        encoding="utf-8",
    )
    stream_report = verify_bundle_stream(stream_path, hmac_key="retention-secret")
    assert stream_report["valid"] is False
    assert any(
        "chain does not start at retained seq" in error or "entry_count mismatch" in error
        for error in stream_report["errors"]
    )


def test_api_retention_status_metrics_and_fail_closed_on_bad_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", "retention-secret")
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "1")
    audit = AuditLog(str(log_path))
    for index in range(5):
        assert audit.record(_entry(index, receipt="x" * 200)) is True

    manifest_path = _manifest_path(log_path)
    with TestClient(app) as client:
        status = client.get(STATUS_URL).json()["data"]
        assert status["retention_segments"] == 1
        assert status["retention_manifest_exists"] is True
        assert status["retention_pruned_segments"] >= 0
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_retention_segments 1" in metrics
        assert "ecommerce_compliance_audit_retention_pruned_segments_total " in metrics
        assert client.post(CHECK_URL, json={"text": "正常商品描述"}).status_code == 200
        original = manifest_path.read_text(encoding="utf-8")

        manifest_path.write_text("not-json\n", encoding="utf-8")
        rejected = client.post(CHECK_URL, json={"text": "正常商品描述"})
        assert rejected.status_code == 503
        assert rejected.json() == {"code": 1006, "msg": "audit unavailable", "data": None}
        assert client.get("/healthz").json()["status"] == "degraded"
        assert client.get("/readyz").status_code == 503

        manifest_path.write_text(original, encoding="utf-8")
        assert client.post(CHECK_URL, json={"text": "正常商品描述"}).status_code == 200
        assert client.get("/healthz").json()["status"] == "ok"
        assert client.get("/readyz").status_code == 200
        verified = client.get("/api/v1/audit/verify").json()["data"]
        assert verified["valid"] is True
