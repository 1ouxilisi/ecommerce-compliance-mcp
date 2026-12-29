"""v0.16.0 审计归档保留字节预算与清单字节绑定测试。"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.audit import AuditLog, _compute_anchor_signature, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
STATUS_URL = "/api/v1/audit/status"

_VERIFY_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
_spec = importlib.util.spec_from_file_location("verify_audit_bundle_v016", _VERIFY_SCRIPT)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle
verify_bundle_stream = verify_script.verify_bundle_stream

HMAC_KEY = "retention-bytes-secret"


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


def _archive_paths(directory: Path) -> list[Path]:
    prefix = "audit.jsonl."
    items: list[tuple[int, Path]] = []
    for path in directory.iterdir():
        if not path.is_file() or not path.name.startswith(prefix):
            continue
        suffix = path.name[len(prefix) :]
        if suffix.isdigit() and len(suffix) == 8:
            items.append((int(suffix), path))
    return [path for _, path in sorted(items)]


def _make_byte_audit(
    directory: Path,
    *,
    retention_segments: int = 0,
    retention_max_bytes: int = 0,
    max_bytes: int = 260,
    hmac_key: str = HMAC_KEY,
) -> tuple[AuditLog, Path]:
    log_path = directory / "audit.jsonl"
    audit = AuditLog(
        path=str(log_path),
        hmac_key=hmac_key,
        max_bytes=max_bytes,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=retention_segments,
        retention_max_bytes=retention_max_bytes,
    )
    return audit, log_path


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


def test_byte_budget_prunes_to_newest_suffix_with_manifest_binding(tmp_path: Path) -> None:
    seed, log_path = _make_byte_audit(tmp_path)
    for index in range(6):
        assert seed.record(_entry(index, receipt="x" * 200)) is True
    archives = _archive_paths(tmp_path)
    assert len(archives) == 5
    sizes = [path.stat().st_size for path in archives]
    assert len(set(sizes)) == 1
    segment_size = sizes[0]
    budget = segment_size * 2 + 16

    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=0,
        retention_max_bytes=budget,
    )
    assert audit.record(_entry(6, receipt="x" * 200)) is True
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    active_after = _archive_paths(tmp_path)
    actual_bytes = sum(path.stat().st_size for path in active_after)
    assert len(active_after) == 2
    assert manifest["retained_bytes"] == actual_bytes == segment_size * 2
    assert manifest["policy_max_bytes"] == budget
    assert manifest["active_segments"] == [path.name for path in active_after]
    assert actual_bytes <= budget

    report = audit.verify()
    assert report["valid"] is True
    retention = report["retention"]
    assert retention["valid"] is True
    assert retention["policy_segments"] == 0
    assert retention["policy_max_bytes"] == budget
    assert retention["manifest_policy_max_bytes"] == budget
    assert retention["retained_bytes"] == actual_bytes
    assert retention["active_segments"] == manifest["active_segments"]
    assert report["first_seq"] == manifest["retained_from_seq"] == 5
    assert report["last_seq"] == 7
    assert report["segment_count"] == 3

    status = audit.status()
    assert status["retention_max_bytes"] == budget
    assert status["retention_enabled"] is True
    assert status["retention_retained_bytes"] == actual_bytes
    assert status["retention_over_budget"] is False
    assert status["retention_pruned_segments"] == 4
    assert status["retention_pruned_bytes"] == segment_size * 4
    assert status["healthy"] is True
    assert audit.summary(hours=24)["total"] == report["chained_entries"] == 3
    assert audit.query(hours=24, limit=200)["total"] == 3


def test_byte_budget_combines_with_segment_count_and_keeps_newest_within_both(
    tmp_path: Path,
) -> None:
    byte_dir = tmp_path / "byte-stricter"
    byte_dir.mkdir()
    seed, log_path = _make_byte_audit(byte_dir)
    for index in range(5):
        assert seed.record(_entry(index, receipt="x" * 200)) is True
    seed_sizes = [path.stat().st_size for path in _archive_paths(byte_dir)]
    assert len(set(seed_sizes)) == 1
    segment_size = seed_sizes[0]

    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=3,
        retention_max_bytes=segment_size * 2,
    )
    assert audit.record(_entry(5, receipt="x" * 200)) is True
    active = _archive_paths(byte_dir)
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    assert len(active) == 2
    assert manifest["active_segments"] == [path.name for path in active]
    assert manifest["retained_bytes"] == segment_size * 2
    assert manifest["policy_max_bytes"] == segment_size * 2
    report = audit.verify()
    assert report["valid"] is True
    assert report["retention"]["policy_segments"] == 3
    assert len(report["retention"]["active_segments"]) == 2
    assert report["retention"]["retained_bytes"] == segment_size * 2

    count_dir = tmp_path / "count-stricter"
    count_dir.mkdir()
    seed2, log_path2 = _make_byte_audit(count_dir)
    for index in range(5):
        assert seed2.record(_entry(index, receipt="x" * 200)) is True
    count_sizes = [path.stat().st_size for path in _archive_paths(count_dir)]
    assert len(set(count_sizes)) == 1
    count_segment_size = count_sizes[0]
    audit2 = AuditLog(
        path=str(log_path2),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=1,
        retention_max_bytes=count_segment_size * 10,
    )
    assert audit2.record(_entry(5, receipt="x" * 200)) is True
    active2 = _archive_paths(count_dir)
    manifest2 = json.loads(_manifest_path(log_path2).read_text(encoding="utf-8"))
    assert len(active2) == 1
    assert manifest2["active_segments"] == [active2[0].name]
    assert manifest2["retained_bytes"] == count_segment_size
    report2 = audit2.verify()
    assert report2["valid"] is True
    assert report2["retention"]["policy_segments"] == 1
    assert report2["retention"]["policy_max_bytes"] == count_segment_size * 10


def test_byte_budget_keeps_newest_oversized_segment_and_reports_over_budget(
    tmp_path: Path,
) -> None:
    audit, log_path = _make_byte_audit(tmp_path, retention_max_bytes=260)
    for index in range(4):
        assert audit.record(_entry(index, receipt="x" * 400)) is True
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    active = _archive_paths(tmp_path)
    assert len(active) == 1
    assert manifest["active_segments"] == [active[0].name]
    segment_size = active[0].stat().st_size
    assert segment_size > 260
    assert manifest["retained_bytes"] == segment_size
    assert manifest["policy_max_bytes"] == 260

    report = audit.verify()
    assert report["valid"] is True
    assert report["first_seq"] == manifest["retained_from_seq"] == 3
    assert report["last_seq"] == 4
    assert report["retention"]["retained_bytes"] == segment_size
    status = audit.status()
    assert status["retention_retained_bytes"] == segment_size
    assert status["retention_over_budget"] is True
    assert status["retention_pruned_segments"] == 2
    assert status["retention_pruned_bytes"] == segment_size * 2

    assert audit.record(_entry(4, receipt="x" * 400)) is True
    report_after = audit.verify()
    assert report_after["valid"] is True
    assert report_after["first_seq"] == 4
    assert report_after["last_seq"] == 5
    assert audit.status()["retention_over_budget"] is True


def test_byte_budget_config_validation_fails_closed(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        retention_segments=0,
        retention_max_bytes=200,
        fail_closed=True,
        fsync=True,
    )
    assert "must be at least AUDIT_MAX_BYTES" in (audit.retention_error or "")
    assert audit.record(_entry(0, receipt="x" * 200)) is False
    status = audit.status()
    assert status["retention_max_bytes"] == 200
    assert status["retention_enabled"] is True
    assert status["retention_error"] is not None
    assert status["healthy"] is False

    audit2 = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=0,
        retention_segments=0,
        retention_max_bytes=100,
        fail_closed=True,
        fsync=True,
    )
    assert "requires AUDIT_MAX_BYTES" in (audit2.retention_error or "")
    assert audit2.record(_entry(0, receipt="x" * 200)) is False


def test_manifest_retained_bytes_size_mismatch_fails_verify_and_writes_recover(
    tmp_path: Path,
) -> None:
    audit, log_path = _make_byte_audit(tmp_path, retention_segments=1)
    for index in range(5):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    original_manifest = manifest_path.read_text(encoding="utf-8")
    manifest = json.loads(original_manifest)
    active_path = tmp_path / manifest["active_segments"][0]
    original_segment = active_path.read_bytes()

    active_path.write_bytes(original_segment + b"x")
    report = audit.verify()
    assert report["valid"] is False
    assert report["retention"]["valid"] is False
    assert report["retention"]["reason"] == "retention active segments size mismatch"
    assert any(
        "retention active segments size mismatch" in item["reason"]
        for item in report["errors"]
    )
    assert audit.record(_entry(99, receipt="x" * 200)) is False
    assert audit.status()["healthy"] is False

    active_path.write_bytes(original_segment)
    assert audit.verify()["valid"] is True

    # 即便用共享 HMAC 重新签名，错误的 retained_bytes 仍会被活动段实际字节数核对拦截。
    wrong = json.loads(original_manifest)
    wrong["retained_bytes"] = int(wrong["retained_bytes"]) + 1
    wrong.pop("signature", None)
    wrong["signature"] = _compute_anchor_signature(wrong, HMAC_KEY)
    manifest_path.write_text(json.dumps(wrong) + "\n", encoding="utf-8")
    wrong_report = audit.verify()
    assert wrong_report["valid"] is False
    assert wrong_report["retention"]["reason"] == "retention active segments size mismatch"
    assert audit.record(_entry(99, receipt="x" * 200)) is False

    manifest_path.write_text(original_manifest, encoding="utf-8")
    assert audit.verify()["valid"] is True
    assert audit.record(_entry(100, receipt="x" * 200)) is True
    assert audit.verify()["valid"] is True


def test_legacy_manifest_without_budget_fields_stays_valid_and_upgrades_on_rotation(
    tmp_path: Path,
) -> None:
    audit, log_path = _make_byte_audit(tmp_path, retention_segments=1)
    for index in range(5):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    current_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert "policy_max_bytes" in current_manifest
    assert "retained_bytes" in current_manifest
    legacy = {
        key: value
        for key, value in current_manifest.items()
        if key not in ("policy_max_bytes", "retained_bytes", "signature")
    }
    legacy["signature"] = _compute_anchor_signature(legacy, HMAC_KEY)
    manifest_path.write_text(json.dumps(legacy) + "\n", encoding="utf-8")

    report = audit.verify()
    assert report["valid"] is True
    retention = report["retention"]
    assert retention["valid"] is True
    assert retention["policy_max_bytes"] == 0
    assert retention["manifest_policy_max_bytes"] is None
    assert retention["retained_bytes"] is None

    assert audit.record(_entry(5, receipt="x" * 200)) is True
    upgraded = json.loads(manifest_path.read_text(encoding="utf-8"))
    active = _archive_paths(tmp_path)
    assert upgraded["policy_max_bytes"] == 0
    assert upgraded["retained_bytes"] == sum(path.stat().st_size for path in active)
    assert upgraded["active_segments"] == [path.name for path in active]
    upgraded_report = audit.verify()
    assert upgraded_report["valid"] is True
    assert upgraded_report["retention"]["manifest_policy_max_bytes"] == 0
    assert upgraded_report["retention"]["retained_bytes"] == upgraded["retained_bytes"]


def test_manifest_budget_fields_malformed_fails_verify(tmp_path: Path) -> None:
    audit, log_path = _make_byte_audit(tmp_path, retention_segments=1)
    for index in range(5):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    original = manifest_path.read_text(encoding="utf-8")
    malformed = json.loads(original)
    malformed["policy_max_bytes"] = "260"
    malformed.pop("signature", None)
    malformed["signature"] = _compute_anchor_signature(malformed, HMAC_KEY)
    manifest_path.write_text(json.dumps(malformed) + "\n", encoding="utf-8")

    report = audit.verify()
    assert report["valid"] is False
    assert report["retention"]["valid"] is False
    assert report["retention"]["reason"] == "retention manifest budget fields malformed"
    assert audit.record(_entry(98, receipt="x" * 200)) is False

    manifest_path.write_text(original, encoding="utf-8")
    assert audit.verify()["valid"] is True
    assert audit.record(_entry(99, receipt="x" * 200)) is True


def test_ed25519_byte_budget_bundle_and_stream_offline_verification(tmp_path: Path) -> None:
    private_path, public_pem = _write_ed25519_keys(tmp_path)
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLog(
        path=str(log_path),
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=0,
        retention_max_bytes=1600,
        signing_private_key_path=str(private_path),
        signing_key_id="retention-bytes-key-1",
    )
    for index in range(6):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    active = _archive_paths(tmp_path)
    active_bytes = sum(path.stat().st_size for path in active)
    assert manifest["signature_algorithm"] == "ed25519"
    assert manifest["key_id"] == "retention-bytes-key-1"
    assert manifest["policy_max_bytes"] == 1600
    assert manifest["retained_bytes"] == active_bytes
    assert active_bytes <= 1600
    report = audit.verify()
    assert report["valid"] is True
    assert report["retention"]["manifest_policy_max_bytes"] == 1600
    assert report["retention"]["retained_bytes"] == active_bytes

    bundle = audit.export_bundle("retention-bytes-test")
    bundle_report = verify_bundle(bundle, public_key=public_pem)
    assert bundle_report["valid"] is True, bundle_report["errors"]
    assert bundle_report["retention"]["manifest_policy_max_bytes"] == 1600
    assert bundle_report["retention"]["retained_bytes"] == active_bytes
    assert bundle_report["retention"]["active_segments"] == manifest["active_segments"]

    stream_path = tmp_path / "stream.ndjson"
    audit.spool_export_stream(stream_path, "retention-bytes-test")
    stream_report = verify_bundle_stream(stream_path, public_key=public_pem)
    assert stream_report["valid"] is True, stream_report["errors"]
    assert stream_report["retention"]["manifest_policy_max_bytes"] == 1600
    assert stream_report["retention"]["retained_bytes"] == active_bytes

    tampered = json.loads(json.dumps(bundle))
    tampered["anchor_evidence"]["retention_manifest"]["retained_bytes"] += 1
    tampered_report = verify_bundle(tampered, public_key=public_pem)
    assert tampered_report["valid"] is False
    assert any("retained_bytes" in error for error in tampered_report["errors"])


def test_api_byte_budget_status_metrics_and_fail_closed_on_tamper(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "0")
    monkeypatch.setenv("AUDIT_RETENTION_MAX_BYTES", "1600")
    audit = AuditLog(str(log_path))
    for index in range(6):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    active = _archive_paths(tmp_path)
    assert len(active) == 2
    active_bytes = sum(path.stat().st_size for path in active)
    assert active_bytes <= 1600
    pruned_segments = 0
    pruned_bytes = 0

    manifest_path = _manifest_path(log_path)
    with TestClient(app) as client:
        status = client.get(STATUS_URL).json()["data"]
        assert status["retention_segments"] == 0
        assert status["retention_max_bytes"] == 1600
        assert status["retention_enabled"] is True
        assert status["retention_retained_bytes"] == active_bytes
        assert status["retention_over_budget"] is False
        assert status["retention_pruned_segments"] == pruned_segments
        assert status["retention_pruned_bytes"] == pruned_bytes
        assert status["retention_manifest_exists"] is True
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_retention_segments 0" in metrics
        assert "ecommerce_compliance_audit_retention_max_bytes 1600" in metrics
        assert (
            f"ecommerce_compliance_audit_retention_retained_bytes {active_bytes}"
            in metrics
        )
        assert "ecommerce_compliance_audit_retention_over_budget 0" in metrics
        assert (
            f"ecommerce_compliance_audit_retention_pruned_bytes_total {pruned_bytes}"
            in metrics
        )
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
        final_active = _archive_paths(tmp_path)
        final_bytes = sum(path.stat().st_size for path in final_active)
        assert verified["valid"] is True
        assert verified["retention"]["manifest_policy_max_bytes"] == 1600
        assert verified["retention"]["retained_bytes"] == final_bytes <= 1600
        assert verified["retention"]["active_segments"] == [
            path.name for path in final_active
        ]