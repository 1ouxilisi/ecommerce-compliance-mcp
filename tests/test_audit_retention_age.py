"""v0.17.0 审计归档保留年龄上限与启动期即时收敛测试。"""

from __future__ import annotations

import importlib.util
import json
import os
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app import mcp_server
from app.audit import (
    AuditLog,
    AuditRetentionError,
    _compute_anchor_signature,
    utc_now,
)
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
STATUS_URL = "/api/v1/audit/status"

_VERIFY_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
_spec = importlib.util.spec_from_file_location("verify_audit_bundle_v017", _VERIFY_SCRIPT)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle
verify_bundle_stream = verify_script.verify_bundle_stream

HMAC_KEY = "retention-age-secret"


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
        "AUDIT_RETENTION_MAX_AGE_SECONDS",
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
        "request_id": f"retention-age-{index}",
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


def _make_age_audit(
    directory: Path,
    *,
    retention_segments: int = 0,
    retention_max_bytes: int = 0,
    retention_max_age_seconds: int = 3600,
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
        retention_max_age_seconds=retention_max_age_seconds,
    )
    return audit, log_path


def _set_old_mtime(path: Path, seconds_ago: int = 7200) -> None:
    old = time.time() - seconds_ago
    os.utime(path, (old, old))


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


def test_age_limit_prunes_old_archives_on_rotation_and_binds_manifest(
    tmp_path: Path,
) -> None:
    seed, log_path = _make_age_audit(tmp_path, retention_max_age_seconds=3600)
    for index in range(6):
        assert seed.record(_entry(index, receipt="x" * 200)) is True
    archives = _archive_paths(tmp_path)
    assert len(archives) == 5
    segment_size = archives[0].stat().st_size
    assert all(path.stat().st_size == segment_size for path in archives)
    for path in archives[:3]:
        _set_old_mtime(path, 7200)

    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=0,
        retention_max_bytes=0,
        retention_max_age_seconds=3600,
    )
    assert audit.record(_entry(6, receipt="x" * 200)) is True
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    active_after = _archive_paths(tmp_path)
    assert [path.name for path in active_after] == [
        "audit.jsonl.00000004",
        "audit.jsonl.00000005",
        "audit.jsonl.00000006",
    ]
    assert manifest["active_segments"] == [path.name for path in active_after]
    assert manifest["policy_max_age_seconds"] == 3600
    assert manifest["policy_max_bytes"] == 0
    assert manifest["retained_bytes"] == segment_size * 3
    assert manifest["retained_from_seq"] == 4

    report = audit.verify()
    assert report["valid"] is True
    assert report["first_seq"] == 4
    assert report["last_seq"] == 7
    assert report["chained_entries"] == 4
    assert report["segment_count"] == 4
    retention = report["retention"]
    assert retention["valid"] is True
    assert retention["policy_max_age_seconds"] == 3600
    assert retention["manifest_policy_max_age_seconds"] == 3600
    assert retention["retained_bytes"] == segment_size * 3
    assert retention["active_segments"] == manifest["active_segments"]

    status = audit.status()
    assert status["retention_max_age_seconds"] == 3600
    assert status["retention_enabled"] is True
    assert status["retention_over_age"] is False
    assert status["retention_pruned_segments"] == 3
    assert status["retention_pruned_bytes"] == segment_size * 3
    assert status["startup_retention_checked"] is False
    assert status["healthy"] is True
    assert audit.summary(hours=24)["total"] == 4
    assert audit.query(hours=24, limit=200)["total"] == 4


def test_age_limit_keeps_newest_older_segment_and_reports_over_age_on_startup(
    tmp_path: Path,
) -> None:
    seed, log_path = _make_age_audit(tmp_path, retention_max_age_seconds=60)
    for index in range(4):
        assert seed.record(_entry(index, receipt="x" * 200)) is True
    archives = _archive_paths(tmp_path)
    assert len(archives) == 3
    segment_size = archives[0].stat().st_size
    for path in archives:
        _set_old_mtime(path, 7200)

    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_max_age_seconds=60,
    )
    snapshot = audit.run_startup_retention()
    assert snapshot is not None
    assert snapshot["pruned_segments"] == 2
    assert snapshot["pruned_bytes"] == segment_size * 2
    assert snapshot["manifest_updated"] is True
    assert snapshot["over_age"] is True

    active = _archive_paths(tmp_path)
    assert [path.name for path in active] == ["audit.jsonl.00000003"]
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    assert manifest["active_segments"] == [active[0].name]
    assert manifest["retained_from_seq"] == 3
    assert manifest["policy_max_age_seconds"] == 60
    report = audit.verify()
    assert report["valid"] is True
    assert report["first_seq"] == 3
    assert report["last_seq"] == 4
    assert report["chained_entries"] == 2
    assert report["segment_count"] == 2

    status = audit.status()
    assert status["startup_retention_checked"] is True
    assert status["startup_retention_checked_at"] is not None
    assert status["startup_retention_pruned_segments"] == 2
    assert status["startup_retention_pruned_bytes"] == segment_size * 2
    assert status["startup_retention_manifest_updated"] is True
    assert status["startup_retention_error"] is None
    assert status["retention_over_age"] is True
    assert status["retention_over_budget"] is False
    assert status["healthy"] is True

    _set_old_mtime(active[0], -1)  # 刷新为当前时间
    assert audit.record(_entry(4, receipt="x" * 200)) is True
    assert audit.status()["retention_over_age"] is False
    assert audit.verify()["valid"] is True


def test_age_limit_config_validation_fails_closed(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=0,
        retention_max_age_seconds=60,
        fail_closed=True,
        fsync=True,
    )
    assert "requires AUDIT_MAX_BYTES > 0" in (audit.retention_error or "")
    assert audit.record(_entry(0, receipt="x" * 200)) is False
    assert audit.run_startup_retention() is None
    status = audit.status()
    assert status["retention_max_age_seconds"] == 60
    assert status["retention_enabled"] is True
    assert status["retention_error"] is not None
    assert status["startup_retention_checked"] is True
    assert status["startup_retention_error"] == audit.retention_error
    assert status["healthy"] is False

    audit2 = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        retention_max_bytes=200,
        retention_max_age_seconds=60,
        fail_closed=True,
        fsync=True,
    )
    assert "must be at least AUDIT_MAX_BYTES" in (audit2.retention_error or "")
    assert audit2.record(_entry(0, receipt="x" * 200)) is False


def test_manifest_age_field_malformed_fails_verify(tmp_path: Path) -> None:
    audit, log_path = _make_age_audit(tmp_path, retention_max_age_seconds=3600)
    for index in range(3):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    original = manifest_path.read_text(encoding="utf-8")
    for bad_value in ("60", -1, True):
        malformed = json.loads(original)
        malformed["policy_max_age_seconds"] = bad_value
        malformed.pop("signature", None)
        malformed["signature"] = _compute_anchor_signature(malformed, HMAC_KEY)
        manifest_path.write_text(json.dumps(malformed) + "\n", encoding="utf-8")
        report = audit.verify()
        assert report["valid"] is False
        assert report["retention"]["valid"] is False
        assert report["retention"]["reason"] == "retention manifest age fields malformed"
        assert audit.record(_entry(99, receipt="x" * 200)) is False
        manifest_path.write_text(original, encoding="utf-8")
        assert audit.verify()["valid"] is True


def test_legacy_v015_manifest_upgrades_all_new_fields_on_startup(tmp_path: Path) -> None:
    audit, log_path = _make_age_audit(
        tmp_path, retention_segments=1, retention_max_age_seconds=0
    )
    for index in range(5):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    current = json.loads(manifest_path.read_text(encoding="utf-8"))
    active = _archive_paths(tmp_path)
    segment_size = active[0].stat().st_size
    legacy = {
        key: value
        for key, value in current.items()
        if key not in ("policy_max_bytes", "retained_bytes", "policy_max_age_seconds", "signature")
    }
    legacy["signature"] = _compute_anchor_signature(legacy, HMAC_KEY)
    manifest_path.write_text(json.dumps(legacy) + "\n", encoding="utf-8")

    report = audit.verify()
    assert report["valid"] is True
    retention = report["retention"]
    assert retention["valid"] is True
    assert retention["policy_max_age_seconds"] == 0
    assert retention["manifest_policy_max_bytes"] is None
    assert retention["retained_bytes"] is None
    assert retention["manifest_policy_max_age_seconds"] is None

    snapshot = audit.run_startup_retention()
    assert snapshot is not None
    assert snapshot["pruned_segments"] == 0
    assert snapshot["manifest_updated"] is True
    upgraded = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert upgraded["policy_max_bytes"] == 0
    assert upgraded["retained_bytes"] == segment_size
    assert upgraded["policy_max_age_seconds"] == 0
    assert upgraded["active_segments"] == [active[0].name]
    upgraded_report = audit.verify()
    assert upgraded_report["valid"] is True
    assert upgraded_report["retention"]["manifest_policy_max_bytes"] == 0
    assert upgraded_report["retention"]["retained_bytes"] == segment_size
    assert upgraded_report["retention"]["manifest_policy_max_age_seconds"] == 0


def test_v016_manifest_missing_age_field_stays_valid_and_upgrades_on_startup(
    tmp_path: Path,
) -> None:
    audit, log_path = _make_age_audit(
        tmp_path, retention_segments=1, retention_max_age_seconds=0
    )
    for index in range(5):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    current = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert current["policy_max_bytes"] == 0
    assert current["policy_max_age_seconds"] == 0
    v016_manifest = {
        key: value
        for key, value in current.items()
        if key not in ("policy_max_age_seconds", "signature")
    }
    v016_manifest["signature"] = _compute_anchor_signature(v016_manifest, HMAC_KEY)
    manifest_path.write_text(json.dumps(v016_manifest) + "\n", encoding="utf-8")

    report = audit.verify()
    assert report["valid"] is True
    assert report["retention"]["manifest_policy_max_bytes"] == 0
    assert report["retention"]["retained_bytes"] == current["retained_bytes"]
    assert report["retention"]["manifest_policy_max_age_seconds"] is None

    snapshot = audit.run_startup_retention()
    assert snapshot is not None
    assert snapshot["manifest_updated"] is True
    assert snapshot["pruned_segments"] == 0
    upgraded = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert upgraded["policy_max_age_seconds"] == 0
    upgraded_report = audit.verify()
    assert upgraded_report["valid"] is True
    assert upgraded_report["retention"]["manifest_policy_max_age_seconds"] == 0


def test_startup_retention_converges_tightened_segment_count_and_byte_budget(
    tmp_path: Path,
) -> None:
    count_dir = tmp_path / "count"
    count_dir.mkdir()
    seed, count_log = _make_age_audit(
        count_dir, retention_segments=8, retention_max_age_seconds=0
    )
    for index in range(7):
        assert seed.record(_entry(index, receipt="x" * 200)) is True
    seed_archives = _archive_paths(count_dir)
    assert len(seed_archives) == 6
    segment_size = seed_archives[0].stat().st_size
    assert all(path.stat().st_size == segment_size for path in seed_archives)

    tightened = AuditLog(
        path=str(count_log),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=2,
        retention_max_bytes=0,
        retention_max_age_seconds=0,
    )
    snapshot = tightened.run_startup_retention()
    assert snapshot is not None
    assert snapshot["pruned_segments"] == 4
    assert snapshot["pruned_bytes"] == segment_size * 4
    assert snapshot["manifest_updated"] is True
    active = _archive_paths(count_dir)
    assert [path.name for path in active] == [
        "audit.jsonl.00000005",
        "audit.jsonl.00000006",
    ]
    manifest = json.loads(_manifest_path(count_log).read_text(encoding="utf-8"))
    assert manifest["active_segments"] == [path.name for path in active]
    assert manifest["retained_from_seq"] == 5
    assert manifest["policy_max_bytes"] == 0
    assert manifest["retained_bytes"] == segment_size * 2
    assert manifest["policy_max_age_seconds"] == 0
    report = tightened.verify()
    assert report["valid"] is True
    assert report["first_seq"] == 5
    assert report["last_seq"] == 7
    assert report["chained_entries"] == 3
    assert report["segment_count"] == 3
    status = tightened.status()
    assert status["startup_retention_pruned_segments"] == 4
    assert status["startup_retention_pruned_bytes"] == segment_size * 4
    assert status["startup_retention_manifest_updated"] is True
    assert status["startup_retention_error"] is None

    # 同配置重启应幂等收敛，不重复写清单也不重复计数。
    restarted = AuditLog(
        path=str(count_log),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=2,
        retention_max_bytes=0,
        retention_max_age_seconds=0,
    )
    second_snapshot = restarted.run_startup_retention()
    assert second_snapshot is not None
    assert second_snapshot["pruned_segments"] == 0
    assert second_snapshot["pruned_bytes"] == 0
    assert second_snapshot["manifest_updated"] is False
    assert restarted.status()["startup_retention_checked"] is True
    assert restarted.verify()["valid"] is True

    byte_dir = tmp_path / "bytes"
    byte_dir.mkdir()
    byte_seed, byte_log = _make_age_audit(
        byte_dir, retention_segments=8, retention_max_age_seconds=0
    )
    for index in range(7):
        assert byte_seed.record(_entry(index, receipt="x" * 200)) is True
    byte_archives = _archive_paths(byte_dir)
    assert len(byte_archives) == 6
    byte_segment_size = byte_archives[0].stat().st_size
    byte_budget = byte_segment_size * 2
    byte_audit = AuditLog(
        path=str(byte_log),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=0,
        retention_max_bytes=byte_budget,
        retention_max_age_seconds=0,
    )
    byte_snapshot = byte_audit.run_startup_retention()
    assert byte_snapshot is not None
    assert byte_snapshot["pruned_segments"] == 4
    assert byte_snapshot["pruned_bytes"] == byte_segment_size * 4
    assert byte_snapshot["manifest_updated"] is True
    byte_active = _archive_paths(byte_dir)
    assert [path.name for path in byte_active] == [
        "audit.jsonl.00000005",
        "audit.jsonl.00000006",
    ]
    byte_manifest = json.loads(_manifest_path(byte_log).read_text(encoding="utf-8"))
    assert byte_manifest["policy_max_bytes"] == byte_budget
    assert byte_manifest["retained_bytes"] == byte_budget
    assert byte_manifest["policy_max_age_seconds"] == 0
    byte_report = byte_audit.verify()
    assert byte_report["valid"] is True
    assert byte_report["retention"]["manifest_policy_max_bytes"] == byte_budget
    assert byte_report["retention"]["retained_bytes"] == byte_budget
    assert byte_audit.status()["retention_over_budget"] is False


def test_startup_retention_corrupt_manifest_raises_and_marks_unhealthy(
    tmp_path: Path,
) -> None:
    audit, log_path = _make_age_audit(
        tmp_path, retention_segments=1, retention_max_age_seconds=0
    )
    for index in range(4):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    original = manifest_path.read_text(encoding="utf-8")
    manifest_path.write_text("not-json\n", encoding="utf-8")

    broken = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=1,
        retention_max_age_seconds=0,
    )
    with pytest.raises(AuditRetentionError, match="retention manifest invalid"):
        broken.run_startup_retention()
    status = broken.status()
    assert status["startup_retention_checked"] is True
    assert status["startup_retention_error"] is not None
    assert "retention manifest invalid" in status["startup_retention_error"]
    assert status["startup_retention_manifest_updated"] is False
    assert status["healthy"] is False

    manifest_path.write_text(original, encoding="utf-8")
    recovered = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=1,
        retention_max_age_seconds=0,
    )
    assert recovered.run_startup_retention() is not None
    assert recovered.status()["startup_retention_error"] is None
    assert recovered.status()["healthy"] is True
    assert recovered.verify()["valid"] is True


def test_startup_retention_disabled_no_manifest_marks_checked(tmp_path: Path) -> None:
    log_path = tmp_path / "audit.jsonl"
    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
    )
    snapshot = audit.run_startup_retention()
    assert snapshot is not None
    assert snapshot["pruned_segments"] == 0
    assert snapshot["pruned_bytes"] == 0
    assert snapshot["manifest_updated"] is False
    status = audit.status()
    assert status["retention_max_age_seconds"] == 0
    assert status["retention_enabled"] is False
    assert status["retention_over_age"] is False
    assert status["retention_manifest_exists"] is False
    assert status["startup_retention_checked"] is True
    assert status["startup_retention_error"] is None
    assert status["healthy"] is True


def test_ed25519_age_bundle_and_stream_offline_verification(tmp_path: Path) -> None:
    private_path, public_pem = _write_ed25519_keys(tmp_path)
    log_path = tmp_path / "audit.jsonl"
    seed = AuditLog(
        path=str(log_path),
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=0,
        retention_max_age_seconds=3600,
        signing_private_key_path=str(private_path),
        signing_key_id="retention-age-key-1",
    )
    for index in range(6):
        assert seed.record(_entry(index, receipt="x" * 200)) is True
    archives = _archive_paths(tmp_path)
    assert len(archives) == 5
    segment_size = archives[0].stat().st_size
    for path in archives[:2]:
        _set_old_mtime(path, 7200)

    audit = AuditLog(
        path=str(log_path),
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_max_age_seconds=3600,
        signing_private_key_path=str(private_path),
        signing_key_id="retention-age-key-1",
    )
    snapshot = audit.run_startup_retention()
    assert snapshot is not None
    assert snapshot["pruned_segments"] == 2
    assert snapshot["pruned_bytes"] == segment_size * 2
    assert snapshot["manifest_updated"] is True
    manifest = json.loads(_manifest_path(log_path).read_text(encoding="utf-8"))
    assert manifest["signature_algorithm"] == "ed25519"
    assert manifest["key_id"] == "retention-age-key-1"
    assert manifest["policy_max_age_seconds"] == 3600
    assert manifest["retained_bytes"] == segment_size * 3
    assert manifest["active_segments"] == [
        "audit.jsonl.00000003",
        "audit.jsonl.00000004",
        "audit.jsonl.00000005",
    ]
    report = audit.verify()
    assert report["valid"] is True
    assert report["retention"]["manifest_policy_max_age_seconds"] == 3600
    assert report["retention"]["retained_bytes"] == segment_size * 3

    bundle = audit.export_bundle("retention-age-test")
    bundle_report = verify_bundle(bundle, public_key=public_pem)
    assert bundle_report["valid"] is True, bundle_report["errors"]
    assert bundle_report["retention"]["manifest_policy_max_age_seconds"] == 3600
    assert bundle_report["retention"]["retained_bytes"] == segment_size * 3
    assert bundle_report["retention"]["active_segments"] == manifest["active_segments"]

    stream_path = tmp_path / "stream.ndjson"
    audit.spool_export_stream(stream_path, "retention-age-test")
    stream_report = verify_bundle_stream(stream_path, public_key=public_pem)
    assert stream_report["valid"] is True, stream_report["errors"]
    assert stream_report["retention"]["manifest_policy_max_age_seconds"] == 3600

    tampered = json.loads(json.dumps(bundle))
    tampered["anchor_evidence"]["retention_manifest"]["policy_max_age_seconds"] = 7200
    tampered_report = verify_bundle(tampered, public_key=public_pem)
    assert tampered_report["valid"] is False
    assert any("policy_max_age_seconds" in error for error in tampered_report["errors"])


def test_api_age_policy_startup_convergence_status_metrics_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "0")
    monkeypatch.setenv("AUDIT_RETENTION_MAX_BYTES", "0")
    monkeypatch.setenv("AUDIT_RETENTION_MAX_AGE_SECONDS", "3600")
    audit = AuditLog(str(log_path))
    for index in range(6):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    archives = _archive_paths(tmp_path)
    assert len(archives) == 5
    segment_size = archives[0].stat().st_size
    for path in archives[:2]:
        _set_old_mtime(path, 7200)
    manifest_path = _manifest_path(log_path)

    with TestClient(app) as client:
        status = client.get(STATUS_URL).json()["data"]
        assert status["retention_segments"] == 0
        assert status["retention_max_bytes"] == 0
        assert status["retention_max_age_seconds"] == 3600
        assert status["retention_enabled"] is True
        assert status["retention_retained_bytes"] == segment_size * 3
        assert status["retention_over_budget"] is False
        assert status["retention_over_age"] is False
        assert status["retention_pruned_segments"] == 2
        assert status["retention_pruned_bytes"] == segment_size * 2
        assert status["retention_manifest_exists"] is True
        assert status["retention_error"] is None
        assert status["startup_retention_checked"] is True
        assert status["startup_retention_checked_at"] is not None
        assert status["startup_retention_pruned_segments"] == 2
        assert status["startup_retention_pruned_bytes"] == segment_size * 2
        assert status["startup_retention_manifest_updated"] is True
        assert status["startup_retention_error"] is None

        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_audit_retention_segments 0" in metrics
        assert "ecommerce_compliance_audit_retention_max_bytes 0" in metrics
        assert "ecommerce_compliance_audit_retention_max_age_seconds 3600" in metrics
        assert (
            f"ecommerce_compliance_audit_retention_retained_bytes {segment_size * 3}"
            in metrics
        )
        assert "ecommerce_compliance_audit_retention_over_budget 0" in metrics
        assert "ecommerce_compliance_audit_retention_over_age 0" in metrics
        assert "ecommerce_compliance_audit_startup_retention_checked 1" in metrics
        assert (
            "ecommerce_compliance_audit_startup_retention_pruned_segments 2"
            in metrics
        )
        assert (
            f"ecommerce_compliance_audit_startup_retention_pruned_bytes {segment_size * 2}"
            in metrics
        )
        assert (
            "ecommerce_compliance_audit_startup_retention_manifest_updated 1"
            in metrics
        )
        verified = client.get("/api/v1/audit/verify").json()["data"]
        assert verified["valid"] is True
        assert verified["first_seq"] == 3
        assert verified["last_seq"] == 6
        assert verified["retention"]["policy_max_age_seconds"] == 3600
        assert verified["retention"]["manifest_policy_max_age_seconds"] == 3600
        assert verified["retention"]["retained_bytes"] == segment_size * 3
        assert verified["retention"]["active_segments"] == [
            "audit.jsonl.00000003",
            "audit.jsonl.00000004",
            "audit.jsonl.00000005",
        ]

        assert client.post(CHECK_URL, json={"text": "正常商品描述"}).status_code == 200
        original = manifest_path.read_text(encoding="utf-8")
        tampered = json.loads(original)
        tampered["policy_max_age_seconds"] = "not-an-integer"
        manifest_path.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
        rejected = client.post(CHECK_URL, json={"text": "正常商品描述"})
        assert rejected.status_code == 503
        assert rejected.json() == {"code": 1006, "msg": "audit unavailable", "data": None}
        assert client.get("/healthz").json()["status"] == "degraded"
        assert client.get("/readyz").status_code == 503

        manifest_path.write_text(original, encoding="utf-8")
        assert client.post(CHECK_URL, json={"text": "正常商品描述"}).status_code == 200
        assert client.get("/healthz").json()["status"] == "ok"
        assert client.get("/readyz").status_code == 200
        final_verified = client.get("/api/v1/audit/verify").json()["data"]
        assert final_verified["valid"] is True
        assert final_verified["retention"]["manifest_policy_max_age_seconds"] == 3600


def test_mcp_startup_retention_converges_and_production_rejects_age_misconfig(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "audit.jsonl"
    seed = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_max_age_seconds=3600,
    )
    for index in range(6):
        assert seed.record(_entry(index, receipt="x" * 200)) is True
    archives = _archive_paths(tmp_path)
    assert len(archives) == 5
    for path in archives[:2]:
        _set_old_mtime(path, 7200)

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_MIN_FREE_BYTES", "1024")
    monkeypatch.setenv("AUDIT_FSYNC", "1")
    monkeypatch.setenv("AUDIT_RETENTION_MAX_AGE_SECONDS", "3600")
    mcp_server._reset_runtime_state()
    try:
        mcp_server._initialize_runtime()
        assert mcp_server._audit is not None
        status = mcp_server._audit.status()
        assert status["startup_retention_checked"] is True
        assert status["startup_retention_pruned_segments"] == 2
        assert status["startup_retention_manifest_updated"] is True
        assert status["startup_retention_error"] is None
        assert status["retention_over_age"] is False
        assert mcp_server._audit.verify()["valid"] is True
    finally:
        mcp_server._reset_runtime_state()

    bad_log = tmp_path / "bad-audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(bad_log))
    monkeypatch.setenv("AUDIT_MAX_BYTES", "0")
    monkeypatch.setenv("AUDIT_RETENTION_MAX_AGE_SECONDS", "60")
    mcp_server._reset_runtime_state()
    try:
        with pytest.raises(
            RuntimeError, match="AUDIT_RETENTION_MAX_AGE_SECONDS requires AUDIT_MAX_BYTES > 0"
        ):
            mcp_server._initialize_runtime()
    finally:
        mcp_server._reset_runtime_state()