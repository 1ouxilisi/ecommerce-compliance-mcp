"""v0.18.0 审计保留段数策略绑定与只读保留计划预览测试。"""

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

from app.audit import AuditLog, AuditRetentionError, _compute_anchor_signature, utc_now
from app.main import app

STATUS_URL = "/api/v1/audit/status"
PLAN_URL = "/api/v1/audit/retention/plan"
VERIFY_URL = "/api/v1/audit/verify"

_VERIFY_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
_spec = importlib.util.spec_from_file_location("verify_audit_bundle_v018", _VERIFY_SCRIPT)
assert _spec is not None and _spec.loader is not None
verify_script = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_script)
verify_bundle = verify_script.verify_bundle

HMAC_KEY = "retention-plan-secret"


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
        "request_id": f"retention-plan-{index}",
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


def _make_audit(
    directory: Path,
    *,
    retention_segments: int = 2,
    retention_max_bytes: int = 0,
    retention_max_age_seconds: int = 0,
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


def _seed_segments(tmp_path: Path, count: int = 6, **kwargs) -> tuple[AuditLog, Path, int]:
    audit, log_path = _make_audit(tmp_path, **kwargs)
    for index in range(count):
        assert audit.record(_entry(index, receipt="x" * 200)) is True
    archives = _archive_paths(tmp_path)
    assert archives
    return audit, log_path, archives[0].stat().st_size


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


def test_manifest_binds_policy_segments_and_tamper_is_detected(tmp_path: Path) -> None:
    audit, log_path, _ = _seed_segments(
        tmp_path, retention_segments=2, retention_max_age_seconds=0
    )
    manifest_path = _manifest_path(log_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    active_names = [path.name for path in _archive_paths(tmp_path)]
    assert len(active_names) >= 2
    assert manifest["policy_segments"] == 2
    assert manifest["active_segments"] == active_names[-2:]

    report = audit.verify()
    assert report["valid"] is True
    assert report["retention"]["policy_segments"] == 2
    assert report["retention"]["manifest_policy_segments"] == 2

    tampered = dict(manifest)
    tampered["policy_segments"] = 3
    manifest_path.write_text(json.dumps(tampered) + "\n", encoding="utf-8")
    invalid = audit.verify()
    assert invalid["valid"] is False
    assert invalid["retention"]["valid"] is False
    assert invalid["retention"]["reason"] == "retention manifest signature invalid"
    assert any(
        "retention manifest invalid" in error["reason"] for error in invalid["errors"]
    )


def test_manifest_policy_segments_must_be_nonnegative_int(tmp_path: Path) -> None:
    audit, log_path, _ = _seed_segments(
        tmp_path, retention_segments=2, retention_max_age_seconds=0
    )
    manifest_path = _manifest_path(log_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for bad_value in ("2", -1, True, None, 1.5):
        malformed = dict(manifest)
        malformed["policy_segments"] = bad_value
        malformed.pop("signature", None)
        malformed["signature"] = _compute_anchor_signature(malformed, HMAC_KEY)
        manifest_path.write_text(json.dumps(malformed) + "\n", encoding="utf-8")
        report = audit.verify()
        assert report["valid"] is False
        assert report["retention"]["valid"] is False
        assert (
            report["retention"]["reason"]
            == "retention manifest segment fields malformed"
        )


def test_v017_manifest_without_policy_segments_stays_valid_and_upgrades(
    tmp_path: Path,
) -> None:
    audit, log_path, segment_size = _seed_segments(
        tmp_path, retention_segments=2, retention_max_age_seconds=0
    )
    manifest_path = _manifest_path(log_path)
    current = json.loads(manifest_path.read_text(encoding="utf-8"))
    legacy = {
        key: value
        for key, value in current.items()
        if key not in ("policy_segments", "signature")
    }
    legacy["signature"] = _compute_anchor_signature(legacy, HMAC_KEY)
    manifest_path.write_text(json.dumps(legacy) + "\n", encoding="utf-8")

    report = audit.verify()
    assert report["valid"] is True
    assert report["retention"]["manifest_policy_segments"] is None
    before = audit.retention_plan()
    assert before["available"] is True
    assert before["manifest_update_required"] is True
    assert "policy_segments" in before["manifest_changed_fields"]
    assert before["prune_segments"] == []
    assert _archive_paths(tmp_path)[0].stat().st_size == segment_size

    snapshot = audit.run_startup_retention()
    assert snapshot is not None
    assert snapshot["pruned_segments"] == 0
    assert snapshot["manifest_updated"] is True
    upgraded = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert upgraded["policy_segments"] == 2
    upgraded_report = audit.verify()
    assert upgraded_report["valid"] is True
    assert upgraded_report["retention"]["manifest_policy_segments"] == 2
    after = audit.retention_plan()
    assert after["available"] is True
    assert after["manifest_update_required"] is False
    assert after["manifest_changed_fields"] == []


def test_plan_preview_is_read_only_and_matches_candidate_segment_pruning(
    tmp_path: Path,
) -> None:
    audit, log_path, segment_size = _seed_segments(
        tmp_path, retention_segments=2, retention_max_age_seconds=0
    )
    manifest_path = _manifest_path(log_path)
    before_manifest_bytes = manifest_path.read_bytes()
    before_manifest_mtime = manifest_path.stat().st_mtime_ns
    before_segments = [path.name for path in _archive_paths(tmp_path)]
    pruned_before_preview = audit.status()["retention_pruned_segments"]

    stable = audit.retention_plan()
    assert stable["available"] is True
    assert stable["policy"] == {
        "segments": 2,
        "max_bytes": 0,
        "max_age_seconds": 0,
        "enabled": True,
    }
    assert stable["keep_segments"] == before_segments
    assert stable["prune_segments"] == []
    assert stable["manifest_update_required"] is False
    assert stable["retained_bytes"] == segment_size * 2

    preview = audit.retention_plan(segments=1)
    assert preview["available"] is True
    assert preview["current_policy"]["segments"] == 2
    assert preview["policy"]["segments"] == 1
    assert preview["overrides"] == {"segments": 1}
    assert preview["keep_segments"] == [before_segments[-1]]
    assert preview["prune_segments"] == before_segments[:-1]
    assert preview["retained_bytes"] == segment_size
    assert preview["prune_bytes"] == segment_size * (len(before_segments) - 1)
    expected_baseline_seq = preview["retained_from_seq"]
    assert isinstance(expected_baseline_seq, int)
    assert preview["manifest_update_required"] is True
    for field in (
        "active_segments",
        "policy_segments",
        "retained_bytes",
        "prune_segments",
        "retained_from_seq",
    ):
        assert field in preview["manifest_changed_fields"]

    assert manifest_path.read_bytes() == before_manifest_bytes
    assert manifest_path.stat().st_mtime_ns == before_manifest_mtime
    assert [path.name for path in _archive_paths(tmp_path)] == before_segments
    assert audit.status()["retention_pruned_segments"] == pruned_before_preview

    actual = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=1,
        retention_max_bytes=0,
        retention_max_age_seconds=0,
    )
    snapshot = actual.run_startup_retention()
    assert snapshot is not None
    assert snapshot["pruned_segments"] == len(before_segments) - 1
    assert snapshot["pruned_bytes"] == preview["prune_bytes"]
    assert snapshot["manifest_updated"] is True
    assert [path.name for path in _archive_paths(tmp_path)] == preview["keep_segments"]
    actual_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert actual_manifest["policy_segments"] == 1
    assert actual_manifest["active_segments"] == preview["keep_segments"]
    assert actual_manifest["retained_bytes"] == preview["retained_bytes"]
    actual_report = actual.verify()
    assert actual_report["valid"] is True
    assert actual_report["first_seq"] == expected_baseline_seq
    after = actual.retention_plan()
    assert after["available"] is True
    assert after["manifest_update_required"] is False


def test_plan_candidate_byte_budget_and_age_preview(tmp_path: Path) -> None:
    audit, _, segment_size = _seed_segments(
        tmp_path, retention_segments=8, retention_max_age_seconds=0
    )
    archives = _archive_paths(tmp_path)
    byte_preview = audit.retention_plan(max_bytes=segment_size * 2)
    assert byte_preview["available"] is True
    assert byte_preview["keep_segments"] == [path.name for path in archives[-2:]]
    assert byte_preview["prune_segments"] == [path.name for path in archives[:-2]]
    assert byte_preview["retained_bytes"] == segment_size * 2
    assert byte_preview["over_budget"] is False
    assert byte_preview["manifest_update_required"] is True
    assert "policy_max_bytes" in byte_preview["manifest_changed_fields"]

    age_dir = tmp_path / "age"
    age_dir.mkdir()
    age_audit, _, age_segment_size = _seed_segments(
        age_dir, retention_segments=8, retention_max_age_seconds=0
    )
    age_archives = _archive_paths(age_dir)
    for path in age_archives[:2]:
        _set_old_mtime(path, 7200)
    age_preview = age_audit.retention_plan(max_age_seconds=3600)
    assert age_preview["available"] is True
    assert age_preview["keep_segments"] == [path.name for path in age_archives[2:]]
    assert age_preview["prune_segments"] == [path.name for path in age_archives[:2]]
    assert age_preview["retained_bytes"] == age_segment_size * 3
    assert age_preview["over_age"] is False
    assert "policy_max_age_seconds" in age_preview["manifest_changed_fields"]

    over_dir = tmp_path / "over-age"
    over_dir.mkdir()
    over_audit, _, _ = _seed_segments(
        over_dir, retention_segments=8, retention_max_age_seconds=0
    )
    over_archives = _archive_paths(over_dir)
    for path in over_archives:
        _set_old_mtime(path, 7200)
    over_preview = over_audit.retention_plan(max_age_seconds=3600)
    assert over_preview["available"] is True
    assert over_preview["keep_segments"] == [over_archives[-1].name]
    assert over_preview["over_age"] is True
    assert len(over_preview["prune_segments"]) == len(over_archives) - 1


def test_plan_rejects_invalid_candidate_policy_and_unconfigured_audit(
    tmp_path: Path,
) -> None:
    audit, _, _ = _seed_segments(
        tmp_path, retention_segments=2, retention_max_age_seconds=0
    )
    with pytest.raises(ValueError, match="max_age_seconds must be a non-negative integer"):
        audit.retention_plan(max_age_seconds=-1)
    with pytest.raises(ValueError, match="AUDIT_RETENTION_MAX_BYTES must be at least"):
        audit.retention_plan(max_bytes=100)

    no_rotate = AuditLog(
        path=str(tmp_path / "norotate" / "audit.jsonl"),
        hmac_key=HMAC_KEY,
        max_bytes=0,
        retention_segments=0,
        retention_max_bytes=0,
        retention_max_age_seconds=0,
    )
    with pytest.raises(ValueError, match="AUDIT_RETENTION_MAX_BYTES requires AUDIT_MAX_BYTES"):
        no_rotate.retention_plan(max_bytes=100)
    with pytest.raises(ValueError, match="AUDIT_RETENTION_MAX_AGE_SECONDS requires AUDIT_MAX_BYTES"):
        no_rotate.retention_plan(max_age_seconds=60)

    unconfigured = AuditLog(hmac_key=HMAC_KEY)
    plan = unconfigured.retention_plan()
    assert plan["available"] is False
    assert plan["reason"] == "audit path not configured"
    assert plan["keep_segments"] == []
    assert plan["prune_segments"] == []


def test_plan_reports_unavailable_for_corrupt_or_missing_manifest_state(
    tmp_path: Path,
) -> None:
    audit, log_path, _ = _seed_segments(
        tmp_path, retention_segments=2, retention_max_age_seconds=0
    )
    manifest_path = _manifest_path(log_path)
    original = manifest_path.read_text(encoding="utf-8")
    manifest_path.write_text("not-json\n", encoding="utf-8")
    corrupt = audit.retention_plan(segments=1)
    assert corrupt["available"] is False
    assert "retention manifest invalid" in corrupt["reason"]
    assert corrupt["keep_segments"] == []
    assert corrupt["prune_segments"] == []

    manifest_path.write_text(original, encoding="utf-8")
    manifest = json.loads(original)
    removed = manifest["active_segments"][0]
    log_path.with_name(removed).unlink()
    missing = audit.retention_plan()
    assert missing["available"] is False
    assert "active segment missing" in missing["reason"]


def test_plan_detects_unregistered_archive_segments(tmp_path: Path) -> None:
    audit, log_path, _ = _seed_segments(
        tmp_path, retention_segments=2, retention_max_age_seconds=0
    )
    # 模拟轮转中断后遗留的未登记旧归档段（内容为旧归档副本）
    extra = tmp_path / "audit.jsonl.00000001"
    extra.write_bytes(_archive_paths(tmp_path)[0].read_bytes())
    all_names = [path.name for path in _archive_paths(tmp_path)]
    plan = audit.retention_plan()
    assert plan["available"] is True
    assert extra.name in plan["prune_segments"]
    assert plan["prune_segments"] == all_names[:-2]
    assert plan["manifest_update_required"] is True
    assert "prune_segments" in plan["manifest_changed_fields"]
    assert extra.exists()
    assert audit.retention_plan(segments=2)["prune_segments"] == all_names[:-2]


def test_ed25519_bundle_offline_verification_binds_policy_segments(
    tmp_path: Path,
) -> None:
    private_path, public_pem = _write_ed25519_keys(tmp_path)
    log_path = tmp_path / "audit.jsonl"
    seed = AuditLog(
        path=str(log_path),
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=2,
        retention_max_age_seconds=0,
        signing_private_key_path=str(private_path),
        signing_key_id="retention-plan-key-1",
    )
    for index in range(6):
        assert seed.record(_entry(index, receipt="x" * 200)) is True
    manifest_path = _manifest_path(log_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["policy_segments"] == 2
    assert manifest["signature_algorithm"] == "ed25519"

    bundle = seed.export_bundle(generated_by="ops")
    assert bundle["anchor_evidence"]["retention_manifest"]["policy_segments"] == 2
    verified = verify_bundle(bundle, public_key=public_pem)
    assert verified["valid"] is True
    assert verified["retention"]["policy_segments"] == 2
    assert verified["retention"]["manifest_policy_segments"] == 2

    tampered = json.loads(json.dumps(bundle))
    tampered["anchor_evidence"]["retention_manifest"]["policy_segments"] = 1
    rejected = verify_bundle(tampered, public_key=public_pem)
    assert rejected["valid"] is False
    assert any(
        "manifest retention mismatch with retention_manifest evidence: policy_segments"
        in error
        for error in rejected["errors"]
    )
    assert any(
        "retention manifest signature invalid" in error for error in rejected["errors"]
    )


def test_api_retention_plan_admin_only_and_candidate_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "2")
    monkeypatch.setenv("AUDIT_RETENTION_MAX_BYTES", "0")
    monkeypatch.setenv("AUDIT_RETENTION_MAX_AGE_SECONDS", "0")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "tenant-key", "tenant": "acme", "role": "tenant"},
                {"key": "admin-key", "tenant": "ops", "role": "admin"},
            ]
        ),
    )
    seed = AuditLog(str(log_path))
    for index in range(6):
        assert seed.record(_entry(index, receipt="x" * 200)) is True
    archives = _archive_paths(tmp_path)
    archive_names = [path.name for path in archives]
    segment_size = archives[0].stat().st_size
    manifest_before = _manifest_path(log_path).read_bytes()
    pruned_before_preview = seed.status()["retention_pruned_segments"]

    with TestClient(app) as client:
        assert client.get(PLAN_URL).status_code == 401
        forbidden = client.get(PLAN_URL, headers={"X-API-Key": "tenant-key"})
        assert forbidden.status_code == 403
        assert forbidden.json()["code"] == 1005

        headers = {"X-API-Key": "admin-key"}
        stable = client.get(PLAN_URL, headers=headers)
        assert stable.status_code == 200
        stable_data = stable.json()["data"]
        assert stable_data["available"] is True
        assert stable_data["policy"]["segments"] == 2
        assert stable_data["keep_segments"] == archive_names[-2:]
        assert stable_data["prune_segments"] == []
        assert stable_data["manifest_update_required"] is False

        preview = client.get(
            f"{PLAN_URL}?segments=1&max_bytes={segment_size * 2}",
            headers=headers,
        )
        assert preview.status_code == 200
        preview_data = preview.json()["data"]
        assert preview_data["policy"] == {
            "segments": 1,
            "max_bytes": segment_size * 2,
            "max_age_seconds": 0,
            "enabled": True,
        }
        assert preview_data["overrides"] == {
            "segments": 1,
            "max_bytes": segment_size * 2,
        }
        assert preview_data["keep_segments"] == [archive_names[-1]]
        assert preview_data["prune_segments"] == archive_names[:-1]
        assert preview_data["retained_bytes"] == archives[-1].stat().st_size
        assert preview_data["prune_bytes"] == sum(
            path.stat().st_size for path in archives[:-1]
        )
        assert preview_data["manifest_update_required"] is True

        invalid = client.get(f"{PLAN_URL}?max_bytes=100", headers=headers)
        assert invalid.status_code == 200
        assert invalid.json()["code"] == 1002
        assert "AUDIT_RETENTION_MAX_BYTES must be at least" in invalid.json()["msg"]

        verified = client.get(VERIFY_URL, headers=headers).json()["data"]
        assert verified["valid"] is True
        assert verified["retention"]["manifest_policy_segments"] == 2

    assert _manifest_path(log_path).read_bytes() == manifest_before
    assert len(_archive_paths(tmp_path)) == len(archives)
    assert seed.status()["retention_pruned_segments"] == pruned_before_preview


def test_startup_rejects_malformed_policy_segments_manifest(tmp_path: Path) -> None:
    audit, log_path, _ = _seed_segments(
        tmp_path, retention_segments=2, retention_max_age_seconds=0
    )
    manifest_path = _manifest_path(log_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["policy_segments"] = "two"
    manifest.pop("signature", None)
    manifest["signature"] = _compute_anchor_signature(manifest, HMAC_KEY)
    manifest_path.write_text(json.dumps(manifest) + "\n", encoding="utf-8")

    restarted = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=2,
        retention_max_bytes=0,
        retention_max_age_seconds=0,
    )
    with pytest.raises(AuditRetentionError, match="segment fields malformed"):
        restarted.run_startup_retention()
    status = restarted.status()
    assert status["healthy"] is False
    assert status["startup_retention_checked"] is True
    assert "segment fields malformed" in (status["startup_retention_error"] or "")