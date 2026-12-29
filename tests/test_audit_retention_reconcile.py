"""v0.19.0 运行时审计保留对账（POST /api/v1/audit/retention/reconcile）测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, AuditRetentionError, _compute_anchor_signature, utc_now
from app.main import app

STATUS_URL = "/api/v1/audit/status"
PLAN_URL = "/api/v1/audit/retention/plan"
RECONCILE_URL = "/api/v1/audit/retention/reconcile"
VERIFY_URL = "/api/v1/audit/verify"
READY_URL = "/readyz"
HMAC_KEY = "retention-reconcile-secret"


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


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"retention-reconcile-{index}",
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
        "receipt": "x" * 200,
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
    retention_segments: int = 8,
    retention_max_bytes: int = 0,
    retention_max_age_seconds: int = 0,
    max_bytes: int = 260,
    hmac_key: str = HMAC_KEY,
) -> AuditLog:
    return AuditLog(
        path=str(directory / "audit.jsonl"),
        hmac_key=hmac_key,
        max_bytes=max_bytes,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=retention_segments,
        retention_max_bytes=retention_max_bytes,
        retention_max_age_seconds=retention_max_age_seconds,
    )


def _seed_segments(directory: Path, count: int = 6, **kwargs) -> tuple[AuditLog, Path]:
    audit = _make_audit(directory, **kwargs)
    for index in range(count):
        assert audit.record(_entry(index)) is True
    assert _archive_paths(directory)
    return audit, directory / "audit.jsonl"


def test_reconcile_applies_current_policy_and_is_idempotent(tmp_path: Path) -> None:
    seed, log_path = _seed_segments(tmp_path, retention_segments=8)
    last_seq_before = seed.verify()["last_seq"]
    archives_before = _archive_paths(tmp_path)

    audit = _make_audit(tmp_path, retention_segments=2)
    preview = audit.retention_plan()
    assert preview["available"] is True
    assert preview["prune_segments"] == [path.name for path in archives_before[:-2]]
    manifest_before = _manifest_path(log_path).read_bytes()

    result = audit.reconcile_retention()
    assert result["available"] is True
    assert result["reason"] == "ok"
    assert result["changed"] is True
    assert result["manifest_updated"] is True
    assert result["pruned_segments"] == len(archives_before) - 2
    assert result["pruned_bytes"] == preview["prune_bytes"]
    assert result["pruned_segment_names"] == preview["prune_segments"]
    assert result["before_plan"]["manifest_update_required"] is True
    assert result["before_plan"]["prune_segments"] == preview["prune_segments"]
    assert result["after_plan"]["available"] is True
    assert result["after_plan"]["keep_segments"] == preview["keep_segments"]
    assert result["after_plan"]["prune_segments"] == []
    assert result["after_plan"]["manifest_update_required"] is False
    assert result["after_plan"]["manifest_valid"] is True
    assert [path.name for path in _archive_paths(tmp_path)] == preview["keep_segments"]

    manifest_after = _manifest_path(log_path).read_bytes()
    assert manifest_after != manifest_before
    manifest = json.loads(manifest_after.decode("utf-8"))
    assert manifest["policy_segments"] == 2
    assert manifest["active_segments"] == preview["keep_segments"]
    assert manifest["retained_bytes"] == preview["retained_bytes"]
    assert manifest["retained_from_seq"] == preview["retained_from_seq"]
    report = audit.verify()
    assert report["valid"] is True
    assert report["first_seq"] == preview["retained_from_seq"]
    assert report["last_seq"] == last_seq_before
    assert report["retention"]["policy_segments"] == 2
    assert report["retention"]["manifest_policy_segments"] == 2

    status = audit.status()
    assert status["healthy"] is True
    assert status["manual_retention_checked"] is True
    assert status["manual_retention_checked_at"]
    assert status["manual_retention_pruned_segments"] == result["pruned_segments"]
    assert status["manual_retention_pruned_bytes"] == result["pruned_bytes"]
    assert status["manual_retention_manifest_updated"] is True
    assert status["manual_retention_error"] is None
    assert status["records_written"] == 0
    assert audit.verify()["last_seq"] == last_seq_before

    manifest_bytes_after_first = _manifest_path(log_path).read_bytes()
    manifest_mtime_after_first = _manifest_path(log_path).stat().st_mtime_ns
    second = audit.reconcile_retention()
    assert second["available"] is True
    assert second["changed"] is False
    assert second["manifest_updated"] is False
    assert second["pruned_segments"] == 0
    assert second["pruned_bytes"] == 0
    assert second["pruned_segment_names"] == []
    assert second["before_plan"]["manifest_update_required"] is False
    assert second["after_plan"]["manifest_update_required"] is False
    assert _manifest_path(log_path).read_bytes() == manifest_bytes_after_first
    assert _manifest_path(log_path).stat().st_mtime_ns == manifest_mtime_after_first
    assert audit.verify()["last_seq"] == last_seq_before


def test_reconcile_upgrades_legacy_manifest_without_pruning(tmp_path: Path) -> None:
    seed, log_path = _seed_segments(tmp_path, retention_segments=2)
    manifest_path = _manifest_path(log_path)
    current = json.loads(manifest_path.read_text(encoding="utf-8"))
    legacy = {
        key: value
        for key, value in current.items()
        if key not in ("policy_segments", "signature")
    }
    legacy["signature"] = _compute_anchor_signature(legacy, HMAC_KEY)
    manifest_path.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
    archives_before = [path.name for path in _archive_paths(tmp_path)]
    assert seed.verify()["retention"]["manifest_policy_segments"] is None

    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=2,
    )
    result = audit.reconcile_retention()
    assert result["available"] is True
    assert result["changed"] is True
    assert result["manifest_updated"] is True
    assert result["pruned_segments"] == 0
    assert result["pruned_bytes"] == 0
    assert "policy_segments" in result["before_plan"]["manifest_changed_fields"]
    assert result["after_plan"]["manifest_changed_fields"] == []
    upgraded = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert upgraded["policy_segments"] == 2
    assert [path.name for path in _archive_paths(tmp_path)] == archives_before
    report = audit.verify()
    assert report["valid"] is True
    assert report["retention"]["manifest_policy_segments"] == 2
    assert audit.status()["manual_retention_checked"] is True
    assert audit.status()["manual_retention_manifest_updated"] is True
    assert audit.reconcile_retention()["changed"] is False


def test_reconcile_prunes_unregistered_residue_segment(tmp_path: Path) -> None:
    seed, log_path = _seed_segments(tmp_path, retention_segments=2)
    active_before = [path.name for path in _archive_paths(tmp_path)]
    residue = tmp_path / "audit.jsonl.00000000"
    residue.write_bytes(_archive_paths(tmp_path)[0].read_bytes())
    residue_size = residue.stat().st_size
    assert residue.exists()

    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=2,
    )
    result = audit.reconcile_retention()
    assert result["available"] is True
    assert result["changed"] is True
    assert result["manifest_updated"] is True
    assert result["pruned_segments"] == 1
    assert result["pruned_bytes"] == residue_size
    assert result["pruned_segment_names"] == [residue.name]
    assert not residue.exists()
    assert [path.name for path in _archive_paths(tmp_path)] == active_before
    assert audit.verify()["valid"] is True
    assert seed.verify()["valid"] is True


def test_reconcile_disabled_policy_without_manifest_is_noop(tmp_path: Path) -> None:
    audit = AuditLog(
        path=str(tmp_path / "audit.jsonl"),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=0,
        retention_max_bytes=0,
        retention_max_age_seconds=0,
    )
    result = audit.reconcile_retention()
    assert result["available"] is True
    assert result["changed"] is False
    assert result["manifest_updated"] is False
    assert result["pruned_segments"] == 0
    assert result["pruned_bytes"] == 0
    assert result["before_plan"]["manifest_exists"] is False
    assert result["after_plan"]["manifest_exists"] is False
    assert result["after_plan"]["manifest_update_required"] is False
    status = audit.status()
    assert status["manual_retention_checked"] is True
    assert status["manual_retention_error"] is None
    assert status["healthy"] is True


def test_reconcile_unconfigured_audit_returns_unavailable() -> None:
    audit = AuditLog(hmac_key=HMAC_KEY)
    result = audit.reconcile_retention()
    assert result["available"] is False
    assert result["reason"] == "audit path not configured"
    assert result["changed"] is False
    assert result["pruned_segments"] == 0
    assert result["before_plan"] is None
    assert result["after_plan"] is None
    status = audit.status()
    assert status["manual_retention_checked"] is False
    assert status["manual_retention_error"] is None


def test_reconcile_corrupt_manifest_fails_closed_then_recovers(tmp_path: Path) -> None:
    _, log_path = _seed_segments(tmp_path, retention_segments=2)
    manifest_path = _manifest_path(log_path)
    original = manifest_path.read_bytes()
    manifest_path.write_text("not-json\n", encoding="utf-8")
    audit = AuditLog(
        path=str(log_path),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=2,
    )
    with pytest.raises(AuditRetentionError, match="retention manifest invalid"):
        audit.reconcile_retention()
    failed = audit.status()
    assert failed["healthy"] is False
    assert failed["manual_retention_checked"] is True
    assert failed["manual_retention_pruned_segments"] == 0
    assert failed["manual_retention_pruned_bytes"] == 0
    assert failed["manual_retention_manifest_updated"] is False
    assert "retention manifest invalid" in (failed["manual_retention_error"] or "")
    assert manifest_path.read_text(encoding="utf-8") == "not-json\n"

    manifest_path.write_bytes(original)
    recovered = audit.reconcile_retention()
    assert recovered["available"] is True
    assert recovered["changed"] is False
    status = audit.status()
    assert status["healthy"] is True
    assert status["manual_retention_error"] is None
    assert status["manual_retention_checked"] is True
    assert audit.verify()["valid"] is True


def test_reconcile_invalid_retention_config_fails_closed(tmp_path: Path) -> None:
    audit = AuditLog(
        path=str(tmp_path / "audit.jsonl"),
        hmac_key=HMAC_KEY,
        max_bytes=260,
        fail_closed=True,
        verify_on_start=True,
        fsync=True,
        retention_segments=2,
        retention_max_bytes=100,
    )
    with pytest.raises(AuditRetentionError, match="must be at least AUDIT_MAX_BYTES"):
        audit.reconcile_retention()
    status = audit.status()
    assert status["healthy"] is False
    assert status["manual_retention_checked"] is True
    assert "must be at least AUDIT_MAX_BYTES" in (status["manual_retention_error"] or "")
    assert status["manual_retention_manifest_updated"] is False


def test_api_reconcile_admin_only_metrics_and_failure_mapping(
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
        assert seed.record(_entry(index)) is True
    archives_before = [path.name for path in _archive_paths(tmp_path)]
    last_seq_before = seed.verify()["last_seq"]
    manifest_path = _manifest_path(log_path)

    with TestClient(app) as client:
        assert client.post(RECONCILE_URL).status_code == 401
        forbidden = client.post(RECONCILE_URL, headers={"X-API-Key": "tenant-key"})
        assert forbidden.status_code == 403
        assert forbidden.json()["code"] == 1005

        headers = {"X-API-Key": "admin-key"}
        records_before_api = client.get(STATUS_URL, headers=headers).json()["data"][
            "records_written"
        ]
        residue = tmp_path / "audit.jsonl.00000000"
        residue.write_bytes(_archive_paths(tmp_path)[0].read_bytes())
        residue_size = residue.stat().st_size

        response = client.post(RECONCILE_URL, headers=headers)
        assert response.status_code == 200
        data = response.json()["data"]
        assert data["available"] is True
        assert data["changed"] is True
        assert data["manifest_updated"] is True
        assert data["pruned_segments"] == 1
        assert data["pruned_bytes"] == residue_size
        assert data["pruned_segment_names"] == ["audit.jsonl.00000000"]
        assert data["before_plan"]["prune_segments"] == ["audit.jsonl.00000000"]
        assert data["after_plan"]["prune_segments"] == []
        assert data["after_plan"]["keep_segments"] == archives_before
        assert not residue.exists()
        assert [path.name for path in _archive_paths(tmp_path)] == archives_before

        status = client.get(STATUS_URL, headers=headers).json()["data"]
        assert status["healthy"] is True
        assert status["manual_retention_checked"] is True
        assert status["manual_retention_pruned_segments"] == 1
        assert status["manual_retention_pruned_bytes"] == residue_size
        assert status["manual_retention_manifest_updated"] is True
        assert status["manual_retention_error"] is None
        assert status["records_written"] == records_before_api

        metrics = client.get("/metrics", headers=headers).text
        assert "ecommerce_compliance_audit_manual_retention_checked 1" in metrics
        assert "ecommerce_compliance_audit_manual_retention_pruned_segments 1" in metrics
        assert (
            f"ecommerce_compliance_audit_manual_retention_pruned_bytes {residue_size}"
            in metrics
        )
        assert "ecommerce_compliance_audit_manual_retention_manifest_updated 1" in metrics
        assert "ecommerce_compliance_audit_manual_retention_checked" in metrics
        assert "# TYPE ecommerce_compliance_audit_manual_retention_checked gauge" in metrics

        verified = client.get(VERIFY_URL, headers=headers).json()["data"]
        assert verified["valid"] is True
        assert verified["last_seq"] == last_seq_before
        assert verified["retention"]["manifest_policy_segments"] == 2

        manifest_after_first = manifest_path.read_bytes()
        manifest_mtime = manifest_path.stat().st_mtime_ns
        again = client.post(RECONCILE_URL, headers=headers)
        assert again.status_code == 200
        again_data = again.json()["data"]
        assert again_data["changed"] is False
        assert again_data["manifest_updated"] is False
        assert again_data["pruned_segments"] == 0
        assert manifest_path.read_bytes() == manifest_after_first
        assert manifest_path.stat().st_mtime_ns == manifest_mtime

        original_manifest = manifest_path.read_bytes()
        manifest_path.write_text("not-json\n", encoding="utf-8")
        failed = client.post(RECONCILE_URL, headers=headers)
        assert failed.status_code == 503
        body = failed.json()
        assert body["code"] == 1010
        assert body["data"] is None
        assert "retention manifest invalid" in body["msg"]
        degraded = client.get(STATUS_URL, headers=headers).json()["data"]
        assert degraded["healthy"] is False
        assert degraded["manual_retention_checked"] is True
        assert "retention manifest invalid" in (degraded["manual_retention_error"] or "")
        assert client.get(READY_URL).status_code == 503

        manifest_path.write_bytes(original_manifest)
        recovered = client.post(RECONCILE_URL, headers=headers)
        assert recovered.status_code == 200
        assert recovered.json()["data"]["available"] is True
        assert recovered.json()["data"]["changed"] is False
        recovered_status = client.get(STATUS_URL, headers=headers).json()["data"]
        assert recovered_status["healthy"] is True
        assert recovered_status["manual_retention_error"] is None
        assert client.get(READY_URL).status_code == 200
        assert client.get(VERIFY_URL, headers=headers).json()["data"]["valid"] is True


def test_api_reconcile_unconfigured_audit_returns_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HMAC_KEY", "unused")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "admin-key", "tenant": "ops", "role": "admin"}]),
    )
    with TestClient(app) as client:
        response = client.post(
            RECONCILE_URL, headers={"X-API-Key": "admin-key"}
        )
        assert response.status_code == 200
        data = response.json()["data"]
        assert data["available"] is False
        assert data["reason"] == "audit path not configured"
        assert data["changed"] is False
        assert data["before_plan"] is None
        assert data["after_plan"] is None


def test_reconcile_does_not_write_audit_records_or_occupy_rate_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(log_path))
    monkeypatch.setenv("AUDIT_HMAC_KEY", HMAC_KEY)
    monkeypatch.setenv("AUDIT_MAX_BYTES", "260")
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "1")
    monkeypatch.setenv("AUDIT_RETENTION_SEGMENTS", "2")
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "1")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "admin-key", "tenant": "ops", "role": "admin"}]),
    )
    seed = AuditLog(str(log_path))
    for index in range(4):
        assert seed.record(_entry(index)) is True
    with TestClient(app) as client:
        headers = {"X-API-Key": "admin-key"}
        records_before = client.get(STATUS_URL, headers=headers).json()["data"][
            "records_written"
        ]
        # 限流仅覆盖 /api/v1/ecommerce/，审计对账端点不占用检测配额。
        first = client.post(RECONCILE_URL, headers=headers)
        assert first.status_code == 200
        second = client.post(RECONCILE_URL, headers=headers)
        assert second.status_code == 200
        assert second.json()["data"]["available"] is True
        status = client.get(STATUS_URL, headers=headers).json()["data"]
        assert status["records_written"] == records_before
        assert status["retention_pruned_segments"] == 0
        assert client.get(VERIFY_URL, headers=headers).json()["data"]["last_seq"] == 4