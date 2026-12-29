"""审计日志轮转（AUDIT_MAX_BYTES）与跨归档段哈希链校验测试。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import GENESIS_HASH, AuditLog, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
VERIFY_URL = "/api/v1/audit/verify"
SUMMARY_URL = "/api/v1/audit/summary"


@pytest.fixture(autouse=True)
def _clean_rotation_env(monkeypatch: pytest.MonkeyPatch) -> None:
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
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)


def _entry(index: int) -> dict:
    return {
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
        "risk_level": "none",
        "hit_count": 0,
        "rule_version": "v1.7",
        "text_count": 1,
        "text_length": 4,
        "text_sha256": "a" * 64,
        "latency_ms": 1.0,
    }


def _segment(path: Path, index: int) -> Path:
    return path.with_name(f"{path.name}.{index:08d}")


def test_rotation_writes_segments_and_verifies_chain_and_summary(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    # max_bytes=1 强制每条记录写前轮转，形成多个归档段
    audit = AuditLog(str(path), max_bytes=1)
    for i in range(6):
        audit.record(_entry(i))

    archived = sorted(
        p
        for p in tmp_path.iterdir()
        if p.name.startswith("audit.jsonl.") and p.name.rsplit(".", 1)[-1].isdigit()
    )
    assert len(archived) == 5
    assert [p.name for p in archived] == [f"audit.jsonl.{index:08d}" for index in range(1, 6)]
    assert path.exists()

    report = audit.verify()
    assert report["valid"] is True
    assert report["max_bytes"] == 1
    assert report["segment_count"] == 6
    assert len(report["segments"]) == 6
    assert [seg["chained_entries"] for seg in report["segments"]] == [1] * 6
    assert report["checked_lines"] == 6
    assert report["chained_entries"] == 6
    assert report["legacy_entries"] == 0
    assert report["invalid_entries"] == 0
    assert report["first_seq"] == 1 and report["last_seq"] == 6
    assert report["errors"] == []
    assert report["head_hash"] == json.loads(path.read_text(encoding="utf-8").strip())["entry_hash"]

    summary = audit.summary(hours=24)
    assert summary["total"] == 6
    assert summary["by_tenant"] == {"ops": 6}
    assert summary["by_endpoint"] == {"check": 6}


def test_rotation_continues_sequence_after_current_file_removed(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path), max_bytes=1)
    for i in range(3):
        audit.record(_entry(i))
    assert _segment(path, 1).exists() and _segment(path, 2).exists()
    assert json.loads(path.read_text(encoding="utf-8").strip())["seq"] == 3

    path.unlink()
    restarted = AuditLog(str(path), max_bytes=0)
    restarted.record(_entry(99))

    current = json.loads(path.read_text(encoding="utf-8").strip())
    assert current["seq"] == 3
    assert current["prev_hash"] != GENESIS_HASH
    assert current["prev_hash"] == json.loads(
        _segment(path, 2).read_text(encoding="utf-8").splitlines()[-1]
    )["entry_hash"]

    report = restarted.verify()
    assert report["valid"] is True
    assert report["checked_lines"] == 3
    assert report["chained_entries"] == 3
    assert report["first_seq"] == 1 and report["last_seq"] == 3
    assert report["segment_count"] == 3
    assert report["invalid_entries"] == 0


def test_tampering_archived_segment_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path), max_bytes=1)
    for i in range(3):
        audit.record(_entry(i))

    first = _segment(path, 1)
    entry = json.loads(first.read_text(encoding="utf-8").strip())
    entry["risk_level"] = "high"
    first.write_text(json.dumps(entry, ensure_ascii=False) + "\n", encoding="utf-8")

    report = audit.verify()
    assert report["valid"] is False
    assert report["invalid_entries"] == 1
    assert report["segment_count"] == 3
    assert any(
        err["segment"] == first.name and err["line"] == 1 and err["reason"] == "entry_hash mismatch"
        for err in report["errors"]
    )
    seg_stats = {seg["name"]: seg for seg in report["segments"]}
    assert seg_stats[first.name]["invalid_entries"] == 1
    assert seg_stats[first.name]["chained_entries"] == 1


def test_deleting_middle_archive_segment_is_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path), max_bytes=1)
    for i in range(3):
        audit.record(_entry(i))

    _segment(path, 2).unlink()
    report = audit.verify()
    assert report["valid"] is False
    assert report["segment_count"] == 2
    assert report["checked_lines"] == 2
    assert report["first_seq"] == 1
    assert report["last_seq"] == 3
    reasons = [err["reason"] for err in report["errors"]]
    assert any("seq gap: expected 2, got 3" in reason for reason in reasons)
    assert any("prev_hash mismatch" in reason for reason in reasons)
    assert report["invalid_entries"] >= 2


def test_legacy_file_is_archived_and_new_chain_starts_at_seq_one(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    legacy = [
        {"ts": utc_now(), "tenant": "default", "endpoint": "check", "status": 200, "code": 0},
        {"ts": utc_now(), "tenant": "default", "endpoint": "batch", "status": 200, "code": 0},
    ]
    path.write_text(
        "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in legacy),
        encoding="utf-8",
    )
    audit = AuditLog(str(path), max_bytes=1)
    audit.record(_entry(1))

    first = _segment(path, 1)
    assert first.exists()
    assert len(first.read_text(encoding="utf-8").splitlines()) == 2
    current = json.loads(path.read_text(encoding="utf-8").strip())
    assert current["seq"] == 1
    assert current["prev_hash"] == GENESIS_HASH

    report = audit.verify()
    assert report["valid"] is True
    assert report["segment_count"] == 2
    assert report["checked_lines"] == 3
    assert report["legacy_entries"] == 2
    assert report["chained_entries"] == 1
    assert report["first_seq"] == 1 and report["last_seq"] == 1
    assert report["invalid_entries"] == 0


def test_api_verify_and_summary_include_rotated_segments(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_MAX_BYTES", "1")
    with TestClient(app) as client:
        for _ in range(2):
            assert client.post(CHECK_URL, json={"text": "这款面霜七天根治皱纹"}).status_code == 200
        verify = client.get(VERIFY_URL)
        assert verify.status_code == 200
        data = verify.json()["data"]
        assert data["valid"] is True
        assert data["algorithm"] == "sha256"
        assert data["max_bytes"] == 1
        assert data["segment_count"] == 2
        assert len(data["segments"]) == 2
        assert data["checked_lines"] == 2
        assert data["chained_entries"] == 2
        assert data["invalid_entries"] == 0
        assert data["first_seq"] == 1 and data["last_seq"] == 2

        summary = client.get(SUMMARY_URL).json()["data"]
        assert summary["total"] == 2
        assert summary["by_endpoint"] == {"check": 2}