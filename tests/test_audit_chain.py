"""审计日志防篡改哈希链、跨实例并发与校验接口测试。"""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import GENESIS_HASH, AuditLog, _compute_entry_hash, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
VERIFY_URL = "/api/v1/audit/verify"


@pytest.fixture(autouse=True)
def _clean_chain_env(monkeypatch: pytest.MonkeyPatch) -> None:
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
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"req-{index}",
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


def _lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_audit_hash_chain_and_verify(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path))
    for i in range(3):
        audit.record(_entry(i))

    entries = _lines(path)
    assert [entry["seq"] for entry in entries] == [1, 2, 3]
    assert entries[0]["prev_hash"] == GENESIS_HASH
    assert entries[1]["prev_hash"] == entries[0]["entry_hash"]
    assert entries[2]["prev_hash"] == entries[1]["entry_hash"]
    assert all(len(entry["entry_hash"]) == 64 for entry in entries)

    report = audit.verify()
    assert report["enabled"] is True
    assert report["valid"] is True
    assert report["algorithm"] == "sha256"
    assert report["checked_lines"] == 3
    assert report["chained_entries"] == 3
    assert report["legacy_entries"] == 0
    assert report["invalid_entries"] == 0
    assert report["first_seq"] == 1
    assert report["last_seq"] == 3
    assert report["head_hash"] == entries[-1]["entry_hash"]
    assert report["errors"] == []


def test_audit_tamper_edit_and_truncate_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path))
    for i in range(3):
        audit.record(_entry(i))

    entries = _lines(path)
    entries[1]["risk_level"] = "high"
    path.write_text(
        "".join(json.dumps(entry, ensure_ascii=False) + "\n" for entry in entries),
        encoding="utf-8",
    )
    report = audit.verify()
    assert report["valid"] is False
    assert report["invalid_entries"] >= 1
    assert any(err["line"] == 2 and "entry_hash mismatch" in err["reason"] for err in report["errors"])

    truncated = tmp_path / "truncated.jsonl"
    audit2 = AuditLog(str(truncated))
    for i in range(3):
        audit2.record(_entry(i))
    original_lines = truncated.read_text(encoding="utf-8").splitlines()
    truncated.write_text("\n".join(original_lines[1:]) + "\n", encoding="utf-8")
    report2 = audit2.verify()
    assert report2["valid"] is False
    assert any("chain does not start at seq 1" in err["reason"] for err in report2["errors"])


def test_audit_corrupt_json_detected(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    audit = AuditLog(str(path))
    audit.record(_entry(0))
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write("{broken json\n")
    report = audit.verify()
    assert report["valid"] is False
    assert report["invalid_entries"] == 1
    assert report["errors"][0]["line"] == 2
    assert report["errors"][0]["reason"] == "invalid JSON"


def test_audit_hmac_chain_detects_recomputed_plain_hash(tmp_path: Path) -> None:
    path = tmp_path / "hmac.jsonl"
    audit = AuditLog(str(path), hmac_key="audit-hmac-secret")
    for i in range(2):
        audit.record(_entry(i))
    report = audit.verify()
    assert report["valid"] is True
    assert report["algorithm"] == "hmac-sha256"

    entries = _lines(path)
    entries[0]["risk_level"] = "high"
    entries[0]["entry_hash"] = _compute_entry_hash(entries[0])
    path.write_text(
        "".join(json.dumps(entry, ensure_ascii=False) + "\n" for entry in entries),
        encoding="utf-8",
    )
    tampered = audit.verify()
    assert tampered["valid"] is False
    assert any("entry_hash mismatch" in err["reason"] for err in tampered["errors"])

    wrong_key = AuditLog(str(path), hmac_key="wrong-key").verify()
    assert wrong_key["valid"] is False


def test_legacy_audit_file_continues_with_new_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    legacy = [
        {"ts": utc_now(), "tenant": "default", "endpoint": "check", "status": 200, "code": 0},
        {"ts": utc_now(), "tenant": "default", "endpoint": "batch", "status": 200, "code": 0},
    ]
    path.write_text(
        "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in legacy),
        encoding="utf-8",
    )
    audit = AuditLog(str(path))
    audit.record(_entry(1))

    entries = _lines(path)
    assert "entry_hash" not in entries[0] and "entry_hash" not in entries[1]
    assert entries[2]["seq"] == 1
    assert entries[2]["prev_hash"] == GENESIS_HASH
    report = audit.verify()
    assert report["valid"] is True
    assert report["legacy_entries"] == 2
    assert report["chained_entries"] == 1
    assert report["first_seq"] == 1 and report["last_seq"] == 1


def test_two_audit_instances_concurrent_append(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    first = AuditLog(str(path))
    second = AuditLog(str(path))

    def worker(instance: AuditLog, start: int) -> None:
        for i in range(start, start + 15):
            instance.record(_entry(i))

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(worker, first, 0),
            pool.submit(worker, second, 15),
        ]
        for future in futures:
            future.result()

    entries = _lines(path)
    seqs = [entry["seq"] for entry in entries]
    assert len(entries) == 30
    assert sorted(seqs) == list(range(1, 31))
    report = first.verify()
    assert report["valid"] is True
    assert report["chained_entries"] == 30
    assert report["invalid_entries"] == 0


def test_api_audit_verify_admin_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "acme-key", "tenant": "acme", "rate_limit": 10},
                {"key": "ops-key", "tenant": "ops", "role": "admin", "rate_limit": 10},
            ]
        ),
    )
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "全网最低价"}, headers={"X-API-Key": "acme-key"}).status_code == 200
        forbidden = client.get(VERIFY_URL, headers={"X-API-Key": "acme-key"})
        assert forbidden.status_code == 403
        assert forbidden.json()["code"] == 1005
        ok = client.get(VERIFY_URL, headers={"X-API-Key": "ops-key"}).json()
        assert ok["code"] == 0
        assert ok["data"]["valid"] is True
        assert ok["data"]["chained_entries"] == 1


def test_api_audit_verify_open_without_auth(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "测试"}).status_code == 200
        body = client.get(VERIFY_URL).json()
        assert body["code"] == 0
        assert body["data"]["enabled"] is True
        assert body["data"]["valid"] is True
        assert body["data"]["chained_entries"] == 1