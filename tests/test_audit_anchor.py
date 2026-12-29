"""v0.5.5 审计链头锚点（AUDIT_ANCHOR_PATH）测试。"""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.audit import AuditLog, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
VERIFY_URL = "/api/v1/audit/verify"


@pytest.fixture(autouse=True)
def _clean_anchor_env(monkeypatch: pytest.MonkeyPatch) -> None:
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


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"anchor-{index}",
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


def test_anchor_written_with_rotation_and_hmac(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    audit = AuditLog(str(path), hmac_key="anchor-secret", max_bytes=1, anchor_path=str(anchor_path))
    for i in range(3):
        audit.record(_entry(i))

    anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert anchor["version"] == 1
    assert anchor["seq"] == 3
    assert anchor["algorithm"] == "hmac-sha256"
    assert len(anchor["head_hash"]) == 64
    assert len(anchor["signature"]) == 64

    report = audit.verify()
    assert report["valid"] is True
    assert report["checked_lines"] == 3
    assert report["chained_entries"] == 3
    assert report["segment_count"] == 3
    assert report["head_hash"] == anchor["head_hash"]
    assert report["anchor"] == {
        "configured": True,
        "exists": True,
        "valid": True,
        "seq": 3,
        "head_hash": anchor["head_hash"],
        "algorithm": "hmac-sha256",
        "updated_at": anchor["updated_at"],
        "reason": "ok",
    }


def test_anchor_detects_tail_truncation_and_whole_chain_rewrite(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    audit = AuditLog(str(path), anchor_path=str(anchor_path))
    for i in range(3):
        audit.record(_entry(i))
    original = path.read_text(encoding="utf-8")
    original_head = audit.verify()["head_hash"]

    # 尾部截断：链本身仍连续，单靠 verify 无法发现，但锚点会落后于锚点记录
    lines = original.splitlines()
    path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    truncated = audit.verify()
    assert truncated["valid"] is False
    assert truncated["checked_lines"] == 2
    assert truncated["invalid_entries"] == 0
    assert truncated["last_seq"] == 2
    assert truncated["anchor"]["valid"] is False
    assert truncated["anchor"]["seq"] == 3
    assert truncated["anchor"]["reason"] == "anchor ahead of audit head"

    # 整链重写为另一条自洽的 3 条新链：链内 valid，但与锚点头哈希不一致
    forged_path = tmp_path / "forged.jsonl"
    forged = AuditLog(str(forged_path))
    for i in range(100, 103):
        forged.record(_entry(i))
    path.write_text(forged_path.read_text(encoding="utf-8"), encoding="utf-8")
    rewritten = audit.verify()
    assert rewritten["valid"] is False
    assert rewritten["checked_lines"] == 3
    assert rewritten["chained_entries"] == 3
    assert rewritten["invalid_entries"] == 0
    assert rewritten["head_hash"] != original_head
    assert rewritten["anchor"]["valid"] is False
    assert rewritten["anchor"]["seq"] == 3
    assert rewritten["anchor"]["head_hash"] == original_head
    assert rewritten["anchor"]["reason"] == "anchor head mismatch"


def test_anchor_missing_and_hmac_signature_invalid(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"

    fresh = AuditLog(str(tmp_path / "fresh.jsonl"), anchor_path=str(tmp_path / "fresh_anchor.json"))
    fresh_report = fresh.verify()
    assert fresh_report["valid"] is True
    assert fresh_report["anchor"]["configured"] is True
    assert fresh_report["anchor"]["exists"] is False
    assert fresh_report["anchor"]["valid"] is True
    assert fresh_report["anchor"]["reason"] == "empty"

    audit = AuditLog(str(path), hmac_key="anchor-secret", anchor_path=str(anchor_path))
    audit.record(_entry(1))
    audit.record(_entry(2))
    assert audit.verify()["valid"] is True

    # 篡改锚点字段但保留旧签名：HMAC 验签失败
    anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    anchor["updated_at"] = "2000-01-01T00:00:00.000Z"
    anchor_path.write_text(json.dumps(anchor), encoding="utf-8")
    bad_sig = audit.verify()
    assert bad_sig["valid"] is False
    assert bad_sig["invalid_entries"] == 0
    assert bad_sig["anchor"]["valid"] is False
    assert bad_sig["anchor"]["reason"] == "anchor signature invalid"

    # 删除锚点：审计链本身完整，但锚点缺失应判定整体无效
    anchor_path.unlink()
    missing = audit.verify()
    assert missing["valid"] is False
    assert missing["invalid_entries"] == 0
    assert missing["anchor"]["exists"] is False
    assert missing["anchor"]["valid"] is False
    assert missing["anchor"]["reason"] == "anchor missing"

    # 算法不匹配（无密钥配置的锚点被改为 hmac-sha256）
    simple_anchor_path = tmp_path / "plain_anchor.json"
    simple = AuditLog(str(tmp_path / "plain.jsonl"), anchor_path=str(simple_anchor_path))
    simple.record(_entry(1))
    plain_anchor = json.loads(simple_anchor_path.read_text(encoding="utf-8"))
    assert plain_anchor["algorithm"] == "sha256"
    plain_anchor["algorithm"] = "hmac-sha256"
    simple_anchor_path.write_text(json.dumps(plain_anchor), encoding="utf-8")
    mismatch = simple.verify()
    assert mismatch["valid"] is False
    assert mismatch["anchor"]["valid"] is False
    assert mismatch["anchor"]["reason"] == "anchor algorithm mismatch"


def test_anchor_with_concurrent_writers_and_rotation(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    first = AuditLog(str(path), hmac_key="shared", max_bytes=1, anchor_path=str(anchor_path))
    second = AuditLog(str(path), hmac_key="shared", max_bytes=1, anchor_path=str(anchor_path))
    errors: list[BaseException] = []

    def writer(log: AuditLog, start: int) -> None:
        try:
            for i in range(start, start + 4):
                log.record(_entry(i))
        except BaseException as exc:  # pragma: no cover - 失败时用于诊断
            errors.append(exc)

    threads = [
        threading.Thread(target=writer, args=(first, 0)),
        threading.Thread(target=writer, args=(second, 100)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert errors == []
    report = first.verify()
    anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
    assert report["valid"] is True
    assert report["checked_lines"] == 8
    assert report["chained_entries"] == 8
    assert report["segment_count"] == 8
    assert report["anchor"]["valid"] is True
    assert report["anchor"]["seq"] == 8
    assert anchor["seq"] == 8
    assert anchor["head_hash"] == report["head_hash"]
    assert len(anchor["signature"]) == 64


def test_anchor_via_api_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "api_anchor.json"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(anchor_path))
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "测试"}).status_code == 200
        body = client.get(VERIFY_URL).json()
        assert body["code"] == 0
        data = body["data"]
        assert data["valid"] is True
        assert data["anchor"]["configured"] is True
        assert data["anchor"]["exists"] is True
        assert data["anchor"]["valid"] is True
        assert data["anchor"]["seq"] == 1
        assert data["anchor"]["head_hash"] == data["head_hash"]
    assert anchor_path.exists()