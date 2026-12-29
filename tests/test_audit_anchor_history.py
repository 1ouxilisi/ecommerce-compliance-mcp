"""v0.5.12 审计锚点历史链（AUDIT_ANCHOR_HISTORY_PATH）与回滚检测测试。"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from app.audit import AuditLog, _compute_entry_hash, utc_now
from app.main import app

CHECK_URL = "/api/v1/ecommerce/compliance/check"
VERIFY_URL = "/api/v1/audit/verify"
STATUS_URL = "/api/v1/audit/status"
METRICS_URL = "/metrics"
EXPORT_URL = "/api/v1/audit/export"


@pytest.fixture(autouse=True)
def _clean_anchor_history_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "AUDIT_LOG_PATH",
        "AUDIT_HMAC_KEY",
        "AUDIT_MAX_BYTES",
        "AUDIT_ANCHOR_PATH",
        "AUDIT_ANCHOR_HISTORY_PATH",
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
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)


def _key() -> tuple[str, str, str]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    public_b64 = base64.b64encode(raw).decode("ascii")
    return private_pem, public_pem, public_b64


def _key_id(public_b64: str) -> str:
    return f"ed25519:{hashlib.sha256(base64.b64decode(public_b64)).hexdigest()[:16]}"


def _entry(index: int) -> dict:
    return {
        "ts": utc_now(),
        "request_id": f"anchor-history-{index}",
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


def _read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_anchor_history_appends_chain_and_exports_summary(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    history_path = tmp_path / "anchor_history.jsonl"
    audit = AuditLog(
        str(path),
        hmac_key="history-secret",
        max_bytes=1,
        anchor_path=str(anchor_path),
        anchor_history_path=str(history_path),
    )
    for i in range(3):
        assert audit.record(_entry(i)) is True

    entries = _read_jsonl(history_path)
    assert len(entries) == 3
    assert [e["history_seq"] for e in entries] == [1, 2, 3]
    assert entries[0]["prev_hash"] == "0" * 64
    assert entries[1]["prev_hash"] == entries[0]["entry_hash"]
    assert entries[2]["prev_hash"] == entries[1]["entry_hash"]
    for i, entry in enumerate(entries, start=1):
        assert entry["version"] == 1
        assert entry["anchor"]["seq"] == i
        assert entry["anchor"]["algorithm"] == "hmac-sha256"
        assert entry["entry_hash"] == _compute_entry_hash(entry, "history-secret")
        assert "PRIVATE KEY" not in json.dumps(entry)

    report = audit.verify()
    assert report["valid"] is True
    assert report["anchor"]["valid"] is True
    assert report["anchor_history"] == {
        "configured": True,
        "exists": True,
        "valid": True,
        "entries": 3,
        "first_seq": 1,
        "last_seq": 3,
        "head_hash": entries[-1]["anchor"]["head_hash"],
        "reason": "ok",
    }
    assert audit.status()["anchor_history_configured"] is True

    bundle = audit.export_bundle("tester")
    assert bundle["manifest"]["anchor_history"] == report["anchor_history"]

    # 未配置时保持旧行为：anchor_history 只是 disabled 占位
    plain = AuditLog(str(tmp_path / "plain.jsonl"))
    plain.record(_entry(0))
    disabled = plain.verify()
    assert disabled["valid"] is True
    assert disabled["anchor_history"] == {
        "configured": False,
        "exists": False,
        "valid": None,
        "entries": 0,
        "first_seq": None,
        "last_seq": None,
        "head_hash": None,
        "reason": "disabled",
    }


def test_anchor_history_detects_rollback_of_anchor_and_audit_snapshot(tmp_path: Path) -> None:
    private_pem, _public_pem, public_b64 = _key()
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    history_path = tmp_path / "anchor_history.jsonl"
    audit = AuditLog(
        str(path),
        hmac_key="shared",
        anchor_path=str(anchor_path),
        anchor_history_path=str(history_path),
        signing_private_key_pem=private_pem,
        signing_key_id=_key_id(public_b64),
    )
    for i in range(1, 4):
        assert audit.record(_entry(i)) is True

    audit_lines = path.read_text(encoding="utf-8").splitlines()
    anchor3_raw = anchor_path.read_text(encoding="utf-8")
    history_lines = history_path.read_text(encoding="utf-8").splitlines()
    anchor3 = json.loads(anchor3_raw)
    head3 = anchor3["head_hash"]

    # 回到 seq 2 的真实签名锚点 + 截断审计链：锚点本身与 2 行审计链完全一致，只有历史链能发现回滚
    anchor2 = json.loads(history_lines[1])["anchor"]
    path.write_text("\n".join(audit_lines[:2]) + "\n", encoding="utf-8")
    anchor_path.write_text(json.dumps(anchor2, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    rollback = audit.verify()
    assert rollback["valid"] is False
    assert rollback["invalid_entries"] == 0
    assert rollback["checked_lines"] == 2
    assert rollback["anchor"]["valid"] is True
    assert rollback["anchor"]["seq"] == 2
    assert rollback["anchor"]["reason"] == "ok"
    assert rollback["anchor_history"]["valid"] is False
    assert rollback["anchor_history"]["entries"] == 3
    assert rollback["anchor_history"]["last_seq"] == 3
    assert rollback["anchor_history"]["head_hash"] == head3
    assert rollback["anchor_history"]["reason"] == "anchor rollback detected"

    # 恢复完整审计链与当前锚点后重新通过
    path.write_text("\n".join(audit_lines) + "\n", encoding="utf-8")
    anchor_path.write_text(anchor3_raw, encoding="utf-8")
    assert audit.verify()["valid"] is True

    # 只截断历史链尾部：当前锚点仍为 seq 3，历史落后于锚点
    history_path.write_text("\n".join(history_lines[:2]) + "\n", encoding="utf-8")
    truncated_history = audit.verify()
    assert truncated_history["valid"] is False
    assert truncated_history["anchor"]["valid"] is True
    assert truncated_history["anchor_history"]["valid"] is False
    assert truncated_history["anchor_history"]["entries"] == 2
    assert truncated_history["anchor_history"]["reason"] == "anchor history behind anchor"

    # 恢复历史链但截断审计链：当前锚点指向 seq 3，历史链领先于审计链头
    history_path.write_text("\n".join(history_lines) + "\n", encoding="utf-8")
    path.write_text("\n".join(audit_lines[:2]) + "\n", encoding="utf-8")
    ahead = audit.verify()
    assert ahead["valid"] is False
    assert ahead["anchor"]["valid"] is False
    assert ahead["anchor"]["reason"] == "anchor ahead of audit head"
    assert ahead["anchor_history"]["valid"] is False
    assert ahead["anchor_history"]["reason"] == "anchor history ahead of audit head"


def test_anchor_history_missing_and_empty_semantics(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    history_path = tmp_path / "anchor_history.jsonl"

    fresh = AuditLog(
        str(path),
        anchor_path=str(anchor_path),
        anchor_history_path=str(history_path),
    )
    fresh_report = fresh.verify()
    assert fresh_report["valid"] is True
    assert fresh_report["anchor_history"]["exists"] is False
    assert fresh_report["anchor_history"]["valid"] is True
    assert fresh_report["anchor_history"]["reason"] == "empty"

    # 有审计记录但缺少历史文件：应判无效，不能静默当作空历史
    assert fresh.record(_entry(1)) is True
    history_path.unlink()
    missing = fresh.verify()
    assert missing["valid"] is False
    assert missing["anchor"]["valid"] is True
    assert missing["anchor_history"]["exists"] is False
    assert missing["anchor_history"]["valid"] is False
    assert missing["anchor_history"]["reason"] == "anchor history missing"

    # 空历史文件同理
    history_path.write_text("", encoding="utf-8")
    empty = fresh.verify()
    assert empty["valid"] is False
    assert empty["anchor_history"]["valid"] is False
    assert empty["anchor_history"]["reason"] == "anchor history empty"


def test_anchor_history_tamper_and_tail_mismatch(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    history_path = tmp_path / "anchor_history.jsonl"
    audit = AuditLog(str(path), anchor_path=str(anchor_path), anchor_history_path=str(history_path))
    for i in range(1, 4):
        assert audit.record(_entry(i)) is True
    original_lines = history_path.read_text(encoding="utf-8").splitlines()

    # 篡改中间记录但不重算 entry_hash
    entries = [json.loads(line) for line in original_lines]
    entries[1]["anchor"]["head_hash"] = "b" * 64
    tampered_lines = [
        json.dumps(entries[0], ensure_ascii=False, separators=(",", ":")),
        json.dumps(entries[1], ensure_ascii=False, separators=(",", ":")),
        original_lines[2],
    ]
    history_path.write_text("\n".join(tampered_lines) + "\n", encoding="utf-8")
    bad_hash = audit.verify()
    assert bad_hash["valid"] is False
    assert bad_hash["anchor"]["valid"] is True
    assert bad_hash["anchor_history"]["valid"] is False
    assert bad_hash["anchor_history"]["reason"] == "anchor history entry_hash mismatch at line 2"

    # 坏 JSON 行
    history_path.write_text("\n".join([original_lines[0], "{bad json", original_lines[2]]) + "\n", encoding="utf-8")
    bad_json = audit.verify()
    assert bad_json["valid"] is False
    assert bad_json["anchor_history"]["valid"] is False
    assert bad_json["anchor_history"]["reason"] == "anchor history invalid JSON at line 2"

    # 重算 entry_hash 改最后一条的 head_hash：历史链自洽但与当前锚点头哈希不一致
    entries = [json.loads(line) for line in original_lines]
    entries[2]["anchor"]["head_hash"] = "c" * 64
    entries[2]["entry_hash"] = _compute_entry_hash(entries[2], "")
    rewritten_lines = [
        json.dumps(entries[0], ensure_ascii=False, separators=(",", ":")),
        json.dumps(entries[1], ensure_ascii=False, separators=(",", ":")),
        json.dumps(entries[2], ensure_ascii=False, separators=(",", ":")),
    ]
    history_path.write_text("\n".join(rewritten_lines) + "\n", encoding="utf-8")
    head_mismatch = audit.verify()
    assert head_mismatch["valid"] is False
    assert head_mismatch["anchor_history"]["valid"] is False
    assert head_mismatch["anchor_history"]["reason"] == "anchor history head mismatch"

    # 只改 updated_at 并重算哈希：seq/head 相同但不是当前锚点快照
    entries = [json.loads(line) for line in original_lines]
    entries[2]["anchor"]["updated_at"] = "2000-01-01T00:00:00.000Z"
    entries[2]["entry_hash"] = _compute_entry_hash(entries[2], "")
    tail_lines = [
        json.dumps(entries[0], ensure_ascii=False, separators=(",", ":")),
        json.dumps(entries[1], ensure_ascii=False, separators=(",", ":")),
        json.dumps(entries[2], ensure_ascii=False, separators=(",", ":")),
    ]
    history_path.write_text("\n".join(tail_lines) + "\n", encoding="utf-8")
    tail_mismatch = audit.verify()
    assert tail_mismatch["valid"] is False
    assert tail_mismatch["anchor_history"]["valid"] is False
    assert tail_mismatch["anchor_history"]["reason"] == "anchor history tail mismatch"


def test_anchor_history_append_failure_and_config_errors(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    history_dir = tmp_path / "history_as_dir"
    history_dir.mkdir()
    audit = AuditLog(str(path), anchor_path=str(anchor_path), anchor_history_path=str(history_dir))
    assert audit.record(_entry(1)) is False
    state = audit.status()
    assert state["healthy"] is False
    assert state["anchor_history_configured"] is True
    assert state["anchor_writes"] == 0
    assert state["anchor_failures"] == 1
    assert state["records_written"] == 1
    assert state["consecutive_failures"] == 1
    assert "anchor history write failed" in (state["last_error"] or "")
    assert path.exists() and len(path.read_text(encoding="utf-8").splitlines()) == 1
    assert anchor_path.exists()
    bad = audit.verify()
    assert bad["valid"] is False
    assert bad["anchor"]["valid"] is True
    assert bad["anchor_history"]["valid"] is False
    assert bad["anchor_history"]["reason"] == "anchor history read failed"

    # 配置历史链但未配置锚点：配置错误并拒绝写入
    no_anchor = AuditLog(
        str(tmp_path / "no_anchor.jsonl"),
        anchor_history_path=str(tmp_path / "no_anchor_history.jsonl"),
    )
    assert no_anchor.record(_entry(1)) is False
    no_anchor_state = no_anchor.status()
    assert no_anchor_state["healthy"] is False
    assert no_anchor_state["write_failures"] == 1
    assert no_anchor_state["last_error"] == "AUDIT_ANCHOR_HISTORY_PATH requires AUDIT_ANCHOR_PATH"
    assert not (tmp_path / "no_anchor.jsonl").exists()
    no_anchor_report = no_anchor.verify()
    assert no_anchor_report["valid"] is False
    assert no_anchor_report["anchor_history"]["valid"] is False
    assert no_anchor_report["anchor_history"]["reason"] == "anchor history configuration invalid"

    # 历史文件与审计日志同路径：配置错误并拒绝写入
    collision_path = tmp_path / "collision.jsonl"
    collision = AuditLog(
        str(collision_path),
        anchor_path=str(tmp_path / "collision_anchor.json"),
        anchor_history_path=str(collision_path),
    )
    assert collision.record(_entry(1)) is False
    collision_state = collision.status()
    assert collision_state["healthy"] is False
    assert "must differ from AUDIT_LOG_PATH and AUDIT_ANCHOR_PATH" in (collision_state["last_error"] or "")
    assert not collision_path.exists()


def test_anchor_history_via_api_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    audit_path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "api_anchor.json"
    history_path = tmp_path / "api_anchor_history.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("AUDIT_ANCHOR_PATH", str(anchor_path))
    monkeypatch.setenv("AUDIT_ANCHOR_HISTORY_PATH", str(history_path))
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "测试"}).status_code == 200
        verify = client.get(VERIFY_URL).json()["data"]
        assert verify["valid"] is True
        assert verify["anchor_history"]["configured"] is True
        assert verify["anchor_history"]["exists"] is True
        assert verify["anchor_history"]["valid"] is True
        assert verify["anchor_history"]["entries"] == 1
        assert verify["anchor_history"]["reason"] == "ok"
        status = client.get(STATUS_URL).json()["data"]
        assert status["anchor_history_configured"] is True
        metrics = client.get(METRICS_URL).text
        assert "ecommerce_compliance_audit_anchor_history_configured 1" in metrics
        exported = client.get(EXPORT_URL).json()["data"]
        assert exported["manifest"]["anchor_history"] == verify["anchor_history"]
    assert len(_read_jsonl(history_path)) == 1


def test_anchor_history_with_concurrent_writers(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    anchor_path = tmp_path / "anchor.json"
    history_path = tmp_path / "anchor_history.jsonl"
    first = AuditLog(
        str(path),
        hmac_key="shared",
        max_bytes=1,
        anchor_path=str(anchor_path),
        anchor_history_path=str(history_path),
    )
    second = AuditLog(
        str(path),
        hmac_key="shared",
        max_bytes=1,
        anchor_path=str(anchor_path),
        anchor_history_path=str(history_path),
    )
    errors: list[BaseException] = []

    def writer(log: AuditLog, start: int) -> None:
        try:
            for i in range(start, start + 4):
                assert log.record(_entry(i)) is True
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
    assert report["valid"] is True
    assert report["checked_lines"] == 8
    assert report["anchor"]["seq"] == 8
    assert report["anchor_history"]["valid"] is True
    assert report["anchor_history"]["entries"] == 8
    assert report["anchor_history"]["last_seq"] == 8
    entries = _read_jsonl(history_path)
    assert [e["history_seq"] for e in entries] == list(range(1, 9))
    assert [e["anchor"]["seq"] for e in entries] == list(range(1, 9))