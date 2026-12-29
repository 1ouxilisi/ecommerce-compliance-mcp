"""v0.5.21 见证历史分段清单侧车签名测试。"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.audit import AuditLog, utc_now

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "fetch_audit_checkpoint.py"
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v521", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)


@pytest.fixture(autouse=True)
def _clean_witness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"witness-manifest-sig-{index}",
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


def _key() -> tuple[str, str, str, str]:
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
    key_id = f"ed25519:{hashlib.sha256(raw).hexdigest()[:16]}"
    return private_pem, public_pem, public_b64, key_id


@contextmanager
def _serve_checkpoint(state: dict[str, Any]) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.headers.get("X-API-Key") != "key-admin":
                status, payload = 401, {"code": 1004, "msg": "unauthorized", "data": None}
            else:
                status, payload = 200, {"code": 0, "msg": "success", "data": state["doc"]}
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _advance(audit: AuditLog, state: dict[str, Any], next_index: int, count: int = 2) -> int:
    for index in range(next_index, next_index + count):
        assert audit.record(_entry(index)) is True
    state["doc"] = audit.export_checkpoint("witness-manifest-sig-test")
    return next_index + count


def _args(
    base: str,
    primary: Path,
    mirror: Path,
    private_path: Path,
    anchor: Path,
    *,
    max_records: int = 2,
    public_path: Path | None = None,
) -> list[str]:
    args = [
        "--url",
        base,
        "--api-key",
        "key-admin",
        "--out-dir",
        str(primary),
        "--mirror-dir",
        str(mirror),
        "--hmac-key",
        "witness-manifest-sig-secret",
        "--witness-signing-key",
        str(private_path),
        "--witness-anchor",
        str(anchor),
        "--witness-history-max-records",
        str(max_records),
    ]
    if public_path is not None:
        args.extend(["--witness-public-key", str(public_path)])
    return args


def _collect(
    base: str,
    primary: Path,
    mirror: Path,
    private_path: Path,
    anchor: Path,
    capsys: pytest.CaptureFixture[str],
    *,
    max_records: int = 2,
) -> dict[str, Any]:
    args = _args(base, primary, mirror, private_path, anchor, max_records=max_records)
    if not anchor.exists():
        args.append("--witness-anchor-bootstrap")
    assert collector.main(args) == 0
    return json.loads(capsys.readouterr().out)


def _sig_path(archive: Path) -> Path:
    return archive / collector.WITNESS_HISTORY_MANIFEST_SIG_NAME


def _manifest_path(archive: Path) -> Path:
    return archive / collector.WITNESS_HISTORY_MANIFEST_NAME


def test_manifest_signature_verify_tamper_revoke_and_wrong_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-manifest-sig-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    private_pem, public_pem, _, key_id = _key()
    other_pem, other_pub, _, _ = _key()
    private_path = tmp_path / "private.pem"
    private_path.write_text(private_pem, encoding="utf-8")
    other_path = tmp_path / "other.pem"
    other_path.write_text(other_pem, encoding="utf-8")
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(state) as base:
        summary = _collect(base, primary, mirror, private_path, anchor, capsys)
        for _ in range(2):
            next_index = _advance(audit, state, next_index)
            summary = _collect(base, primary, mirror, private_path, anchor, capsys)

        assert summary["witness"]["history_manifest_present"] is True
        assert summary["witness"]["history_manifest_signed"] is True
        assert summary["witness"]["history_manifest_signature_key_id"] == key_id
        sig_path = _sig_path(primary)
        mirror_sig_path = _sig_path(mirror)
        assert sig_path.read_bytes() == mirror_sig_path.read_bytes()
        sig_doc = json.loads(sig_path.read_text(encoding="utf-8"))
        assert sig_doc["manifest_sig_version"] == 1
        assert sig_doc["manifest_sha256"] == hashlib.sha256(
            _manifest_path(primary).read_bytes()
        ).hexdigest()

        anchor_doc = json.loads(anchor.read_text(encoding="utf-8"))

        def verify(keys: list[str] | None = None, revoked: list[str] | None = None) -> dict[str, Any]:
            return collector.verify_archive(
                primary,
                mirror_dirs=[mirror],
                hmac_key=secret,
                witness_public_keys=[public_pem] if keys is None else keys,
                witness_revoked_key_ids=revoked or [],
                witness_anchors=[anchor_doc],
            )

        good_manifest = _manifest_path(primary).read_bytes()
        good_sig = sig_path.read_bytes()

        report = verify()
        assert report["valid"] is True
        assert report["witness_history_manifest_signed"] is True
        assert report["witness_history_manifest_signature_verified"] is True
        assert report["witness_history_manifest_signature_key_id"] == key_id
        assert all(
            item["witness_history_manifest_signature_verified"] is True
            for item in report["archives"]
        )

        # manifest 字段被改且保持合法 JSON：签名摘要不匹配，两份副本均失败关闭
        tampered = json.loads(good_manifest.decode("utf-8"))
        tampered["updated_at"] = "2000-01-01T00:00:00Z"
        tampered_bytes = (
            collector._canonical_json(tampered) + "\n"
        ).encode("utf-8")
        _manifest_path(primary).write_bytes(tampered_bytes)
        _manifest_path(mirror).write_bytes(tampered_bytes)
        tampered_report = verify()
        assert tampered_report["valid"] is False
        assert tampered_report["witness_history_manifest_signature_verified"] is False
        assert any(
            "witness_history_manifest.sig: witness history manifest sha256 mismatch" in e
            for e in tampered_report["errors"]
        )
        _manifest_path(primary).write_bytes(good_manifest)
        _manifest_path(mirror).write_bytes(good_manifest)

        # 侧车签名 JSON 篡改：结构合法但 Ed25519 验签失败
        bad_sig = json.loads(good_sig.decode("utf-8"))
        raw_sig = bytearray(base64.b64decode(bad_sig["signature"]))
        raw_sig[0] ^= 0x01
        bad_sig["signature"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
        bad_sig_bytes = (collector._canonical_json(bad_sig) + "\n").encode("utf-8")
        sig_path.write_bytes(bad_sig_bytes)
        mirror_sig_path.write_bytes(bad_sig_bytes)
        bad_sig_report = verify()
        assert bad_sig_report["valid"] is False
        assert any(
            "witness history manifest signature: witness history manifest signature invalid" in e
            for e in bad_sig_report["errors"]
        )
        sig_path.write_bytes(good_sig)
        mirror_sig_path.write_bytes(good_sig)

        # 侧车签名缺失：离线校验失败关闭
        sig_path.unlink()
        mirror_sig_path.unlink()
        missing_report = verify()
        assert missing_report["valid"] is False
        assert any(
            "witness_history_manifest.sig: witness history manifest signature missing" in e
            for e in missing_report["errors"]
        )
        sig_path.write_bytes(good_sig)
        mirror_sig_path.write_bytes(good_sig)

        # 仅信任错误公钥：清单签名密钥不匹配
        wrong_key_report = verify(keys=[other_pub])
        assert wrong_key_report["valid"] is False
        assert any(
            "witness history manifest signing key mismatch" in e
            for e in wrong_key_report["errors"]
        )

        # 吊销清单签名 key：失败关闭
        revoked_report = verify(revoked=[key_id])
        assert revoked_report["valid"] is False
        assert any(
            "witness history manifest signature: witness history manifest signing key revoked" in e
            for e in revoked_report["errors"]
        )

        # 非规范字节：即便 JSON 等价也失败关闭
        sig_path.write_bytes(good_sig + b" ")
        noncanonical_report = verify()
        assert noncanonical_report["valid"] is False
        assert any(
            "witness_history_manifest.sig: non-canonical JSON bytes" in e
            for e in noncanonical_report["errors"]
        )
        sig_path.write_bytes(good_sig)

        # 单副本缺失侧车：跨副本校验失败；下一次采集自动补签并恢复一致
        mirror_sig_path.unlink()
        mirror_missing = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_doc],
        )
        assert mirror_missing["valid"] is False
        assert any(
            "mirror]" in e and "witness history manifest signature missing" in e
            for e in mirror_missing["errors"]
        )
        repaired = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert repaired["witness"]["history_manifest_signed"] is True
        assert _sig_path(primary).read_bytes() == _sig_path(mirror).read_bytes()
        restored = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[json.loads(anchor.read_text(encoding="utf-8"))],
        )
        assert restored["valid"] is True
        assert restored["witness_history_manifest_signature_verified"] is True


def test_unsigned_manifest_migration_and_ingest_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-manifest-sig-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    private_pem, public_pem, _, _ = _key()
    private_path = tmp_path / "private.pem"
    private_path.write_text(private_pem, encoding="utf-8")
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(state) as base:
        _collect(base, primary, mirror, private_path, anchor, capsys)
        _collect(base, primary, mirror, private_path, anchor, capsys)
        third = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert third["witness"]["history_manifest_present"] is True
        assert third["witness"]["history_manifest_signed"] is True

        # 模拟 v0.5.20 无侧车签名归档：离线校验与下一次采集不同处理
        _sig_path(primary).unlink()
        _sig_path(mirror).unlink()
        legacy_sig_missing = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[json.loads(anchor.read_text(encoding="utf-8"))],
        )
        assert legacy_sig_missing["valid"] is False
        assert legacy_sig_missing["witness_history_manifest_signature_verified"] is False
        assert all(
            "witness history manifest signature missing" in error
            for error in legacy_sig_missing["errors"]
        )

        # 下一次采集（即使检查点未变化）自动补签清单并同步两副本
        next_index = _advance(audit, state, next_index)
        migrated = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert migrated["witness"]["history_manifest_signed"] is True
        assert _sig_path(primary).exists() and _sig_path(mirror).exists()
        migrated_report = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[json.loads(anchor.read_text(encoding="utf-8"))],
        )
        assert migrated_report["valid"] is True
        assert migrated_report["witness_history_manifest_signature_verified"] is True

        # 既有非法侧车签名在采集写入前失败关闭，不推进归档
        good_sig = _sig_path(mirror).read_bytes()
        bad_sig = json.loads(good_sig.decode("utf-8"))
        raw_sig = bytearray(base64.b64decode(bad_sig["signature"]))
        raw_sig[0] ^= 0x01
        bad_sig["signature"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
        _sig_path(mirror).write_bytes(
            (collector._canonical_json(bad_sig) + "\n").encode("utf-8")
        )
        before_rows = len((primary / collector.INDEX_NAME).read_text(encoding="utf-8").splitlines())
        next_index = _advance(audit, state, next_index)
        code = collector.main(
            _args(base, primary, mirror, private_path, anchor)
        )
        captured = capsys.readouterr()
        assert code == 1
        assert "witness history manifest signature" in captured.out
        after_rows = len((primary / collector.INDEX_NAME).read_text(encoding="utf-8").splitlines())
        assert after_rows == before_rows
        _sig_path(mirror).write_bytes(good_sig)


def test_manifest_signature_file_without_manifest_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-manifest-sig-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    _advance(audit, state, 1)
    private_pem, public_pem, _, _ = _key()
    private_path = tmp_path / "private.pem"
    private_path.write_text(private_pem, encoding="utf-8")
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(state) as base:
        summary = _collect(
            base, primary, mirror, private_path, anchor, capsys, max_records=0
        )
        assert summary["witness"]["history_manifest_present"] is False
        assert summary["witness"]["history_manifest_signed"] is False
        assert not _sig_path(primary).exists()
        _sig_path(primary).write_text("{}\n", encoding="utf-8")
        report = collector.verify_archive(
            primary,
            hmac_key=secret,
            witness_public_keys=[public_pem],
        )
        assert report["valid"] is False
        assert any(
            "witness_history_manifest.sig: witness history manifest signature exists without manifest" in e
            for e in report["errors"]
        )