"""v0.5.22 外部见证锚点嵌入 Ed25519 签名测试。"""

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
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v522", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)


@pytest.fixture(autouse=True)
def _clean_witness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"witness-anchor-sig-{index}",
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
    state["doc"] = audit.export_checkpoint("witness-anchor-sig-test")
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
    revoked: str = "",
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
        "witness-anchor-sig-secret",
        "--witness-signing-key",
        str(private_path),
        "--witness-anchor",
        str(anchor),
        "--witness-history-max-records",
        str(max_records),
    ]
    if public_path is not None:
        args.extend(["--witness-public-key", str(public_path)])
    if revoked:
        args.extend(["--witness-revoked-key-id", revoked])
    return args


def _collect(
    base: str,
    primary: Path,
    mirror: Path,
    private_path: Path,
    anchor: Path,
    capsys: pytest.CaptureFixture[str],
    **kwargs: Any,
) -> dict[str, Any]:
    args = _args(base, primary, mirror, private_path, anchor, **kwargs)
    if not anchor.exists():
        args.append("--witness-anchor-bootstrap")
    assert collector.main(args) == 0
    return json.loads(capsys.readouterr().out)


def _write_anchor(anchor: Path, doc: dict[str, Any]) -> None:
    anchor.write_bytes((collector._canonical_json(doc) + "\n").encode("utf-8"))


def test_signed_anchor_verify_tamper_revoke_and_wrong_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-anchor-sig-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    private_pem, public_pem, public_b64, key_id = _key()
    other_pem, other_pub, _, _ = _key()
    private_path = tmp_path / "private.pem"
    private_path.write_text(private_pem, encoding="utf-8")
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    anchor_history_path = tmp_path / "anchor-history.jsonl"
    with _serve_checkpoint(state) as base:
        _collect(base, primary, mirror, private_path, anchor, capsys)
        next_index = _advance(audit, state, next_index)
        _collect(base, primary, mirror, private_path, anchor, capsys)
        anchor_doc = json.loads(anchor.read_text(encoding="utf-8"))
        assert anchor_doc["anchor_version"] == 1
        assert anchor_doc["anchor_signature_version"] == 1
        assert anchor_doc["witness_key_id"] == key_id
        assert anchor_doc["witness_public_key"] == public_b64
        assert anchor_doc["signed_at"] == anchor_doc["updated_at"]
        assert len(base64.b64decode(anchor_doc["signature"])) == 64
        assert anchor_doc["witness_seq"] == 2
        assert anchor_history_path.exists() is False

        def verify(keys: list[str] | None = None, revoked: list[str] | None = None) -> dict[str, Any]:
            return collector.verify_archive(
                primary,
                mirror_dirs=[mirror],
                hmac_key=secret,
                witness_public_keys=[public_pem] if keys is None else keys,
                witness_revoked_key_ids=revoked or [],
                witness_anchors=[anchor_doc],
            )

        good_anchor = anchor.read_bytes()
        report = verify()
        assert report["valid"] is True
        assert report["witness_anchor_signed"] is True
        assert report["witness_anchor_signature_verified"] is True
        assert report["witness_anchor_signature_key_ids"] == [key_id]
        assert report["witness_anchor_reports"][0]["signature_verified"] is True
        assert report["witness_anchor_reports"][0]["witness_key_id"] == key_id
        assert all(
            item["witness_anchor_signed"] is True
            and item["witness_anchor_signature_verified"] is True
            and item["witness_anchor_signature_key_ids"] == [key_id]
            for item in report["archives"]
        )

        # 锚点字段篡改：签名覆盖全部字段，验签失败关闭
        tampered = dict(anchor_doc)
        tampered["updated_at"] = "2000-01-01T00:00:00Z"
        _write_anchor(anchor, tampered)
        tampered_doc = json.loads(anchor.read_text(encoding="utf-8"))
        tampered_report = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[tampered_doc],
        )
        assert tampered_report["valid"] is False
        assert tampered_report["witness_anchor_signature_verified"] is False
        assert tampered_report["witness_anchor_verified"] is False
        assert any(
            "witness anchor 1: witness anchor signature invalid" in e
            for e in tampered_report["errors"]
        )
        anchor.write_bytes(good_anchor)

        # 签名本身被篡改
        bad_sig = dict(anchor_doc)
        raw_signature = bytearray(base64.b64decode(bad_sig["signature"]))
        raw_signature[0] ^= 0x01
        bad_sig["signature"] = base64.b64encode(bytes(raw_signature)).decode("ascii")
        assert collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[bad_sig],
        )["witness_anchor_signature_verified"] is False

        # 仅信任错误公钥
        wrong_key = verify(keys=[other_pub])
        assert wrong_key["valid"] is False
        assert any(
            "witness anchor signing key mismatch" in e for e in wrong_key["errors"]
        )

        # 吊销锚点签名 key
        revoked = verify(revoked=[key_id])
        assert revoked["valid"] is False
        assert any(
            "witness anchor signing key revoked" in e for e in revoked["errors"]
        )

        # 未提供可信见证公钥
        no_key = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_anchors=[anchor_doc],
        )
        assert no_key["valid"] is False
        assert any(
            "witness anchor signing key unavailable" in e for e in no_key["errors"]
        )

        # 旧密钥签名锚点在轮换后的多公钥信任下仍可验证
        rotated = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[other_pub, public_pem],
            witness_anchors=[anchor_doc],
        )
        assert rotated["valid"] is True
        assert rotated["witness_anchor_signature_verified"] is True


def test_legacy_unsigned_anchor_migration_and_preflight_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-anchor-sig-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    private_pem, public_pem, _, key_id = _key()
    private_path = tmp_path / "private.pem"
    private_path.write_text(private_pem, encoding="utf-8")
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(state) as base:
        _collect(base, primary, mirror, private_path, anchor, capsys)
        next_index = _advance(audit, state, next_index)
        second = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert second["witness"]["witness_seq"] == 2
        signed_doc = json.loads(anchor.read_text(encoding="utf-8"))
        assert signed_doc["anchor_signature_version"] == 1

        # 模拟 v0.5.21 无签名锚点：verify-only 严格失败关闭
        legacy_doc = {
            key: value
            for key, value in signed_doc.items()
            if key not in collector._ANCHOR_SIGNATURE_FIELDS
        }
        _write_anchor(anchor, legacy_doc)
        legacy_verify = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[json.loads(anchor.read_text(encoding="utf-8"))],
        )
        assert legacy_verify["valid"] is False
        assert legacy_verify["witness_anchor_signed"] is False
        assert legacy_verify["witness_anchor_signature_verified"] is False
        assert any(
            "witness anchor 1: witness anchor signature missing" in e
            for e in legacy_verify["errors"]
        )

        # 下一次采集（检查点未变化）接受旧锚点并自动补签，写入新见证
        migrated = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert migrated["witness"]["witness_seq"] == 3
        migrated_doc = json.loads(anchor.read_text(encoding="utf-8"))
        assert migrated_doc["anchor_signature_version"] == 1
        assert migrated_doc["witness_seq"] == 3
        assert migrated_doc["witness_key_id"] == key_id
        migrated_verify = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[migrated_doc],
        )
        assert migrated_verify["valid"] is True
        assert migrated_verify["witness_anchor_signature_verified"] is True

        # 已签名锚点被篡改：采集预检失败，归档、锚点与见证序号都不推进
        good_anchor = anchor.read_bytes()
        tampered = dict(migrated_doc)
        tampered["witness_seq"] = 1
        _write_anchor(anchor, tampered)
        tampered_anchor_bytes = anchor.read_bytes()
        archive_before = (
            (primary / collector.INDEX_NAME).read_bytes(),
            (primary / collector.WITNESS_NAME).read_bytes(),
            (primary / collector.WITNESS_HISTORY_NAME).read_bytes(),
        )
        assert collector.main(_args(base, primary, mirror, private_path, anchor)) == 1
        error = json.loads(capsys.readouterr().out)
        assert error["status"] == "error"
        assert "witness anchor signature invalid" in error["error"]
        assert (
            (primary / collector.INDEX_NAME).read_bytes(),
            (primary / collector.WITNESS_NAME).read_bytes(),
            (primary / collector.WITNESS_HISTORY_NAME).read_bytes(),
        ) == archive_before
        assert anchor.read_bytes() == tampered_anchor_bytes
        anchor.write_bytes(good_anchor)

        # 不完整签名材料：结构失败关闭
        partial = dict(migrated_doc)
        partial.pop("signature")
        partial_verify = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[partial],
        )
        assert partial_verify["valid"] is False
        assert any(
            "witness anchor 1: witness anchor signature malformed" in e
            for e in partial_verify["errors"]
        )

        wrong_version = dict(migrated_doc)
        wrong_version["anchor_signature_version"] = 99
        wrong_version_verify = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[wrong_version],
        )
        assert wrong_version_verify["valid"] is False
        assert any(
            "unsupported anchor_signature_version: 99" in e
            for e in wrong_version_verify["errors"]
        )