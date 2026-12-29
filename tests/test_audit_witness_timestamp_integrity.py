"""v0.5.24 见证/锚点/清单时间戳严格校验与单调回滚保护测试。"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import shutil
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
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v524", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)


@pytest.fixture(autouse=True)
def _clean_witness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"witness-timestamp-{index}",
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


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


@contextmanager
def _serve_checkpoint(provider: Any) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            status, payload = provider(self)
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


def _fetch_provider(state: dict[str, Any]) -> Any:
    def provider(handler: BaseHTTPRequestHandler) -> tuple[int, dict[str, Any]]:
        if handler.headers.get("X-API-Key") != "key-admin":
            return 401, {"code": 1004, "msg": "unauthorized", "data": None}
        return 200, {"code": 0, "msg": "success", "data": state["doc"]}

    return provider


def _restore(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst)


def _advance(audit: AuditLog, state: dict[str, Any], next_index: int, count: int = 2) -> int:
    for index in range(next_index, next_index + count):
        assert audit.record(_entry(index)) is True
    state["doc"] = audit.export_checkpoint("witness-timestamp-test")
    return next_index + count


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
        "witness-timestamp-secret",
        "--witness-signing-key",
        str(private_path),
        "--witness-anchor",
        str(anchor),
        "--witness-history-max-records",
        str(max_records),
    ]
    if not anchor.exists():
        args.append("--witness-anchor-bootstrap")
    assert collector.main(args) == 0
    return json.loads(capsys.readouterr().out)


def _signed_anchor(doc: dict[str, Any], signer: dict[str, Any]) -> dict[str, Any]:
    payload = {key: value for key, value in doc.items() if key != "signature"}
    doc["signature"] = base64.b64encode(
        signer["private_key"].sign(collector._canonical_json(payload).encode("utf-8"))
    ).decode("ascii")
    return doc


def test_witness_timestamp_format_history_monotonic_and_write_rollback_guards(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-timestamp-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    private_pem, public_pem, _, _ = _key()
    private_path = _write(tmp_path / "private.pem", private_pem)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(_fetch_provider(state)) as base:
        _collect(base, primary, mirror, private_path, anchor, capsys, max_records=0)
        next_index = _advance(audit, state, next_index)
        _collect(base, primary, mirror, private_path, anchor, capsys, max_records=0)

    # 严格 UTC 格式：只接受 Z 结尾、合法日历时间与最多 6 位小数秒
    assert collector._parse_utc_timestamp("2026-12-24T10:17:15.693517Z", "t").tzinfo
    for bad in (
        "2026-12-24T10:17:15+08:00",
        "2026-12-24 10:17:15Z",
        "2026-13-40T00:00:00Z",
        "2026-12-24T10:17:15.1234567Z",
        "",
        None,
    ):
        with pytest.raises(collector.CheckpointError, match="malformed"):
            collector._parse_utc_timestamp(bad, "witness witnessed_at")

    scan = collector._scan_archive(primary)
    signer = collector.load_witness_signer(private_path)
    with pytest.raises(collector.CheckpointError, match="witness witnessed_at malformed"):
        collector._build_witness_doc(
            scan["rows"][0],
            signer,
            witnessed_at="2026-12-24T10:00:00+08:00",
        )

    # 写入阶段拒绝采集器时钟回滚：显式更早 witnessed_at 不落盘
    before = {
        name: (primary / name).read_bytes()
        for name in (
            collector.WITNESS_NAME,
            collector.WITNESS_HISTORY_NAME,
            collector.LATEST_NAME,
        )
    }
    items = [
        {
            "out_dir": str(primary),
            "rows": scan["rows"],
            "history": scan["history"],
            "history_manifest": scan["history_manifest"],
        }
    ]
    with pytest.raises(collector.CheckpointError, match="witness history timestamp rollback detected"):
        collector._write_witness_for_items(
            items,
            signer,
            witnessed_at="2000-01-01T00:00:00Z",
            anchor_paths=[str(anchor)],
            trust_public_keys=[public_pem],
        )
    assert {
        name: (primary / name).read_bytes()
        for name in (
            collector.WITNESS_NAME,
            collector.WITNESS_HISTORY_NAME,
            collector.LATEST_NAME,
        )
    } == before

    # 准备锚点阶段拒绝新锚点时间早于既有锚点
    new_doc = {
        "witness_seq": 3,
        "witnessed_at": "2000-01-01T00:00:00Z",
        "archive_seq": 2,
        "entry_hash": "b" * 64,
    }
    with pytest.raises(collector.CheckpointError, match="witness anchor timestamp rollback detected"):
        collector._prepare_witness_anchors(
            [str(anchor)],
            scan["history"],
            new_doc,
            "2000-01-01T00:00:00Z",
            signer=signer,
            trust_public_keys=[public_pem],
        )

    # 历史链时间戳回退：记录签名/哈希链仍有效，但 verify-only 失败关闭
    rollback_archive = tmp_path / "history-rollback"
    _restore(primary, rollback_archive)
    record1 = collector._build_witness_doc(
        scan["rows"][0],
        signer,
        witnessed_at="2026-12-24T10:00:00Z",
        witness_seq=1,
        prev_witness_hash=collector.GENESIS_HASH,
    )
    record2 = collector._build_witness_doc(
        scan["rows"][1],
        signer,
        witnessed_at="2026-12-24T09:00:00Z",
        witness_seq=2,
        prev_witness_hash=collector._witness_record_hash(record1),
    )
    (rollback_archive / collector.WITNESS_HISTORY_NAME).write_bytes(
        collector._history_segment_bytes([record1, record2])
    )
    (rollback_archive / collector.WITNESS_NAME).write_bytes(
        collector._serialize_witness(record2)
    )
    rolled_back = collector.verify_archive(
        rollback_archive,
        hmac_key=secret,
        witness_public_keys=[public_pem],
    )
    assert rolled_back["valid"] is False
    assert rolled_back["witness_history_verified"] is False
    assert any(
        "witness history entry 2: witness history timestamp rollback detected" in error
        for error in rolled_back["errors"]
    )


def test_anchor_manifest_timestamp_binding_and_strict_structure_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-timestamp-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    private_pem, public_pem, _, _ = _key()
    private_path = _write(tmp_path / "private.pem", private_pem)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(_fetch_provider(state)) as base:
        _collect(base, primary, mirror, private_path, anchor, capsys)
        for _ in range(2):
            next_index = _advance(audit, state, next_index)
            _collect(base, primary, mirror, private_path, anchor, capsys)

    scan = collector._scan_archive(primary)
    history_docs = scan["history"]
    manifest_doc = scan["history_manifest"]
    anchor_doc = json.loads(anchor.read_text(encoding="utf-8"))
    signer = collector.load_witness_signer(private_path)
    assert manifest_doc is not None

    # 锚点结构与侧车/锚点签名结构：非法时间格式直接失败
    with pytest.raises(
        collector.CheckpointError, match="witness history manifest updated_at malformed"
    ):
        collector._validate_history_segment_manifest(
            {**manifest_doc, "updated_at": "2026-12-24 00:00:00"}
        )
    with pytest.raises(
        collector.CheckpointError, match="witness anchor updated_at malformed"
    ):
        collector._validate_witness_anchor_structure(
            {**anchor_doc, "updated_at": "2026-12-24T10:00:00+08:00"}
        )
    with pytest.raises(
        collector.CheckpointError, match="witness anchor signature signed_at malformed"
    ):
        collector._validate_witness_anchor_signature_structure(
            {**anchor_doc, "signed_at": "2026/12/24"}
        )

    # 1) 锚点签名有效且 signed_at==updated_at，但 updated_at 不等于对应历史记录时间
    rec2 = history_docs[1]
    bad_ts_anchor = collector._build_signed_witness_anchor(
        {
            "anchor_version": 1,
            "updated_at": "2020-01-01T00:00:00Z",
            "witness_seq": 2,
            "witness_hash": collector._witness_record_hash(rec2),
            "archive_seq": rec2["archive_seq"],
            "entry_hash": rec2["entry_hash"],
        },
        signer,
        "2020-01-01T00:00:00Z",
    )
    assert collector._verify_witness_anchor_signature(
        bad_ts_anchor, public_keys=[public_pem]
    )["signature_verified"] is True
    bad_ts_path = tmp_path / "bad-ts-anchor.json"
    bad_ts_path.write_text(
        collector._canonical_json(bad_ts_anchor) + "\n", encoding="utf-8"
    )
    with pytest.raises(collector.CheckpointError, match="witness anchor timestamp mismatch"):
        collector._preflight_witness_anchor_files(
            [str(bad_ts_path)], history_docs, witness_public_keys=[public_pem]
        )
    bad_ts_report = collector.verify_archive(
        primary,
        mirror_dirs=[mirror],
        hmac_key=secret,
        witness_public_keys=[public_pem],
        witness_anchors=[bad_ts_anchor],
    )
    assert bad_ts_report["valid"] is False
    assert any(
        "witness anchor timestamp mismatch at seq 2" in error
        for error in bad_ts_report["errors"]
    )

    # 2) 锚点签名有效但 signed_at != updated_at：失败关闭
    bad_sig_anchor = dict(anchor_doc)
    bad_sig_anchor["signed_at"] = "2020-01-01T00:00:00Z"
    _signed_anchor(bad_sig_anchor, signer)
    with pytest.raises(
        collector.CheckpointError, match="witness anchor signature signed_at mismatch"
    ):
        collector._verify_witness_anchor_signature(bad_sig_anchor, public_keys=[public_pem])
    bad_sig_report = collector.verify_archive(
        primary,
        mirror_dirs=[mirror],
        hmac_key=secret,
        witness_public_keys=[public_pem],
        witness_anchors=[bad_sig_anchor],
    )
    assert bad_sig_report["valid"] is False
    assert any(
        "witness anchor signature signed_at mismatch" in error
        for error in bad_sig_report["errors"]
    )

    # 3) 清单侧车签名时间早于清单更新时间：签名有效也拒绝
    sig_order_dir = tmp_path / "manifest-sig-order"
    _restore(primary, sig_order_dir)
    future_manifest = {**manifest_doc, "updated_at": "2099-01-01T00:00:00Z"}
    future_manifest_bytes = (
        collector._canonical_json(future_manifest) + "\n"
    ).encode("utf-8")
    _, early_sig_bytes = collector._build_history_manifest_signature(
        future_manifest_bytes, signer, "2098-01-01T00:00:00Z"
    )
    (sig_order_dir / collector.WITNESS_HISTORY_MANIFEST_NAME).write_bytes(
        future_manifest_bytes
    )
    (sig_order_dir / collector.WITNESS_HISTORY_MANIFEST_SIG_NAME).write_bytes(
        early_sig_bytes
    )
    sig_order_report = collector.verify_archive(
        sig_order_dir,
        hmac_key=secret,
        witness_public_keys=[public_pem],
        witness_anchors=[anchor_doc],
    )
    assert sig_order_report["valid"] is False
    assert sig_order_report["witness_history_manifest_signature_verified"] is False
    assert any(
        "witness history manifest signature: signed_at precedes manifest updated_at" in error
        for error in sig_order_report["errors"]
    )

    # 4) 清单更新时间早于最后封存见证记录：失败关闭
    manifest_order_dir = tmp_path / "manifest-time-order"
    _restore(primary, manifest_order_dir)
    old_manifest = {**manifest_doc, "updated_at": "2000-01-01T00:00:00Z"}
    old_manifest_bytes = (collector._canonical_json(old_manifest) + "\n").encode("utf-8")
    _, old_sig_bytes = collector._build_history_manifest_signature(
        old_manifest_bytes, signer, "2000-01-01T00:00:00Z"
    )
    (manifest_order_dir / collector.WITNESS_HISTORY_MANIFEST_NAME).write_bytes(
        old_manifest_bytes
    )
    (manifest_order_dir / collector.WITNESS_HISTORY_MANIFEST_SIG_NAME).write_bytes(
        old_sig_bytes
    )
    manifest_order_report = collector.verify_archive(
        manifest_order_dir,
        hmac_key=secret,
        witness_public_keys=[public_pem],
        witness_anchors=[anchor_doc],
    )
    assert manifest_order_report["valid"] is False
    assert any(
        "witness history manifest updated_at precedes last sealed witness record" in error
        for error in manifest_order_report["errors"]
    )