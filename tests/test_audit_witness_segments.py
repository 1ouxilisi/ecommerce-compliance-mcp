"""v0.5.20 见证历史链分段归档（manifest + 不可变段文件）测试。"""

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
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v520", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)


@pytest.fixture(autouse=True)
def _clean_witness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"witness-segments-{index}",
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


def _lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(keepends=True)


def _advance(audit: AuditLog, state: dict[str, Any], next_index: int, count: int = 2) -> int:
    for index in range(next_index, next_index + count):
        assert audit.record(_entry(index)) is True
    state["doc"] = audit.export_checkpoint("witness-segments-test")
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
    extra: list[str] | None = None,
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
        "witness-segments-secret",
        "--witness-signing-key",
        str(private_path),
        "--witness-anchor",
        str(anchor),
        "--witness-history-max-records",
        str(max_records),
    ]
    if not anchor.exists():
        args.append("--witness-anchor-bootstrap")
    if extra:
        args.extend(extra)
    assert collector.main(args) == 0
    return json.loads(capsys.readouterr().out)


def _segment_path(archive: Path, index: int) -> Path:
    return (
        archive
        / collector.WITNESS_HISTORY_SEGMENTS_DIR
        / collector._history_segment_filename(index)
    )


def test_witness_history_segmentation_rotation_verify_and_rollback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-segments-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    private_pem, public_pem, _, key_id = _key()
    private_path = _write(tmp_path / "private.pem", private_pem)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(_fetch_provider(state)) as base:
        first = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert first["status"] == "stored"
        assert first["witness"]["history_count"] == 1
        assert first["witness"]["history_manifest_present"] is False
        assert first["witness"]["history_segment_count"] == 0
        assert first["witness"]["history_active_count"] == 1
        assert first["witness"]["history_rotated_segments"] == []
        assert not (primary / collector.WITNESS_HISTORY_MANIFEST_NAME).exists()
        assert not (primary / collector.WITNESS_HISTORY_SEGMENTS_DIR).exists()

        next_index = _advance(audit, state, next_index)
        second = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert second["status"] == "stored"
        assert second["witness"]["witness_seq"] == 2
        assert second["witness"]["history_count"] == 2
        assert second["witness"]["history_manifest_present"] is False
        assert second["witness"]["history_segment_count"] == 0
        assert second["witness"]["history_active_count"] == 2
        assert len(_lines(primary / collector.WITNESS_HISTORY_NAME)) == 2

        next_index = _advance(audit, state, next_index)
        third = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert third["status"] == "stored"
        assert third["witness"]["witness_seq"] == 3
        assert third["witness"]["history_count"] == 3
        assert third["witness"]["history_manifest_present"] is True
        assert third["witness"]["history_segment_count"] == 1
        assert third["witness"]["history_sealed_count"] == 2
        assert third["witness"]["history_active_count"] == 1
        assert third["witness"]["history_rotated_segments"] == [1]
        assert third["witness"]["witness_key_id"] == key_id

        manifest_path = primary / collector.WITNESS_HISTORY_MANIFEST_NAME
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["manifest_version"] == 1
        assert manifest["segment_count"] == 1
        assert manifest["sealed_count"] == 2
        assert manifest["last_seq"] == 2
        assert manifest["segments"][0]["file"] == "segment_00000001.jsonl"
        assert manifest["segments"][0]["first_seq"] == 1
        assert manifest["segments"][0]["last_seq"] == 2
        assert manifest["segments"][0]["record_count"] == 2
        seg1 = _segment_path(primary, 1)
        assert seg1.is_file()
        assert len(_lines(seg1)) == 2
        active_lines = _lines(primary / collector.WITNESS_HISTORY_NAME)
        assert len(active_lines) == 1
        latest_witness = json.loads((primary / collector.WITNESS_NAME).read_text(encoding="utf-8"))
        assert active_lines[0] == collector._serialize_witness(latest_witness)
        assert manifest["last_hash"] == collector._witness_record_hash(
            json.loads(_lines(seg1)[-1])
        )
        assert manifest["segments"][0]["sha256"] == hashlib.sha256(
            seg1.read_bytes()
        ).hexdigest()
        for name in (
            collector.WITNESS_NAME,
            collector.WITNESS_HISTORY_NAME,
            collector.WITNESS_HISTORY_MANIFEST_NAME,
            f"{collector.WITNESS_HISTORY_SEGMENTS_DIR}/segment_00000001.jsonl",
        ):
            assert (primary / name).read_bytes() == (mirror / name).read_bytes()

        anchor_doc = json.loads(anchor.read_text(encoding="utf-8"))
        report = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_doc],
        )
        assert report["valid"] is True
        assert report["witness_history_count"] == 3
        assert report["witness_history_verified"] is True
        assert report["witness_history_manifest_present"] is True
        assert report["witness_history_segment_count"] == 1
        assert report["witness_history_sealed_count"] == 2
        assert report["witness_history_active_count"] == 1
        assert report["witness_history_segments_verified"] is True
        assert report["witness_history_consistent"] is True
        assert report["witness_anchor_verified"] is True
        assert report["mirrors_consistent"] is True
        assert report["errors"] == []
        assert all(
            item["witness_history_segment_count"] == 1
            and item["witness_history_segments_verified"] is True
            for item in report["archives"]
        )

        seq3_primary = tmp_path / "seq3-primary"
        seq3_mirror = tmp_path / "seq3-mirror"
        shutil.copytree(primary, seq3_primary)
        shutil.copytree(mirror, seq3_mirror)

        next_index = _advance(audit, state, next_index)
        fourth = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert fourth["witness"]["witness_seq"] == 4
        assert fourth["witness"]["history_count"] == 4
        assert fourth["witness"]["history_segment_count"] == 1
        assert fourth["witness"]["history_sealed_count"] == 2
        assert fourth["witness"]["history_active_count"] == 2
        assert fourth["witness"]["history_rotated_segments"] == []

        next_index = _advance(audit, state, next_index)
        fifth = _collect(base, primary, mirror, private_path, anchor, capsys)
        assert fifth["witness"]["witness_seq"] == 5
        assert fifth["witness"]["history_count"] == 5
        assert fifth["witness"]["history_manifest_present"] is True
        assert fifth["witness"]["history_segment_count"] == 2
        assert fifth["witness"]["history_sealed_count"] == 4
        assert fifth["witness"]["history_active_count"] == 1
        assert fifth["witness"]["history_rotated_segments"] == [2]
        manifest5 = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest5["segment_count"] == 2
        assert manifest5["sealed_count"] == 4
        assert [seg["first_seq"] for seg in manifest5["segments"]] == [1, 3]
        assert [seg["last_seq"] for seg in manifest5["segments"]] == [2, 4]
        assert len(_lines(primary / collector.WITNESS_HISTORY_NAME)) == 1
        assert (
            primary / collector.WITNESS_HISTORY_SEGMENTS_DIR / "segment_00000002.jsonl"
        ).read_bytes() == (
            mirror / collector.WITNESS_HISTORY_SEGMENTS_DIR / "segment_00000002.jsonl"
        ).read_bytes()
        anchor5 = json.loads(anchor.read_text(encoding="utf-8"))
        assert anchor5["witness_seq"] == 5
        report5 = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor5],
        )
        assert report5["valid"] is True
        assert report5["witness_history_count"] == 5
        assert report5["witness_history_segment_count"] == 2
        assert report5["witness_history_sealed_count"] == 4
        assert report5["witness_history_active_count"] == 1
        assert report5["witness_history_segments_verified"] is True
        assert report5["witness_anchor_verified"] is True
        assert report5["mirrors_consistent"] is True

        seq5_primary = tmp_path / "seq5-primary"
        seq5_mirror = tmp_path / "seq5-mirror"
        shutil.copytree(primary, seq5_primary)
        shutil.copytree(mirror, seq5_mirror)

        # 主归档与镜像整体回滚到 seq3 分段快照：锚点 seq5 检出历史下界不足
        _restore(seq3_primary, primary)
        _restore(seq3_mirror, mirror)
        rolled = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor5],
        )
        assert rolled["valid"] is False
        assert rolled["witness_history_segments_verified"] is True
        assert rolled["witness_anchor_verified"] is False
        assert any(
            "witness history rollback detected: history seq 3 < anchor seq 5" in item
            for item in rolled["errors"]
        )
        # 无锚点时旧分段快照自洽通过（文档化边界）
        no_anchor = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
        )
        assert no_anchor["valid"] is True
        assert no_anchor["witness_history_count"] == 3
        assert no_anchor["witness_history_segment_count"] == 1

        _restore(seq5_primary, primary)
        _restore(seq5_mirror, mirror)
        restored = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor5],
        )
        assert restored["valid"] is True
        assert restored["witness_history_segment_count"] == 2


def test_witness_history_segmentation_tamper_and_manifest_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-segments-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = 1
    next_index = _advance(audit, state, next_index)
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

        manifest_path = primary / collector.WITNESS_HISTORY_MANIFEST_NAME
        active_path = primary / collector.WITNESS_HISTORY_NAME
        seg1 = _segment_path(primary, 1)
        good_manifest = manifest_path.read_bytes()
        good_active = active_path.read_bytes()
        good_seg1 = seg1.read_bytes()
        anchor_doc = json.loads(anchor.read_text(encoding="utf-8"))

        def verify() -> dict[str, Any]:
            return collector.verify_archive(
                primary,
                mirror_dirs=[mirror],
                hmac_key=secret,
                witness_public_keys=[public_pem],
                witness_anchors=[anchor_doc],
            )

        # 1) 段文件字节篡改：sha256 与元数据失败关闭
        seg1.write_bytes(good_seg1 + b" ")
        tampered_seg = verify()
        assert tampered_seg["valid"] is False
        assert tampered_seg["witness_history_segments_verified"] is False
        assert any("witness history segment 1: sha256 mismatch" in e for e in tampered_seg["errors"])
        seg1.write_bytes(good_seg1)

        # 2) manifest 删失：仅剩段目录失败关闭
        manifest_path.unlink()
        missing_manifest = verify()
        assert missing_manifest["valid"] is False
        assert any(
            "witness_history_segments: witness history segments directory exists without manifest"
            in e
            for e in missing_manifest["errors"]
        )
        manifest_path.write_bytes(good_manifest)

        # 3) manifest last_hash 篡改：结构自洽校验失败
        bad_manifest = json.loads(good_manifest.decode("utf-8"))
        bad_manifest["last_hash"] = "0" * 64
        manifest_path.write_text(json.dumps(bad_manifest, ensure_ascii=False), encoding="utf-8")
        bad_manifest_report = verify()
        assert bad_manifest_report["valid"] is False
        assert any(
            "witness history manifest last_hash does not match segments" in e
            for e in bad_manifest_report["errors"]
        )
        manifest_path.write_bytes(good_manifest)

        # 4) 段文件缺失：missing 失败关闭
        seg1.unlink()
        missing_seg = verify()
        assert missing_seg["valid"] is False
        assert missing_seg["witness_history_segments_verified"] is False
        assert any(
            "witness history segment 1: segment file missing" in e
            for e in missing_seg["errors"]
        )
        seg1.write_bytes(good_seg1)

        # 5) 段目录出现未登记文件：unexpected entry 失败关闭
        orphan = _segment_path(primary, 3)
        orphan.write_bytes(b"{}\n")
        orphan_report = verify()
        assert orphan_report["valid"] is False
        assert any("unexpected witness history segment entry: segment_00000003.jsonl" in e for e in orphan_report["errors"])
        orphan.unlink()

        # 6) 活动历史缺失/为空：失败关闭
        active_path.unlink()
        missing_active = verify()
        assert missing_active["valid"] is False
        assert any(
            "active witness history missing for segmented archive" in e
            for e in missing_active["errors"]
        )
        active_path.write_bytes(b"")
        empty_active = verify()
        assert empty_active["valid"] is False
        assert any("witness_history.jsonl is empty" in e for e in empty_active["errors"])
        active_path.write_bytes(good_active)

        # 7) 副本清单布局不同（重签后单副本各自有效）：跨副本布局不一致
        good_mirror_manifest = (mirror / collector.WITNESS_HISTORY_MANIFEST_NAME).read_bytes()
        mirror_sig_path = mirror / collector.WITNESS_HISTORY_MANIFEST_SIG_NAME
        good_mirror_sig = mirror_sig_path.read_bytes()
        mirror_manifest = json.loads(good_mirror_manifest.decode("utf-8"))
        mirror_manifest["updated_at"] = "2099-01-01T00:00:00Z"
        mirror_manifest_bytes = (
            collector._canonical_json(mirror_manifest) + "\n"
        ).encode("utf-8")
        signer = collector.load_witness_signer(private_path)
        _, mirror_sig_bytes = collector._build_history_manifest_signature(
            mirror_manifest_bytes, signer, "2099-01-01T00:00:00Z"
        )
        (mirror / collector.WITNESS_HISTORY_MANIFEST_NAME).write_bytes(
            mirror_manifest_bytes
        )
        mirror_sig_path.write_bytes(mirror_sig_bytes)
        layout_report = verify()
        assert layout_report["valid"] is False
        assert layout_report["witness_history_consistent"] is False
        assert any("witness history segment layout differs from" in e for e in layout_report["errors"])
        (mirror / collector.WITNESS_HISTORY_MANIFEST_NAME).write_bytes(good_mirror_manifest)
        mirror_sig_path.write_bytes(good_mirror_sig)

        assert verify()["valid"] is True
        assert collector.main(
            [
                "--verify-only",
                "--out-dir",
                str(primary),
                "--hmac-key",
                secret,
                "--witness-public-key",
                str(_write(tmp_path / "pub.pem", public_pem)),
                "--witness-history-max-records",
                "-1",
            ]
        ) == 2
        assert "--witness-history-max-records must be a non-negative integer" in capsys.readouterr().err


def test_witness_history_segmentation_key_rotation_and_mirror_repair(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-segments-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = 1
    next_index = _advance(audit, state, next_index)
    key1_priv, key1_pub, _, key1_id = _key()
    key2_priv, key2_pub, _, _ = _key()
    key1_path = _write(tmp_path / "key1.pem", key1_priv)
    key2_path = _write(tmp_path / "key2.pem", key2_priv)
    key1_pub_path = _write(tmp_path / "key1.pub.pem", key1_pub)
    key2_pub_path = _write(tmp_path / "key2.pub.pem", key2_pub)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(_fetch_provider(state)) as base:
        _collect(base, primary, mirror, key1_path, anchor, capsys)
        next_index = _advance(audit, state, next_index)
        _collect(base, primary, mirror, key1_path, anchor, capsys)
        seq2_primary = tmp_path / "seq2-primary"
        shutil.copytree(primary, seq2_primary)

        # seq3 仍由 key1 签发，触发 segment1 封存（seq1-2）
        next_index = _advance(audit, state, next_index)
        third = _collect(base, primary, mirror, key1_path, anchor, capsys)
        assert third["witness"]["history_rotated_segments"] == [1]

        # seq4-5 使用 key2 签名，seq5 触发 segment2 封存 mixed-key seq3-4
        next_index = _advance(audit, state, next_index)
        _collect(
            base,
            primary,
            mirror,
            key2_path,
            anchor,
            capsys,
            extra=["--witness-public-key", str(key1_pub_path)],
        )
        next_index = _advance(audit, state, next_index)
        fifth = _collect(
            base,
            primary,
            mirror,
            key2_path,
            anchor,
            capsys,
            extra=["--witness-public-key", str(key1_pub_path)],
        )
        assert fifth["witness"]["history_segment_count"] == 2
        assert fifth["witness"]["history_sealed_count"] == 4
        assert fifth["witness"]["history_active_count"] == 1
        anchor5 = json.loads(anchor.read_text(encoding="utf-8"))

        both = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[key1_pub, key2_pub],
            witness_anchors=[anchor5],
        )
        assert both["valid"] is True
        assert both["witness_history_count"] == 5
        assert both["witness_history_segment_count"] == 2
        assert both["witness_history_segments_verified"] is True

        new_only = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[key2_pub],
            witness_anchors=[anchor5],
        )
        assert new_only["valid"] is False
        assert any(
            "witness history entry 1: witness signing key mismatch" in e
            for e in new_only["errors"]
        )
        old_only = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[key1_pub],
            witness_anchors=[anchor5],
        )
        assert old_only["valid"] is False
        revoked = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[key1_pub, key2_pub],
            witness_revoked_key_ids=[key1_id],
            witness_anchors=[anchor5],
        )
        assert revoked["valid"] is False
        assert any(
            "witness history entry 1: witness signing key revoked" in e
            for e in revoked["errors"]
        )

        # 镜像回退到未分段的 seq2 快照：主副本 seq5 仍领先，同状态重采修复镜像并分段同步
        _restore(seq2_primary, mirror)
        repaired = _collect(
            base,
            primary,
            mirror,
            key2_path,
            anchor,
            capsys,
            extra=[
                "--witness-public-key",
                str(key1_pub_path),
                "--witness-public-key",
                str(key2_pub_path),
            ],
        )
        assert repaired["status"] == "repaired"
        assert repaired["repaired_dirs"] == [str(mirror)]
        assert repaired["witness"]["witness_seq"] == 6
        assert repaired["witness"]["history_count"] == 6
        assert repaired["witness"]["history_segment_count"] == 2
        assert repaired["witness"]["history_sealed_count"] == 4
        assert repaired["witness"]["history_active_count"] == 2
        assert repaired["witness"]["history_rotated_segments"] == []
        # 修复时镜像补齐既有的 segment1/segment2 与 manifest，再写入新的活动历史
        assert (primary / collector.WITNESS_HISTORY_MANIFEST_NAME).read_bytes() == (
            mirror / collector.WITNESS_HISTORY_MANIFEST_NAME
        ).read_bytes()
        for index in (1, 2):
            assert _segment_path(primary, index).read_bytes() == _segment_path(
                mirror, index
            ).read_bytes()
        assert (primary / collector.WITNESS_HISTORY_NAME).read_bytes() == (
            mirror / collector.WITNESS_HISTORY_NAME
        ).read_bytes()
        anchor6 = json.loads(anchor.read_text(encoding="utf-8"))
        final = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[key1_pub, key2_pub],
            witness_anchors=[anchor6],
        )
        assert final["valid"] is True
        assert final["witness_history_count"] == 6
        assert final["witness_history_segment_count"] == 2
        assert final["witness_history_sealed_count"] == 4
        assert final["witness_history_active_count"] == 2
        assert final["witness_history_consistent"] is True
        assert all(
            item["witness_history_count"] == 6
            and item["witness_history_segment_count"] == 2
            and item["witness_history_segments_verified"] is True
            for item in final["archives"]
        )


def test_history_partition_repartitions_existing_active_history(tmp_path: Path) -> None:
    def record(seq: int) -> dict[str, Any]:
        return {
            "witness_version": 2,
            "witness_seq": seq,
            "prev_witness_hash": "0" * 64,
            "archive_seq": seq,
            "entry_hash": "a" * 64,
        }

    base = [record(1), record(2), record(3), record(4)]
    doc = record(5)
    private_pem, _, _, _ = _key()
    signer = collector.load_witness_signer(_write(tmp_path / "plan-key.pem", private_pem))
    plan = collector._plan_witness_history_write(
        base,
        None,
        doc,  # type: ignore[arg-type]
        max_records=2,
        timestamp="2026-12-24T00:00:00Z",
        signer=signer,
    )
    assert len(plan["new_segment_files"]) == 2
    assert len(plan["segment_files"]) == 2
    assert [meta["first_seq"] for meta, _ in plan["segment_files"]] == [1, 3]
    assert [meta["last_seq"] for meta, _ in plan["segment_files"]] == [2, 4]
    assert [r["witness_seq"] for r in plan["active_records"]] == [5]
    manifest = collector._validate_history_segment_manifest(plan["manifest"])
    assert manifest["segment_count"] == 2
    assert manifest["sealed_count"] == 4
    assert manifest["last_seq"] == 4