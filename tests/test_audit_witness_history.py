"""v0.5.19 见证历史链（witness_history.jsonl）与外部回滚锚点测试。"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import shutil
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.audit import AuditLog, utc_now

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "fetch_audit_checkpoint.py"
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v519", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)


@pytest.fixture(autouse=True)
def _clean_witness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"witness-history-{index}",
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


def _history_lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(keepends=True)


def _canonical_bytes(doc: dict[str, Any]) -> bytes:
    return (collector._canonical_json(doc) + "\n").encode("utf-8")


def test_witness_history_chain_anchor_rollback_and_tamper(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-history-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    for index in range(1, 3):
        assert audit.record(_entry(index)) is True
    state: dict[str, Any] = {"doc": audit.export_checkpoint("witness-history-test")}
    private_pem, public_pem, _, key_id = _key()
    private_path = _write(tmp_path / "witness_private.pem", private_pem)
    primary = tmp_path / "archive-primary"
    mirror = tmp_path / "archive-mirror"
    anchor_path = tmp_path / "witness-anchor.json"

    with _serve_checkpoint(_fetch_provider(state)) as base:
        base_args = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror),
            "--hmac-key",
            secret,
            "--witness-signing-key",
            str(private_path),
            "--witness-anchor",
            str(anchor_path),
            "--witness-anchor-bootstrap",
        ]
        assert collector.main(base_args) == 0
        first = json.loads(capsys.readouterr().out)
        assert first["status"] == "stored"
        assert first["archive_seq"] == 1
        assert first["witness"]["witness_version"] == 2
        assert first["witness"]["witness_seq"] == 1
        assert first["witness"]["prev_witness_hash"] == collector.GENESIS_HASH
        assert first["witness"]["history_count"] == 1
        assert first["witness"]["anchors"] == [str(anchor_path)]

        witness_path = primary / collector.WITNESS_NAME
        history_path = primary / collector.WITNESS_HISTORY_NAME
        assert witness_path.read_bytes() == (mirror / collector.WITNESS_NAME).read_bytes()
        assert history_path.read_bytes() == (
            mirror / collector.WITNESS_HISTORY_NAME
        ).read_bytes()
        lines = _history_lines(history_path)
        assert len(lines) == 1
        first_witness_doc = json.loads(witness_path.read_text(encoding="utf-8"))
        assert lines[0] == _canonical_bytes(first_witness_doc)

        anchor_seq1_bytes = anchor_path.read_bytes()
        anchor_seq1_doc = json.loads(anchor_seq1_bytes.decode("utf-8"))
        assert anchor_seq1_doc["anchor_version"] == 1
        assert anchor_seq1_doc["witness_seq"] == 1
        assert anchor_seq1_doc["witness_hash"] == collector._witness_record_hash(
            first_witness_doc
        )
        assert anchor_seq1_doc["archive_seq"] == 1
        assert anchor_seq1_doc["entry_hash"] == first["entry_hash"]

        report = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_seq1_doc],
        )
        assert report["valid"] is True
        assert report["witness_verified"] is True
        assert report["witness_version"] == 2
        assert report["witness_seq"] == 1
        assert report["witness_history_present"] is True
        assert report["witness_history_count"] == 1
        assert report["witness_history_verified"] is True
        assert report["witness_history_latest_hash"] == anchor_seq1_doc["witness_hash"]
        assert report["witness_history_consistent"] is True
        assert report["witness_anchor_required"] is True
        assert report["witness_anchor_verified"] is True
        assert report["witness_anchor_reports"][0]["valid"] is True

        primary_seq1 = tmp_path / "primary-seq1"
        mirror_seq1 = tmp_path / "mirror-seq1"
        shutil.copytree(primary, primary_seq1)
        shutil.copytree(mirror, mirror_seq1)

        # 第二份快照：审计推进，历史追加 seq=2 且绑定新归档行
        for index in range(3, 5):
            assert audit.record(_entry(index)) is True
        state["doc"] = audit.export_checkpoint("witness-history-test")
        assert collector.main(base_args) == 0
        second = json.loads(capsys.readouterr().out)
        assert second["status"] == "stored"
        assert second["archive_seq"] == 2
        assert second["witness"]["witness_seq"] == 2
        assert second["witness"]["history_count"] == 2
        assert second["witness"]["prev_witness_hash"] == anchor_seq1_doc["witness_hash"]
        assert second["witness"]["anchors"] == [str(anchor_path)]

        anchor_seq2_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
        assert anchor_seq2_doc["witness_seq"] == 2
        assert anchor_seq2_doc["archive_seq"] == 2
        lines2 = _history_lines(history_path)
        assert len(lines2) == 2
        second_witness_doc = json.loads(witness_path.read_text(encoding="utf-8"))
        assert lines2[1] == _canonical_bytes(second_witness_doc)
        assert json.loads(lines2[1])["prev_witness_hash"] == collector._witness_record_hash(
            first_witness_doc
        )
        # 多锚点必须状态一致：旧 seq1 与当前 seq2 混用失败关闭，单独最新锚点通过
        mixed_anchors = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_seq1_doc, anchor_seq2_doc],
        )
        assert mixed_anchors["valid"] is False
        assert mixed_anchors["witness_anchor_count"] == 2
        assert mixed_anchors["witness_anchor_consistent"] is False
        assert mixed_anchors["witness_anchor_verified"] is False
        assert any("witness anchors diverge" in e for e in mixed_anchors["errors"])
        report2 = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_seq2_doc],
        )
        assert report2["valid"] is True
        assert report2["witness_history_count"] == 2
        assert report2["witness_history_verified"] is True
        assert report2["witness_anchor_count"] == 1
        assert report2["witness_anchor_consistent"] is True
        assert report2["witness_anchor_verified"] is True

        primary_seq2 = tmp_path / "primary-seq2"
        mirror_seq2 = tmp_path / "mirror-seq2"
        shutil.copytree(primary, primary_seq2)
        shutil.copytree(mirror, mirror_seq2)

        # 归档主副本 + 镜像整体回滚到 seq1，但外部锚点仍在 seq2：必须报回滚
        _restore(primary_seq1, primary)
        _restore(mirror_seq1, mirror)
        rolled = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_seq2_doc],
        )
        assert rolled["valid"] is False
        assert any(
            "witness history rollback detected" in item
            and "history seq 1 < anchor seq 2" in item
            for item in rolled["errors"]
        )
        assert rolled["witness_history_verified"] is True
        assert rolled["witness_anchor_verified"] is False
        # 文档化边界：无外部锚点保护时，自洽的 seq1 快照本身仍可验真
        no_anchor = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
        )
        assert no_anchor["valid"] is True
        assert no_anchor["witness_history_count"] == 1

        # 恢复 seq2，验证历史链篡改/截断/删行均失败关闭
        _restore(primary_seq2, primary)
        _restore(mirror_seq2, mirror)
        good_history = history_path.read_bytes()
        good_lines = _history_lines(history_path)

        tampered_first = json.loads(good_lines[0])
        tampered_first["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
        history_path.write_bytes(
            _canonical_bytes(tampered_first) + good_lines[1]
        )
        bad_history_sig = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_seq2_doc],
        )
        assert bad_history_sig["valid"] is False
        assert any(
            "witness history entry 1: witness signature invalid" in item
            for item in bad_history_sig["errors"]
        )
        assert any(
            "witness history line 2: prev_witness_hash does not match" in item
            for item in bad_history_sig["errors"]
        )
        history_path.write_bytes(good_history)

        history_path.write_bytes(good_lines[1])
        deleted_first = collector.verify_archive(
            primary,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_seq2_doc],
        )
        assert deleted_first["valid"] is False
        assert any(
            "witness history line 1: witness_seq" in item
            for item in deleted_first["errors"]
        )
        assert any(
            "witness history rollback detected" in item
            and "history seq 1 < anchor seq 2" in item
            for item in deleted_first["errors"]
        )
        history_path.write_bytes(good_history)

        history_path.write_bytes(good_lines[0])
        truncated = collector.verify_archive(
            primary,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_seq2_doc],
        )
        assert truncated["valid"] is False
        assert any(
            "witness.json does not match latest witness history record" in item
            for item in truncated["errors"]
        )
        assert any(
            "witness history rollback detected" in item
            for item in truncated["errors"]
        )
        history_path.write_bytes(good_history)
        assert key_id.startswith("ed25519:")


def test_witness_history_rotation_revocation_and_mirror_repair(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-history-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    for index in range(1, 3):
        assert audit.record(_entry(index)) is True
    state: dict[str, Any] = {"doc": audit.export_checkpoint("witness-history-test")}
    private1_pem, public1_pem, _, key1_id = _key()
    private2_pem, public2_pem, _, key2_id = _key()
    private1 = _write(tmp_path / "key1_private.pem", private1_pem)
    public1 = _write(tmp_path / "key1_public.pem", public1_pem)
    private2 = _write(tmp_path / "key2_private.pem", private2_pem)
    public2 = _write(tmp_path / "key2_public.pem", public2_pem)
    primary = tmp_path / "archive-primary"
    mirror1 = tmp_path / "archive-mirror1"
    mirror2 = tmp_path / "archive-mirror2"
    anchor_path = tmp_path / "witness-anchor.json"

    with _serve_checkpoint(_fetch_provider(state)) as base:
        args1 = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror1),
            "--mirror-dir",
            str(mirror2),
            "--hmac-key",
            secret,
            "--witness-signing-key",
            str(private1),
            "--witness-public-key",
            str(public1),
            "--witness-anchor",
            str(anchor_path),
            "--witness-anchor-bootstrap",
        ]
        assert collector.main(args1) == 0
        first = json.loads(capsys.readouterr().out)
        assert first["status"] == "stored"
        assert first["witness"]["witness_key_id"] == key1_id
        mirror2_seq1 = tmp_path / "mirror2-seq1"
        shutil.copytree(mirror2, mirror2_seq1)

        # 轮换到 key2 后必须同时信任 key1 才能验证完整历史链
        for index in range(3, 5):
            assert audit.record(_entry(index)) is True
        state["doc"] = audit.export_checkpoint("witness-history-test")
        args2 = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror1),
            "--mirror-dir",
            str(mirror2),
            "--hmac-key",
            secret,
            "--witness-signing-key",
            str(private2),
            "--witness-public-key",
            str(public1),
            "--witness-public-key",
            str(public2),
            "--witness-anchor",
            str(anchor_path),
        ]
        assert collector.main(args2) == 0
        second = json.loads(capsys.readouterr().out)
        assert second["status"] == "stored"
        assert second["archive_seq"] == 2
        assert second["witness"]["witness_seq"] == 2
        assert second["witness"]["witness_key_id"] == key2_id
        assert second["witness"]["history_count"] == 2

        rotated = collector.verify_archive(
            primary,
            mirror_dirs=[mirror1, mirror2],
            hmac_key=secret,
            witness_public_keys=[public1_pem, public2_pem],
            witness_anchors=[json.loads(anchor_path.read_text(encoding="utf-8"))],
        )
        assert rotated["valid"] is True
        assert rotated["witness_history_count"] == 2
        assert rotated["witness_history_verified"] is True
        assert rotated["witness_history_consistent"] is True

        new_only = collector.verify_archive(
            primary,
            hmac_key=secret,
            witness_public_keys=[public2_pem],
        )
        assert new_only["valid"] is False
        assert any(
            "witness history entry 1: witness signing key mismatch" in item
            for item in new_only["errors"]
        )
        old_only = collector.verify_archive(
            primary,
            hmac_key=secret,
            witness_public_keys=[public1_pem],
        )
        assert old_only["valid"] is False

        revoked = collector.verify_archive(
            primary,
            hmac_key=secret,
            witness_public_keys=[public1_pem, public2_pem],
            witness_revoked_key_ids=[key1_id],
        )
        assert revoked["valid"] is False
        assert any(
            "witness history entry 1: witness signing key revoked" in item
            for item in revoked["errors"]
        )

        # 镜像回退到 seq1：历史与归档行均分叉，verify 失败关闭
        _restore(mirror2_seq1, mirror2)
        diverged = collector.verify_archive(
            primary,
            mirror_dirs=[mirror1, mirror2],
            hmac_key=secret,
            witness_public_keys=[public1_pem, public2_pem],
        )
        assert diverged["valid"] is False
        assert diverged["witness_history_consistent"] is False
        assert any(
            "witness history differs from" in item for item in diverged["errors"]
        )

        # 同一状态重采：主/镜像历史最长前缀一致，修复镜像并签发 seq=3
        state["doc"] = audit.export_checkpoint("witness-history-test")
        assert collector.main(args2) == 0
        repaired = json.loads(capsys.readouterr().out)
        assert repaired["status"] == "repaired"
        assert repaired["witness"]["witness_seq"] == 3
        assert repaired["witness"]["history_count"] == 3
        assert repaired["witness"]["archive_seq"] == 2
        assert repaired["witness"]["witness_key_id"] == key2_id
        assert repaired["repaired_dirs"] == [str(mirror2)]
        for directory in (primary, mirror1, mirror2):
            assert (
                directory / collector.WITNESS_HISTORY_NAME
            ).read_bytes() == (primary / collector.WITNESS_HISTORY_NAME).read_bytes()
            assert (
                directory / collector.WITNESS_NAME
            ).read_bytes() == (primary / collector.WITNESS_NAME).read_bytes()
        anchor_seq3 = json.loads(anchor_path.read_text(encoding="utf-8"))
        assert anchor_seq3["witness_seq"] == 3
        final = collector.verify_archive(
            primary,
            mirror_dirs=[mirror1, mirror2],
            hmac_key=secret,
            witness_public_keys=[public1_pem, public2_pem],
            witness_anchors=[anchor_seq3],
        )
        assert final["valid"] is True
        assert final["witness_seq"] == 3
        assert final["witness_history_count"] == 3
        assert final["witness_history_verified"] is True
        assert final["witness_history_consistent"] is True
        assert final["witness_anchor_verified"] is True
        assert all(item["witness_verified"] for item in final["archives"])
        assert all(
            item["witness_history_count"] == 3 for item in final["archives"]
        )


def test_witness_anchor_guard_and_cli_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-anchor-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    for index in range(1, 3):
        assert audit.record(_entry(index)) is True
    state: dict[str, Any] = {"doc": audit.export_checkpoint("witness-anchor-test")}
    private_pem, public_pem, _, _ = _key()
    private_path = _write(tmp_path / "witness_private.pem", private_pem)
    public_path = _write(tmp_path / "witness_public.pem", public_pem)
    primary = tmp_path / "archive-primary"
    anchor_path = tmp_path / "witness-anchor.json"
    missing_anchor = tmp_path / "missing-anchor.json"

    with _serve_checkpoint(_fetch_provider(state)) as base:
        base_args = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--hmac-key",
            secret,
            "--witness-signing-key",
            str(private_path),
        ]
        # --witness-anchor 不能脱离见证签名私钥使用
        no_signer = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--hmac-key",
            secret,
            "--witness-anchor",
            str(anchor_path),
        ]
        assert collector.main(no_signer) == 2
        err = capsys.readouterr().err
        assert "--witness-anchor requires --witness-signing-key" in err
        assert not primary.exists()

        # 先建立无见证归档，供 verify-only 的锚点输入校验使用
        unsigned_args = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--hmac-key",
            secret,
        ]
        assert collector.main(unsigned_args) == 0
        capsys.readouterr()

        verify_base = [
            "--verify-only",
            "--out-dir",
            str(primary),
            "--hmac-key",
            secret,
            "--witness-public-key",
            str(public_path),
        ]
        assert collector.main([*verify_base, "--witness-anchor", str(missing_anchor)]) == 2
        assert "failed to load witness anchor" in capsys.readouterr().err

        bad_json = _write(tmp_path / "bad-anchor.json", "{bad json")
        assert collector.main([*verify_base, "--witness-anchor", str(bad_json)]) == 2
        assert "failed to parse witness anchor" in capsys.readouterr().err

        bad_structure = _write(tmp_path / "bad-structure-anchor.json", "{}\n")
        assert collector.main([*verify_base, "--witness-anchor", str(bad_structure)]) == 2
        assert "invalid witness anchor" in capsys.readouterr().err

        # 正常采集并生成锚点 seq1
        args_with_anchor = [
            *base_args,
            "--witness-anchor",
            str(anchor_path),
            "--witness-anchor-bootstrap",
        ]
        assert collector.main(args_with_anchor) == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["status"] == "unchanged"
        assert summary["archive_seq"] == 1
        assert summary["witness"]["witness_seq"] == 1
        assert anchor_path.is_file()
        anchor_seq1_bytes = anchor_path.read_bytes()
        anchor_seq1_doc = json.loads(anchor_seq1_bytes.decode("utf-8"))

        # 锚点领先于归档历史（整目录回滚）：在写归档行之前失败关闭
        stale_ahead = {
            "anchor_version": 1,
            "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "witness_seq": 99,
            "witness_hash": "a" * 64,
            "archive_seq": 1,
            "entry_hash": "b" * 64,
        }
        anchor_path.write_bytes(_canonical_bytes(stale_ahead))
        for index in range(3, 5):
            assert audit.record(_entry(index)) is True
        state["doc"] = audit.export_checkpoint("witness-anchor-test")
        index_path = primary / collector.INDEX_NAME
        witness_path = primary / collector.WITNESS_NAME
        history_path = primary / collector.WITNESS_HISTORY_NAME
        before = (
            index_path.read_bytes(),
            witness_path.read_bytes(),
            history_path.read_bytes(),
        )
        assert collector.main(args_with_anchor) == 1
        err = json.loads(capsys.readouterr().out)
        assert err["status"] == "error"
        assert "witness anchor rollback detected" in err["error"]
        assert (
            index_path.read_bytes(),
            witness_path.read_bytes(),
            history_path.read_bytes(),
        ) == before

        # 恢复锚点并重试，说明预检失败没有污染归档，可继续正常推进
        anchor_path.write_bytes(anchor_seq1_bytes)
        assert collector.main(args_with_anchor) == 0
        second = json.loads(capsys.readouterr().out)
        assert second["status"] == "stored"
        assert second["archive_seq"] == 2
        assert second["witness"]["witness_seq"] == 2
        assert second["witness"]["history_count"] == 2
        anchor_seq2_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
        assert anchor_seq2_doc["witness_seq"] == 2
        assert collector.verify_archive(
            primary,
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[anchor_seq2_doc],
        )["valid"] is True

        # 已签名锚点绑定被篡改（entry_hash 不符）：签名校验先失败且不推进新见证
        mismatched_anchor = dict(anchor_seq1_doc)
        mismatched_anchor["entry_hash"] = "c" * 64
        anchor_path.write_bytes(_canonical_bytes(mismatched_anchor))
        before_retry = (
            index_path.read_bytes(),
            witness_path.read_bytes(),
            history_path.read_bytes(),
        )
        assert collector.main(args_with_anchor) == 1
        err = json.loads(capsys.readouterr().out)
        assert "witness anchor signature invalid" in err["error"]
        assert (
            index_path.read_bytes(),
            witness_path.read_bytes(),
            history_path.read_bytes(),
        ) == before_retry

        # 旧版无签名锚点仍走迁移预检：绑定不一致必须拒绝写入
        legacy_meta = {
            "anchor_version": 1,
            "updated_at": anchor_seq1_doc["updated_at"],
            "witness_seq": 1,
            "witness_hash": anchor_seq1_doc["witness_hash"],
            "archive_seq": anchor_seq1_doc["archive_seq"],
            "entry_hash": "c" * 64,
        }
        anchor_path.write_bytes(_canonical_bytes(legacy_meta))
        assert collector.main(args_with_anchor) == 1
        err = json.loads(capsys.readouterr().out)
        assert "witness anchor mismatch" in err["error"]
        assert (
            index_path.read_bytes(),
            witness_path.read_bytes(),
            history_path.read_bytes(),
        ) == before_retry
        anchor_path.write_bytes(anchor_seq1_bytes)

        # 同 witness_seq 不同哈希：_prepare_witness_anchors 拒绝分叉
        history_docs = [
            json.loads(line) for line in history_path.read_text(encoding="utf-8").splitlines()
        ]
        equivocation_path = tmp_path / "equivocation-anchor.json"
        equivocation = {
            "anchor_version": 1,
            "updated_at": "2026-12-24T00:00:00Z",
            "witness_seq": 2,
            "witness_hash": "f" * 64,
            "archive_seq": 2,
            "entry_hash": history_docs[1]["entry_hash"],
        }
        equivocation_path.write_bytes(_canonical_bytes(equivocation))
        with pytest.raises(collector.CheckpointError, match="witness anchor equivocation detected"):
            collector._prepare_witness_anchors(
                [str(equivocation_path)],
                history_docs,
                history_docs[1],
                "2026-12-24T00:00:00Z",
            )


def test_legacy_witness_v1_compat_and_v2_fail_closed_upgrade(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-legacy-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    for index in range(1, 3):
        assert audit.record(_entry(index)) is True
    state: dict[str, Any] = {"doc": audit.export_checkpoint("witness-legacy-test")}
    private_pem, public_pem, public_b64, key_id = _key()
    private_path = _write(tmp_path / "witness_private.pem", private_pem)
    public_path = _write(tmp_path / "witness_public.pem", public_pem)
    primary = tmp_path / "archive-primary"

    with _serve_checkpoint(_fetch_provider(state)) as base:
        unsigned_args = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--hmac-key",
            secret,
        ]
        assert collector.main(unsigned_args) == 0
        capsys.readouterr()

        row = json.loads(
            (primary / collector.INDEX_NAME).read_text(encoding="utf-8").splitlines()[0]
        )
        signer = collector.load_witness_signer(str(private_path))
        witnessed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        legacy_v1: dict[str, Any] = {
            "witness_version": 1,
            "witnessed_at": witnessed_at,
            "witness_key_id": key_id,
            "witness_public_key": public_b64,
            "archive_version": row["version"],
            "archive_seq": row["archive_seq"],
            "file": row["file"],
            "sha256": row["sha256"],
            "prev_hash": row["prev_hash"],
            "entry_hash": row["entry_hash"],
            "saved_at": row["saved_at"],
        }
        signature = signer["private_key"].sign(
            collector._canonical_json(legacy_v1).encode("utf-8")
        )
        legacy_v1["signature"] = base64.b64encode(signature).decode("ascii")
        witness_path = primary / collector.WITNESS_NAME
        history_path = primary / collector.WITNESS_HISTORY_NAME
        witness_path.write_bytes(_canonical_bytes(legacy_v1))
        assert not history_path.exists()

        # v0.5.18 的 legacy v1 无历史见证归档仍可验真
        legacy_report = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )
        assert legacy_report["valid"] is True
        assert legacy_report["witness_verified"] is True
        assert legacy_report["witness_version"] == 1
        assert legacy_report["witness_seq"] is None
        assert legacy_report["witness_history_present"] is False
        assert legacy_report["witness_history_count"] == 0

        verify_args = [
            "--verify-only",
            "--out-dir",
            str(primary),
            "--hmac-key",
            secret,
            "--witness-public-key",
            str(public_path),
        ]
        assert collector.main(verify_args) == 0
        verified = json.loads(capsys.readouterr().out)
        assert verified["valid"] is True
        assert verified["witness_verified"] is True
        assert verified["witness_history_present"] is False

        # 带签名公钥重采：legacy v1 自动升级为 v2 seq1 + 历史首条
        upgrade_args = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--hmac-key",
            secret,
            "--witness-signing-key",
            str(private_path),
            "--witness-public-key",
            str(public_path),
        ]
        assert collector.main(upgrade_args) == 0
        upgraded = json.loads(capsys.readouterr().out)
        assert upgraded["status"] == "unchanged"
        assert upgraded["witness"]["witness_version"] == 2
        assert upgraded["witness"]["witness_seq"] == 1
        assert upgraded["witness"]["prev_witness_hash"] == collector.GENESIS_HASH
        assert upgraded["witness"]["history_count"] == 1
        assert history_path.is_file()
        upgraded_doc = json.loads(witness_path.read_text(encoding="utf-8"))
        assert history_path.read_bytes() == _canonical_bytes(upgraded_doc)
        upgraded_report = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )
        assert upgraded_report["valid"] is True
        assert upgraded_report["witness_version"] == 2
        assert upgraded_report["witness_seq"] == 1
        assert upgraded_report["witness_history_verified"] is True
        assert upgraded_report["witness_history_count"] == 1

        # v2 witness 缺少历史：失败关闭
        history_bytes = history_path.read_bytes()
        history_path.unlink()
        missing_history = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )
        assert missing_history["valid"] is False
        assert any(
            "witness history missing for witness_version=2" in item
            for item in missing_history["errors"]
        )
        history_path.write_bytes(history_bytes)

        # 历史存在但缺少当前 witness：失败关闭
        witness_bytes = witness_path.read_bytes()
        witness_path.unlink()
        missing_witness = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )
        assert missing_witness["valid"] is False
        assert any(
            "witness history exists without witness attestation" in item
            for item in missing_witness["errors"]
        )
        witness_path.write_bytes(witness_bytes)
        assert collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )["valid"] is True