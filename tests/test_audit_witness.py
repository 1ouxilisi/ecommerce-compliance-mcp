"""v0.5.18 采集器独立见证签名（witness.json）与归档校验测试。"""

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
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v518", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)


@pytest.fixture(autouse=True)
def _clean_witness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)


def _entry(index: int, *, request_prefix: str = "witness") -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"{request_prefix}-{index}",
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


def test_witness_sign_verify_required_tamper_missing_and_revoked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-secret"
    audit = AuditLog(str(tmp_path / "witness-audit.jsonl"), hmac_key=secret)
    for index in range(1, 3):
        assert audit.record(_entry(index)) is True
    state: dict[str, Any] = {"doc": audit.export_checkpoint("witness-test")}
    private_pem, public_pem, public_b64, key_id = _key()
    private_path = _write(tmp_path / "witness_private.pem", private_pem)
    public_path = _write(tmp_path / "witness_public.pem", public_pem)
    other_private, other_public, _, _ = _key()
    _write(tmp_path / "other_public.pem", other_public)
    primary = tmp_path / "archive-primary"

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
        assert collector.main(base_args) == 0
        summary = json.loads(capsys.readouterr().out)
        assert summary["status"] == "stored"
        assert summary["archive_seq"] == 1
        assert summary["witness"]["present"] is True
        assert summary["witness"]["archive_seq"] == 1
        assert summary["witness"]["entry_hash"] == summary["entry_hash"]
        assert summary["witness"]["witness_key_id"] == key_id
        assert summary["witness"]["witness_public_key"] == public_b64
        assert "PRIVATE KEY" not in json.dumps(summary, ensure_ascii=False)

        witness_path = primary / collector.WITNESS_NAME
        assert witness_path.is_file()
        witness_text = witness_path.read_text(encoding="utf-8")
        assert "PRIVATE KEY" not in witness_text
        witness_doc = json.loads(witness_text)
        assert witness_doc["witness_version"] == 2
        assert witness_doc["witness_seq"] == 1
        assert witness_doc["prev_witness_hash"] == collector.GENESIS_HASH
        assert witness_doc["archive_seq"] == 1
        assert witness_doc["entry_hash"] == summary["entry_hash"]
        assert witness_doc["witness_key_id"] == key_id
        assert witness_doc["witness_public_key"] == public_b64
        assert base64.b64decode(witness_doc["signature"], validate=True)

        report = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )
        assert report["valid"] is True
        assert report["witness_present"] is True
        assert report["witness_required"] is True
        assert report["witness_verified"] is True
        assert report["witness_key_id"] == key_id
        assert report["witness_archive_seq"] == 1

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
        verify_ok = json.loads(capsys.readouterr().out)
        assert verify_ok["valid"] is True
        assert verify_ok["witness_verified"] is True
        # --verify-only 配合 --witness-signing-key 时自动信任派生公钥
        assert collector.main(
            [
                "--verify-only",
                "--out-dir",
                str(primary),
                "--hmac-key",
                secret,
                "--witness-signing-key",
                str(private_path),
            ]
        ) == 0
        assert json.loads(capsys.readouterr().out)["witness_verified"] is True

        # 未提供可信见证公钥时拒绝静默接受 witness.json
        assert collector.main(
            ["--verify-only", "--out-dir", str(primary), "--hmac-key", secret]
        ) == 1
        no_trust = json.loads(capsys.readouterr().out)
        assert no_trust["valid"] is False
        assert no_trust["witness_present"] is True
        assert any("trusted witness public key required" in item for item in no_trust["errors"])

        # 错误公钥
        wrong = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[other_public]
        )
        assert wrong["valid"] is False
        assert any("witness signing key mismatch" in item for item in wrong["errors"])

        # 篡改 witness 签名字段：verify 拒绝，采集器也拒绝覆盖修复且不推进索引
        good_witness_bytes = witness_path.read_bytes()
        tampered = json.loads(good_witness_bytes.decode("utf-8"))
        tampered["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
        witness_path.write_text(json.dumps(tampered, ensure_ascii=False), encoding="utf-8")
        bad_sig = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )
        assert bad_sig["valid"] is False
        assert any("witness signature invalid" in item for item in bad_sig["errors"])
        index_before = (primary / collector.INDEX_NAME).read_bytes()
        assert collector.main(base_args) == 1
        fetch_error = json.loads(capsys.readouterr().out)
        assert fetch_error["status"] == "error"
        assert "archive integrity check failed" in fetch_error["error"]
        assert "does not match latest witness history record" in fetch_error["error"]
        assert (primary / collector.INDEX_NAME).read_bytes() == index_before

        # 篡改 witness 绑定字段：扫描阶段即判定与归档头不一致
        witness_path.write_bytes(good_witness_bytes)
        tampered_seq = json.loads(good_witness_bytes.decode("utf-8"))
        tampered_seq["archive_seq"] = 99
        witness_path.write_text(json.dumps(tampered_seq, ensure_ascii=False), encoding="utf-8")
        mismatch = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )
        assert mismatch["valid"] is False
        assert any("witness attestation mismatch: archive_seq" in item for item in mismatch["errors"])

        # 删除 witness.json 后：历史文件仍在时必须失败关闭；同时无历史时旧校验兼容
        witness_path.write_bytes(good_witness_bytes)
        witness_path.unlink()
        history_path = primary / collector.WITNESS_HISTORY_NAME
        assert history_path.is_file()
        broken_history = collector.verify_archive(primary, hmac_key=secret)
        assert broken_history["valid"] is False
        assert any(
            "witness history exists without witness attestation" in item
            for item in broken_history["errors"]
        )
        history_path.unlink()
        assert collector.verify_archive(primary, hmac_key=secret)["valid"] is True
        missing = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )
        assert missing["valid"] is False
        assert any("witness attestation missing" in item for item in missing["errors"])

        # 已有归档在同状态采集时自动补签见证（适用于升级前的旧归档）
        assert collector.main(base_args) == 0
        reattested = json.loads(capsys.readouterr().out)
        assert reattested["status"] == "unchanged"
        assert reattested["witness"]["present"] is True
        assert witness_path.is_file()
        assert collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[public_pem]
        )["valid"] is True

        # 吊销见证 key_id
        revoked = collector.verify_archive(
            primary,
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_revoked_key_ids=[key_id],
        )
        assert revoked["valid"] is False
        assert any("witness signing key revoked" in item for item in revoked["errors"])
        assert collector.main(verify_args + ["--witness-revoked-key-id", key_id]) == 1
        assert json.loads(capsys.readouterr().out)["valid"] is False


def test_witness_mirrors_repair_rekey_and_refuse_unsigned_advance(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-mirror-secret"
    audit = AuditLog(str(tmp_path / "mirror-audit.jsonl"), hmac_key=secret)
    for index in range(1, 3):
        assert audit.record(_entry(index)) is True
    state: dict[str, Any] = {"doc": audit.export_checkpoint("witness-mirror")}
    key1_priv, key1_pub, _, key1_id = _key()
    key2_priv, key2_pub, _, key2_id = _key()
    key1_priv_path = _write(tmp_path / "witness-key1.pem", key1_priv)
    key1_pub_path = _write(tmp_path / "witness-key1.pub", key1_pub)
    key2_priv_path = _write(tmp_path / "witness-key2.pem", key2_priv)
    primary = tmp_path / "mirror-primary"
    mirror1 = tmp_path / "mirror-1"
    mirror2 = tmp_path / "mirror-2"

    with _serve_checkpoint(_fetch_provider(state)) as base:
        base_args = [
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
            str(key1_priv_path),
        ]
        assert collector.main(base_args) == 0
        first = json.loads(capsys.readouterr().out)
        assert first["witness"]["witness_key_id"] == key1_id
        witness_bytes = [
            (target / collector.WITNESS_NAME).read_bytes()
            for target in (primary, mirror1, mirror2)
        ]
        assert witness_bytes[0] == witness_bytes[1] == witness_bytes[2]
        report = collector.verify_archive(
            primary,
            mirror_dirs=[mirror1, mirror2],
            hmac_key=secret,
            witness_public_keys=[key1_pub],
        )
        assert report["valid"] is True
        assert all(item["witness_verified"] for item in report["archives"])
        assert all(item["witness_key_id"] == key1_id for item in report["archives"])

        # 推进状态并在轮换期间同时信任旧公钥与新签名私钥
        for index in range(3, 5):
            assert audit.record(_entry(index)) is True
        state["doc"] = audit.export_checkpoint("witness-mirror")
        rotate_args = base_args[:-1] + [
            str(key2_priv_path),
            "--witness-public-key",
            str(key1_pub_path),
        ]
        assert collector.main(rotate_args) == 0
        rotated = json.loads(capsys.readouterr().out)
        assert rotated["status"] == "stored"
        assert rotated["archive_seq"] == 2
        assert rotated["witness"]["witness_key_id"] == key2_id
        both = collector.verify_archive(
            primary,
            mirror_dirs=[mirror1, mirror2],
            hmac_key=secret,
            witness_public_keys=[key1_pub, key2_pub],
        )
        assert both["valid"] is True
        assert all(item["witness_key_id"] == key2_id for item in both["archives"])
        new_only = collector.verify_archive(
            primary,
            mirror_dirs=[mirror1, mirror2],
            hmac_key=secret,
            witness_public_keys=[key2_pub],
        )
        assert new_only["valid"] is False
        assert any(
            "witness history entry 1: witness signing key mismatch" in item
            for item in new_only["errors"]
        )
        old_only = collector.verify_archive(
            primary, hmac_key=secret, witness_public_keys=[key1_pub]
        )
        assert old_only["valid"] is False
        assert any("witness signing key mismatch" in item for item in old_only["errors"])

        # 缺失镜像：带可信见证公钥校验失败；带签名采集自动重建并写入同一见证
        shutil.rmtree(mirror2)
        key2_pub_path = _write(tmp_path / "witness-key2.pub", key2_pub)
        verify_with_key2 = [
            "--verify-only",
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror1),
            "--mirror-dir",
            str(mirror2),
            "--hmac-key",
            secret,
            "--witness-public-key",
            str(key1_pub_path),
            "--witness-public-key",
            str(key2_pub_path),
        ]
        assert collector.main(verify_with_key2) == 1
        missing_mirror = json.loads(capsys.readouterr().out)
        assert missing_mirror["valid"] is False
        assert any("archive does not exist" in item for item in missing_mirror["errors"])
        fetch_with_key2 = [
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
            str(key2_priv_path),
            "--witness-public-key",
            str(key1_pub_path),
        ]
        assert collector.main(fetch_with_key2) == 0
        repaired = json.loads(capsys.readouterr().out)
        assert repaired["status"] == "repaired"
        assert repaired["repaired_dirs"] == [str(mirror2)]
        assert (mirror2 / collector.WITNESS_NAME).read_bytes() == (
            primary / collector.WITNESS_NAME
        ).read_bytes()
        assert collector.main(verify_with_key2) == 0
        assert json.loads(capsys.readouterr().out)["valid"] is True

        # 某个镜像 witness 被篡改：跨副本校验失败并带目录前缀
        good_mirror_witness = (mirror1 / collector.WITNESS_NAME).read_bytes()
        bad_witness = json.loads(good_mirror_witness.decode("utf-8"))
        bad_witness["signature"] = base64.b64encode(b"y" * 64).decode("ascii")
        (mirror1 / collector.WITNESS_NAME).write_text(
            json.dumps(bad_witness, ensure_ascii=False), encoding="utf-8"
        )
        tampered_mirror = collector.verify_archive(
            primary,
            mirror_dirs=[mirror1, mirror2],
            hmac_key=secret,
            witness_public_keys=[key1_pub, key2_pub],
        )
        assert tampered_mirror["valid"] is False
        assert any(
            str(mirror1) in item and "witness signature invalid" in item
            for item in tampered_mirror["errors"]
        )
        (mirror1 / collector.WITNESS_NAME).write_bytes(good_mirror_witness)

        # 已有见证归档继续推进时必须提供见证签名私钥，且不修改索引
        for index in range(5, 7):
            assert audit.record(_entry(index)) is True
        state["doc"] = audit.export_checkpoint("witness-mirror")
        index_before = (primary / collector.INDEX_NAME).read_bytes()
        no_signer = [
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
        ]
        assert collector.main(no_signer) == 1
        refused = json.loads(capsys.readouterr().out)
        assert refused["status"] == "error"
        assert "witness signing key required" in refused["error"]
        assert (primary / collector.INDEX_NAME).read_bytes() == index_before

        # 用被吊销的见证密钥推进同样失败关闭
        revoked_args = fetch_with_key2 + ["--witness-revoked-key-id", key2_id]
        assert collector.main(revoked_args) == 1
        revoked = json.loads(capsys.readouterr().out)
        assert "witness signing key revoked" in revoked["error"]

        # 使用有效 key2 推进成功并签发新见证
        assert collector.main(fetch_with_key2) == 0
        advanced = json.loads(capsys.readouterr().out)
        assert advanced["status"] == "stored"
        assert advanced["archive_seq"] == 3
        assert advanced["witness"]["archive_seq"] == 3
        assert advanced["witness"]["entry_hash"] == advanced["entry_hash"]
        assert collector.verify_archive(
            primary,
            mirror_dirs=[mirror1, mirror2],
            hmac_key=secret,
            witness_public_keys=[key1_pub, key2_pub],
        )["valid"] is True


def test_witness_cannot_be_replayed_onto_different_valid_archive_head(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "replay-secret"
    audit_a = AuditLog(str(tmp_path / "audit-a.jsonl"), hmac_key=secret)
    for index in range(1, 3):
        assert audit_a.record(_entry(index, request_prefix="alpha")) is True
    doc_a, report_a = collector.verify_checkpoint_document(
        audit_a.export_checkpoint("replay"), hmac_key=secret
    )
    private_pem, _, _, _ = _key()
    signer = collector.load_witness_signer(
        _write(tmp_path / "replay-witness.pem", private_pem)
    )
    primary_a = tmp_path / "archive-a"
    stored_a = collector.ingest_checkpoint(
        primary_a,
        doc_a,
        report_a,
        witness_signer=signer,
        saved_at="2026-12-24T00:00:00Z",
    )
    assert stored_a["status"] == "stored"
    assert stored_a["witness"]["present"] is True
    assert (primary_a / collector.WITNESS_NAME).is_file()

    # 另一条同样通过 HMAC 验签、相同 archive_seq 的合法归档，但链头不同
    audit_b = AuditLog(str(tmp_path / "audit-b.jsonl"), hmac_key=secret)
    for index in range(1, 3):
        assert audit_b.record(_entry(index, request_prefix="beta")) is True
    doc_b, report_b = collector.verify_checkpoint_document(
        audit_b.export_checkpoint("replay"), hmac_key=secret
    )
    primary_b = tmp_path / "archive-b"
    stored_b = collector.store_checkpoint(primary_b, doc_b, report_b)
    assert stored_b["status"] == "stored"
    assert stored_b["archive_seq"] == stored_a["archive_seq"]
    assert stored_b["entry_hash"] != stored_a["entry_hash"]
    public_path = _write(
        tmp_path / "replay-public.pem",
        signer["private_key"].public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii"),
    )
    assert collector.verify_archive(
        primary_b, hmac_key=secret, witness_public_keys=[public_path.read_text(encoding="utf-8")]
    )["valid"] is False  # 缺见证时要求见证

    # 把 A 的 witness.json 原样复制到 B：签名本身有效，但与 B 归档头不匹配
    shutil.copy2(primary_a / collector.WITNESS_NAME, primary_b / collector.WITNESS_NAME)
    replay = collector.verify_archive(
        primary_b, hmac_key=secret, witness_public_keys=[public_path.read_text(encoding="utf-8")]
    )
    assert replay["valid"] is False
    assert any("witness attestation mismatch" in item for item in replay["errors"])
    assert any("entry_hash" in item for item in replay["errors"])

    # 保留 witness 文件但删除归档头/索引：明确失败关闭
    broken = tmp_path / "archive-broken"
    broken.mkdir()
    shutil.copy2(primary_a / collector.WITNESS_NAME, broken / collector.WITNESS_NAME)
    broken_report = collector.verify_archive(
        broken, hmac_key=secret, witness_public_keys=[public_path.read_text(encoding="utf-8")]
    )
    assert broken_report["valid"] is False
    assert any("witness attestation exists without archive entries" in item for item in broken_report["errors"])

    # store_checkpoint 拒绝继续写入已有见证的归档（必须走 ingest_checkpoint 签名路径）
    with pytest.raises(collector.CheckpointError, match="witness attestation"):
        collector.store_checkpoint(primary_a, doc_a, report_a)


def test_witness_cli_input_errors_and_store_guard(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "input-secret"
    audit = AuditLog(str(tmp_path / "input-audit.jsonl"), hmac_key=secret)
    assert audit.record(_entry(1)) is True
    state: dict[str, Any] = {"doc": audit.export_checkpoint("input-test")}
    private_pem, public_pem, _, _ = _key()
    private_path = _write(tmp_path / "input-private.pem", private_pem)
    bad_key_path = _write(tmp_path / "bad-key.pem", "not a pem")
    primary = tmp_path / "input-archive"

    with _serve_checkpoint(_fetch_provider(state)) as base:
        common = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--hmac-key",
            secret,
        ]
        # --witness-key-id 必须与 --witness-signing-key 同时使用
        assert collector.main(common + ["--witness-key-id", "collector-a"]) == 2
        assert "--witness-key-id requires --witness-signing-key" in capsys.readouterr().err
        # 私钥文件不存在/无效/非 Ed25519 文本
        assert collector.main(common + ["--witness-signing-key", str(tmp_path / "missing.pem")]) == 2
        assert "failed to load witness signing key" in capsys.readouterr().err
        assert collector.main(common + ["--witness-signing-key", str(bad_key_path)]) == 2
        assert "failed to parse witness signing key" in capsys.readouterr().err
        # 非法见证公钥与吊销 key_id
        assert collector.main(
            ["--verify-only", "--out-dir", str(primary), "--hmac-key", secret,
             "--witness-public-key", str(bad_key_path)]
        ) == 2
        assert "invalid witness public key" in capsys.readouterr().err
        assert collector.main(
            ["--verify-only", "--out-dir", str(primary), "--hmac-key", secret,
             "--witness-revoked-key-id", "bad key id"]
        ) == 2
        assert "invalid witness revoked key id" in capsys.readouterr().err
        assert not (primary / collector.INDEX_NAME).exists()

        # 正常签名建立见证归档后，store_checkpoint 拒绝继续写入
        assert collector.main(common + ["--witness-signing-key", str(private_path)]) == 0
        assert json.loads(capsys.readouterr().out)["witness"]["present"] is True
        doc, verification = collector.verify_checkpoint_document(state["doc"], hmac_key=secret)
        with pytest.raises(collector.CheckpointError, match="witness attestation"):
            collector.store_checkpoint(primary, doc, verification)
        # --witness-key-id 可自定义见证 key_id
        custom = tmp_path / "custom-archive"
        assert collector.main(
            [
                "--url", base, "--api-key", "key-admin", "--out-dir", str(custom),
                "--hmac-key", secret, "--witness-signing-key", str(private_path),
                "--witness-key-id", "collector-2026",
            ]
        ) == 0
        custom_summary = json.loads(capsys.readouterr().out)
        assert custom_summary["witness"]["witness_key_id"] == "collector-2026"