"""v0.5.16 外部检查点多副本归档与修复测试。"""

from __future__ import annotations

import base64
import copy
import hashlib
import importlib.util
import json
import shutil
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.audit import AuditLog, utc_now

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "fetch_audit_checkpoint.py"
VERIFY_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_audit_bundle.py"
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v515", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)
_verify_spec = importlib.util.spec_from_file_location("verify_audit_bundle_v515", VERIFY_PATH)
assert _verify_spec is not None and _verify_spec.loader is not None
verify_script = importlib.util.module_from_spec(_verify_spec)
_verify_spec.loader.exec_module(verify_script)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"collector-{index}",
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
    return private_pem, public_pem, base64.b64encode(raw).decode("ascii")


def _key_id(public_b64: str) -> str:
    return f"ed25519:{hashlib.sha256(base64.b64decode(public_b64)).hexdigest()[:16]}"


def _signed_crl(
    authority_private: Ed25519PrivateKey,
    revoked: list[str],
    *,
    issued_at: str | None = None,
    next_update: str | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    issued_at = issued_at or (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    next_update = next_update or (now + timedelta(days=7)).isoformat().replace("+00:00", "Z")
    raw_pub = authority_private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    doc: dict[str, Any] = {
        "version": 1,
        "crl_version": 1,
        "issued_at": issued_at,
        "next_update": next_update,
        "revoked_key_ids": revoked,
        "signature_algorithm": "ed25519",
        "authority_key_id": f"ed25519:{hashlib.sha256(raw_pub).hexdigest()[:16]}",
    }
    unsigned = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
        "utf-8"
    )
    doc["signature"] = base64.b64encode(authority_private.sign(unsigned)).decode("ascii")
    return doc


@contextmanager
def _serve_checkpoint(provider: Any) -> Iterator[str]:
    """起一个本地 HTTP 服务，provider(handler) 返回 (status_code, payload)。"""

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


def _read_index(out_dir: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in (out_dir / collector.INDEX_NAME).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_collector_hmac_archive_idempotent_ahead_rollback_and_tamper(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "collector-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    for i in range(1, 4):
        assert audit.record(_entry(i)) is True
    cp3 = audit.export_checkpoint("tester")
    state: dict[str, Any] = {"doc": cp3}

    def provider(handler: BaseHTTPRequestHandler) -> tuple[int, dict[str, Any]]:
        if handler.headers.get("X-API-Key") != "key-admin":
            return 401, {"code": 1004, "msg": "unauthorized", "data": None}
        return 200, {"code": 0, "msg": "success", "data": state["doc"]}

    out = tmp_path / "archive"
    with _serve_checkpoint(provider) as base:
        base_args = [
            "--url",
            base,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(out),
            "--hmac-key",
            secret,
        ]
        assert collector.main(base_args) == 0
        first = json.loads(capsys.readouterr().out)
        assert first["status"] == "stored"
        assert first["archive_seq"] == 1
        assert first["file"] == "checkpoint_00000001.json"
        assert first["prev_hash"] == collector.GENESIS_HASH
        assert first["checkpoint"]["signature_algorithm"] == "hmac-sha256"
        assert first["checkpoint"]["signature_valid"] is True
        assert first["checkpoint"]["last_seq"] == 3
        assert secret not in json.dumps(first)

        rows = _read_index(out)
        assert len(rows) == 1
        assert rows[0]["last_seq"] == 3
        assert rows[0]["head_hash"] == cp3["head_hash"]
        assert rows[0]["checked_lines"] == 3
        assert rows[0]["signature_algorithm"] == "hmac-sha256"
        assert (out / "latest.json").is_file()
        assert (out / "checkpoint_00000001.json").is_file()
        assert json.loads((out / "latest.json").read_text(encoding="utf-8")) == cp3
        first_raw = (out / "checkpoint_00000001.json").read_bytes()
        report = collector.verify_archive(out, hmac_key=secret)
        assert report["valid"] is True
        assert report["entry_count"] == 1
        assert report["last_seq"] == 3
        assert report["signature_required"] is True

        # 同链路状态的新鲜检查点（generated_at 不同、签名不同）：幂等 unchanged，不追加
        cp3_fresh = audit.export_checkpoint("tester")
        assert cp3_fresh["generated_at"] != cp3["generated_at"] or cp3_fresh["signature"] != cp3["signature"]
        state["doc"] = cp3_fresh
        assert collector.main(base_args) == 0
        unchanged = json.loads(capsys.readouterr().out)
        assert unchanged["status"] == "unchanged"
        assert unchanged["archive_seq"] == 1
        assert len(_read_index(out)) == 1
        assert (out / "checkpoint_00000001.json").read_bytes() == first_raw

        # 审计追加到 seq5：归档追加第二份快照，索引哈希链相连
        for i in range(4, 6):
            assert audit.record(_entry(i)) is True
        cp5 = audit.export_checkpoint("tester")
        state["doc"] = cp5
        assert collector.main(base_args) == 0
        second = json.loads(capsys.readouterr().out)
        assert second["status"] == "stored"
        assert second["archive_seq"] == 2
        assert second["file"] == "checkpoint_00000002.json"
        assert second["prev_hash"] == first["entry_hash"]
        rows = _read_index(out)
        assert len(rows) == 2
        assert rows[1]["prev_hash"] == rows[0]["entry_hash"]
        assert rows[1]["last_seq"] == 5
        assert rows[1]["entry_hash"] == second["entry_hash"]
        assert json.loads((out / "latest.json").read_text(encoding="utf-8")) == cp5
        report = collector.verify_archive(out, hmac_key=secret)
        assert report["valid"] is True
        assert report["entry_count"] == 2
        assert report["last_seq"] == 5
        assert report["head_hash"] == cp5["head_hash"]

        # 归档里的最新检查点可直接给离线验证脚本使用（并满足 require_signed_checkpoint）
        bundle5 = audit.export_bundle("tester")
        offline_ok = verify_script.verify_bundle(
            bundle5,
            hmac_key=secret,
            checkpoint=json.loads((out / "latest.json").read_text(encoding="utf-8")),
            require_signed_checkpoint=True,
        )
        assert offline_ok["valid"] is True
        assert offline_ok["checkpoint_check"]["signature_valid"] is True
        assert offline_ok["checkpoint_check"]["matched_head_hash"] == cp5["head_hash"]

        # 外部归档拒绝回滚：服务端或中间人把检查点回退到 seq3
        state["doc"] = cp3
        assert collector.main(base_args) == 1
        err = json.loads(capsys.readouterr().out)
        assert err["status"] == "error"
        assert "checkpoint rollback detected: seq 3 < 5" in err["error"]
        assert len(_read_index(out)) == 2

        # 外部归档拒绝分叉：同 seq5 但链头不同（即使攻击者持有合法签名密钥重签）
        fork = copy.deepcopy(cp5)
        fork["head_hash"] = "f" * 64
        fork["signature"] = verify_script._compute_manifest_signature(fork, secret)
        state["doc"] = fork
        assert collector.main(base_args) == 1
        err = json.loads(capsys.readouterr().out)
        assert "checkpoint equivocation detected: seq 5 has different head_hash" in err["error"]
        assert len(_read_index(out)) == 2

        # 同 seq 状态漂移（checked_lines 变了但 seq/head 没变）也拒绝
        drift = copy.deepcopy(cp5)
        drift["checked_lines"] = int(cp5["checked_lines"]) + 1
        drift["signature"] = verify_script._compute_manifest_signature(drift, secret)
        state["doc"] = drift
        assert collector.main(base_args) == 1
        err = json.loads(capsys.readouterr().out)
        assert "checkpoint chain state changed at same seq 5" in err["error"]
        assert len(_read_index(out)) == 2

        # --verify-only 正常通过；错误 HMAC 密钥拒绝
        assert collector.main(
            ["--verify-only", "--out-dir", str(out), "--hmac-key", secret]
        ) == 0
        verify_ok = json.loads(capsys.readouterr().out)
        assert verify_ok["status"] == "valid"
        assert verify_ok["signatures_checked"] is True
        assert collector.main(
            ["--verify-only", "--out-dir", str(out), "--hmac-key", "wrong-secret"]
        ) == 1
        verify_bad = json.loads(capsys.readouterr().out)
        assert verify_bad["status"] == "invalid"
        assert any("signature" in item for item in verify_bad["errors"])

    # 篡改归档快照文件：完整性校验立即失败
    tampered = tmp_path / "archive-tampered"
    tampered.mkdir()
    for name in ("index.jsonl", "latest.json", "checkpoint_00000001.json", "checkpoint_00000002.json"):
        (tampered / name).write_bytes((out / name).read_bytes())
    target = tampered / "checkpoint_00000001.json"
    target.write_bytes(target.read_bytes().replace(b'"checked_lines": 3', b'"checked_lines": 4', 1))
    report = collector.verify_archive(tampered, hmac_key=secret)
    assert report["valid"] is False
    assert any("sha256 mismatch" in item for item in report["errors"])

    # 索引行被篡改（即使同步改文件哈希）：entry_hash 链断裂
    tampered2 = tmp_path / "archive-index-tampered"
    tampered2.mkdir()
    for name in ("index.jsonl", "latest.json", "checkpoint_00000001.json", "checkpoint_00000002.json"):
        (tampered2 / name).write_bytes((out / name).read_bytes())
    index_path = tampered2 / "index.jsonl"
    rows = _read_index(tampered2)
    rows[0]["last_seq"] = 99
    index_path.write_text(
        "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n", encoding="utf-8"
    )
    report2 = collector.verify_archive(tampered2, hmac_key=secret)
    assert report2["valid"] is False
    assert any("entry_hash mismatch" in item for item in report2["errors"])

    # 删除归档第二份文件但保留索引：失败关闭
    missing = tmp_path / "archive-missing"
    missing.mkdir()
    for name in ("index.jsonl", "latest.json", "checkpoint_00000001.json"):
        (missing / name).write_bytes((out / name).read_bytes())
    report3 = collector.verify_archive(missing, hmac_key=secret)
    assert report3["valid"] is False
    assert any("checkpoint file missing" in item for item in report3["errors"])


def test_collector_ed25519_trust_revocation_crl_and_unsigned_policy(tmp_path: Path) -> None:
    private_pem, public_pem, public_b64 = _key()
    _, other_public_pem, _ = _key()
    key_id = _key_id(public_b64)
    public_file = tmp_path / "public.pem"
    public_file.write_text(public_pem, encoding="utf-8")
    wrong_file = tmp_path / "wrong.pem"
    wrong_file.write_text(other_public_pem, encoding="utf-8")

    audit = AuditLog(
        str(tmp_path / "signed.jsonl"),
        signing_private_key_pem=private_pem,
        signing_key_id=key_id,
    )
    for i in range(1, 3):
        assert audit.record(_entry(i)) is True
    cp2 = audit.export_checkpoint("tester")
    assert cp2["signature_algorithm"] == "ed25519"
    assert cp2["key_id"] == key_id

    doc, report = collector.verify_checkpoint_document(cp2, public_keys=[public_pem])
    assert doc["head_hash"] == cp2["head_hash"]
    assert report["valid"] is True
    assert report["signature_algorithm"] == "ed25519"
    assert report["signature_valid"] is True
    assert report["key_id"] == key_id
    assert report["signature_required"] is True

    with pytest.raises(collector.CheckpointError, match="checkpoint signing key unavailable"):
        collector.verify_checkpoint_document(cp2)
    with pytest.raises(collector.CheckpointError, match="checkpoint signing key mismatch"):
        collector.verify_checkpoint_document(cp2, public_keys=[other_public_pem])
    with pytest.raises(collector.CheckpointError, match="checkpoint signing key revoked"):
        collector.verify_checkpoint_document(cp2, public_keys=[public_pem], revoked_key_ids=[key_id])

    # 篡改后保留原签名：验签失败
    tampered = copy.deepcopy(cp2)
    tampered["last_seq"] = 1
    with pytest.raises(collector.CheckpointError, match="checkpoint signature invalid"):
        collector.verify_checkpoint_document(tampered, public_keys=[public_pem])

    # 签名吊销列表：命中即拒绝，过期也拒绝
    authority_private = Ed25519PrivateKey.generate()
    authority_public_pem = authority_private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    crl = _signed_crl(authority_private, [key_id])
    with pytest.raises(collector.CheckpointError, match="checkpoint signing key revoked"):
        collector.verify_checkpoint_document(
            cp2,
            public_keys=[public_pem],
            revocation_list=crl,
            revocation_public_key=authority_public_pem,
        )
    expired_crl = _signed_crl(
        authority_private,
        [],
        issued_at=(datetime.now(timezone.utc) - timedelta(days=10)).isoformat().replace("+00:00", "Z"),
        next_update=(datetime.now(timezone.utc) - timedelta(days=1)).isoformat().replace("+00:00", "Z"),
    )
    with pytest.raises(collector.CheckpointError, match="revocation list expired"):
        collector.verify_checkpoint_document(
            cp2,
            public_keys=[public_pem],
            revocation_list=expired_crl,
            revocation_public_key=authority_public_pem,
        )
    valid_crl = _signed_crl(authority_private, ["ed25519:someone-else"])
    doc_crl, report_crl = collector.verify_checkpoint_document(
        cp2,
        public_keys=[public_pem],
        revocation_list=valid_crl,
        revocation_public_key=authority_public_pem,
    )
    assert doc_crl["last_seq"] == 2
    assert report_crl["revocation_list_version"] == 1
    assert report_crl["revoked_key_count"] == 1

    # 签名归档：store -> verify_archive 信任配置生效
    out = tmp_path / "signed-archive"
    stored = collector.store_checkpoint(out, doc, report, saved_at="2026-12-24T00:00:00Z")
    assert stored["status"] == "stored"
    assert collector.verify_archive(out, public_keys=[public_pem])["valid"] is True
    missing_key = collector.verify_archive(out)
    assert missing_key["valid"] is False
    assert any("signing key unavailable" in item for item in missing_key["errors"])
    wrong_key = collector.verify_archive(out, public_keys=[other_public_pem])
    assert wrong_key["valid"] is False
    assert any("signing key mismatch" in item for item in wrong_key["errors"])
    revoked_archive = collector.verify_archive(
        out, public_keys=[public_pem], revoked_key_ids=[key_id]
    )
    assert revoked_archive["valid"] is False
    assert any("signing key revoked" in item for item in revoked_archive["errors"])
    crl_archive = collector.verify_archive(
        out,
        public_keys=[public_pem],
        revocation_list=crl,
        revocation_public_key=authority_public_pem,
    )
    assert crl_archive["valid"] is False
    assert any("signing key revoked" in item for item in crl_archive["errors"])

    # --verify-only CLI 支持 Ed25519 公钥文件
    assert collector.main(["--verify-only", "--out-dir", str(out), "--public-key", str(public_file)]) == 0
    assert collector.main(["--verify-only", "--out-dir", str(out), "--public-key", str(wrong_file)]) == 1
    assert collector.main(["--verify-only", "--out-dir", str(out)]) == 1

    # 未签名检查点：默认拒绝；显式 --allow-unsigned 才归档
    plain = AuditLog(str(tmp_path / "plain.jsonl"))
    assert plain.record(_entry(1)) is True
    plain_cp = plain.export_checkpoint("tester")
    assert plain_cp["signature_algorithm"] == "none"
    assert plain_cp["signature"] is None
    with pytest.raises(collector.CheckpointError, match="checkpoint signature required"):
        collector.verify_checkpoint_document(plain_cp)
    plain_doc, plain_report = collector.verify_checkpoint_document(plain_cp, allow_unsigned=True)
    assert plain_report["signature_valid"] is None
    assert plain_report["signature_required"] is False
    unsigned_out = tmp_path / "unsigned-archive"
    collector.store_checkpoint(unsigned_out, plain_doc, plain_report)
    assert collector.verify_archive(unsigned_out, allow_unsigned=True)["valid"] is True
    strict = collector.verify_archive(unsigned_out)
    assert strict["valid"] is False
    assert any("checkpoint signature required" in item for item in strict["errors"])


def test_collector_http_auth_errors_and_unsigned_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plain = AuditLog(str(tmp_path / "http-plain.jsonl"))
    assert plain.record(_entry(1)) is True
    cp = plain.export_checkpoint("tester")
    state: dict[str, Any] = {"doc": cp, "mode": "ok"}

    def provider(handler: BaseHTTPRequestHandler) -> tuple[int, dict[str, Any]]:
        if state["mode"] == "api_error":
            return 200, {"code": 1005, "msg": "forbidden", "data": None}
        if handler.headers.get("X-API-Key") != "key-admin":
            return 401, {"code": 1004, "msg": "unauthorized", "data": None}
        return 200, {"code": 0, "msg": "success", "data": state["doc"]}

    out = tmp_path / "http-archive"
    with _serve_checkpoint(provider) as base:
        # 401 无权限：失败且不创建归档
        assert collector.main(
            ["--url", base, "--api-key", "wrong", "--out-dir", str(out), "--allow-unsigned"]
        ) == 1
        err = json.loads(capsys.readouterr().out)
        assert err["status"] == "error"
        assert "HTTP 401" in err["error"]
        assert "unauthorized" in err["error"]
        assert not out.exists()

        # API 错误包装 code != 0 也拒绝
        state["mode"] = "api_error"
        assert collector.main(
            ["--url", base, "--api-key", "key-admin", "--out-dir", str(out), "--allow-unsigned"]
        ) == 1
        err = json.loads(capsys.readouterr().out)
        assert "checkpoint API error code 1005" in err["error"]
        assert not out.exists()
        state["mode"] = "ok"

        # 默认要求签名：未签名检查点被拒绝，不落盘
        assert collector.main(
            ["--url", base, "--api-key", "key-admin", "--out-dir", str(out)]
        ) == 1
        err = json.loads(capsys.readouterr().out)
        assert "checkpoint signature required" in err["error"]
        assert not out.exists()

        # 显式 --allow-unsigned 才归档；summary 标明 signature_required=false
        assert collector.main(
            ["--url", base, "--api-key", "key-admin", "--out-dir", str(out), "--allow-unsigned"]
        ) == 0
        stored = json.loads(capsys.readouterr().out)
        assert stored["status"] == "stored"
        assert stored["checkpoint"]["signature_algorithm"] == "none"
        assert stored["checkpoint"]["signature_valid"] is None
        assert stored["checkpoint"]["signature_required"] is False
        rows = _read_index(out)
        assert rows[0]["signature_algorithm"] == "none"
        assert rows[0]["key_id"] is None
        assert collector.verify_archive(out, allow_unsigned=True)["valid"] is True

        # 归档存在后漏传 --allow-unsigned 的 verify-only 拒绝未签名归档
        assert collector.main(["--verify-only", "--out-dir", str(out)]) == 1
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == "invalid"
        assert any("checkpoint signature required" in item for item in report["errors"])

    # 不存在的归档 --verify-only 失败
    assert collector.main(["--verify-only", "--out-dir", str(tmp_path / "no-such")]) == 1
    missing = json.loads(capsys.readouterr().out)
    assert missing["status"] == "invalid"
    assert any("archive does not exist" in item for item in missing["errors"])


def test_collector_mirrors_sync_repair_and_rebuild_missing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "mirror-secret"
    audit = AuditLog(str(tmp_path / "mirror-audit.jsonl"), hmac_key=secret)
    for i in range(1, 3):
        assert audit.record(_entry(i)) is True
    state: dict[str, Any] = {"doc": audit.export_checkpoint("mirror-test")}

    def provider(handler: BaseHTTPRequestHandler) -> tuple[int, dict[str, Any]]:
        if handler.headers.get("X-API-Key") != "key-admin":
            return 401, {"code": 1004, "msg": "unauthorized", "data": None}
        return 200, {"code": 0, "msg": "success", "data": state["doc"]}

    primary = tmp_path / "primary"
    mirror1 = tmp_path / "mirror-1"
    mirror2 = tmp_path / "mirror-2"
    mirror2_backup = tmp_path / "mirror-2-seq1-backup"
    with _serve_checkpoint(provider) as base:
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
        ]
        assert collector.main(base_args) == 0
        first = json.loads(capsys.readouterr().out)
        assert first["status"] == "stored"
        assert first["archive_seq"] == 1
        assert first["mirror_count"] == 2
        assert first["repaired_dirs"] == []
        assert [item["status"] for item in first["targets"]] == ["stored", "stored", "stored"]
        assert len(first["targets"]) == 3
        assert all(item["entry_hash"] == first["entry_hash"] for item in first["targets"])
        for target in (primary, mirror1, mirror2):
            assert len(_read_index(target)) == 1
            assert (target / "checkpoint_00000001.json").read_bytes() == (
                primary / "checkpoint_00000001.json"
            ).read_bytes()
            assert (target / "latest.json").read_bytes() == (primary / "latest.json").read_bytes()
        shutil.copytree(mirror2, mirror2_backup)

        # 同状态的新鲜检查点：所有副本均 unchanged，不重复追加
        state["doc"] = audit.export_checkpoint("mirror-test")
        assert collector.main(base_args) == 0
        unchanged = json.loads(capsys.readouterr().out)
        assert unchanged["status"] == "unchanged"
        assert unchanged["archive_seq"] == 1
        assert unchanged["repaired_dirs"] == []
        assert [item["status"] for item in unchanged["targets"]] == [
            "unchanged",
            "unchanged",
            "unchanged",
        ]
        assert all(len(_read_index(target)) == 1 for target in (primary, mirror1, mirror2))

        # 审计推进到 seq4：三副本同步追加第二份快照，索引与快照字节一致
        for i in range(3, 5):
            assert audit.record(_entry(i)) is True
        state["doc"] = audit.export_checkpoint("mirror-test")
        assert collector.main(base_args) == 0
        second = json.loads(capsys.readouterr().out)
        assert second["status"] == "stored"
        assert second["archive_seq"] == 2
        assert second["prev_hash"] == first["entry_hash"]
        assert second["mirror_count"] == 2
        for target in (primary, mirror1, mirror2):
            rows = _read_index(target)
            assert len(rows) == 2
            assert rows == _read_index(primary)
            assert (target / "checkpoint_00000002.json").read_bytes() == (
                primary / "checkpoint_00000002.json"
            ).read_bytes()
            assert (target / "latest.json").read_bytes() == (primary / "latest.json").read_bytes()
        verify_ok = collector.verify_archive(
            primary, mirror_dirs=[mirror1, mirror2], hmac_key=secret
        )
        assert verify_ok["valid"] is True
        assert verify_ok["entry_count"] == 2
        assert verify_ok["mirror_count"] == 2
        assert verify_ok["mirrors_consistent"] is True
        assert [item["entry_count"] for item in verify_ok["archives"]] == [2, 2, 2]

        # 模拟 mirror-2 落后到 seq1 快照（例如上次写入中断）：verify-only 报不一致
        shutil.rmtree(mirror2)
        shutil.copytree(mirror2_backup, mirror2)
        verify_args = [
            "--verify-only",
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror1),
            "--mirror-dir",
            str(mirror2),
            "--hmac-key",
            secret,
        ]
        assert collector.main(verify_args) == 1
        lagging_report = json.loads(capsys.readouterr().out)
        assert lagging_report["status"] == "invalid"
        assert lagging_report["mirrors_consistent"] is False
        assert any("archive divergence detected" in item for item in lagging_report["errors"])

        # 再次采集同一状态：不改领先副本，自动从领先历史补齐落后副本并返回 repaired
        assert collector.main(base_args) == 0
        repaired = json.loads(capsys.readouterr().out)
        assert repaired["status"] == "repaired"
        assert repaired["archive_seq"] == 2
        assert repaired["entry_hash"] == second["entry_hash"]
        assert repaired["repaired_dirs"] == [str(mirror2)]
        assert [item["status"] for item in repaired["targets"]] == [
            "unchanged",
            "unchanged",
            "repaired",
        ]
        assert _read_index(mirror2) == _read_index(primary)
        assert (mirror2 / "checkpoint_00000002.json").read_bytes() == (
            primary / "checkpoint_00000002.json"
        ).read_bytes()
        assert (mirror2 / "latest.json").read_bytes() == (primary / "latest.json").read_bytes()
        assert collector.main(verify_args) == 0
        after_repair = json.loads(capsys.readouterr().out)
        assert after_repair["valid"] is True
        assert after_repair["mirrors_consistent"] is True
        assert [item["entry_count"] for item in after_repair["archives"]] == [2, 2, 2]

        # 模拟整个镜像目录丢失：verify-only 失败；再次采集自动重建完整历史
        shutil.rmtree(mirror1)
        assert collector.main(verify_args) == 1
        missing_report = json.loads(capsys.readouterr().out)
        assert any("archive does not exist" in item for item in missing_report["errors"])
        assert collector.main(base_args) == 0
        rebuilt = json.loads(capsys.readouterr().out)
        assert rebuilt["status"] == "repaired"
        assert rebuilt["repaired_dirs"] == [str(mirror1)]
        assert _read_index(mirror1) == _read_index(primary)
        assert (mirror1 / "latest.json").read_bytes() == (primary / "latest.json").read_bytes()
        assert collector.main(verify_args) == 0
        final = json.loads(capsys.readouterr().out)
        assert final["valid"] is True
        assert final["mirrors_consistent"] is True

        # 重复目录（主目录或镜像目录自身）属于命令行输入错误，退出码 2 且不写入
        index_before = (primary / "index.jsonl").read_bytes()
        assert collector.main(
            [
                "--url",
                base,
                "--api-key",
                "key-admin",
                "--out-dir",
                str(primary),
                "--mirror-dir",
                str(primary),
                "--hmac-key",
                secret,
            ]
        ) == 2
        assert "duplicates another archive directory" in capsys.readouterr().err
        assert collector.main(
            [
                "--verify-only",
                "--out-dir",
                str(primary),
                "--mirror-dir",
                str(mirror1),
                "--mirror-dir",
                str(mirror1),
                "--hmac-key",
                secret,
            ]
        ) == 2
        assert "duplicates another archive directory" in capsys.readouterr().err
        assert (primary / "index.jsonl").read_bytes() == index_before


def test_collector_mirrors_detect_divergence_and_reject_without_writing(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "divergence-secret"
    audit = AuditLog(str(tmp_path / "primary-audit.jsonl"), hmac_key=secret)
    for i in range(1, 3):
        assert audit.record(_entry(i)) is True
    cp_primary = audit.export_checkpoint("mirror-test")
    doc_primary, report_primary = collector.verify_checkpoint_document(
        cp_primary, hmac_key=secret
    )
    primary = tmp_path / "primary-divergence"
    stored = collector.store_checkpoint(primary, doc_primary, report_primary)
    assert stored["status"] == "stored"
    assert stored["archive_seq"] == 1

    # 另一条独立审计链的第 1 份检查点签名合法、结构合法，但历史与主归档不同
    other = AuditLog(str(tmp_path / "other-audit.jsonl"), hmac_key=secret)
    other_entry = _entry(9)
    other_entry["request_id"] = "divergent-request"
    assert other.record(other_entry) is True
    cp_other = other.export_checkpoint("mirror-test")
    doc_other, report_other = collector.verify_checkpoint_document(cp_other, hmac_key=secret)
    mirror = tmp_path / "mirror-divergence"
    other_stored = collector.store_checkpoint(
        mirror, doc_other, report_other, saved_at="2026-12-24T00:00:00Z"
    )
    assert other_stored["status"] == "stored"
    assert other_stored["entry_hash"] != stored["entry_hash"]
    assert collector.verify_archive(primary, hmac_key=secret)["valid"] is True
    assert collector.verify_archive(mirror, hmac_key=secret)["valid"] is True

    # 两个独立合法的单人副本放到一起：verify-only 检出跨副本历史分叉
    verify_args = [
        "--verify-only",
        "--out-dir",
        str(primary),
        "--mirror-dir",
        str(mirror),
        "--hmac-key",
        secret,
    ]
    assert collector.main(verify_args) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "invalid"
    assert report["mirrors_consistent"] is False
    assert any("archive divergence detected" in item for item in report["errors"])

    # 服务端推进到 seq3 后采集仍必须先拒绝分叉，且任何副本都不得被写入
    assert audit.record(_entry(3)) is True
    cp_primary3 = audit.export_checkpoint("mirror-test")
    state: dict[str, Any] = {"doc": cp_primary3}

    def provider(handler: BaseHTTPRequestHandler) -> tuple[int, dict[str, Any]]:
        return 200, {"code": 0, "msg": "success", "data": state["doc"]}

    primary_index_before = (primary / "index.jsonl").read_bytes()
    primary_latest_before = (primary / "latest.json").read_bytes()
    mirror_index_before = (mirror / "index.jsonl").read_bytes()
    mirror_latest_before = (mirror / "latest.json").read_bytes()
    with _serve_checkpoint(provider) as base:
        assert collector.main(
            [
                "--url",
                base,
                "--out-dir",
                str(primary),
                "--mirror-dir",
                str(mirror),
                "--hmac-key",
                secret,
            ]
        ) == 1
        err = json.loads(capsys.readouterr().out)
        assert err["status"] == "error"
        assert "archive divergence detected" in err["error"]
    assert (primary / "index.jsonl").read_bytes() == primary_index_before
    assert (primary / "latest.json").read_bytes() == primary_latest_before
    assert (mirror / "index.jsonl").read_bytes() == mirror_index_before
    assert (mirror / "latest.json").read_bytes() == mirror_latest_before
    assert len(_read_index(primary)) == 1
    assert len(_read_index(mirror)) == 1


def test_collector_mirror_rebuilds_lagging_primary_with_ed25519(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    private_pem, public_pem, _ = _key()
    public_file = tmp_path / "public.pem"
    public_file.write_text(public_pem, encoding="utf-8")
    audit = AuditLog(
        str(tmp_path / "signed-mirror-audit.jsonl"),
        signing_private_key_pem=private_pem,
    )
    assert audit.record(_entry(1)) is True
    state: dict[str, Any] = {"doc": audit.export_checkpoint("mirror-test")}

    def provider(handler: BaseHTTPRequestHandler) -> tuple[int, dict[str, Any]]:
        return 200, {"code": 0, "msg": "success", "data": state["doc"]}

    primary = tmp_path / "signed-primary"
    mirror = tmp_path / "signed-mirror"
    primary_seq1_backup = tmp_path / "signed-primary-seq1-backup"
    with _serve_checkpoint(provider) as base:
        base_args = [
            "--url",
            base,
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror),
            "--public-key",
            str(public_file),
        ]
        assert collector.main(base_args) == 0
        first = json.loads(capsys.readouterr().out)
        assert first["status"] == "stored"
        assert first["checkpoint"]["signature_algorithm"] == "ed25519"
        assert first["checkpoint"]["signature_valid"] is True
        shutil.copytree(primary, primary_seq1_backup)

        assert audit.record(_entry(2)) is True
        state["doc"] = audit.export_checkpoint("mirror-test")
        assert collector.main(base_args) == 0
        second = json.loads(capsys.readouterr().out)
        assert second["status"] == "stored"
        assert second["archive_seq"] == 2

        # 主归档回退到 seq1（镜像仍领先）：verify-only 不一致，采集器以领先副本修复主归档
        shutil.rmtree(primary)
        shutil.copytree(primary_seq1_backup, primary)
        verify_args = [
            "--verify-only",
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror),
            "--public-key",
            str(public_file),
        ]
        assert collector.main(verify_args) == 1
        lag = json.loads(capsys.readouterr().out)
        assert lag["mirrors_consistent"] is False
        assert any("archive divergence detected" in item for item in lag["errors"])
        assert collector.main(base_args) == 0
        repaired = json.loads(capsys.readouterr().out)
        assert repaired["status"] == "repaired"
        assert repaired["out_dir"] == str(primary)
        assert repaired["archive_seq"] == 2
        assert repaired["entry_hash"] == second["entry_hash"]
        assert repaired["repaired_dirs"] == [str(primary)]
        assert [item["status"] for item in repaired["targets"]] == ["repaired", "unchanged"]
        assert _read_index(primary) == _read_index(mirror)
        assert (primary / "latest.json").read_bytes() == (mirror / "latest.json").read_bytes()
        assert collector.main(verify_args) == 0
        after = json.loads(capsys.readouterr().out)
        assert after["valid"] is True
        assert after["mirrors_consistent"] is True
        assert after["signatures_checked"] is True
        assert [item["entry_count"] for item in after["archives"]] == [2, 2]