"""v0.5.23 外部见证锚点缺失失败关闭与多锚点一致性测试。"""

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
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v523", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)


@pytest.fixture(autouse=True)
def _clean_witness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"witness-anchor-integrity-{index}",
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
    state["doc"] = audit.export_checkpoint("witness-anchor-integrity-test")
    return next_index + count


def _args(
    base: str,
    primary: Path,
    mirror: Path,
    private_path: Path,
    anchors: list[Path],
    *,
    secret: str,
    bootstrap: bool = False,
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
        secret,
        "--witness-signing-key",
        str(private_path),
    ]
    for anchor in anchors:
        args.extend(["--witness-anchor", str(anchor)])
    if bootstrap:
        args.append("--witness-anchor-bootstrap")
    return args


def _collect(
    base: str,
    primary: Path,
    mirror: Path,
    private_path: Path,
    anchors: list[Path],
    capsys: pytest.CaptureFixture[str],
    *,
    secret: str,
    bootstrap: bool = False,
) -> dict[str, Any]:
    args = _args(
        base,
        primary,
        mirror,
        private_path,
        anchors,
        secret=secret,
        bootstrap=bootstrap,
    )
    assert collector.main(args) == 0
    return json.loads(capsys.readouterr().out)


def _snapshot(paths: list[Path]) -> list[bytes | None]:
    return [path.read_bytes() if path.is_file() else None for path in paths]


def test_missing_witness_anchor_fail_closed_and_explicit_bootstrap(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-anchor-integrity-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    private_pem, public_pem, _, key_id = _key()
    private_path = tmp_path / "private.pem"
    private_path.write_text(private_pem, encoding="utf-8")
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor_a = tmp_path / "anchor-a.json"
    anchor_b = tmp_path / "anchor-b.json"

    with pytest.raises(collector.CheckpointError, match="witness anchor missing"):
        collector._preflight_witness_anchor_files(
            [str(anchor_a)], [], anchor_bootstrap=False
        )
    collector._preflight_witness_anchor_files(
        [str(anchor_a)], [], anchor_bootstrap=True
    )

    with _serve_checkpoint(state) as base:
        # 单锚点与多锚点：默认缺失失败关闭，不创建锚点/归档目录
        for anchors in ([anchor_a], [anchor_a, anchor_b]):
            args = _args(
                base,
                primary,
                mirror,
                private_path,
                anchors,
                secret=secret,
            )
            assert collector.main(args) == 2
            err = capsys.readouterr().err
            assert "witness anchor missing" in err
            assert "--witness-anchor-bootstrap" in err
            assert not anchor_a.exists()
            assert not anchor_b.exists()
            assert not primary.exists()
            assert not mirror.exists()

        # 显式 bootstrap 首次创建两个签名锚点
        first = _collect(
            base,
            primary,
            mirror,
            private_path,
            [anchor_a, anchor_b],
            capsys,
            secret=secret,
            bootstrap=True,
        )
        assert first["status"] == "stored"
        assert first["archive_seq"] == 1
        assert first["witness"]["witness_seq"] == 1
        assert first["witness"]["anchors_signed"] is True
        assert first["witness"]["anchor_bootstrap"] is True
        assert first["witness"]["anchors_created"] == [str(anchor_a), str(anchor_b)]
        assert first["witness"]["anchor_signature_key_id"] == key_id
        assert anchor_a.is_file() and anchor_b.is_file()
        assert anchor_a.read_bytes() == anchor_b.read_bytes()
        doc_a = json.loads(anchor_a.read_text(encoding="utf-8"))
        doc_b = json.loads(anchor_b.read_text(encoding="utf-8"))
        assert doc_a["witness_seq"] == 1
        report_first = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[doc_a, doc_b],
        )
        assert report_first["valid"] is True
        assert report_first["witness_anchor_count"] == 2
        assert report_first["witness_anchor_consistent"] is True
        assert report_first["witness_anchor_verified"] is True
        assert all(
            item["witness_anchor_count"] == 2
            and item["witness_anchor_consistent"] is True
            for item in report_first["archives"]
        )

        # 推进审计后删除其中一个锚点：不 bootstrap 必须失败关闭且不修改归档/已有锚点
        next_index = _advance(audit, state, next_index)
        anchor_a_bytes = anchor_a.read_bytes()
        anchor_b.unlink()
        watched = [
            anchor_a,
            anchor_b,
            primary / collector.INDEX_NAME,
            primary / collector.WITNESS_NAME,
            primary / collector.WITNESS_HISTORY_NAME,
            mirror / collector.INDEX_NAME,
            mirror / collector.WITNESS_NAME,
            mirror / collector.WITNESS_HISTORY_NAME,
        ]
        before = _snapshot(watched)
        args_no_bootstrap = _args(
            base,
            primary,
            mirror,
            private_path,
            [anchor_a, anchor_b],
            secret=secret,
        )
        assert collector.main(args_no_bootstrap) == 2
        err = capsys.readouterr().err
        assert "witness anchor missing" in err
        assert str(anchor_b) in err
        assert not anchor_b.exists()
        assert _snapshot(watched) == before
        assert anchor_a.read_bytes() == anchor_a_bytes

        # 显式 bootstrap 仅重建缺失锚点，同时推进并重签已有锚点
        second = _collect(
            base,
            primary,
            mirror,
            private_path,
            [anchor_a, anchor_b],
            capsys,
            secret=secret,
            bootstrap=True,
        )
        assert second["status"] == "stored"
        assert second["archive_seq"] == 2
        assert second["witness"]["witness_seq"] == 2
        assert second["witness"]["anchor_bootstrap"] is True
        assert second["witness"]["anchors_created"] == [str(anchor_b)]
        doc_a2 = json.loads(anchor_a.read_text(encoding="utf-8"))
        doc_b2 = json.loads(anchor_b.read_text(encoding="utf-8"))
        assert doc_a2["witness_seq"] == 2
        assert doc_b2["witness_seq"] == 2
        assert doc_a2["witness_hash"] == doc_b2["witness_hash"]
        assert doc_a2["signature"] != doc_a["signature"]
        assert doc_b2["signature"] != doc_b["signature"]

        final_report = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[doc_a2, doc_b2],
        )
        assert final_report["valid"] is True
        assert final_report["witness_anchor_count"] == 2
        assert final_report["witness_anchor_consistent"] is True
        assert final_report["witness_anchor_signature_verified"] is True


def test_multiple_witness_anchors_diverge_verify_and_collect_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    secret = "witness-anchor-divergence-secret"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=secret)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    private_pem, public_pem, _, _ = _key()
    private_path = tmp_path / "private.pem"
    private_path.write_text(private_pem, encoding="utf-8")
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor_a = tmp_path / "anchor-a.json"
    anchor_b = tmp_path / "anchor-b.json"

    with _serve_checkpoint(state) as base:
        _collect(
            base,
            primary,
            mirror,
            private_path,
            [anchor_a, anchor_b],
            capsys,
            secret=secret,
            bootstrap=True,
        )
        stale_a1_bytes = anchor_a.read_bytes()
        stale_a1_doc = json.loads(stale_a1_bytes.decode("utf-8"))
        assert stale_a1_doc["witness_seq"] == 1

        next_index = _advance(audit, state, next_index)
        second = _collect(
            base,
            primary,
            mirror,
            private_path,
            [anchor_a, anchor_b],
            capsys,
            secret=secret,
        )
        assert second["archive_seq"] == 2
        assert second["witness"]["witness_seq"] == 2
        assert second["witness"]["anchors_created"] == []
        assert second["witness"]["anchor_bootstrap"] is False
        current_a2_doc = json.loads(anchor_a.read_text(encoding="utf-8"))
        current_b2_doc = json.loads(anchor_b.read_text(encoding="utf-8"))
        current_a2_bytes = anchor_a.read_bytes()
        current_b2_bytes = anchor_b.read_bytes()
        assert current_a2_doc["witness_seq"] == 2
        assert current_b2_doc["witness_seq"] == 2

        # 单看每个锚点都合法且匹配历史，但两个锚点状态分叉时整体失败关闭
        diverged = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[stale_a1_doc, current_b2_doc],
        )
        assert diverged["valid"] is False
        assert diverged["witness_anchor_count"] == 2
        assert diverged["witness_anchor_consistent"] is False
        assert diverged["witness_anchor_verified"] is False
        assert diverged["witness_anchor_signature_verified"] is True
        assert any("witness anchors diverge" in e for e in diverged["errors"])
        assert len(diverged["witness_anchor_reports"]) == 2
        assert all(item["valid"] is True for item in diverged["witness_anchor_reports"])
        assert all(
            item["witness_anchor_count"] == 2
            and item["witness_anchor_consistent"] is False
            and item["witness_anchor_verified"] is False
            for item in diverged["archives"]
        )
        diverged_reverse = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[current_b2_doc, stale_a1_doc],
        )
        assert diverged_reverse["valid"] is False
        assert diverged_reverse["witness_anchor_consistent"] is False

        # 两个锚点指向同一状态（重复文件内容）时通过
        consistent = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=[current_a2_doc, current_b2_doc],
        )
        assert consistent["valid"] is True
        assert consistent["witness_anchor_count"] == 2
        assert consistent["witness_anchor_consistent"] is True

        # 锚点文件分叉时，下一次采集在写入前失败关闭
        anchor_a.write_bytes(stale_a1_bytes)
        next_index = _advance(audit, state, next_index)
        watched = [
            anchor_a,
            anchor_b,
            primary / collector.INDEX_NAME,
            primary / collector.WITNESS_NAME,
            primary / collector.WITNESS_HISTORY_NAME,
            primary / collector.WITNESS_HISTORY_MANIFEST_NAME,
            mirror / collector.INDEX_NAME,
            mirror / collector.WITNESS_NAME,
            mirror / collector.WITNESS_HISTORY_NAME,
            mirror / collector.WITNESS_HISTORY_MANIFEST_NAME,
        ]
        before = _snapshot(watched)
        args = _args(
            base,
            primary,
            mirror,
            private_path,
            [anchor_a, anchor_b],
            secret=secret,
        )
        assert collector.main(args) == 1
        err = json.loads(capsys.readouterr().out)
        assert err["status"] == "error"
        assert "witness anchors diverge" in err["error"]
        assert _snapshot(watched) == before

        # 恢复一致锚点后可继续正常推进并同步更新两个锚点
        anchor_a.write_bytes(current_a2_bytes)
        third = _collect(
            base,
            primary,
            mirror,
            private_path,
            [anchor_a, anchor_b],
            capsys,
            secret=secret,
        )
        assert third["status"] == "stored"
        assert third["archive_seq"] == 3
        assert third["witness"]["witness_seq"] == 3
        assert third["witness"]["anchors_created"] == []
        final_docs = [
            json.loads(anchor_a.read_text(encoding="utf-8")),
            json.loads(anchor_b.read_text(encoding="utf-8")),
        ]
        assert final_docs[0]["witness_seq"] == 3
        assert final_docs[1]["witness_seq"] == 3
        assert final_docs[0]["witness_hash"] == final_docs[1]["witness_hash"]
        assert current_b2_bytes != anchor_b.read_bytes()
        final_report = collector.verify_archive(
            primary,
            mirror_dirs=[mirror],
            hmac_key=secret,
            witness_public_keys=[public_pem],
            witness_anchors=final_docs,
        )
        assert final_report["valid"] is True
        assert final_report["witness_anchor_count"] == 2
        assert final_report["witness_anchor_consistent"] is True
        assert final_report["witness_anchor_verified"] is True