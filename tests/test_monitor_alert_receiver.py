"""v0.5.46 透明日志监控告警接收服务、幂等去重与签名回执测试（v0.5.47 增加签名检查点）。"""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import external_anchor as anchor  # noqa: E402
import monitor_alert_receiver as receiver  # noqa: E402
import transparency_log_monitor as monitor  # noqa: E402
import verify_monitor_alert_receipt as receipt_verifier  # noqa: E402


def _key_bundle(tmp_path: Path, name: str) -> dict[str, Any]:
    private_key = Ed25519PrivateKey.generate()
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_path = tmp_path / f"{name}_private.pem"
    public_path = tmp_path / f"{name}_public.pem"
    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)
    key_id = f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"
    return {
        "private_key": private_key,
        "key_id": key_id,
        "private_path": private_path,
        "public_path": public_path,
    }


def _sample_envelope(tmp_path: Path, sender: dict[str, Any]) -> dict[str, Any]:
    alert_file = tmp_path / "alerts.jsonl"
    alert = monitor.append_monitor_alert(
        alert_file,
        exit_code=2,
        log_id="frame-pilot-receiver-test-log",
        error_message="log public key file missing",
    )
    return monitor.build_monitor_alert_envelope(
        alert, sender["private_key"], sender["key_id"]
    )


def _app(
    tmp_path: Path,
    sender: dict[str, Any],
    receipt_keys: dict[str, Any],
    *,
    bearer_token: str = "",
    max_body_bytes: int = 4096,
) -> tuple[receiver.AlertReceiverApp, Path, Path]:
    public_key, public_key_id = anchor.load_log_public_key(sender["public_path"])
    receipt_key, receipt_key_id = monitor._load_ed25519_signing_key(
        receipt_keys["private_path"], "alert receipt"
    )
    ledger = tmp_path / "receiver_ledger.jsonl"
    receipt_dir = tmp_path / "receipts"
    app = receiver.AlertReceiverApp(
        public_key=public_key,
        public_key_id=public_key_id,
        receipt_key=receipt_key,
        receipt_key_id=receipt_key_id,
        ledger_path=ledger,
        receipt_dir=receipt_dir,
        bearer_token=bearer_token,
        max_body_bytes=max_body_bytes,
    )
    return app, ledger, receipt_dir


def _headers(envelope: dict[str, Any], token: str = "") -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "X-FramePilot-Alert-Key-Id": envelope["sender_key_id"],
        "X-FramePilot-Alert-SHA256": envelope["alert_sha256"],
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def test_receiver_accepts_deduplicates_and_verifies_receipts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    app, ledger, receipt_dir = _app(tmp_path, sender, receipt_keys)
    envelope = _sample_envelope(tmp_path, sender)
    body = json.dumps(envelope, ensure_ascii=False).encode("utf-8")

    status, first = app.process_request(
        "POST", "/v1/alert", _headers(envelope), body
    )
    assert status == 201
    assert first["accepted"] is True and first["disposition"] == "accepted"
    assert first["duplicate"] is False and first["ledger_seq"] == 1
    assert first["receipt"]["disposition"] == "accepted"
    assert first["receipt"]["receiver_key_id"] == receipt_keys["key_id"]

    status, second = app.process_request(
        "POST", "/v1/alert", _headers(envelope), body
    )
    assert status == 200
    assert second["duplicate"] is True and second["disposition"] == "duplicate"
    assert second["ledger_seq"] == 2
    assert second["receipt"]["disposition"] == "duplicate"
    assert second["receipt"]["receipt_sha256"] != first["receipt"]["receipt_sha256"]

    info = receiver.inspect_alert_receiver_ledger(ledger)
    assert info["valid"] is True
    assert info["records"] == 2 and info["accepted"] == 1 and info["duplicates"] == 1
    assert len(info["receipt_records"]) == 2
    assert len(list(receipt_dir.glob("receipt-*.json"))) == 2

    receipt_pub, receipt_pub_id = anchor.load_log_public_key(
        receipt_keys["public_path"]
    )
    check = receiver.verify_alert_receipt(
        first["receipt"], receipt_pub, receipt_pub_id, envelope=envelope
    )
    assert check["valid"] is True
    assert check["envelope_matches"] is True
    assert check["disposition"] == "accepted"

    receipt_file = receipt_dir / (
        "receipt-000001-" + first["receipt"]["receipt_sha256"][:12] + ".json"
    )
    assert receipt_file.exists()
    envelope_file = tmp_path / "envelope.json"
    envelope_file.write_text(json.dumps(envelope, ensure_ascii=False), encoding="utf-8")
    out_file = tmp_path / "verify_out.json"
    rc = receipt_verifier.main(
        [
            "--receipt",
            str(receipt_file),
            "--public-key",
            str(receipt_keys["public_path"]),
            "--envelope",
            str(envelope_file),
            "--ledger",
            str(ledger),
            "--expect-alert-sha256",
            envelope["alert_sha256"],
            "--expect-disposition",
            "accepted",
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    report = json.loads(out_file.read_text(encoding="utf-8"))
    assert report["valid"] is True
    assert report["ledger_valid"] is True and report["ledger_receipt_found"] is True
    assert report["ledger_records"] == 2
    assert report["ledger_accepted"] == 1 and report["ledger_duplicates"] == 1
    capsys.readouterr()

    # 篡改回执字段 -> 摘要与签名同时失效
    tampered = copy.deepcopy(first["receipt"])
    tampered["disposition"] = "duplicate"
    tampered_path = tmp_path / "tampered_receipt.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    assert (
        receipt_verifier.main(
            [
                "--receipt",
                str(tampered_path),
                "--public-key",
                str(receipt_keys["public_path"]),
            ]
        )
        == 1
    )
    capsys.readouterr()

    # 错误接收方公钥 -> 验签与 key_id 失败
    wrong_keys = _key_bundle(tmp_path, "wrong")
    assert (
        receipt_verifier.main(
            [
                "--receipt",
                str(receipt_file),
                "--public-key",
                str(wrong_keys["public_path"]),
            ]
        )
        == 1
    )
    capsys.readouterr()

    # 错误信封绑定 -> envelope_matches 失败
    wrong_envelope = copy.deepcopy(envelope)
    wrong_envelope["alert"]["log_id"] = "another-log-id"
    wrong_envelope_path = tmp_path / "wrong_envelope.json"
    wrong_envelope_path.write_text(json.dumps(wrong_envelope), encoding="utf-8")
    assert (
        receipt_verifier.main(
            [
                "--receipt",
                str(receipt_file),
                "--public-key",
                str(receipt_keys["public_path"]),
                "--envelope",
                str(wrong_envelope_path),
            ]
        )
        == 1
    )


def test_receiver_rejection_matrix_and_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    app, ledger, _ = _app(
        tmp_path, sender, receipt_keys, bearer_token="secret", max_body_bytes=1024
    )
    envelope = _sample_envelope(tmp_path, sender)
    body = json.dumps(envelope, ensure_ascii=False).encode("utf-8")

    assert app.process_request("GET", "/healthz", {}, b"")[0] == 200
    assert app.process_request("GET", "/v1/alert", {}, b"")[0] == 405
    assert app.process_request("POST", "/nope", _headers(envelope), body)[0] == 404
    assert (
        app.process_request("POST", "/v1/alert", _headers(envelope), body)[0] == 401
    )
    headers = _headers(envelope, "secret")
    wrong_ct = dict(headers)
    wrong_ct["Content-Type"] = "text/plain"
    assert app.process_request("POST", "/v1/alert", wrong_ct, body)[0] == 415
    assert (
        app.process_request("POST", "/v1/alert", headers, b"x" * 1025)[0] == 413
    )
    assert (
        app.process_request("POST", "/v1/alert", headers, b"{broken")[0] == 400
    )
    tampered = copy.deepcopy(envelope)
    tampered["alert"]["error_count"] = 99
    tampered_body = json.dumps(tampered).encode("utf-8")
    assert (
        app.process_request("POST", "/v1/alert", headers, tampered_body)[0] == 400
    )
    bad_sig = copy.deepcopy(envelope)
    bad_sig["signature"] = "A" * 64
    bad_sig_body = json.dumps(bad_sig).encode("utf-8")
    assert (
        app.process_request("POST", "/v1/alert", headers, bad_sig_body)[0] == 422
    )
    missing_headers = {
        "Content-Type": "application/json",
        "Authorization": "Bearer secret",
    }
    assert (
        app.process_request("POST", "/v1/alert", missing_headers, body)[0] == 400
    )
    wrong_sha_headers = dict(headers)
    wrong_sha_headers["X-FramePilot-Alert-SHA256"] = "0" * 64
    assert (
        app.process_request("POST", "/v1/alert", wrong_sha_headers, body)[0] == 422
    )
    wrong_key_headers = dict(headers)
    wrong_key_headers["X-FramePilot-Alert-Key-Id"] = "ed25519:0000000000000000"
    assert (
        app.process_request("POST", "/v1/alert", wrong_key_headers, body)[0] == 422
    )
    assert not ledger.exists()
    assert app.process_request("POST", "/v1/alert", headers, body)[0] == 201
    info = receiver.inspect_alert_receiver_ledger(ledger)
    assert info["valid"] is True and info["records"] == 1

    # 账本被篡改：inspect 失败；服务以坏账本启动时返回 2
    lines = ledger.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["exit_code"] = 1
    ledger.write_text(json.dumps(record) + "\n", encoding="utf-8")
    broken = receiver.inspect_alert_receiver_ledger(ledger)
    assert broken["valid"] is False
    assert any("record_hash mismatch" in item for item in broken["errors"])
    rc = receiver.main(
        [
            "--listen",
            "127.0.0.1:18499",
            "--public-key",
            str(sender["public_path"]),
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--ledger",
            str(ledger),
        ]
    )
    assert rc == 2
    assert "invalid monitor alert receiver configuration" in capsys.readouterr().err


def test_receiver_http_roundtrip(tmp_path: Path) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    app, ledger, receipt_dir = _app(tmp_path, sender, receipt_keys)
    envelope = _sample_envelope(tmp_path, sender)
    server = receiver.make_http_server("127.0.0.1", 0, app)
    port = server.server_address[1]
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/v1/alert",
            data=json.dumps(envelope).encode("utf-8"),
            headers=_headers(envelope),
            method="POST",
        )
        with opener.open(request, timeout=5) as response:
            assert response.status == 201
            payload = json.loads(response.read().decode("utf-8"))
        assert payload["disposition"] == "accepted"
        with opener.open(
            urllib.request.Request(f"http://127.0.0.1:{port}/healthz"), timeout=5
        ) as response:
            health = json.loads(response.read().decode("utf-8"))
        assert health["status"] == "ok"
        assert health["ledger_records"] == 1 and health["accepted"] == 1
        assert len(list(receipt_dir.glob("receipt-*.json"))) == 1
        assert receiver.inspect_alert_receiver_ledger(ledger)["valid"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _receiver(
    sender: dict[str, Any],
    receipt_keys: dict[str, Any],
    ledger: Path,
    checkpoint: Path | None = None,
) -> receiver.AlertReceiverApp:
    public_key, public_key_id = anchor.load_log_public_key(sender["public_path"])
    receipt_key, receipt_key_id = monitor._load_ed25519_signing_key(
        receipt_keys["private_path"], "alert receipt"
    )
    return receiver.AlertReceiverApp(
        public_key=public_key,
        public_key_id=public_key_id,
        receipt_key=receipt_key,
        receipt_key_id=receipt_key_id,
        ledger_path=ledger,
        checkpoint_path=checkpoint,
    )


def test_receiver_checkpoint_signatures_truncation_and_recovery(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    app, ledger, receipt_dir = _app(tmp_path, sender, receipt_keys)
    checkpoint = receiver.default_checkpoint_path(ledger)
    envelope = _sample_envelope(tmp_path, sender)
    body = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
    receipt_pub, receipt_pub_id = anchor.load_log_public_key(
        receipt_keys["public_path"]
    )
    sender_pub, sender_pub_id = anchor.load_log_public_key(sender["public_path"])

    # 空账本启动即生成 0 记录签名检查点，健康检查同时返回账本与检查点状态。
    assert checkpoint.exists()
    zero_cp = json.loads(checkpoint.read_text(encoding="utf-8"))
    zero_verify = receiver.verify_alert_receiver_checkpoint(
        zero_cp, receipt_pub, receipt_pub_id
    )
    assert zero_verify["valid"] is True
    assert zero_verify["records"] == 0 and zero_verify["last_seq"] == 0
    assert zero_verify["accepted"] == 0 and zero_verify["duplicates"] == 0
    assert zero_verify["head_hash"] == receiver.ZERO_HASH
    health_status, health = app.health()
    assert health_status == 200 and health["checkpoint_valid"] is True
    assert health["checkpoint_records"] == 0
    assert health["checkpoint_last_seq"] == 0
    assert health["checkpoint_head_hash"] == receiver.ZERO_HASH
    assert health["checkpoint_file"] == str(checkpoint)

    status, first = app.process_request("POST", "/v1/alert", _headers(envelope), body)
    assert status == 201
    assert first["checkpoint_head_hash"] == first["ledger_record_hash"]
    cp_after_first_text = checkpoint.read_text(encoding="utf-8")
    cp_after_first = json.loads(cp_after_first_text)
    assert cp_after_first["records"] == 1 and cp_after_first["last_seq"] == 1
    assert cp_after_first["accepted"] == 1 and cp_after_first["duplicates"] == 0
    assert cp_after_first["head_hash"] == first["ledger_record_hash"]
    assert cp_after_first["checkpoint_sha256"] == first["checkpoint_sha256"]
    assert cp_after_first["receiver_key_id"] == receipt_keys["key_id"]

    status, second = app.process_request("POST", "/v1/alert", _headers(envelope), body)
    assert status == 200 and second["disposition"] == "duplicate"
    cp_after_second_text = checkpoint.read_text(encoding="utf-8")
    cp_after_second = json.loads(cp_after_second_text)
    assert cp_after_second["records"] == 2 and cp_after_second["last_seq"] == 2
    assert cp_after_second["accepted"] == 1 and cp_after_second["duplicates"] == 1
    assert cp_after_second["head_hash"] == second["ledger_record_hash"]
    assert cp_after_second["checkpoint_sha256"] == second["checkpoint_sha256"]
    verified = receiver.verify_alert_receiver_checkpoint(
        cp_after_second, receipt_pub, receipt_pub_id
    )
    assert verified["valid"] is True
    assert verified["signature_valid"] is True and verified["key_id_matches"] is True
    assert verified["checkpoint_sha256_matches"] is True
    health_status, health = app.health()
    assert health_status == 200
    assert health["ledger_records"] == 2 and health["checkpoint_records"] == 2
    assert health["checkpoint_head_hash"] == second["ledger_record_hash"]
    assert health["checkpoint_sha256"] == second["checkpoint_sha256"]

    # 错误公钥验签 + key_id 不匹配均失败。
    wrong_verify = receiver.verify_alert_receiver_checkpoint(
        cp_after_second, sender_pub, sender_pub_id
    )
    assert wrong_verify["valid"] is False
    assert wrong_verify["signature_valid"] is False
    assert wrong_verify["key_id_matches"] is False

    # CLI：回执 + 账本 + 检查点三者一致通过。
    envelope_file = tmp_path / "envelope.json"
    envelope_file.write_text(json.dumps(envelope, ensure_ascii=False), encoding="utf-8")
    receipt_file = receipt_dir / (
        "receipt-000001-" + first["receipt"]["receipt_sha256"][:12] + ".json"
    )
    out_file = tmp_path / "verify_checkpoint_ok.json"
    rc = receipt_verifier.main(
        [
            "--receipt",
            str(receipt_file),
            "--public-key",
            str(receipt_keys["public_path"]),
            "--envelope",
            str(envelope_file),
            "--ledger",
            str(ledger),
            "--checkpoint",
            str(checkpoint),
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    report = json.loads(out_file.read_text(encoding="utf-8"))
    assert report["valid"] is True
    assert report["checkpoint_valid"] is True
    assert report["checkpoint_signature_valid"] is True
    assert report["checkpoint_key_id_matches"] is True
    assert report["checkpoint_sha256_matches"] is True
    assert report["checkpoint_ledger_matches"] is True
    assert report["checkpoint_records"] == 2
    assert report["checkpoint_last_seq"] == 2
    assert report["checkpoint_head_hash"] == second["ledger_record_hash"]
    assert report["checkpoint_sha256"] == second["checkpoint_sha256"]
    capsys.readouterr()

    # CLI：检查点被篡改（修改 head_hash 且不重签）-> 退出码 1 且标记验签/摘要失败。
    tampered_cp = copy.deepcopy(cp_after_second)
    tampered_cp["head_hash"] = "f" * 64
    tampered_cp_path = tmp_path / "tampered_checkpoint.json"
    tampered_cp_path.write_text(json.dumps(tampered_cp), encoding="utf-8")
    out_bad = tmp_path / "verify_checkpoint_bad.json"
    rc = receipt_verifier.main(
        [
            "--receipt",
            str(receipt_file),
            "--public-key",
            str(receipt_keys["public_path"]),
            "--checkpoint",
            str(tampered_cp_path),
            "--out",
            str(out_bad),
        ]
    )
    assert rc == 1
    bad_report = json.loads(out_bad.read_text(encoding="utf-8"))
    assert bad_report["valid"] is False
    assert bad_report["checkpoint_valid"] is False
    assert bad_report["checkpoint_signature_valid"] is False
    assert bad_report["checkpoint_sha256_matches"] is False
    assert bad_report["checkpoint_ledger_matches"] is None
    capsys.readouterr()

    # CLI：检查点结构非法 -> 退出码 2。
    missing_field_cp = copy.deepcopy(cp_after_second)
    missing_field_cp.pop("head_hash")
    missing_field_path = tmp_path / "missing_field_checkpoint.json"
    missing_field_path.write_text(json.dumps(missing_field_cp), encoding="utf-8")
    rc = receipt_verifier.main(
        [
            "--receipt",
            str(receipt_file),
            "--public-key",
            str(receipt_keys["public_path"]),
            "--checkpoint",
            str(missing_field_path),
        ]
    )
    assert rc == 2
    capsys.readouterr()

    # CLI：旧检查点（记录 1）虽签名有效且是账本前缀，但与账本不完全一致 -> 退出码 1。
    checkpoint.write_text(cp_after_first_text, encoding="utf-8")
    out_behind = tmp_path / "verify_checkpoint_behind.json"
    rc = receipt_verifier.main(
        [
            "--receipt",
            str(receipt_file),
            "--public-key",
            str(receipt_keys["public_path"]),
            "--ledger",
            str(ledger),
            "--checkpoint",
            str(checkpoint),
            "--out",
            str(out_behind),
        ]
    )
    assert rc == 1
    behind_report = json.loads(out_behind.read_text(encoding="utf-8"))
    assert behind_report["checkpoint_valid"] is True
    assert behind_report["checkpoint_records"] == 1
    assert behind_report["checkpoint_ledger_matches"] is False
    capsys.readouterr()

    # 截断账本：保留第 1 条合法链，但检查点是 2 条 -> 启动失败关闭。
    ledger_text = ledger.read_text(encoding="utf-8")
    ledger_lines = ledger_text.splitlines()
    assert len(ledger_lines) == 2
    checkpoint.write_text(cp_after_second_text, encoding="utf-8")
    ledger.write_text(ledger_lines[0] + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="truncated behind signed checkpoint"):
        _receiver(sender, receipt_keys, ledger)
    # CLI --init-checkpoint 也拒绝为被截断账本重签。
    assert (
        receiver.main(
            [
                "--receipt-key",
                str(receipt_keys["private_path"]),
                "--ledger",
                str(ledger),
                "--init-checkpoint",
            ]
        )
        == 2
    )
    capsys.readouterr()
    ledger.write_text(ledger_text, encoding="utf-8")

    # 非空账本 + 缺失检查点 -> 启动与 CLI 均失败关闭。
    checkpoint.unlink()
    with pytest.raises(ValueError, match="checkpoint missing for non-empty ledger"):
        _receiver(sender, receipt_keys, ledger)
    rc = receiver.main(
        [
            "--listen",
            "127.0.0.1:18498",
            "--public-key",
            str(sender["public_path"]),
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--ledger",
            str(ledger),
        ]
    )
    assert rc == 2
    assert "checkpoint missing for non-empty ledger" in capsys.readouterr().err

    # 一次性补签：无 --public-key 也可运行；首次 initialized，再跑 unchanged。
    assert (
        receiver.main(
            [
                "--receipt-key",
                str(receipt_keys["private_path"]),
                "--ledger",
                str(ledger),
                "--init-checkpoint",
            ]
        )
        == 0
    )
    init_payload = json.loads(capsys.readouterr().out.strip())
    assert init_payload["status"] == "initialized"
    assert init_payload["records"] == 2 and init_payload["last_seq"] == 2
    assert init_payload["accepted"] == 1 and init_payload["duplicates"] == 1
    assert init_payload["head_hash"] == second["ledger_record_hash"]
    assert (
        receiver.main(
            [
                "--receipt-key",
                str(receipt_keys["private_path"]),
                "--ledger",
                str(ledger),
                "--init-checkpoint",
            ]
        )
        == 0
    )
    unchanged_payload = json.loads(capsys.readouterr().out.strip())
    assert unchanged_payload["status"] == "unchanged"
    assert unchanged_payload["records"] == 2

    # 前向崩溃恢复：账本 2 条、检查点仍为已签名前缀 1 条 -> 启动时允许重签当前账本头。
    checkpoint.write_text(cp_after_first_text, encoding="utf-8")
    recovered_app = _receiver(sender, receipt_keys, ledger)
    health_status, health = recovered_app.health()
    assert health_status == 200 and health["checkpoint_valid"] is True
    assert health["ledger_records"] == 2 and health["checkpoint_records"] == 2
    assert health["checkpoint_last_seq"] == 2
    assert health["checkpoint_head_hash"] == second["ledger_record_hash"]
    recovered_cp = json.loads(checkpoint.read_text(encoding="utf-8"))
    assert recovered_cp["records"] == 2 and recovered_cp["accepted"] == 1
    assert recovered_cp["duplicates"] == 1
    assert recovered_cp["head_hash"] == second["ledger_record_hash"]
    assert (
        receiver.verify_alert_receiver_checkpoint(
            recovered_cp, receipt_pub, receipt_pub_id
        )["valid"]
        is True
    )

    # 检查点签名/摘要损坏 -> 启动失败关闭。
    broken_cp = copy.deepcopy(cp_after_second)
    broken_cp["accepted"] = 2
    checkpoint.write_text(json.dumps(broken_cp), encoding="utf-8")
    with pytest.raises(ValueError, match="checkpoint invalid"):
        _receiver(sender, receipt_keys, ledger)

    # 独立空账本一次性补签：生成 0 记录合法检查点。
    empty_ledger = tmp_path / "empty_ledger.jsonl"
    empty_ledger.write_text("", encoding="utf-8")
    assert (
        receiver.main(
            [
                "--receipt-key",
                str(receipt_keys["private_path"]),
                "--ledger",
                str(empty_ledger),
                "--init-checkpoint",
            ]
        )
        == 0
    )
    empty_payload = json.loads(capsys.readouterr().out.strip())
    assert empty_payload["status"] == "initialized"
    assert empty_payload["records"] == 0
    assert empty_payload["head_hash"] == receiver.ZERO_HASH