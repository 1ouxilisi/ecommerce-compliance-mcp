"""v0.5.48 告警接收检查点独立见证服务、回执验签与回滚/分叉失败关闭测试。"""

from __future__ import annotations

import copy
import hashlib
import json
import shutil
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
import monitor_alert_checkpoint_witness as witness  # noqa: E402
import monitor_alert_receiver as receiver  # noqa: E402
import transparency_log_monitor as monitor  # noqa: E402
import verify_monitor_alert_checkpoint_witness as witness_verifier  # noqa: E402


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
        "public_key": private_key.public_key(),
        "key_id": key_id,
        "private_path": private_path,
        "public_path": public_path,
    }


def _envelope(tmp_path: Path, sender: dict[str, Any], name: str) -> dict[str, Any]:
    alert_file = tmp_path / f"alerts-{name}.jsonl"
    alert = monitor.append_monitor_alert(
        alert_file,
        exit_code=2,
        log_id=f"frame-pilot-witness-{name}",
        error_message=f"witness test error {name}",
    )
    return monitor.build_monitor_alert_envelope(
        alert, sender["private_key"], sender["key_id"]
    )


def _headers(envelope: dict[str, Any], token: str = "") -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "X-FramePilot-Alert-Key-Id": envelope["sender_key_id"],
        "X-FramePilot-Alert-SHA256": envelope["alert_sha256"],
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _receiver_app(
    tmp_path: Path,
    sender: dict[str, Any],
    receipt_keys: dict[str, Any],
    *,
    ledger: Path | None = None,
    checkpoint: Path | None = None,
    witness_base: str = "",
    witness_keys: dict[str, Any] | None = None,
    witness_id: str = "frame-pilot-test-checkpoint-witness",
    witness_token: str = "",
    witness_bootstrap: bool = False,
) -> receiver.AlertReceiverApp:
    public_key, public_key_id = anchor.load_log_public_key(sender["public_path"])
    receipt_key, receipt_key_id = monitor._load_ed25519_signing_key(
        receipt_keys["private_path"], "alert receipt"
    )
    witness_public_key = None
    witness_key_id = ""
    if witness_base:
        assert witness_keys is not None
        witness_public_key, witness_key_id = anchor.load_log_public_key(
            witness_keys["public_path"]
        )
    return receiver.AlertReceiverApp(
        public_key=public_key,
        public_key_id=public_key_id,
        receipt_key=receipt_key,
        receipt_key_id=receipt_key_id,
        ledger_path=ledger or (tmp_path / "receiver_ledger.jsonl"),
        checkpoint_path=checkpoint,
        receipt_dir=tmp_path / "receipts",
        witness_url=witness_base,
        witness_public_key=witness_public_key,
        witness_key_id=witness_key_id,
        witness_id=witness_id if witness_base else "",
        witness_token=witness_token,
        witness_bootstrap=witness_bootstrap,
    )


def _witness_app(
    tmp_path: Path,
    receipt_keys: dict[str, Any],
    witness_keys: dict[str, Any],
    *,
    state_path: Path | None = None,
    witness_id: str = "frame-pilot-test-checkpoint-witness",
    bearer_token: str = "",
) -> witness.CheckpointWitnessApp:
    return witness.CheckpointWitnessApp(
        witness_id=witness_id,
        witness_key=witness_keys["private_key"],
        witness_key_id=witness_keys["key_id"],
        receiver_public_key=receipt_keys["public_key"],
        receiver_key_id=receipt_keys["key_id"],
        state_path=state_path or (tmp_path / "witness_state.json"),
        bearer_token=bearer_token,
    )


def _start_server(app: Any, server_factory: Any) -> tuple[Any, threading.Thread, str]:
    server = server_factory("127.0.0.1", 0, app)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    host, port = server.server_address[:2]
    return server, thread, f"http://{host}:{port}"


def _stop_server(server: Any, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _http(
    method: str,
    url: str,
    *,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, Any]:
    request = urllib.request.Request(
        url, data=body, headers=headers or {}, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, json.loads(raw)


def _checkpoint(
    receipt_keys: dict[str, Any],
    *,
    records: int,
    accepted: int,
    duplicates: int,
    head_hash: str,
) -> dict[str, Any]:
    return receiver.build_alert_receiver_checkpoint(
        records=records,
        last_seq=records,
        accepted=accepted,
        duplicates=duplicates,
        head_hash=head_hash,
        receipt_key=receipt_keys["private_key"],
        receipt_key_id=receipt_keys["key_id"],
        updated_at=anchor.utc_now(),
    )


def test_witness_receipt_protocol_verification_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _key_bundle(tmp_path, "witness")
    checkpoint = _checkpoint(
        receipt_keys,
        records=0,
        accepted=0,
        duplicates=0,
        head_hash="0" * 64,
    )
    receipt = receiver.build_checkpoint_witness_receipt(
        checkpoint,
        witness_key=witness_keys["private_key"],
        witness_key_id=witness_keys["key_id"],
        witness_id="witness-alpha",
        witness_seq=1,
        witnessed_at=anchor.utc_now(),
    )
    assert receipt["checkpoint_sha256"] == checkpoint["checkpoint_sha256"]
    assert receipt["witness_key_id"] == witness_keys["key_id"]
    assert (
        receipt["receipt_sha256"]
        == receiver.checkpoint_witness_receipt_sha256(receipt)
    )
    verified = receiver.verify_checkpoint_witness_receipt(
        receipt,
        witness_keys["public_key"],
        witness_keys["key_id"],
        expected_witness_id="witness-alpha",
        expected_receiver_key_id=receipt_keys["key_id"],
    )
    assert verified["valid"] is True
    assert verified["signature_valid"] is True
    assert verified["key_id_matches"] is True
    assert verified["witness_id_matches"] is True
    assert verified["receiver_key_id_matches"] is True

    # 篡改回执字段：结构仍合法但摘要/签名校验失败
    tampered = copy.deepcopy(receipt)
    tampered["witness_seq"] = 2
    tampered_report = receiver.verify_checkpoint_witness_receipt(
        tampered, witness_keys["public_key"], witness_keys["key_id"]
    )
    assert tampered_report["valid"] is False
    assert tampered_report["receipt_sha256_matches"] is False
    assert tampered_report["signature_valid"] is False

    # 错误见证公钥与错误 witness_id 均失败
    wrong_keys = _key_bundle(tmp_path, "wrong")
    wrong_key_report = receiver.verify_checkpoint_witness_receipt(
        receipt, wrong_keys["public_key"], witness_keys["key_id"]
    )
    assert wrong_key_report["valid"] is False
    wrong_id_report = receiver.verify_checkpoint_witness_receipt(
        receipt,
        witness_keys["public_key"],
        witness_keys["key_id"],
        expected_witness_id="another-witness",
    )
    assert wrong_id_report["valid"] is False
    assert wrong_id_report["witness_id_matches"] is False

    receipt_file = tmp_path / "witness_receipt.json"
    receipt_file.write_text(json.dumps(receipt), encoding="utf-8")
    checkpoint_file = tmp_path / "receiver_checkpoint.json"
    checkpoint_file.write_text(json.dumps(checkpoint), encoding="utf-8")
    out_file = tmp_path / "verify_out.json"
    rc = witness_verifier.main(
        [
            "--receipt",
            str(receipt_file),
            "--public-key",
            str(witness_keys["public_path"]),
            "--witness-id",
            "witness-alpha",
            "--receiver-public-key",
            str(receipt_keys["public_path"]),
            "--checkpoint",
            str(checkpoint_file),
            "--out",
            str(out_file),
        ]
    )
    assert rc == 0
    report = json.loads(out_file.read_text(encoding="utf-8"))
    assert report["valid"] is True
    assert report["witness_public_key_id"] == witness_keys["key_id"]
    assert report["receiver_key_id_matches"] is True
    assert report["checkpoint_valid"] is True
    assert report["checkpoint_matches_witness"] is True
    capsys.readouterr()

    # 错误 witness_id 与篡改回执 CLI 返回 1
    assert (
        witness_verifier.main(
            [
                "--receipt",
                str(receipt_file),
                "--public-key",
                str(witness_keys["public_path"]),
                "--witness-id",
                "wrong-witness",
            ]
        )
        == 1
    )
    capsys.readouterr()
    tampered_file = tmp_path / "tampered_witness_receipt.json"
    tampered_file.write_text(json.dumps(tampered), encoding="utf-8")
    assert (
        witness_verifier.main(
            [
                "--receipt",
                str(tampered_file),
                "--public-key",
                str(witness_keys["public_path"]),
                "--witness-id",
                "witness-alpha",
            ]
        )
        == 1
    )
    capsys.readouterr()

    # 缺失字段 -> 结构非法退出 2
    broken = copy.deepcopy(receipt)
    broken.pop("witness_key_id")
    broken_file = tmp_path / "broken_witness_receipt.json"
    broken_file.write_text(json.dumps(broken), encoding="utf-8")
    assert (
        witness_verifier.main(
            [
                "--receipt",
                str(broken_file),
                "--public-key",
                str(witness_keys["public_path"]),
                "--witness-id",
                "witness-alpha",
            ]
        )
        == 2
    )
    capsys.readouterr()


def test_witness_service_monotonic_rollback_fork_and_persistence(
    tmp_path: Path,
) -> None:
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _key_bundle(tmp_path, "witness")
    state_path = tmp_path / "witness_state.json"
    app = _witness_app(
        tmp_path,
        receipt_keys,
        witness_keys,
        state_path=state_path,
        witness_id="witness-http",
        bearer_token="witness-secret",
    )
    server, thread, base = _start_server(
        app, witness.make_http_server
    )
    try:
        status, health = _http("GET", base + "/healthz")
        assert status == 200
        assert health["service_version"] == "0.19.0"
        assert health["witness_seq"] == 0 and health["anchored"] is False
        assert _http("GET", base + "/v1/anchor")[0] == 404
        assert _http("POST", base + "/healthz", body=b"{}")[0] == 405
        assert _http("GET", base + "/v1/unknown")[0] == 404

        cp0 = _checkpoint(
            receipt_keys, records=0, accepted=0, duplicates=0, head_hash="0" * 64
        )
        body = json.dumps(cp0).encode("utf-8")
        auth = {"Authorization": "Bearer witness-secret"}
        post_headers = {"Content-Type": "application/json", **auth}
        assert _http("POST", base + "/v1/anchor", body=body, headers={"Content-Type": "application/json"})[0] == 401
        assert _http("POST", base + "/v1/anchor", body=body, headers={**auth, "Content-Type": "text/plain"})[0] == 415
        assert _http("POST", base + "/v1/anchor", body=b"x" * 131073, headers=post_headers)[0] == 413
        assert _http("POST", base + "/v1/anchor", body=b"{bad", headers=post_headers)[0] == 400
        assert _http("POST", base + "/v1/anchor", body=b"{}", headers=post_headers)[0] == 400

        # 篡改摘要/签名但保持结构合法的检查点 -> 422
        bad_cp = _checkpoint(
            receipt_keys, records=1, accepted=1, duplicates=0, head_hash="a" * 64
        )
        bad_cp["updated_at"] = "2000-01-01T00:00:00Z"
        status, error = _http(
            "POST",
            base + "/v1/anchor",
            body=json.dumps(bad_cp).encode("utf-8"),
            headers=post_headers,
        )
        assert status == 422
        assert error["anchored"] is False

        status, r0 = _http("POST", base + "/v1/anchor", body=body, headers=post_headers)
        assert status == 201
        assert r0["witness_seq"] == 1
        assert r0["checkpoint_records"] == 0
        report = receiver.verify_checkpoint_witness_receipt(
            r0,
            witness_keys["public_key"],
            witness_keys["key_id"],
            expected_witness_id="witness-http",
            expected_receiver_key_id=receipt_keys["key_id"],
        )
        assert report["valid"] is True

        # 完全相同的检查点幂等返回 200 与原回执
        status, same = _http("POST", base + "/v1/anchor", body=body, headers=post_headers)
        assert status == 200
        assert same["receipt_sha256"] == r0["receipt_sha256"]

        cp1 = _checkpoint(
            receipt_keys, records=1, accepted=1, duplicates=0, head_hash="a" * 64
        )
        status, r1 = _http(
            "POST",
            base + "/v1/anchor",
            body=json.dumps(cp1).encode("utf-8"),
            headers=post_headers,
        )
        assert status == 201 and r1["witness_seq"] == 2
        assert r1["checkpoint_records"] == 1

        # 回滚到 0 条 -> 409 rollback
        status, rollback = _http(
            "POST", base + "/v1/anchor", body=body, headers=post_headers
        )
        assert status == 409
        assert "rollback" in rollback["error"]
        assert rollback["anchored"] is False

        # 同记录数 1 但链头不同 -> 409 fork
        fork_cp = _checkpoint(
            receipt_keys, records=1, accepted=1, duplicates=0, head_hash="c" * 64
        )
        status, fork = _http(
            "POST",
            base + "/v1/anchor",
            body=json.dumps(fork_cp).encode("utf-8"),
            headers=post_headers,
        )
        assert status == 409
        assert "fork" in fork["error"]

        cp2 = _checkpoint(
            receipt_keys, records=2, accepted=1, duplicates=1, head_hash="b" * 64
        )
        status, r2 = _http(
            "POST",
            base + "/v1/anchor",
            body=json.dumps(cp2).encode("utf-8"),
            headers=post_headers,
        )
        assert status == 201 and r2["witness_seq"] == 3
        status, latest = _http("GET", base + "/v1/anchor")
        assert status == 200 and latest["receipt_sha256"] == r2["receipt_sha256"]
        status, health = _http("GET", base + "/healthz")
        assert health["witness_seq"] == 3 and health["anchored"] is True
        assert health["checkpoint_records"] == 2
        assert health["checkpoint_head_hash"] == "b" * 64
    finally:
        _stop_server(server, thread)

    # 重启从持久化状态恢复：仍拒绝回滚，并继续单调递增
    restarted = _witness_app(
        tmp_path,
        receipt_keys,
        witness_keys,
        state_path=state_path,
        witness_id="witness-http",
        bearer_token="witness-secret",
    )
    assert restarted.health()[1]["witness_seq"] == 3
    cp3 = _checkpoint(
        receipt_keys, records=3, accepted=2, duplicates=1, head_hash="d" * 64
    )
    status, r3 = restarted.anchor_checkpoint(cp3)
    assert status == 201 and r3["witness_seq"] == 4
    assert restarted.anchor_checkpoint(
        _checkpoint(receipt_keys, records=1, accepted=1, duplicates=0, head_hash="a" * 64)
    )[0] == 409

    # 篡改持久化状态摘要 -> 重启失败关闭
    corrupted = json.loads(state_path.read_text(encoding="utf-8"))
    corrupted["witness_seq"] = 99
    state_path.write_text(json.dumps(corrupted), encoding="utf-8")
    with pytest.raises(ValueError, match="state_sha256 mismatch"):
        _witness_app(
            tmp_path,
            receipt_keys,
            witness_keys,
            state_path=state_path,
            witness_id="witness-http",
            bearer_token="witness-secret",
        )


def test_receiver_witness_binding_rollback_fork_bootstrap_and_unreachable(
    tmp_path: Path,
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _key_bundle(tmp_path, "witness")
    state_path = tmp_path / "shared_witness_state.json"
    witness_app = _witness_app(
        tmp_path,
        receipt_keys,
        witness_keys,
        state_path=state_path,
        witness_id="witness-live",
        bearer_token="witness-secret",
    )
    wserver, wthread, wbase = _start_server(
        witness_app, witness.make_http_server
    )
    try:
        # 空账本接收服务启动：自动把 0 记录检查点登记到见证服务（witness_seq=1）
        ledger = tmp_path / "r1_ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        app1 = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_base=wbase,
            witness_keys=witness_keys,
            witness_id="witness-live",
            witness_token="witness-secret",
        )
        status, health = app1.health()
        assert status == 200
        assert health["witness_configured"] is True and health["witness_valid"] is True
        assert health["witness_seq"] == 1 and health["witness_checkpoint_records"] == 0
        assert health["witness_receipt_sha256"]

        env1 = _envelope(tmp_path, sender, "one")
        status, first = app1.process_request(
            "POST",
            "/v1/alert",
            _headers(env1),
            json.dumps(env1).encode("utf-8"),
        )
        assert status == 201
        assert first["witness_configured"] is True and first["witness_valid"] is True
        assert first["witness_seq"] == 2
        assert first["witness_checkpoint_sha256"] == first["checkpoint_sha256"]
        assert first["witness_receipt_sha256"]
        status, health = app1.health()
        assert health["witness_seq"] == 2
        assert health["witness_checkpoint_records"] == 1
        assert health["witness_checkpoint_head_hash"] == first["checkpoint_head_hash"]

        # 保存 records=1 的合法账本+检查点副本，稍后模拟成对回滚
        rollback_dir = tmp_path / "rollback"
        rollback_dir.mkdir()
        shutil.copy2(ledger, rollback_dir / "ledger.jsonl")
        shutil.copy2(checkpoint, rollback_dir / "ledger.jsonl.checkpoint.json")

        # 第二条重复记录使本地与见证锚点推进到 records=2 / witness_seq=3
        status, second = app1.process_request(
            "POST",
            "/v1/alert",
            _headers(env1),
            json.dumps(env1).encode("utf-8"),
        )
        assert status == 200 and second["disposition"] == "duplicate"
        assert second["witness_seq"] == 3
        assert second["witness_checkpoint_sha256"] == second["checkpoint_sha256"]

        # 成对回滚：合法旧账本+旧检查点，但见证锚点已到 records=2 -> 失败关闭
        with pytest.raises(ValueError, match="rolled back behind checkpoint witness"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=rollback_dir / "ledger.jsonl",
                checkpoint=rollback_dir / "ledger.jsonl.checkpoint.json",
                witness_base=wbase,
                witness_keys=witness_keys,
                witness_id="witness-live",
                witness_token="witness-secret",
            )

        # 同记录数不同链头（分叉）：另一套独立生成的 records=1 账本+检查点
        fork_dir = tmp_path / "fork"
        fork_dir.mkdir()
        fork_ledger = fork_dir / "ledger.jsonl"
        fork_checkpoint = fork_dir / "ledger.jsonl.checkpoint.json"
        _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=fork_ledger,
            checkpoint=fork_checkpoint,
        )
        env_fork = _envelope(tmp_path, sender, "fork")
        fork_unwitnessed = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=fork_ledger,
            checkpoint=fork_checkpoint,
        )
        assert fork_unwitnessed.process_request(
            "POST",
            "/v1/alert",
            _headers(env_fork),
            json.dumps(env_fork).encode("utf-8"),
        )[0] == 201
        # 独立见证先锚定主账本 records=1，再把不同链头的 fork records=1 交给它
        fork_witness = _witness_app(
            tmp_path,
            receipt_keys,
            witness_keys,
            state_path=tmp_path / "fork_witness_state.json",
            witness_id="witness-fork",
        )
        main_cp1 = json.loads(
            (rollback_dir / "ledger.jsonl.checkpoint.json").read_text(
                encoding="utf-8"
            )
        )
        assert fork_witness.anchor_checkpoint(main_cp1)[0] == 201
        fw_server, fw_thread, fw_base = _start_server(
            fork_witness, witness.make_http_server
        )
        try:
            with pytest.raises(ValueError, match="forked at witness-anchored records"):
                _receiver_app(
                    tmp_path,
                    sender,
                    receipt_keys,
                    ledger=fork_ledger,
                    checkpoint=fork_checkpoint,
                    witness_base=fw_base,
                    witness_keys=witness_keys,
                    witness_id="witness-fork",
                )
        finally:
            _stop_server(fw_server, fw_thread)

        # 本地领先见证锚点（崩溃后恢复）：独立推进到 records=2 的账本+检查点
        ahead_dir = tmp_path / "ahead"
        ahead_dir.mkdir()
        ahead_ledger = ahead_dir / "ledger.jsonl"
        ahead_checkpoint = ahead_dir / "ledger.jsonl.checkpoint.json"
        ahead_app = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ahead_ledger,
            checkpoint=ahead_checkpoint,
        )
        for _ in range(2):
            assert ahead_app.process_request(
                "POST",
                "/v1/alert",
                _headers(env1),
                json.dumps(env1).encode("utf-8"),
            )[0] in (200, 201)
        # 让另一个独立见证状态先锚定到 records=1，再把 records=2 的检查点前向补锚
        ahead_witness_state = tmp_path / "ahead_witness_state.json"
        ahead_witness = _witness_app(
            tmp_path,
            receipt_keys,
            witness_keys,
            state_path=ahead_witness_state,
            witness_id="witness-ahead",
        )
        cp_records1 = _checkpoint(
            receipt_keys,
            records=1,
            accepted=1,
            duplicates=0,
            head_hash=json.loads(
                ahead_ledger.read_text(encoding="utf-8").splitlines()[0]
            )["record_hash"],
        )
        assert ahead_witness.anchor_checkpoint(cp_records1)[0] == 201
        awserver, awthread, awbase = _start_server(
            ahead_witness, witness.make_http_server
        )
        try:
            recovered = _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ahead_ledger,
                checkpoint=ahead_checkpoint,
                witness_base=awbase,
                witness_keys=witness_keys,
                witness_id="witness-ahead",
            )
            status, health = recovered.health()
            assert status == 200
            assert health["witness_seq"] == 2
            assert health["witness_checkpoint_records"] == 2
            assert health["witness_checkpoint_sha256"] == json.loads(
                ahead_checkpoint.read_text(encoding="utf-8")
            )["checkpoint_sha256"]
        finally:
            _stop_server(awserver, awthread)

        # 全新见证服务遇到非空旧账本：默认失败关闭，显式 --witness-bootstrap 才允许初始登记
        fresh_state = tmp_path / "fresh_witness_state.json"
        fresh_witness = _witness_app(
            tmp_path,
            receipt_keys,
            witness_keys,
            state_path=fresh_state,
            witness_id="witness-fresh",
        )
        fserver, fthread, fbase = _start_server(
            fresh_witness, witness.make_http_server
        )
        try:
            with pytest.raises(ValueError, match="no anchor for non-empty receiver ledger"):
                _receiver_app(
                    tmp_path,
                    sender,
                    receipt_keys,
                    ledger=rollback_dir / "ledger.jsonl",
                    checkpoint=rollback_dir / "ledger.jsonl.checkpoint.json",
                    witness_base=fbase,
                    witness_keys=witness_keys,
                    witness_id="witness-fresh",
                )
            bootstrapped = _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=rollback_dir / "ledger.jsonl",
                checkpoint=rollback_dir / "ledger.jsonl.checkpoint.json",
                witness_base=fbase,
                witness_keys=witness_keys,
                witness_id="witness-fresh",
                witness_bootstrap=True,
            )
            assert bootstrapped.health()[1]["witness_checkpoint_records"] == 1
        finally:
            _stop_server(fserver, fthread)

        # 见证服务不可达 -> 接收服务启动失败关闭
        with pytest.raises(ValueError, match="unreachable"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=tmp_path / "unreachable_ledger.jsonl",
                checkpoint=tmp_path / "unreachable_ledger.jsonl.checkpoint.json",
                witness_base="http://127.0.0.1:1",
                witness_keys=witness_keys,
                witness_id="witness-live",
            )

        # 篡改后的见证回执（错误见证密钥签名）-> 接收服务失败关闭
        fake_witness_keys = _key_bundle(tmp_path, "fake_witness")
        fake_witness = witness.CheckpointWitnessApp(
            witness_id="witness-live",
            witness_key=fake_witness_keys["private_key"],
            witness_key_id=fake_witness_keys["key_id"],
            receiver_public_key=receipt_keys["public_key"],
            receiver_key_id=receipt_keys["key_id"],
            state_path=tmp_path / "fake_witness_state.json",
        )
        fk_server, fk_thread, fk_base = _start_server(
            fake_witness, witness.make_http_server
        )
        try:
            with pytest.raises(ValueError, match="checkpoint witness receipt invalid"):
                _receiver_app(
                    tmp_path,
                    sender,
                    receipt_keys,
                    ledger=tmp_path / "fake_witness_ledger.jsonl",
                    checkpoint=tmp_path / "fake_witness_ledger.jsonl.checkpoint.json",
                    witness_base=fk_base,
                    witness_keys=witness_keys,
                    witness_id="witness-live",
                )
        finally:
            _stop_server(fk_server, fk_thread)
    finally:
        _stop_server(wserver, wthread)