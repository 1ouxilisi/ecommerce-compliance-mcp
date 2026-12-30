"""v0.5.50–v0.5.62 多见证集合策略签名、策略序列防降级、信任集轮换与信任集离线签名信封测试。"""

from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sys
import threading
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
import sign_monitor_alert_checkpoint_witness_set as policy_signer  # noqa: E402
import sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle as trust_bundle_signer  # noqa: E402
import transparency_log_monitor as monitor  # noqa: E402
import verify_monitor_alert_checkpoint_witness_set as set_verifier  # noqa: E402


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
        log_id=f"frame-pilot-policy-{name}",
        error_message=f"witness policy test error {name}",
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


def _start_server(app: Any, server_factory: Any) -> tuple[Any, threading.Thread, str]:
    server = server_factory("127.0.0.1", 0, app)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    host, port = server.server_address[:2]
    return server, thread, f"http://{host}:{port}"


def _stop_server(server: Any, thread: threading.Thread) -> None:
    try:
        server.shutdown()
    except Exception:
        pass
    try:
        server.server_close()
    except Exception:
        pass
    thread.join(timeout=5)


def _start_witness(
    tmp_path: Path,
    receipt_keys: dict[str, Any],
    witness_keys: dict[str, Any],
    *,
    key_name: str,
    witness_id: str,
) -> dict[str, Any]:
    state_path = tmp_path / f"{key_name}_state.json"
    app = witness.CheckpointWitnessApp(
        witness_id=witness_id,
        witness_key=witness_keys["private_key"],
        witness_key_id=witness_keys["key_id"],
        receiver_public_key=receipt_keys["public_key"],
        receiver_key_id=receipt_keys["key_id"],
        state_path=state_path,
    )
    server, thread, base = _start_server(app, witness.make_http_server)
    return {
        "app": app,
        "server": server,
        "thread": thread,
        "base": base,
        "state_path": state_path,
    }


def _write_config(
    path: Path,
    *,
    quorum: int,
    witnesses: list[dict[str, Any]],
) -> Path:
    doc = {
        "witness_set_version": 1,
        "witness_set_type": receiver.CHECKPOINT_WITNESS_SET_TYPE,
        "quorum": quorum,
        "witnesses": witnesses,
    }
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _write_trust_config(
    path: Path,
    *,
    active_key_id: str,
    keys: list[dict[str, Any]],
) -> Path:
    doc = {
        "trust_config_version": 1,
        "trust_config_type": receiver.WITNESS_SET_POLICY_TRUST_CONFIG_TYPE,
        "active_key_id": active_key_id,
        "keys": keys,
    }
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _config_entries(services: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "witness_id": f"witness-{name}",
            "url": services[name]["base"],
            "public_key_file": f"witness_{name}_public.pem",
        }
        for name in ("a", "b", "c")
    ]


def _write_service_keys(tmp_path: Path) -> dict[str, dict[str, Any]]:
    return {name: _key_bundle(tmp_path, f"witness_{name}") for name in ("a", "b", "c")}


def _receiver_app(
    tmp_path: Path,
    sender: dict[str, Any],
    receipt_keys: dict[str, Any],
    *,
    ledger: Path,
    checkpoint: Path,
    witness_set: dict[str, Any] | None = None,
    witness_receipt_dir: Path | None = None,
    policy: dict[str, Any] | None = None,
    policy_public_key: Any | None = None,
    policy_key_id: str = "",
    policy_state: Path | None = None,
    policy_trust: dict[str, Any] | None = None,
    trust_bundle: dict[str, Any] | None = None,
    trust_bundle_public_key: Any | None = None,
    trust_bundle_key_id: str = "",
    trust_bundle_state: Path | None = None,
    trust_bundle_trust: dict[str, Any] | None = None,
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
        receipt_dir=tmp_path / "alert_receipts",
        witness_set=witness_set,
        witness_receipt_dir=witness_receipt_dir,
        witness_set_policy=policy,
        witness_set_policy_public_key=policy_public_key,
        witness_set_policy_public_key_id=policy_key_id,
        witness_set_policy_trust=policy_trust,
        witness_set_policy_state=policy_state,
        witness_set_policy_trust_bundle=trust_bundle,
        witness_set_policy_trust_bundle_public_key=trust_bundle_public_key,
        witness_set_policy_trust_bundle_public_key_id=trust_bundle_key_id,
        witness_set_policy_trust_bundle_state=trust_bundle_state,
        witness_set_policy_trust_bundle_trust=trust_bundle_trust,
    )


def test_witness_set_policy_build_verify_and_signer_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    _write_service_keys(tmp_path)
    for name in ("a", "b", "c"):
        _key_bundle(tmp_path, f"witness_{name}")
    policy_keys = _key_bundle(tmp_path, "policy")
    entries = [
        {
            "witness_id": f"witness-{name}",
            "url": f"http://127.0.0.1:{19000 + index}",
            "public_key_file": f"witness_{name}_public.pem",
        }
        for index, name in enumerate(("a", "b", "c"), start=1)
    ]
    config_path = _write_config(
        tmp_path / "witness_set.json", quorum=2, witnesses=entries
    )
    loaded = receiver.load_checkpoint_witness_set_config(config_path)
    assert len(loaded["config_sha256"]) == 64

    policy = receiver.build_witness_set_policy(
        config_path,
        "frame-pilot-witness-policy-test",
        1,
        policy_keys["private_key"],
        policy_keys["key_id"],
        issued_at="2026-12-27T05:00:00Z",
    )
    report = receiver.verify_witness_set_policy(
        policy,
        policy_keys["public_key"],
        policy_keys["key_id"],
        expected_config_sha256=loaded["config_sha256"],
        expected_policy_id="frame-pilot-witness-policy-test",
        expected_policy_sequence=1,
    )
    assert report["valid"] is True
    assert report["signature_valid"] is True
    assert report["signer_key_id_matches"] is True
    assert report["config_sha256_matches"] is True
    assert report["policy_id_matches"] is True
    assert report["policy_sequence_matches"] is True
    assert report["policy_sha256"] == receiver.witness_set_policy_sha256(policy)

    other_key = _key_bundle(tmp_path, "other_policy")
    wrong_key_report = receiver.verify_witness_set_policy(
        policy,
        other_key["public_key"],
        other_key["key_id"],
        expected_config_sha256=loaded["config_sha256"],
    )
    assert wrong_key_report["valid"] is False
    assert wrong_key_report["signature_valid"] is False
    assert wrong_key_report["signer_key_id_matches"] is False

    mismatch_report = receiver.verify_witness_set_policy(
        policy,
        policy_keys["public_key"],
        policy_keys["key_id"],
        expected_config_sha256="f" * 64,
        expected_policy_id="other-policy",
        expected_policy_sequence=9,
    )
    assert mismatch_report["valid"] is False
    assert mismatch_report["config_sha256_matches"] is False
    assert mismatch_report["policy_id_matches"] is False
    assert mismatch_report["policy_sequence_matches"] is False

    tampered = dict(policy)
    tampered["policy_sequence"] = 2
    tampered_report = receiver.verify_witness_set_policy(
        tampered, policy_keys["public_key"], policy_keys["key_id"]
    )
    assert tampered_report["valid"] is False
    assert tampered_report["signature_valid"] is False

    extra = dict(policy)
    extra["unexpected"] = True
    with pytest.raises(ValueError, match="unexpected fields"):
        receiver.validate_witness_set_policy(extra)
    bad_sig = dict(policy)
    bad_sig["signature"] = base64.b64encode(b"x" * 10).decode("ascii")
    with pytest.raises(ValueError, match="64 bytes"):
        receiver.validate_witness_set_policy(bad_sig)

    # 签名 CLI 端到端
    policy_out = tmp_path / "policy.json"
    rc = policy_signer.main(
        [
            "--config",
            str(config_path),
            "--private-key",
            str(policy_keys["private_path"]),
            "--policy-id",
            "frame-pilot-witness-policy-test",
            "--sequence",
            "2",
            "--out",
            str(policy_out),
        ]
    )
    assert rc == 0, capsys.readouterr().err
    cli_policy = receiver.load_witness_set_policy_file(policy_out)
    assert cli_policy["policy_sequence"] == 2
    assert cli_policy["config_sha256"] == loaded["config_sha256"]
    assert (
        receiver.verify_witness_set_policy(
            cli_policy,
            policy_keys["public_key"],
            policy_keys["key_id"],
            expected_config_sha256=loaded["config_sha256"],
        )["valid"]
        is True
    )
    assert (
        policy_signer.main(
            [
                "--config",
                str(config_path),
                "--private-key",
                str(policy_keys["private_path"]),
                "--policy-id",
                "p",
                "--sequence",
                "0",
            ]
        )
        == 2
    )
    weak_config = _write_config(
        tmp_path / "weak.json", quorum=1, witnesses=entries
    )
    assert (
        policy_signer.main(
            [
                "--config",
                str(weak_config),
                "--private-key",
                str(policy_keys["private_path"]),
                "--policy-id",
                "p",
                "--sequence",
                "1",
            ]
        )
        == 2
    )
    capsys.readouterr()


def test_receiver_policy_startup_health_and_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    policy_keys = _key_bundle(tmp_path, "policy")
    started: list[tuple[Any, threading.Thread]] = []
    try:
        services: dict[str, dict[str, Any]] = {}
        for name in ("a", "b", "c"):
            service = _start_witness(
                tmp_path,
                receipt_keys,
                witness_keys[name],
                key_name=name,
                witness_id=f"witness-{name}",
            )
            started.append((service["server"], service["thread"]))
            services[name] = service
        config_path = _write_config(
            tmp_path / "witness_set.json",
            quorum=2,
            witnesses=_config_entries(services),
        )
        witness_set = receiver.load_checkpoint_witness_set_config(config_path)
        policy = receiver.build_witness_set_policy(
            config_path,
            "frame-pilot-witness-policy-dev",
            1,
            policy_keys["private_key"],
            policy_keys["key_id"],
            issued_at="2026-12-27T05:10:00Z",
        )
        ledger = tmp_path / "policy_ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        state_path = tmp_path / "policy_state.json"
        app = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            policy=policy,
            policy_public_key=policy_keys["public_key"],
            policy_key_id=policy_keys["key_id"],
            policy_state=state_path,
        )
        status, health = app.health()
        assert status == 200
        assert health["service_version"] == "0.31.0"
        assert health["witness_mode"] == "quorum"
        assert health["witness_synced"] == 3
        assert health["witness_set_policy_configured"] is True
        assert health["witness_set_policy_valid"] is True
        assert health["witness_set_policy_id"] == "frame-pilot-witness-policy-dev"
        assert health["witness_set_policy_sequence"] == 1
        assert health["witness_set_policy_config_sha256"] == witness_set["config_sha256"]
        assert health["witness_set_policy_signer_key_id"] == policy_keys["key_id"]
        assert health["witness_set_policy_state_sequence"] == 1
        assert health["witness_set_policy_state_updated"] is True
        assert health["witness_set_policy"]["signature_valid"] is True
        assert state_path.exists()

        # 同策略重启：状态未推进
        app_again = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            policy=policy,
            policy_public_key=policy_keys["public_key"],
            policy_key_id=policy_keys["key_id"],
            policy_state=state_path,
        )
        assert app_again.health()[1]["witness_set_policy_state_updated"] is False

        # 默认状态文件位于 <ledger>.witness-set-policy-state.json
        default_ledger = tmp_path / "default_policy_ledger.jsonl"
        _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=default_ledger,
            checkpoint=Path(str(default_ledger) + ".checkpoint.json"),
            witness_set=witness_set,
            policy=policy,
            policy_public_key=policy_keys["public_key"],
            policy_key_id=policy_keys["key_id"],
        )
        assert Path(str(default_ledger) + ".witness-set-policy-state.json").exists()

        with pytest.raises(ValueError, match="requires witness_set_policy_public_key"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy,
                policy_state=tmp_path / "no_key_state.json",
            )
        with pytest.raises(ValueError, match="witness_set_policy requires witness_set"):
            receiver.AlertReceiverApp(
                public_key=app.public_key,
                public_key_id=app.public_key_id,
                receipt_key=app.receipt_key,
                receipt_key_id=app.receipt_key_id,
                ledger_path=tmp_path / "no_set_ledger.jsonl",
                witness_set_policy=policy,
                witness_set_policy_public_key=policy_keys["public_key"],
                witness_set_policy_public_key_id=policy_keys["key_id"],
            )
        with pytest.raises(ValueError, match="witness_set_policy_public_key/key_id/state require witness_set_policy"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy_state=tmp_path / "orphan_state.json",
            )
        other_policy_key = _key_bundle(tmp_path, "other_policy")
        with pytest.raises(ValueError, match="witness set policy invalid"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy,
                policy_public_key=other_policy_key["public_key"],
                policy_key_id=other_policy_key["key_id"],
                policy_state=tmp_path / "wrong_key_state.json",
            )
        tampered_policy = dict(policy)
        tampered_policy["policy_id"] = "tampered-policy"
        with pytest.raises(ValueError, match="witness set policy invalid"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=tampered_policy,
                policy_public_key=policy_keys["public_key"],
                policy_key_id=policy_keys["key_id"],
                policy_state=tmp_path / "tampered_state.json",
            )
        # 配置摘要失配：同一策略对应改动后的见证集配置
        tampered_config = _write_config(
            tmp_path / "witness_set_changed.json",
            quorum=3,
            witnesses=_config_entries(services),
        )
        changed_set = receiver.load_checkpoint_witness_set_config(tampered_config)
        assert changed_set["config_sha256"] != witness_set["config_sha256"]
        with pytest.raises(ValueError, match="config_sha256 does not match witness set config"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=changed_set,
                policy=policy,
                policy_public_key=policy_keys["public_key"],
                policy_key_id=policy_keys["key_id"],
                policy_state=tmp_path / "changed_config_state.json",
            )

        # 状态文件损坏/篡改均失败关闭
        corrupt_state = tmp_path / "corrupt_state.json"
        corrupt_state.write_text("not-json", encoding="utf-8")
        with pytest.raises(ValueError, match="invalid JSON in witness set policy state"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy,
                policy_public_key=policy_keys["public_key"],
                policy_key_id=policy_keys["key_id"],
                policy_state=corrupt_state,
            )
        state_copy = tmp_path / "tampered_state.json"
        state_doc = json.loads(state_path.read_text(encoding="utf-8"))
        state_doc["policy_sequence"] = 99
        state_copy.write_text(
            json.dumps(state_doc, ensure_ascii=False), encoding="utf-8"
        )
        with pytest.raises(ValueError, match="state_sha256 mismatch"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy,
                policy_public_key=policy_keys["public_key"],
                policy_key_id=policy_keys["key_id"],
                policy_state=state_copy,
            )

        # CLI 参数依赖校验
        base_cli = [
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--ledger",
            str(tmp_path / "cli_ledger.jsonl"),
            "--public-key",
            str(sender["public_path"]),
        ]
        assert (
            receiver.main(
                base_cli
                + [
                    "--witness-set-config",
                    str(config_path),
                    "--witness-set-policy",
                    str(tmp_path / "missing_policy.json"),
                ]
            )
            == 2
        )
        assert (
            receiver.main(
                base_cli
                + [
                    "--witness-set-policy",
                    str(tmp_path / "missing_policy.json"),
                    "--witness-set-policy-public-key",
                    str(policy_keys["public_path"]),
                ]
            )
            == 2
        )
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_receiver_policy_sequence_rollback_and_fork_fail_closed(
    tmp_path: Path,
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    policy_keys = _key_bundle(tmp_path, "policy")
    started: list[tuple[Any, threading.Thread]] = []
    try:
        services: dict[str, dict[str, Any]] = {}
        for name in ("a", "b", "c"):
            service = _start_witness(
                tmp_path,
                receipt_keys,
                witness_keys[name],
                key_name=name,
                witness_id=f"witness-{name}",
            )
            started.append((service["server"], service["thread"]))
            services[name] = service
        config_path = _write_config(
            tmp_path / "witness_set.json",
            quorum=2,
            witnesses=_config_entries(services),
        )
        witness_set = receiver.load_checkpoint_witness_set_config(config_path)
        ledger = tmp_path / "seq_ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        state_path = tmp_path / "seq_policy_state.json"

        policy_seq2 = receiver.build_witness_set_policy(
            config_path,
            "frame-pilot-witness-policy-seq",
            2,
            policy_keys["private_key"],
            policy_keys["key_id"],
            issued_at="2026-12-27T05:20:00Z",
        )
        policy_seq3 = receiver.build_witness_set_policy(
            config_path,
            "frame-pilot-witness-policy-seq",
            3,
            policy_keys["private_key"],
            policy_keys["key_id"],
            issued_at="2026-12-27T05:21:00Z",
        )
        policy_seq3_fork = receiver.build_witness_set_policy(
            config_path,
            "frame-pilot-witness-policy-seq",
            3,
            policy_keys["private_key"],
            policy_keys["key_id"],
            issued_at="2026-12-27T05:22:00Z",
        )
        policy_seq3_other_id = receiver.build_witness_set_policy(
            config_path,
            "frame-pilot-witness-policy-other",
            3,
            policy_keys["private_key"],
            policy_keys["key_id"],
            issued_at="2026-12-27T05:21:00Z",
        )

        app1 = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            policy=policy_seq2,
            policy_public_key=policy_keys["public_key"],
            policy_key_id=policy_keys["key_id"],
            policy_state=state_path,
        )
        assert app1.health()[1]["witness_set_policy_state_sequence"] == 2
        assert app1.health()[1]["witness_set_policy_state_updated"] is True

        app2 = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            policy=policy_seq3,
            policy_public_key=policy_keys["public_key"],
            policy_key_id=policy_keys["key_id"],
            policy_state=state_path,
        )
        health2 = app2.health()[1]
        assert health2["witness_set_policy_sequence"] == 3
        assert health2["witness_set_policy_state_sequence"] == 3
        assert health2["witness_set_policy_state_updated"] is True
        persisted = json.loads(state_path.read_text(encoding="utf-8"))
        assert persisted["policy_sequence"] == 3

        # 回滚到已持久化的低序列策略 -> 失败关闭
        with pytest.raises(ValueError, match="witness set policy rollback detected: policy sequence 2 < persisted sequence 3"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy_seq2,
                policy_public_key=policy_keys["public_key"],
                policy_key_id=policy_keys["key_id"],
                policy_state=state_path,
            )
        # 同序列不同策略内容 -> 分叉失败关闭
        with pytest.raises(ValueError, match="witness set policy fork at persisted sequence 3"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy_seq3_fork,
                policy_public_key=policy_keys["public_key"],
                policy_key_id=policy_keys["key_id"],
                policy_state=state_path,
            )
        # 同序列不同 policy_id -> 分叉失败关闭
        with pytest.raises(ValueError, match="witness set policy fork at persisted sequence 3"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy_seq3_other_id,
                policy_public_key=policy_keys["public_key"],
                policy_key_id=policy_keys["key_id"],
                policy_state=state_path,
            )
        assert json.loads(state_path.read_text(encoding="utf-8")) == persisted
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_offline_verifier_with_policy_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    policy_keys = _key_bundle(tmp_path, "policy")
    started: list[tuple[Any, threading.Thread]] = []
    try:
        services: dict[str, dict[str, Any]] = {}
        for name in ("a", "b", "c"):
            service = _start_witness(
                tmp_path,
                receipt_keys,
                witness_keys[name],
                key_name=name,
                witness_id=f"witness-{name}",
            )
            started.append((service["server"], service["thread"]))
            services[name] = service
        config_path = _write_config(
            tmp_path / "witness_set.json",
            quorum=2,
            witnesses=_config_entries(services),
        )
        witness_set = receiver.load_checkpoint_witness_set_config(config_path)
        policy = receiver.build_witness_set_policy(
            config_path,
            "frame-pilot-policy-verify",
            4,
            policy_keys["private_key"],
            policy_keys["key_id"],
            issued_at="2026-12-27T05:30:00Z",
        )
        policy_path = tmp_path / "witness_set_policy.json"
        policy_path.write_text(
            json.dumps(policy, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        ledger = tmp_path / "verify_ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        receipts_dir = tmp_path / "witness_receipts"
        app = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            witness_receipt_dir=receipts_dir,
            policy=policy,
            policy_public_key=policy_keys["public_key"],
            policy_key_id=policy_keys["key_id"],
            policy_state=tmp_path / "verify_policy_state.json",
        )
        env = _envelope(tmp_path, sender, "verify")
        status, response = app.process_request(
            "POST",
            "/v1/alert",
            _headers(env),
            json.dumps(env).encode("utf-8"),
        )
        assert status == 201
        assert response["witness_synced"] == 3

        out_path = tmp_path / "verify_with_policy.json"
        rc = set_verifier.main(
            [
                "--config",
                str(config_path),
                "--receipts-dir",
                str(receipts_dir),
                "--receiver-public-key",
                str(receipt_keys["public_path"]),
                "--checkpoint",
                str(checkpoint),
                "--policy",
                str(policy_path),
                "--policy-public-key",
                str(policy_keys["public_path"]),
                "--expect-policy-id",
                "frame-pilot-policy-verify",
                "--expect-policy-sequence",
                "4",
                "--out",
                str(out_path),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        report = json.loads(out_path.read_text(encoding="utf-8"))
        assert report["valid"] is True
        assert report["policy_configured"] is True
        assert report["policy_valid"] is True
        assert report["policy_id"] == "frame-pilot-policy-verify"
        assert report["policy_sequence"] == 4
        assert report["policy_signature_valid"] is True
        assert report["policy_signer_key_id_matches"] is True
        assert report["policy_config_sha256_matches"] is True
        assert report["config_sha256"] == witness_set["config_sha256"]
        assert report["quorum_met"] is True and report["valid_witnesses"] == 3
        capsys.readouterr()

        # 配置被改动但策略未更新：策略摘要失配 -> 退出码 1
        changed_config = _write_config(
            tmp_path / "witness_set_changed.json",
            quorum=3,
            witnesses=_config_entries(services),
        )
        changed_out = tmp_path / "verify_changed_config.json"
        rc = set_verifier.main(
            [
                "--config",
                str(changed_config),
                "--receipts-dir",
                str(receipts_dir),
                "--policy",
                str(policy_path),
                "--policy-public-key",
                str(policy_keys["public_path"]),
                "--out",
                str(changed_out),
            ]
        )
        assert rc == 1
        changed_report = json.loads(changed_out.read_text(encoding="utf-8"))
        assert changed_report["valid"] is False
        assert changed_report["policy_config_sha256_matches"] is False
        capsys.readouterr()

        # 期望序列不匹配 -> 退出码 1
        rc = set_verifier.main(
            [
                "--config",
                str(config_path),
                "--receipts-dir",
                str(receipts_dir),
                "--policy",
                str(policy_path),
                "--policy-public-key",
                str(policy_keys["public_path"]),
                "--expect-policy-sequence",
                "9",
                "--out",
                str(tmp_path / "verify_seq_mismatch.json"),
            ]
        )
        assert rc == 1
        capsys.readouterr()

        # 错误策略公钥 -> 退出码 1
        other_key = _key_bundle(tmp_path, "other_policy")
        rc = set_verifier.main(
            [
                "--config",
                str(config_path),
                "--receipts-dir",
                str(receipts_dir),
                "--policy",
                str(policy_path),
                "--policy-public-key",
                str(other_key["public_path"]),
                "--out",
                str(tmp_path / "verify_wrong_key.json"),
            ]
        )
        assert rc == 1
        wrong_report = json.loads(
            (tmp_path / "verify_wrong_key.json").read_text(encoding="utf-8")
        )
        assert wrong_report["policy_signature_valid"] is False
        assert wrong_report["policy_signer_key_id_matches"] is False
        capsys.readouterr()

        # 参数不配套 -> 退出码 2
        assert (
            set_verifier.main(
                [
                    "--config",
                    str(config_path),
                    "--receipts-dir",
                    str(receipts_dir),
                    "--policy",
                    str(policy_path),
                ]
            )
            == 2
        )
        assert (
            set_verifier.main(
                [
                    "--config",
                    str(config_path),
                    "--receipts-dir",
                    str(receipts_dir),
                    "--expect-policy-id",
                    "x",
                ]
            )
            == 2
        )
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_policy_trust_config_validation_and_verification_statuses(
    tmp_path: Path,
) -> None:
    _write_service_keys(tmp_path)
    config_path = _write_config(
        tmp_path / "witness_set.json",
        quorum=2,
        witnesses=[
            {
                "witness_id": f"witness-{name}",
                "url": f"http://127.0.0.1:{19300 + index}",
                "public_key_file": f"witness_{name}_public.pem",
            }
            for index, name in enumerate(("a", "b", "c"), start=1)
        ],
    )
    loaded = receiver.load_checkpoint_witness_set_config(config_path)
    active = _key_bundle(tmp_path, "policy_active")
    previous = _key_bundle(tmp_path, "policy_previous")
    revoked = _key_bundle(tmp_path, "policy_revoked")
    unknown = _key_bundle(tmp_path, "policy_unknown")

    def policy_by(key: dict[str, Any], sequence: int) -> dict[str, Any]:
        return receiver.build_witness_set_policy(
            config_path,
            "frame-pilot-policy-trust",
            sequence,
            key["private_key"],
            key["key_id"],
            issued_at=f"2026-12-27T06:0{sequence}:00Z",
        )

    policy_active = policy_by(active, 1)
    policy_previous = policy_by(previous, 2)
    policy_revoked = policy_by(revoked, 3)
    policy_unknown = policy_by(unknown, 4)
    trust_keys = [
        {
            "key_id": active["key_id"],
            "public_key_file": active["public_path"].name,
            "status": "active",
        },
        {
            "key_id": previous["key_id"],
            "public_key_file": previous["public_path"].name,
            "status": "previous_public_only",
        },
        {
            "key_id": revoked["key_id"],
            "public_key_file": revoked["public_path"].name,
            "status": "revoked",
            "revoked_at": "2026-12-27T05:00:00Z",
            "revocation_reason": "policy signer key compromised",
        },
    ]
    trust_path = _write_trust_config(
        tmp_path / "policy_trust.json",
        active_key_id=active["key_id"],
        keys=trust_keys,
    )
    trust_doc = json.loads(trust_path.read_text(encoding="utf-8"))
    trust = receiver.load_witness_set_policy_trust_config(trust_path)
    assert trust["active_key_id"] == active["key_id"]
    assert trust["config_sha256"] == receiver.monitor._sha256_doc(trust_doc)
    assert trust["trusted_key_count"] == 3
    assert trust["active_key_count"] == 1
    assert trust["previous_key_count"] == 1
    assert trust["revoked_key_count"] == 1
    assert trust["keys"][revoked["key_id"]]["status"] == "revoked"
    assert trust["keys"][revoked["key_id"]]["revocation_reason"] == (
        "policy signer key compromised"
    )

    active_report = receiver.verify_witness_set_policy_against_trust(
        policy_active,
        trust,
        expected_config_sha256=loaded["config_sha256"],
        expected_policy_id="frame-pilot-policy-trust",
        expected_policy_sequence=1,
        require_active=True,
    )
    assert active_report["valid"] is True
    assert active_report["signature_valid"] is True
    assert active_report["signer_key_id_matches"] is True
    assert active_report["config_sha256_matches"] is True
    assert active_report["policy_id_matches"] is True
    assert active_report["policy_sequence_matches"] is True
    assert active_report["trust_config_sha256"] == trust["config_sha256"]
    assert active_report["active_key_id"] == active["key_id"]
    assert active_report["signer_status"] == "active"
    assert active_report["signer_trusted"] is True
    assert active_report["signer_active"] is True
    assert active_report["signer_revoked"] is False
    assert active_report["errors"] == []

    previous_report = receiver.verify_witness_set_policy_against_trust(
        policy_previous,
        trust,
        expected_config_sha256=loaded["config_sha256"],
    )
    assert previous_report["valid"] is True
    assert previous_report["signer_status"] == "previous_public_only"
    assert previous_report["signer_trusted"] is True
    assert previous_report["signer_active"] is False
    assert previous_report["signer_revoked"] is False
    previous_active_required = receiver.verify_witness_set_policy_against_trust(
        policy_previous,
        trust,
        expected_config_sha256=loaded["config_sha256"],
        require_active=True,
    )
    assert previous_active_required["valid"] is False
    assert previous_active_required["signer_status"] == "previous_public_only"
    assert any(
        "witness set policy signer is not active: "
        f"{previous['key_id']} (status previous_public_only)" in item
        for item in previous_active_required["errors"]
    )

    revoked_report = receiver.verify_witness_set_policy_against_trust(
        policy_revoked,
        trust,
        expected_config_sha256=loaded["config_sha256"],
    )
    assert revoked_report["valid"] is False
    assert revoked_report["signature_valid"] is True
    assert revoked_report["signer_status"] == "revoked"
    assert revoked_report["signer_trusted"] is False
    assert revoked_report["signer_active"] is False
    assert revoked_report["signer_revoked"] is True
    assert any(
        f"witness set policy signer revoked: {revoked['key_id']} "
        "(policy signer key compromised)" in item
        for item in revoked_report["errors"]
    )

    unknown_report = receiver.verify_witness_set_policy_against_trust(
        policy_unknown,
        trust,
        expected_config_sha256=loaded["config_sha256"],
    )
    assert unknown_report["valid"] is False
    assert unknown_report["signature_valid"] is False
    assert unknown_report["signer_key_id_matches"] is False
    assert unknown_report["signer_status"] == "untrusted"
    assert unknown_report["signer_trusted"] is False
    assert unknown_report["signer_active"] is False
    assert unknown_report["signer_revoked"] is False
    assert unknown_report["errors"][0] == (
        f"witness set policy signer is not trusted: {unknown['key_id']}"
    )

    tampered = dict(policy_active)
    tampered["policy_sequence"] = 99
    tampered_report = receiver.verify_witness_set_policy_against_trust(
        tampered,
        trust,
        expected_config_sha256=loaded["config_sha256"],
        require_active=True,
    )
    assert tampered_report["valid"] is False
    assert tampered_report["signature_valid"] is False
    assert tampered_report["signer_status"] == "active"
    assert tampered_report["signer_trusted"] is True
    assert tampered_report["signer_active"] is True
    assert tampered_report["signer_revoked"] is False
    assert "witness set policy signature invalid" in tampered_report["errors"]

    mismatch_report = receiver.verify_witness_set_policy_against_trust(
        policy_active,
        trust,
        expected_config_sha256="f" * 64,
        expected_policy_id="other",
        expected_policy_sequence=8,
    )
    assert mismatch_report["valid"] is False
    assert mismatch_report["config_sha256_matches"] is False
    assert mismatch_report["policy_id_matches"] is False
    assert mismatch_report["policy_sequence_matches"] is False

    def expect_bad(mutator: Any, match: str) -> None:
        doc = json.loads(json.dumps(trust_doc))
        mutator(doc)
        with pytest.raises(ValueError, match=match):
            receiver.validate_witness_set_policy_trust_config(doc)

    expect_bad(lambda d: d.update({"extra": True}), "unexpected fields")
    expect_bad(lambda d: d.pop("active_key_id"), "missing fields")
    expect_bad(
        lambda d: d.update({"trust_config_version": 2}),
        "unsupported witness set policy trust_config_version",
    )
    expect_bad(
        lambda d: d.update({"trust_config_type": "wrong"}),
        "unsupported witness set policy trust_config_type",
    )
    expect_bad(lambda d: d.update({"keys": []}), "non-empty list")
    expect_bad(
        lambda d: d.update({"keys": [json.loads(json.dumps(trust_keys[0]))] * 65}),
        "non-empty list",
    )
    expect_bad(lambda d: d.update({"keys": "x"}), "non-empty list")
    expect_bad(lambda d: d["keys"].append("x"), "must be a JSON object")
    expect_bad(lambda d: d["keys"][0].update({"extra": 1}), "unexpected fields")
    expect_bad(
        lambda d: d["keys"][0].update({"key_id": "bad key!"}), "key_id malformed"
    )
    expect_bad(
        lambda d: d["keys"][0].update({"public_key_file": " "}),
        "public_key_file must be a non-empty path string",
    )
    expect_bad(
        lambda d: d["keys"][0].update({"status": "retired"}), "status must be one of"
    )
    expect_bad(
        lambda d: d["keys"].append(json.loads(json.dumps(d["keys"][0]))),
        "duplicate witness set policy trust key_id",
    )
    expect_bad(
        lambda d: d.update(
            {
                "keys": [
                    json.loads(json.dumps(trust_keys[0])),
                    {
                        **json.loads(json.dumps(trust_keys[1])),
                        "status": "active",
                    },
                ]
            }
        ),
        "exactly one active key",
    )
    expect_bad(
        lambda d: d.update({"active_key_id": previous["key_id"]}),
        "active_key_id does not match the active key entry",
    )
    expect_bad(
        lambda d: d["keys"][2].pop("revoked_at"),
        "requires revoked_at",
    )
    expect_bad(
        lambda d: d["keys"][2].update({"revoked_at": "yesterday"}),
        "revoked_at",
    )
    expect_bad(
        lambda d: d["keys"][2].update({"revocation_reason": " padded "}),
        "revocation_reason",
    )
    expect_bad(
        lambda d: d["keys"][2].update({"revocation_reason": ""}),
        "revocation_reason",
    )
    expect_bad(
        lambda d: d["keys"][1].update({"revoked_at": "2026-12-27T05:00:00Z"}),
        "must not include revoked_at/revocation_reason",
    )
    with pytest.raises(ValueError, match="must be a JSON object"):
        receiver.validate_witness_set_policy_trust_config([])

    wrong_id_path = _write_trust_config(
        tmp_path / "policy_trust_wrong_id.json",
        active_key_id=active["key_id"],
        keys=[
            {
                "key_id": active["key_id"],
                "public_key_file": previous["public_path"].name,
                "status": "active",
            }
        ],
    )
    with pytest.raises(ValueError, match="public key id mismatch"):
        receiver.load_witness_set_policy_trust_config(wrong_id_path)

    missing_key_path = _write_trust_config(
        tmp_path / "policy_trust_missing_key.json",
        active_key_id=active["key_id"],
        keys=[
            {
                "key_id": active["key_id"],
                "public_key_file": "missing_public.pem",
                "status": "active",
            }
        ],
    )
    with pytest.raises(ValueError, match="public key"):
        receiver.load_witness_set_policy_trust_config(missing_key_path)

    bad_json_path = tmp_path / "policy_trust_bad.json"
    bad_json_path.write_text("not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON in witness set policy trust config"):
        receiver.load_witness_set_policy_trust_config(bad_json_path)
    with pytest.raises(ValueError, match="failed to read witness set policy trust config"):
        receiver.load_witness_set_policy_trust_config(tmp_path / "does_not_exist.json")


def test_receiver_policy_trust_startup_rotation_and_revocation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    active = _key_bundle(tmp_path, "policy_active")
    previous = _key_bundle(tmp_path, "policy_previous")
    revoked = _key_bundle(tmp_path, "policy_revoked")
    unknown = _key_bundle(tmp_path, "policy_unknown")
    started: list[tuple[Any, threading.Thread]] = []
    try:
        services: dict[str, dict[str, Any]] = {}
        for name in ("a", "b", "c"):
            service = _start_witness(
                tmp_path,
                receipt_keys,
                witness_keys[name],
                key_name=name,
                witness_id=f"witness-{name}",
            )
            started.append((service["server"], service["thread"]))
            services[name] = service
        config_path = _write_config(
            tmp_path / "witness_set.json",
            quorum=2,
            witnesses=_config_entries(services),
        )
        witness_set = receiver.load_checkpoint_witness_set_config(config_path)

        def policy_by(key: dict[str, Any], sequence: int) -> dict[str, Any]:
            return receiver.build_witness_set_policy(
                config_path,
                "frame-pilot-policy-trust-receiver",
                sequence,
                key["private_key"],
                key["key_id"],
                issued_at=f"2026-12-27T06:1{sequence}:00Z",
            )

        policy_active = policy_by(active, 1)
        policy_previous = policy_by(previous, 2)
        policy_revoked = policy_by(revoked, 3)
        policy_unknown = policy_by(unknown, 4)
        active_entry = {
            "key_id": active["key_id"],
            "public_key_file": active["public_path"].name,
            "status": "active",
        }
        previous_entry = {
            "key_id": previous["key_id"],
            "public_key_file": previous["public_path"].name,
            "status": "previous_public_only",
        }
        revoked_entry = {
            "key_id": revoked["key_id"],
            "public_key_file": revoked["public_path"].name,
            "status": "revoked",
            "revoked_at": "2026-12-27T05:00:00Z",
            "revocation_reason": "key compromised",
        }
        trust_path = _write_trust_config(
            tmp_path / "policy_trust.json",
            active_key_id=active["key_id"],
            keys=[active_entry, previous_entry, revoked_entry],
        )
        trust = receiver.load_witness_set_policy_trust_config(trust_path)
        ledger = tmp_path / "trust_ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        state_path = tmp_path / "trust_policy_state.json"
        app = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            policy=policy_active,
            policy_trust=trust,
            policy_state=state_path,
        )
        status, health = app.health()
        assert status == 200
        assert health["service_version"] == "0.31.0"
        assert health["witness_set_policy_trust_mode"] == "trust_config"
        assert health["witness_set_policy_active_key_id"] == active["key_id"]
        assert (
            health["witness_set_policy_trust_config_sha256"]
            == trust["config_sha256"]
        )
        assert health["witness_set_policy_signer_status"] == "active"
        summary = health["witness_set_policy"]
        assert summary["trust_mode"] == "trust_config"
        assert summary["active_key_id"] == active["key_id"]
        assert summary["trust_config_sha256"] == trust["config_sha256"]
        assert summary["trusted_key_count"] == 3
        assert summary["previous_key_count"] == 1
        assert summary["revoked_key_count"] == 1
        assert summary["signer_status"] == "active"
        assert summary["signer_key_id"] == active["key_id"]
        assert summary["state_sequence"] == 1
        assert state_path.exists()

        app_again = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            policy=policy_active,
            policy_trust=trust,
            policy_state=state_path,
        )
        assert app_again.health()[1]["witness_set_policy_state_updated"] is False

        # 接收端只接受当前 active 密钥；previous/revoked/unknown 一律失败关闭。
        with pytest.raises(ValueError, match="signer is not active"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy_previous,
                policy_trust=trust,
                policy_state=state_path,
            )
        with pytest.raises(ValueError, match="signer revoked"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy_revoked,
                policy_trust=trust,
                policy_state=state_path,
            )
        with pytest.raises(ValueError, match="signer is not trusted"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy_unknown,
                policy_trust=trust,
                policy_state=state_path,
            )
        tampered_active = dict(policy_active)
        tampered_active["policy_sequence"] = 7
        with pytest.raises(ValueError, match="witness set policy signature invalid"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=tampered_active,
                policy_trust=trust,
                policy_state=state_path,
            )

        # 轮换：previous 升为 active，旧 active 吊销；新 active 策略可启动并推进状态。
        rotated_old_active = {
            **active_entry,
            "status": "revoked",
            "revoked_at": "2026-12-27T06:30:00Z",
            "revocation_reason": "rotated out",
        }
        rotated_path = _write_trust_config(
            tmp_path / "policy_trust_rotated.json",
            active_key_id=previous["key_id"],
            keys=[
                {**previous_entry, "status": "active"},
                rotated_old_active,
                revoked_entry,
            ],
        )
        rotated = receiver.load_witness_set_policy_trust_config(rotated_path)
        assert rotated["config_sha256"] != trust["config_sha256"]
        assert rotated["active_key_id"] == previous["key_id"]
        assert rotated["active_key_count"] == 1
        assert rotated["previous_key_count"] == 0
        assert rotated["revoked_key_count"] == 2
        rotated_app = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            policy=policy_previous,
            policy_trust=rotated,
            policy_state=state_path,
        )
        rotated_health = rotated_app.health()[1]
        assert rotated_health["witness_set_policy_active_key_id"] == previous["key_id"]
        assert rotated_health["witness_set_policy_signer_status"] == "active"
        assert rotated_health["witness_set_policy_state_sequence"] == 2
        assert rotated_health["witness_set_policy_state_updated"] is True
        assert (
            rotated_health["witness_set_policy_trust_config_sha256"]
            == rotated["config_sha256"]
        )
        # 即使使用更高序列，已吊销旧 active 仍被拒绝。
        with pytest.raises(ValueError, match="signer revoked: .*rotated out"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy_by(active, 5),
                policy_trust=rotated,
                policy_state=state_path,
            )

        with pytest.raises(ValueError, match="cannot be combined"):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy=policy_active,
                policy_public_key=active["public_key"],
                policy_key_id=active["key_id"],
                policy_trust=trust,
                policy_state=state_path,
            )
        with pytest.raises(
            ValueError, match="witness_set_policy_trust requires witness_set_policy"
        ):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint,
                witness_set=witness_set,
                policy_trust=trust,
            )

        policy_path = tmp_path / "trusted_policy.json"
        policy_path.write_text(
            json.dumps(policy_active, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        base_cli = [
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--ledger",
            str(tmp_path / "cli_trust_ledger.jsonl"),
            "--public-key",
            str(sender["public_path"]),
        ]
        assert (
            receiver.main(
                base_cli
                + [
                    "--witness-set-config",
                    str(config_path),
                    "--witness-set-policy",
                    str(policy_path),
                    "--witness-set-policy-trust-config",
                    str(trust_path),
                    "--witness-set-policy-public-key",
                    str(active["public_path"]),
                ]
            )
            == 2
        )
        assert (
            receiver.main(
                base_cli
                + [
                    "--witness-set-config",
                    str(config_path),
                    "--witness-set-policy-trust-config",
                    str(trust_path),
                ]
            )
            == 2
        )
        assert (
            receiver.main(
                base_cli
                + [
                    "--witness-set-policy",
                    str(policy_path),
                    "--witness-set-policy-trust-config",
                    str(trust_path),
                ]
            )
            == 2
        )
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_offline_verifier_with_policy_trust_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    active = _key_bundle(tmp_path, "policy_active")
    previous = _key_bundle(tmp_path, "policy_previous")
    revoked = _key_bundle(tmp_path, "policy_revoked")
    unknown = _key_bundle(tmp_path, "policy_unknown")
    started: list[tuple[Any, threading.Thread]] = []
    try:
        services: dict[str, dict[str, Any]] = {}
        for name in ("a", "b", "c"):
            service = _start_witness(
                tmp_path,
                receipt_keys,
                witness_keys[name],
                key_name=name,
                witness_id=f"witness-{name}",
            )
            started.append((service["server"], service["thread"]))
            services[name] = service
        config_path = _write_config(
            tmp_path / "witness_set.json",
            quorum=2,
            witnesses=_config_entries(services),
        )
        witness_set = receiver.load_checkpoint_witness_set_config(config_path)

        def write_policy(
            key: dict[str, Any], sequence: int, policy_id: str = "frame-pilot-policy-trust-offline"
        ) -> Path:
            doc = receiver.build_witness_set_policy(
                config_path,
                policy_id,
                sequence,
                key["private_key"],
                key["key_id"],
                issued_at=f"2026-12-27T06:2{sequence}:00Z",
            )
            path = tmp_path / f"policy_trust_{key['key_id'].replace(':', '_')}_{sequence}.json"
            path.write_text(
                json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            return path

        policy_active_path = write_policy(active, 5)
        policy_previous_path = write_policy(previous, 6)
        policy_revoked_path = write_policy(revoked, 7)
        policy_unknown_path = write_policy(unknown, 8)
        policy_tampered_path = write_policy(active, 9)
        tampered_doc = json.loads(policy_tampered_path.read_text(encoding="utf-8"))
        tampered_doc["policy_id"] = "frame-pilot-policy-tampered"
        policy_tampered_path.write_text(
            json.dumps(tampered_doc, ensure_ascii=False, indent=2), encoding="utf-8"
        )

        def trust_keys(active_key: str = "active") -> list[dict[str, Any]]:
            entries = {
                "active": {
                    "key_id": active["key_id"],
                    "public_key_file": active["public_path"].name,
                    "status": "previous_public_only",
                },
                "previous": {
                    "key_id": previous["key_id"],
                    "public_key_file": previous["public_path"].name,
                    "status": "active",
                },
                "revoked": {
                    "key_id": revoked["key_id"],
                    "public_key_file": revoked["public_path"].name,
                    "status": "revoked",
                    "revoked_at": "2026-12-27T05:00:00Z",
                    "revocation_reason": "key compromised",
                },
            }
            if active_key == "active":
                entries["active"]["status"] = "active"
                entries["previous"]["status"] = "previous_public_only"
            return [entries["active"], entries["previous"], entries["revoked"]]

        trust_path = _write_trust_config(
            tmp_path / "policy_trust.json",
            active_key_id=active["key_id"],
            keys=trust_keys("active"),
        )
        trust = receiver.load_witness_set_policy_trust_config(trust_path)
        ledger = tmp_path / "verify_trust_ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        receipts_dir = tmp_path / "witness_receipts"
        app = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            witness_receipt_dir=receipts_dir,
            policy=receiver.load_witness_set_policy_file(policy_active_path),
            policy_trust=trust,
            policy_state=tmp_path / "verify_trust_policy_state.json",
        )
        env = _envelope(tmp_path, sender, "verify-trust")
        status, response = app.process_request(
            "POST",
            "/v1/alert",
            _headers(env),
            json.dumps(env).encode("utf-8"),
        )
        assert status == 201
        assert response["witness_synced"] == 3

        base_cmd = [
            "--config",
            str(config_path),
            "--receipts-dir",
            str(receipts_dir),
            "--receiver-public-key",
            str(receipt_keys["public_path"]),
            "--checkpoint",
            str(checkpoint),
        ]

        # active + require-active 成功
        out_active = tmp_path / "verify_trust_active.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy",
                str(policy_active_path),
                "--policy-trust-config",
                str(trust_path),
                "--expect-policy-id",
                "frame-pilot-policy-trust-offline",
                "--expect-policy-sequence",
                "5",
                "--require-active-policy-signer",
                "--out",
                str(out_active),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        active_rep = json.loads(out_active.read_text(encoding="utf-8"))
        assert active_rep["valid"] is True
        assert active_rep["policy_configured"] is True
        assert active_rep["policy_valid"] is True
        assert active_rep["policy_trust_configured"] is True
        assert active_rep["policy_public_key_id"] is None
        assert active_rep["policy_trust_config_file"] == str(trust_path)
        assert active_rep["policy_trust_config_sha256"] == trust["config_sha256"]
        assert active_rep["policy_signer_status"] == "active"
        assert active_rep["policy_signer_trusted"] is True
        assert active_rep["policy_signer_active"] is True
        assert active_rep["policy_signer_revoked"] is False
        assert active_rep["require_active_policy_signer"] is True
        assert active_rep["policy"]["active_key_id"] == active["key_id"]
        assert active_rep["policy"]["trust_config_sha256"] == trust["config_sha256"]
        assert active_rep["quorum_met"] is True
        capsys.readouterr()

        # previous_public_only 默认可用于历史离线核验
        out_previous = tmp_path / "verify_trust_previous.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy",
                str(policy_previous_path),
                "--policy-trust-config",
                str(trust_path),
                "--out",
                str(out_previous),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        previous_rep = json.loads(out_previous.read_text(encoding="utf-8"))
        assert previous_rep["valid"] is True
        assert previous_rep["policy_signer_status"] == "previous_public_only"
        assert previous_rep["policy_signer_trusted"] is True
        assert previous_rep["policy_signer_active"] is False
        assert previous_rep["policy_signer_revoked"] is False
        assert previous_rep["policy"]["active_key_id"] == active["key_id"]
        capsys.readouterr()

        # previous_public_only + require-active 失败
        out_previous_active = tmp_path / "verify_trust_previous_active.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy",
                str(policy_previous_path),
                "--policy-trust-config",
                str(trust_path),
                "--require-active-policy-signer",
                "--out",
                str(out_previous_active),
            ]
        )
        assert rc == 1
        previous_active_rep = json.loads(
            out_previous_active.read_text(encoding="utf-8")
        )
        assert previous_active_rep["valid"] is False
        assert previous_active_rep["policy_valid"] is False
        assert previous_active_rep["policy_signer_status"] == "previous_public_only"
        assert any(
            "signer is not active" in item
            for item in previous_active_rep["policy"]["errors"]
        )
        capsys.readouterr()

        # revoked / unknown / 篡改签名 均失败
        out_revoked = tmp_path / "verify_trust_revoked.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy",
                str(policy_revoked_path),
                "--policy-trust-config",
                str(trust_path),
                "--out",
                str(out_revoked),
            ]
        )
        assert rc == 1
        revoked_rep = json.loads(out_revoked.read_text(encoding="utf-8"))
        assert revoked_rep["valid"] is False
        assert revoked_rep["policy_signer_status"] == "revoked"
        assert revoked_rep["policy_signer_revoked"] is True
        assert revoked_rep["policy_signer_trusted"] is False
        assert any(
            "signer revoked" in item and "(key compromised)" in item
            for item in revoked_rep["policy"]["errors"]
        )
        capsys.readouterr()

        out_unknown = tmp_path / "verify_trust_unknown.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy",
                str(policy_unknown_path),
                "--policy-trust-config",
                str(trust_path),
                "--out",
                str(out_unknown),
            ]
        )
        assert rc == 1
        unknown_rep = json.loads(out_unknown.read_text(encoding="utf-8"))
        assert unknown_rep["valid"] is False
        assert unknown_rep["policy_signer_status"] == "untrusted"
        assert unknown_rep["policy_signer_trusted"] is False
        assert any(
            "signer is not trusted" in item
            for item in unknown_rep["policy"]["errors"]
        )
        capsys.readouterr()

        out_tampered = tmp_path / "verify_trust_tampered.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy",
                str(policy_tampered_path),
                "--policy-trust-config",
                str(trust_path),
                "--out",
                str(out_tampered),
            ]
        )
        assert rc == 1
        tampered_rep = json.loads(out_tampered.read_text(encoding="utf-8"))
        assert tampered_rep["valid"] is False
        assert tampered_rep["policy_signature_valid"] is False
        assert tampered_rep["policy_signer_status"] == "active"
        assert tampered_rep["policy_signer_trusted"] is True
        assert tampered_rep["policy_signer_active"] is True
        assert tampered_rep["policy_signer_revoked"] is False
        capsys.readouterr()

        # 离线轮换：previous 升为 active，旧 active 降为 previous_public_only。
        rotated_path = _write_trust_config(
            tmp_path / "policy_trust_rotated.json",
            active_key_id=previous["key_id"],
            keys=trust_keys("previous"),
        )
        rotated = receiver.load_witness_set_policy_trust_config(rotated_path)
        assert rotated["active_key_id"] == previous["key_id"]
        assert rotated["config_sha256"] != trust["config_sha256"]
        out_old_active = tmp_path / "verify_trust_rotated_old_active.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy",
                str(policy_active_path),
                "--policy-trust-config",
                str(rotated_path),
                "--out",
                str(out_old_active),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        old_active_rep = json.loads(out_old_active.read_text(encoding="utf-8"))
        assert old_active_rep["valid"] is True
        assert old_active_rep["policy_signer_status"] == "previous_public_only"
        assert old_active_rep["policy_trust_config_sha256"] == rotated["config_sha256"]
        assert old_active_rep["policy"]["active_key_id"] == previous["key_id"]
        capsys.readouterr()

        out_old_active_required = tmp_path / "verify_trust_rotated_old_active_req.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy",
                str(policy_active_path),
                "--policy-trust-config",
                str(rotated_path),
                "--require-active-policy-signer",
                "--out",
                str(out_old_active_required),
            ]
        )
        assert rc == 1
        old_active_req_rep = json.loads(
            out_old_active_required.read_text(encoding="utf-8")
        )
        assert old_active_req_rep["valid"] is False
        assert old_active_req_rep["policy_signer_status"] == "previous_public_only"
        capsys.readouterr()

        out_new_active = tmp_path / "verify_trust_rotated_new_active.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy",
                str(policy_previous_path),
                "--policy-trust-config",
                str(rotated_path),
                "--require-active-policy-signer",
                "--out",
                str(out_new_active),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        new_active_rep = json.loads(out_new_active.read_text(encoding="utf-8"))
        assert new_active_rep["valid"] is True
        assert new_active_rep["policy_signer_status"] == "active"
        assert new_active_rep["policy_trust_config_sha256"] == rotated["config_sha256"]
        capsys.readouterr()

        # 配置改动但策略未更新：仍因 config_sha256 失配失败。
        changed_config = _write_config(
            tmp_path / "witness_set_changed.json",
            quorum=3,
            witnesses=_config_entries(services),
        )
        out_changed = tmp_path / "verify_trust_changed_config.json"
        rc = set_verifier.main(
            [
                "--config",
                str(changed_config),
                "--receipts-dir",
                str(receipts_dir),
                "--policy",
                str(policy_active_path),
                "--policy-trust-config",
                str(trust_path),
                "--out",
                str(out_changed),
            ]
        )
        assert rc == 1
        changed_rep = json.loads(out_changed.read_text(encoding="utf-8"))
        assert changed_rep["valid"] is False
        assert changed_rep["policy_config_sha256_matches"] is False
        capsys.readouterr()

        # 参数冲突/缺失与非法信任集 -> 退出码 2
        assert (
            set_verifier.main(
                base_cmd
                + [
                    "--policy",
                    str(policy_active_path),
                    "--policy-public-key",
                    str(active["public_path"]),
                    "--policy-trust-config",
                    str(trust_path),
                ]
            )
            == 2
        )
        assert (
            set_verifier.main(
                base_cmd
                + [
                    "--policy",
                    str(policy_active_path),
                    "--policy-trust-config",
                    str(trust_path),
                    "--require-active-policy-signer",
                    "--policy-public-key",
                    str(active["public_path"]),
                ]
            )
            == 2
        )
        assert (
            set_verifier.main(
                base_cmd
                + [
                    "--policy",
                    str(policy_active_path),
                    "--require-active-policy-signer",
                ]
            )
            == 2
        )
        assert (
            set_verifier.main(
                base_cmd
                + [
                    "--policy-trust-config",
                    str(trust_path),
                ]
            )
            == 2
        )
        assert (
            set_verifier.main(
                base_cmd
                + [
                    "--policy",
                    str(policy_active_path),
                    "--policy-trust-config",
                    str(tmp_path / "missing_trust.json"),
                ]
            )
            == 2
        )
        bad_status_trust = json.loads(trust_path.read_text(encoding="utf-8"))
        bad_status_trust["keys"][0]["status"] = "retired"
        bad_status_path = tmp_path / "policy_trust_bad_status.json"
        bad_status_path.write_text(
            json.dumps(bad_status_trust, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        assert (
            set_verifier.main(
                base_cmd
                + [
                    "--policy",
                    str(policy_active_path),
                    "--policy-trust-config",
                    str(bad_status_path),
                ]
            )
            == 2
        )
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)