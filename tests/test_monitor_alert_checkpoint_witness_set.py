"""v0.5.49 告警接收检查点多见证法定人数、回执缓存与离线见证集核验测试。"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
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
        log_id=f"frame-pilot-witness-set-{name}",
        error_message=f"witness set test error {name}",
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


def _witness_app(
    tmp_path: Path,
    receipt_keys: dict[str, Any],
    witness_keys: dict[str, Any],
    *,
    state_path: Path,
    witness_id: str,
    bearer_token: str = "",
) -> witness.CheckpointWitnessApp:
    return witness.CheckpointWitnessApp(
        witness_id=witness_id,
        witness_key=witness_keys["private_key"],
        witness_key_id=witness_keys["key_id"],
        receiver_public_key=receipt_keys["public_key"],
        receiver_key_id=receipt_keys["key_id"],
        state_path=state_path,
        bearer_token=bearer_token,
    )


def _start_witness(
    tmp_path: Path,
    receipt_keys: dict[str, Any],
    witness_keys: dict[str, Any],
    *,
    key_name: str,
    witness_id: str,
    state_name: str | None = None,
    bearer_token: str = "",
) -> dict[str, Any]:
    state_path = tmp_path / (state_name or f"{key_name}_state.json")
    app = _witness_app(
        tmp_path,
        receipt_keys,
        witness_keys,
        state_path=state_path,
        witness_id=witness_id,
        bearer_token=bearer_token,
    )
    server, thread, base = _start_server(app, witness.make_http_server)
    return {
        "app": app,
        "server": server,
        "thread": thread,
        "base": base,
        "state_path": state_path,
    }


def _receiver_app(
    tmp_path: Path,
    sender: dict[str, Any],
    receipt_keys: dict[str, Any],
    *,
    ledger: Path,
    checkpoint: Path,
    witness_set: dict[str, Any] | None = None,
    witness_receipt_dir: Path | None = None,
    witness_url: str = "",
    witness_public_key: Any | None = None,
    witness_key_id: str = "",
    witness_id: str = "",
    witness_token: str = "",
    witness_bootstrap: bool = False,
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
        witness_url=witness_url,
        witness_public_key=witness_public_key,
        witness_key_id=witness_key_id,
        witness_id=witness_id,
        witness_token=witness_token,
        witness_bootstrap=witness_bootstrap,
        witness_set=witness_set,
        witness_receipt_dir=witness_receipt_dir,
    )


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


def _write_config(
    path: Path,
    *,
    quorum: Any,
    witnesses: list[dict[str, Any]],
    version: Any = 1,
    set_type: Any = receiver.CHECKPOINT_WITNESS_SET_TYPE,
) -> Path:
    doc = {
        "witness_set_version": version,
        "witness_set_type": set_type,
        "quorum": quorum,
        "witnesses": witnesses,
    }
    path.write_text(
        json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8"
    )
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


def _write_service_keys(
    tmp_path: Path,
) -> dict[str, dict[str, Any]]:
    return {
        name: _key_bundle(tmp_path, f"witness_{name}") for name in ("a", "b", "c")
    }


def test_witness_set_config_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    entries = [
        {
            "witness_id": f"witness-{name}",
            "url": f"http://127.0.0.1:{19000 + index}",
            "public_key_file": f"witness_{name}_public.pem",
        }
        for index, name in enumerate(("a", "b", "c"), start=1)
    ]
    base = _write_config(tmp_path / "valid.json", quorum=2, witnesses=entries)
    loaded = receiver.load_checkpoint_witness_set_config(base)
    assert loaded["quorum"] == 2 and loaded["witness_total"] == 3
    assert [spec["witness_id"] for spec in loaded["witnesses"]] == [
        "witness-a",
        "witness-b",
        "witness-c",
    ]
    assert loaded["witnesses"][0]["public_key_file"] == str(
        tmp_path / "witness_a_public.pem"
    )

    # token_env 在 require_tokens=False 时可为空；require_tokens=True 时必须已设置
    token_entries = [dict(entries[0]), dict(entries[1]), dict(entries[2])]
    token_entries[0]["token_env"] = "FRAMEPILOT_TEST_WITNESS_A_TOKEN"
    monkeypatch.delenv("FRAMEPILOT_TEST_WITNESS_A_TOKEN", raising=False)
    token_config = _write_config(
        tmp_path / "token.json", quorum=2, witnesses=token_entries
    )
    assert receiver.load_checkpoint_witness_set_config(token_config)[
        "witnesses"
    ][0]["token"] == ""
    with pytest.raises(ValueError, match="token_env .* is not set"):
        receiver.load_checkpoint_witness_set_config(
            token_config, require_tokens=True
        )
    monkeypatch.setenv("FRAMEPILOT_TEST_WITNESS_A_TOKEN", "token-a")
    assert receiver.load_checkpoint_witness_set_config(
        token_config, require_tokens=True
    )["witnesses"][0]["token"] == "token-a"

    one = _write_config(tmp_path / "one.json", quorum=1, witnesses=entries[:1])
    with pytest.raises(ValueError, match="at least 2 witnesses"):
        receiver.load_checkpoint_witness_set_config(one)

    weak = _write_config(tmp_path / "weak.json", quorum=1, witnesses=entries)
    with pytest.raises(ValueError, match="strict majority"):
        receiver.load_checkpoint_witness_set_config(weak)

    too_many = _write_config(tmp_path / "too_many.json", quorum=4, witnesses=entries)
    with pytest.raises(ValueError, match="between 1 and witness count"):
        receiver.load_checkpoint_witness_set_config(too_many)

    bool_quorum = _write_config(tmp_path / "bool.json", quorum=True, witnesses=entries[:2])
    with pytest.raises(ValueError, match="integer between 1 and witness count"):
        receiver.load_checkpoint_witness_set_config(bool_quorum)

    duplicate_id = [dict(entries[0]), dict(entries[1]), dict(entries[2])]
    duplicate_id[1]["witness_id"] = "witness-a"
    with pytest.raises(ValueError, match="duplicate witness_id"):
        receiver.load_checkpoint_witness_set_config(
            _write_config(tmp_path / "dup_id.json", quorum=2, witnesses=duplicate_id)
        )

    duplicate_key = [dict(entries[0]), dict(entries[1]), dict(entries[2])]
    duplicate_key[1]["public_key_file"] = "witness_a_public.pem"
    with pytest.raises(ValueError, match="duplicate witness key id"):
        receiver.load_checkpoint_witness_set_config(
            _write_config(tmp_path / "dup_key.json", quorum=2, witnesses=duplicate_key)
        )

    duplicate_url = [dict(entries[0]), dict(entries[1]), dict(entries[2])]
    duplicate_url[1]["url"] = duplicate_url[0]["url"] + "/"
    with pytest.raises(ValueError, match="duplicate witness url"):
        receiver.load_checkpoint_witness_set_config(
            _write_config(tmp_path / "dup_url.json", quorum=2, witnesses=duplicate_url)
        )

    extra = [dict(entries[0]), dict(entries[1]), dict(entries[2])]
    extra[0]["unexpected"] = 1
    with pytest.raises(ValueError, match="unexpected fields"):
        receiver.load_checkpoint_witness_set_config(
            _write_config(tmp_path / "extra.json", quorum=2, witnesses=extra)
        )

    bad_version = _write_config(
        tmp_path / "bad_version.json", quorum=2, witnesses=entries, version=2
    )
    with pytest.raises(ValueError, match="unsupported witness_set_version"):
        receiver.load_checkpoint_witness_set_config(bad_version)

    bad_type = _write_config(
        tmp_path / "bad_type.json", quorum=2, witnesses=entries, set_type="other"
    )
    with pytest.raises(ValueError, match="unsupported witness_set_type"):
        receiver.load_checkpoint_witness_set_config(bad_type)

    missing_key = [dict(entries[0]), dict(entries[1]), dict(entries[2])]
    missing_key[0]["public_key_file"] = "missing_public.pem"
    with pytest.raises(ValueError, match="public key invalid"):
        receiver.load_checkpoint_witness_set_config(
            _write_config(tmp_path / "missing_key.json", quorum=2, witnesses=missing_key)
        )

    # 直接构造：禁止与旧单见证参数混用；无 witness_set 时禁止 witness_receipt_dir
    ledger = tmp_path / "mix_ledger.jsonl"
    checkpoint_path = Path(str(ledger) + ".checkpoint.json")
    with pytest.raises(ValueError, match="cannot be combined with legacy single-witness"):
        _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint_path,
            witness_set=loaded,
            witness_url="http://127.0.0.1:19000",
            witness_public_key=witness_keys["a"]["public_key"],
            witness_key_id=witness_keys["a"]["key_id"],
            witness_id="witness-a",
        )
    with pytest.raises(ValueError, match="witness_receipt_dir requires witness_set"):
        _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint_path,
            witness_receipt_dir=tmp_path / "receipts",
        )
    bad_set = dict(loaded)
    bad_set["quorum"] = 1
    with pytest.raises(ValueError, match="witness_set quorum must be a strict majority"):
        _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint_path,
            witness_set=bad_set,
        )

    # CLI 互斥校验（进程内 main 只做参数校验即返回 2）
    rc = receiver.main(
        [
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--ledger",
            str(ledger),
            "--public-key",
            str(sender["public_path"]),
            "--witness-set-config",
            str(base),
            "--witness-url",
            "http://127.0.0.1:19000",
            "--witness-public-key",
            str(witness_keys["a"]["public_path"]),
            "--witness-id",
            "witness-a",
        ]
    )
    assert rc == 2
    rc2 = receiver.main(
        [
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--ledger",
            str(ledger),
            "--public-key",
            str(sender["public_path"]),
            "--witness-receipt-dir",
            str(tmp_path / "receipts"),
        ]
    )
    assert rc2 == 2


def test_witness_set_quorum_lifecycle_cache_and_offline_verifier(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    monkeypatch.setenv("FRAMEPILOT_TEST_WITNESS_A_TOKEN", "token-a")
    monkeypatch.setenv("FRAMEPILOT_TEST_WITNESS_C_TOKEN", "token-c")
    started: list[tuple[Any, threading.Thread]] = []
    try:
        services: dict[str, dict[str, Any]] = {}
        for name, bearer in (("a", "token-a"), ("b", ""), ("c", "token-c")):
            service = _start_witness(
                tmp_path,
                receipt_keys,
                witness_keys[name],
                key_name=name,
                witness_id=f"witness-{name}",
                bearer_token=bearer,
            )
            started.append((service["server"], service["thread"]))
            services[name] = service
        entries = _config_entries(services)
        entries[0]["token_env"] = "FRAMEPILOT_TEST_WITNESS_A_TOKEN"
        entries[2]["token_env"] = "FRAMEPILOT_TEST_WITNESS_C_TOKEN"
        config_path = _write_config(
            tmp_path / "witness_set.json", quorum=2, witnesses=entries
        )
        witness_set = receiver.load_checkpoint_witness_set_config(
            config_path, require_tokens=True
        )
        assert witness_set["quorum"] == 2
        assert [spec["token"] for spec in witness_set["witnesses"]] == [
            "token-a",
            "",
            "token-c",
        ]
        ledger = tmp_path / "receiver_ledger.jsonl"
        checkpoint_path = Path(str(ledger) + ".checkpoint.json")
        receipt_dir = tmp_path / "witness_receipts"
        receipt_dir.mkdir()
        (receipt_dir / "witness-receipt-99-stale.json").write_text(
            "{}", encoding="utf-8"
        )
        app = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint_path,
            witness_set=witness_set,
            witness_receipt_dir=receipt_dir,
        )
        status, health = app.health()
        assert status == 200
        assert health["service_version"] == "0.11.0"
        assert health["witness_mode"] == "quorum"
        assert health["witness_configured"] is True
        assert health["witness_valid"] is True
        assert health["witness_quorum"] == 2
        assert health["witness_total"] == 3
        assert health["witness_synced"] == 3
        assert health["witness_errors"] == []
        assert [item["witness_id"] for item in health["witness_receipts"]] == [
            "witness-a",
            "witness-b",
            "witness-c",
        ]
        assert all(
            item["state"] == "synced" for item in health["witness_receipts"]
        )
        receipt_files = sorted(path.name for path in receipt_dir.glob("*.json"))
        assert receipt_files == [
            "witness-receipt-01-witness-a.json",
            "witness-receipt-02-witness-b.json",
            "witness-receipt-03-witness-c.json",
        ]
        for service in services.values():
            assert service["app"].health()[1]["witness_seq"] == 1

        env1 = _envelope(tmp_path, sender, "one")
        status, first = app.process_request(
            "POST",
            "/v1/alert",
            _headers(env1),
            json.dumps(env1).encode("utf-8"),
        )
        assert status == 201
        assert first["witness_mode"] == "quorum"
        assert first["witness_quorum"] == 2 and first["witness_total"] == 3
        assert first["witness_synced"] == 3
        assert len(first["witness_receipts"]) == 3
        assert first["witness_valid"] is True
        assert all(
            item["checkpoint_sha256"] == first["checkpoint_sha256"]
            for item in first["witness_receipts"]
        )
        for service in services.values():
            assert service["app"].health()[1]["witness_seq"] == 2

        # 离线见证集核验 CLI：3/3 有效且与接收检查点一致 -> 0
        out_path = tmp_path / "verify_out.json"
        rc = set_verifier.main(
            [
                "--config",
                str(config_path),
                "--receipts-dir",
                str(receipt_dir),
                "--receiver-public-key",
                str(receipt_keys["public_path"]),
                "--checkpoint",
                str(checkpoint_path),
                "--out",
                str(out_path),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        report = json.loads(out_path.read_text(encoding="utf-8"))
        assert report["valid"] is True
        assert report["quorum"] == 2 and report["quorum_met"] is True
        assert report["witness_total"] == 3 and report["valid_witnesses"] == 3
        assert report["snapshot_consistent"] is True
        assert report["checkpoint_valid"] is True
        assert report["checkpoint_matches_receipts"] is True
        assert len(report["receipts"]) == 3
        assert all(item["valid"] for item in report["receipts"])
        capsys.readouterr()

        # 仅保留 2/3 回执：达到法定人数 -> 0
        quorum_dir = tmp_path / "receipts_quorum"
        shutil.copytree(receipt_dir, quorum_dir)
        (quorum_dir / "witness-receipt-02-witness-b.json").unlink()
        rc = set_verifier.main(
            ["--config", str(config_path), "--receipts-dir", str(quorum_dir)]
        )
        assert rc == 0
        quorum_report = json.loads(capsys.readouterr().out)
        assert quorum_report["valid"] is True
        assert quorum_report["valid_witnesses"] == 2
        assert quorum_report["quorum_met"] is True
        assert quorum_report["missing_witnesses"] == ["witness-b"]

        # 仅保留 1/3 回执：不足法定人数 -> 1
        low_dir = tmp_path / "receipts_low"
        shutil.copytree(receipt_dir, low_dir)
        (low_dir / "witness-receipt-02-witness-b.json").unlink()
        (low_dir / "witness-receipt-03-witness-c.json").unlink()
        rc = set_verifier.main(
            ["--config", str(config_path), "--receipts-dir", str(low_dir)]
        )
        assert rc == 1
        low_report = json.loads(capsys.readouterr().out)
        assert low_report["valid"] is False
        assert low_report["quorum_met"] is False
        assert low_report["valid_witnesses"] == 1

        # 篡改一份回执：签名/摘要失败同时存在 -> 1
        tampered_dir = tmp_path / "receipts_tampered"
        shutil.copytree(receipt_dir, tampered_dir)
        target = tampered_dir / "witness-receipt-02-witness-b.json"
        doc = json.loads(target.read_text(encoding="utf-8"))
        doc["witness_seq"] += 1
        target.write_text(json.dumps(doc), encoding="utf-8")
        rc = set_verifier.main(
            ["--config", str(config_path), "--receipts-dir", str(tampered_dir)]
        )
        assert rc == 1
        tampered_report = json.loads(capsys.readouterr().out)
        assert tampered_report["valid"] is False
        assert tampered_report["quorum_met"] is True
        assert tampered_report["valid_witnesses"] == 2
        assert any(not item["valid"] for item in tampered_report["receipts"])

        # 合法签名但绑定不同检查点快照 -> 快照不一致 1
        conflict_dir = tmp_path / "receipts_conflict"
        shutil.copytree(receipt_dir, conflict_dir)
        fork_checkpoint = _checkpoint(
            receipt_keys,
            records=9,
            accepted=9,
            duplicates=0,
            head_hash="f" * 64,
        )
        fork_receipt = receiver.build_checkpoint_witness_receipt(
            fork_checkpoint,
            witness_key=witness_keys["c"]["private_key"],
            witness_key_id=witness_keys["c"]["key_id"],
            witness_id="witness-c",
            witness_seq=77,
            witnessed_at=anchor.utc_now(),
        )
        (conflict_dir / "witness-receipt-03-witness-c.json").write_text(
            json.dumps(fork_receipt), encoding="utf-8"
        )
        rc = set_verifier.main(
            ["--config", str(config_path), "--receipts-dir", str(conflict_dir)]
        )
        assert rc == 1
        conflict_report = json.loads(capsys.readouterr().out)
        assert conflict_report["valid"] is False
        assert conflict_report["quorum_met"] is True
        assert conflict_report["snapshot_consistent"] is False

        # 未配置见证的合法回执 -> 1
        unknown_dir = tmp_path / "receipts_unknown"
        shutil.copytree(receipt_dir, unknown_dir)
        rogue = receiver.build_checkpoint_witness_receipt(
            json.loads(checkpoint_path.read_text(encoding="utf-8")),
            witness_key=witness_keys["a"]["private_key"],
            witness_key_id=witness_keys["a"]["key_id"],
            witness_id="witness-rogue",
            witness_seq=1,
            witnessed_at=anchor.utc_now(),
        )
        (unknown_dir / "witness-receipt-09-witness-rogue.json").write_text(
            json.dumps(rogue), encoding="utf-8"
        )
        rc = set_verifier.main(
            ["--config", str(config_path), "--receipts-dir", str(unknown_dir)]
        )
        assert rc == 1
        unknown_report = json.loads(capsys.readouterr().out)
        assert unknown_report["valid"] is False
        assert any("not present in witness set config" in err for err in unknown_report["errors"])

        # 重复 witness_id 回执 -> 1
        dup_dir = tmp_path / "receipts_dup"
        shutil.copytree(receipt_dir, dup_dir)
        shutil.copy2(
            receipt_dir / "witness-receipt-01-witness-a.json",
            dup_dir / "witness-receipt-04-witness-a.json",
        )
        rc = set_verifier.main(
            ["--config", str(config_path), "--receipts-dir", str(dup_dir)]
        )
        assert rc == 1
        dup_report = json.loads(capsys.readouterr().out)
        assert dup_report["valid"] is False
        assert any("duplicate receipt" in err for err in dup_report["errors"])

        # 接收检查点与回执快照不同但自身合法 -> 1
        other_checkpoint = _checkpoint(
            receipt_keys,
            records=0,
            accepted=0,
            duplicates=0,
            head_hash="0" * 64,
        )
        other_checkpoint_path = tmp_path / "other_checkpoint.json"
        other_checkpoint_path.write_text(json.dumps(other_checkpoint), encoding="utf-8")
        rc = set_verifier.main(
            [
                "--config",
                str(config_path),
                "--receipts-dir",
                str(receipt_dir),
                "--receiver-public-key",
                str(receipt_keys["public_path"]),
                "--checkpoint",
                str(other_checkpoint_path),
            ]
        )
        assert rc == 1
        mismatch_report = json.loads(capsys.readouterr().out)
        assert mismatch_report["valid"] is False
        assert mismatch_report["checkpoint_valid"] is True
        assert mismatch_report["checkpoint_matches_receipts"] is False

        # 结构错误 -> 2：坏 JSON 回执、弱法定人数配置、检查点缺接收公钥
        bad_json_dir = tmp_path / "receipts_bad_json"
        shutil.copytree(receipt_dir, bad_json_dir)
        (bad_json_dir / "broken.json").write_text("{bad", encoding="utf-8")
        assert (
            set_verifier.main(
                ["--config", str(config_path), "--receipts-dir", str(bad_json_dir)]
            )
            == 2
        )
        capsys.readouterr()
        weak_config = _write_config(
            tmp_path / "weak_config.json", quorum=1, witnesses=entries
        )
        assert (
            set_verifier.main(
                ["--config", str(weak_config), "--receipts-dir", str(receipt_dir)]
            )
            == 2
        )
        capsys.readouterr()
        assert (
            set_verifier.main(
                [
                    "--config",
                    str(config_path),
                    "--receipts-dir",
                    str(receipt_dir),
                    "--checkpoint",
                    str(checkpoint_path),
                ]
            )
            == 2
        )
        capsys.readouterr()
        assert (
            set_verifier.main(
                ["--config", str(config_path), "--receipts-dir", str(tmp_path / "nope")]
            )
            == 2
        )
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_witness_set_single_unreachable_quorum_and_lagging_witness_catchup(
    tmp_path: Path,
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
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
        ledger = tmp_path / "receiver_ledger.jsonl"
        checkpoint_path = Path(str(ledger) + ".checkpoint.json")
        receipt_dir = tmp_path / "witness_receipts"
        app1 = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint_path,
            witness_set=witness_set,
            witness_receipt_dir=receipt_dir,
        )
        env1 = _envelope(tmp_path, sender, "one")
        assert app1.process_request(
            "POST",
            "/v1/alert",
            _headers(env1),
            json.dumps(env1).encode("utf-8"),
        )[0] == 201
        assert len(list(receipt_dir.glob("witness-receipt-*.json"))) == 3

        # 停掉见证 C：2/3 达到法定人数，仍可启动并健康
        _stop_server(services["c"]["server"], services["c"]["thread"])
        app2 = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint_path,
            witness_set=witness_set,
            witness_receipt_dir=receipt_dir,
        )
        status, health = app2.health()
        assert status == 200 and health["witness_valid"] is True
        assert health["witness_synced"] == 2
        assert health["witness_total"] == 3
        assert health["witness_quorum"] == 2
        assert health["witness_errors"]
        assert "witness-c" in health["witness_errors"][0]["witness_id"]
        assert sorted(item["witness_id"] for item in health["witness_receipts"]) == [
            "witness-a",
            "witness-b",
        ]
        assert sorted(path.name for path in receipt_dir.glob("*.json")) == [
            "witness-receipt-01-witness-a.json",
            "witness-receipt-02-witness-b.json",
        ]

        # 再停掉见证 B：仅 1/3 可达 -> 失败关闭
        _stop_server(services["b"]["server"], services["b"]["thread"])
        with pytest.raises(
            ValueError,
            match=r"checkpoint witness quorum not met: 1/3 witnesses synchronized \(quorum 2\)",
        ):
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledger,
                checkpoint=checkpoint_path,
                witness_set=witness_set,
            )

        # 从持久化状态重启见证 B（新端口），配置改为指向新地址；恢复 2/3
        b_state = json.loads(services["b"]["state_path"].read_text(encoding="utf-8"))
        assert b_state["witness_seq"] == 2
        b2 = _start_witness(
            tmp_path,
            receipt_keys,
            witness_keys["b"],
            key_name="b",
            witness_id="witness-b",
        )
        started.append((b2["server"], b2["thread"]))
        entries2 = _config_entries(services)
        entries2[1]["url"] = b2["base"]
        config2 = _write_config(
            tmp_path / "witness_set_recovery.json", quorum=2, witnesses=entries2
        )
        witness_set2 = receiver.load_checkpoint_witness_set_config(config2)
        app3 = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint_path,
            witness_set=witness_set2,
            witness_receipt_dir=receipt_dir,
        )
        assert app3.health()[1]["witness_synced"] == 2

        # 见证 C 仍离线时继续写入：A/B 2/3 同步并刷新缓存，C 的旧回执被清理
        env2 = _envelope(tmp_path, sender, "two")
        status, second = app3.process_request(
            "POST",
            "/v1/alert",
            _headers(env2),
            json.dumps(env2).encode("utf-8"),
        )
        assert status == 201
        assert second["witness_synced"] == 2
        assert second["witness_total"] == 3
        assert sorted(path.name for path in receipt_dir.glob("*.json")) == [
            "witness-receipt-01-witness-a.json",
            "witness-receipt-02-witness-b.json",
        ]
        assert b2["app"].health()[1]["checkpoint_records"] == 2
        assert b2["app"].health()[1]["witness_seq"] == 3

        # 从持久化状态重启落后的见证 C（旧锚点 records=1/seq=2）；接收端启动时前向补锚
        c2 = _start_witness(
            tmp_path,
            receipt_keys,
            witness_keys["c"],
            key_name="c",
            witness_id="witness-c",
        )
        started.append((c2["server"], c2["thread"]))
        c_health_before = c2["app"].health()[1]
        assert c_health_before["checkpoint_records"] == 1
        assert c_health_before["witness_seq"] == 2
        entries3 = _config_entries(services)
        entries3[1]["url"] = b2["base"]
        entries3[2]["url"] = c2["base"]
        config3 = _write_config(
            tmp_path / "witness_set_catchup.json", quorum=2, witnesses=entries3
        )
        witness_set3 = receiver.load_checkpoint_witness_set_config(config3)
        app4 = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint_path,
            witness_set=witness_set3,
            witness_receipt_dir=receipt_dir,
        )
        status, health4 = app4.health()
        assert status == 200
        assert health4["witness_synced"] == 3
        assert health4["witness_errors"] == []
        assert health4["witness_checkpoint_records"] == 2
        assert sorted(item["witness_id"] for item in health4["witness_receipts"]) == [
            "witness-a",
            "witness-b",
            "witness-c",
        ]
        c_health_after = c2["app"].health()[1]
        assert c_health_after["checkpoint_records"] == 2
        assert c_health_after["witness_seq"] == 3
        assert len(list(receipt_dir.glob("*.json"))) == 3
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_witness_set_any_single_rollback_or_fork_vetoes_even_when_quorum_met(
    tmp_path: Path,
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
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
        ledger = tmp_path / "receiver_ledger.jsonl"
        checkpoint_path = Path(str(ledger) + ".checkpoint.json")
        app1 = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint_path,
            witness_set=witness_set,
        )
        env1 = _envelope(tmp_path, sender, "one")
        assert app1.process_request(
            "POST",
            "/v1/alert",
            _headers(env1),
            json.dumps(env1).encode("utf-8"),
        )[0] == 201
        # 保存 records=1 的合法账本、检查点与见证状态
        saved_dir = tmp_path / "records1"
        saved_dir.mkdir()
        saved_ledger = saved_dir / "ledger.jsonl"
        saved_checkpoint = saved_dir / "ledger.jsonl.checkpoint.json"
        shutil.copy2(ledger, saved_ledger)
        shutil.copy2(checkpoint_path, saved_checkpoint)
        saved_states = {
            name: services[name]["state_path"].read_bytes()
            for name in ("b", "c")
        }
        env2 = _envelope(tmp_path, sender, "two")
        assert app1.process_request(
            "POST",
            "/v1/alert",
            _headers(env2),
            json.dumps(env2).encode("utf-8"),
        )[0] == 201
        assert services["a"]["app"].health()[1]["checkpoint_records"] == 2

        # 回滚见证 B/C 的状态到 records=1，保持见证 A 为 records=2；本地账本回滚到 records=1
        for name in ("b", "c"):
            _stop_server(services[name]["server"], services[name]["thread"])
            services[name]["state_path"].write_bytes(saved_states[name])
        b_rb = _start_witness(
            tmp_path,
            receipt_keys,
            witness_keys["b"],
            key_name="b",
            witness_id="witness-b",
        )
        c_rb = _start_witness(
            tmp_path,
            receipt_keys,
            witness_keys["c"],
            key_name="c",
            witness_id="witness-c",
        )
        started.extend(
            [(b_rb["server"], b_rb["thread"]), (c_rb["server"], c_rb["thread"])]
        )
        assert b_rb["app"].health()[1]["checkpoint_records"] == 1
        entries_rb = _config_entries(services)
        entries_rb[1]["url"] = b_rb["base"]
        entries_rb[2]["url"] = c_rb["base"]
        config_rb = _write_config(
            tmp_path / "witness_set_rollback.json", quorum=2, witnesses=entries_rb
        )
        with pytest.raises(ValueError) as excinfo:
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=saved_ledger,
                checkpoint=saved_checkpoint,
                witness_set=receiver.load_checkpoint_witness_set_config(config_rb),
            )
        assert "witness set consistency failure" in str(excinfo.value)
        assert (
            "witness witness-a reports receiver ledger rolled back behind checkpoint witness"
            in str(excinfo.value)
        )

        # 分叉场景：本地 records=1 链头 X；见证 A/B 锚定 X；见证 C 锚定 records=1 链头 Y
        fork_dir = tmp_path / "fork_local"
        fork_dir.mkdir()
        fork_ledger = fork_dir / "ledger.jsonl"
        fork_checkpoint = fork_dir / "ledger.jsonl.checkpoint.json"
        unwitnessed = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=fork_ledger,
            checkpoint=fork_checkpoint,
        )
        env_fork = _envelope(tmp_path, sender, "fork")
        assert unwitnessed.process_request(
            "POST",
            "/v1/alert",
            _headers(env_fork),
            json.dumps(env_fork).encode("utf-8"),
        )[0] == 201
        fork_checkpoint_doc = json.loads(
            fork_checkpoint.read_text(encoding="utf-8")
        )

        fresh: dict[str, dict[str, Any]] = {}
        for name in ("a", "b", "c"):
            service = _start_witness(
                tmp_path,
                receipt_keys,
                witness_keys[name],
                key_name=name,
                witness_id=f"witness-{name}",
                state_name=f"fork_witness_{name}_state.json",
            )
            started.append((service["server"], service["thread"]))
            fresh[name] = service
        for name in ("a", "b"):
            status, _receipt = fresh[name]["app"].anchor_checkpoint(
                fork_checkpoint_doc
            )
            assert status == 201
        divergent = _checkpoint(
            receipt_keys,
            records=1,
            accepted=1,
            duplicates=0,
            head_hash="e" * 64,
        )
        status, _receipt = fresh["c"]["app"].anchor_checkpoint(divergent)
        assert status == 201
        config_fork = _write_config(
            tmp_path / "witness_set_fork.json",
            quorum=2,
            witnesses=_config_entries(fresh),
        )
        with pytest.raises(ValueError) as excinfo:
            _receiver_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=fork_ledger,
                checkpoint=fork_checkpoint,
                witness_set=receiver.load_checkpoint_witness_set_config(config_fork),
            )
        assert "witness set consistency failure" in str(excinfo.value)
        assert (
            "witness witness-c reports receiver ledger forked at witness-anchored records 1"
            in str(excinfo.value)
        )
    finally:
        for server, thread in started:
            _stop_server(server, thread)