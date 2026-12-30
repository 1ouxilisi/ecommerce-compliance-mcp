"""v0.5.53 信任集信封签名密钥多公钥信任根（轮换/吊销/摘要绑定）测试。"""

from __future__ import annotations

import copy
import json
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))
TESTS = Path(__file__).resolve().parent
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))

import monitor_alert_receiver as receiver  # noqa: E402
import verify_monitor_alert_checkpoint_witness_set as set_verifier  # noqa: E402
from test_monitor_alert_checkpoint_witness_set_policy import (  # noqa: E402
    _config_entries,
    _envelope,
    _headers,
    _key_bundle,
    _receiver_app,
    _start_witness,
    _stop_server,
    _write_config,
    _write_service_keys,
)
from test_monitor_alert_checkpoint_witness_set_policy_trust_bundle import (  # noqa: E402
    _trust_doc,
)


def _bundle_trust_doc(
    tmp_path: Path,
    name: str,
    active: dict[str, Any],
    *,
    previous: dict[str, Any] | None = None,
    revoked: dict[str, Any] | None = None,
    extra: dict[str, Any] | None = None,
) -> Path:
    keys: list[dict[str, Any]] = [
        {
            "key_id": active["key_id"],
            "public_key_file": active["public_path"].name,
            "status": "active",
        }
    ]
    if previous is not None:
        keys.append(
            {
                "key_id": previous["key_id"],
                "public_key_file": previous["public_path"].name,
                "status": "previous_public_only",
            }
        )
    if revoked is not None:
        keys.append(
            {
                "key_id": revoked["key_id"],
                "public_key_file": revoked["public_path"].name,
                "status": "revoked",
                "revoked_at": "2026-12-27T08:00:00Z",
                "revocation_reason": "superseded",
            }
        )
    if extra is not None:
        keys.append(
            {
                "key_id": extra["key_id"],
                "public_key_file": extra["public_path"].name,
                "status": "previous_public_only",
            }
        )
    doc = {
        "trust_config_version": 1,
        "trust_config_type": receiver.WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_TYPE,
        "active_key_id": active["key_id"],
        "keys": keys,
    }
    path = tmp_path / name
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _signed_bundle(
    tmp_path: Path,
    policy_trust_path: Path,
    bundle_id: str,
    sequence: int,
    signer: dict[str, Any],
) -> dict[str, Any]:
    return receiver.build_witness_set_policy_trust_bundle(
        policy_trust_path,
        bundle_id,
        sequence,
        signer["private_key"],
        signer["key_id"],
        issued_at="2026-12-27T08:10:00Z",
    )


def test_bundle_signer_trust_config_validation_rotation_and_revocation(
    tmp_path: Path,
) -> None:
    policy_active = _key_bundle(tmp_path, "policy_active")
    policy_previous = _key_bundle(tmp_path, "policy_previous")
    policy_trust_path = _trust_doc(tmp_path, policy_active, policy_previous)

    old_active = _key_bundle(tmp_path, "bundle_old_active")
    previous = _key_bundle(tmp_path, "bundle_previous")
    revoked = _key_bundle(tmp_path, "bundle_revoked")
    unknown = _key_bundle(tmp_path, "bundle_unknown")
    new_active = _key_bundle(tmp_path, "bundle_new_active")

    policy_trust = receiver.load_witness_set_policy_trust_config(policy_trust_path)
    expected_policy_trust_sha = policy_trust["config_sha256"]
    trust_path = _bundle_trust_doc(
        tmp_path,
        "bundle_trust.json",
        old_active,
        previous=previous,
        revoked=revoked,
    )
    trust = receiver.load_witness_set_policy_trust_bundle_trust_config(trust_path)
    assert trust["active_key_id"] == old_active["key_id"]
    assert trust["trusted_key_count"] == 3
    assert trust["active_key_count"] == 1
    assert trust["previous_key_count"] == 1
    assert trust["revoked_key_count"] == 1
    assert trust["config_sha256"] == receiver.monitor._sha256_doc(
        json.loads(trust_path.read_text(encoding="utf-8"))
    )

    old_bundle = _signed_bundle(
        tmp_path, policy_trust_path, "bundle-by-old-active", 1, old_active
    )
    old_ok = receiver.verify_witness_set_policy_trust_bundle_against_trust(
        old_bundle,
        trust,
        expected_trust_config_sha256=expected_policy_trust_sha,
        expected_bundle_id="bundle-by-old-active",
        expected_bundle_sequence=1,
        require_active=True,
    )
    assert old_ok["valid"] is True
    assert old_ok["trust_mode"] == "trust_config"
    assert old_ok["signer_status"] == "active"
    assert old_ok["signer_trusted"] is True
    assert old_ok["signer_active"] is True
    assert old_ok["active_key_id"] == old_active["key_id"]
    assert old_ok["signer_trust_config_sha256"] == trust["config_sha256"]
    assert old_ok["trust_config_sha256"] == expected_policy_trust_sha
    assert old_ok["trust_config_sha256_matches"] is True

    previous_bundle = _signed_bundle(
        tmp_path, policy_trust_path, "bundle-by-previous", 2, previous
    )
    previous_ok = receiver.verify_witness_set_policy_trust_bundle_against_trust(
        previous_bundle,
        trust,
        expected_trust_config_sha256=expected_policy_trust_sha,
    )
    assert previous_ok["valid"] is True
    assert previous_ok["signer_status"] == "previous_public_only"
    assert previous_ok["signer_trusted"] is True
    assert previous_ok["signer_active"] is False
    previous_rejected = receiver.verify_witness_set_policy_trust_bundle_against_trust(
        previous_bundle,
        trust,
        expected_trust_config_sha256=expected_policy_trust_sha,
        require_active=True,
    )
    assert previous_rejected["valid"] is False
    assert any(
        "witness set policy trust bundle signer is not active: "
        f"{previous['key_id']} (status previous_public_only)" in item
        for item in previous_rejected["errors"]
    )

    revoked_bundle = _signed_bundle(
        tmp_path, policy_trust_path, "bundle-by-revoked", 3, revoked
    )
    revoked_rep = receiver.verify_witness_set_policy_trust_bundle_against_trust(
        revoked_bundle, trust
    )
    assert revoked_rep["valid"] is False
    assert revoked_rep["signer_status"] == "revoked"
    assert revoked_rep["signer_revoked"] is True
    assert revoked_rep["signer_trusted"] is False
    assert any(
        f"witness set policy trust bundle signer revoked: {revoked['key_id']} (superseded)"
        in item
        for item in revoked_rep["errors"]
    )

    unknown_bundle = _signed_bundle(
        tmp_path, policy_trust_path, "bundle-by-unknown", 4, unknown
    )
    unknown_rep = receiver.verify_witness_set_policy_trust_bundle_against_trust(
        unknown_bundle, trust
    )
    assert unknown_rep["valid"] is False
    assert unknown_rep["signer_status"] == "untrusted"
    assert unknown_rep["signer_trusted"] is False
    assert any(
        f"witness set policy trust bundle signer is not trusted: {unknown['key_id']}"
        in item
        for item in unknown_rep["errors"]
    )

    tampered = dict(old_bundle)
    tampered["bundle_id"] = "tampered-bundle"
    tampered_rep = receiver.verify_witness_set_policy_trust_bundle_against_trust(
        tampered, trust, require_active=True
    )
    assert tampered_rep["valid"] is False
    assert tampered_rep["signature_valid"] is False
    assert tampered_rep["signer_status"] == "active"
    assert any("signature invalid" in item for item in tampered_rep["errors"])

    # 轮换：新公钥成为 active，旧 active 降级为 previous_public_only。
    rotated_path = _bundle_trust_doc(
        tmp_path,
        "bundle_trust_rotated.json",
        new_active,
        previous=old_active,
        revoked=revoked,
    )
    rotated = receiver.load_witness_set_policy_trust_bundle_trust_config(rotated_path)
    old_after_rotation = receiver.verify_witness_set_policy_trust_bundle_against_trust(
        old_bundle,
        rotated,
        expected_trust_config_sha256=expected_policy_trust_sha,
    )
    assert old_after_rotation["valid"] is True
    assert old_after_rotation["signer_status"] == "previous_public_only"
    assert old_after_rotation["active_key_id"] == new_active["key_id"]
    assert old_after_rotation["signer_trust_config_sha256"] == rotated["config_sha256"]
    old_after_rotation_active = (
        receiver.verify_witness_set_policy_trust_bundle_against_trust(
            old_bundle,
            rotated,
            expected_trust_config_sha256=expected_policy_trust_sha,
            require_active=True,
        )
    )
    assert old_after_rotation_active["valid"] is False
    assert any("signer is not active" in item for item in old_after_rotation_active["errors"])
    new_bundle = _signed_bundle(
        tmp_path, policy_trust_path, "bundle-by-new-active", 5, new_active
    )
    new_ok = receiver.verify_witness_set_policy_trust_bundle_against_trust(
        new_bundle,
        rotated,
        expected_trust_config_sha256=expected_policy_trust_sha,
        expected_bundle_sequence=5,
        require_active=True,
    )
    assert new_ok["valid"] is True
    assert new_ok["signer_status"] == "active"
    assert new_ok["active_key_id"] == new_active["key_id"]

    # 信任根结构错误必须被拒绝。
    base_doc = json.loads(trust_path.read_text(encoding="utf-8"))
    malformed: list[tuple[str, Any, str]] = []
    bad = copy.deepcopy(base_doc)
    bad["trust_config_version"] = 2
    malformed.append(("version", bad, "unsupported witness set policy trust bundle trust_config_version"))
    bad = copy.deepcopy(base_doc)
    bad["trust_config_type"] = "wrong"
    malformed.append(("type", bad, "unsupported witness set policy trust bundle trust_config_type"))
    bad = copy.deepcopy(base_doc)
    bad["active_key_id"] = previous["key_id"]
    malformed.append(("active_mismatch", bad, "active_key_id does not match the active key entry"))
    bad = copy.deepcopy(base_doc)
    bad["keys"].append(dict(bad["keys"][0]))
    malformed.append(("duplicate", bad, "duplicate witness set policy trust bundle trust key_id"))
    bad = copy.deepcopy(base_doc)
    bad["keys"][2].pop("revoked_at")
    malformed.append(("revoked_at", bad, "requires revoked_at"))
    bad = copy.deepcopy(base_doc)
    bad["keys"][1]["revoked_at"] = "2026-12-27T08:00:00Z"
    malformed.append(("non_revoked", bad, "must not include revoked_at/revocation_reason"))
    bad = copy.deepcopy(base_doc)
    bad["keys"][0]["status"] = "active"
    bad["keys"].append(
        {
            "key_id": new_active["key_id"],
            "public_key_file": new_active["public_path"].name,
            "status": "active",
        }
    )
    malformed.append(("two_active", bad, "must contain exactly one active key"))
    bad = copy.deepcopy(base_doc)
    bad["extra"] = True
    malformed.append(("extra", bad, "unexpected fields: extra"))
    bad = copy.deepcopy(base_doc)
    bad["keys"][1]["status"] = "retired"
    malformed.append(("status", bad, "status must be one of"))
    for label, doc, message in malformed:
        with pytest.raises(ValueError, match=message):
            receiver.validate_witness_set_policy_trust_bundle_trust_config(doc)

    mismatch_path = _bundle_trust_doc(
        tmp_path, "bundle_trust_mismatch.json", new_active
    )
    mismatch_doc = json.loads(mismatch_path.read_text(encoding="utf-8"))
    mismatch_doc["keys"][0]["public_key_file"] = previous["public_path"].name
    mismatch_path.write_text(json.dumps(mismatch_doc, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(ValueError, match="public key id mismatch"):
        receiver.load_witness_set_policy_trust_bundle_trust_config(mismatch_path)
    with pytest.raises(ValueError, match="failed to read witness set policy trust bundle trust config"):
        receiver.load_witness_set_policy_trust_bundle_trust_config(
            tmp_path / "missing_bundle_trust.json"
        )


def test_receiver_bundle_signer_trust_root_health_rotation_and_fail_closed(
    tmp_path: Path,
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    active = _key_bundle(tmp_path, "policy_active")
    previous = _key_bundle(tmp_path, "policy_previous")
    old_bundle_key = _key_bundle(tmp_path, "bundle_old")
    new_bundle_key = _key_bundle(tmp_path, "bundle_new")
    revoked = _key_bundle(tmp_path, "bundle_revoked")
    unknown = _key_bundle(tmp_path, "bundle_unknown")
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
            "frame-pilot-v553-policy",
            1,
            active["private_key"],
            active["key_id"],
            issued_at="2026-12-27T08:20:00Z",
        )
        policy_trust_path = _trust_doc(tmp_path, active, previous)
        policy_trust = receiver.load_witness_set_policy_trust_config(policy_trust_path)
        trust_old_path = _bundle_trust_doc(
            tmp_path, "bundle_trust_old.json", old_bundle_key
        )
        trust_old = receiver.load_witness_set_policy_trust_bundle_trust_config(
            trust_old_path
        )
        ledger = tmp_path / "ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        common = dict(
            tmp_path=tmp_path,
            sender=sender,
            receipt_keys=receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            policy=policy,
            policy_trust=policy_trust,
            policy_state=tmp_path / "policy_state.json",
            trust_bundle_state=tmp_path / "bundle_state.json",
            trust_bundle_trust=trust_old,
        )
        bundle1 = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-trust-seq1", 1, old_bundle_key
        )
        app = _receiver_app(trust_bundle=bundle1, **common)
        status, health = app.health()
        assert status == 200
        assert health["service_version"] == "0.22.0"
        assert health["witness_set_policy_trust_bundle_configured"] is True
        assert health["witness_set_policy_trust_bundle_valid"] is True
        assert health["witness_set_policy_trust_bundle_trust_mode"] == "trust_config"
        assert (
            health["witness_set_policy_trust_bundle_signer_trust_config_sha256"]
            == trust_old["config_sha256"]
        )
        assert (
            health["witness_set_policy_trust_bundle_active_key_id"]
            == old_bundle_key["key_id"]
        )
        assert health["witness_set_policy_trust_bundle_signer_status"] == "active"
        summary = health["witness_set_policy_trust_bundle"]
        assert summary["trust_mode"] == "trust_config"
        assert summary["signer_trust_config_sha256"] == trust_old["config_sha256"]
        assert summary["active_key_id"] == old_bundle_key["key_id"]
        assert summary["trusted_key_count"] == 1
        assert summary["previous_key_count"] == 0
        assert summary["revoked_key_count"] == 0
        assert summary["signer_status"] == "active"
        assert summary["state_sequence"] == 1

        # 信任根轮换：旧 active 降为 previous，新 active 签发 seq2 成功。
        trust_rotated_path = _bundle_trust_doc(
            tmp_path,
            "bundle_trust_rotated.json",
            new_bundle_key,
            previous=old_bundle_key,
            revoked=revoked,
        )
        trust_rotated = receiver.load_witness_set_policy_trust_bundle_trust_config(
            trust_rotated_path
        )
        rotated_common = {**common, "trust_bundle_trust": trust_rotated}
        bundle2 = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-trust-seq2", 2, new_bundle_key
        )
        app2 = _receiver_app(trust_bundle=bundle2, **rotated_common)
        summary2 = app2.health()[1]["witness_set_policy_trust_bundle"]
        assert summary2["bundle_sequence"] == 2
        assert summary2["trust_mode"] == "trust_config"
        assert summary2["active_key_id"] == new_bundle_key["key_id"]
        assert summary2["signer_key_id"] == new_bundle_key["key_id"]
        assert summary2["signer_status"] == "active"
        assert summary2["trusted_key_count"] == 3
        assert summary2["previous_key_count"] == 1
        assert summary2["revoked_key_count"] == 1
        assert (
            summary2["signer_trust_config_sha256"]
            == trust_rotated["config_sha256"]
        )
        assert summary2["signer_trust_config_sha256"] != trust_old["config_sha256"]
        assert summary2["state_sequence"] == 2

        state_bytes = Path(common["trust_bundle_state"]).read_bytes()
        # 旧 active 在轮换后仅 previous_public_only，接收端要求 active -> 启动失败关闭。
        old_after_rotation = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-trust-seq3-old", 3, old_bundle_key
        )
        with pytest.raises(
            ValueError,
            match="signer is not active: "
            f"{old_bundle_key['key_id']} \\(status previous_public_only\\)",
        ):
            _receiver_app(trust_bundle=old_after_rotation, **rotated_common)
        # 吊销签名者失败关闭并给出吊销原因。
        revoked_bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-trust-seq3-revoked", 3, revoked
        )
        with pytest.raises(
            ValueError, match=f"signer revoked: {revoked['key_id']} \\(superseded\\)"
        ):
            _receiver_app(trust_bundle=revoked_bundle, **rotated_common)
        # 未出现在信任根中的签名者失败关闭。
        unknown_bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-trust-seq3-unknown", 3, unknown
        )
        with pytest.raises(
            ValueError, match=f"signer is not trusted: {unknown['key_id']}"
        ):
            _receiver_app(trust_bundle=unknown_bundle, **rotated_common)
        # 篡改信封失败关闭，且以上失败均不污染状态文件。
        tampered = dict(bundle2)
        tampered["bundle_id"] = "tampered-trust-seq3"
        with pytest.raises(ValueError, match="signature invalid"):
            _receiver_app(trust_bundle=tampered, **rotated_common)
        assert Path(common["trust_bundle_state"]).read_bytes() == state_bytes

        # 状态防回滚/分叉在信任根模式下保持有效（签名者 active 且签名有效）。
        rollback_bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-trust-rollback-seq1", 1, new_bundle_key
        )
        with pytest.raises(
            ValueError, match="rollback detected: bundle sequence 1 < persisted sequence 2"
        ):
            _receiver_app(trust_bundle=rollback_bundle, **rotated_common)
        fork = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-trust-seq2-fork", 2, new_bundle_key
        )
        with pytest.raises(ValueError, match="fork at persisted sequence 2"):
            _receiver_app(trust_bundle=fork, **rotated_common)
        assert Path(common["trust_bundle_state"]).read_bytes() == state_bytes

        # 与单公钥互斥；未提供任何验签材料或缺失信封时拒绝启动。
        with pytest.raises(
            ValueError, match="cannot be combined with witness_set_policy_trust_bundle_public_key"
        ):
            _receiver_app(
                trust_bundle=bundle2,
                **{
                    **common,
                    "trust_bundle_public_key": new_bundle_key["public_key"],
                    "trust_bundle_key_id": new_bundle_key["key_id"],
                },
            )
        with pytest.raises(
            ValueError, match="witness_set_policy_trust_bundle requires .* or .*trust"
        ):
            _receiver_app(
                trust_bundle=bundle2,
                **{**common, "trust_bundle_trust": None},
            )
        with pytest.raises(
            ValueError, match="require witness_set_policy_trust_bundle"
        ):
            _receiver_app(trust_bundle=None, **{**common, "trust_bundle_trust": None})
        # 仅传信任根但不传信封。
        with pytest.raises(
            ValueError, match="require witness_set_policy_trust_bundle"
        ):
            receiver.AlertReceiverApp(
                public_key=app.public_key,
                public_key_id=app.public_key_id,
                receipt_key=app.receipt_key,
                receipt_key_id=app.receipt_key_id,
                ledger_path=ledger,
                checkpoint_path=checkpoint,
                witness_set=witness_set,
                witness_set_policy=policy,
                witness_set_policy_trust=policy_trust,
                witness_set_policy_trust_bundle_trust=trust_rotated,
            )
        assert Path(common["trust_bundle_state"]).read_bytes() == state_bytes
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_receiver_cli_bundle_signer_trust_root_and_offline_verifier(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    active = _key_bundle(tmp_path, "policy_active")
    previous = _key_bundle(tmp_path, "policy_previous")
    old_bundle_key = _key_bundle(tmp_path, "bundle_old")
    new_bundle_key = _key_bundle(tmp_path, "bundle_new")
    revoked = _key_bundle(tmp_path, "bundle_revoked")
    unknown = _key_bundle(tmp_path, "bundle_unknown")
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
            "frame-pilot-v553-cli-policy",
            1,
            active["private_key"],
            active["key_id"],
            issued_at="2026-12-27T08:30:00Z",
        )
        policy_trust_path = _trust_doc(tmp_path, active, previous)
        policy_trust = receiver.load_witness_set_policy_trust_config(policy_trust_path)
        policy_path = tmp_path / "policy.json"
        policy_path.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
        trust_rotated_path = _bundle_trust_doc(
            tmp_path,
            "bundle_trust_rotated.json",
            new_bundle_key,
            previous=old_bundle_key,
            revoked=revoked,
        )
        trust_rotated = receiver.load_witness_set_policy_trust_bundle_trust_config(
            trust_rotated_path
        )
        bundle_new = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-cli-seq1", 1, new_bundle_key
        )
        bundle_new_path = tmp_path / "bundle_new.json"
        bundle_new_path.write_text(
            json.dumps(bundle_new, ensure_ascii=False), encoding="utf-8"
        )
        bundle_old = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-cli-old-seq2", 2, old_bundle_key
        )
        bundle_old_path = tmp_path / "bundle_old.json"
        bundle_old_path.write_text(
            json.dumps(bundle_old, ensure_ascii=False), encoding="utf-8"
        )
        bundle_revoked = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-cli-revoked", 3, revoked
        )
        bundle_revoked_path = tmp_path / "bundle_revoked.json"
        bundle_revoked_path.write_text(
            json.dumps(bundle_revoked, ensure_ascii=False), encoding="utf-8"
        )
        bundle_unknown = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-cli-unknown", 4, unknown
        )
        bundle_unknown_path = tmp_path / "bundle_unknown.json"
        bundle_unknown_path.write_text(
            json.dumps(bundle_unknown, ensure_ascii=False), encoding="utf-8"
        )
        ledger = tmp_path / "ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        receipts_dir = tmp_path / "receipts"
        app = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            witness_receipt_dir=receipts_dir,
            policy=policy,
            policy_trust=policy_trust,
            policy_state=tmp_path / "policy_state.json",
            trust_bundle=bundle_new,
            trust_bundle_trust=trust_rotated,
            trust_bundle_state=tmp_path / "bundle_state.json",
        )
        env = _envelope(tmp_path, sender, "v553-trust-root")
        status, response = app.process_request(
            "POST", "/v1/alert", _headers(env), json.dumps(env).encode("utf-8")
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
            "--policy",
            str(policy_path),
            "--policy-trust-config",
            str(policy_trust_path),
            "--policy-trust-bundle",
            str(bundle_new_path),
            "--policy-trust-bundle-trust-config",
            str(trust_rotated_path),
        ]
        out_ok = tmp_path / "verify_trust_ok.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--require-active-policy-trust-bundle-signer",
                "--expect-policy-trust-bundle-id",
                "bundle-cli-seq1",
                "--expect-policy-trust-bundle-sequence",
                "1",
                "--out",
                str(out_ok),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        ok_rep = json.loads(out_ok.read_text(encoding="utf-8"))
        assert ok_rep["valid"] is True
        assert ok_rep["policy_trust_bundle_configured"] is True
        assert ok_rep["policy_trust_bundle_valid"] is True
        assert ok_rep["policy_trust_bundle_trust_configured"] is True
        assert ok_rep["policy_trust_bundle_trust_mode"] == "trust_config"
        assert ok_rep["require_active_policy_trust_bundle_signer"] is True
        assert ok_rep["policy_trust_bundle_active_key_id"] == new_bundle_key["key_id"]
        assert ok_rep["policy_trust_bundle_signer_status"] == "active"
        assert ok_rep["policy_trust_bundle_signer_trusted"] is True
        assert ok_rep["policy_trust_bundle_signer_active"] is True
        assert ok_rep["policy_trust_bundle_signer_revoked"] is False
        assert (
            ok_rep["policy_trust_bundle_signer_trust_config_sha256"]
            == trust_rotated["config_sha256"]
        )
        assert (
            ok_rep["policy_trust_bundle_trust_config_sha256_matches"] is True
        )
        assert ok_rep["policy_trust_bundle_trust_config_file"] == str(
            trust_rotated_path
        )
        capsys.readouterr()

        # 旧 active 在轮换后的信任根中为 previous_public_only：离线默认仍可验签，
        # 要求 active 时必须失败并说明状态。
        old_default_cmd = [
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
            "--policy-trust-config",
            str(policy_trust_path),
            "--policy-trust-bundle",
            str(bundle_old_path),
            "--policy-trust-bundle-trust-config",
            str(trust_rotated_path),
        ]
        out_old = tmp_path / "verify_trust_old.json"
        rc = set_verifier.main(
            old_default_cmd + ["--out", str(out_old)]
        )
        # 回执快照绑定 bundle_new 序号 1，此处 bundle_old 的 bundle 内容不同仅影响
        # 策略信封/信任根报告，集合整体仍按回执有效；bundle 本身签名与摘要通过。
        old_rep = json.loads(out_old.read_text(encoding="utf-8"))
        assert old_rep["policy_trust_bundle_valid"] is True
        assert old_rep["policy_trust_bundle_signer_status"] == "previous_public_only"
        assert old_rep["policy_trust_bundle_signer_trusted"] is True
        assert old_rep["policy_trust_bundle_signer_active"] is False
        assert old_rep["policy_trust_bundle_trust_mode"] == "trust_config"
        capsys.readouterr()

        out_old_active = tmp_path / "verify_trust_old_active.json"
        rc = set_verifier.main(
            old_default_cmd
            + [
                "--require-active-policy-trust-bundle-signer",
                "--out",
                str(out_old_active),
            ]
        )
        assert rc == 1
        old_active_rep = json.loads(out_old_active.read_text(encoding="utf-8"))
        assert old_active_rep["valid"] is False
        assert old_active_rep["policy_trust_bundle_valid"] is False
        assert old_active_rep["policy_trust_bundle_signer_status"] == "previous_public_only"
        assert any(
            "signer is not active" in item
            for item in old_active_rep["policy_trust_bundle"]["errors"]
        )
        capsys.readouterr()

        for label, bundle_path, expected_status, needle in (
            ("revoked", bundle_revoked_path, "revoked", "signer revoked"),
            ("unknown", bundle_unknown_path, "untrusted", "signer is not trusted"),
        ):
            out_bad = tmp_path / f"verify_trust_{label}.json"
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
                    "--policy-trust-config",
                    str(policy_trust_path),
                    "--policy-trust-bundle",
                    str(bundle_path),
                    "--policy-trust-bundle-trust-config",
                    str(trust_rotated_path),
                    "--out",
                    str(out_bad),
                ]
            )
            assert rc == 1
            bad_rep = json.loads(out_bad.read_text(encoding="utf-8"))
            assert bad_rep["valid"] is False
            assert bad_rep["policy_trust_bundle_valid"] is False
            assert bad_rep["policy_trust_bundle_signer_status"] == expected_status
            assert any(
                needle in item for item in bad_rep["policy_trust_bundle"]["errors"]
            )
            capsys.readouterr()

        # 离线核验 CLI 参数互斥/缺失校验。
        base_no_bundle = [
            "--config",
            str(config_path),
            "--receipts-dir",
            str(receipts_dir),
            "--policy",
            str(policy_path),
            "--policy-trust-config",
            str(policy_trust_path),
        ]
        invalid_cmds = [
            base_no_bundle
            + [
                "--policy-trust-bundle-trust-config",
                str(trust_rotated_path),
            ],
            base_no_bundle
            + [
                "--policy-trust-bundle",
                str(bundle_new_path),
                "--policy-trust-bundle-public-key",
                str(new_bundle_key["public_path"]),
                "--policy-trust-bundle-trust-config",
                str(trust_rotated_path),
            ],
            base_no_bundle + ["--policy-trust-bundle", str(bundle_new_path)],
            base_no_bundle
            + [
                "--policy-trust-bundle",
                str(bundle_new_path),
                "--policy-trust-bundle-trust-config",
                str(trust_rotated_path),
                "--require-active-policy-trust-bundle-signer",
                "--policy-trust-bundle-public-key",
                str(new_bundle_key["public_path"]),
            ],
        ]
        for cmd in invalid_cmds:
            assert set_verifier.main(cmd) == 2
        capsys.readouterr()

        # 接收端 CLI 参数组合错误返回 2（不启动服务）。
        base_cli = [
            "--ledger",
            str(tmp_path / "cli_ledger.jsonl"),
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--public-key",
            str(sender["public_path"]),
            "--witness-set-config",
            str(config_path),
            "--witness-set-policy",
            str(policy_path),
            "--witness-set-policy-trust-config",
            str(policy_trust_path),
        ]
        for extra in (
            ["--witness-set-policy-trust-bundle", str(bundle_new_path)],
            ["--witness-set-policy-trust-bundle-trust-config", str(trust_rotated_path)],
            [
                "--witness-set-policy-trust-bundle",
                str(bundle_new_path),
                "--witness-set-policy-trust-bundle-public-key",
                str(new_bundle_key["public_path"]),
                "--witness-set-policy-trust-bundle-trust-config",
                str(trust_rotated_path),
            ],
        ):
            assert receiver.main(base_cli + extra) == 2
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)