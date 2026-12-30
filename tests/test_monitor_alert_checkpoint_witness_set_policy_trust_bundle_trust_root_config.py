"""v0.5.55 信任根签名根公钥策略配置（轮换/吊销/严格 active）测试。"""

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

import external_anchor as anchor  # noqa: E402
import verify_monitor_alert_checkpoint_witness_set as set_verifier  # noqa: E402
import monitor_alert_receiver as receiver  # noqa: E402
import transparency_log_monitor as monitor  # noqa: E402
from test_monitor_alert_checkpoint_witness_set_policy import (  # noqa: E402
    _config_entries,
    _envelope,
    _headers,
    _key_bundle,
    _start_witness,
    _stop_server,
    _write_config,
    _write_service_keys,
)
from test_monitor_alert_checkpoint_witness_set_policy_trust_bundle import (  # noqa: E402
    _trust_doc,
)
from test_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust import (  # noqa: E402
    _bundle_trust_doc,
    _signed_bundle,
)
from test_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_signature import (  # noqa: E402
    _signed_trust_config,
)


def _root_config_doc(
    path: Path,
    active_key_id: str,
    keys: list[dict[str, Any]],
    *,
    relative: bool = False,
) -> Path:
    entries = []
    for item in keys:
        entry = {
            "key_id": item["key"]["key_id"],
            "public_key_file": (
                Path(item["key"]["public_path"]).name
                if relative
                else str(item["key"]["public_path"])
            ),
            "status": item["status"],
        }
        if item["status"] == "revoked":
            entry["revoked_at"] = item.get("revoked_at", "2026-12-27T09:30:00Z")
            if "revocation_reason" in item:
                entry["revocation_reason"] = item["revocation_reason"]
        entries.append(entry)
    if not entries:
        raise AssertionError("keys must not be empty")
    doc = {
        "root_config_version": receiver.WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_VERSION,
        "root_config_type": receiver.WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_TYPE,
        "active_key_id": active_key_id,
        "keys": entries,
    }
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _root_app(
    tmp_path: Path,
    sender: dict[str, Any],
    receipt_keys: dict[str, Any],
    *,
    ledger: Path,
    checkpoint: Path,
    witness_set: dict[str, Any],
    witness_receipt_dir: Path | None = None,
    policy: dict[str, Any],
    policy_trust: dict[str, Any],
    policy_state: Path,
    trust_bundle: dict[str, Any],
    trust_bundle_state: Path,
    trust_bundle_trust: dict[str, Any],
    trust_signature: dict[str, Any] | None = None,
    trust_root_keys: dict[str, Any] | None = None,
    trust_root_config: dict[str, Any] | None = None,
    require_signed: bool = False,
    require_active_root: bool = False,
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
        witness_set=witness_set,
        witness_receipt_dir=witness_receipt_dir,
        witness_set_policy=policy,
        witness_set_policy_trust=policy_trust,
        witness_set_policy_state=policy_state,
        witness_set_policy_trust_bundle=trust_bundle,
        witness_set_policy_trust_bundle_state=trust_bundle_state,
        witness_set_policy_trust_bundle_trust=trust_bundle_trust,
        witness_set_policy_trust_bundle_trust_signature=trust_signature,
        witness_set_policy_trust_bundle_trust_root_keys=trust_root_keys,
        witness_set_policy_trust_bundle_trust_root_config=trust_root_config,
        require_witness_set_policy_trust_bundle_trust_signature=require_signed,
        require_active_witness_set_policy_trust_bundle_trust_root=require_active_root,
    )


def test_trust_root_config_schema_loader_states_and_signature_verify(
    tmp_path: Path,
) -> None:
    bundle_key = _key_bundle(tmp_path, "bundle_key")
    trust_path = _bundle_trust_doc(tmp_path, "bundle_trust.json", bundle_key)
    trust = receiver.load_witness_set_policy_trust_bundle_trust_config(trust_path)
    root_v1 = _key_bundle(tmp_path, "root_v1")
    root_v2 = _key_bundle(tmp_path, "root_v2")
    root_prev = _key_bundle(tmp_path, "root_prev")
    root_revoked = _key_bundle(tmp_path, "root_revoked")
    untrusted = _key_bundle(tmp_path, "root_untrusted")

    config_path = _root_config_doc(
        tmp_path / "root_config.json",
        root_v1["key_id"],
        [
            {"key": root_v1, "status": "active"},
            {"key": root_prev, "status": "previous_public_only"},
            {
                "key": root_revoked,
                "status": "revoked",
                "revoked_at": "2026-12-27T09:30:00Z",
                "revocation_reason": "root key compromised",
            },
        ],
        relative=False,
    )
    roots = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        config_path
    )
    raw_doc = json.loads(config_path.read_text(encoding="utf-8"))
    assert roots["mode"] == "root_config"
    assert roots["config_path"] == str(config_path)
    assert roots["config_sha256"] == monitor._sha256_doc(raw_doc)
    assert roots["active_key_id"] == root_v1["key_id"]
    assert roots["key_count"] == 3
    assert roots["trusted_key_count"] == 3
    assert roots["active_key_count"] == 1
    assert roots["previous_key_count"] == 1
    assert roots["revoked_key_count"] == 1
    assert roots["key_ids"] == sorted(
        [root_v1["key_id"], root_prev["key_id"], root_revoked["key_id"]]
    )
    assert roots["keys"][root_v1["key_id"]]["status"] == "active"
    assert (
        roots["keys"][root_prev["key_id"]]["status"] == "previous_public_only"
    )
    assert roots["keys"][root_revoked["key_id"]]["status"] == "revoked"
    assert (
        roots["keys"][root_revoked["key_id"]]["revocation_reason"]
        == "root key compromised"
    )

    # 相对路径公钥文件按 root config 所在目录解析。
    relative_path = _root_config_doc(
        tmp_path / "root_config_relative.json",
        root_v1["key_id"],
        [{"key": root_v1, "status": "active"}],
        relative=True,
    )
    relative_roots = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        relative_path
    )
    assert relative_roots["active_key_id"] == root_v1["key_id"]
    assert relative_roots["config_sha256"] != roots["config_sha256"]

    sig_v1 = _signed_trust_config(trust_path, root_v1)
    sig_v2 = _signed_trust_config(trust_path, root_v2)
    sig_prev = _signed_trust_config(trust_path, root_prev)
    sig_revoked = _signed_trust_config(trust_path, root_revoked)
    sig_untrusted = _signed_trust_config(trust_path, untrusted)

    ok = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, sig_v1, roots, require_signature=True, require_active_root=True
    )
    assert ok["valid"] is True
    assert ok["root_trust_mode"] == "root_config"
    assert ok["root_config_sha256"] == monitor._sha256_doc(raw_doc)
    assert ok["active_root_key_id"] == root_v1["key_id"]
    assert ok["signer_root_status"] == "active"
    assert ok["signer_root_active"] is True
    assert ok["signer_root_revoked"] is False
    assert ok["root_active_key_count"] == 1
    assert ok["root_previous_key_count"] == 1
    assert ok["root_revoked_key_count"] == 1
    assert ok["require_active_root"] is True
    assert ok["errors"] == []

    # previous_public_only：默认兼容通过，严格 active 模式失败关闭。
    prev_ok = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, sig_prev, roots, require_signature=True
    )
    assert prev_ok["valid"] is True
    assert prev_ok["signer_root_status"] == "previous_public_only"
    assert prev_ok["signer_root_active"] is False
    assert prev_ok["signer_trusted"] is True
    assert prev_ok["errors"] == []
    prev_strict = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust,
            sig_prev,
            roots,
            require_signature=True,
            require_active_root=True,
        )
    )
    assert prev_strict["valid"] is False
    assert any(
        "signer root key is not active" in item and "previous_public_only" in item
        for item in prev_strict["errors"]
    )

    # revoked：即使签名密码学有效也必须失败关闭。
    revoked_rep = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust, sig_revoked, roots, require_signature=True
        )
    )
    assert revoked_rep["valid"] is False
    assert revoked_rep["signature_valid"] is True
    assert revoked_rep["signer_trusted"] is False
    assert revoked_rep["signer_root_status"] == "revoked"
    assert revoked_rep["signer_root_revoked"] is True
    assert any(
        "signer root key revoked" in item and "root key compromised" in item
        for item in revoked_rep["errors"]
    )

    # 未钉扎根 -> untrusted。
    untrusted_rep = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust, sig_untrusted, roots, require_signature=True
        )
    )
    assert untrusted_rep["valid"] is False
    assert untrusted_rep["signer_root_status"] == "untrusted"
    assert any(
        "signer root key is not trusted" in item
        for item in untrusted_rep["errors"]
    )

    # 签名篡改与摘要失配。
    tampered = dict(sig_v1)
    tampered["signature"] = receiver.base64.b64encode(b"\x22" * 64).decode(
        "ascii"
    )
    tampered_rep = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust, tampered, roots, require_signature=True
        )
    )
    assert tampered_rep["valid"] is False
    assert tampered_rep["signature_valid"] is False
    assert any("signature invalid" in item for item in tampered_rep["errors"])

    trust2_bundle_previous = _key_bundle(tmp_path, "bundle_key_old")
    trust2_path = _bundle_trust_doc(
        tmp_path,
        "bundle_trust2.json",
        bundle_key,
        previous=trust2_bundle_previous,
    )
    trust2 = receiver.load_witness_set_policy_trust_bundle_trust_config(trust2_path)
    assert trust2["config_sha256"] != trust["config_sha256"]
    mismatch = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust2, sig_v1, roots, require_signature=True
        )
    )
    assert mismatch["valid"] is False
    assert mismatch["trust_config_sha256_matches"] is False
    assert any(
        "trust_config_sha256 does not match" in item
        for item in mismatch["errors"]
    )

    # 无根、无签名且不 require 时保持兼容：valid=True, signature_valid=None。
    none_rep = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, None, None
    )
    assert none_rep["valid"] is True
    assert none_rep["configured"] is False
    assert none_rep["signature_valid"] is None
    assert none_rep["root_trust_mode"] == "none"
    assert none_rep["signer_root_status"] is None
    # 有根公钥但缺签名 -> 失败关闭。
    missing_sig = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, None, roots
    )
    assert missing_sig["valid"] is False
    assert any(
        "requires trust config signature" in item
        for item in missing_sig["errors"]
    )

    # 旧式公钥路径列表：全部视为 active，兼容 require_active_root。
    legacy = receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys(
        [root_v2["public_path"]]
    )
    assert legacy["mode"] == "public_keys"
    assert legacy["config_sha256"] is None
    assert legacy["active_key_id"] is None
    assert legacy["active_key_count"] == 1
    assert legacy["previous_key_count"] == 0
    assert legacy["revoked_key_count"] == 0
    assert legacy["keys"][root_v2["key_id"]]["status"] == "active"
    legacy_rep = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust, sig_v2, legacy, require_signature=True, require_active_root=True
        )
    )
    assert legacy_rep["valid"] is True
    assert legacy_rep["root_trust_mode"] == "public_keys"
    assert legacy_rep["signer_root_status"] == "active"
    assert legacy_rep["signer_root_active"] is True
    assert legacy_rep["root_config_sha256"] is None

    # 根配置严格结构校验失败矩阵。
    base = copy.deepcopy(raw_doc)

    def expect_invalid(mutator: Any, pattern: str) -> None:
        doc = copy.deepcopy(base)
        mutator(doc)
        with pytest.raises(ValueError, match=pattern):
            receiver.validate_witness_set_policy_trust_bundle_trust_root_config(doc)

    expect_invalid(lambda d: d.update(root_config_version=2), "root_config_version")
    expect_invalid(lambda d: d.update(root_config_type="bad"), "root_config_type")
    expect_invalid(lambda d: d.pop("keys"), "missing fields: keys")
    expect_invalid(lambda d: d.update(extra=1), "unexpected fields: extra")
    expect_invalid(lambda d: d.update(keys=[]), "non-empty list")
    expect_invalid(lambda d: d.update(active_key_id=root_v2["key_id"]), "does not match")
    expect_invalid(
        lambda d: d["keys"][1].update(status="active"), "exactly one active key"
    )
    expect_invalid(
        lambda d: d["keys"][0].update(status="previous_public_only"),
        "exactly one active key",
    )
    expect_invalid(
        lambda d: d["keys"][2].pop("revoked_at"), "requires revoked_at"
    )
    expect_invalid(
        lambda d: d["keys"][2].update(revoked_at="not-a-time"),
        "revoked_at",
    )
    expect_invalid(
        lambda d: d["keys"][2].update(revocation_reason=" padded "),
        "revocation_reason",
    )
    expect_invalid(
        lambda d: d["keys"][2].update(revocation_reason=""),
        "revocation_reason",
    )
    expect_invalid(
        lambda d: d["keys"][0].update(revoked_at="2026-12-27T09:30:00Z"),
        "must not include revoked_at",
    )
    expect_invalid(
        lambda d: d["keys"][0].update(revocation_reason="nope"),
        "must not include revoked_at",
    )
    expect_invalid(lambda d: d["keys"][0].update(status="archived"), "status")
    expect_invalid(
        lambda d: d["keys"][1].update(key_id=d["keys"][0]["key_id"]),
        "duplicate .*key_id",
    )
    expect_invalid(
        lambda d: d["keys"][0].update(public_key_file=""), "public_key_file"
    )
    expect_invalid(lambda d: d["keys"][0].update(extra="x"), "unexpected fields")
    expect_invalid(
        lambda d: d["keys"][0].update(key_id="not-a-key-id"), "key_id"
    )

    # 公钥文件与 key_id 不匹配 -> 加载失败。
    mismatch_doc = copy.deepcopy(raw_doc)
    mismatch_doc["keys"][0]["public_key_file"] = str(root_v2["public_path"])
    mismatch_path = tmp_path / "root_config_mismatch.json"
    mismatch_path.write_text(
        json.dumps(mismatch_doc, ensure_ascii=False), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="public key id mismatch"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            mismatch_path
        )
    with pytest.raises(ValueError, match="failed to read"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            tmp_path / "missing_root_config.json"
        )
    bad_json = tmp_path / "root_config_bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config(bad_json)


def test_receiver_trust_root_config_startup_health_and_fail_closed(
    tmp_path: Path,
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    policy_active = _key_bundle(tmp_path, "policy_active")
    policy_previous = _key_bundle(tmp_path, "policy_previous")
    bundle_old = _key_bundle(tmp_path, "bundle_old")
    bundle_new = _key_bundle(tmp_path, "bundle_new")
    root_v1 = _key_bundle(tmp_path, "root_v1")
    root_v2 = _key_bundle(tmp_path, "root_v2")
    root_revoked = _key_bundle(tmp_path, "root_revoked")
    untrusted = _key_bundle(tmp_path, "root_untrusted")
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
            "frame-pilot-v555-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-27T10:00:00Z",
        )
        policy_trust_path = _trust_doc(
            tmp_path, policy_active, policy_previous
        )
        policy_trust = receiver.load_witness_set_policy_trust_config(policy_trust_path)
        trust_path = _bundle_trust_doc(
            tmp_path, "bundle_trust.json", bundle_new, previous=bundle_old
        )
        trust = receiver.load_witness_set_policy_trust_bundle_trust_config(trust_path)
        root_config_path = _root_config_doc(
            tmp_path / "root_config_rotation.json",
            root_v2["key_id"],
            [
                {"key": root_v2, "status": "active"},
                {"key": root_v1, "status": "previous_public_only"},
                {
                    "key": root_revoked,
                    "status": "revoked",
                    "revoked_at": "2026-12-27T09:40:00Z",
                    "revocation_reason": "rotated out",
                },
            ],
        )
        root_config = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            root_config_path
        )
        sig_v1 = _signed_trust_config(trust_path, root_v1)
        sig_v2 = _signed_trust_config(trust_path, root_v2)
        sig_revoked = _signed_trust_config(trust_path, root_revoked)
        sig_untrusted = _signed_trust_config(trust_path, untrusted)
        root_v1_keys = receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys(
            [root_v1["public_path"]]
        )
        ledger = tmp_path / "ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v555-seq1", 1, bundle_new
        )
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
            trust_bundle=bundle,
            trust_bundle_state=tmp_path / "bundle_state.json",
            trust_bundle_trust=trust,
        )
        state_path = Path(common["trust_bundle_state"])

        # 旧根 v1（previous_public_only）签名：默认模式通过并暴露根配置状态。
        app_prev = _root_app(
            **common,
            trust_signature=sig_v1,
            trust_root_config=root_config,
            require_signed=True,
        )
        state_bytes = state_path.read_bytes()
        status, health = app_prev.health()
        assert status == 200
        assert health["service_version"] == "0.30.0"
        assert health["witness_set_policy_trust_bundle_valid"] is True
        assert (
            health["witness_set_policy_trust_bundle_trust_root_trust_mode"]
            == "root_config"
        )
        assert health[
            "witness_set_policy_trust_bundle_trust_root_config_sha256"
        ] == root_config["config_sha256"]
        assert (
            health["witness_set_policy_trust_bundle_active_trust_root_key_id"]
            == root_v2["key_id"]
        )
        assert (
            health["witness_set_policy_trust_bundle_trust_root_status"]
            == "previous_public_only"
        )
        assert (
            health["witness_set_policy_trust_bundle_trust_root_signer_active"]
            is False
        )
        assert (
            health["witness_set_policy_trust_bundle_require_active_trust_root"]
            is False
        )
        assert (
            health["witness_set_policy_trust_bundle_trust_root_active_key_count"]
            == 1
        )
        assert (
            health[
                "witness_set_policy_trust_bundle_trust_root_previous_key_count"
            ]
            == 1
        )
        assert (
            health[
                "witness_set_policy_trust_bundle_trust_root_revoked_key_count"
            ]
            == 1
        )
        assert health["witness_set_policy_trust_bundle_trust_root_key_ids"] == (
            sorted([root_v1["key_id"], root_v2["key_id"], root_revoked["key_id"]])
        )
        summary = health["witness_set_policy_trust_bundle"]
        assert summary["trust_root_trust_mode"] == "root_config"
        assert summary["trust_root_config_sha256"] == root_config["config_sha256"]
        assert summary["active_trust_root_key_id"] == root_v2["key_id"]
        assert summary["trust_root_status"] == "previous_public_only"
        assert summary["trust_root_signer_active"] is False
        assert summary["require_active_trust_root"] is False
        assert summary["trust_root_active_key_count"] == 1
        assert summary["trust_root_previous_key_count"] == 1
        assert summary["trust_root_revoked_key_count"] == 1
        assert summary["trust_config_signature_valid"] is True
        assert summary["trust_config_signature_trusted"] is True
        assert summary["trust_config_signer_key_id"] == root_v1["key_id"]

        # 严格 active 模式拒绝 previous_public_only 根钥。
        with pytest.raises(ValueError, match="signer root key is not active"):
            _root_app(
                **common,
                trust_signature=sig_v1,
                trust_root_config=root_config,
                require_signed=True,
                require_active_root=True,
            )
        # 新根 v2（active）签发，严格模式通过。
        app_active = _root_app(
            **common,
            trust_signature=sig_v2,
            trust_root_config=root_config,
            require_signed=True,
            require_active_root=True,
        )
        active_health = app_active.health()[1]
        active_summary = active_health["witness_set_policy_trust_bundle"]
        assert active_summary["trust_config_signer_key_id"] == root_v2["key_id"]
        assert active_summary["trust_root_status"] == "active"
        assert active_summary["trust_root_signer_active"] is True
        assert active_summary["require_active_trust_root"] is True
        assert (
            active_health["witness_set_policy_trust_bundle_trust_root_status"]
            == "active"
        )
        assert (
            active_health[
                "witness_set_policy_trust_bundle_require_active_trust_root"
            ]
            is True
        )

        # 吊销根钥 -> revoked 失败关闭，即使未开启严格 active。
        with pytest.raises(ValueError, match="signer root key revoked"):
            _root_app(
                **common,
                trust_signature=sig_revoked,
                trust_root_config=root_config,
                require_signed=True,
            )
        with pytest.raises(ValueError, match="signer root key is not trusted"):
            _root_app(
                **common,
                trust_signature=sig_untrusted,
                trust_root_config=root_config,
                require_signed=True,
            )
        tampered = dict(sig_v2)
        tampered["signature"] = receiver.base64.b64encode(b"\x33" * 64).decode(
            "ascii"
        )
        with pytest.raises(ValueError, match="signature invalid"):
            _root_app(
                **common,
                trust_signature=tampered,
                trust_root_config=root_config,
                require_signed=True,
            )
        # 参数组合错误。
        with pytest.raises(ValueError, match="cannot be combined"):
            _root_app(
                **common,
                trust_signature=sig_v2,
                trust_root_keys=root_v1_keys,
                trust_root_config=root_config,
                require_signed=True,
            )
        with pytest.raises(ValueError, match="trust_root_config requires"):
            _root_app(
                **common,
                trust_signature=None,
                trust_root_config=root_config,
                require_signed=False,
            )
        with pytest.raises(
            ValueError,
            match="require_active_witness_set_policy_trust_bundle_trust_root requires",
        ):
            _root_app(
                **common,
                trust_signature=sig_v2,
                trust_root_keys=None,
                trust_root_config=None,
                require_signed=True,
                require_active_root=True,
            )
        # 旧式公钥列表仍可开启严格 active（全部视为 active）。
        legacy_ok = _root_app(
            **common,
            trust_signature=sig_v1,
            trust_root_keys=root_v1_keys,
            trust_root_config=None,
            require_signed=True,
            require_active_root=True,
        )
        legacy_summary = legacy_ok.health()[1][
            "witness_set_policy_trust_bundle"
        ]
        assert legacy_summary["trust_root_trust_mode"] == "public_keys"
        assert legacy_summary["trust_root_status"] == "active"
        assert legacy_summary["trust_root_signer_active"] is True
        assert legacy_summary["require_active_trust_root"] is True
        # 以上失败都不改变 bundle 状态文件。
        assert state_path.read_bytes() == state_bytes
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_receiver_cli_validation_and_offline_verifier_trust_root_config(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    policy_active = _key_bundle(tmp_path, "policy_active")
    policy_previous = _key_bundle(tmp_path, "policy_previous")
    bundle_key = _key_bundle(tmp_path, "bundle_key")
    root_v1 = _key_bundle(tmp_path, "root_v1")
    root_v2 = _key_bundle(tmp_path, "root_v2")
    root_revoked = _key_bundle(tmp_path, "root_revoked")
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
            "frame-pilot-v555-cli-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-27T10:20:00Z",
        )
        policy_trust_path = _trust_doc(tmp_path, policy_active, policy_previous)
        policy_trust = receiver.load_witness_set_policy_trust_config(policy_trust_path)
        policy_path = tmp_path / "policy.json"
        policy_path.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
        trust_path = _bundle_trust_doc(tmp_path, "bundle_trust.json", bundle_key)
        trust = receiver.load_witness_set_policy_trust_bundle_trust_config(trust_path)
        signature_doc = _signed_trust_config(trust_path, root_v1)
        signature_path = tmp_path / "trust_signature.json"
        signature_path.write_text(
            json.dumps(signature_doc, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        root_config_path = _root_config_doc(
            tmp_path / "root_config_cli.json",
            root_v2["key_id"],
            [
                {"key": root_v2, "status": "active"},
                {"key": root_v1, "status": "previous_public_only"},
                {
                    "key": root_revoked,
                    "status": "revoked",
                    "revoked_at": "2026-12-27T09:50:00Z",
                    "revocation_reason": "retired",
                },
            ],
        )
        root_config = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            root_config_path
        )
        signature_v2 = _signed_trust_config(trust_path, root_v2)
        signature_v2_path = tmp_path / "trust_signature_v2.json"
        signature_v2_path.write_text(
            json.dumps(signature_v2, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        signature_revoked = _signed_trust_config(trust_path, root_revoked)
        signature_revoked_path = tmp_path / "trust_signature_revoked.json"
        signature_revoked_path.write_text(
            json.dumps(signature_revoked, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v555-cli-seq1", 1, bundle_key
        )
        bundle_path = tmp_path / "bundle.json"
        bundle_path.write_text(
            json.dumps(bundle, ensure_ascii=False), encoding="utf-8"
        )
        ledger = tmp_path / "ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        receipts_dir = tmp_path / "receipts"
        app = _root_app(
            tmp_path=tmp_path,
            sender=sender,
            receipt_keys=receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            witness_receipt_dir=receipts_dir,
            policy=policy,
            policy_trust=policy_trust,
            policy_state=tmp_path / "policy_state.json",
            trust_bundle=bundle,
            trust_bundle_state=tmp_path / "bundle_state.json",
            trust_bundle_trust=trust,
            trust_signature=signature_doc,
            trust_root_config=root_config,
            require_signed=True,
        )
        env = _envelope(tmp_path, sender, "v555-root-config")
        status, response = app.process_request(
            "POST", "/v1/alert", _headers(env), json.dumps(env).encode("utf-8")
        )
        assert status == 201
        assert response["witness_synced"] == 3

        base_with_sig = [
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
            str(trust_path),
            "--policy-trust-bundle-trust-config-signature",
            str(signature_path),
        ]
        out_ok = tmp_path / "verify_root_config_ok.json"
        rc = set_verifier.main(
            base_with_sig
            + [
                "--policy-trust-bundle-trust-root-config",
                str(root_config_path),
                "--require-signed-policy-trust-bundle-trust-config",
                "--out",
                str(out_ok),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        ok_rep = json.loads(out_ok.read_text(encoding="utf-8"))
        assert ok_rep["valid"] is True
        assert ok_rep["policy_trust_bundle_trust_root_pinning_mode"] == "root_config"
        assert (
            ok_rep["policy_trust_bundle_trust_root_config_sha256"]
            == root_config["config_sha256"]
        )
        assert (
            ok_rep["policy_trust_bundle_active_trust_root_key_id"]
            == root_v2["key_id"]
        )
        assert (
            ok_rep["policy_trust_bundle_trust_root_status"]
            == "previous_public_only"
        )
        assert ok_rep["policy_trust_bundle_trust_root_signer_active"] is False
        assert ok_rep["policy_trust_bundle_trust_root_signer_revoked"] is False
        assert ok_rep["require_active_policy_trust_bundle_trust_root"] is False
        assert ok_rep["policy_trust_bundle_trust_root_active_key_count"] == 1
        assert ok_rep["policy_trust_bundle_trust_root_previous_key_count"] == 1
        assert ok_rep["policy_trust_bundle_trust_root_revoked_key_count"] == 1
        assert ok_rep["policy_trust_bundle_trust_root_config_file"] == str(
            root_config_path
        )
        assert ok_rep["policy_trust_bundle_trust_root_public_key_ids"] == sorted(
            [root_v1["key_id"], root_v2["key_id"], root_revoked["key_id"]]
        )
        capsys.readouterr()

        # 严格 active 模式拒绝 previous_public_only 根钥签名 -> 退出码 1。
        out_strict = tmp_path / "verify_root_config_strict.json"
        rc_strict = set_verifier.main(
            base_with_sig
            + [
                "--policy-trust-bundle-trust-root-config",
                str(root_config_path),
                "--require-active-policy-trust-bundle-trust-root",
                "--out",
                str(out_strict),
            ]
        )
        assert rc_strict == 1
        strict_rep = json.loads(out_strict.read_text(encoding="utf-8"))
        assert strict_rep["valid"] is False
        assert (
            strict_rep["policy_trust_bundle_trust_root_status"]
            == "previous_public_only"
        )
        assert strict_rep["require_active_policy_trust_bundle_trust_root"] is True
        assert any(
            "signer root key is not active" in item
            for item in strict_rep[
                "policy_trust_bundle_trust_config_signature_report"
            ]["errors"]
        )
        capsys.readouterr()

        # v2（active）签名 + 严格模式 -> 通过。
        base_v2 = base_with_sig[:-1] + [str(signature_v2_path)]
        out_active = tmp_path / "verify_root_config_active.json"
        rc_active = set_verifier.main(
            base_v2
            + [
                "--policy-trust-bundle-trust-root-config",
                str(root_config_path),
                "--require-active-policy-trust-bundle-trust-root",
                "--out",
                str(out_active),
            ]
        )
        assert rc_active == 0, capsys.readouterr().err
        active_rep = json.loads(out_active.read_text(encoding="utf-8"))
        assert active_rep["valid"] is True
        assert active_rep["policy_trust_bundle_trust_root_status"] == "active"
        assert active_rep["policy_trust_bundle_trust_root_signer_active"] is True
        assert active_rep["require_active_policy_trust_bundle_trust_root"] is True
        capsys.readouterr()

        # revoked 根钥签名 -> 退出码 1，status=revoked。
        base_revoked = base_with_sig[:-1] + [str(signature_revoked_path)]
        out_rev = tmp_path / "verify_root_config_revoked.json"
        rc_rev = set_verifier.main(
            base_revoked
            + [
                "--policy-trust-bundle-trust-root-config",
                str(root_config_path),
                "--out",
                str(out_rev),
            ]
        )
        assert rc_rev == 1
        rev_rep = json.loads(out_rev.read_text(encoding="utf-8"))
        assert rev_rep["valid"] is False
        assert rev_rep["policy_trust_bundle_trust_root_status"] == "revoked"
        assert rev_rep["policy_trust_bundle_trust_root_signer_revoked"] is True
        assert any(
            "signer root key revoked" in item
            for item in rev_rep[
                "policy_trust_bundle_trust_config_signature_report"
            ]["errors"]
        )
        capsys.readouterr()

        # 旧式根公钥列表仍兼容。
        out_legacy = tmp_path / "verify_root_public_key_legacy.json"
        rc_legacy = set_verifier.main(
            base_with_sig
            + [
                "--policy-trust-bundle-trust-root-public-key",
                str(root_v1["public_path"]),
                "--require-active-policy-trust-bundle-trust-root",
                "--out",
                str(out_legacy),
            ]
        )
        assert rc_legacy == 0, capsys.readouterr().err
        legacy_rep = json.loads(out_legacy.read_text(encoding="utf-8"))
        assert legacy_rep["valid"] is True
        assert (
            legacy_rep["policy_trust_bundle_trust_root_pinning_mode"]
            == "public_keys"
        )
        assert legacy_rep["policy_trust_bundle_trust_root_status"] == "active"
        assert legacy_rep["policy_trust_bundle_trust_root_signer_active"] is True
        assert legacy_rep["policy_trust_bundle_trust_root_config_file"] is None
        capsys.readouterr()

        # 离线核验器无签名基础命令（用于参数组合失败矩阵）。
        base_no_sig = base_with_sig[:-2]
        # root config 与旧式根公钥互斥。
        rc_combo = set_verifier.main(
            base_with_sig
            + [
                "--policy-trust-bundle-trust-root-config",
                str(root_config_path),
                "--policy-trust-bundle-trust-root-public-key",
                str(root_v1["public_path"]),
            ]
        )
        assert rc_combo == 2
        assert "cannot be combined" in capsys.readouterr().err
        # root config 缺签名。
        rc_missing_sig = set_verifier.main(
            base_no_sig
            + [
                "--policy-trust-bundle-trust-root-config",
                str(root_config_path),
            ]
        )
        assert rc_missing_sig == 2
        assert (
            "requires --policy-trust-bundle-trust-config-signature"
            in capsys.readouterr().err
        )
        # require active 但无根来源。
        rc_no_root = set_verifier.main(
            base_with_sig
            + ["--require-active-policy-trust-bundle-trust-root"]
        )
        assert rc_no_root == 2
        assert (
            "requires --policy-trust-bundle-trust-root-public-key or "
            "--policy-trust-bundle-trust-root-config"
            in capsys.readouterr().err
        )
        # root config 缺 trust config。
        rc_no_trust = set_verifier.main(
            [
                "--config",
                str(config_path),
                "--receipts-dir",
                str(receipts_dir),
                "--policy-trust-bundle-trust-root-config",
                str(root_config_path),
            ]
        )
        assert rc_no_trust == 2
        assert (
            "requires --policy-trust-bundle-trust-config"
            in capsys.readouterr().err
        )
        # 根配置签名者 active 但 trust config 缺失也可单独触发 root config requires trust config。
        rc_no_trust2 = set_verifier.main(
            base_with_sig
            + [
                "--policy-trust-bundle-trust-config",
                "",
                "--policy-trust-bundle-trust-root-config",
                str(root_config_path),
            ]
        )
        assert rc_no_trust2 == 2
        capsys.readouterr()

        # 接收端 CLI 参数组合校验（退出码 2）。
        base_receiver_cli = [
            "--ledger",
            str(tmp_path / "cli_ledger.jsonl"),
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--public-key",
            str(sender["public_path"]),
        ]
        common_receiver_cli = base_receiver_cli + [
            "--witness-set-config",
            str(config_path),
            "--witness-set-policy",
            str(policy_path),
            "--witness-set-policy-trust-config",
            str(policy_trust_path),
            "--witness-set-policy-trust-bundle",
            str(bundle_path),
            "--witness-set-policy-trust-bundle-trust-config",
            str(trust_path),
        ]
        # 无 witness-set-config 时任何新参数都拒绝。
        rc_no_wset = receiver.main(
            base_receiver_cli
            + [
                "--witness-set-policy-trust-bundle-trust-root-config",
                str(root_config_path),
            ]
        )
        assert rc_no_wset == 2
        assert "require --witness-set-config" in capsys.readouterr().err
        # root config 与旧式根公钥互斥。
        rc_r_combo = receiver.main(
            common_receiver_cli
            + [
                "--witness-set-policy-trust-bundle-trust-config-signature",
                str(signature_path),
                "--witness-set-policy-trust-bundle-trust-root-config",
                str(root_config_path),
                "--witness-set-policy-trust-bundle-trust-root-public-key",
                str(root_v1["public_path"]),
            ]
        )
        assert rc_r_combo == 2
        assert "cannot be combined" in capsys.readouterr().err
        # root config 缺签名。
        rc_r_no_sig = receiver.main(
            common_receiver_cli
            + [
                "--witness-set-policy-trust-bundle-trust-root-config",
                str(root_config_path),
            ]
        )
        assert rc_r_no_sig == 2
        assert (
            "requires --witness-set-policy-trust-bundle-trust-config-signature"
            in capsys.readouterr().err
        )
        # require active 无根来源。
        rc_r_no_root = receiver.main(
            common_receiver_cli
            + [
                "--witness-set-policy-trust-bundle-trust-config-signature",
                str(signature_path),
                "--require-active-witness-set-policy-trust-bundle-trust-root",
            ]
        )
        assert rc_r_no_root == 2
        assert (
            "requires --witness-set-policy-trust-bundle-trust-root-public-key or "
            "--witness-set-policy-trust-bundle-trust-root-config"
            in capsys.readouterr().err
        )
        # root config 缺 trust config。
        rc_r_no_trust = receiver.main(
            base_receiver_cli
            + [
                "--witness-set-config",
                str(config_path),
                "--witness-set-policy-trust-bundle-trust-root-config",
                str(root_config_path),
            ]
        )
        assert rc_r_no_trust == 2
        assert (
            "requires --witness-set-policy-trust-bundle-trust-config"
            in capsys.readouterr().err
        )
        # 缺少签名只有根配置参数 -> 签名需根提示兼容新选项。
        rc_r_sig_no_root = receiver.main(
            common_receiver_cli
            + [
                "--witness-set-policy-trust-bundle-trust-config-signature",
                str(signature_path),
            ]
        )
        assert rc_r_sig_no_root == 2
        assert (
            "requires --witness-set-policy-trust-bundle-trust-root-public-key or "
            "--witness-set-policy-trust-bundle-trust-root-config"
            in capsys.readouterr().err
        )
    finally:
        for server, thread in started:
            _stop_server(server, thread)