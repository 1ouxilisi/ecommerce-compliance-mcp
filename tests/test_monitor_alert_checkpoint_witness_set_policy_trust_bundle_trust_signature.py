"""v0.5.54–v0.5.55 信任集信封签名密钥信任根离线签名、根公钥钉扎与根公钥策略配置测试。"""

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
from sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config import (  # noqa: E402
    main as trust_config_signer_main,
)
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


def _signed_trust_config(
    trust_path: Path, root_key: dict[str, Any]
) -> dict[str, Any]:
    return receiver.build_witness_set_policy_trust_bundle_trust_config_signature(
        trust_path, root_key["private_key"], root_key["key_id"]
    )


def _trust_app(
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
    require_signed: bool = False,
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
        require_witness_set_policy_trust_bundle_trust_signature=require_signed,
    )


def test_trust_config_signature_schema_build_verify_rotation_and_failures(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    trust_bundle_key = _key_bundle(tmp_path, "trust_bundle_key")
    trust_path = _bundle_trust_doc(
        tmp_path, "bundle_trust.json", trust_bundle_key
    )
    trust = receiver.load_witness_set_policy_trust_bundle_trust_config(trust_path)
    root_v1 = _key_bundle(tmp_path, "trust_root_v1")
    root_v2 = _key_bundle(tmp_path, "trust_root_v2")
    unknown_root = _key_bundle(tmp_path, "trust_root_unknown")

    signature_doc = _signed_trust_config(trust_path, root_v1)
    assert signature_doc["signature_version"] == 1
    assert signature_doc["signature_type"] == (
        receiver.WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_TYPE
    )
    assert signature_doc["trust_config_sha256"] == trust["config_sha256"]
    assert signature_doc["signer_key_id"] == root_v1["key_id"]
    assert signature_doc["signature_algorithm"] == "ed25519"
    assert len(receiver.base64.b64decode(signature_doc["signature"])) == 64

    roots = receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys(
        [root_v1["public_path"]]
    )
    assert roots["key_count"] == 1
    assert roots["key_ids"] == [root_v1["key_id"]]
    ok = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, signature_doc, roots, require_signature=True
    )
    assert ok["configured"] is True
    assert ok["valid"] is True
    assert ok["signature_valid"] is True
    assert ok["trust_config_sha256_matches"] is True
    assert ok["signer_trusted"] is True
    assert ok["signer_key_id"] == root_v1["key_id"]
    assert ok["root_key_id"] == root_v1["key_id"]
    assert ok["trust_root_key_count"] == 1
    assert ok["signature_sha256"] == monitor._sha256_doc(signature_doc)
    assert ok["errors"] == []

    # 多根公钥轮换：v2 签发，钉扎 [v1, v2] 通过；仅钉扎 v1 时 untrusted。
    sig_v2 = _signed_trust_config(trust_path, root_v2)
    both_roots = receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys(
        [root_v1["public_path"], root_v2["public_path"]]
    )
    assert both_roots["key_count"] == 2
    rotated = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, sig_v2, both_roots, require_signature=True
    )
    assert rotated["valid"] is True
    assert rotated["root_key_id"] == root_v2["key_id"]
    assert rotated["trust_root_key_count"] == 2
    untrusted = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, sig_v2, roots
    )
    assert untrusted["valid"] is False
    assert untrusted["signer_trusted"] is False
    assert any(
        f"signer root key is not trusted: {root_v2['key_id']}" in item
        for item in untrusted["errors"]
    )
    unknown_sig = _signed_trust_config(trust_path, unknown_root)
    unknown_rep = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, unknown_sig, both_roots
    )
    assert unknown_rep["valid"] is False
    assert any("signer root key is not trusted" in item for item in unknown_rep["errors"])

    # 信任根被替换为另一份同结构信任根 -> 摘要绑定失配。
    other_bundle_key = _key_bundle(tmp_path, "other_bundle_key")
    other_trust_path = _bundle_trust_doc(
        tmp_path, "bundle_trust_other.json", other_bundle_key
    )
    other_trust = receiver.load_witness_set_policy_trust_bundle_trust_config(
        other_trust_path
    )
    digest_mismatch = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            other_trust, signature_doc, roots
        )
    )
    assert digest_mismatch["valid"] is False
    assert digest_mismatch["signature_valid"] is True
    assert digest_mismatch["trust_config_sha256_matches"] is False
    assert any("trust_config_sha256 does not match" in item for item in digest_mismatch["errors"])

    # 篡改摘要/签名/签名者 ID 均失败。
    tampered_doc = dict(signature_doc)
    tampered_doc["trust_config_sha256"] = "0" * 64
    tampered = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, tampered_doc, roots
    )
    assert tampered["valid"] is False
    assert tampered["signature_valid"] is False
    assert tampered["trust_config_sha256_matches"] is False
    tampered_sig = dict(signature_doc)
    tampered_sig["signature"] = receiver.base64.b64encode(b"\x00" * 64).decode("ascii")
    bad_sig = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
        trust, tampered_sig, roots
    )
    assert bad_sig["valid"] is False
    assert bad_sig["signature_valid"] is False
    assert any("signature invalid" in item for item in bad_sig["errors"])

    # 缺失签名/根公钥、require 语义。
    missing_default = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust, None, None
        )
    )
    assert missing_default["configured"] is False
    assert missing_default["valid"] is True
    assert missing_default["signature_valid"] is None
    missing_required = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust, None, None, require_signature=True
        )
    )
    assert missing_required["valid"] is False
    assert any("signature is required" in item for item in missing_required["errors"])
    missing_root = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust, signature_doc, None, require_signature=True
        )
    )
    assert missing_root["valid"] is False
    assert any("requires trust root public key" in item for item in missing_root["errors"])
    root_without_sig = (
        receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
            trust, None, roots
        )
    )
    assert root_without_sig["valid"] is False
    assert any("requires trust config signature" in item for item in root_without_sig["errors"])

    # 结构校验与公钥加载非法输入。
    malformed = []
    bad = copy.deepcopy(signature_doc)
    bad["extra"] = True
    malformed.append((bad, "unexpected fields: extra"))
    bad = copy.deepcopy(signature_doc)
    bad["signature_version"] = 2
    malformed.append((bad, "unsupported .*signature_version"))
    bad = copy.deepcopy(signature_doc)
    bad["signature_type"] = "other"
    malformed.append((bad, "unsupported .*signature_type"))
    bad = copy.deepcopy(signature_doc)
    bad["trust_config_sha256"] = "xyz"
    malformed.append((bad, "trust_config_sha256"))
    bad = copy.deepcopy(signature_doc)
    bad["signature_algorithm"] = "rsa"
    malformed.append((bad, "signature_algorithm must be ed25519"))
    bad = copy.deepcopy(signature_doc)
    bad["signature"] = "!!!not-base64!!!"
    malformed.append((bad, "must be valid base64"))
    bad = copy.deepcopy(signature_doc)
    bad["signature"] = receiver.base64.b64encode(b"short").decode("ascii")
    malformed.append((bad, "must decode to 64 bytes"))
    for doc, message in malformed:
        with pytest.raises(ValueError, match=message):
            receiver.validate_witness_set_policy_trust_bundle_trust_config_signature(
                doc
            )

    with pytest.raises(ValueError, match="duplicate .*root public key id"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys(
            [root_v1["public_path"], root_v1["public_path"]]
        )
    with pytest.raises(ValueError, match="non-empty list"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys([])

    # 独立签名 CLI 输出与直接构造一致，可被验证。
    out_path = tmp_path / "trust_signature_cli.json"
    rc = trust_config_signer_main(
        [
            "--trust-config",
            str(trust_path),
            "--private-key",
            str(root_v1["private_path"]),
            "--out",
            str(out_path),
        ]
    )
    assert rc == 0
    loaded = receiver.load_witness_set_policy_trust_bundle_trust_config_signature(
        out_path
    )
    assert loaded == signature_doc
    assert (
        receiver.witness_set_policy_trust_bundle_trust_config_signature_sha256(
            loaded
        )
        == monitor._sha256_doc(signature_doc)
    )
    rc_bad = trust_config_signer_main(
        [
            "--trust-config",
            str(tmp_path / "missing.json"),
            "--private-key",
            str(root_v1["private_path"]),
        ]
    )
    assert rc_bad == 2
    capsys.readouterr()


def test_receiver_signed_trust_config_startup_health_and_fail_closed(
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
    untrusted_root = _key_bundle(tmp_path, "root_untrusted")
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
            "frame-pilot-v554-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-27T09:00:00Z",
        )
        policy_trust_path = _trust_doc(
            tmp_path, policy_active, policy_previous
        )
        policy_trust = receiver.load_witness_set_policy_trust_config(policy_trust_path)
        trust_path = _bundle_trust_doc(
            tmp_path, "bundle_trust.json", bundle_new, previous=bundle_old
        )
        trust = receiver.load_witness_set_policy_trust_bundle_trust_config(trust_path)
        signature_old_path = tmp_path / "trust_signature_old.json"
        signature_old = _signed_trust_config(trust_path, root_v1)
        signature_old_path.write_text(
            json.dumps(signature_old, ensure_ascii=False), encoding="utf-8"
        )
        signature_new = _signed_trust_config(trust_path, root_v2)
        root_v1_keys = receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys(
            [root_v1["public_path"]]
        )
        both_root_keys = receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys(
            [root_v1["public_path"], root_v2["public_path"]]
        )
        ledger = tmp_path / "ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v554-seq1", 1, bundle_new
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
        app = _trust_app(
            **common,
            trust_signature=signature_old,
            trust_root_keys=root_v1_keys,
            require_signed=True,
        )
        status, health = app.health()
        assert status == 200
        assert health["service_version"] == "0.5.62"
        assert health["witness_set_policy_trust_bundle_valid"] is True
        assert (
            health["witness_set_policy_trust_bundle_trust_config_signed"] is True
        )
        assert (
            health[
                "witness_set_policy_trust_bundle_trust_config_signature_required"
            ]
            is True
        )
        assert (
            health["witness_set_policy_trust_bundle_trust_config_signer_key_id"]
            == root_v1["key_id"]
        )
        assert health[
            "witness_set_policy_trust_bundle_trust_config_signature_sha256"
        ] == monitor._sha256_doc(signature_old)
        assert (
            health["witness_set_policy_trust_bundle_trust_root_key_count"] == 1
        )
        assert health["witness_set_policy_trust_bundle_trust_root_key_ids"] == [
            root_v1["key_id"]
        ]
        summary = health["witness_set_policy_trust_bundle"]
        assert summary["trust_config_signature_configured"] is True
        assert summary["trust_config_signature_required"] is True
        assert summary["trust_config_signature_valid"] is True
        assert summary["trust_config_signature_trusted"] is True
        assert summary["trust_config_signer_key_id"] == root_v1["key_id"]
        assert (
            summary["trust_config_signature_trust_config_sha256_matches"] is True
        )
        assert summary["trust_config_signature_sha256"] == monitor._sha256_doc(
            signature_old
        )

        # 钉扎双根公钥时 v2 签名通过，并暴露 root_key_ids 与 signer_key_id。
        app_rotated = _trust_app(
            **common,
            trust_signature=signature_new,
            trust_root_keys=both_root_keys,
            require_signed=True,
        )
        rotated_summary = app_rotated.health()[1][
            "witness_set_policy_trust_bundle"
        ]
        assert rotated_summary["trust_config_signature_valid"] is True
        assert rotated_summary["trust_config_signer_key_id"] == root_v2["key_id"]
        assert rotated_summary["trust_root_key_count"] == 2
        assert rotated_summary["trust_root_key_ids"] == sorted(
            [root_v1["key_id"], root_v2["key_id"]]
        )

        state_path = Path(common["trust_bundle_state"])
        state_bytes = state_path.read_bytes()

        # 未提供签名且 require=True 失败关闭。
        with pytest.raises(ValueError, match="signature is required"):
            _trust_app(
                **common,
                trust_signature=None,
                trust_root_keys=None,
                require_signed=True,
            )
        # 未提供签名且 require=False 仍兼容（signed=False）。
        compat = _trust_app(
            **common,
            trust_signature=None,
            trust_root_keys=None,
            require_signed=False,
        )
        compat_health = compat.health()[1]
        assert compat_health["witness_set_policy_trust_bundle_trust_config_signed"] is False
        assert (
            compat_health["witness_set_policy_trust_bundle"]["trust_config_signature_valid"]
            is None
        )

        # 签名由未钉扎根密钥签发 -> untrusted 失败关闭。
        untrusted_sig = _signed_trust_config(trust_path, untrusted_root)
        with pytest.raises(ValueError, match="signer root key is not trusted"):
            _trust_app(
                **common,
                trust_signature=untrusted_sig,
                trust_root_keys=root_v1_keys,
                require_signed=True,
            )
        # 签名文档被篡改 -> signature invalid 失败关闭。
        tampered_sig = dict(signature_old)
        tampered_sig["signature"] = receiver.base64.b64encode(b"\x00" * 64).decode(
            "ascii"
        )
        with pytest.raises(ValueError, match="signature invalid"):
            _trust_app(
                **common,
                trust_signature=tampered_sig,
                trust_root_keys=root_v1_keys,
                require_signed=True,
            )
        # 信任根文件被替换后旧签名摘要不匹配 -> 失败关闭。
        other_trust_path = tmp_path / "bundle_trust_other.json"
        other_trust = receiver.load_witness_set_policy_trust_bundle_trust_config(
            _bundle_trust_doc(tmp_path, "bundle_trust_other.json", bundle_old)
        )
        with pytest.raises(ValueError, match="trust_config_sha256 does not match"):
            _trust_app(
                **{**common, "trust_bundle_trust": other_trust},
                trust_signature=signature_old,
                trust_root_keys=root_v1_keys,
                require_signed=True,
            )
        # 缺少根公钥或签名 -> 参数组合错误。
        with pytest.raises(ValueError, match="requires trust root public key"):
            _trust_app(
                **common,
                trust_signature=signature_old,
                trust_root_keys=None,
                require_signed=True,
            )
        with pytest.raises(ValueError, match="requires trust config signature"):
            _trust_app(
                **common,
                trust_signature=None,
                trust_root_keys=root_v1_keys,
                require_signed=True,
            )
        # 以上失败都不污染 bundle 序列状态。
        assert state_path.read_bytes() == state_bytes
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_receiver_cli_validation_and_offline_verifier_signed_trust_config(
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
            "frame-pilot-v554-cli-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-27T09:20:00Z",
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
        roots = receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys(
            [root_v1["public_path"]]
        )
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v554-cli-seq1", 1, bundle_key
        )
        bundle_path = tmp_path / "bundle.json"
        bundle_path.write_text(
            json.dumps(bundle, ensure_ascii=False), encoding="utf-8"
        )
        ledger = tmp_path / "ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        receipts_dir = tmp_path / "receipts"
        app = _trust_app(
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
            trust_root_keys=roots,
            require_signed=True,
        )
        env = _envelope(tmp_path, sender, "v554-trust-config-sig")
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
            str(bundle_path),
            "--policy-trust-bundle-trust-config",
            str(trust_path),
            "--policy-trust-bundle-trust-config-signature",
            str(signature_path),
            "--policy-trust-bundle-trust-root-public-key",
            str(root_v1["public_path"]),
        ]
        out_ok = tmp_path / "verify_signed_ok.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--require-signed-policy-trust-bundle-trust-config",
                "--require-active-policy-trust-bundle-signer",
                "--out",
                str(out_ok),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        ok_rep = json.loads(out_ok.read_text(encoding="utf-8"))
        assert ok_rep["valid"] is True
        assert ok_rep["policy_trust_bundle_trust_config_signature_configured"] is True
        assert ok_rep["policy_trust_bundle_trust_config_signature_required"] is True
        assert ok_rep["policy_trust_bundle_trust_config_signature_valid"] is True
        assert (
            ok_rep[
                "policy_trust_bundle_trust_config_signature_trust_config_sha256_matches"
            ]
            is True
        )
        assert (
            ok_rep["policy_trust_bundle_trust_config_signature_signer_key_id"]
            == root_v1["key_id"]
        )
        assert ok_rep["policy_trust_bundle_trust_config_signature_trusted"] is True
        assert (
            ok_rep["policy_trust_bundle_trust_config_signature_sha256"]
            == monitor._sha256_doc(signature_doc)
        )
        assert ok_rep["policy_trust_bundle_trust_config_trust_root_key_count"] == 1
        assert ok_rep["policy_trust_bundle_trust_config_trust_root_key_ids"] == [
            root_v1["key_id"]
        ]
        assert ok_rep["policy_trust_bundle_trust_config_signature_file"] == str(
            signature_path
        )
        assert ok_rep["policy_trust_bundle_trust_root_public_key_ids"] == [
            root_v1["key_id"]
        ]
        assert ok_rep["policy_trust_bundle_trust_config_signature_report"][
            "valid"
        ] is True
        capsys.readouterr()

        base_no_sig = base_cmd[:-4]
        # 缺少签名但使用 require -> 参数校验失败退出码 2。
        rc_missing_require = set_verifier.main(
            base_no_sig + ["--require-signed-policy-trust-bundle-trust-config"]
        )
        assert rc_missing_require == 2
        assert "requires --policy-trust-bundle-trust-config-signature" in capsys.readouterr().err
        # 只给签名不给根公钥 -> 退出码 2。
        rc_no_root = set_verifier.main(
            base_no_sig
            + [
                "--policy-trust-bundle-trust-config-signature",
                str(signature_path),
            ]
        )
        assert rc_no_root == 2
        err = capsys.readouterr().err
        assert "requires --policy-trust-bundle-trust-root-public-key" in err
        # 根公钥路径为空 -> 退出码 2。
        rc_empty_root = set_verifier.main(
            base_no_sig
            + [
                "--policy-trust-bundle-trust-config-signature",
                str(signature_path),
                "--policy-trust-bundle-trust-root-public-key",
                "",
            ]
        )
        assert rc_empty_root == 2
        capsys.readouterr()
        # 未提供签名但未 require -> 兼容通过，签名字段为 configured=False。
        out_compat = tmp_path / "verify_signed_compat.json"
        rc_compat = set_verifier.main(base_no_sig + ["--out", str(out_compat)])
        assert rc_compat == 0, capsys.readouterr().err
        compat_rep = json.loads(out_compat.read_text(encoding="utf-8"))
        assert compat_rep["policy_trust_bundle_trust_config_signature_configured"] is False
        assert (
            compat_rep["policy_trust_bundle_trust_config_signature_valid"] is None
        )
        capsys.readouterr()

        # 未钉扎根公钥（v2 签发但只钉扎 v1）-> 退出码 1，报告 untrusted。
        signature_v2 = _signed_trust_config(trust_path, root_v2)
        signature_v2_path = tmp_path / "trust_signature_v2.json"
        signature_v2_path.write_text(
            json.dumps(signature_v2, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        out_untrusted = tmp_path / "verify_signed_untrusted.json"
        untrusted_cmd = base_no_sig + [
            "--policy-trust-bundle-trust-config-signature",
            str(signature_v2_path),
            "--policy-trust-bundle-trust-root-public-key",
            str(root_v1["public_path"]),
        ]
        rc_untrusted = set_verifier.main(
            untrusted_cmd
            + [
                "--require-signed-policy-trust-bundle-trust-config",
                "--out",
                str(out_untrusted),
            ]
        )
        assert rc_untrusted == 1
        untrusted_rep = json.loads(out_untrusted.read_text(encoding="utf-8"))
        assert untrusted_rep["valid"] is False
        assert (
            untrusted_rep["policy_trust_bundle_trust_config_signature_valid"]
            is False
        )
        assert (
            untrusted_rep["policy_trust_bundle_trust_config_signature_trusted"]
            is False
        )
        assert any(
            "signer root key is not trusted" in item
            for item in untrusted_rep[
                "policy_trust_bundle_trust_config_signature_report"
            ]["errors"]
        )
        capsys.readouterr()

        # 篡改签名文档 -> 退出码 1。
        tampered_sig = dict(signature_doc)
        tampered_sig["signature"] = receiver.base64.b64encode(b"\x11" * 64).decode(
            "ascii"
        )
        tampered_path = tmp_path / "trust_signature_tampered.json"
        tampered_path.write_text(
            json.dumps(tampered_sig, ensure_ascii=False), encoding="utf-8"
        )
        out_tampered = tmp_path / "verify_signed_tampered.json"
        tampered_cmd = base_no_sig + [
            "--policy-trust-bundle-trust-config-signature",
            str(tampered_path),
            "--policy-trust-bundle-trust-root-public-key",
            str(root_v1["public_path"]),
        ]
        rc_tampered = set_verifier.main(
            tampered_cmd + ["--out", str(out_tampered)]
        )
        assert rc_tampered == 1
        tampered_rep = json.loads(out_tampered.read_text(encoding="utf-8"))
        assert tampered_rep["valid"] is False
        assert (
            tampered_rep["policy_trust_bundle_trust_config_signature_valid"]
            is False
        )
        capsys.readouterr()

        # 签名文档结构非法 -> 退出码 2。
        malformed_path = tmp_path / "trust_signature_malformed.json"
        malformed_path.write_text(
            json.dumps({"signature_version": 1}, ensure_ascii=False),
            encoding="utf-8",
        )
        malformed_cmd = base_no_sig + [
            "--policy-trust-bundle-trust-config-signature",
            str(malformed_path),
            "--policy-trust-bundle-trust-root-public-key",
            str(root_v1["public_path"]),
        ]
        rc_malformed = set_verifier.main(malformed_cmd)
        assert rc_malformed == 2
        capsys.readouterr()

        # 接收端 CLI 参数组合非法 -> 退出码 2。
        base_receiver_cli = [
            "--ledger",
            str(tmp_path / "cli_ledger.jsonl"),
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--public-key",
            str(sender["public_path"]),
        ]
        assert (
            receiver.main(
                base_receiver_cli
                + [
                    "--witness-set-policy-trust-bundle-trust-config-signature",
                    str(signature_path),
                ]
            )
            == 2
        )
        err = capsys.readouterr().err
        assert "--witness-set-config" in err or "requires --witness-set-config" in err

        common_receiver_cli = base_receiver_cli + [
            "--witness-set-config",
            str(config_path),
            "--witness-set-policy",
            str(policy_path),
            "--witness-set-policy-trust-config",
            str(policy_trust_path),
            "--witness-set-policy-trust-bundle",
            str(bundle_path),
        ]
        # 没有 trust config 却传 trust signature -> 参数错误。
        assert (
            receiver.main(
                common_receiver_cli
                + [
                    "--witness-set-policy-trust-bundle-public-key",
                    str(bundle_key["public_path"]),
                    "--witness-set-policy-trust-bundle-trust-config-signature",
                    str(signature_path),
                    "--witness-set-policy-trust-bundle-trust-root-public-key",
                    str(root_v1["public_path"]),
                ]
            )
            == 2
        )
        err = capsys.readouterr().err
        assert "requires --witness-set-policy-trust-bundle-trust-config" in err
        # 只给签名不给根公钥 -> 参数错误。
        assert (
            receiver.main(
                common_receiver_cli
                + [
                    "--witness-set-policy-trust-bundle-trust-config",
                    str(trust_path),
                    "--witness-set-policy-trust-bundle-trust-config-signature",
                    str(signature_path),
                ]
            )
            == 2
        )
        err = capsys.readouterr().err
        assert "requires --witness-set-policy-trust-bundle-trust-root-public-key" in err
        # 只给根公钥不给签名 -> 参数错误。
        assert (
            receiver.main(
                common_receiver_cli
                + [
                    "--witness-set-policy-trust-bundle-trust-config",
                    str(trust_path),
                    "--witness-set-policy-trust-bundle-trust-root-public-key",
                    str(root_v1["public_path"]),
                ]
            )
            == 2
        )
        err = capsys.readouterr().err
        assert "requires --witness-set-policy-trust-bundle-trust-config-signature" in err
        # require signed 但缺签名/根公钥 -> 参数错误。
        assert (
            receiver.main(
                common_receiver_cli
                + [
                    "--witness-set-policy-trust-bundle-trust-config",
                    str(trust_path),
                    "--require-signed-witness-set-policy-trust-bundle-trust-config",
                ]
            )
            == 2
        )
        err = capsys.readouterr().err
        assert "requires --witness-set-policy-trust-bundle-trust-config-signature" in err
    finally:
        for server, thread in started:
            _stop_server(server, thread)