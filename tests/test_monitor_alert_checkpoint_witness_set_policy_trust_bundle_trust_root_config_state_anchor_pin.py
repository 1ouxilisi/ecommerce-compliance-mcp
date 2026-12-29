"""v0.5.59 外部锚严格 active 根钥与部署级锚钉扎测试。"""

from __future__ import annotations

import json
import subprocess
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
from test_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state import (  # noqa: E402
    _chained_root_config_doc,
)
from test_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_signature import (  # noqa: E402
    _signed_trust_config,
)

SIGNER = (
    SCRIPTS
    / "sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor.py"
)


def test_anchor_pin_helper_strict_active_signature_and_signer_cli(
    tmp_path: Path,
) -> None:
    root_v1 = _key_bundle(tmp_path, "root_v1")
    root_v2 = _key_bundle(tmp_path, "root_v2")
    seq1_path = _chained_root_config_doc(
        tmp_path / "root_seq1.json",
        root_v1["key_id"],
        [
            {"key": root_v1, "status": "active"},
            {"key": root_v2, "status": "previous_public_only"},
        ],
        sequence=1,
    )
    root_seq1 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        seq1_path
    )
    seq2_path = _chained_root_config_doc(
        tmp_path / "root_seq2.json",
        root_v2["key_id"],
        [
            {"key": root_v2, "status": "active"},
            {"key": root_v1, "status": "previous_public_only"},
        ],
        sequence=2,
        previous_sha256=root_seq1["config_sha256"],
    )
    root_seq2 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        seq2_path
    )
    v1_key, v1_id = monitor._load_ed25519_signing_key(
        root_v1["private_path"], "v559 anchor v1"
    )
    v2_key, v2_id = monitor._load_ed25519_signing_key(
        root_v2["private_path"], "v559 anchor v2"
    )
    legacy_anchor, legacy_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1, v1_key, v1_id, updated_at="2026-12-27T13:00:00Z"
        )
    )
    anchor1, anchor1_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1,
            v1_key,
            v1_id,
            updated_at="2026-12-27T13:01:00Z",
            anchor_sequence=1,
        )
    )
    anchor2, anchor2_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq2,
            v2_key,
            v2_id,
            updated_at="2026-12-27T13:02:00Z",
            anchor_sequence=2,
            previous_anchor=anchor1,
        )
    )

    # 钉扎辅助函数矩阵：unconfigured / 缺失锚 / 未链接锚 / 最低序号 / 摘要精确匹配 / 双条件。
    unconfigured = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
        None
    )
    assert unconfigured["configured"] is False
    assert unconfigured["valid"] is True
    missing = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
        None, min_sequence=1
    )
    assert missing["configured"] is True
    assert missing["valid"] is False
    assert any("anchor is required for anchor pin" in e for e in missing["errors"])
    unchained = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
        legacy_anchor, min_sequence=1
    )
    assert unchained["valid"] is False
    assert unchained["anchor_chained"] is False
    assert any("anchor pin requires chained anchor" in e for e in unchained["errors"])
    ok = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
        anchor1,
        min_sequence=1,
        expect_sha256=anchor1["anchor_sha256"],
    )
    assert ok["valid"] is True
    assert ok["configured"] is True
    assert ok["anchor_chained"] is True
    assert ok["anchor_sequence"] == 1
    assert ok["min_sequence_satisfied"] is True
    assert ok["sha256_matches"] is True
    low = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
        anchor1, min_sequence=2
    )
    assert low["valid"] is False
    assert low["min_sequence_satisfied"] is False
    assert any("below configured minimum: 1 < 2" in e for e in low["errors"])
    bad_sha = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
        anchor1, expect_sha256="0" * 64
    )
    assert bad_sha["valid"] is False
    assert bad_sha["sha256_matches"] is False
    assert any(
        "anchor sha256 does not match configured expect sha256" in e
        for e in bad_sha["errors"]
    )
    with pytest.raises(ValueError, match="positive integer"):
        receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
            anchor1, min_sequence=0
        )
    with pytest.raises(ValueError, match="positive integer"):
        receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
            anchor1, min_sequence=True
        )
    with pytest.raises(ValueError, match="64 lowercase hex characters"):
        receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
            anchor1, expect_sha256="A" * 64
        )

    # 严格 active 根钥覆盖外部锚验签：previous 根钥签发的旧锚仅在非严格模式通过。
    prev_allowed = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor1, anchor1_sig, root_seq2
    )
    assert prev_allowed["valid"] is True
    assert prev_allowed["signer_root_status"] == "previous_public_only"
    prev_rejected = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor1, anchor1_sig, root_seq2, require_active_root=True
    )
    assert prev_rejected["valid"] is False
    assert any(
        "signer root key is not active" in e for e in prev_rejected["errors"]
    )
    active_ok = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor2, anchor2_sig, root_seq2, require_active_root=True
    )
    assert active_ok["valid"] is True
    assert active_ok["signer_root_status"] == "active"
    assert active_ok["signer_root_active"] is True
    assert legacy_sig["signature"]

    def run_signer(args: list[str]) -> int:
        return subprocess.run(
            [sys.executable, str(SIGNER), *args],
            capture_output=True,
            text=True,
            check=False,
        ).returncode

    # 签发 CLI --require-active-root：拒绝 previous 根钥，接受 active 根钥。
    anchor1_path = tmp_path / "anchor1.json"
    anchor1_path.write_text(json.dumps(anchor1), encoding="utf-8")
    prev_out = tmp_path / "prev_anchor.json"
    prev_sig_out = tmp_path / "prev_anchor_sig.json"
    rc_prev = run_signer(
        [
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v1["private_path"]),
            "--anchor-out",
            str(prev_out),
            "--signature-out",
            str(prev_sig_out),
            "--anchor-sequence",
            "2",
            "--previous-anchor",
            str(anchor1_path),
            "--require-active-root",
        ]
    )
    assert rc_prev == 2
    assert not prev_out.exists()
    active_out = tmp_path / "active_anchor.json"
    active_sig_out = tmp_path / "active_anchor_sig.json"
    rc_active = run_signer(
        [
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v2["private_path"]),
            "--anchor-out",
            str(active_out),
            "--signature-out",
            str(active_sig_out),
            "--anchor-sequence",
            "2",
            "--previous-anchor",
            str(anchor1_path),
            "--require-active-root",
        ]
    )
    assert rc_active == 0
    assert active_out.exists() and active_sig_out.exists()


def test_receiver_and_offline_cli_anchor_pin_and_strict_active_end_to_end(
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
            "frame-pilot-v559-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-27T13:10:00Z",
        )
        policy_path = tmp_path / "policy.json"
        policy_path.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
        policy_trust_path = _trust_doc(tmp_path, policy_active, policy_previous)
        policy_trust = receiver.load_witness_set_policy_trust_config(policy_trust_path)
        trust_path = _bundle_trust_doc(tmp_path, "bundle_trust.json", bundle_key)
        trust = receiver.load_witness_set_policy_trust_bundle_trust_config(trust_path)
        seq1_root_path = _chained_root_config_doc(
            tmp_path / "root_seq1.json",
            root_v1["key_id"],
            [
                {"key": root_v1, "status": "active"},
                {"key": root_v2, "status": "previous_public_only"},
            ],
            sequence=1,
        )
        root_seq1 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            seq1_root_path
        )
        seq2_root_path = _chained_root_config_doc(
            tmp_path / "root_seq2.json",
            root_v2["key_id"],
            [
                {"key": root_v2, "status": "active"},
                {"key": root_v1, "status": "previous_public_only"},
            ],
            sequence=2,
            previous_sha256=root_seq1["config_sha256"],
        )
        root_seq2 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            seq2_root_path
        )
        v1_key, v1_id = monitor._load_ed25519_signing_key(
            root_v1["private_path"], "v559 receiver anchor v1"
        )
        v2_key, v2_id = monitor._load_ed25519_signing_key(
            root_v2["private_path"], "v559 receiver anchor v2"
        )
        anchor1, anchor1_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_seq1,
                v1_key,
                v1_id,
                updated_at="2026-12-27T13:15:00Z",
                anchor_sequence=1,
            )
        )
        anchor2, anchor2_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_seq2,
                v2_key,
                v2_id,
                updated_at="2026-12-27T13:16:00Z",
                anchor_sequence=2,
                previous_anchor=anchor1,
            )
        )
        anchor1_path = tmp_path / "anchor1.json"
        anchor1_sig_path = tmp_path / "anchor1_sig.json"
        anchor2_path = tmp_path / "anchor2.json"
        anchor2_sig_path = tmp_path / "anchor2_sig.json"
        anchor1_path.write_text(json.dumps(anchor1), encoding="utf-8")
        anchor1_sig_path.write_text(json.dumps(anchor1_sig), encoding="utf-8")
        anchor2_path.write_text(json.dumps(anchor2), encoding="utf-8")
        anchor2_sig_path.write_text(json.dumps(anchor2_sig), encoding="utf-8")
        sig_v1 = _signed_trust_config(trust_path, root_v1)
        sig_v2 = _signed_trust_config(trust_path, root_v2)
        (tmp_path / "sig_v2.json").write_text(
            json.dumps(sig_v2, ensure_ascii=False), encoding="utf-8"
        )
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v559-cli", 1, bundle_key
        )
        bundle_path = tmp_path / "bundle.json"
        bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")

        def make_app(
            *,
            suffix: str,
            trust_signature: dict[str, Any],
            trust_root_config: dict[str, Any],
            root_state: Path,
            anchor_doc: dict[str, Any],
            anchor_sig: dict[str, Any],
            require_active_root: bool = True,
            min_sequence: int | None = None,
            expect_sha256: str | None = None,
            anchor_state: Path | None = None,
        ) -> receiver.AlertReceiverApp:
            public_key, public_key_id = anchor.load_log_public_key(
                sender["public_path"]
            )
            receipt_key, receipt_key_id = monitor._load_ed25519_signing_key(
                receipt_keys["private_path"], "v559 alert receipt"
            )
            return receiver.AlertReceiverApp(
                public_key=public_key,
                public_key_id=public_key_id,
                receipt_key=receipt_key,
                receipt_key_id=receipt_key_id,
                ledger_path=tmp_path / f"ledger_{suffix}.jsonl",
                checkpoint_path=tmp_path / f"ledger_{suffix}.jsonl.checkpoint.json",
                witness_set=witness_set,
                witness_receipt_dir=tmp_path / f"receipts_{suffix}",
                witness_set_policy=policy,
                witness_set_policy_trust=policy_trust,
                witness_set_policy_state=tmp_path / f"policy_state_{suffix}.json",
                witness_set_policy_trust_bundle=bundle,
                witness_set_policy_trust_bundle_state=tmp_path / f"bundle_state_{suffix}.json",
                witness_set_policy_trust_bundle_trust=trust,
                witness_set_policy_trust_bundle_trust_signature=trust_signature,
                witness_set_policy_trust_bundle_trust_root_config=trust_root_config,
                witness_set_policy_trust_bundle_trust_root_state=root_state,
                witness_set_policy_trust_bundle_trust_root_state_anchor=anchor_doc,
                witness_set_policy_trust_bundle_trust_root_state_anchor_signature=anchor_sig,
                witness_set_policy_trust_bundle_trust_root_state_anchor_state=anchor_state,
                require_witness_set_policy_trust_bundle_trust_signature=True,
                require_active_witness_set_policy_trust_bundle_trust_root=require_active_root,
                witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence=min_sequence,
                witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256=expect_sha256,
            )

        # 接收端：seq1 + 链式锚 seq1，钉扎 min=1 与摘要匹配通过，并写入可观测字段。
        root_state_ok = tmp_path / "root_state_ok.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_ok, root_seq1
        )
        app_ok = make_app(
            suffix="ok",
            trust_signature=sig_v1,
            trust_root_config=root_seq1,
            root_state=root_state_ok,
            anchor_doc=anchor1,
            anchor_sig=anchor1_sig,
            min_sequence=1,
            expect_sha256=anchor1["anchor_sha256"],
        )
        health_ok = app_ok.health()[1]
        summary_ok = health_ok["witness_set_policy_trust_bundle"]
        assert summary_ok["trust_root_state_anchor_min_sequence_pin"] == 1
        assert (
            summary_ok["trust_root_state_anchor_expect_sha256_pin"]
            == anchor1["anchor_sha256"]
        )
        assert summary_ok["trust_root_state_anchor_pin_configured"] is True
        assert summary_ok["trust_root_state_anchor_pin_valid"] is True
        assert summary_ok["trust_root_state_anchor_pin_min_sequence_satisfied"] is True
        assert summary_ok["trust_root_state_anchor_pin_sha256_matches"] is True
        assert (
            summary_ok["trust_root_state_anchor_pin_report"]["anchor_sequence"] == 1
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_configured"
            ]
            is True
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_valid"
            ]
            is True
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence_pin"
            ]
            == 1
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256_pin"
            ]
            == anchor1["anchor_sha256"]
        )

        # 接收端钉扎失败：最低序号、摘要不匹配与未链接锚均在写入任何状态前失败关闭。
        root_state_fail = tmp_path / "root_state_fail.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_fail, root_seq1
        )
        root_state_fail_bytes = root_state_fail.read_bytes()
        with pytest.raises(ValueError, match="below configured minimum: 1 < 2"):
            make_app(
                suffix="low",
                trust_signature=sig_v1,
                trust_root_config=root_seq1,
                root_state=root_state_fail,
                anchor_doc=anchor1,
                anchor_sig=anchor1_sig,
                min_sequence=2,
            )
        assert root_state_fail.read_bytes() == root_state_fail_bytes
        assert not (tmp_path / "policy_state_low.json").exists()
        assert not (tmp_path / "bundle_state_low.json").exists()
        with pytest.raises(ValueError, match="does not match configured expect sha256"):
            make_app(
                suffix="badsha",
                trust_signature=sig_v1,
                trust_root_config=root_seq1,
                root_state=root_state_fail,
                anchor_doc=anchor1,
                anchor_sig=anchor1_sig,
                expect_sha256="0" * 64,
            )
        assert root_state_fail.read_bytes() == root_state_fail_bytes
        legacy_anchor, legacy_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_seq1,
                v1_key,
                v1_id,
                updated_at="2026-12-27T13:17:00Z",
            )
        )
        with pytest.raises(ValueError, match="anchor pin requires chained anchor"):
            make_app(
                suffix="unchained",
                trust_signature=sig_v1,
                trust_root_config=root_seq1,
                root_state=root_state_fail,
                anchor_doc=legacy_anchor,
                anchor_sig=legacy_sig,
                min_sequence=1,
            )
        assert not (tmp_path / "policy_state_unchained.json").exists()
        with pytest.raises(ValueError, match="positive integer"):
            make_app(
                suffix="badparam",
                trust_signature=sig_v1,
                trust_root_config=root_seq1,
                root_state=root_state_fail,
                anchor_doc=anchor1,
                anchor_sig=anchor1_sig,
                min_sequence=0,
            )
        with pytest.raises(ValueError, match="64 lowercase hex characters"):
            make_app(
                suffix="badparam2",
                trust_signature=sig_v1,
                trust_root_config=root_seq1,
                root_state=root_state_fail,
                anchor_doc=anchor1,
                anchor_sig=anchor1_sig,
                expect_sha256="G" * 64,
            )

        # 接收端严格 active：seq2 轮换后 previous 根钥签发的旧锚被拒；非严格模式仍兼容。
        root_state_rot = tmp_path / "root_state_rot.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_rot, root_seq1
        )
        rot_bytes = root_state_rot.read_bytes()
        with pytest.raises(ValueError, match="signer root key is not active"):
            make_app(
                suffix="strict",
                trust_signature=sig_v2,
                trust_root_config=root_seq2,
                root_state=root_state_rot,
                anchor_doc=anchor1,
                anchor_sig=anchor1_sig,
            )
        assert root_state_rot.read_bytes() == rot_bytes
        assert not (tmp_path / "policy_state_strict.json").exists()
        assert not (tmp_path / "bundle_state_strict.json").exists()
        app_compat = make_app(
            suffix="compat",
            trust_signature=sig_v2,
            trust_root_config=root_seq2,
            root_state=root_state_rot,
            anchor_doc=anchor1,
            anchor_sig=anchor1_sig,
            require_active_root=False,
        )
        summary_compat = app_compat.health()[1]["witness_set_policy_trust_bundle"]
        assert summary_compat["trust_root_config_sequence"] == 2
        assert summary_compat["trust_root_state_anchor_sequence"] == 1
        assert (
            summary_compat["trust_root_state_anchor_signer_root_status"]
            == "previous_public_only"
        )
        assert summary_compat["trust_root_state_anchor_valid"] is True
        assert summary_compat["trust_root_state_anchor_pin_configured"] is False
        assert summary_compat["trust_root_state_anchor_pin_valid"] is False
        # 轮换后用新 active 根钥签发的链式锚 seq2 通过严格模式，且满足 min=2 钉扎。
        app_chain = make_app(
            suffix="chain",
            trust_signature=sig_v2,
            trust_root_config=root_seq2,
            root_state=root_state_rot,
            anchor_doc=anchor2,
            anchor_sig=anchor2_sig,
            min_sequence=2,
            expect_sha256=anchor2["anchor_sha256"],
        )
        summary_chain = app_chain.health()[1]["witness_set_policy_trust_bundle"]
        assert summary_chain["trust_root_config_sequence"] == 2
        assert summary_chain["trust_root_state_anchor_sequence"] == 2
        assert summary_chain["trust_root_state_anchor_signer_root_status"] == "active"
        assert summary_chain["trust_root_state_anchor_pin_valid"] is True
        assert summary_chain["trust_root_state_anchor_pin_min_sequence_satisfied"] is True
        assert summary_chain["trust_root_state_anchor_pin_sha256_matches"] is True

        # 产生真实回执，供离线核验 CLI 使用。
        receipts_dir = tmp_path / "receipts_chain"
        env = _envelope(tmp_path, sender, "v559-anchor-pin")
        status, response = app_chain.process_request(
            "POST",
            "/v1/alert",
            _headers(env),
            json.dumps(env).encode("utf-8"),
        )
        assert status == 201
        assert response["witness_synced"] == 3
        checkpoint_path = tmp_path / "ledger_chain.jsonl.checkpoint.json"
        base = [
            "--config",
            str(config_path),
            "--receipts-dir",
            str(receipts_dir),
            "--receiver-public-key",
            str(receipt_keys["public_path"]),
            "--checkpoint",
            str(checkpoint_path),
            "--policy",
            str(policy_path),
            "--policy-trust-config",
            str(policy_trust_path),
            "--policy-trust-bundle",
            str(bundle_path),
            "--policy-trust-bundle-trust-config",
            str(trust_path),
            "--policy-trust-bundle-trust-config-signature",
            str(tmp_path / "sig_v2.json"),
            "--policy-trust-bundle-trust-root-config",
            str(seq2_root_path),
            "--policy-trust-bundle-trust-root-state",
            str(root_state_rot),
            "--policy-trust-bundle-trust-root-state-anchor",
            str(anchor2_path),
            "--policy-trust-bundle-trust-root-state-anchor-signature",
            str(anchor2_sig_path),
        ]
        # CLI strict active + pin 通过。
        out_ok = tmp_path / "verify_pin_ok.json"
        rc_ok = set_verifier.main(
            base
            + [
                "--require-active-policy-trust-bundle-trust-root",
                "--policy-trust-bundle-trust-root-state-anchor-min-sequence",
                "2",
                "--policy-trust-bundle-trust-root-state-anchor-expect-sha256",
                anchor2["anchor_sha256"],
                "--out",
                str(out_ok),
            ]
        )
        assert rc_ok == 0, capsys.readouterr().err
        ok = json.loads(out_ok.read_text(encoding="utf-8"))
        assert ok["valid"] is True
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_pin_configured"] is True
        )
        assert ok["policy_trust_bundle_trust_root_state_anchor_pin_valid"] is True
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_pin_min_sequence_satisfied"]
            is True
        )
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_pin_sha256_matches"]
            is True
        )
        # CLI 最低序号钉扎失败 -> 退出码 1。
        out_low = tmp_path / "verify_pin_low.json"
        rc_low = set_verifier.main(
            base
            + [
                "--policy-trust-bundle-trust-root-state-anchor-min-sequence",
                "3",
                "--out",
                str(out_low),
            ]
        )
        assert rc_low == 1
        low_rep = json.loads(out_low.read_text(encoding="utf-8"))
        assert low_rep["valid"] is False
        assert (
            low_rep[
                "policy_trust_bundle_trust_root_state_anchor_pin_min_sequence_satisfied"
            ]
            is False
        )
        assert any(
            "below configured minimum: 2 < 3" in e for e in low_rep["errors"]
        )
        # CLI 摘要钉扎失败 -> 退出码 1。
        out_sha = tmp_path / "verify_pin_sha.json"
        rc_sha = set_verifier.main(
            base
            + [
                "--policy-trust-bundle-trust-root-state-anchor-expect-sha256",
                "0" * 64,
                "--out",
                str(out_sha),
            ]
        )
        assert rc_sha == 1
        sha_rep = json.loads(out_sha.read_text(encoding="utf-8"))
        assert sha_rep["valid"] is False
        assert (
            sha_rep["policy_trust_bundle_trust_root_state_anchor_pin_sha256_matches"]
            is False
        )
        assert any(
            "anchor sha256 does not match configured expect sha256" in e
            for e in sha_rep["errors"]
        )
        # CLI 严格 active：seq2 下用 previous 根钥旧锚被拒 -> 退出码 1，报告标明 previous 状态。
        strict_base = [
            "--config",
            str(config_path),
            "--receipts-dir",
            str(receipts_dir),
            "--receiver-public-key",
            str(receipt_keys["public_path"]),
            "--checkpoint",
            str(checkpoint_path),
            "--policy",
            str(policy_path),
            "--policy-trust-config",
            str(policy_trust_path),
            "--policy-trust-bundle",
            str(bundle_path),
            "--policy-trust-bundle-trust-config",
            str(trust_path),
            "--policy-trust-bundle-trust-config-signature",
            str(tmp_path / "sig_v2.json"),
            "--policy-trust-bundle-trust-root-config",
            str(seq2_root_path),
            "--policy-trust-bundle-trust-root-state",
            str(root_state_rot),
            "--policy-trust-bundle-trust-root-state-anchor",
            str(anchor1_path),
            "--policy-trust-bundle-trust-root-state-anchor-signature",
            str(anchor1_sig_path),
        ]
        out_strict = tmp_path / "verify_strict_prev.json"
        rc_strict = set_verifier.main(
            strict_base
            + [
                "--require-active-policy-trust-bundle-trust-root",
                "--out",
                str(out_strict),
            ]
        )
        assert rc_strict == 1
        strict_rep = json.loads(out_strict.read_text(encoding="utf-8"))
        assert strict_rep["valid"] is False
        assert (
            strict_rep["policy_trust_bundle_trust_root_state_anchor_signer_root_status"]
            == "previous_public_only"
        )
        assert any(
            "signer root key is not active" in e for e in strict_rep["errors"]
        )
        # 同输入去掉严格 active 开关保持 v0.5.58 兼容 -> 退出码 0。
        rc_compat = set_verifier.main(strict_base + ["--out", str(tmp_path / "verify_compat.json")])
        assert rc_compat == 0
        compat_rep = json.loads((tmp_path / "verify_compat.json").read_text(encoding="utf-8"))
        assert compat_rep["valid"] is True
        assert (
            compat_rep["policy_trust_bundle_trust_root_state_anchor_signer_root_status"]
            == "previous_public_only"
        )
        capsys.readouterr()

        # CLI 参数非法/缺失依赖 -> 退出码 2。
        rc_missing_dep = set_verifier.main(
            [
                "--config",
                str(config_path),
                "--receipts-dir",
                str(receipts_dir),
                "--policy",
                str(policy_path),
                "--policy-trust-config",
                str(policy_trust_path),
                "--policy-trust-bundle",
                str(bundle_path),
                "--policy-trust-bundle-trust-config",
                str(trust_path),
                "--policy-trust-bundle-trust-config-signature",
                str(tmp_path / "sig_v2.json"),
                "--policy-trust-bundle-trust-root-config",
                str(seq2_root_path),
                "--policy-trust-bundle-trust-root-state-anchor-min-sequence",
                "2",
            ]
        )
        assert rc_missing_dep == 2
        capsys.readouterr()
        for bad_args in (
            ["--policy-trust-bundle-trust-root-state-anchor-min-sequence", "0"],
            ["--policy-trust-bundle-trust-root-state-anchor-min-sequence", "abc"],
            ["--policy-trust-bundle-trust-root-state-anchor-expect-sha256", "ABC"],
        ):
            rc_bad = set_verifier.main(base + bad_args)
            assert rc_bad == 2
            capsys.readouterr()

        # 接收端 CLI 参数非法/缺失依赖 -> 退出码 2，且不触碰状态文件。
        receiver_base = [
            "--listen",
            "127.0.0.1:0",
            "--public-key",
            str(sender["public_path"]),
            "--receipt-key",
            str(receipt_keys["private_path"]),
            "--ledger",
            str(tmp_path / "cli_ledger.jsonl"),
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
            "--witness-set-policy-trust-bundle-trust-config-signature",
            str(tmp_path / "sig_v2.json"),
            "--witness-set-policy-trust-bundle-trust-root-config",
            str(seq2_root_path),
            "--witness-set-policy-trust-bundle-trust-root-state",
            str(root_state_rot),
        ]
        rc_recv_missing = receiver.main(
            receiver_base
            + [
                "--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence",
                "2",
            ]
        )
        assert rc_recv_missing == 2
        capsys.readouterr()
        receiver_anchor_args = receiver_base + [
            "--witness-set-policy-trust-bundle-trust-root-state-anchor",
            str(anchor2_path),
            "--witness-set-policy-trust-bundle-trust-root-state-anchor-signature",
            str(anchor2_sig_path),
        ]
        rc_recv_bad_min = receiver.main(
            receiver_anchor_args
            + [
                "--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence",
                "0",
            ]
        )
        assert rc_recv_bad_min == 2
        capsys.readouterr()
        rc_recv_bad_sha = receiver.main(
            receiver_anchor_args
            + [
                "--witness-set-policy-trust-bundle-trust-root-state-anchor-expect-sha256",
                "G" * 64,
            ]
        )
        assert rc_recv_bad_sha == 2
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)