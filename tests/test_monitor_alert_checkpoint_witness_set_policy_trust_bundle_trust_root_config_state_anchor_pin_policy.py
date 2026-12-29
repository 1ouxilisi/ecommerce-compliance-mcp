"""v0.5.60–v0.5.61 部署级锚钉扎策略、持久化防回滚状态与状态外部签名锚测试。"""

from __future__ import annotations

import base64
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
PIN_POLICY_SIGNER = (
    SCRIPTS
    / "sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy.py"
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


def test_anchor_pin_policy_signature_state_and_signer_cli(
    tmp_path: Path,
) -> None:
    root_v1 = _key_bundle(tmp_path, "policy_root_v1")
    root_v2 = _key_bundle(tmp_path, "policy_root_v2")
    seq1_path = _chained_root_config_doc(
        tmp_path / "policy_root_seq1.json",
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
        tmp_path / "policy_root_seq2.json",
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
        root_v1["private_path"], "v560 pin policy v1"
    )
    v2_key, v2_id = monitor._load_ed25519_signing_key(
        root_v2["private_path"], "v560 pin policy v2"
    )
    anchor1, anchor1_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1,
            v1_key,
            v1_id,
            updated_at="2026-12-28T03:00:00Z",
            anchor_sequence=1,
        )
    )
    anchor2, anchor2_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq2,
            v2_key,
            v2_id,
            updated_at="2026-12-28T03:01:00Z",
            anchor_sequence=2,
            previous_anchor=anchor1,
        )
    )
    policy1, policy1_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
            root_seq1,
            v1_key,
            v1_id,
            pin_policy_sequence=1,
            require_active_root=False,
            anchor_min_sequence=1,
            anchor_expect_sha256=anchor1["anchor_sha256"],
            updated_at="2026-12-28T03:02:00Z",
        )
    )
    policy2, policy2_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
            root_seq2,
            v2_key,
            v2_id,
            pin_policy_sequence=2,
            require_active_root=True,
            anchor_min_sequence=2,
            anchor_expect_sha256=anchor2["anchor_sha256"],
            previous_pin_policy=policy1,
            updated_at="2026-12-28T03:03:00Z",
        )
    )
    state1 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
        policy1, updated_at="2026-12-28T03:04:00Z"
    )
    state2 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
        policy2, updated_at="2026-12-28T03:05:00Z"
    )
    assert policy1["pin_policy_sha256"] == monitor._sha256_doc(
        {k: v for k, v in policy1.items() if k != "pin_policy_sha256"}
    )
    assert policy2["previous_pin_policy_sha256"] == policy1["pin_policy_sha256"]
    assert state1["state_sha256"] == monitor._sha256_doc(
        {k: v for k, v in state1.items() if k != "state_sha256"}
    )
    assert state2["pin_policy_sequence"] == 2
    assert state2["anchor_min_sequence"] == 2
    assert state2["require_active_root"] is True

    # 策略签名校验：previous 根钥签发的策略仅在非严格模式通过。
    prev_allowed = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
        policy1, policy1_sig, root_seq2
    )
    assert prev_allowed["valid"] is True
    assert prev_allowed["signer_root_status"] == "previous_public_only"
    prev_rejected = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
        policy1, policy1_sig, root_seq2, require_active_root=True
    )
    assert prev_rejected["valid"] is False
    assert any("signer root key is not active" in e for e in prev_rejected["errors"])
    active_ok = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
        policy2, policy2_sig, root_seq2, require_active_root=True
    )
    assert active_ok["valid"] is True
    assert active_ok["signer_root_status"] == "active"
    tampered_sig = dict(policy2_sig)
    raw_sig = bytearray(base64.b64decode(policy2_sig["signature"]))
    raw_sig[0] ^= 1
    tampered_sig["signature"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
    tampered_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
        policy2, tampered_sig, root_seq2, require_active_root=True
    )
    assert tampered_report["valid"] is False

    # 策略状态转换矩阵。
    initial = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy1, None
    )
    assert initial["valid"] is True
    assert initial["transition"] == "initial"
    required = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy1, None, require_state=True
    )
    assert required["valid"] is False
    assert any("anchor pin policy state is required" in e for e in required["errors"])
    advance = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy2, state1, require_state=True
    )
    assert advance["valid"] is True
    assert advance["transition"] == "advance"
    idem = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy2, state2, require_state=True
    )
    assert idem["valid"] is True
    assert idem["transition"] == "idempotent"
    rollback = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy1, state2, require_state=True
    )
    assert rollback["valid"] is False
    assert any(
        "anchor pin policy rollback detected: sequence 1 < persisted sequence 2"
        in e
        for e in rollback["errors"]
    )
    fork_policy, _ = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
        root_seq2,
        v2_key,
        v2_id,
        pin_policy_sequence=2,
        require_active_root=True,
        anchor_min_sequence=2,
        anchor_expect_sha256=anchor1["anchor_sha256"],
        previous_pin_policy=policy1,
        updated_at="2026-12-28T03:06:00Z",
    )
    fork = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        fork_policy, state2, require_state=True
    )
    assert fork["valid"] is False
    assert any(
        "anchor pin policy fork at persisted sequence 2" in e for e in fork["errors"]
    )
    policy3, _ = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
        root_seq2,
        v2_key,
        v2_id,
        pin_policy_sequence=3,
        require_active_root=True,
        anchor_min_sequence=2,
        anchor_expect_sha256=anchor2["anchor_sha256"],
        previous_pin_policy=policy2,
        updated_at="2026-12-28T03:07:00Z",
    )
    gap = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy3, state1, require_state=True
    )
    assert gap["valid"] is False
    assert any(
        "anchor pin policy sequence gap: 3 != persisted sequence 1 + 1" in e
        for e in gap["errors"]
    )
    assert any(
        "previous_pin_policy_sha256 does not match persisted anchor pin policy sha256"
        in e
        for e in gap["errors"]
    )
    tampered_state = dict(state2)
    tampered_state["anchor_min_sequence"] = 3
    with pytest.raises(ValueError, match="state_sha256 mismatch"):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            tampered_state
        )

    # 签发 CLI：拒绝 previous 根钥严格签发，不写产物；active 根钥成功并输出状态。
    policy1_path = tmp_path / "policy1.json"
    policy1_path.write_text(json.dumps(policy1), encoding="utf-8")
    prev_out = tmp_path / "prev_policy.json"
    prev_sig_out = tmp_path / "prev_policy_sig.json"
    prev_state_out = tmp_path / "prev_policy_state.json"
    rc_prev = subprocess.run(
        [
            sys.executable,
            str(PIN_POLICY_SIGNER),
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v1["private_path"]),
            "--pin-policy-sequence",
            "2",
            "--previous-pin-policy",
            str(policy1_path),
            "--anchor-min-sequence",
            "2",
            "--require-active-root",
            "--pin-policy-out",
            str(prev_out),
            "--signature-out",
            str(prev_sig_out),
            "--pin-policy-state-out",
            str(prev_state_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    ).returncode
    assert rc_prev == 2
    assert not prev_out.exists()
    assert not prev_sig_out.exists()
    assert not prev_state_out.exists()
    active_out = tmp_path / "active_policy.json"
    active_sig_out = tmp_path / "active_policy_sig.json"
    active_state_out = tmp_path / "active_policy_state.json"
    proc_active = subprocess.run(
        [
            sys.executable,
            str(PIN_POLICY_SIGNER),
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v2["private_path"]),
            "--pin-policy-sequence",
            "2",
            "--previous-pin-policy",
            str(policy1_path),
            "--anchor-min-sequence",
            "2",
            "--anchor-expect-sha256",
            anchor2["anchor_sha256"],
            "--require-active-root",
            "--pin-policy-out",
            str(active_out),
            "--signature-out",
            str(active_sig_out),
            "--pin-policy-state-out",
            str(active_state_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_active.returncode == 0, proc_active.stderr
    summary = json.loads(proc_active.stdout)
    assert summary["valid"] is True
    assert summary["pin_policy_sequence"] == 2
    assert summary["require_active_root"] is True
    assert summary["anchor_min_sequence"] == 2
    assert summary["pin_policy_state_file"] == str(active_state_out)
    assert active_out.exists() and active_sig_out.exists() and active_state_out.exists()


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
        pin_policy1, pin_policy1_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
                root_seq1,
                v1_key,
                v1_id,
                pin_policy_sequence=1,
                require_active_root=False,
                anchor_min_sequence=1,
                anchor_expect_sha256=anchor1["anchor_sha256"],
                updated_at="2026-12-27T13:20:00Z",
            )
        )
        pin_policy2, pin_policy2_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
                root_seq2,
                v2_key,
                v2_id,
                pin_policy_sequence=2,
                require_active_root=True,
                anchor_min_sequence=2,
                anchor_expect_sha256=anchor2["anchor_sha256"],
                previous_pin_policy=pin_policy1,
                updated_at="2026-12-27T13:21:00Z",
            )
        )
        pin_policy1_path = tmp_path / "pin_policy1.json"
        pin_policy1_sig_path = tmp_path / "pin_policy1_sig.json"
        pin_policy2_path = tmp_path / "pin_policy2.json"
        pin_policy2_sig_path = tmp_path / "pin_policy2_sig.json"
        pin_policy1_path.write_text(json.dumps(pin_policy1), encoding="utf-8")
        pin_policy1_sig_path.write_text(json.dumps(pin_policy1_sig), encoding="utf-8")
        pin_policy2_path.write_text(json.dumps(pin_policy2), encoding="utf-8")
        pin_policy2_sig_path.write_text(json.dumps(pin_policy2_sig), encoding="utf-8")
        pin_state1_path = tmp_path / "pin_state1.json"
        pin_state1_path.write_text(
            json.dumps(
                receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
                    pin_policy1,
                    updated_at="2026-12-27T13:22:00Z",
                )
            ),
            encoding="utf-8",
        )
        pin_state2_path = tmp_path / "pin_state2.json"
        pin_state2_path.write_text(
            json.dumps(
                receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
                    pin_policy2,
                    updated_at="2026-12-27T13:23:00Z",
                )
            ),
            encoding="utf-8",
        )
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
            pin_policy: dict[str, Any] | None = None,
            pin_policy_sig: dict[str, Any] | None = None,
            pin_policy_state: Path | None = None,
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
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy=pin_policy,
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature=pin_policy_sig,
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state=pin_policy_state,
            )

        # 接收端：seq1 + 链式锚 seq1，钉扎 min=1 与摘要匹配通过，并写入可观测字段。
        root_state_ok = tmp_path / "root_state_ok.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_ok, root_seq1
        )
        anchor_state_ok = tmp_path / "anchor_state_ok.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            anchor_state_ok, anchor1, require_state=False
        )
        app_ok = make_app(
            suffix="ok",
            trust_signature=sig_v1,
            trust_root_config=root_seq1,
            root_state=root_state_ok,
            anchor_doc=anchor1,
            anchor_sig=anchor1_sig,
            anchor_state=anchor_state_ok,
            pin_policy=pin_policy1,
            pin_policy_sig=pin_policy1_sig,
            pin_policy_state=pin_state1_path,
            min_sequence=1,
            expect_sha256=anchor1["anchor_sha256"],
        )
        health_ok = app_ok.health()[1]
        summary_ok_policy = health_ok["witness_set_policy_trust_bundle"]
        assert summary_ok_policy["trust_root_state_anchor_pin_policy_configured"] is True
        assert summary_ok_policy["trust_root_state_anchor_pin_policy_valid"] is True
        assert summary_ok_policy["trust_root_state_anchor_pin_policy_sequence"] == 1
        assert summary_ok_policy["trust_root_state_anchor_pin_policy_anchor_min_sequence"] == 1
        assert summary_ok_policy["trust_root_state_anchor_pin_policy_state_sequence"] == 1
        assert summary_ok_policy["trust_root_state_anchor_pin_policy_state_transition"] == "idempotent"
        assert summary_ok_policy["trust_root_state_anchor_pin_valid"] is True
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_configured"
            ]
            is True
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_valid"
            ]
            is True
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_sequence"
            ]
            == 1
        )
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
        # v0.5.60：原始钉扎参数与签名策略冲突时失败关闭，且不修改任何状态。
        with pytest.raises(
            ValueError, match="conflicts with anchor pin policy anchor_min_sequence"
        ):
            make_app(
                suffix="policyconflict",
                trust_signature=sig_v1,
                trust_root_config=root_seq1,
                root_state=root_state_fail,
                anchor_doc=anchor1,
                anchor_sig=anchor1_sig,
                anchor_state=anchor_state_ok,
                pin_policy=pin_policy1,
                pin_policy_sig=pin_policy1_sig,
                pin_policy_state=pin_state1_path,
                min_sequence=2,
            )
        assert root_state_fail.read_bytes() == root_state_fail_bytes
        assert not (tmp_path / "policy_state_policyconflict.json").exists()
        assert not (tmp_path / "bundle_state_policyconflict.json").exists()
        # v0.5.60：策略自身 require_active_root=true 即使全局严格开关关闭也强制拒绝旧根钥锚。
        strict_policy_on_old, strict_policy_on_old_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
                root_seq2,
                v2_key,
                v2_id,
                pin_policy_sequence=1,
                require_active_root=True,
                anchor_min_sequence=1,
                anchor_expect_sha256=anchor1["anchor_sha256"],
                updated_at="2026-12-27T13:24:00Z",
            )
        )
        strict_policy_state = tmp_path / "strict_policy_state.json"
        strict_policy_state.write_text(
            json.dumps(
                receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
                    strict_policy_on_old, updated_at="2026-12-27T13:25:00Z"
                )
            ),
            encoding="utf-8",
        )
        root_state_policy_strict = tmp_path / "root_state_policy_strict.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_policy_strict, root_seq1
        )
        strict_policy_root_bytes = root_state_policy_strict.read_bytes()
        with pytest.raises(ValueError, match="signer root key is not active"):
            make_app(
                suffix="policystrict",
                trust_signature=sig_v2,
                trust_root_config=root_seq2,
                root_state=root_state_policy_strict,
                anchor_doc=anchor1,
                anchor_sig=anchor1_sig,
                anchor_state=anchor_state_ok,
                pin_policy=strict_policy_on_old,
                pin_policy_sig=strict_policy_on_old_sig,
                pin_policy_state=strict_policy_state,
                require_active_root=False,
            )
        assert root_state_policy_strict.read_bytes() == strict_policy_root_bytes
        assert not (tmp_path / "policy_state_policystrict.json").exists()
        assert not (tmp_path / "bundle_state_policystrict.json").exists()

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
        # 轮换后用新 active 根钥签发的链式锚 seq2 通过严格模式，且满足 min=2 钉扎；
        # 策略状态从 seq1 自动推进到 seq2。
        anchor_state_rot = tmp_path / "anchor_state_rot.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            anchor_state_rot, anchor1, require_state=False
        )
        pin_state_chain = tmp_path / "pin_state_chain.json"
        pin_state_chain.write_bytes(pin_state1_path.read_bytes())
        app_chain = make_app(
            suffix="chain",
            trust_signature=sig_v2,
            trust_root_config=root_seq2,
            root_state=root_state_rot,
            anchor_doc=anchor2,
            anchor_sig=anchor2_sig,
            anchor_state=anchor_state_rot,
            pin_policy=pin_policy2,
            pin_policy_sig=pin_policy2_sig,
            pin_policy_state=pin_state_chain,
            min_sequence=2,
            expect_sha256=anchor2["anchor_sha256"],
        )
        summary_chain = app_chain.health()[1]["witness_set_policy_trust_bundle"]
        assert summary_chain["trust_root_state_anchor_pin_policy_configured"] is True
        assert summary_chain["trust_root_state_anchor_pin_policy_valid"] is True
        assert summary_chain["trust_root_state_anchor_pin_policy_sequence"] == 2
        assert summary_chain["trust_root_state_anchor_pin_policy_require_active_root"] is True
        assert summary_chain["trust_root_state_anchor_pin_policy_state_sequence"] == 2
        assert summary_chain["trust_root_state_anchor_pin_policy_state_transition"] == "advance"
        assert (
            receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
                pin_state_chain
            )["pin_policy_sequence"]
            == 2
        )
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

        # v0.5.60 离线核验：签名策略 seq2 + 锚状态 + 策略状态通过。
        policy_base = base + [
            "--policy-trust-bundle-trust-root-state-anchor-state",
            str(anchor_state_rot),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
            str(pin_policy2_path),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
            str(pin_policy2_sig_path),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
            str(pin_state2_path),
        ]
        out_policy_ok = tmp_path / "verify_policy_ok.json"
        rc_policy_ok = set_verifier.main(
            policy_base
            + [
                "--require-active-policy-trust-bundle-trust-root",
                "--out",
                str(out_policy_ok),
            ]
        )
        assert rc_policy_ok == 0
        policy_ok = json.loads(out_policy_ok.read_text(encoding="utf-8"))
        assert policy_ok["valid"] is True
        assert (
            policy_ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_configured"
            ]
            is True
        )
        assert (
            policy_ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_valid"
            ]
            is True
        )
        assert (
            policy_ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_sequence"
            ]
            == 2
        )
        assert (
            policy_ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_require_active_root"
            ]
            is True
        )
        assert (
            policy_ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_transition"
            ]
            == "idempotent"
        )
        assert (
            policy_ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_min_sequence_satisfied"
            ]
            is True
        )
        # 显式传入与策略冲突的原始钉扎参数 -> 退出码 2（参数非法）。
        rc_policy_conflict = set_verifier.main(
            policy_base
            + [
                "--policy-trust-bundle-trust-root-state-anchor-min-sequence",
                "3",
            ]
        )
        assert rc_policy_conflict == 2
        capsys.readouterr()
        # 策略回滚：旧策略 seq1 对持久化 seq2 状态 -> 退出码 1。
        out_policy_rollback = tmp_path / "verify_policy_rollback.json"
        rc_policy_rollback = set_verifier.main(
            base
            + [
                "--policy-trust-bundle-trust-root-state-anchor-state",
                str(anchor_state_rot),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
                str(pin_policy1_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
                str(pin_policy1_sig_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
                str(pin_state2_path),
                "--out",
                str(out_policy_rollback),
            ]
        )
        assert rc_policy_rollback == 1
        rollback_rep = json.loads(out_policy_rollback.read_text(encoding="utf-8"))
        assert rollback_rep["valid"] is False
        assert any(
            "anchor pin policy rollback detected: sequence 1 < persisted sequence 2"
            in e
            for e in rollback_rep["errors"]
        )
        # 策略同序号分叉：不同策略摘要对 seq2 状态 -> 退出码 1。
        pin_policy2_fork, pin_policy2_fork_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
                root_seq2,
                v2_key,
                v2_id,
                pin_policy_sequence=2,
                require_active_root=True,
                anchor_min_sequence=2,
                anchor_expect_sha256=anchor1["anchor_sha256"],
                previous_pin_policy=pin_policy1,
                updated_at="2026-12-27T13:26:00Z",
            )
        )
        pin_policy2_fork_path = tmp_path / "pin_policy2_fork.json"
        pin_policy2_fork_sig_path = tmp_path / "pin_policy2_fork_sig.json"
        pin_policy2_fork_path.write_text(json.dumps(pin_policy2_fork), encoding="utf-8")
        pin_policy2_fork_sig_path.write_text(json.dumps(pin_policy2_fork_sig), encoding="utf-8")
        out_policy_fork = tmp_path / "verify_policy_fork.json"
        rc_policy_fork = set_verifier.main(
            base
            + [
                "--policy-trust-bundle-trust-root-state-anchor-state",
                str(anchor_state_rot),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
                str(pin_policy2_fork_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
                str(pin_policy2_fork_sig_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
                str(pin_state2_path),
                "--out",
                str(out_policy_fork),
            ]
        )
        assert rc_policy_fork == 1
        fork_rep = json.loads(out_policy_fork.read_text(encoding="utf-8"))
        assert fork_rep["valid"] is False
        assert any(
            "anchor pin policy fork at persisted sequence 2" in e
            for e in fork_rep["errors"]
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
            [
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
                str(pin_policy2_path),
            ],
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
        rc_recv_policy_missing = receiver.main(
            receiver_anchor_args
            + [
                "--witness-set-policy-trust-bundle-trust-root-state-anchor-state",
                str(anchor_state_rot),
                "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy",
                str(pin_policy2_path),
            ]
        )
        assert rc_recv_policy_missing == 2
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)