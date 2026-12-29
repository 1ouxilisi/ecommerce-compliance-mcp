"""v0.5.61 锚钉扎策略状态外部签名锚地板与分叉防护测试。"""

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

STATE_ANCHOR_SIGNER = (
    SCRIPTS
    / "sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor.py"
)


def _root_rotation(
    tmp_path: Path,
) -> tuple[dict[str, Any], Path, dict[str, Any], Path, dict[str, Any], dict[str, Any], Any, str, Any, str]:
    root_v1 = _key_bundle(tmp_path, "state_root_v1")
    root_v2 = _key_bundle(tmp_path, "state_root_v2")
    seq1_path = _chained_root_config_doc(
        tmp_path / "state_root_seq1.json",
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
        tmp_path / "state_root_seq2.json",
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
        root_v1["private_path"], "v561 state anchor v1"
    )
    v2_key, v2_id = monitor._load_ed25519_signing_key(
        root_v2["private_path"], "v561 state anchor v2"
    )
    return (
        root_v1,
        seq1_path,
        root_seq1,
        seq2_path,
        root_seq2,
        root_v2,
        v1_key,
        v1_id,
        v2_key,
        v2_id,
    )


def _policies_and_states(
    root_seq1: dict[str, Any],
    root_seq2: dict[str, Any],
    v1_key: Any,
    v1_id: str,
    v2_key: Any,
    v2_id: str,
) -> tuple[
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
    dict[str, Any],
]:
    policy1, policy1_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
            root_seq1,
            v1_key,
            v1_id,
            pin_policy_sequence=1,
            require_active_root=False,
            anchor_min_sequence=1,
            anchor_expect_sha256="a" * 64,
            updated_at="2026-12-28T06:00:00Z",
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
            anchor_expect_sha256="b" * 64,
            previous_pin_policy=policy1,
            updated_at="2026-12-28T06:01:00Z",
        )
    )
    state1 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
        policy1, updated_at="2026-12-28T06:02:00Z"
    )
    state2 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
        policy2, updated_at="2026-12-28T06:03:00Z"
    )
    return (
        policy1,
        policy1_sig,
        state1,
        policy2,
        policy2_sig,
        state2,
        {},
        {},
    )


def _build_policy_state_anchor(
    policy: dict[str, Any], key: Any, key_id: str, updated_at: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    return receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        policy, key, key_id, updated_at=updated_at
    )


def test_pin_policy_state_anchor_signature_and_signer_cli(tmp_path: Path) -> None:
    (
        root_v1,
        seq1_path,
        root_seq1,
        seq2_path,
        root_seq2,
        root_v2,
        v1_key,
        v1_id,
        v2_key,
        v2_id,
    ) = _root_rotation(tmp_path)
    policy1, _, _, policy2, _, _, _, _ = _policies_and_states(
        root_seq1, root_seq2, v1_key, v1_id, v2_key, v2_id
    )
    anchor1, anchor1_sig = _build_policy_state_anchor(
        policy1, v1_key, v1_id, "2026-12-28T06:10:00Z"
    )
    anchor2, anchor2_sig = _build_policy_state_anchor(
        policy2, v2_key, v2_id, "2026-12-28T06:11:00Z"
    )
    assert anchor1["min_pin_policy_sequence"] == 1
    assert anchor1["pin_policy_sha256"] == policy1["pin_policy_sha256"]
    assert anchor1["anchor_sha256"] == monitor._sha256_doc(
        {k: v for k, v in anchor1.items() if k != "anchor_sha256"}
    )
    assert anchor2["min_pin_policy_sequence"] == 2
    assert anchor2["pin_policy_sha256"] == policy2["pin_policy_sha256"]

    # 严格 active 根钥覆盖策略状态外部锚验签。
    prev_allowed = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor1, anchor1_sig, root_seq2
    )
    assert prev_allowed["valid"] is True
    assert prev_allowed["signer_root_status"] == "previous_public_only"
    assert prev_allowed["anchor_sha256_matches"] is True
    assert prev_allowed["min_pin_policy_sequence"] == 1
    prev_rejected = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor1, anchor1_sig, root_seq2, require_active_root=True
    )
    assert prev_rejected["valid"] is False
    assert any("signer root key is not active" in e for e in prev_rejected["errors"])
    active_ok = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor2, anchor2_sig, root_seq2, require_active_root=True
    )
    assert active_ok["valid"] is True
    assert active_ok["signer_root_status"] == "active"
    assert active_ok["signer_root_active"] is True

    # 锚摘要与签名摘要失配、签名翻转、未受信根钥与锚自身被篡改。
    mismatched_sig = dict(anchor2_sig)
    mismatched_sig["anchor_sha256"] = anchor1["anchor_sha256"]
    mismatch = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor2, mismatched_sig, root_seq2, require_active_root=True
    )
    assert mismatch["valid"] is False
    assert mismatch["anchor_sha256_matches"] is False
    assert any("anchor_sha256 does not match anchor" in e for e in mismatch["errors"])

    tampered_sig = dict(anchor2_sig)
    raw = bytearray(base64.b64decode(anchor2_sig["signature"]))
    raw[0] ^= 1
    tampered_sig["signature"] = base64.b64encode(bytes(raw)).decode("ascii")
    tampered = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor2, tampered_sig, root_seq2, require_active_root=True
    )
    assert tampered["valid"] is False
    assert tampered["signature_valid"] is False

    untrusted_sig = dict(anchor2_sig)
    untrusted_sig["signer_key_id"] = "ed25519:0000000000000000"
    untrusted = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor2, untrusted_sig, root_seq2
    )
    assert untrusted["valid"] is False
    assert untrusted["signer_root_status"] == "untrusted"

    tampered_anchor = dict(anchor2)
    tampered_anchor["min_pin_policy_sequence"] = 1
    with pytest.raises(ValueError, match="anchor_sha256 mismatch"):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            tampered_anchor
        )

    # 签发 CLI：previous 根钥严格签发失败且不写产物；active 根钥成功。
    policy1_path = tmp_path / "state_anchor_policy1.json"
    policy1_path.write_text(json.dumps(policy1), encoding="utf-8")
    prev_anchor_out = tmp_path / "prev_state_anchor.json"
    prev_sig_out = tmp_path / "prev_state_anchor_sig.json"
    rc_prev = subprocess.run(
        [
            sys.executable,
            str(STATE_ANCHOR_SIGNER),
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v1["private_path"]),
            "--pin-policy",
            str(policy1_path),
            "--require-active-root",
            "--anchor-out",
            str(prev_anchor_out),
            "--signature-out",
            str(prev_sig_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    ).returncode
    assert rc_prev == 2
    assert not prev_anchor_out.exists()
    assert not prev_sig_out.exists()
    active_out = tmp_path / "active_state_anchor.json"
    active_sig_out = tmp_path / "active_state_anchor_sig.json"
    proc_active = subprocess.run(
        [
            sys.executable,
            str(STATE_ANCHOR_SIGNER),
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v2["private_path"]),
            "--pin-policy",
            str(policy1_path),
            "--updated-at",
            "2026-12-28T06:12:00Z",
            "--anchor-out",
            str(active_out),
            "--signature-out",
            str(active_sig_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_active.returncode == 0, proc_active.stderr
    summary = json.loads(proc_active.stdout)
    assert summary["valid"] is True
    assert summary["min_pin_policy_sequence"] == 1
    assert summary["pin_policy_sha256"] == policy1["pin_policy_sha256"]
    assert summary["anchor_sha256"] == json.loads(active_out.read_text())["anchor_sha256"]
    assert active_out.exists() and active_sig_out.exists()
    loaded_anchor = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        active_out
    )
    loaded_sig = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        active_sig_out
    )
    assert loaded_anchor["anchor_sha256"] == summary["anchor_sha256"]
    assert loaded_sig["anchor_sha256"] == summary["anchor_sha256"]
    assert root_v1["key_id"] and root_v2["key_id"]


def test_pin_policy_transition_and_enforce_with_state_anchor_floor(
    tmp_path: Path,
) -> None:
    (
        _root_v1,
        _seq1_path,
        root_seq1,
        _seq2_path,
        root_seq2,
        _root_v2,
        v1_key,
        v1_id,
        v2_key,
        v2_id,
    ) = _root_rotation(tmp_path)
    (
        policy1,
        _policy1_sig,
        state1,
        policy2,
        _policy2_sig,
        state2,
        _,
        _,
    ) = _policies_and_states(root_seq1, root_seq2, v1_key, v1_id, v2_key, v2_id)
    anchor1, _ = _build_policy_state_anchor(
        policy1, v1_key, v1_id, "2026-12-28T06:20:00Z"
    )
    anchor2, _ = _build_policy_state_anchor(
        policy2, v2_key, v2_id, "2026-12-28T06:21:00Z"
    )

    # 外部锚要求已有状态，缺失状态即使策略序号为 1 也失败关闭。
    missing_state = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy1, None, anchor=anchor1
    )
    assert missing_state["valid"] is False
    assert missing_state["anchor_configured"] is True
    assert any(
        "anchor pin policy state is required when state anchor is configured" in e
        for e in missing_state["errors"]
    )

    idem1 = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy1, state1, require_state=True, anchor=anchor1
    )
    assert idem1["valid"] is True
    assert idem1["transition"] == "idempotent"
    assert idem1["anchor_configured"] is True
    assert idem1["anchor_min_sequence"] == 1
    assert idem1["anchor_pin_policy_sha256"] == policy1["pin_policy_sha256"]
    assert idem1["anchor_sha256"] == anchor1["anchor_sha256"]
    assert idem1["state_below_anchor_floor"] is False

    # 状态序号低于外部锚地板：拒绝策略与状态同时回滚到旧合法策略。
    below = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy1, state1, require_state=True, anchor=anchor2
    )
    assert below["valid"] is False
    assert below["state_below_anchor_floor"] is True
    assert any(
        "anchor pin policy state rollback below anchor floor: persisted sequence 1 < anchor floor 2"
        in e
        for e in below["errors"]
    )
    assert any(
        "anchor pin policy rollback below anchor floor: sequence 1 < anchor floor 2"
        in e
        for e in below["errors"]
    )

    # 策略序号等于锚地板但摘要不同：判定地板处分叉。
    policy2_fork, _ = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
        root_seq2,
        v2_key,
        v2_id,
        pin_policy_sequence=2,
        require_active_root=True,
        anchor_min_sequence=2,
        anchor_expect_sha256="c" * 64,
        previous_pin_policy=policy1,
        updated_at="2026-12-28T06:22:00Z",
    )
    fork_floor = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy2_fork, state2, require_state=True, anchor=anchor2
    )
    assert fork_floor["valid"] is False
    assert any(
        "anchor pin policy fork at anchor floor 2: pin_policy_sha256 differs" in e
        for e in fork_floor["errors"]
    )

    # 策略序号高于锚地板时允许推进，不要求等于地板摘要。
    above = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy2, state1, require_state=True, anchor=anchor1
    )
    assert above["valid"] is True
    assert above["transition"] == "advance"
    assert above["anchor_min_sequence"] == 1
    assert above["state_below_anchor_floor"] is False

    # 策略已推进但持久化状态低于锚地板，同样拒绝。
    state_below = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
        policy2, state1, require_state=True, anchor=anchor2
    )
    assert state_below["valid"] is False
    assert state_below["state_below_anchor_floor"] is True
    assert any(
        "anchor pin policy state rollback below anchor floor" in e
        for e in state_below["errors"]
    )

    # 落盘强校验：低于地板失败时不改写已有状态；满足地板后正常推进/幂等。
    state_path = tmp_path / "pin_policy_state.json"
    state_path.write_text(json.dumps(state1), encoding="utf-8")
    before = state_path.read_bytes()
    with pytest.raises(ValueError, match="rollback below anchor floor"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            state_path, policy1, require_state=True, anchor=anchor2
        )
    assert state_path.read_bytes() == before
    with pytest.raises(ValueError, match="fork at anchor floor 2"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            state_path, policy2_fork, require_state=True, anchor=anchor2
        )
    assert state_path.read_bytes() == before

    advanced, updated = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
        state_path, policy2, require_state=True, anchor=anchor1
    )
    assert updated is True
    assert advanced["pin_policy_sequence"] == 2
    assert (
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            state_path
        )["pin_policy_sha256"]
        == policy2["pin_policy_sha256"]
    )
    idem2, updated2 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
        state_path, policy2, require_state=True, anchor=anchor2
    )
    assert updated2 is False
    assert idem2["pin_policy_sequence"] == 2


def test_receiver_and_offline_cli_pin_policy_state_anchor_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "v561_sender")
    receipt_keys = _key_bundle(tmp_path, "v561_receipt")
    witness_keys = _write_service_keys(tmp_path)
    policy_active = _key_bundle(tmp_path, "v561_policy_active")
    policy_previous = _key_bundle(tmp_path, "v561_policy_previous")
    bundle_key = _key_bundle(tmp_path, "v561_bundle_key")
    root_v1 = _key_bundle(tmp_path, "v561_root_v1")
    root_v2 = _key_bundle(tmp_path, "v561_root_v2")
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
            "frame-pilot-v561-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-28T06:30:00Z",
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
            root_v1["private_path"], "v561 receiver anchor v1"
        )
        v2_key, v2_id = monitor._load_ed25519_signing_key(
            root_v2["private_path"], "v561 receiver anchor v2"
        )
        anchor1, anchor1_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_seq1,
                v1_key,
                v1_id,
                updated_at="2026-12-28T06:31:00Z",
                anchor_sequence=1,
            )
        )
        anchor2, anchor2_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_seq2,
                v2_key,
                v2_id,
                updated_at="2026-12-28T06:32:00Z",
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
                updated_at="2026-12-28T06:33:00Z",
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
                updated_at="2026-12-28T06:34:00Z",
            )
        )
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
                updated_at="2026-12-28T06:35:00Z",
            )
        )
        pin_policy1_path = tmp_path / "pin_policy1.json"
        pin_policy1_sig_path = tmp_path / "pin_policy1_sig.json"
        pin_policy2_path = tmp_path / "pin_policy2.json"
        pin_policy2_sig_path = tmp_path / "pin_policy2_sig.json"
        pin_policy2_fork_path = tmp_path / "pin_policy2_fork.json"
        pin_policy2_fork_sig_path = tmp_path / "pin_policy2_fork_sig.json"
        pin_policy1_path.write_text(json.dumps(pin_policy1), encoding="utf-8")
        pin_policy1_sig_path.write_text(json.dumps(pin_policy1_sig), encoding="utf-8")
        pin_policy2_path.write_text(json.dumps(pin_policy2), encoding="utf-8")
        pin_policy2_sig_path.write_text(json.dumps(pin_policy2_sig), encoding="utf-8")
        pin_policy2_fork_path.write_text(
            json.dumps(pin_policy2_fork), encoding="utf-8"
        )
        pin_policy2_fork_sig_path.write_text(
            json.dumps(pin_policy2_fork_sig), encoding="utf-8"
        )
        pin_state1 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            pin_policy1, updated_at="2026-12-28T06:36:00Z"
        )
        pin_state2 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            pin_policy2, updated_at="2026-12-28T06:37:00Z"
        )
        pin_state1_path = tmp_path / "pin_state1.json"
        pin_state2_path = tmp_path / "pin_state2.json"
        pin_state1_path.write_text(json.dumps(pin_state1), encoding="utf-8")
        pin_state2_path.write_text(json.dumps(pin_state2), encoding="utf-8")
        state_anchor1, state_anchor1_sig = _build_policy_state_anchor(
            pin_policy1, v1_key, v1_id, "2026-12-28T06:38:00Z"
        )
        state_anchor2, state_anchor2_sig = _build_policy_state_anchor(
            pin_policy2, v2_key, v2_id, "2026-12-28T06:39:00Z"
        )
        state_anchor1_path = tmp_path / "state_anchor1.json"
        state_anchor1_sig_path = tmp_path / "state_anchor1_sig.json"
        state_anchor2_path = tmp_path / "state_anchor2.json"
        state_anchor2_sig_path = tmp_path / "state_anchor2_sig.json"
        state_anchor1_path.write_text(json.dumps(state_anchor1), encoding="utf-8")
        state_anchor1_sig_path.write_text(
            json.dumps(state_anchor1_sig), encoding="utf-8"
        )
        state_anchor2_path.write_text(json.dumps(state_anchor2), encoding="utf-8")
        state_anchor2_sig_path.write_text(
            json.dumps(state_anchor2_sig), encoding="utf-8"
        )
        sig_v1 = _signed_trust_config(trust_path, root_v1)
        sig_v2 = _signed_trust_config(trust_path, root_v2)
        (tmp_path / "sig_v2.json").write_text(
            json.dumps(sig_v2, ensure_ascii=False), encoding="utf-8"
        )
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v561-cli", 1, bundle_key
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
            state_anchor: dict[str, Any] | None = None,
            state_anchor_sig: dict[str, Any] | None = None,
        ) -> receiver.AlertReceiverApp:
            public_key, public_key_id = anchor.load_log_public_key(
                sender["public_path"]
            )
            receipt_key, receipt_key_id = monitor._load_ed25519_signing_key(
                receipt_keys["private_path"], "v561 alert receipt"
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
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor=state_anchor,
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature=state_anchor_sig,
            )

        # 接收端 seq1 成功：策略状态外部签名锚有效并回显摘要/签名者/地板。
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
            state_anchor=state_anchor1,
            state_anchor_sig=state_anchor1_sig,
            min_sequence=1,
            expect_sha256=anchor1["anchor_sha256"],
        )
        health_ok = app_ok.health()[1]
        summary_ok = health_ok["witness_set_policy_trust_bundle"]
        assert (
            summary_ok[
                "trust_root_state_anchor_pin_policy_state_anchor_configured"
            ]
            is True
        )
        assert (
            summary_ok["trust_root_state_anchor_pin_policy_state_anchor_valid"]
            is True
        )
        assert (
            summary_ok[
                "trust_root_state_anchor_pin_policy_state_anchor_min_pin_policy_sequence"
            ]
            == 1
        )
        assert (
            summary_ok[
                "trust_root_state_anchor_pin_policy_state_anchor_pin_policy_sha256"
            ]
            == pin_policy1["pin_policy_sha256"]
        )
        assert (
            summary_ok["trust_root_state_anchor_pin_policy_state_anchor_sha256"]
            == state_anchor1["anchor_sha256"]
        )
        assert (
            summary_ok[
                "trust_root_state_anchor_pin_policy_state_anchor_signer_key_id"
            ]
            == v1_id
        )
        assert (
            summary_ok[
                "trust_root_state_anchor_pin_policy_state_anchor_signer_root_status"
            ]
            == "active"
        )
        assert (
            summary_ok[
                "trust_root_state_anchor_pin_policy_state_anchor_signature_valid"
            ]
            is True
        )
        assert (
            summary_ok["trust_root_state_anchor_pin_policy_state_transition"]
            == "idempotent"
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_configured"
            ]
            is True
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_valid"
            ]
            is True
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_min_pin_policy_sequence"
            ]
            == 1
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signer_key_id"
            ]
            == v1_id
        )

        # 准备 seq2 根状态与锚状态，用于策略状态地板失败关闭测试。
        root_state_seq2 = tmp_path / "root_state_seq2.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_seq2, root_seq1
        )
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_seq2, root_seq2
        )
        anchor_state_seq2 = tmp_path / "anchor_state_seq2.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            anchor_state_seq2, anchor1, require_state=False
        )
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            anchor_state_seq2, anchor2, require_state=True
        )

        # 策略与策略状态同时回滚到 seq1，但外部锚地板为 seq2：失败关闭且不改写任何状态。
        pin_state1_bytes = pin_state1_path.read_bytes()
        root_state_seq2_bytes = root_state_seq2.read_bytes()
        anchor_state_seq2_bytes = anchor_state_seq2.read_bytes()
        with pytest.raises(ValueError, match="rollback below anchor floor"):
            make_app(
                suffix="floor_fail",
                trust_signature=sig_v2,
                trust_root_config=root_seq2,
                root_state=root_state_seq2,
                anchor_doc=anchor2,
                anchor_sig=anchor2_sig,
                anchor_state=anchor_state_seq2,
                pin_policy=pin_policy2,
                pin_policy_sig=pin_policy2_sig,
                pin_policy_state=pin_state1_path,
                state_anchor=state_anchor2,
                state_anchor_sig=state_anchor2_sig,
            )
        assert pin_state1_path.read_bytes() == pin_state1_bytes
        assert root_state_seq2.read_bytes() == root_state_seq2_bytes
        assert anchor_state_seq2.read_bytes() == anchor_state_seq2_bytes
        assert not (tmp_path / "ledger_floor_fail.jsonl").exists()
        assert not (tmp_path / "policy_state_floor_fail.json").exists()
        assert not (tmp_path / "bundle_state_floor_fail.json").exists()

        # 同序号策略分叉（与锚地板摘要不一致）：失败关闭且不写状态。
        pin_state2_bytes = pin_state2_path.read_bytes()
        with pytest.raises(ValueError, match="fork at anchor floor 2"):
            make_app(
                suffix="fork_fail",
                trust_signature=sig_v2,
                trust_root_config=root_seq2,
                root_state=root_state_seq2,
                anchor_doc=anchor2,
                anchor_sig=anchor2_sig,
                anchor_state=anchor_state_seq2,
                pin_policy=pin_policy2_fork,
                pin_policy_sig=pin_policy2_fork_sig,
                pin_policy_state=pin_state2_path,
                state_anchor=state_anchor2,
                state_anchor_sig=state_anchor2_sig,
            )
        assert pin_state2_path.read_bytes() == pin_state2_bytes
        assert root_state_seq2.read_bytes() == root_state_seq2_bytes
        assert anchor_state_seq2.read_bytes() == anchor_state_seq2_bytes
        assert not (tmp_path / "ledger_fork_fail.jsonl").exists()
        assert not (tmp_path / "policy_state_fork_fail.json").exists()
        assert not (tmp_path / "bundle_state_fork_fail.json").exists()

        # 接收端 seq2 成功：外部锚地板命中且签名者 active。
        pin_state_chain = tmp_path / "pin_state_chain.json"
        pin_state_chain.write_bytes(pin_state2_path.read_bytes())
        app_chain = make_app(
            suffix="chain",
            trust_signature=sig_v2,
            trust_root_config=root_seq2,
            root_state=root_state_seq2,
            anchor_doc=anchor2,
            anchor_sig=anchor2_sig,
            anchor_state=anchor_state_seq2,
            pin_policy=pin_policy2,
            pin_policy_sig=pin_policy2_sig,
            pin_policy_state=pin_state_chain,
            state_anchor=state_anchor2,
            state_anchor_sig=state_anchor2_sig,
            min_sequence=2,
            expect_sha256=anchor2["anchor_sha256"],
        )
        summary_chain = app_chain.health()[1]["witness_set_policy_trust_bundle"]
        assert (
            summary_chain[
                "trust_root_state_anchor_pin_policy_state_anchor_configured"
            ]
            is True
        )
        assert (
            summary_chain["trust_root_state_anchor_pin_policy_state_anchor_valid"]
            is True
        )
        assert (
            summary_chain[
                "trust_root_state_anchor_pin_policy_state_anchor_min_pin_policy_sequence"
            ]
            == 2
        )
        assert (
            summary_chain[
                "trust_root_state_anchor_pin_policy_state_anchor_pin_policy_sha256"
            ]
            == pin_policy2["pin_policy_sha256"]
        )
        assert (
            summary_chain["trust_root_state_anchor_pin_policy_state_anchor_sha256"]
            == state_anchor2["anchor_sha256"]
        )
        assert (
            summary_chain[
                "trust_root_state_anchor_pin_policy_state_anchor_signer_key_id"
            ]
            == v2_id
        )
        assert (
            summary_chain[
                "trust_root_state_anchor_pin_policy_state_anchor_signer_root_status"
            ]
            == "active"
        )
        assert (
            summary_chain[
                "trust_root_state_anchor_pin_policy_state_anchor_signer_root_active"
            ]
            is True
        )
        assert (
            summary_chain[
                "trust_root_state_anchor_pin_policy_state_anchor_signature_valid"
            ]
            is True
        )
        assert (
            summary_chain[
                "trust_root_state_anchor_pin_policy_state_anchor_require_active_root"
            ]
            is True
        )
        assert summary_chain["trust_root_state_anchor_pin_policy_state_transition"] == "idempotent"

        # 产生真实回执与检查点，供离线核验 CLI 使用。
        receipts_dir = tmp_path / "receipts_chain"
        env = _envelope(tmp_path, sender, "v561-state-anchor")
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
            str(root_state_seq2),
            "--policy-trust-bundle-trust-root-state-anchor",
            str(anchor2_path),
            "--policy-trust-bundle-trust-root-state-anchor-signature",
            str(anchor2_sig_path),
            "--policy-trust-bundle-trust-root-state-anchor-state",
            str(anchor_state_seq2),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
            str(pin_policy2_path),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
            str(pin_policy2_sig_path),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
            str(pin_state_chain),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor",
            str(state_anchor2_path),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature",
            str(state_anchor2_sig_path),
        ]
        # 离线核验严格 active 通过。
        out_ok = tmp_path / "verify_state_anchor_ok.json"
        rc_ok = set_verifier.main(
            base
            + [
                "--require-active-policy-trust-bundle-trust-root",
                "--out",
                str(out_ok),
            ]
        )
        assert rc_ok == 0, capsys.readouterr().err
        ok = json.loads(out_ok.read_text(encoding="utf-8"))
        assert ok["valid"] is True
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_configured"
            ]
            is True
        )
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_valid"
            ]
            is True
        )
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_min_pin_policy_sequence"
            ]
            == 2
        )
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_pin_policy_sha256"
            ]
            == pin_policy2["pin_policy_sha256"]
        )
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_sha256"
            ]
            == state_anchor2["anchor_sha256"]
        )
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signer_key_id"
            ]
            == v2_id
        )
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signer_root_status"
            ]
            == "active"
        )
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_valid"
            ]
            is True
        )
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_below_anchor_floor"
            ]
            is False
        )
        assert (
            ok[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_transition"
            ]
            == "idempotent"
        )

        # 离线核验：策略与状态同时回滚到 seq1，地板 seq2 拦截 -> 退出码 1。
        out_rollback = tmp_path / "verify_state_anchor_rollback.json"
        rollback_base = base[:]
        # 去掉严格 active 开关（此处尚未追加），直接构造回滚输入：策略1/状态1 + 外部锚2。
        rb_args = []
        skip_next = False
        for item in rollback_base:
            if skip_next:
                skip_next = False
                continue
            if item in (
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
            ):
                skip_next = True
                continue
            rb_args.append(item)
        rb_args += [
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
            str(pin_policy1_path),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
            str(pin_policy1_sig_path),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
            str(pin_state1_path),
            "--out",
            str(out_rollback),
        ]
        rc_rollback = set_verifier.main(rb_args)
        assert rc_rollback == 1
        rollback_rep = json.loads(out_rollback.read_text(encoding="utf-8"))
        assert rollback_rep["valid"] is False
        assert (
            rollback_rep[
                "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_below_anchor_floor"
            ]
            is True
        )
        assert any(
            "anchor pin policy state rollback below anchor floor" in e
            for e in rollback_rep["errors"]
        )

        # 离线核验：地板处分叉策略 -> 退出码 1。
        out_fork = tmp_path / "verify_state_anchor_fork.json"
        fork_args = []
        skip_next = False
        for item in base:
            if skip_next:
                skip_next = False
                continue
            if item in (
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
            ):
                skip_next = True
                continue
            fork_args.append(item)
        fork_args += [
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
            str(pin_policy2_fork_path),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
            str(pin_policy2_fork_sig_path),
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
            str(pin_state2_path),
            "--require-active-policy-trust-bundle-trust-root",
            "--out",
            str(out_fork),
        ]
        rc_fork = set_verifier.main(fork_args)
        assert rc_fork == 1
        fork_rep = json.loads(out_fork.read_text(encoding="utf-8"))
        assert fork_rep["valid"] is False
        assert any(
            "anchor pin policy fork at anchor floor 2: pin_policy_sha256 differs"
            in e
            for e in fork_rep["errors"]
        )

        # 离线核验缺失依赖 -> 退出码 2。
        base_no_anchor = []
        skip_next = False
        for item in base:
            if skip_next:
                skip_next = False
                continue
            if item in (
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor",
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature",
            ):
                skip_next = True
                continue
            base_no_anchor.append(item)
        assert (
            set_verifier.main(
                base_no_anchor
                + [
                    "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature",
                    str(state_anchor2_sig_path),
                ]
            )
            == 2
        )
        capsys.readouterr()
        assert (
            set_verifier.main(
                base_no_anchor
                + [
                    "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor",
                    str(state_anchor2_path),
                ]
            )
            == 2
        )
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)