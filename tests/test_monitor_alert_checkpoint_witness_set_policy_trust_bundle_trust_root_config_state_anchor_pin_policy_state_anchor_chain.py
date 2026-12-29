"""v0.5.62 策略状态外部锚序列链与持久化锚防回滚状态测试。"""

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
import monitor_alert_receiver as receiver  # noqa: E402
import transparency_log_monitor as monitor  # noqa: E402
import verify_monitor_alert_checkpoint_witness_set as set_verifier  # noqa: E402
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
from test_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor import (  # noqa: E402
    _build_policy_state_anchor,
    _policies_and_states,
    _root_rotation,
)
from test_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_signature import (  # noqa: E402
    _signed_trust_config,
)

STATE_ANCHOR_SIGNER = (
    SCRIPTS
    / "sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor.py"
)


def _build_chained_anchor(
    policy: dict[str, Any],
    key: Any,
    key_id: str,
    *,
    sequence: int,
    previous: dict[str, Any] | None,
    updated_at: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    return receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        policy,
        key,
        key_id,
        updated_at=updated_at,
        anchor_sequence=sequence,
        previous_anchor=previous,
    )


def test_pin_policy_state_anchor_chain_and_signature_validation(
    tmp_path: Path,
) -> None:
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
    legacy_anchor, _ = _build_policy_state_anchor(
        policy1, v1_key, v1_id, "2026-12-28T07:00:00Z"
    )
    assert "anchor_sequence" not in legacy_anchor

    anchor1, anchor1_sig = _build_chained_anchor(
        policy1,
        v1_key,
        v1_id,
        sequence=1,
        previous=None,
        updated_at="2026-12-28T07:01:00Z",
    )
    anchor2, anchor2_sig = _build_chained_anchor(
        policy2,
        v2_key,
        v2_id,
        sequence=2,
        previous=anchor1,
        updated_at="2026-12-28T07:02:00Z",
    )
    assert anchor1["anchor_sequence"] == 1
    assert anchor1["previous_anchor_sha256"] is None
    assert anchor2["anchor_sequence"] == 2
    assert anchor2["previous_anchor_sha256"] == anchor1["anchor_sha256"]
    assert anchor1["anchor_sha256"] == monitor._sha256_doc(
        {k: v for k, v in anchor1.items() if k != "anchor_sha256"}
    )
    receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        anchor1
    )
    receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        anchor2
    )

    # 链字段必须成组出现，序号 1 前序必须 null，序号 >1 前序必须 64 位 hex。
    missing_prev = dict(anchor1)
    del missing_prev["previous_anchor_sha256"]
    with pytest.raises(ValueError, match="chain fields must be provided together"):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            missing_prev
        )
    missing_seq = dict(anchor1)
    del missing_seq["anchor_sequence"]
    with pytest.raises(ValueError, match="chain fields must be provided together"):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            missing_seq
        )
    bad_seq1_prev = dict(anchor1)
    bad_seq1_prev["previous_anchor_sha256"] = "a" * 64
    with pytest.raises(
        ValueError, match="sequence 1 previous_anchor_sha256 must be null"
    ):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            bad_seq1_prev
        )
    bad_seq2_prev = dict(anchor2)
    bad_seq2_prev["previous_anchor_sha256"] = "not-hex"
    with pytest.raises(ValueError, match="previous_anchor_sha256 must be 64"):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            bad_seq2_prev
        )

    # 构建参数组合与链连续性校验。
    with pytest.raises(ValueError, match="sequence 1 cannot specify previous_anchor"):
        _build_chained_anchor(
            policy1,
            v1_key,
            v1_id,
            sequence=1,
            previous=anchor1,
            updated_at="2026-12-28T07:03:00Z",
        )
    with pytest.raises(ValueError, match="sequence 2 requires previous_anchor"):
        _build_chained_anchor(
            policy2,
            v2_key,
            v2_id,
            sequence=2,
            previous=None,
            updated_at="2026-12-28T07:03:00Z",
        )
    with pytest.raises(ValueError, match="previous anchor is not chained"):
        _build_chained_anchor(
            policy2,
            v2_key,
            v2_id,
            sequence=2,
            previous=legacy_anchor,
            updated_at="2026-12-28T07:03:00Z",
        )
    with pytest.raises(
        ValueError, match="previous anchor sequence 1 does not match expected 2"
    ):
        _build_chained_anchor(
            policy2,
            v2_key,
            v2_id,
            sequence=3,
            previous=anchor1,
            updated_at="2026-12-28T07:03:00Z",
        )
    with pytest.raises(
        ValueError,
        match="min_pin_policy_sequence rollback relative to previous anchor: 1 < 2",
    ):
        _build_chained_anchor(
            policy1,
            v1_key,
            v1_id,
            sequence=3,
            previous=anchor2,
            updated_at="2026-12-28T07:03:00Z",
        )
    with pytest.raises(ValueError, match="previous_anchor requires anchor_sequence"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            policy2,
            v2_key,
            v2_id,
            updated_at="2026-12-28T07:03:00Z",
            previous_anchor=anchor1,
        )

    # 外部锚签名：active 根钥校验通过，previous 根钥严格模式失败。
    sig1_ok = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor1,
        anchor1_sig,
        root_seq1,
        require_active_root=True,
    )
    assert sig1_ok["valid"] is True
    sig2_prev = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor2,
        anchor2_sig,
        root_seq1,
        require_active_root=True,
    )
    assert sig2_prev["valid"] is False
    assert sig2_prev["signer_root_status"] == "previous_public_only"
    assert any("signer root key is not active" in e for e in sig2_prev["errors"])
    sig2_ok = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor2,
        anchor2_sig,
        root_seq2,
        require_active_root=True,
    )
    assert sig2_ok["valid"] is True
    assert sig2_ok["signer_root_status"] == "active"

    # 持久化锚状态构建：未链接旧锚拒绝，链接锚输出自校验状态摘要。
    with pytest.raises(ValueError, match="is not chained"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            legacy_anchor
        )
    state1 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        anchor1, updated_at="2026-12-28T07:04:00Z"
    )
    state2 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        anchor2, updated_at="2026-12-28T07:05:00Z"
    )
    assert state1["anchor_sequence"] == 1
    assert state1["min_pin_policy_sequence"] == 1
    assert state1["pin_policy_sha256"] == policy1["pin_policy_sha256"]
    assert state1["anchor_sha256"] == anchor1["anchor_sha256"]
    assert state2["anchor_sequence"] == 2
    assert state2["min_pin_policy_sequence"] == 2
    assert state2["state_sha256"] == monitor._sha256_doc(
        {k: v for k, v in state2.items() if k != "state_sha256"}
    )
    receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        state2
    )
    tampered_state = dict(state2)
    tampered_state["min_pin_policy_sequence"] = 1
    with pytest.raises(ValueError, match="state_sha256 mismatch"):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            tampered_state
        )

    # 转换语义：initial / idempotent / advance / rollback / fork / gap / 前序失配 / 地板回退 / 未链接。
    initial = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        anchor1, None
    )
    assert initial["valid"] is True
    assert initial["transition"] == "initial"
    assert initial["state_checked"] is False
    require_missing = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        anchor1, None, require_state=True
    )
    assert require_missing["valid"] is False
    assert any("anchor state is required" in e for e in require_missing["errors"])
    no_state_seq2 = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        anchor2, None
    )
    assert no_state_seq2["valid"] is False
    assert any("requires persisted anchor state" in e for e in no_state_seq2["errors"])

    idem1 = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        anchor1, state1, require_state=True
    )
    assert idem1["valid"] is True
    assert idem1["transition"] == "idempotent"
    assert idem1["state_sequence"] == 1
    advance = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        anchor2, state1, require_state=True
    )
    assert advance["valid"] is True
    assert advance["transition"] == "advance"

    rollback = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        anchor1, state2, require_state=True
    )
    assert rollback["valid"] is False
    assert any(
        "anchor rollback detected: sequence 1 < persisted sequence 2" in e
        for e in rollback["errors"]
    )

    # 同序号分叉：序号 2 但地板/策略摘要与持久化锚不同。
    anchor2_fork, _ = _build_chained_anchor(
        policy1,
        v1_key,
        v1_id,
        sequence=2,
        previous=anchor1,
        updated_at="2026-12-28T07:06:00Z",
    )
    fork = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        anchor2_fork, state2, require_state=True
    )
    assert fork["valid"] is False
    assert any(
        "anchor fork at persisted sequence 2: anchor_sha256 or floor fields differ"
        in e
        for e in fork["errors"]
    )

    # 前序摘要失配：合法 seq2 锚挂在另一个 seq1 锚之后。
    anchor1_other, _ = _build_chained_anchor(
        policy1,
        v1_key,
        v1_id,
        sequence=1,
        previous=None,
        updated_at="2026-12-28T07:07:00Z",
    )
    anchor2_wrong_prev, _ = _build_chained_anchor(
        policy2,
        v2_key,
        v2_id,
        sequence=2,
        previous=anchor1_other,
        updated_at="2026-12-28T07:08:00Z",
    )
    prev_mismatch = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        anchor2_wrong_prev, state1, require_state=True
    )
    assert prev_mismatch["valid"] is False
    assert any(
        "previous_anchor_sha256 does not match persisted anchor sha256" in e
        for e in prev_mismatch["errors"]
    )

    # 跳号：合法 seq3 锚（地板 2）对持久化 seq1 状态。
    anchor3, _ = _build_chained_anchor(
        policy2,
        v2_key,
        v2_id,
        sequence=3,
        previous=anchor2,
        updated_at="2026-12-28T07:09:00Z",
    )
    gap = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        anchor3, state1, require_state=True
    )
    assert gap["valid"] is False
    assert any(
        "anchor sequence gap: 3 != persisted sequence 1 + 1" in e
        for e in gap["errors"]
    )

    # 地板回退：手工构造自校验通过的 seq3 文档，最低策略序号从 2 回退到 1。
    rollback_floor = dict(anchor3)
    rollback_floor["min_pin_policy_sequence"] = 1
    rollback_floor["pin_policy_sha256"] = policy1["pin_policy_sha256"]
    rollback_floor["anchor_sha256"] = monitor._sha256_doc(
        {k: v for k, v in rollback_floor.items() if k != "anchor_sha256"}
    )
    receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        rollback_floor
    )
    floor_rollback = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        rollback_floor, state2, require_state=True
    )
    assert floor_rollback["valid"] is False
    assert any(
        "anchor min pin policy sequence rollback detected: 1 < persisted 2" in e
        for e in floor_rollback["errors"]
    )

    unchained = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
        legacy_anchor, None
    )
    assert unchained["valid"] is False
    assert any("anchor is not chained" in e for e in unchained["errors"])


def test_pin_policy_state_anchor_state_enforce_and_signer_cli(
    tmp_path: Path,
) -> None:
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
    anchor1, anchor1_sig = _build_chained_anchor(
        policy1,
        v1_key,
        v1_id,
        sequence=1,
        previous=None,
        updated_at="2026-12-28T08:00:00Z",
    )
    anchor2, anchor2_sig = _build_chained_anchor(
        policy2,
        v2_key,
        v2_id,
        sequence=2,
        previous=anchor1,
        updated_at="2026-12-28T08:01:00Z",
    )
    anchor2_fork, _ = _build_chained_anchor(
        policy1,
        v1_key,
        v1_id,
        sequence=2,
        previous=anchor1,
        updated_at="2026-12-28T08:02:00Z",
    )
    state1 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        anchor1, updated_at="2026-12-28T08:03:00Z"
    )
    state2 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        anchor2, updated_at="2026-12-28T08:04:00Z"
    )

    # 缺失状态文件且要求状态：失败关闭且不创建文件。
    state_path = tmp_path / "pin_anchor_state.json"
    with pytest.raises(ValueError, match="anchor state is required"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            state_path, anchor1, require_state=True
        )
    assert not state_path.exists()

    # 显式初始写入：由 seq1 锚状态文件引导，幂等重复不改写。
    state_path.write_text(json.dumps(state1), encoding="utf-8")
    bytes1 = state_path.read_bytes()
    idem1, updated = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        state_path, anchor1, require_state=True
    )
    assert updated is False
    assert idem1["anchor_sequence"] == 1
    assert state_path.read_bytes() == bytes1

    # 推进 seq1 -> seq2 成功，并持久化 seq2 锚摘要/地板。
    advanced, updated = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        state_path, anchor2, require_state=True
    )
    assert updated is True
    assert advanced["anchor_sequence"] == 2
    assert advanced["min_pin_policy_sequence"] == 2
    assert advanced["anchor_sha256"] == anchor2["anchor_sha256"]
    bytes2 = state_path.read_bytes()
    idem2, updated2 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        state_path, anchor2, require_state=True
    )
    assert updated2 is False
    assert idem2["state_sha256"] == advanced["state_sha256"]

    # 回滚到旧合法 seq1 锚：拒绝且不改写状态文件。
    with pytest.raises(ValueError, match="anchor rollback detected"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            state_path, anchor1, require_state=True
        )
    assert state_path.read_bytes() == bytes2
    # 同序号分叉锚：拒绝且不改写。
    with pytest.raises(ValueError, match="anchor fork at persisted sequence 2"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            state_path, anchor2_fork, require_state=True
        )
    assert state_path.read_bytes() == bytes2

    # 未链接的 v0.5.61 旧锚不能套用链状态。
    legacy_anchor, _ = _build_policy_state_anchor(
        policy1, v1_key, v1_id, "2026-12-28T08:05:00Z"
    )
    legacy_path = tmp_path / "legacy_anchor_state.json"
    with pytest.raises(ValueError, match="anchor is not chained"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            legacy_path, legacy_anchor, require_state=False
        )
    assert not legacy_path.exists()

    # 签发 CLI：seq1 生成初始状态；seq2 依据前序锚生成链式锚并推进初始状态。
    policy1_path = tmp_path / "pin_policy1.json"
    policy2_path = tmp_path / "pin_policy2.json"
    policy1_path.write_text(json.dumps(policy1), encoding="utf-8")
    policy2_path.write_text(json.dumps(policy2), encoding="utf-8")
    cli_anchor1 = tmp_path / "cli_pin_anchor1.json"
    cli_sig1 = tmp_path / "cli_pin_anchor1_sig.json"
    cli_state1 = tmp_path / "cli_pin_anchor_state1.json"
    proc1 = subprocess.run(
        [
            sys.executable,
            str(STATE_ANCHOR_SIGNER),
            "--root-config",
            str(seq1_path),
            "--private-key",
            str(root_v1["private_path"]),
            "--pin-policy",
            str(policy1_path),
            "--anchor-sequence",
            "1",
            "--updated-at",
            "2026-12-28T08:10:00Z",
            "--anchor-out",
            str(cli_anchor1),
            "--signature-out",
            str(cli_sig1),
            "--anchor-state-out",
            str(cli_state1),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode == 0, proc1.stderr
    out1 = json.loads(proc1.stdout)
    assert out1["valid"] is True
    assert out1["anchor_sequence"] == 1
    assert out1["previous_anchor_sha256"] is None
    assert out1["anchor_state_sequence"] == 1
    assert out1["anchor_state_file"] == str(cli_state1)
    anchor1_doc = (
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            cli_anchor1
        )
    )
    state1_doc = (
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            cli_state1
        )
    )
    assert anchor1_doc["anchor_sha256"] == out1["anchor_sha256"]
    assert state1_doc["anchor_sha256"] == out1["anchor_sha256"]

    cli_anchor2 = tmp_path / "cli_pin_anchor2.json"
    cli_sig2 = tmp_path / "cli_pin_anchor2_sig.json"
    cli_state2 = tmp_path / "cli_pin_anchor_state2.json"
    proc2 = subprocess.run(
        [
            sys.executable,
            str(STATE_ANCHOR_SIGNER),
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v2["private_path"]),
            "--pin-policy",
            str(policy2_path),
            "--anchor-sequence",
            "2",
            "--previous-anchor",
            str(cli_anchor1),
            "--require-active-root",
            "--updated-at",
            "2026-12-28T08:11:00Z",
            "--anchor-out",
            str(cli_anchor2),
            "--signature-out",
            str(cli_sig2),
            "--anchor-state-out",
            str(cli_state2),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc2.returncode == 0, proc2.stderr
    out2 = json.loads(proc2.stdout)
    assert out2["anchor_sequence"] == 2
    assert out2["previous_anchor_sha256"] == anchor1_doc["anchor_sha256"]
    assert out2["min_pin_policy_sequence"] == 2
    assert out2["anchor_state_sequence"] == 2
    anchor2_doc = (
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            cli_anchor2
        )
    )
    assert anchor2_doc["previous_anchor_sha256"] == anchor1_doc["anchor_sha256"]
    sig2_loaded = (
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
            cli_sig2
        )
    )
    sig2_check = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        anchor2_doc, sig2_loaded, root_seq2, require_active_root=True
    )
    assert sig2_check["valid"] is True
    state2_doc_loaded = (
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            cli_state2
        )
    )
    assert state2_doc_loaded["anchor_sequence"] == 2

    # CLI 失败路径：缺 --anchor-sequence、前序为旧未链接锚、序号 1 带前序、地板回退。
    bad_state_only = tmp_path / "bad_state_only.json"
    rc_bad_state = subprocess.run(
        [
            sys.executable,
            str(STATE_ANCHOR_SIGNER),
            "--root-config",
            str(seq1_path),
            "--private-key",
            str(root_v1["private_path"]),
            "--pin-policy",
            str(policy1_path),
            "--anchor-out",
            str(tmp_path / "bad_anchor.json"),
            "--signature-out",
            str(tmp_path / "bad_sig.json"),
            "--anchor-state-out",
            str(bad_state_only),
        ],
        capture_output=True,
        text=True,
        check=False,
    ).returncode
    assert rc_bad_state == 2
    assert not bad_state_only.exists()
    assert not (tmp_path / "bad_anchor.json").exists()

    legacy_anchor_path = tmp_path / "legacy_pin_anchor.json"
    receiver_legacy, receiver_sig = _build_policy_state_anchor(
        policy1, v1_key, v1_id, "2026-12-28T08:12:00Z"
    )
    legacy_anchor_path.write_text(json.dumps(receiver_legacy), encoding="utf-8")
    rc_legacy = subprocess.run(
        [
            sys.executable,
            str(STATE_ANCHOR_SIGNER),
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v2["private_path"]),
            "--pin-policy",
            str(policy2_path),
            "--anchor-sequence",
            "2",
            "--previous-anchor",
            str(legacy_anchor_path),
            "--anchor-out",
            str(tmp_path / "bad2_anchor.json"),
            "--signature-out",
            str(tmp_path / "bad2_sig.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert rc_legacy.returncode == 2
    assert "not chained" in rc_legacy.stderr
    assert not (tmp_path / "bad2_anchor.json").exists()

    # 地板回退：seq3 沿用 seq2 前序但策略序号为 1。
    rc_floor = subprocess.run(
        [
            sys.executable,
            str(STATE_ANCHOR_SIGNER),
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v2["private_path"]),
            "--pin-policy",
            str(policy1_path),
            "--anchor-sequence",
            "3",
            "--previous-anchor",
            str(cli_anchor2),
            "--anchor-out",
            str(tmp_path / "bad3_anchor.json"),
            "--signature-out",
            str(tmp_path / "bad3_sig.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert rc_floor.returncode == 2
    assert "min_pin_policy_sequence rollback relative to previous anchor" in rc_floor.stderr
    assert not (tmp_path / "bad3_anchor.json").exists()


def test_receiver_and_offline_cli_pin_policy_state_anchor_chain_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "v562_sender")
    receipt_keys = _key_bundle(tmp_path, "v562_receipt")
    witness_keys = _write_service_keys(tmp_path)
    policy_active = _key_bundle(tmp_path, "v562_policy_active")
    policy_previous = _key_bundle(tmp_path, "v562_policy_previous")
    bundle_key = _key_bundle(tmp_path, "v562_bundle_key")
    root_v1 = _key_bundle(tmp_path, "v562_root_v1")
    root_v2 = _key_bundle(tmp_path, "v562_root_v2")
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
            "frame-pilot-v562-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-28T09:00:00Z",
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
            root_v1["private_path"], "v562 receiver anchor v1"
        )
        v2_key, v2_id = monitor._load_ed25519_signing_key(
            root_v2["private_path"], "v562 receiver anchor v2"
        )
        anchor1, anchor1_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_seq1,
                v1_key,
                v1_id,
                updated_at="2026-12-28T09:01:00Z",
                anchor_sequence=1,
            )
        )
        anchor2, anchor2_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_seq2,
                v2_key,
                v2_id,
                updated_at="2026-12-28T09:02:00Z",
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
                updated_at="2026-12-28T09:03:00Z",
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
                updated_at="2026-12-28T09:04:00Z",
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
        pin_state1 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            pin_policy1, updated_at="2026-12-28T09:05:00Z"
        )
        pin_state2 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            pin_policy2, updated_at="2026-12-28T09:06:00Z"
        )
        pin_state1_path = tmp_path / "pin_state1.json"
        pin_state2_path = tmp_path / "pin_state2.json"
        pin_state1_path.write_text(json.dumps(pin_state1), encoding="utf-8")
        pin_state2_path.write_text(json.dumps(pin_state2), encoding="utf-8")

        # v0.5.62 策略状态外部锚序列链：seq1 无前序，seq2 链接 seq1。
        state_anchor1, state_anchor1_sig = _build_chained_anchor(
            pin_policy1,
            v1_key,
            v1_id,
            sequence=1,
            previous=None,
            updated_at="2026-12-28T09:07:00Z",
        )
        state_anchor2, state_anchor2_sig = _build_chained_anchor(
            pin_policy2,
            v2_key,
            v2_id,
            sequence=2,
            previous=state_anchor1,
            updated_at="2026-12-28T09:08:00Z",
        )
        state_anchor2_fork, state_anchor2_fork_sig = _build_chained_anchor(
            pin_policy1,
            v2_key,
            v2_id,
            sequence=2,
            previous=state_anchor1,
            updated_at="2026-12-28T09:09:00Z",
        )
        state_anchor1_path = tmp_path / "state_anchor1.json"
        state_anchor1_sig_path = tmp_path / "state_anchor1_sig.json"
        state_anchor2_path = tmp_path / "state_anchor2.json"
        state_anchor2_sig_path = tmp_path / "state_anchor2_sig.json"
        state_anchor2_fork_path = tmp_path / "state_anchor2_fork.json"
        state_anchor2_fork_sig_path = tmp_path / "state_anchor2_fork_sig.json"
        for path, doc in (
            (state_anchor1_path, state_anchor1),
            (state_anchor1_sig_path, state_anchor1_sig),
            (state_anchor2_path, state_anchor2),
            (state_anchor2_sig_path, state_anchor2_sig),
            (state_anchor2_fork_path, state_anchor2_fork),
            (state_anchor2_fork_sig_path, state_anchor2_fork_sig),
        ):
            path.write_text(json.dumps(doc), encoding="utf-8")
        state_anchor1_state = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            state_anchor1, updated_at="2026-12-28T09:10:00Z"
        )
        state_anchor2_state = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            state_anchor2, updated_at="2026-12-28T09:11:00Z"
        )
        pin_anchor_state_path = tmp_path / "pin_anchor_state.json"
        pin_anchor_state_path.write_text(
            json.dumps(state_anchor1_state), encoding="utf-8"
        )
        sig_v1 = _signed_trust_config(trust_path, root_v1)
        sig_v2 = _signed_trust_config(trust_path, root_v2)
        (tmp_path / "sig_v2.json").write_text(
            json.dumps(sig_v2, ensure_ascii=False), encoding="utf-8"
        )
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v562-cli", 1, bundle_key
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
            anchor_state: Path,
            pin_policy: dict[str, Any],
            pin_policy_sig: dict[str, Any],
            pin_policy_state: Path,
            state_anchor: dict[str, Any],
            state_anchor_sig: dict[str, Any],
            state_anchor_state: Path,
            require_active_root: bool = True,
            min_sequence: int | None = None,
            expect_sha256: str | None = None,
        ) -> receiver.AlertReceiverApp:
            public_key, public_key_id = anchor.load_log_public_key(
                sender["public_path"]
            )
            receipt_key, receipt_key_id = monitor._load_ed25519_signing_key(
                receipt_keys["private_path"], "v562 alert receipt"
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
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state=state_anchor_state,
            )

        # 引导根状态与根锚状态文件。
        root_state_ok = tmp_path / "root_state_ok.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_ok, root_seq1
        )
        root_state_seq2 = tmp_path / "root_state_seq2.json"
        root_state_seq2.write_bytes(root_state_ok.read_bytes())
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_seq2, root_seq2
        )
        anchor_state_ok = tmp_path / "anchor_state_ok.json"
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            anchor_state_ok, anchor1, require_state=False
        )
        anchor_state_seq2 = tmp_path / "anchor_state_seq2.json"
        anchor_state_seq2.write_bytes(anchor_state_ok.read_bytes())
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            anchor_state_seq2, anchor2, require_state=True
        )

        # 接收端 seq1 启动：链式策略状态锚 + 持久化锚初始状态幂等校验。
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
            state_anchor_state=pin_anchor_state_path,
            min_sequence=1,
            expect_sha256=anchor1["anchor_sha256"],
        )
        health_ok = app_ok.health()[1]
        summary_ok = health_ok["witness_set_policy_trust_bundle"]
        prefix = "trust_root_state_anchor_pin_policy_state_anchor_"
        assert summary_ok[prefix + "configured"] is True
        assert summary_ok[prefix + "valid"] is True
        assert summary_ok[prefix + "chained"] is True
        assert summary_ok[prefix + "sequence"] == 1
        assert summary_ok[prefix + "previous_sha256"] is None
        assert summary_ok[prefix + "state_configured"] is True
        assert summary_ok[prefix + "state_sequence"] == 1
        assert summary_ok[prefix + "state_min_pin_policy_sequence"] == 1
        assert summary_ok[prefix + "state_transition"] == "idempotent"
        assert summary_ok[prefix + "state_updated"] is False
        assert summary_ok[prefix + "state_sha256"] == state_anchor1_state["state_sha256"]
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_chained"
            ]
            is True
        )
        assert (
            health_ok[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_transition"
            ]
            == "idempotent"
        )

        # seq1 锚状态占用后，缺失锚状态文件且配置锚状态路径：启动前失败关闭，不写任何文件。
        missing_state_path = tmp_path / "missing_pin_anchor_state.json"
        with pytest.raises(ValueError, match="anchor state is required"):
            make_app(
                suffix="missing_state",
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
                state_anchor_state=missing_state_path,
                min_sequence=1,
                expect_sha256=anchor1["anchor_sha256"],
            )
        assert not missing_state_path.exists()
        assert not (tmp_path / "ledger_missing_state.jsonl").exists()
        assert not (tmp_path / "policy_state_missing_state.json").exists()
        assert not (tmp_path / "bundle_state_missing_state.json").exists()

        # 接收端 seq2：锚状态自动 advance，策略状态幂等；产生真实回执供离线核验。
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
            state_anchor_state=pin_anchor_state_path,
            min_sequence=2,
            expect_sha256=anchor2["anchor_sha256"],
        )
        summary_chain = app_chain.health()[1]["witness_set_policy_trust_bundle"]
        assert summary_chain[prefix + "chained"] is True
        assert summary_chain[prefix + "sequence"] == 2
        assert summary_chain[prefix + "previous_sha256"] == state_anchor1["anchor_sha256"]
        assert summary_chain[prefix + "state_sequence"] == 2
        assert summary_chain[prefix + "state_min_pin_policy_sequence"] == 2
        assert summary_chain[prefix + "state_updated"] is True
        assert summary_chain[prefix + "state_transition"] == "advance"
        persisted_state2_doc = (
            receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
                pin_anchor_state_path
            )
        )
        assert persisted_state2_doc["anchor_sequence"] == 2
        assert persisted_state2_doc["anchor_sha256"] == state_anchor2["anchor_sha256"]
        assert (
            summary_chain[prefix + "state_sha256"]
            == persisted_state2_doc["state_sha256"]
        )
        persisted_state2_bytes = pin_anchor_state_path.read_bytes()
        assert persisted_state2_bytes != json.dumps(
            state_anchor1_state, indent=2, sort_keys=True
        ).encode() + b"\n"
        assert receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            pin_anchor_state_path
        )["anchor_sequence"] == 2

        receipts_dir = tmp_path / "receipts_chain"
        env = _envelope(tmp_path, sender, "v562-anchor-chain")
        status, response = app_chain.process_request(
            "POST",
            "/v1/alert",
            _headers(env),
            json.dumps(env).encode("utf-8"),
        )
        assert status == 201
        assert response["witness_synced"] == 3
        checkpoint_path = tmp_path / "ledger_chain.jsonl.checkpoint.json"

        def offline_args(
            *,
            root_config_path: Path,
            root_state_path: Path,
            anchor_path: Path,
            anchor_sig_path: Path,
            anchor_state_path: Path,
            pin_policy_path: Path,
            pin_policy_sig_path: Path,
            pin_policy_state_path: Path,
            state_anchor_path: Path,
            state_anchor_sig_path: Path,
            state_anchor_state_path: Path,
        ) -> list[str]:
            return [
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
                str(root_config_path),
                "--policy-trust-bundle-trust-root-state",
                str(root_state_path),
                "--policy-trust-bundle-trust-root-state-anchor",
                str(anchor_path),
                "--policy-trust-bundle-trust-root-state-anchor-signature",
                str(anchor_sig_path),
                "--policy-trust-bundle-trust-root-state-anchor-state",
                str(anchor_state_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
                str(pin_policy_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
                str(pin_policy_sig_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
                str(pin_policy_state_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor",
                str(state_anchor_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature",
                str(state_anchor_sig_path),
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state",
                str(state_anchor_state_path),
            ]

        seq2_args = offline_args(
            root_config_path=seq2_root_path,
            root_state_path=root_state_seq2,
            anchor_path=anchor2_path,
            anchor_sig_path=anchor2_sig_path,
            anchor_state_path=anchor_state_seq2,
            pin_policy_path=pin_policy2_path,
            pin_policy_sig_path=pin_policy2_sig_path,
            pin_policy_state_path=pin_state_chain,
            state_anchor_path=state_anchor2_path,
            state_anchor_sig_path=state_anchor2_sig_path,
            state_anchor_state_path=pin_anchor_state_path,
        )
        out_ok = tmp_path / "verify_anchor_chain_ok.json"
        rc_ok = set_verifier.main(
            seq2_args
            + [
                "--require-active-policy-trust-bundle-trust-root",
                "--out",
                str(out_ok),
            ]
        )
        assert rc_ok == 0, capsys.readouterr().err
        ok = json.loads(out_ok.read_text(encoding="utf-8"))
        report_prefix = (
            "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_"
        )
        assert ok["valid"] is True
        assert ok[report_prefix + "configured"] is True
        assert ok[report_prefix + "valid"] is True
        assert ok[report_prefix + "chained"] is True
        assert ok[report_prefix + "sequence"] == 2
        assert ok[report_prefix + "previous_sha256"] == state_anchor1["anchor_sha256"]
        assert ok[report_prefix + "sha256"] == state_anchor2["anchor_sha256"]
        assert ok[report_prefix + "state_configured"] is True
        assert ok[report_prefix + "state_checked"] is True
        assert ok[report_prefix + "state_sequence"] == 2
        assert ok[report_prefix + "state_min_sequence"] == 2
        assert ok[report_prefix + "state_transition"] == "idempotent"
        assert ok[report_prefix + "state_transition_valid"] is True
        assert (
            ok[report_prefix + "state_sha256"]
            == persisted_state2_doc["state_sha256"]
        )

        # 离线核验：把旧合法 seq1 锚整体回放到已持久化 seq2 状态，拒绝。
        seq1_rollback_args = offline_args(
            root_config_path=seq1_root_path,
            root_state_path=root_state_ok,
            anchor_path=anchor1_path,
            anchor_sig_path=anchor1_sig_path,
            anchor_state_path=anchor_state_ok,
            pin_policy_path=pin_policy1_path,
            pin_policy_sig_path=pin_policy1_sig_path,
            pin_policy_state_path=pin_state1_path,
            state_anchor_path=state_anchor1_path,
            state_anchor_sig_path=state_anchor1_sig_path,
            state_anchor_state_path=pin_anchor_state_path,
        )
        out_rollback = tmp_path / "verify_anchor_chain_rollback.json"
        rc_rollback = set_verifier.main(seq1_rollback_args + ["--out", str(out_rollback)])
        assert rc_rollback == 1
        rollback_rep = json.loads(out_rollback.read_text(encoding="utf-8"))
        assert rollback_rep["valid"] is False
        assert rollback_rep[report_prefix + "state_checked"] is True
        assert rollback_rep[report_prefix + "state_transition"] == "invalid"
        assert any(
            "anchor rollback detected: sequence 1 < persisted sequence 2" in e
            for e in rollback_rep["errors"]
        )

        # 离线核验：同序号 seq2 分叉锚对持久化 seq2 状态，拒绝。
        seq2_fork_args = offline_args(
            root_config_path=seq2_root_path,
            root_state_path=root_state_seq2,
            anchor_path=anchor2_path,
            anchor_sig_path=anchor2_sig_path,
            anchor_state_path=anchor_state_seq2,
            pin_policy_path=pin_policy2_path,
            pin_policy_sig_path=pin_policy2_sig_path,
            pin_policy_state_path=pin_state_chain,
            state_anchor_path=state_anchor2_fork_path,
            state_anchor_sig_path=state_anchor2_fork_sig_path,
            state_anchor_state_path=pin_anchor_state_path,
        )
        out_fork = tmp_path / "verify_anchor_chain_fork.json"
        rc_fork = set_verifier.main(
            seq2_fork_args
            + [
                "--require-active-policy-trust-bundle-trust-root",
                "--out",
                str(out_fork),
            ]
        )
        assert rc_fork == 1
        fork_rep = json.loads(out_fork.read_text(encoding="utf-8"))
        assert fork_rep["valid"] is False
        assert fork_rep[report_prefix + "state_transition"] == "invalid"
        assert any(
            "anchor fork at persisted sequence 2: anchor_sha256 or floor fields differ"
            in e
            for e in fork_rep["errors"]
        )

        # 离线核验 CLI 依赖：仅传锚状态而缺锚签名/锚文档 -> 退出码 2。
        missing_dep = list(seq2_args)
        for flag in (
            "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature",
        ):
            idx = missing_dep.index(flag)
            del missing_dep[idx : idx + 2]
        assert set_verifier.main(missing_dep) == 2
        capsys.readouterr()

        # 接收端：旧合法 seq1 锚 + 已推进 seq2 锚状态 -> 启动回滚失败关闭，不改写任何状态。
        pin_state1_bytes = pin_state1_path.read_bytes()
        root_state_ok_bytes = root_state_ok.read_bytes()
        anchor_state_ok_bytes = anchor_state_ok.read_bytes()
        with pytest.raises(ValueError, match="anchor rollback detected"):
            make_app(
                suffix="rollback_fail",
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
                state_anchor_state=pin_anchor_state_path,
                min_sequence=1,
                expect_sha256=anchor1["anchor_sha256"],
            )
        assert pin_anchor_state_path.read_bytes() == persisted_state2_bytes
        assert pin_state1_path.read_bytes() == pin_state1_bytes
        assert root_state_ok.read_bytes() == root_state_ok_bytes
        assert anchor_state_ok.read_bytes() == anchor_state_ok_bytes
        assert not (tmp_path / "ledger_rollback_fail.jsonl").exists()
        assert not (tmp_path / "policy_state_rollback_fail.json").exists()
        assert not (tmp_path / "bundle_state_rollback_fail.json").exists()

        # 接收端：同序号分叉状态锚 + seq2 持久化状态 -> 启动分叉失败关闭。
        pin_state_chain_bytes = pin_state_chain.read_bytes()
        root_state_seq2_bytes = root_state_seq2.read_bytes()
        anchor_state_seq2_bytes = anchor_state_seq2.read_bytes()
        with pytest.raises(
            ValueError, match="anchor fork at persisted sequence 2"
        ):
            make_app(
                suffix="fork_fail",
                trust_signature=sig_v2,
                trust_root_config=root_seq2,
                root_state=root_state_seq2,
                anchor_doc=anchor2,
                anchor_sig=anchor2_sig,
                anchor_state=anchor_state_seq2,
                pin_policy=pin_policy2,
                pin_policy_sig=pin_policy2_sig,
                pin_policy_state=pin_state_chain,
                state_anchor=state_anchor2_fork,
                state_anchor_sig=state_anchor2_fork_sig,
                state_anchor_state=pin_anchor_state_path,
                min_sequence=2,
                expect_sha256=anchor2["anchor_sha256"],
            )
        assert pin_anchor_state_path.read_bytes() == persisted_state2_bytes
        assert pin_state_chain.read_bytes() == pin_state_chain_bytes
        assert root_state_seq2.read_bytes() == root_state_seq2_bytes
        assert anchor_state_seq2.read_bytes() == anchor_state_seq2_bytes
        assert not (tmp_path / "ledger_fork_fail.jsonl").exists()
        assert not (tmp_path / "policy_state_fork_fail.json").exists()
        assert not (tmp_path / "bundle_state_fork_fail.json").exists()
        assert summary_ok[prefix + "signer_key_id"] == v1_id
        assert summary_chain[prefix + "signer_key_id"] == v2_id
    finally:
        for server, thread in started:
            _stop_server(server, thread)