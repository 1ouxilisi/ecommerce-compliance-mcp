"""v0.5.58 外部锚序列链与持久化锚防回滚状态测试。"""

from __future__ import annotations

import copy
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


def _anchor_app(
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
    trust_signature: dict[str, Any],
    trust_root_config: dict[str, Any],
    trust_root_state: Path,
    trust_root_state_anchor: dict[str, Any] | None,
    trust_root_state_anchor_signature: dict[str, Any] | None,
    trust_root_state_anchor_state: str | Path | None = None,
    require_active_root: bool = True,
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
        witness_set_policy_trust_bundle_trust_root_config=trust_root_config,
        witness_set_policy_trust_bundle_trust_root_state=trust_root_state,
        witness_set_policy_trust_bundle_trust_root_state_anchor=trust_root_state_anchor,
        witness_set_policy_trust_bundle_trust_root_state_anchor_signature=trust_root_state_anchor_signature,
        witness_set_policy_trust_bundle_trust_root_state_anchor_state=trust_root_state_anchor_state,
        require_witness_set_policy_trust_bundle_trust_signature=True,
        require_active_witness_set_policy_trust_bundle_trust_root=require_active_root,
    )


def test_anchor_chain_schema_signer_cli_and_anchor_state_document(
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
        root_v1["private_path"], "anchor chain v1"
    )
    v2_key, v2_id = monitor._load_ed25519_signing_key(
        root_v2["private_path"], "anchor chain v2"
    )

    # v0.5.57 未链接锚保持兼容，但不能进入锚状态转换。
    legacy_anchor, legacy_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1, v1_key, v1_id, updated_at="2026-12-27T12:00:00Z"
        )
    )
    assert "anchor_sequence" not in legacy_anchor
    assert "previous_anchor_sha256" not in legacy_anchor
    assert receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        legacy_anchor, legacy_sig, root_seq1
    )["valid"] is True
    legacy_transition = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
        legacy_anchor, None
    )
    assert legacy_transition["valid"] is False
    assert any("anchor is not chained" in item for item in legacy_transition["errors"])
    with pytest.raises(ValueError, match="not chained"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            legacy_anchor
        )

    anchor1, sig1 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        root_seq1,
        v1_key,
        v1_id,
        updated_at="2026-12-27T12:10:00Z",
        anchor_sequence=1,
    )
    assert anchor1["anchor_sequence"] == 1
    assert anchor1["previous_anchor_sha256"] is None
    assert anchor1["anchor_sha256"] == monitor._sha256_doc(
        {k: v for k, v in anchor1.items() if k != "anchor_sha256"}
    )
    assert receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor1, sig1, root_seq1
    )["valid"] is True
    state1_doc = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        anchor1, updated_at="2026-12-27T12:11:00Z"
    )
    assert state1_doc["anchor_sequence"] == 1
    assert state1_doc["min_root_config_sequence"] == 1
    assert state1_doc["anchor_sha256"] == anchor1["anchor_sha256"]
    assert state1_doc["root_config_sha256"] == root_seq1["config_sha256"]
    assert state1_doc["active_key_id"] == v1_id
    assert state1_doc["state_sha256"] == monitor._sha256_doc(
        {k: v for k, v in state1_doc.items() if k != "state_sha256"}
    )
    assert (
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            state1_doc
        )
        is state1_doc
    )

    anchor2, sig2 = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        root_seq2,
        v2_key,
        v2_id,
        updated_at="2026-12-27T12:20:00Z",
        anchor_sequence=2,
        previous_anchor=anchor1,
    )
    assert anchor2["anchor_sequence"] == 2
    assert anchor2["previous_anchor_sha256"] == anchor1["anchor_sha256"]
    assert anchor2["min_root_config_sequence"] == 2
    assert receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor2, sig2, root_seq2
    )["valid"] is True
    state2_doc = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        anchor2, updated_at="2026-12-27T12:21:00Z"
    )
    assert state2_doc["anchor_sequence"] == 2
    assert state2_doc["min_root_config_sequence"] == 2

    # 构建器链约束：缺前序/错序号/首序带前序/前序未链接/地板回退均拒绝。
    with pytest.raises(ValueError, match="requires previous_anchor"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq2, v2_key, v2_id, anchor_sequence=2
        )
    with pytest.raises(ValueError, match="sequence 1 cannot specify previous_anchor"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1,
            v1_key,
            v1_id,
            anchor_sequence=1,
            previous_anchor=legacy_anchor,
        )
    with pytest.raises(ValueError, match="previous_anchor requires anchor_sequence"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1, v1_key, v1_id, previous_anchor=anchor1
        )
    with pytest.raises(ValueError, match="previous anchor sequence 1 does not match expected 2"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq2,
            v2_key,
            v2_id,
            anchor_sequence=3,
            previous_anchor=anchor1,
        )
    with pytest.raises(ValueError, match="previous anchor is not chained"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq2,
            v2_key,
            v2_id,
            anchor_sequence=2,
            previous_anchor=legacy_anchor,
        )
    with pytest.raises(ValueError, match="min_root_config_sequence rollback relative to previous anchor"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1,
            v1_key,
            v1_id,
            anchor_sequence=3,
            previous_anchor=anchor2,
        )
    with pytest.raises(ValueError, match="anchor_sequence must be a positive integer"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1, v1_key, v1_id, anchor_sequence=True
        )

    # 锚文档链字段成对与取值校验。
    base_anchor = copy.deepcopy(anchor2)

    def expect_anchor_invalid(mutator: Any, pattern: str) -> None:
        doc = copy.deepcopy(base_anchor)
        mutator(doc)
        with pytest.raises(ValueError, match=pattern):
            receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                doc
            )

    expect_anchor_invalid(lambda d: d.pop("previous_anchor_sha256"), "chain fields must be provided together")
    expect_anchor_invalid(lambda d: d.update(anchor_sequence=0), "anchor_sequence must be a positive integer")
    expect_anchor_invalid(lambda d: d.update(anchor_sequence=True), "anchor_sequence must be a positive integer")

    # 序列 1 前序必须为 null；序列 >1 前序必须为 64 位十六进制。
    seq1_bad_prev = copy.deepcopy(anchor1)
    seq1_bad_prev["previous_anchor_sha256"] = "1" * 64
    seq1_bad_prev["anchor_sha256"] = monitor._sha256_doc(
        {k: v for k, v in seq1_bad_prev.items() if k != "anchor_sha256"}
    )
    with pytest.raises(ValueError, match="sequence 1 previous_anchor_sha256 must be null"):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            seq1_bad_prev
        )
    seq2_bad_prev = copy.deepcopy(anchor2)
    seq2_bad_prev["previous_anchor_sha256"] = None
    seq2_bad_prev["anchor_sha256"] = monitor._sha256_doc(
        {k: v for k, v in seq2_bad_prev.items() if k != "anchor_sha256"}
    )
    with pytest.raises(ValueError, match="previous_anchor_sha256"):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            seq2_bad_prev
        )

    # 锚状态文档自哈希与字段校验。
    base_state = copy.deepcopy(state2_doc)

    def expect_state_invalid(mutator: Any, pattern: str) -> None:
        doc = copy.deepcopy(base_state)
        mutator(doc)
        with pytest.raises(ValueError, match=pattern):
            receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
                doc
            )

    expect_state_invalid(lambda d: d.pop("state_sha256"), "missing fields")
    expect_state_invalid(lambda d: d.update(unexpected=1), "unexpected fields")
    expect_state_invalid(lambda d: d.update(state_version=2), "state_version")
    expect_state_invalid(lambda d: d.update(state_type="x"), "state_type")
    expect_state_invalid(lambda d: d.update(anchor_sequence=0), "anchor_sequence must be a positive integer")
    expect_state_invalid(lambda d: d.update(min_root_config_sequence=True), "min_root_config_sequence must be a positive integer")
    expect_state_invalid(lambda d: d.update(anchor_sha256="0" * 63), "anchor_sha256")
    expect_state_invalid(lambda d: d.update(root_config_sha256="bad"), "root_config_sha256")
    expect_state_invalid(lambda d: d.update(active_key_id="bad key!"), "active_key_id")
    expect_state_invalid(lambda d: d.update(updated_at="not-time"), "updated_at")
    expect_state_invalid(lambda d: d.update(state_sha256="0" * 64), "state_sha256 mismatch")

    # 离线签发 CLI：链式签发、状态输出、非法组合退出码 2。
    cli_anchor1 = tmp_path / "cli_anchor1.json"
    cli_sig1 = tmp_path / "cli_sig1.json"
    cli_state1 = tmp_path / "cli_state1.json"
    proc1 = subprocess.run(
        [
            sys.executable,
            str(SIGNER),
            "--root-config",
            str(seq1_path),
            "--private-key",
            str(root_v1["private_path"]),
            "--anchor-out",
            str(cli_anchor1),
            "--signature-out",
            str(cli_sig1),
            "--anchor-sequence",
            "1",
            "--anchor-state-out",
            str(cli_state1),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc1.returncode == 0, proc1.stderr
    out1 = json.loads(proc1.stdout)
    assert out1["anchor_sequence"] == 1
    assert out1["previous_anchor_sha256"] is None
    assert out1["anchor_state_file"] == str(cli_state1)
    assert receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        cli_anchor1
    )["anchor_sequence"] == 1
    assert receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        cli_state1
    )["anchor_sequence"] == 1

    cli_anchor2 = tmp_path / "cli_anchor2.json"
    cli_sig2 = tmp_path / "cli_sig2.json"
    cli_state2 = tmp_path / "cli_state2.json"
    proc2 = subprocess.run(
        [
            sys.executable,
            str(SIGNER),
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v2["private_path"]),
            "--anchor-out",
            str(cli_anchor2),
            "--signature-out",
            str(cli_sig2),
            "--anchor-sequence",
            "2",
            "--previous-anchor",
            str(cli_anchor1),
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
    assert out2["previous_anchor_sha256"] == out1["anchor_sha256"]
    assert receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        cli_state2
    )["anchor_sequence"] == 2
    loaded_sig2 = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        cli_sig2
    )
    loaded_anchor2 = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        cli_anchor2
    )
    assert receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        loaded_anchor2, loaded_sig2, root_seq2
    )["valid"] is True

    missing_prev = subprocess.run(
        [
            sys.executable,
            str(SIGNER),
            "--root-config",
            str(seq2_path),
            "--private-key",
            str(root_v2["private_path"]),
            "--anchor-out",
            str(tmp_path / "bad_anchor.json"),
            "--signature-out",
            str(tmp_path / "bad_sig.json"),
            "--anchor-sequence",
            "2",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert missing_prev.returncode == 2
    assert not (tmp_path / "bad_anchor.json").exists()
    state_without_chain = subprocess.run(
        [
            sys.executable,
            str(SIGNER),
            "--root-config",
            str(seq1_path),
            "--private-key",
            str(root_v1["private_path"]),
            "--anchor-out",
            str(tmp_path / "bad_anchor2.json"),
            "--signature-out",
            str(tmp_path / "bad_sig2.json"),
            "--anchor-state-out",
            str(tmp_path / "bad_state2.json"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert state_without_chain.returncode == 2
    assert not (tmp_path / "bad_state2.json").exists()


def test_anchor_state_transition_rollback_fork_gap_floor_and_enforce(
    tmp_path: Path,
) -> None:
    root_v1 = _key_bundle(tmp_path, "root_v1")
    root_v2 = _key_bundle(tmp_path, "root_v2")
    seq1_path = _chained_root_config_doc(
        tmp_path / "root_seq1.json",
        root_v1["key_id"],
        [{"key": root_v1, "status": "active"}],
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
    seq3_path = _chained_root_config_doc(
        tmp_path / "root_seq3.json",
        root_v1["key_id"],
        [
            {"key": root_v1, "status": "active"},
            {"key": root_v2, "status": "previous_public_only"},
        ],
        sequence=3,
        previous_sha256=root_seq2["config_sha256"],
    )
    root_seq3 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        seq3_path
    )
    v1_key, v1_id = monitor._load_ed25519_signing_key(
        root_v1["private_path"], "anchor state v1"
    )
    v2_key, v2_id = monitor._load_ed25519_signing_key(
        root_v2["private_path"], "anchor state v2"
    )
    anchor1, _ = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        root_seq1,
        v1_key,
        v1_id,
        updated_at="2026-12-27T12:30:00Z",
        anchor_sequence=1,
    )
    anchor2, _ = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        root_seq2,
        v2_key,
        v2_id,
        updated_at="2026-12-27T12:40:00Z",
        anchor_sequence=2,
        previous_anchor=anchor1,
    )
    anchor3, _ = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        root_seq3,
        v1_key,
        v1_id,
        updated_at="2026-12-27T12:50:00Z",
        anchor_sequence=3,
        previous_anchor=anchor2,
    )
    anchor2_fork, _ = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        root_seq2,
        v2_key,
        v2_id,
        updated_at="2026-12-27T12:41:00Z",
        anchor_sequence=2,
        previous_anchor=anchor1,
    )
    assert anchor2_fork["anchor_sha256"] != anchor2["anchor_sha256"]

    state_path = tmp_path / "anchor_state.json"
    # 接收端语义：配置锚状态时缺失状态文件必须失败关闭，且不创建文件。
    missing = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
        anchor1, None, require_state=True
    )
    assert missing["valid"] is False
    assert any("anchor state is required" in item for item in missing["errors"])
    with pytest.raises(ValueError, match="anchor state is required"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            state_path, anchor1, require_state=True
        )
    assert not state_path.exists()

    # 离线引导可初始化 seq1 状态，再以 require_state=True 幂等启动。
    state1, updated1 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        state_path, anchor1
    )
    assert updated1 is True
    assert state1["anchor_sequence"] == 1
    state1_bytes = state_path.read_bytes()
    again1, updated_again1 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        state_path, anchor1, require_state=True
    )
    assert updated_again1 is False
    assert again1 == state1
    assert state_path.read_bytes() == state1_bytes

    report_seq1 = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
        anchor1, state1, require_state=True
    )
    assert report_seq1["valid"] is True
    assert report_seq1["transition"] == "idempotent"
    assert report_seq1["anchor_sequence"] == 1
    assert report_seq1["chained"] is True
    assert report_seq1["previous_anchor_sha256"] is None
    assert report_seq1["state_sequence"] == 1
    assert report_seq1["state_min_root_config_sequence"] == 1

    # 推进 seq2：前序摘要与状态一致，成功写入并幂等。
    state2, updated2 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        state_path, anchor2, require_state=True
    )
    assert updated2 is True
    assert state2["anchor_sequence"] == 2
    assert state2["min_root_config_sequence"] == 2
    assert state2["anchor_sha256"] == anchor2["anchor_sha256"]
    state2_bytes = state_path.read_bytes()
    again2, updated_again2 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        state_path, anchor2, require_state=True
    )
    assert updated_again2 is False
    assert again2 == state2
    assert state_path.read_bytes() == state2_bytes

    # 回滚：seq1 锚对 seq2 状态 -> 拒绝且文件字节不变。
    rollback = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
        anchor1, state2, require_state=True
    )
    assert rollback["valid"] is False
    assert any("anchor rollback detected" in item for item in rollback["errors"])
    with pytest.raises(ValueError, match="anchor rollback detected"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            state_path, anchor1, require_state=True
        )
    assert state_path.read_bytes() == state2_bytes

    # 同序号分叉 -> 拒绝且文件字节不变。
    fork = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
        anchor2_fork, state2, require_state=True
    )
    assert fork["valid"] is False
    assert any("anchor fork at persisted sequence 2" in item for item in fork["errors"])
    with pytest.raises(ValueError, match="anchor fork at persisted sequence 2"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            state_path, anchor2_fork, require_state=True
        )
    assert state_path.read_bytes() == state2_bytes

    # 跳号：seq3 锚对 seq1 状态 -> 拒绝。
    gap_state_path = tmp_path / "anchor_state_seq1.json"
    gap_state_path.write_bytes(state1_bytes)
    gap = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
        anchor3, state1, require_state=True
    )
    assert gap["valid"] is False
    assert any("anchor sequence gap" in item for item in gap["errors"])
    with pytest.raises(ValueError, match="anchor sequence gap"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            gap_state_path, anchor3, require_state=True
        )
    assert gap_state_path.read_bytes() == state1_bytes

    # 前序摘要失配（自哈希合法但链接到错误前序）。
    bad_prev = copy.deepcopy(anchor3)
    bad_prev["previous_anchor_sha256"] = "1" * 64
    bad_prev["anchor_sha256"] = monitor._sha256_doc(
        {k: v for k, v in bad_prev.items() if k != "anchor_sha256"}
    )
    prev_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
        bad_prev, state2, require_state=True
    )
    assert prev_report["valid"] is False
    assert any(
        "previous_anchor_sha256 does not match persisted anchor sha256" in item
        for item in prev_report["errors"]
    )

    # 锚地板回退：序号前进但 min_root_config_sequence 低于持久化值。
    bad_floor = copy.deepcopy(anchor3)
    bad_floor["min_root_config_sequence"] = 1
    bad_floor["anchor_sha256"] = monitor._sha256_doc(
        {k: v for k, v in bad_floor.items() if k != "anchor_sha256"}
    )
    floor_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
        bad_floor, state2, require_state=True
    )
    assert floor_report["valid"] is False
    assert any(
        "anchor min root config sequence rollback detected" in item
        for item in floor_report["errors"]
    )

    # 未链接锚无法进入锚状态转换。
    legacy_anchor = copy.deepcopy(anchor1)
    legacy_anchor.pop("anchor_sequence")
    legacy_anchor.pop("previous_anchor_sha256")
    legacy_anchor["anchor_sha256"] = monitor._sha256_doc(
        {k: v for k, v in legacy_anchor.items() if k != "anchor_sha256"}
    )
    unchained = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
        legacy_anchor, state2, require_state=True
    )
    assert unchained["valid"] is False
    assert any("anchor is not chained" in item for item in unchained["errors"])

    # 锚状态文件损坏/自哈希不符 -> 加载拒绝。
    bad_state_path = tmp_path / "bad_anchor_state.json"
    bad_doc = copy.deepcopy(state2)
    bad_doc["min_root_config_sequence"] = 5
    bad_state_path.write_text(json.dumps(bad_doc), encoding="utf-8")
    with pytest.raises(ValueError, match="state_sha256 mismatch"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            bad_state_path
        )
    with pytest.raises(ValueError, match="failed to read"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            tmp_path / "missing_anchor_state.json"
        )
    bad_json = tmp_path / "bad_anchor_state_json.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            bad_json
        )


def test_receiver_and_offline_verifier_anchor_state_chained_end_to_end(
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
            "frame-pilot-v558-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-27T13:00:00Z",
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
            root_v1["private_path"], "receiver anchor v1"
        )
        v2_key, v2_id = monitor._load_ed25519_signing_key(
            root_v2["private_path"], "receiver anchor v2"
        )
        anchor1, anchor1_sig = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1,
            v1_key,
            v1_id,
            updated_at="2026-12-27T13:05:00Z",
            anchor_sequence=1,
        )
        anchor2, anchor2_sig = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq2,
            v2_key,
            v2_id,
            updated_at="2026-12-27T13:10:00Z",
            anchor_sequence=2,
            previous_anchor=anchor1,
        )
        anchor2_fork, anchor2_fork_sig = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq2,
            v2_key,
            v2_id,
            updated_at="2026-12-27T13:11:00Z",
            anchor_sequence=2,
            previous_anchor=anchor1,
        )
        anchor1_path = tmp_path / "anchor1.json"
        anchor1_sig_path = tmp_path / "anchor1_sig.json"
        anchor2_path = tmp_path / "anchor2.json"
        anchor2_sig_path = tmp_path / "anchor2_sig.json"
        anchor1_path.write_text(json.dumps(anchor1), encoding="utf-8")
        anchor1_sig_path.write_text(json.dumps(anchor1_sig), encoding="utf-8")
        anchor2_path.write_text(json.dumps(anchor2), encoding="utf-8")
        anchor2_sig_path.write_text(json.dumps(anchor2_sig), encoding="utf-8")
        anchor2_state1_doc = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            anchor1, updated_at="2026-12-27T13:06:00Z"
        )
        anchor2_state2_doc = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            anchor2, updated_at="2026-12-27T13:12:00Z"
        )
        anchor_state_path = tmp_path / "anchor_state.json"
        anchor_state_path.write_text(
            json.dumps(anchor1_state_doc := anchor2_state1_doc), encoding="utf-8"
        )
        sig_v1 = _signed_trust_config(trust_path, root_v1)
        sig_v1_path = tmp_path / "sig_v1.json"
        sig_v1_path.write_text(json.dumps(sig_v1, ensure_ascii=False), encoding="utf-8")
        sig_v2 = _signed_trust_config(trust_path, root_v2)
        sig_v2_path = tmp_path / "sig_v2.json"
        sig_v2_path.write_text(json.dumps(sig_v2, ensure_ascii=False), encoding="utf-8")
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v558-cli-seq1", 1, bundle_key
        )
        bundle_path = tmp_path / "bundle.json"
        bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")

        ledgers = [tmp_path / f"ledger_{i}.jsonl" for i in range(4)]
        receipts_dir = tmp_path / "receipts"
        root_state_path = tmp_path / "root_config_state.json"

        # 配置锚状态但状态文件缺失：启动失败关闭，不创建根/策略/信封状态。
        with pytest.raises(ValueError, match="anchor state is required"):
            _anchor_app(
                sender,
                receipt_keys,
                ledger=ledgers[0],
                checkpoint=Path(str(ledgers[0]) + ".checkpoint.json"),
                witness_set=witness_set,
                policy=policy,
                policy_trust=policy_trust,
                policy_state=tmp_path / "policy_state_0.json",
                trust_bundle=bundle,
                trust_bundle_state=tmp_path / "bundle_state_0.json",
                trust_bundle_trust=trust,
                trust_signature=sig_v1,
                trust_root_config=root_seq1,
                trust_root_state=root_state_path,
                trust_root_state_anchor=anchor1,
                trust_root_state_anchor_signature=anchor1_sig,
                trust_root_state_anchor_state=tmp_path / "missing_anchor_state.json",
            )
        assert not root_state_path.exists()
        assert not (tmp_path / "policy_state_0.json").exists()
        assert not (tmp_path / "bundle_state_0.json").exists()
        assert not (tmp_path / "missing_anchor_state.json").exists()

        # 引导根状态 seq1 后，以锚 seq1 + 锚状态 seq1 启动：幂等。
        state1, updated1 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_path, root_seq1
        )
        assert updated1 is True
        state1_bytes = root_state_path.read_bytes()
        anchor_state_before = anchor_state_path.read_bytes()
        app1 = _anchor_app(
            sender,
            receipt_keys,
            ledger=ledgers[0],
            checkpoint=Path(str(ledgers[0]) + ".checkpoint.json"),
            witness_set=witness_set,
            witness_receipt_dir=receipts_dir,
            policy=policy,
            policy_trust=policy_trust,
            policy_state=tmp_path / "policy_state_1.json",
            trust_bundle=bundle,
            trust_bundle_state=tmp_path / "bundle_state_1.json",
            trust_bundle_trust=trust,
            trust_signature=sig_v1,
            trust_root_config=root_seq1,
            trust_root_state=root_state_path,
            trust_root_state_anchor=anchor1,
            trust_root_state_anchor_signature=anchor1_sig,
            trust_root_state_anchor_state=anchor_state_path,
        )
        status, health1 = app1.health()
        assert status == 200
        summary1 = health1["witness_set_policy_trust_bundle"]
        assert summary1["trust_root_state_anchor_chained"] is True
        assert summary1["trust_root_state_anchor_sequence"] == 1
        assert summary1["trust_root_state_anchor_previous_sha256"] is None
        assert summary1["trust_root_state_anchor_state_configured"] is True
        assert summary1["trust_root_state_anchor_state_sequence"] == 1
        assert summary1["trust_root_state_anchor_state_min_sequence"] == 1
        assert summary1["trust_root_state_anchor_state_updated"] is False
        assert summary1["trust_root_state_anchor_state_transition"] == "idempotent"
        assert anchor_state_path.read_bytes() == anchor_state_before
        assert (
            health1[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_chained"
            ]
            is True
        )
        assert (
            health1[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_sequence"
            ]
            == 1
        )
        assert (
            health1[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_state_sequence"
            ]
            == 1
        )
        env = _envelope(tmp_path, sender, "v558-anchor-state")
        status, response = app1.process_request(
            "POST", "/v1/alert", _headers(env), json.dumps(env).encode("utf-8")
        )
        assert status == 201
        assert response["witness_synced"] == 3
        ledger_input = ledgers[0]
        checkpoint_input = Path(str(ledgers[0]) + ".checkpoint.json")

        # 用旧锚地板=1 启动 seq2 轮换根配置：非严格模式下旧锚仍受信任，根状态推进到 seq2，锚状态保持 seq1 幂等。
        app2 = _anchor_app(
            sender,
            receipt_keys,
            ledger=ledger_input,
            checkpoint=checkpoint_input,
            witness_set=witness_set,
            policy=policy,
            policy_trust=policy_trust,
            policy_state=tmp_path / "policy_state_2.json",
            trust_bundle=bundle,
            trust_bundle_state=tmp_path / "bundle_state_2.json",
            trust_bundle_trust=trust,
            trust_signature=sig_v2,
            trust_root_config=root_seq2,
            trust_root_state=root_state_path,
            trust_root_state_anchor=anchor1,
            trust_root_state_anchor_signature=anchor1_sig,
            trust_root_state_anchor_state=anchor_state_path,
            require_active_root=False,
        )
        summary2 = app2.health()[1]["witness_set_policy_trust_bundle"]
        assert summary2["trust_root_config_sequence"] == 2
        assert summary2["trust_root_config_transition"] == "advance"
        assert summary2["trust_root_state_anchor_sequence"] == 1
        assert summary2["trust_root_state_anchor_state_transition"] == "idempotent"
        state2_root_bytes = root_state_path.read_bytes()
        assert anchor_state_path.read_bytes() == anchor_state_before

        # 切换锚 seq2 且传旧锚状态 seq1：启动时锚状态自动 advance 到 seq2，根状态幂等。
        app3 = _anchor_app(
            sender,
            receipt_keys,
            ledger=ledger_input,
            checkpoint=checkpoint_input,
            witness_set=witness_set,
            policy=policy,
            policy_trust=policy_trust,
            policy_state=tmp_path / "policy_state_3.json",
            trust_bundle=bundle,
            trust_bundle_state=tmp_path / "bundle_state_3.json",
            trust_bundle_trust=trust,
            trust_signature=sig_v2,
            trust_root_config=root_seq2,
            trust_root_state=root_state_path,
            trust_root_state_anchor=anchor2,
            trust_root_state_anchor_signature=anchor2_sig,
            trust_root_state_anchor_state=anchor_state_path,
        )
        summary3 = app3.health()[1]["witness_set_policy_trust_bundle"]
        assert summary3["trust_root_state_anchor_sequence"] == 2
        assert summary3["trust_root_state_anchor_previous_sha256"] == anchor1["anchor_sha256"]
        assert summary3["trust_root_state_anchor_state_sequence"] == 2
        assert summary3["trust_root_state_anchor_state_min_sequence"] == 2
        assert summary3["trust_root_state_anchor_state_updated"] is True
        assert summary3["trust_root_state_anchor_state_transition"] == "advance"
        assert summary3["trust_root_config_transition"] == "idempotent"
        assert root_state_path.read_bytes() == state2_root_bytes
        anchor_state2_bytes = anchor_state_path.read_bytes()
        assert anchor_state2_bytes != anchor_state_before
        assert receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            anchor_state_path
        )["anchor_sha256"] == anchor2["anchor_sha256"]

        # 旧锚 seq1 + 已推进锚状态 seq2：启动回滚失败关闭，不改写任何状态。
        with pytest.raises(ValueError, match="anchor rollback detected"):
            _anchor_app(
                sender,
                receipt_keys,
                ledger=ledgers[2],
                checkpoint=Path(str(ledgers[2]) + ".checkpoint.json"),
                witness_set=witness_set,
                policy=policy,
                policy_trust=policy_trust,
                policy_state=tmp_path / "policy_state_4.json",
                trust_bundle=bundle,
                trust_bundle_state=tmp_path / "bundle_state_4.json",
                trust_bundle_trust=trust,
                trust_signature=sig_v1,
                trust_root_config=root_seq1,
                trust_root_state=root_state_path,
                trust_root_state_anchor=anchor1,
                trust_root_state_anchor_signature=anchor1_sig,
                trust_root_state_anchor_state=anchor_state_path,
            )
        assert anchor_state_path.read_bytes() == anchor_state2_bytes
        assert not (tmp_path / "policy_state_4.json").exists()

        # 同序号分叉锚 + 锚状态 seq2：启动分叉失败关闭。
        with pytest.raises(ValueError, match="anchor fork at persisted sequence 2"):
            _anchor_app(
                sender,
                receipt_keys,
                ledger=ledgers[2],
                checkpoint=Path(str(ledgers[2]) + ".checkpoint.json"),
                witness_set=witness_set,
                policy=policy,
                policy_trust=policy_trust,
                policy_state=tmp_path / "policy_state_5.json",
                trust_bundle=bundle,
                trust_bundle_state=tmp_path / "bundle_state_5.json",
                trust_bundle_trust=trust,
                trust_signature=sig_v2,
                trust_root_config=root_seq2,
                trust_root_state=root_state_path,
                trust_root_state_anchor=anchor2_fork,
                trust_root_state_anchor_signature=anchor2_fork_sig,
                trust_root_state_anchor_state=anchor_state_path,
            )
        assert anchor_state_path.read_bytes() == anchor_state2_bytes
        assert not (tmp_path / "policy_state_5.json").exists()

        # 离线核验 CLI：根 seq2、锚 seq2、锚状态 seq2、根状态 seq2 全部通过。
        base = [
            "--config",
            str(config_path),
            "--receipts-dir",
            str(receipts_dir),
            "--receiver-public-key",
            str(receipt_keys["public_path"]),
            "--checkpoint",
            str(checkpoint_input),
            "--policy",
            str(policy_path),
            "--policy-trust-config",
            str(policy_trust_path),
            "--policy-trust-bundle",
            str(bundle_path),
            "--policy-trust-bundle-trust-config",
            str(trust_path),
            "--policy-trust-bundle-trust-config-signature",
            str(sig_v2_path),
            "--policy-trust-bundle-trust-root-config",
            str(seq2_root_path),
            "--policy-trust-bundle-trust-root-state",
            str(root_state_path),
            "--policy-trust-bundle-trust-root-state-anchor",
            str(anchor2_path),
            "--policy-trust-bundle-trust-root-state-anchor-signature",
            str(anchor2_sig_path),
            "--policy-trust-bundle-trust-root-state-anchor-state",
            str(anchor_state_path),
            "--require-signed-policy-trust-bundle-trust-config",
            "--require-active-policy-trust-bundle-trust-root",
        ]
        out_ok = tmp_path / "verify_anchor_state_ok.json"
        rc = set_verifier.main(base + ["--out", str(out_ok)])
        assert rc == 0, capsys.readouterr().err
        ok = json.loads(out_ok.read_text(encoding="utf-8"))
        assert ok["valid"] is True
        assert ok["policy_trust_bundle_trust_root_state_anchor_chained"] is True
        assert ok["policy_trust_bundle_trust_root_state_anchor_sequence"] == 2
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_previous_sha256"]
            == anchor1["anchor_sha256"]
        )
        assert ok["policy_trust_bundle_trust_root_state_anchor_state_configured"] is True
        assert ok["policy_trust_bundle_trust_root_state_anchor_state_checked"] is True
        assert ok["policy_trust_bundle_trust_root_state_anchor_state_sequence"] == 2
        assert ok["policy_trust_bundle_trust_root_state_anchor_state_min_sequence"] == 2
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_state_transition"]
            == "idempotent"
        )
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_state_transition_valid"]
            is True
        )
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_state_file"]
            == str(anchor_state_path)
        )
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_state_report"]["valid"]
            is True
        )
        capsys.readouterr()

        # 离线核验：锚 seq1 + 锚状态 seq2 -> 退出码 1，报告锚回滚。
        out_rollback = tmp_path / "verify_anchor_state_rollback.json"
        rb_args = list(base)
        idx = rb_args.index("--policy-trust-bundle-trust-root-state-anchor")
        rb_args[idx + 1] = str(anchor1_path)
        idx_sig = rb_args.index(
            "--policy-trust-bundle-trust-root-state-anchor-signature"
        )
        rb_args[idx_sig + 1] = str(anchor1_sig_path)
        idx_root = rb_args.index("--policy-trust-bundle-trust-root-config")
        rb_args[idx_root + 1] = str(seq1_root_path)
        idx_cfg_sig = rb_args.index(
            "--policy-trust-bundle-trust-config-signature"
        )
        rb_args[idx_cfg_sig + 1] = str(sig_v1_path)
        rc_rollback = set_verifier.main(rb_args + ["--out", str(out_rollback)])
        assert rc_rollback == 1
        rb_rep = json.loads(out_rollback.read_text(encoding="utf-8"))
        assert rb_rep["valid"] is False
        assert (
            rb_rep["policy_trust_bundle_trust_root_state_anchor_state_transition_valid"]
            is False
        )
        assert any(
            "anchor rollback detected" in item for item in rb_rep["errors"]
        )
        capsys.readouterr()

        # 离线核验：锚 seq2 + 锚状态 seq1 -> 有效前进（只读校验支持待推进状态）。
        state1_copy = tmp_path / "anchor_state_seq1_copy.json"
        state1_copy.write_bytes(anchor_state_before)
        out_advance = tmp_path / "verify_anchor_state_advance.json"
        adv_args = list(base)
        idx_state = adv_args.index(
            "--policy-trust-bundle-trust-root-state-anchor-state"
        )
        adv_args[idx_state + 1] = str(state1_copy)
        rc_advance = set_verifier.main(adv_args + ["--out", str(out_advance)])
        assert rc_advance == 0, capsys.readouterr().err
        adv_rep = json.loads(out_advance.read_text(encoding="utf-8"))
        assert adv_rep["valid"] is True
        assert (
            adv_rep["policy_trust_bundle_trust_root_state_anchor_state_transition"]
            == "advance"
        )
        assert state1_copy.read_bytes() == anchor_state_before
        capsys.readouterr()

        # 离线核验：锚状态参数缺少锚或签名路径 -> 退出码 2。
        rc_missing_anchor = set_verifier.main(
            [
                "--config",
                str(config_path),
                "--receipts-dir",
                str(receipts_dir),
                "--policy-trust-bundle-trust-root-state-anchor-state",
                str(anchor_state_path),
            ]
        )
        assert rc_missing_anchor == 2
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)