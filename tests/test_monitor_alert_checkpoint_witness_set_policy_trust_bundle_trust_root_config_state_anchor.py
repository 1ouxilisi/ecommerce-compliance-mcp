"""v0.5.57 信任根公钥策略配置防回滚状态外部签名锚测试。"""

from __future__ import annotations

import base64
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


def _anchored_state_app(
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
    trust_signature: dict[str, Any],
    trust_root_config: dict[str, Any],
    trust_root_state: Path,
    trust_root_state_anchor: dict[str, Any] | None,
    trust_root_state_anchor_signature: dict[str, Any] | None,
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
        require_witness_set_policy_trust_bundle_trust_signature=True,
        require_active_witness_set_policy_trust_bundle_trust_root=require_active_root,
    )


def test_root_state_anchor_schema_signature_matrix_and_signer_script(
    tmp_path: Path,
) -> None:
    root_v1 = _key_bundle(tmp_path, "root_v1")
    root_v2 = _key_bundle(tmp_path, "root_v2")
    root_revoked = _key_bundle(tmp_path, "root_revoked")
    root_untrusted = _key_bundle(tmp_path, "root_untrusted")
    seq1_path = _chained_root_config_doc(
        tmp_path / "root_seq1.json",
        root_v1["key_id"],
        [
            {"key": root_v1, "status": "active"},
            {"key": root_v2, "status": "previous_public_only"},
            {
                "key": root_revoked,
                "status": "revoked",
                "revocation_reason": "retired",
            },
        ],
        sequence=1,
    )
    root_seq1 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        seq1_path
    )
    root_v1_key, root_v1_id = monitor._load_ed25519_signing_key(
        root_v1["private_path"], "root anchor"
    )
    root_v2_key, root_v2_id = monitor._load_ed25519_signing_key(
        root_v2["private_path"], "root anchor previous"
    )
    revoked_key, revoked_id = monitor._load_ed25519_signing_key(
        root_revoked["private_path"], "root anchor revoked"
    )
    untrusted_key, untrusted_id = monitor._load_ed25519_signing_key(
        root_untrusted["private_path"], "root anchor untrusted"
    )

    anchor_doc, signature_doc = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1,
            root_v1_key,
            root_v1_id,
            updated_at="2026-12-27T12:00:00Z",
        )
    )
    assert anchor_doc["min_root_config_sequence"] == 1
    assert anchor_doc["root_config_sha256"] == root_seq1["config_sha256"]
    assert anchor_doc["active_key_id"] == root_v1_id
    assert anchor_doc["anchor_sha256"] == monitor._sha256_doc(
        {k: v for k, v in anchor_doc.items() if k != "anchor_sha256"}
    )
    assert (
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            anchor_doc
        )
        is anchor_doc
    )
    assert (
        receiver.witness_set_policy_trust_bundle_trust_root_config_state_anchor_sha256(
            anchor_doc
        )
        == monitor._sha256_doc(anchor_doc)
    )
    report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor_doc, signature_doc, root_seq1
    )
    assert report["valid"] is True
    assert report["signature_valid"] is True
    assert report["anchor_sha256_matches"] is True
    assert report["signer_key_id"] == root_v1_id
    assert report["signer_root_status"] == "active"
    assert report["signer_root_active"] is True

    prev_anchor, prev_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1, root_v2_key, root_v2_id
        )
    )
    prev_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        prev_anchor, prev_sig, root_seq1
    )
    assert prev_report["valid"] is True
    assert prev_report["signer_root_status"] == "previous_public_only"
    strict_prev = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        prev_anchor, prev_sig, root_seq1, require_active_root=True
    )
    assert strict_prev["valid"] is False
    assert any("signer root key is not active" in item for item in strict_prev["errors"])

    revoked_anchor, revoked_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1, revoked_key, revoked_id
        )
    )
    revoked_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        revoked_anchor, revoked_sig, root_seq1
    )
    assert revoked_report["valid"] is False
    assert any("signer root key revoked" in item for item in revoked_report["errors"])

    untrusted_anchor, untrusted_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            root_seq1, untrusted_key, untrusted_id
        )
    )
    untrusted_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        untrusted_anchor, untrusted_sig, root_seq1
    )
    assert untrusted_report["valid"] is False
    assert any("signer root key is not trusted" in item for item in untrusted_report["errors"])

    # 锚文档自校验：篡改字段但未重算 anchor_sha256 -> 结构校验失败。
    tampered_anchor = copy.deepcopy(anchor_doc)
    tampered_anchor["min_root_config_sequence"] = 2
    with pytest.raises(ValueError, match="anchor_sha256 mismatch"):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            tampered_anchor
        )
    # 重算自校验摘要但摘要与签名绑定失配 -> 验签失败。
    tampered_anchor["anchor_sha256"] = monitor._sha256_doc(
        {k: v for k, v in tampered_anchor.items() if k != "anchor_sha256"}
    )
    digest_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        tampered_anchor, signature_doc, root_seq1
    )
    assert digest_report["valid"] is False
    assert any("anchor_sha256 does not match anchor" in item for item in digest_report["errors"])

    # 签名伪造（64 字节全零仍满足结构）-> 密码学验签失败。
    forged_sig = copy.deepcopy(signature_doc)
    forged_sig["signature"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    forged_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor_doc, forged_sig, root_seq1
    )
    assert forged_report["valid"] is False
    assert any("anchor signature invalid" in item for item in forged_report["errors"])
    missing_sig_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor_doc, None, root_seq1
    )
    assert missing_sig_report["configured"] is False
    assert missing_sig_report["valid"] is False
    assert any("signature is required" in item for item in missing_sig_report["errors"])

    base_anchor = copy.deepcopy(anchor_doc)

    def expect_anchor_invalid(mutator: Any, pattern: str) -> None:
        doc = copy.deepcopy(base_anchor)
        mutator(doc)
        with pytest.raises(ValueError, match=pattern):
            receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                doc
            )

    expect_anchor_invalid(lambda d: d.pop("anchor_sha256"), "missing fields")
    expect_anchor_invalid(lambda d: d.update(unexpected=1), "unexpected fields")
    expect_anchor_invalid(lambda d: d.update(anchor_version=2), "anchor_version")
    expect_anchor_invalid(lambda d: d.update(anchor_type="x"), "anchor_type")
    expect_anchor_invalid(lambda d: d.update(min_root_config_sequence=0), "positive integer")
    expect_anchor_invalid(lambda d: d.update(min_root_config_sequence=True), "positive integer")
    expect_anchor_invalid(lambda d: d.update(root_config_sha256="abc"), "root_config_sha256")
    expect_anchor_invalid(lambda d: d.update(active_key_id="bad key!"), "active_key_id")
    expect_anchor_invalid(lambda d: d.update(updated_at="not-time"), "updated_at")
    expect_anchor_invalid(lambda d: d.update(anchor_sha256="0" * 64), "anchor_sha256 mismatch")

    base_sig = copy.deepcopy(signature_doc)

    def expect_sig_invalid(mutator: Any, pattern: str) -> None:
        doc = copy.deepcopy(base_sig)
        mutator(doc)
        with pytest.raises(ValueError, match=pattern):
            receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
                doc
            )

    expect_sig_invalid(lambda d: d.pop("signature"), "missing fields")
    expect_sig_invalid(lambda d: d.update(unexpected=1), "unexpected fields")
    expect_sig_invalid(lambda d: d.update(signature_version=2), "signature_version")
    expect_sig_invalid(lambda d: d.update(signature_type="x"), "signature_type")
    expect_sig_invalid(lambda d: d.update(anchor_sha256="abc"), "anchor_sha256")
    expect_sig_invalid(lambda d: d.update(signer_key_id="bad key!"), "signer_key_id")
    expect_sig_invalid(lambda d: d.update(signature_algorithm="rsa"), "must be ed25519")
    expect_sig_invalid(lambda d: d.update(signature=""), "non-empty base64")
    expect_sig_invalid(lambda d: d.update(signature="!!!"), "valid base64")
    expect_sig_invalid(
        lambda d: d.update(signature=base64.b64encode(b"short").decode("ascii")),
        "64 bytes",
    )

    anchor_path = tmp_path / "anchor.json"
    signature_path = tmp_path / "anchor_signature.json"
    anchor_path.write_text(json.dumps(anchor_doc), encoding="utf-8")
    signature_path.write_text(json.dumps(signature_doc), encoding="utf-8")
    assert (
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            anchor_path
        )
        == anchor_doc
    )
    assert (
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
            signature_path
        )
        == signature_doc
    )
    with pytest.raises(ValueError, match="failed to read"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            tmp_path / "missing_anchor.json"
        )
    bad_json = tmp_path / "bad_anchor.json"
    bad_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            bad_json
        )
    with pytest.raises(ValueError, match="failed to read"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
            tmp_path / "missing_sig.json"
        )
    bad_sig_json = tmp_path / "bad_sig.json"
    bad_sig_json.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
            bad_sig_json
        )

    # 未链接配置拒绝生成外部锚。
    legacy_path = _chained_root_config_doc(
        tmp_path / "root_legacy.json",
        root_v1["key_id"],
        [{"key": root_v1, "status": "active"}],
        chain=False,
    )
    legacy = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        legacy_path
    )
    with pytest.raises(ValueError, match="requires chained root config"):
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            legacy, root_v1_key, root_v1_id
        )

    # 离线签发 CLI：生成外部锚与签名文档并可被接收端模块加载验签。
    signer_script = (
        SCRIPTS
        / "sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor.py"
    )
    cli_anchor_path = tmp_path / "cli_anchor.json"
    cli_sig_path = tmp_path / "cli_anchor_sig.json"
    proc = subprocess.run(
        [
            sys.executable,
            str(signer_script),
            "--root-config",
            str(seq1_path),
            "--private-key",
            str(root_v1["private_path"]),
            "--anchor-out",
            str(cli_anchor_path),
            "--signature-out",
            str(cli_sig_path),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    cli_summary = json.loads(proc.stdout)
    assert cli_summary["valid"] is True
    assert cli_summary["min_root_config_sequence"] == 1
    assert cli_summary["root_config_sha256"] == root_seq1["config_sha256"]
    assert cli_summary["signer_key_id"] == root_v1_id
    cli_anchor = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        cli_anchor_path
    )
    cli_sig = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        cli_sig_path
    )
    cli_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        cli_anchor, cli_sig, root_seq1
    )
    assert cli_report["valid"] is True


def test_root_state_anchor_transition_floor_and_enforce_matrix(
    tmp_path: Path,
) -> None:
    root_v1 = _key_bundle(tmp_path, "root_v1")
    root_v2 = _key_bundle(tmp_path, "root_v2")
    root_revoked = _key_bundle(tmp_path, "root_revoked")
    seq1_path = _chained_root_config_doc(
        tmp_path / "root_seq1.json",
        root_v2["key_id"],
        [
            {"key": root_v2, "status": "active"},
            {"key": root_v1, "status": "previous_public_only"},
            {
                "key": root_revoked,
                "status": "revoked",
                "revocation_reason": "retired",
            },
        ],
        sequence=1,
    )
    seq1 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(seq1_path)
    rotated_statuses = [
        {"key": root_v1, "status": "active"},
        {"key": root_v2, "status": "previous_public_only"},
        {"key": root_revoked, "status": "revoked", "revocation_reason": "retired"},
    ]
    seq2_path = _chained_root_config_doc(
        tmp_path / "root_seq2.json",
        root_v1["key_id"],
        rotated_statuses,
        sequence=2,
        previous_sha256=seq1["config_sha256"],
    )
    seq2 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(seq2_path)
    seq3_path = _chained_root_config_doc(
        tmp_path / "root_seq3.json",
        root_v2["key_id"],
        [
            {"key": root_v2, "status": "active"},
            {"key": root_v1, "status": "previous_public_only"},
            {
                "key": root_revoked,
                "status": "revoked",
                "revocation_reason": "retired",
            },
        ],
        sequence=3,
        previous_sha256=seq2["config_sha256"],
    )
    seq3 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(seq3_path)
    v2_key, v2_id = monitor._load_ed25519_signing_key(
        root_v2["private_path"], "anchor seq1"
    )
    v1_key, v1_id = monitor._load_ed25519_signing_key(
        root_v1["private_path"], "anchor seq2"
    )
    anchor1, anchor1_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            seq1, v2_key, v2_id, updated_at="2026-12-27T12:10:00Z"
        )
    )
    anchor2, anchor2_sig = (
        receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            seq2, v1_key, v1_id, updated_at="2026-12-27T12:20:00Z"
        )
    )
    assert receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor1, anchor1_sig, seq1
    )["valid"] is True
    assert receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        anchor2, anchor2_sig, seq2
    )["valid"] is True

    # 无锚基线保持不变：seq1 无状态可初始。
    baseline = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq1, None
    )
    assert baseline["valid"] is True
    assert baseline["transition"] == "initial"

    # 配置了外部锚但本地状态缺失：即使锚地板=1 也必须失败关闭，防止删除状态重置。
    no_state = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq1, None, anchor=anchor1
    )
    assert no_state["valid"] is False
    assert any("state is required when state anchor is configured" in item for item in no_state["errors"])
    state_path = tmp_path / "root_config_state.json"
    with pytest.raises(ValueError, match="state is required when state anchor is configured"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            state_path, seq1, anchor=anchor1
        )
    assert not state_path.exists()

    # 生产引导：先在无锚模式下初始化本地状态，再启用外部锚（地板=1）。
    state1, updated1 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
        state_path, seq1
    )
    assert updated1 is True
    state1_bytes = state_path.read_bytes()
    idem1 = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq1, state1, anchor=anchor1
    )
    assert idem1["valid"] is True
    assert idem1["transition"] == "idempotent"
    assert idem1["anchor_configured"] is True
    assert idem1["anchor_min_sequence"] == 1
    assert idem1["anchor_root_config_sha256"] == seq1["config_sha256"]
    assert idem1["anchor_active_key_id"] == root_v2["key_id"]
    assert idem1["anchor_sha256"] == anchor1["anchor_sha256"]
    assert idem1["state_below_anchor_floor"] is False
    again1, updated_again1 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
        state_path, seq1, anchor=anchor1
    )
    assert updated_again1 is False
    assert again1 == state1
    assert state_path.read_bytes() == state1_bytes

    # 地板=1 时从 seq1 前进到 seq2 正常。
    advance = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq2, state1, anchor=anchor1
    )
    assert advance["valid"] is True
    assert advance["transition"] == "advance"
    assert advance["anchor_min_sequence"] == 1
    state2, updated2 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
        state_path, seq2, anchor=anchor1
    )
    assert updated2 is True
    assert state2["root_config_sequence"] == 2
    state2_bytes = state_path.read_bytes()

    # 外部锚推进到地板=2：当前状态=seq2 合法幂等。
    idem2 = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq2, state2, anchor=anchor2
    )
    assert idem2["valid"] is True
    assert idem2["transition"] == "idempotent"
    assert idem2["anchor_min_sequence"] == 2
    assert idem2["anchor_root_config_sha256"] == seq2["config_sha256"]
    assert idem2["state_below_anchor_floor"] is False

    # 持久化状态 seq1 低于锚地板=2 -> 状态回滚低于外部锚，失败关闭。
    floor_state = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq2, state1, anchor=anchor2
    )
    assert floor_state["valid"] is False
    assert floor_state["state_below_anchor_floor"] is True
    assert any("state rollback below anchor floor" in item for item in floor_state["errors"])

    # 配置 seq1 低于锚地板=2 -> 配置回滚低于外部锚。
    floor_config = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq1, state2, anchor=anchor2
    )
    assert floor_config["valid"] is False
    assert any("root config rollback below anchor floor" in item for item in floor_config["errors"])

    # 锚地板处同序号不同摘要/active_key -> 锚地板分叉失败。
    fork_statuses = copy.deepcopy(rotated_statuses)
    fork_statuses[2]["revocation_reason"] = "changed"
    fork_seq2_path = _chained_root_config_doc(
        tmp_path / "root_seq2_fork.json",
        root_v1["key_id"],
        fork_statuses,
        sequence=2,
        previous_sha256=seq1["config_sha256"],
    )
    fork_seq2 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        fork_seq2_path
    )
    assert fork_seq2["config_sha256"] != seq2["config_sha256"]
    fork_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        fork_seq2, state2, anchor=anchor2
    )
    assert fork_report["valid"] is False
    assert any("fork at anchor floor 2" in item for item in fork_report["errors"])
    with pytest.raises(ValueError, match="fork at anchor floor 2"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            state_path, fork_seq2, anchor=anchor2
        )
    assert state_path.read_bytes() == state2_bytes

    # 状态推进到 seq3，外部锚仍可固定地板=2（锚只需要下界，不阻塞正常前进）。
    seq3_advance = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq3, state2, anchor=anchor2
    )
    assert seq3_advance["valid"] is True
    assert seq3_advance["transition"] == "advance"
    state3, updated3 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
        state_path, seq3, anchor=anchor2
    )
    assert updated3 is True
    assert state3["root_config_sequence"] == 3
    idem3 = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq3, state3, anchor=anchor2
    )
    assert idem3["valid"] is True
    assert idem3["state_below_anchor_floor"] is False

    # 用旧 seq1 状态覆盖本地状态后强推 seq2 + 锚地板=2：enforce 失败且不改写状态文件。
    state_path.write_bytes(state1_bytes)
    with pytest.raises(ValueError, match="state rollback below anchor floor"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            state_path, seq2, anchor=anchor2
        )
    assert state_path.read_bytes() == state1_bytes

    # 非法锚结构在转换校验入口即被拒绝。
    bad_anchor = copy.deepcopy(anchor1)
    bad_anchor["min_root_config_sequence"] = 0
    with pytest.raises(ValueError, match="positive integer"):
        receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
            seq1, state1, anchor=bad_anchor
        )


def test_receiver_and_offline_verifier_state_anchor_end_to_end(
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
            "frame-pilot-v557-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-27T12:30:00Z",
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
                {
                    "key": root_revoked,
                    "status": "revoked",
                    "revocation_reason": "retired",
                },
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
                {
                    "key": root_revoked,
                    "status": "revoked",
                    "revocation_reason": "retired",
                },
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
        anchor1, anchor1_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_seq1,
                v1_key,
                v1_id,
                updated_at="2026-12-27T12:35:00Z",
            )
        )
        anchor2, anchor2_sig = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_seq2,
                v2_key,
                v2_id,
                updated_at="2026-12-27T12:40:00Z",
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
        sig_v1_path = tmp_path / "sig_v1.json"
        sig_v1_path.write_text(json.dumps(sig_v1, ensure_ascii=False), encoding="utf-8")
        sig_v2 = _signed_trust_config(trust_path, root_v2)
        sig_v2_path = tmp_path / "sig_v2.json"
        sig_v2_path.write_text(json.dumps(sig_v2, ensure_ascii=False), encoding="utf-8")
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v557-cli-seq1", 1, bundle_key
        )
        bundle_path = tmp_path / "bundle.json"
        bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")

        ledgers = [tmp_path / f"ledger_{i}.jsonl" for i in range(4)]
        receipts_dir = tmp_path / "receipts"
        root_state_path = tmp_path / "root_config_state.json"
        # 配置外部锚但缺少本地状态：启动失败关闭且不创建状态文件。
        with pytest.raises(ValueError, match="state is required when state anchor is configured"):
            _anchored_state_app(
                tmp_path,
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
            )
        assert not root_state_path.exists()
        assert not (tmp_path / "policy_state_0.json").exists()
        assert not (tmp_path / "bundle_state_0.json").exists()

        # 引导：先用无锚模式持久化初始 seq1 状态，再启用外部锚（地板=1）。
        state1, updated1 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            root_state_path, root_seq1
        )
        assert updated1 is True
        state1_bytes = root_state_path.read_bytes()
        app1 = _anchored_state_app(
            tmp_path,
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
        )
        status, health1 = app1.health()
        assert status == 200
        summary1 = health1["witness_set_policy_trust_bundle"]
        assert summary1["trust_root_state_anchor_configured"] is True
        assert summary1["trust_root_state_anchor_min_sequence"] == 1
        assert (
            summary1["trust_root_state_anchor_root_config_sha256"]
            == root_seq1["config_sha256"]
        )
        assert summary1["trust_root_state_anchor_active_key_id"] == root_v1["key_id"]
        assert summary1["trust_root_state_anchor_sha256"] == anchor1["anchor_sha256"]
        assert summary1["trust_root_state_anchor_signer_key_id"] == root_v1["key_id"]
        assert summary1["trust_root_state_anchor_signer_root_status"] == "active"
        assert summary1["trust_root_state_anchor_signature_valid"] is True
        assert summary1["trust_root_state_anchor_valid"] is True
        assert summary1["trust_root_state_updated"] is False
        assert summary1["trust_root_config_transition"] == "idempotent"
        assert (
            health1[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_configured"
            ]
            is True
        )
        assert (
            health1[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence"
            ]
            == 1
        )
        assert (
            health1[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_sha256"
            ]
            == anchor1["anchor_sha256"]
        )
        assert (
            health1[
                "witness_set_policy_trust_bundle_trust_root_state_anchor_valid"
            ]
            is True
        )
        env = _envelope(tmp_path, sender, "v557-root-anchor-state")
        status, response = app1.process_request(
            "POST", "/v1/alert", _headers(env), json.dumps(env).encode("utf-8")
        )
        assert status == 201
        assert response["witness_synced"] == 3
        ledger_input = ledgers[0]
        checkpoint_input = Path(str(ledgers[0]) + ".checkpoint.json")

        # 本地状态仍为 seq1 时直接上锚地板=2 的 seq2：低于锚地板，启动失败且不外写状态。
        with pytest.raises(ValueError, match="below anchor floor"):
            _anchored_state_app(
                tmp_path,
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
                trust_root_state_anchor=anchor2,
                trust_root_state_anchor_signature=anchor2_sig,
            )
        assert root_state_path.read_bytes() == state1_bytes
        assert not (tmp_path / "policy_state_2.json").exists()
        assert not (tmp_path / "bundle_state_2.json").exists()

        # 先用旧锚地板=1 启动 seq2 完成根钥轮换：非严格模式下旧锚由现 previous 根钥签发仍受信任。
        app2 = _anchored_state_app(
            tmp_path,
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
            trust_root_state_anchor=anchor1,
            trust_root_state_anchor_signature=anchor1_sig,
            require_active_root=False,
        )
        summary2 = app2.health()[1]["witness_set_policy_trust_bundle"]
        assert summary2["trust_root_config_sequence"] == 2
        assert summary2["trust_root_state_sequence"] == 2
        assert summary2["trust_root_config_transition"] == "advance"
        assert summary2["trust_root_state_anchor_min_sequence"] == 1
        assert summary2["trust_root_state_anchor_signer_key_id"] == root_v1["key_id"]
        assert (
            summary2["trust_root_state_anchor_signer_root_status"]
            == "previous_public_only"
        )
        assert summary2["trust_root_state_anchor_signature_valid"] is True
        assert summary2["trust_root_state_anchor_valid"] is True
        state2_bytes = root_state_path.read_bytes()

        # 外部锚推进到地板=2（由新 active 根钥签发）：状态=seq2 幂等启动。
        app3 = _anchored_state_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger_input,
            checkpoint=checkpoint_input,
            witness_set=witness_set,
            policy=policy,
            policy_trust=policy_trust,
            policy_state=tmp_path / "policy_state_4.json",
            trust_bundle=bundle,
            trust_bundle_state=tmp_path / "bundle_state_4.json",
            trust_bundle_trust=trust,
            trust_signature=sig_v2,
            trust_root_config=root_seq2,
            trust_root_state=root_state_path,
            trust_root_state_anchor=anchor2,
            trust_root_state_anchor_signature=anchor2_sig,
        )
        summary3 = app3.health()[1]["witness_set_policy_trust_bundle"]
        assert summary3["trust_root_state_anchor_min_sequence"] == 2
        assert summary3["trust_root_state_anchor_signer_key_id"] == root_v2["key_id"]
        assert summary3["trust_root_state_anchor_signer_root_status"] == "active"
        assert summary3["trust_root_state_anchor_valid"] is True
        assert summary3["trust_root_config_transition"] == "idempotent"
        assert summary3["trust_root_state_updated"] is False
        assert root_state_path.read_bytes() == state2_bytes

        # 回滚尝试：seq1 配置 + 当前 seq2 状态 -> 失败关闭，不创建新状态。
        with pytest.raises(ValueError, match="rollback detected"):
            _anchored_state_app(
                tmp_path,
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
                trust_signature=sig_v1,
                trust_root_config=root_seq1,
                trust_root_state=root_state_path,
                trust_root_state_anchor=anchor1,
                trust_root_state_anchor_signature=anchor1_sig,
            )
        assert root_state_path.read_bytes() == state2_bytes
        assert not (tmp_path / "policy_state_5.json").exists()
        assert not (tmp_path / "bundle_state_5.json").exists()

        # 锚自校验摘要篡改：加载/启动前拒绝，不触碰状态文件。
        bad_anchor = copy.deepcopy(anchor2)
        bad_anchor["anchor_sha256"] = "0" * 64
        with pytest.raises(ValueError, match="anchor_sha256 mismatch"):
            _anchored_state_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledgers[2],
                checkpoint=Path(str(ledgers[2]) + ".checkpoint.json"),
                witness_set=witness_set,
                policy=policy,
                policy_trust=policy_trust,
                policy_state=tmp_path / "policy_state_6.json",
                trust_bundle=bundle,
                trust_bundle_state=tmp_path / "bundle_state_6.json",
                trust_bundle_trust=trust,
                trust_signature=sig_v2,
                trust_root_config=root_seq2,
                trust_root_state=root_state_path,
                trust_root_state_anchor=bad_anchor,
                trust_root_state_anchor_signature=anchor2_sig,
            )
        # 锚离线签名伪造：验签失败关闭，不创建新状态。
        bad_anchor_sig = copy.deepcopy(anchor2_sig)
        bad_anchor_sig["signature"] = base64.b64encode(b"\x00" * 64).decode("ascii")
        with pytest.raises(ValueError, match="state anchor signature invalid"):
            _anchored_state_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledgers[2],
                checkpoint=Path(str(ledgers[2]) + ".checkpoint.json"),
                witness_set=witness_set,
                policy=policy,
                policy_trust=policy_trust,
                policy_state=tmp_path / "policy_state_7.json",
                trust_bundle=bundle,
                trust_bundle_state=tmp_path / "bundle_state_7.json",
                trust_bundle_trust=trust,
                trust_signature=sig_v2,
                trust_root_config=root_seq2,
                trust_root_state=root_state_path,
                trust_root_state_anchor=anchor2,
                trust_root_state_anchor_signature=bad_anchor_sig,
            )
        assert root_state_path.read_bytes() == state2_bytes
        assert not (tmp_path / "policy_state_7.json").exists()
        assert not (tmp_path / "bundle_state_7.json").exists()
        # 缺少锚签名参数：失败关闭。
        with pytest.raises(ValueError, match="anchor_signature"):
            _anchored_state_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledgers[2],
                checkpoint=Path(str(ledgers[2]) + ".checkpoint.json"),
                witness_set=witness_set,
                policy=policy,
                policy_trust=policy_trust,
                policy_state=tmp_path / "policy_state_8.json",
                trust_bundle=bundle,
                trust_bundle_state=tmp_path / "bundle_state_8.json",
                trust_bundle_trust=trust,
                trust_signature=sig_v2,
                trust_root_config=root_seq2,
                trust_root_state=root_state_path,
                trust_root_state_anchor=anchor2,
                trust_root_state_anchor_signature=None,
            )
        assert root_state_path.read_bytes() == state2_bytes

        # 离线核验 CLI：seq2 + 状态 seq2 + 锚地板=2 通过。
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
            "--require-signed-policy-trust-bundle-trust-config",
            "--require-active-policy-trust-bundle-trust-root",
        ]
        out_ok = tmp_path / "verify_anchor_ok.json"
        rc = set_verifier.main(base + ["--out", str(out_ok)])
        assert rc == 0, capsys.readouterr().err
        ok = json.loads(out_ok.read_text(encoding="utf-8"))
        assert ok["valid"] is True
        assert ok["policy_trust_bundle_trust_root_state_anchor_configured"] is True
        assert ok["policy_trust_bundle_trust_root_state_anchor_min_sequence"] == 2
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_root_config_sha256"]
            == root_seq2["config_sha256"]
        )
        assert ok["policy_trust_bundle_trust_root_state_anchor_active_key_id"] == root_v2["key_id"]
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_sha256"]
            == anchor2["anchor_sha256"]
        )
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_signer_key_id"]
            == root_v2["key_id"]
        )
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_signer_root_status"]
            == "active"
        )
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_signature_valid"]
            is True
        )
        assert ok["policy_trust_bundle_trust_root_state_anchor_valid"] is True
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_file"]
            == str(anchor2_path)
        )
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_signature_file"]
            == str(anchor2_sig_path)
        )
        assert ok["policy_trust_bundle_trust_root_config_transition"] == "idempotent"
        assert ok["policy_trust_bundle_trust_root_config_transition_valid"] is True
        assert (
            ok["policy_trust_bundle_trust_root_state_anchor_report"]["valid"]
            is True
        )
        capsys.readouterr()

        # 离线核验：seq1 回滚配置 + seq2 状态 -> 退出码 1，报告无效。
        out_rollback = tmp_path / "verify_anchor_rollback.json"
        rc_rollback = set_verifier.main(
            [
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
                str(sig_v1_path),
                "--policy-trust-bundle-trust-root-config",
                str(seq1_root_path),
                "--policy-trust-bundle-trust-root-state",
                str(root_state_path),
                "--policy-trust-bundle-trust-root-state-anchor",
                str(anchor1_path),
                "--policy-trust-bundle-trust-root-state-anchor-signature",
                str(anchor1_sig_path),
                "--out",
                str(out_rollback),
            ]
        )
        assert rc_rollback == 1
        rollback_rep = json.loads(out_rollback.read_text(encoding="utf-8"))
        assert rollback_rep["valid"] is False
        assert (
            rollback_rep["policy_trust_bundle_trust_root_config_transition_valid"]
            is False
        )
        assert any("rollback detected" in item for item in rollback_rep["errors"])
        capsys.readouterr()

        # 离线核验：状态 seq1 低于锚地板=2 -> 退出码 1，锚地板错误。
        state_floor_path = tmp_path / "state_seq1.json"
        state_floor_path.write_bytes(state1_bytes)
        out_floor = tmp_path / "verify_anchor_floor.json"
        rc_floor = set_verifier.main(
            [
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
                str(state_floor_path),
                "--policy-trust-bundle-trust-root-state-anchor",
                str(anchor2_path),
                "--policy-trust-bundle-trust-root-state-anchor-signature",
                str(anchor2_sig_path),
                "--out",
                str(out_floor),
            ]
        )
        assert rc_floor == 1
        floor_rep = json.loads(out_floor.read_text(encoding="utf-8"))
        assert floor_rep["valid"] is False
        assert any(
            "state rollback below anchor floor" in item
            for item in floor_rep["errors"]
        )
        assert (
            floor_rep["policy_trust_bundle_trust_root_config_state_report"][
                "state_below_anchor_floor"
            ]
            is True
        )
        capsys.readouterr()

        # 离线核验参数失败关闭：锚缺少状态路径 -> 退出码 2。
        rc_param = set_verifier.main(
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
                str(sig_v2_path),
                "--policy-trust-bundle-trust-root-config",
                str(seq2_root_path),
                "--policy-trust-bundle-trust-root-state-anchor",
                str(anchor2_path),
                "--policy-trust-bundle-trust-root-state-anchor-signature",
                str(anchor2_sig_path),
            ]
        )
        assert rc_param == 2
        capsys.readouterr()
        # 锚缺少签名路径 -> 退出码 2。
        rc_param_sig = set_verifier.main(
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
                str(sig_v2_path),
                "--policy-trust-bundle-trust-root-config",
                str(seq2_root_path),
                "--policy-trust-bundle-trust-root-state",
                str(root_state_path),
                "--policy-trust-bundle-trust-root-state-anchor",
                str(anchor2_path),
            ]
        )
        assert rc_param_sig == 2
        capsys.readouterr()
        # 锚签名文件缺失 -> 退出码 2。
        rc_missing_sig = set_verifier.main(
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
                str(sig_v2_path),
                "--policy-trust-bundle-trust-root-config",
                str(seq2_root_path),
                "--policy-trust-bundle-trust-root-state",
                str(root_state_path),
                "--policy-trust-bundle-trust-root-state-anchor",
                str(anchor2_path),
                "--policy-trust-bundle-trust-root-state-anchor-signature",
                str(tmp_path / "missing_anchor_sig.json"),
            ]
        )
        assert rc_missing_sig == 2
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)