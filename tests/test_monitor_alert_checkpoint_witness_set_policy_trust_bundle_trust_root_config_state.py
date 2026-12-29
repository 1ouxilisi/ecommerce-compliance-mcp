"""v0.5.56 信任根公钥策略配置序列链与防回滚状态测试。"""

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


def _chained_root_config_doc(
    path: Path,
    active_key_id: str,
    keys: list[dict[str, Any]],
    *,
    sequence: int | None = None,
    previous_sha256: str | None = None,
    chain: bool = True,
) -> Path:
    entries = []
    for item in keys:
        entry = {
            "key_id": item["key"]["key_id"],
            "public_key_file": str(item["key"]["public_path"]),
            "status": item["status"],
        }
        if item["status"] == "revoked":
            entry["revoked_at"] = item.get("revoked_at", "2026-12-27T11:00:00Z")
            if "revocation_reason" in item:
                entry["revocation_reason"] = item["revocation_reason"]
        entries.append(entry)
    doc: dict[str, Any] = {
        "root_config_version": receiver.WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_VERSION,
        "root_config_type": receiver.WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_TYPE,
        "active_key_id": active_key_id,
        "keys": entries,
    }
    if chain:
        doc["root_config_sequence"] = 1 if sequence is None else sequence
        doc["previous_root_config_sha256"] = previous_sha256
    path.write_text(json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _state_app(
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
        require_witness_set_policy_trust_bundle_trust_signature=True,
        require_active_witness_set_policy_trust_bundle_trust_root=require_active_root,
    )


def test_root_config_chain_schema_loader_and_validation(tmp_path: Path) -> None:
    root_v1 = _key_bundle(tmp_path, "root_v1")
    root_v2 = _key_bundle(tmp_path, "root_v2")
    root_revoked = _key_bundle(tmp_path, "root_revoked")
    keys = [
        {"key": root_v2, "status": "active"},
        {"key": root_v1, "status": "previous_public_only"},
        {
            "key": root_revoked,
            "status": "revoked",
            "revocation_reason": "retired",
        },
    ]
    seq1_path = _chained_root_config_doc(
        tmp_path / "root_seq1.json",
        root_v2["key_id"],
        keys,
        sequence=1,
        previous_sha256=None,
    )
    seq1 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(seq1_path)
    assert seq1["chained"] is True
    assert seq1["config_sequence"] == 1
    assert seq1["previous_config_sha256"] is None
    assert seq1["config_sha256"] == monitor._sha256_doc(
        json.loads(seq1_path.read_text(encoding="utf-8"))
    )

    seq2_path = _chained_root_config_doc(
        tmp_path / "root_seq2.json",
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
        sequence=2,
        previous_sha256=seq1["config_sha256"],
    )
    seq2 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(seq2_path)
    assert seq2["chained"] is True
    assert seq2["config_sequence"] == 2
    assert seq2["previous_config_sha256"] == seq1["config_sha256"]
    assert seq2["config_sha256"] != seq1["config_sha256"]

    legacy_path = _chained_root_config_doc(
        tmp_path / "root_legacy.json",
        root_v2["key_id"],
        keys,
        chain=False,
    )
    legacy = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        legacy_path
    )
    assert legacy["chained"] is False
    assert legacy["config_sequence"] == 0
    assert legacy["previous_config_sha256"] is None

    base = json.loads(seq1_path.read_text(encoding="utf-8"))

    def expect_invalid(mutator: Any, pattern: str) -> None:
        doc = copy.deepcopy(base)
        mutator(doc)
        with pytest.raises(ValueError, match=pattern):
            receiver.validate_witness_set_policy_trust_bundle_trust_root_config(doc)

    expect_invalid(lambda d: d.pop("previous_root_config_sha256"), "together: missing")
    expect_invalid(lambda d: d.pop("root_config_sequence"), "together: missing")
    expect_invalid(lambda d: d.update(root_config_sequence=0), "positive integer")
    expect_invalid(lambda d: d.update(root_config_sequence=True), "positive integer")
    expect_invalid(lambda d: d.update(root_config_sequence="1"), "positive integer")
    expect_invalid(
        lambda d: d.update(previous_root_config_sha256="a" * 64),
        "sequence 1 requires previous_root_config_sha256 to be null",
    )
    expect_invalid(
        lambda d: d.update(root_config_sequence=2, previous_root_config_sha256=None),
        "previous_root_config_sha256",
    )
    expect_invalid(
        lambda d: d.update(root_config_sequence=2, previous_root_config_sha256="abc"),
        "previous_root_config_sha256",
    )
    expect_invalid(
        lambda d: d.update(previous_root_config_sha256="0" * 64),
        "sequence 1 requires previous_root_config_sha256 to be null",
    )
    expect_invalid(lambda d: d.update(unexpected=1), "unexpected fields")


def test_root_config_state_transition_enforce_and_failure_matrix(
    tmp_path: Path,
) -> None:
    root_v1 = _key_bundle(tmp_path, "root_v1")
    root_v2 = _key_bundle(tmp_path, "root_v2")
    root_revoked = _key_bundle(tmp_path, "root_revoked")
    statuses = [
        {"key": root_v2, "status": "active"},
        {"key": root_v1, "status": "previous_public_only"},
        {"key": root_revoked, "status": "revoked"},
    ]
    seq1_path = _chained_root_config_doc(
        tmp_path / "root_seq1.json",
        root_v2["key_id"],
        statuses,
        sequence=1,
    )
    seq1 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(seq1_path)
    rotated_statuses = [
        {"key": root_v1, "status": "active"},
        {"key": root_v2, "status": "previous_public_only"},
        {"key": root_revoked, "status": "revoked"},
    ]
    seq2_path = _chained_root_config_doc(
        tmp_path / "root_seq2.json",
        root_v1["key_id"],
        rotated_statuses,
        sequence=2,
        previous_sha256=seq1["config_sha256"],
    )
    seq2 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(seq2_path)
    legacy_path = _chained_root_config_doc(
        tmp_path / "root_legacy.json",
        root_v2["key_id"],
        statuses,
        chain=False,
    )
    legacy = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        legacy_path
    )

    # 无状态：seq1 可作为初始配置，seq2 必须提供持久化状态。
    initial = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq1, None
    )
    assert initial["valid"] is True
    assert initial["transition"] == "initial"
    assert initial["state_checked"] is False
    require_initial = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq1, None, require_state=True
    )
    assert require_initial["valid"] is False
    assert any("state is required" in item for item in require_initial["errors"])
    no_state_seq2 = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq2, None
    )
    assert no_state_seq2["valid"] is False
    assert any("requires persisted root config state" in item for item in no_state_seq2["errors"])

    state_path = tmp_path / "root_config_state.json"
    state1, updated1 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
        state_path, seq1
    )
    assert updated1 is True
    assert state1["root_config_sequence"] == 1
    assert state1["root_config_sha256"] == seq1["config_sha256"]
    assert state1["active_key_id"] == root_v2["key_id"]
    assert "state_sha256" in state1
    loaded_state1 = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state(
        state_path
    )
    assert loaded_state1 == state1

    # 同序列同摘要：幂等，不更新时间戳/摘要。
    again, updated_again = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
        state_path, seq1
    )
    assert updated_again is False
    assert again == state1

    # 推进到 seq2：previous sha 精确绑定 seq1。
    advance = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq2, state1
    )
    assert advance["valid"] is True
    assert advance["transition"] == "advance"
    state2, updated2 = receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
        state_path, seq2
    )
    assert updated2 is True
    assert state2["root_config_sequence"] == 2
    assert state2["root_config_sha256"] == seq2["config_sha256"]
    assert state2["active_key_id"] == root_v1["key_id"]
    state2_bytes = state_path.read_bytes()

    # 回滚 seq1 -> 失败关闭。
    rollback = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq1, state2
    )
    assert rollback["valid"] is False
    assert any("rollback detected" in item for item in rollback["errors"])
    with pytest.raises(ValueError, match="rollback detected"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            state_path, seq1
        )
    assert state_path.read_bytes() == state2_bytes

    # 同序列不同配置 -> 分叉失败。
    fork_statuses = copy.deepcopy(rotated_statuses)
    fork_statuses[2]["revocation_reason"] = "changed"
    fork_path = _chained_root_config_doc(
        tmp_path / "root_seq2_fork.json",
        root_v1["key_id"],
        fork_statuses,
        sequence=2,
        previous_sha256=seq1["config_sha256"],
    )
    fork = receiver.load_witness_set_policy_trust_bundle_trust_root_config(fork_path)
    assert fork["config_sha256"] != seq2["config_sha256"]
    fork_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        fork, state2
    )
    assert fork_report["valid"] is False
    assert any("fork at persisted sequence 2" in item for item in fork_report["errors"])
    with pytest.raises(ValueError, match="fork at persisted sequence 2"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            state_path, fork
        )
    assert state_path.read_bytes() == state2_bytes

    # 跳号：seq3 必须出现在 seq2 状态之后，不能从 seq1 跳级。
    seq3_path = _chained_root_config_doc(
        tmp_path / "root_seq3.json",
        root_v2["key_id"],
        statuses,
        sequence=3,
        previous_sha256=seq2["config_sha256"],
    )
    seq3 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(seq3_path)
    gap = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        seq3, state1
    )
    assert gap["valid"] is False
    assert any("sequence gap" in item for item in gap["errors"])
    assert (
        receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
            seq3, state2
        )["transition"]
        == "advance"
    )

    # previous_root_config_sha256 与持久化摘要不匹配。
    bad_prev_path = _chained_root_config_doc(
        tmp_path / "root_seq2_bad_prevs.json",
        root_v1["key_id"],
        rotated_statuses,
        sequence=2,
        previous_sha256="0" * 64,
    )
    bad_prev = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
        bad_prev_path
    )
    mismatch = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        bad_prev, state1
    )
    assert mismatch["valid"] is False
    assert any("previous_root_config_sha256 does not match" in item for item in mismatch["errors"])

    # 旧式未链接配置不能配合防回滚状态使用。
    legacy_state = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
        legacy, state1
    )
    assert legacy_state["valid"] is False
    assert any("not chained" in item for item in legacy_state["errors"])
    with pytest.raises(ValueError, match="not chained"):
        receiver.enforce_witness_set_policy_trust_bundle_trust_root_config_state(
            tmp_path / "legacy_state.json", legacy
        )

    # 状态文件完整性校验：篡改 state_sha256 拒绝加载。
    tampered = copy.deepcopy(state2)
    tampered["state_sha256"] = "0" * 64
    tampered_path = tmp_path / "root_config_state_tampered.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="state_sha256 mismatch"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state(
            tampered_path
        )
    with pytest.raises(ValueError, match="failed to read"):
        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state(
            tmp_path / "missing_state.json"
        )


def test_receiver_root_state_rotation_rollback_and_cli_verifier(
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
            "frame-pilot-v556-policy",
            1,
            policy_active["private_key"],
            policy_active["key_id"],
            issued_at="2026-12-27T11:10:00Z",
        )
        policy_path = tmp_path / "policy.json"
        policy_path.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
        policy_trust_path = _trust_doc(tmp_path, policy_active, policy_previous)
        policy_trust = receiver.load_witness_set_policy_trust_config(policy_trust_path)
        trust_path = _bundle_trust_doc(tmp_path, "bundle_trust.json", bundle_key)
        trust = receiver.load_witness_set_policy_trust_bundle_trust_config(trust_path)
        seq1_root_path = _chained_root_config_doc(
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
        root_seq1 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            seq1_root_path
        )
        seq2_root_path = _chained_root_config_doc(
            tmp_path / "root_seq2.json",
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
            sequence=2,
            previous_sha256=root_seq1["config_sha256"],
        )
        root_seq2 = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            seq2_root_path
        )
        proxy_root = _key_bundle(tmp_path, "root_proxy")
        legacy_root_path = _chained_root_config_doc(
            tmp_path / "root_legacy.json",
            proxy_root["key_id"],
            [{"key": proxy_root, "status": "active"}],
            chain=False,
        )
        sig_v2 = _signed_trust_config(trust_path, root_v2)
        sig_v2_path = tmp_path / "sig_v2.json"
        sig_v2_path.write_text(json.dumps(sig_v2, ensure_ascii=False), encoding="utf-8")
        sig_v1 = _signed_trust_config(trust_path, root_v1)
        sig_v1_path = tmp_path / "sig_v1.json"
        sig_v1_path.write_text(json.dumps(sig_v1, ensure_ascii=False), encoding="utf-8")
        bundle = _signed_bundle(
            tmp_path, policy_trust_path, "bundle-v556-cli-seq1", 1, bundle_key
        )
        bundle_path = tmp_path / "bundle.json"
        bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")

        ledgers = [tmp_path / f"ledger_{i}.jsonl" for i in range(4)]
        receipts_dir = tmp_path / "receipts"
        root_state_path = tmp_path / "root_config_state.json"
        app1 = _state_app(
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
            trust_signature=sig_v2,
            trust_root_config=root_seq1,
            trust_root_state=root_state_path,
        )
        status, health1 = app1.health()
        assert status == 200
        summary1 = health1["witness_set_policy_trust_bundle"]
        assert summary1["trust_root_config_chained"] is True
        assert summary1["trust_root_config_sequence"] == 1
        assert summary1["trust_root_config_previous_sha256"] is None
        assert summary1["trust_root_state_configured"] is True
        assert summary1["trust_root_state_sequence"] == 1
        assert summary1["trust_root_state_updated"] is True
        assert summary1["trust_root_config_transition"] == "initial"
        assert (
            health1[
                "witness_set_policy_trust_bundle_trust_root_config_sequence"
            ]
            == 1
        )
        assert (
            health1[
                "witness_set_policy_trust_bundle_trust_root_state_configured"
            ]
            is True
        )
        env = _envelope(tmp_path, sender, "v556-root-state")
        status, response = app1.process_request(
            "POST", "/v1/alert", _headers(env), json.dumps(env).encode("utf-8")
        )
        assert status == 201
        assert response["witness_synced"] == 3
        ledger_input = ledgers[0]
        checkpoint_input = Path(str(ledgers[0]) + ".checkpoint.json")

        # 轮换到 seq2：同一状态文件推进成功。
        app2 = _state_app(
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
            trust_signature=sig_v1,
            trust_root_config=root_seq2,
            trust_root_state=root_state_path,
        )
        summary2 = app2.health()[1]["witness_set_policy_trust_bundle"]
        assert summary2["trust_root_config_sequence"] == 2
        assert (
            summary2["trust_root_config_previous_sha256"]
            == root_seq1["config_sha256"]
        )
        assert summary2["trust_root_state_sequence"] == 2
        assert summary2["trust_root_state_updated"] is True
        assert summary2["trust_root_config_transition"] == "advance"
        state2_bytes = root_state_path.read_bytes()
        bundle_state_2_bytes = (tmp_path / "bundle_state_2.json").read_bytes()

        # 回滚到 seq1：接收端启动失败关闭，不创建新状态也不改状态文件。
        with pytest.raises(ValueError, match="rollback detected"):
            _state_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledgers[2],
                checkpoint=Path(str(ledgers[2]) + ".checkpoint.json"),
                witness_set=witness_set,
                policy=policy,
                policy_trust=policy_trust,
                policy_state=tmp_path / "policy_state_3.json",
                trust_bundle=bundle,
                trust_bundle_state=tmp_path / "bundle_state_3.json",
                trust_bundle_trust=trust,
                trust_signature=sig_v2,
                trust_root_config=root_seq1,
                trust_root_state=root_state_path,
            )
        assert root_state_path.read_bytes() == state2_bytes
        assert not (tmp_path / "policy_state_3.json").exists()
        assert not (tmp_path / "bundle_state_3.json").exists()

        # 参数失败关闭：root state 无 root config；未链接配置 + state。
        receipt_key, receipt_key_id = monitor._load_ed25519_signing_key(
            receipt_keys["private_path"], "alert receipt"
        )
        public_key, public_key_id = anchor.load_log_public_key(sender["public_path"])
        with pytest.raises(ValueError, match="trust_root_state requires"):
            receiver.AlertReceiverApp(
                public_key=public_key,
                public_key_id=public_key_id,
                receipt_key=receipt_key,
                receipt_key_id=receipt_key_id,
                ledger_path=ledgers[3],
                witness_set=witness_set,
                witness_set_policy=policy,
                witness_set_policy_trust=policy_trust,
                witness_set_policy_state=tmp_path / "ps4.json",
                witness_set_policy_trust_bundle=bundle,
                witness_set_policy_trust_bundle_state=tmp_path / "bs4.json",
                witness_set_policy_trust_bundle_trust=trust,
                witness_set_policy_trust_bundle_trust_signature=sig_v2,
                witness_set_policy_trust_bundle_trust_root_config=None,
                witness_set_policy_trust_bundle_trust_root_state=root_state_path,
                require_witness_set_policy_trust_bundle_trust_signature=True,
            )
        legacy_root = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            legacy_root_path
        )
        legacy_sig = _signed_trust_config(trust_path, proxy_root)
        with pytest.raises(ValueError, match="not chained"):
            _state_app(
                tmp_path,
                sender,
                receipt_keys,
                ledger=ledgers[3],
                checkpoint=Path(str(ledgers[3]) + ".checkpoint.json"),
                witness_set=witness_set,
                policy=policy,
                policy_trust=policy_trust,
                policy_state=tmp_path / "policy_state_4.json",
                trust_bundle=bundle,
                trust_bundle_state=tmp_path / "bundle_state_4.json",
                trust_bundle_trust=trust,
                trust_signature=legacy_sig,
                trust_root_config=legacy_root,
                trust_root_state=tmp_path / "legacy_state_path.json",
                require_active_root=False,
            )
        assert not (tmp_path / "legacy_state_path.json").exists()
        assert root_state_path.read_bytes() == state2_bytes
        assert (tmp_path / "bundle_state_2.json").read_bytes() == bundle_state_2_bytes

        # 离线核验 CLI：seq2 + 当前状态通过；seq1 回滚失败。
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
            str(sig_v1_path),
            "--policy-trust-bundle-trust-root-config",
            str(seq2_root_path),
            "--policy-trust-bundle-trust-root-state",
            str(root_state_path),
            "--require-signed-policy-trust-bundle-trust-config",
            "--require-active-policy-trust-bundle-trust-root",
        ]
        out_ok = tmp_path / "verify_root_state_ok.json"
        rc = set_verifier.main(base + ["--out", str(out_ok)])
        assert rc == 0, capsys.readouterr().err
        ok = json.loads(out_ok.read_text(encoding="utf-8"))
        assert ok["valid"] is True
        assert ok["policy_trust_bundle_trust_root_config_chained"] is True
        assert ok["policy_trust_bundle_trust_root_config_sequence"] == 2
        assert (
            ok["policy_trust_bundle_trust_root_config_previous_sha256"]
            == root_seq1["config_sha256"]
        )
        assert ok["policy_trust_bundle_trust_root_state_checked"] is True
        assert ok["policy_trust_bundle_trust_root_state_sequence"] == 2
        assert ok["policy_trust_bundle_trust_root_config_transition"] == "idempotent"
        assert (
            ok["policy_trust_bundle_trust_root_config_transition_valid"]
            is True
        )
        assert ok["policy_trust_bundle_trust_root_config_state_file"] == str(
            root_state_path
        )
        capsys.readouterr()

        out_rollback = tmp_path / "verify_root_state_rollback.json"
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
                str(sig_v2_path),
                "--policy-trust-bundle-trust-root-config",
                str(seq1_root_path),
                "--policy-trust-bundle-trust-root-state",
                str(root_state_path),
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
        assert any(
            "rollback detected" in item for item in rollback_rep["errors"]
        )
        capsys.readouterr()

        # CLI 参数/状态结构失败：state 无 root config；缺失状态文件 -> 退出码 2。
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
                "--policy-trust-bundle-trust-root-state",
                str(root_state_path),
            ]
        )
        assert rc_param == 2
        capsys.readouterr()
        rc_missing = set_verifier.main(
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
                str(seq1_root_path),
                "--policy-trust-bundle-trust-root-state",
                str(tmp_path / "missing_root_state.json"),
            ]
        )
        assert rc_missing == 2
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)