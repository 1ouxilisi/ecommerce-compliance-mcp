"""v0.5.52–v0.5.62 策略签名密钥信任集离线签名信封、序列防回滚与信封签名信任根测试。"""

from __future__ import annotations

import base64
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
import sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle as trust_bundle_signer  # noqa: E402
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
    _write_trust_config,
)


def _trust_doc(tmp_path: Path, active: dict[str, Any], previous: dict[str, Any], revoked: dict[str, Any] | None = None) -> Path:
    keys = [
        {
            "key_id": active["key_id"],
            "public_key_file": active["public_path"].name,
            "status": "active",
        },
        {
            "key_id": previous["key_id"],
            "public_key_file": previous["public_path"].name,
            "status": "previous_public_only",
        },
    ]
    if revoked is not None:
        keys.append(
            {
                "key_id": revoked["key_id"],
                "public_key_file": revoked["public_path"].name,
                "status": "revoked",
                "revoked_at": "2026-12-27T06:00:00Z",
                "revocation_reason": "compromised",
            }
        )
    return _write_trust_config(
        tmp_path / "trust_config.json",
        active_key_id=active["key_id"],
        keys=keys,
    )


def test_policy_trust_bundle_build_verify_and_signer_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    active = _key_bundle(tmp_path, "active")
    previous = _key_bundle(tmp_path, "previous")
    revoked = _key_bundle(tmp_path, "revoked")
    bundle_keys = _key_bundle(tmp_path, "bundle_signer")
    trust_path = _trust_doc(tmp_path, active, previous, revoked)
    trust = receiver.load_witness_set_policy_trust_config(trust_path)
    bundle = receiver.build_witness_set_policy_trust_bundle(
        trust_path,
        "frame-pilot-trust-bundle-1",
        1,
        bundle_keys["private_key"],
        bundle_keys["key_id"],
        issued_at="2026-12-27T07:00:00Z",
    )
    assert bundle["bundle_version"] == 1
    assert bundle["bundle_type"] == receiver.WITNESS_SET_POLICY_TRUST_BUNDLE_TYPE
    assert bundle["bundle_sequence"] == 1
    assert bundle["trust_config_sha256"] == trust["config_sha256"]
    assert bundle["signer_key_id"] == bundle_keys["key_id"]
    assert len(base64.b64decode(bundle["signature"])) == 64

    report = receiver.verify_witness_set_policy_trust_bundle(
        bundle,
        bundle_keys["public_key"],
        bundle_keys["key_id"],
        expected_trust_config_sha256=trust["config_sha256"],
        expected_bundle_id="frame-pilot-trust-bundle-1",
        expected_bundle_sequence=1,
    )
    assert report["valid"] is True
    assert report["signature_valid"] is True
    assert report["signer_key_id_matches"] is True
    assert report["trust_config_sha256_matches"] is True
    assert report["bundle_id_matches"] is True
    assert report["bundle_sequence_matches"] is True
    assert report["bundle_sha256"] == receiver.witness_set_policy_trust_bundle_sha256(bundle)
    assert report["errors"] == []

    tampered = dict(bundle)
    tampered["bundle_id"] = "tampered"
    tampered_report = receiver.verify_witness_set_policy_trust_bundle(
        tampered, bundle_keys["public_key"], bundle_keys["key_id"]
    )
    assert tampered_report["valid"] is False
    assert tampered_report["signature_valid"] is False
    assert "witness set policy trust bundle signature invalid" in tampered_report["errors"]

    wrong_key_report = receiver.verify_witness_set_policy_trust_bundle(
        bundle, revoked["public_key"], revoked["key_id"]
    )
    assert wrong_key_report["valid"] is False
    assert wrong_key_report["signer_key_id_matches"] is False
    assert any("signer_key_id" in item for item in wrong_key_report["errors"])

    mismatch = receiver.verify_witness_set_policy_trust_bundle(
        bundle,
        bundle_keys["public_key"],
        bundle_keys["key_id"],
        expected_trust_config_sha256="0" * 64,
        expected_bundle_id="other-bundle",
        expected_bundle_sequence=9,
    )
    assert mismatch["valid"] is False
    assert mismatch["trust_config_sha256_matches"] is False
    assert mismatch["bundle_id_matches"] is False
    assert mismatch["bundle_sequence_matches"] is False
    assert any("trust_config_sha256" in item for item in mismatch["errors"])
    assert any("bundle_id" in item for item in mismatch["errors"])
    assert any("bundle_sequence" in item for item in mismatch["errors"])

    for field, value, message in (
        ("bundle_sequence", 0, "bundle_sequence must be a positive integer"),
        ("bundle_type", "wrong", "unsupported witness set policy trust bundle_type"),
        ("extra", True, "unexpected fields: extra"),
        ("signature", "not-base64", "valid base64"),
    ):
        broken = dict(bundle)
        broken[field] = value
        with pytest.raises(ValueError, match=message):
            receiver.validate_witness_set_policy_trust_bundle(broken)

    out_path = tmp_path / "signed_trust_bundle.json"
    rc = trust_bundle_signer.main(
        [
            "--trust-config",
            str(trust_path),
            "--private-key",
            str(bundle_keys["private_path"]),
            "--bundle-id",
            "frame-pilot-trust-bundle-cli",
            "--sequence",
            "2",
            "--issued-at",
            "2026-12-27T07:10:00Z",
            "--out",
            str(out_path),
        ]
    )
    assert rc == 0, capsys.readouterr().err
    loaded = receiver.load_witness_set_policy_trust_bundle_file(out_path)
    assert loaded["bundle_id"] == "frame-pilot-trust-bundle-cli"
    assert loaded["bundle_sequence"] == 2
    assert receiver.verify_witness_set_policy_trust_bundle(
        loaded,
        bundle_keys["public_key"],
        bundle_keys["key_id"],
        expected_trust_config_sha256=trust["config_sha256"],
    )["valid"] is True
    capsys.readouterr()
    for extra_args in (
        ["--bundle-id", "bad", "--sequence", "0"],
        ["--bundle-id", "missing", "--sequence", "1", "--trust-config", str(tmp_path / "missing.json")],
    ):
        args = [
            "--trust-config",
            str(trust_path),
            "--private-key",
            str(bundle_keys["private_path"]),
        ] + extra_args
        # 将后置覆盖项提前，保证 argparse 取最后一个值。
        if "--trust-config" in extra_args:
            args = [
                "--trust-config",
                str(tmp_path / "missing.json"),
                "--private-key",
                str(bundle_keys["private_path"]),
                "--bundle-id",
                "missing",
                "--sequence",
                "1",
            ]
        assert trust_bundle_signer.main(args) == 2
    capsys.readouterr()


@pytest.mark.parametrize(
    "case",
    ["startup_rollback_fork", "fail_closed", "cli_errors"],
)
def test_receiver_policy_trust_bundle_security_cases(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], case: str
) -> None:
    sender = _key_bundle(tmp_path, "sender")
    receipt_keys = _key_bundle(tmp_path, "receipt")
    witness_keys = _write_service_keys(tmp_path)
    active = _key_bundle(tmp_path, "active")
    previous = _key_bundle(tmp_path, "previous")
    revoked = _key_bundle(tmp_path, "revoked")
    bundle_keys = _key_bundle(tmp_path, "bundle_signer")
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
            "frame-pilot-bundle-policy",
            1,
            active["private_key"],
            active["key_id"],
            issued_at="2026-12-27T07:20:00Z",
        )
        trust_path = _trust_doc(tmp_path, active, previous)
        trust = receiver.load_witness_set_policy_trust_config(trust_path)
        ledger = tmp_path / "ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        policy_state = tmp_path / "policy_state.json"
        bundle_state = tmp_path / "bundle_state.json"
        common = dict(
            tmp_path=tmp_path,
            sender=sender,
            receipt_keys=receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            policy=policy,
            policy_trust=trust,
            policy_state=policy_state,
            trust_bundle_public_key=bundle_keys["public_key"],
            trust_bundle_key_id=bundle_keys["key_id"],
            trust_bundle_state=bundle_state,
        )

        if case == "startup_rollback_fork":
            bundle1 = receiver.build_witness_set_policy_trust_bundle(
                trust_path, "bundle-seq1", 1, bundle_keys["private_key"], bundle_keys["key_id"]
            )
            app = _receiver_app(trust_bundle=bundle1, **common)
            status, health = app.health()
            assert status == 200
            assert health["service_version"] == "0.26.0"
            assert health["witness_set_policy_trust_bundle_configured"] is True
            assert health["witness_set_policy_trust_bundle_valid"] is True
            assert health["witness_set_policy_trust_bundle_sequence"] == 1
            assert health["witness_set_policy_trust_bundle_state_sequence"] == 1
            assert health["witness_set_policy_trust_bundle_state_updated"] is True
            summary = health["witness_set_policy_trust_bundle"]
            assert summary["bundle_id"] == "bundle-seq1"
            assert summary["signer_key_id"] == bundle_keys["key_id"]
            assert summary["trust_config_sha256"] == trust["config_sha256"]
            assert summary["state_file"] == str(bundle_state)
            state_bytes = bundle_state.read_bytes()
            app_again = _receiver_app(trust_bundle=bundle1, **common)
            again = app_again.health()[1]["witness_set_policy_trust_bundle"]
            assert again["state_updated"] is False
            assert bundle_state.read_bytes() == state_bytes
            bundle2 = receiver.build_witness_set_policy_trust_bundle(
                trust_path, "bundle-seq2", 2, bundle_keys["private_key"], bundle_keys["key_id"]
            )
            app2 = _receiver_app(trust_bundle=bundle2, **common)
            summary2 = app2.health()[1]["witness_set_policy_trust_bundle"]
            assert summary2["bundle_sequence"] == 2
            assert summary2["state_sequence"] == 2
            assert summary2["state_updated"] is True
            with pytest.raises(ValueError, match="rollback detected: bundle sequence 1 < persisted sequence 2"):
                _receiver_app(trust_bundle=bundle1, **common)
            fork = receiver.build_witness_set_policy_trust_bundle(
                trust_path, "bundle-seq2-fork", 2, bundle_keys["private_key"], bundle_keys["key_id"]
            )
            with pytest.raises(ValueError, match="fork at persisted sequence 2"):
                _receiver_app(trust_bundle=fork, **common)
        elif case == "fail_closed":
            bundle = receiver.build_witness_set_policy_trust_bundle(
                trust_path, "bundle-safe", 1, bundle_keys["private_key"], bundle_keys["key_id"]
            )
            tampered = dict(bundle)
            tampered["bundle_id"] = "tampered-bundle"
            with pytest.raises(ValueError, match="trust bundle signature invalid"):
                _receiver_app(trust_bundle=tampered, **common)
            with pytest.raises(ValueError, match="signer_key_id"):
                _receiver_app(
                    trust_bundle=bundle,
                    **{**common, "trust_bundle_public_key": revoked["public_key"], "trust_bundle_key_id": revoked["key_id"]},
                )
            with pytest.raises(ValueError, match="witness_set_policy_trust_bundle requires witness_set_policy_trust"):
                _receiver_app(
                    trust_bundle=bundle,
                    **{
                        **common,
                        "policy_trust": None,
                        "policy_public_key": active["public_key"],
                        "policy_key_id": active["key_id"],
                    },
                )
            with pytest.raises(ValueError, match="require witness_set_policy_trust_bundle"):
                _receiver_app(
                    trust_bundle=None,
                    **{**common, "trust_bundle_public_key": bundle_keys["public_key"], "trust_bundle_key_id": bundle_keys["key_id"]},
                )
            # 失败不污染状态
            assert not bundle_state.exists()
        else:
            bundle = receiver.build_witness_set_policy_trust_bundle(
                trust_path, "bundle-cli", 1, bundle_keys["private_key"], bundle_keys["key_id"]
            )
            bundle_path = tmp_path / "bundle_cli.json"
            bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
            policy_path = tmp_path / "policy_cli.json"
            policy_path.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
            base_cli = [
                "--receipt-key",
                str(receipt_keys["private_path"]),
                "--ledger",
                str(tmp_path / "cli_ledger.jsonl"),
                "--public-key",
                str(sender["public_path"]),
                "--witness-set-config",
                str(config_path),
            ]
            assert receiver.main(
                base_cli
                + [
                    "--witness-set-policy",
                    str(policy_path),
                    "--witness-set-policy-trust-config",
                    str(trust_path),
                    "--witness-set-policy-trust-bundle",
                    str(bundle_path),
                ]
            ) == 2
            assert receiver.main(
                base_cli
                + [
                    "--witness-set-policy",
                    str(policy_path),
                    "--witness-set-policy-trust-bundle",
                    str(bundle_path),
                    "--witness-set-policy-trust-bundle-public-key",
                    str(bundle_keys["public_path"]),
                ]
            ) == 2
            assert receiver.main(
                base_cli
                + [
                    "--witness-set-policy",
                    str(policy_path),
                    "--witness-set-policy-trust-config",
                    str(trust_path),
                    "--witness-set-policy-trust-bundle-public-key",
                    str(bundle_keys["public_path"]),
                ]
            ) == 2
            assert receiver.main(
                base_cli
                + [
                    "--witness-set-policy",
                    str(policy_path),
                    "--witness-set-policy-trust-config",
                    str(trust_path),
                    "--witness-set-policy-trust-bundle-state",
                    str(bundle_state),
                ]
            ) == 2
            capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)


def test_offline_verifier_with_policy_trust_bundle_end_to_end(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sender = _key_bundle(tmp_path, "offline_sender")
    receipt_keys = _key_bundle(tmp_path, "offline_receipt")
    witness_keys = _write_service_keys(tmp_path)
    active = _key_bundle(tmp_path, "offline_active")
    previous = _key_bundle(tmp_path, "offline_previous")
    bundle_keys = _key_bundle(tmp_path, "offline_bundle_signer")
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
            tmp_path / "offline_witness_set.json",
            quorum=2,
            witnesses=_config_entries(services),
        )
        witness_set = receiver.load_checkpoint_witness_set_config(config_path)
        policy = receiver.build_witness_set_policy(
            config_path,
            "frame-pilot-offline-bundle-policy",
            4,
            active["private_key"],
            active["key_id"],
            issued_at="2026-12-27T07:30:00Z",
        )
        trust_path = _trust_doc(tmp_path, active, previous)
        trust = receiver.load_witness_set_policy_trust_config(trust_path)
        bundle = receiver.build_witness_set_policy_trust_bundle(
            trust_path,
            "frame-pilot-offline-trust-bundle",
            3,
            bundle_keys["private_key"],
            bundle_keys["key_id"],
            issued_at="2026-12-27T07:31:00Z",
        )
        bundle_path = tmp_path / "offline_trust_bundle.json"
        bundle_path.write_text(json.dumps(bundle, ensure_ascii=False), encoding="utf-8")
        policy_path = tmp_path / "offline_bundle_policy.json"
        policy_path.write_text(json.dumps(policy, ensure_ascii=False), encoding="utf-8")
        ledger = tmp_path / "offline_bundle_ledger.jsonl"
        checkpoint = Path(str(ledger) + ".checkpoint.json")
        receipts_dir = tmp_path / "offline_bundle_receipts"
        app = _receiver_app(
            tmp_path,
            sender,
            receipt_keys,
            ledger=ledger,
            checkpoint=checkpoint,
            witness_set=witness_set,
            witness_receipt_dir=receipts_dir,
            policy=policy,
            policy_trust=trust,
            policy_state=tmp_path / "offline_bundle_policy_state.json",
            trust_bundle=bundle,
            trust_bundle_public_key=bundle_keys["public_key"],
            trust_bundle_key_id=bundle_keys["key_id"],
            trust_bundle_state=tmp_path / "offline_bundle_bundle_state.json",
        )
        env = _envelope(tmp_path, sender, "offline-bundle")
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
        ]
        bundle_cmd = [
            "--policy-trust-config",
            str(trust_path),
            "--policy-trust-bundle",
            str(bundle_path),
            "--policy-trust-bundle-public-key",
            str(bundle_keys["public_path"]),
        ]
        out_ok = tmp_path / "verify_ok.json"
        rc = set_verifier.main(
            base_cmd
            + bundle_cmd
            + [
                "--expect-policy-trust-bundle-id",
                "frame-pilot-offline-trust-bundle",
                "--expect-policy-trust-bundle-sequence",
                "3",
                "--out",
                str(out_ok),
            ]
        )
        assert rc == 0, capsys.readouterr().err
        ok_rep = json.loads(out_ok.read_text(encoding="utf-8"))
        assert ok_rep["valid"] is True
        assert ok_rep["policy_trust_bundle_configured"] is True
        assert ok_rep["policy_trust_bundle_valid"] is True
        assert ok_rep["policy_trust_bundle_id"] == "frame-pilot-offline-trust-bundle"
        assert ok_rep["policy_trust_bundle_sequence"] == 3
        assert ok_rep["policy_trust_bundle_signer_key_id"] == bundle_keys["key_id"]
        assert ok_rep["policy_trust_bundle_signature_valid"] is True
        assert ok_rep["policy_trust_bundle_signer_key_id_matches"] is True
        assert ok_rep["policy_trust_bundle_trust_config_sha256_matches"] is True
        assert ok_rep["policy_trust_bundle_trust_config_sha256"] == trust["config_sha256"]
        assert ok_rep["policy_trust_bundle"]["bundle_id_matches"] is True
        assert ok_rep["policy_trust_bundle"]["bundle_sequence_matches"] is True
        assert ok_rep["policy_trust_bundle_file"] == str(bundle_path)
        assert ok_rep["policy_trust_bundle_public_key_id"] == bundle_keys["key_id"]
        assert ok_rep["policy_trust_config_file"] == str(trust_path)
        capsys.readouterr()

        for flag, value, err_text in (
            ("--expect-policy-trust-bundle-id", "wrong-id", "bundle_id does not match expected"),
            ("--expect-policy-trust-bundle-sequence", "9", "bundle_sequence does not match expected"),
        ):
            out_bad = tmp_path / f"verify_bad_{flag.strip('-')}.json"
            rc = set_verifier.main(base_cmd + bundle_cmd + [flag, value, "--out", str(out_bad)])
            assert rc == 1
            bad_rep = json.loads(out_bad.read_text(encoding="utf-8"))
            assert bad_rep["valid"] is False
            assert bad_rep["policy_trust_bundle_valid"] is False
            assert any(err_text in item for item in bad_rep["policy_trust_bundle"]["errors"])
            capsys.readouterr()

        tampered = dict(bundle)
        tampered["bundle_id"] = "tampered-offline-bundle"
        tampered_path = tmp_path / "tampered_bundle.json"
        tampered_path.write_text(json.dumps(tampered, ensure_ascii=False), encoding="utf-8")
        out_tampered = tmp_path / "verify_tampered.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy-trust-config",
                str(trust_path),
                "--policy-trust-bundle",
                str(tampered_path),
                "--policy-trust-bundle-public-key",
                str(bundle_keys["public_path"]),
                "--out",
                str(out_tampered),
            ]
        )
        assert rc == 1
        tampered_rep = json.loads(out_tampered.read_text(encoding="utf-8"))
        assert tampered_rep["valid"] is False
        assert tampered_rep["policy_trust_bundle_signature_valid"] is False
        capsys.readouterr()

        out_wrong_key = tmp_path / "verify_wrong_key.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy-trust-config",
                str(trust_path),
                "--policy-trust-bundle",
                str(bundle_path),
                "--policy-trust-bundle-public-key",
                str(previous["public_path"]),
                "--out",
                str(out_wrong_key),
            ]
        )
        assert rc == 1
        wrong_key_rep = json.loads(out_wrong_key.read_text(encoding="utf-8"))
        assert wrong_key_rep["valid"] is False
        assert wrong_key_rep["policy_trust_bundle_signer_key_id_matches"] is False
        capsys.readouterr()

        rotated_path = _write_trust_config(
            tmp_path / "offline_trust_rotated.json",
            active_key_id=previous["key_id"],
            keys=[
                {
                    "key_id": previous["key_id"],
                    "public_key_file": previous["public_path"].name,
                    "status": "active",
                },
                {
                    "key_id": active["key_id"],
                    "public_key_file": active["public_path"].name,
                    "status": "previous_public_only",
                },
            ],
        )
        out_rotated = tmp_path / "verify_rotated.json"
        rc = set_verifier.main(
            base_cmd
            + [
                "--policy-trust-config",
                str(rotated_path),
                "--policy-trust-bundle",
                str(bundle_path),
                "--policy-trust-bundle-public-key",
                str(bundle_keys["public_path"]),
                "--out",
                str(out_rotated),
            ]
        )
        assert rc == 1
        rotated_rep = json.loads(out_rotated.read_text(encoding="utf-8"))
        assert rotated_rep["valid"] is False
        assert rotated_rep["policy_trust_bundle_trust_config_sha256_matches"] is False
        assert any(
            "trust_config_sha256 does not match trust config" in item
            for item in rotated_rep["policy_trust_bundle"]["errors"]
        )
        capsys.readouterr()

        invalid_cli = [
            base_cmd + ["--policy-trust-bundle", str(bundle_path), "--policy-trust-bundle-public-key", str(bundle_keys["public_path"])],
            base_cmd + ["--policy-trust-config", str(trust_path), "--policy-trust-bundle", str(bundle_path)],
            base_cmd + ["--policy-trust-config", str(trust_path), "--policy-trust-bundle-public-key", str(bundle_keys["public_path"])],
            base_cmd + ["--policy-trust-config", str(trust_path), "--expect-policy-trust-bundle-sequence", "3"],
            base_cmd + bundle_cmd + ["--expect-policy-trust-bundle-sequence", "0"],
            base_cmd
            + [
                "--policy-trust-config",
                str(trust_path),
                "--policy-trust-bundle",
                str(tmp_path / "missing_bundle.json"),
                "--policy-trust-bundle-public-key",
                str(bundle_keys["public_path"]),
            ],
        ]
        for cmd in invalid_cli:
            assert set_verifier.main(cmd) == 2
        capsys.readouterr()
    finally:
        for server, thread in started:
            _stop_server(server, thread)