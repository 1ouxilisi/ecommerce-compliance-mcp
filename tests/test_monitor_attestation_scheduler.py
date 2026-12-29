"""v0.5.43 监控证明签名、告警日志、调度封装与联合验证绑定测试。"""

from __future__ import annotations

import contextlib
import hashlib
import json
import sys
import threading
from pathlib import Path
from typing import Any, Iterator

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import external_anchor as anchor  # noqa: E402
import transparency_log_monitor as monitor  # noqa: E402
import transparency_log_monitor_scheduler as scheduler  # noqa: E402
import transparency_log_service as service  # noqa: E402
import verify_monitor_attestation as att_verifier  # noqa: E402
import verify_signer_audit_log as verifier  # noqa: E402

HEX_A = "a" * 64
HEX_B = "b" * 64
LOG_ID = "frame-pilot-monitor-attestation-test-log"
GENESIS = "0" * 64


def _key_bundle(tmp_path: Path, name: str) -> dict[str, Any]:
    private_key = Ed25519PrivateKey.generate()
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_path = tmp_path / f"{name}_private.pem"
    public_path = tmp_path / f"{name}_public.pem"
    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)
    key_id = f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"
    return {
        "private_key": private_key,
        "key_id": key_id,
        "private_path": private_path,
        "public_path": public_path,
    }


def _seed_journal(
    journal_path: Path,
    private_key: Ed25519PrivateKey,
    key_id: str,
    statements: list[str],
) -> None:
    store = service.TransparencyLogStore(
        log_id=LOG_ID,
        private_key=private_key,
        key_id=key_id,
        journal_path=journal_path,
    )
    for digest in statements:
        store.append(digest, "frame_pilot_verification_manifest_v2")


@contextlib.contextmanager
def _running_mirror(
    journal_path: Path,
    private_key: Ed25519PrivateKey,
    key_id: str,
) -> Iterator[dict[str, Any]]:
    server = service.create_server(
        "127.0.0.1",
        0,
        log_id=LOG_ID,
        private_key=private_key,
        key_id=key_id,
        journal_path=journal_path,
        auth_token="",
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield {"url": f"http://{host}:{port}", "store": server.store, "journal": journal_path}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _monitor_args(
    mirror_url: str,
    log_public: Path,
    *,
    state_file: Path | None = None,
    out: Path | None = None,
    att_key: Path | None = None,
    att_out: Path | None = None,
    alert_file: Path | None = None,
    log_id: str = LOG_ID,
) -> list[str]:
    args = [
        "--log-id", log_id,
        "--log-public-key", str(log_public),
        "--mirror", f"main={mirror_url}",
        "--timeout", "5",
    ]
    if state_file is not None:
        args += ["--state-file", str(state_file)]
    if out is not None:
        args += ["--out", str(out)]
    if att_key is not None:
        args += ["--attestation-key", str(att_key)]
    if att_out is not None:
        args += ["--attestation-out", str(att_out)]
    if alert_file is not None:
        args += ["--alert-file", str(alert_file)]
    return args


def _chain(count: int = 5) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    prev = GENESIS
    for index in range(count):
        record: dict[str, Any] = {
            "audit_version": 2,
            "recorded_at": f"2026-12-25T02:03:0{index}.000000Z",
            "role": "witness" if index % 2 == 0 else "anchor",
            "operation": "sign",
            "outcome": "ok",
            "exit_code": 0,
            "duration_ms": 3,
            "key_id": f"ed25519:{index:016x}",
            "command": "external_signer.py",
            "prev_hash": prev,
        }
        canonical = json.dumps(
            record, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        record["record_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        records.append(record)
        prev = record["record_hash"]
    return records


def _manifest_file(tmp_path: Path) -> tuple[Path, dict[str, Any]]:
    records = _chain(5)
    log = tmp_path / "signer_calls.jsonl"
    log.write_text(
        "\n".join(
            json.dumps(r, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            for r in records
        )
        + "\n",
        encoding="utf-8",
    )
    binding = tmp_path / "witness.json"
    binding.write_text(
        json.dumps(
            {
                "witness_version": 2,
                "signer_call_audit_chain_version": 1,
                "signer_call_audit_prefix_records": 3,
                "signer_call_audit_prefix_head_hash": records[2]["record_hash"],
            }
        ),
        encoding="utf-8",
    )
    manifest = verifier.build_verification_manifest(
        bindings=[
            {
                "binding_version": 1,
                "source": "witness",
                "binding_file": str(binding),
                "records": 3,
                "head_hash": records[2]["record_hash"],
            }
        ],
        records=5,
        chain_head_hash=records[-1]["record_hash"],
    )
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return path, manifest


def test_monitor_attestation_sign_verify_and_tamper(tmp_path: Path) -> None:
    log_keys = _key_bundle(tmp_path, "log")
    att_keys = _key_bundle(tmp_path, "attest")
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, log_keys["private_key"], log_keys["key_id"], [HEX_A, HEX_B])
    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        state = tmp_path / "monitor_state.json"
        report_path = tmp_path / "report.json"
        att_path = tmp_path / "report.attestation.json"
        rc = monitor.main(
            _monitor_args(
                mirror["url"],
                log_keys["public_path"],
                state_file=state,
                out=report_path,
                att_key=att_keys["private_path"],
                att_out=att_path,
            )
        )
        assert rc == 0
        report = json.loads(report_path.read_text(encoding="utf-8"))
        att_doc = monitor.load_monitor_attestation(att_path)
        assert att_doc["report_valid"] is True
        assert att_doc["all_mirrors_consistent"] is True
        assert att_doc["highest_tree_size"] == 2
        assert att_doc["highest_root_hash"] == mirror["store"].checkpoint()["root_hash"]
        assert att_doc["state_observation_count"] == 1
        assert att_doc["attestation_key_id"] == att_keys["key_id"]
        assert att_doc["report_sha256"] == monitor.monitor_report_sha256(report)

        pub_key, pub_id = anchor.load_log_public_key(att_keys["public_path"])
        check = monitor.verify_monitor_attestation(
            att_doc, pub_key, pub_id, report_doc=report
        )
        assert check["valid"] is True
        assert check["signature_valid"] is True
        assert check["key_id_matches"] is True
        assert check["report_sha_matches"] is True
        assert check["claims_valid"] is True
        assert check["errors"] == []

        # 错误公钥 / key_id 不得通过
        wrong_keys = _key_bundle(tmp_path, "wrong_attest")
        wrong_pub, wrong_id = anchor.load_log_public_key(wrong_keys["public_path"])
        wrong = monitor.verify_monitor_attestation(
            att_doc, wrong_pub, wrong_id, report_doc=report
        )
        assert wrong["valid"] is False and wrong["signature_valid"] is False
        assert wrong["key_id_matches"] is False
        assert any("signature invalid" in e for e in wrong["errors"])
        assert any("key_id" in e for e in wrong["errors"])

        # 篡改报告摘要 / 篡改签名 / 声明字段
        tampered_report = dict(report)
        tampered_report["errors"] = ["tampered"]
        digest_bad = monitor.verify_monitor_attestation(
            att_doc, pub_key, pub_id, report_doc=tampered_report
        )
        assert digest_bad["valid"] is False
        assert digest_bad["report_sha_matches"] is False
        assert any("report_sha256 mismatch" in e for e in digest_bad["errors"])

        tampered_att = dict(att_doc)
        tampered_att["highest_tree_size"] = 99
        sig_bad = monitor.verify_monitor_attestation(
            tampered_att, pub_key, pub_id, report_doc=report
        )
        assert sig_bad["valid"] is False and sig_bad["signature_valid"] is False

        bad_sig_char = dict(att_doc)
        bad_sig_char["signature"] = "AAAA"
        sig_bad2 = monitor.verify_monitor_attestation(
            bad_sig_char, pub_key, pub_id, report_doc=report
        )
        assert sig_bad2["valid"] is False and sig_bad2["signature_valid"] is False

        missing = dict(att_doc)
        missing.pop("highest_root_hash")
        with pytest.raises(ValueError):
            monitor.validate_monitor_attestation(missing)
        with pytest.raises(ValueError):
            monitor.validate_monitor_attestation({**att_doc, "extra": True})
        with pytest.raises(ValueError):
            monitor.validate_monitor_attestation(
                {**att_doc, "report_valid": False, "highest_tree_size": 1}
            )

        # 失败监控也产生可验签但 claims_valid=false 的失败证明
        failed_att = tmp_path / "failed.attestation.json"
        failed_rc = monitor.main(
            _monitor_args(
                mirror["url"],
                log_keys["public_path"],
                att_key=att_keys["private_path"],
                att_out=failed_att,
                log_id="wrong-log-id",
            )
        )
        assert failed_rc == 1
        failed_doc = monitor.load_monitor_attestation(failed_att)
        assert failed_doc["report_valid"] is False
        assert failed_doc["highest_tree_size"] is None
        assert failed_doc["highest_root_hash"] is None
        failed_check = monitor.verify_monitor_attestation(
            failed_doc, pub_key, pub_id
        )
        assert failed_check["signature_valid"] is True
        assert failed_check["claims_valid"] is False
        assert failed_check["valid"] is False


def test_monitor_alert_journal_and_config_failure(tmp_path: Path) -> None:
    log_keys = _key_bundle(tmp_path, "log")
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, log_keys["private_key"], log_keys["key_id"], [HEX_A])
    alert_file = tmp_path / "alerts.jsonl"
    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        out_bad = tmp_path / "bad_report.json"
        rc = monitor.main(
            _monitor_args(
                mirror["url"],
                log_keys["public_path"],
                out=out_bad,
                alert_file=alert_file,
                log_id="wrong-log-id",
            )
        )
        assert rc == 1
        report_doc = json.loads(out_bad.read_text(encoding="utf-8"))
        lines = alert_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 1
        alert = json.loads(lines[0])
        assert alert["alert_version"] == 1
        assert alert["alert_type"] == monitor.MONITOR_ALERT_TYPE
        assert alert["exit_code"] == 1
        assert alert["log_id"] == "wrong-log-id"
        assert alert["report_valid"] is False
        assert alert["report_sha256"] == monitor.monitor_report_sha256(report_doc)
        assert alert["report_file"] == str(out_bad)
        assert alert["state_updated"] is False
        assert alert["error_count"] == len(report_doc["errors"])
        assert alert["errors"] == report_doc["errors"][:20]

        # 成功运行不追加告警
        out_ok = tmp_path / "ok_report.json"
        rc = monitor.main(
            _monitor_args(
                mirror["url"],
                log_keys["public_path"],
                out=out_ok,
                alert_file=alert_file,
            )
        )
        assert rc == 0
        assert len(alert_file.read_text(encoding="utf-8").strip().splitlines()) == 1

        # 配置错误（缺少 attestation-key 配对）也写告警
        rc = monitor.main(
            _monitor_args(
                mirror["url"],
                log_keys["public_path"],
                att_out=tmp_path / "unused.att.json",
                alert_file=alert_file,
            )
        )
        assert rc == 2
        lines = alert_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 2
        config_alert = json.loads(lines[1])
        assert config_alert["exit_code"] == 2
        assert config_alert["report_valid"] is False
        assert any("attestation-out" in e for e in config_alert["errors"])

        # 损坏状态文件 -> exit 2 且写告警
        bad_state = tmp_path / "corrupt_state.json"
        bad_state.write_text("{not-json", encoding="utf-8")
        rc = monitor.main(
            _monitor_args(
                mirror["url"],
                log_keys["public_path"],
                state_file=bad_state,
                alert_file=alert_file,
            )
        )
        assert rc == 2
        lines = alert_file.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 3
        state_alert = json.loads(lines[2])
        assert state_alert["exit_code"] == 2
        assert any("invalid monitor state" in e for e in state_alert["errors"])


def test_monitor_scheduler_sequence_success_and_failure_stop(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_keys = _key_bundle(tmp_path, "log")
    att_keys = _key_bundle(tmp_path, "attest")
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, log_keys["private_key"], log_keys["key_id"], [HEX_A, HEX_B])
    report_dir = tmp_path / "runs"
    state_file = tmp_path / "monitor_state.json"
    alert_file = tmp_path / "alerts.jsonl"
    summary_path = tmp_path / "summary.json"
    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        rc = scheduler.main(
            [
                "--report-dir", str(report_dir),
                "--interval", "0",
                "--max-runs", "2",
                "--summary-out", str(summary_path),
                "--log-id", LOG_ID,
                "--log-public-key", str(log_keys["public_path"]),
                "--mirror", f"main={mirror['url']}",
                "--state-file", str(state_file),
                "--attestation-key", str(att_keys["private_path"]),
                "--alert-file", str(alert_file),
                "--timeout", "5",
            ]
        )
        assert rc == 0
        reports = sorted(report_dir.glob("monitor_*.json"))
        reports = [p for p in reports if not p.name.endswith(".attestation.json")]
        attestations = sorted(report_dir.glob("monitor_*.attestation.json"))
        assert [p.name for p in reports] == ["monitor_000001.json", "monitor_000002.json"]
        assert [p.name for p in attestations] == [
            "monitor_000001.attestation.json",
            "monitor_000002.attestation.json",
        ]
        sched_state = json.loads(
            (report_dir / "scheduler_state.json").read_text(encoding="utf-8")
        )
        assert sched_state["run_count"] == 2
        assert sched_state["total_failures"] == 0
        assert sched_state["consecutive_failures"] == 0
        assert sched_state["last_exit_code"] == 0
        assert sched_state["stopped_reason"] == "max_runs"
        assert sched_state["last_report_file_sha256"] == hashlib.sha256(
            reports[-1].read_bytes()
        ).hexdigest()
        assert not alert_file.exists()
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
        assert summary["runs_this_invocation"] == 2
        assert summary["invocation_failures"] == 0
        assert summary["exit_code"] == 0
        pub_key, pub_id = anchor.load_log_public_key(att_keys["public_path"])
        for rp, ap in zip(reports, attestations, strict=True):
            rdoc = json.loads(rp.read_text(encoding="utf-8"))
            adoc = monitor.load_monitor_attestation(ap)
            assert rdoc["state_observation_count"] == int(rp.stem.split("_")[1])
            check = monitor.verify_monitor_attestation(
                adoc, pub_key, pub_id, report_doc=rdoc
            )
            assert check["valid"] is True, check

        # 失败立即停止：只运行 1 轮，告警写入 1 条，调度状态记录失败
        fail_dir = tmp_path / "fail_runs"
        fail_alert = tmp_path / "fail_alerts.jsonl"
        rc = scheduler.main(
            [
                "--report-dir", str(fail_dir),
                "--interval", "0",
                "--max-runs", "5",
                "--stop-on-failure",
                "--log-id", "wrong-log-id",
                "--log-public-key", str(log_keys["public_path"]),
                "--mirror", f"main={mirror['url']}",
                "--attestation-key", str(att_keys["private_path"]),
                "--alert-file", str(fail_alert),
                "--timeout", "5",
            ]
        )
        assert rc == 1
        assert len(list(fail_dir.glob("monitor_??????.json"))) == 1
        assert len(list(fail_dir.glob("monitor_??????.attestation.json"))) == 1
        fail_state = json.loads(
            (fail_dir / "scheduler_state.json").read_text(encoding="utf-8")
        )
        assert fail_state["run_count"] == 1
        assert fail_state["consecutive_failures"] == 1
        assert fail_state["total_failures"] == 1
        assert fail_state["last_exit_code"] == 1
        assert fail_state["stopped_reason"] == "stop_on_failure"
        assert len(fail_alert.read_text(encoding="utf-8").strip().splitlines()) == 1

        # 连续失败阈值：max-runs 放到 5，但连续失败阈值 2 时应在 2 轮后停止
        threshold_dir = tmp_path / "threshold_runs"
        rc = scheduler.main(
            [
                "--report-dir", str(threshold_dir),
                "--interval", "0",
                "--max-runs", "5",
                "--max-consecutive-failures", "2",
                "--log-id", "wrong-log-id",
                "--log-public-key", str(log_keys["public_path"]),
                "--mirror", f"main={mirror['url']}",
                "--timeout", "5",
            ]
        )
        assert rc == 1
        th_state = json.loads(
            (threshold_dir / "scheduler_state.json").read_text(encoding="utf-8")
        )
        assert th_state["run_count"] == 2
        assert th_state["consecutive_failures"] == 2
        assert th_state["stopped_reason"] == "max_consecutive_failures"

        # 保留参数与空参数配置错误 -> 2
        assert (
            scheduler.main(
                ["--report-dir", str(tmp_path / "bad"), "--max-runs", "1", "--out", "x.json"]
            )
            == 2
        )
        assert scheduler.main(["--report-dir", str(tmp_path / "bad2")]) == 2
        assert (
            scheduler.main(
                [
                    "--report-dir", str(tmp_path / "bad3"),
                    "--interval", "-1",
                    "--log-id", "x",
                ]
            )
            == 2
        )
    capsys.readouterr()


def test_verifier_monitor_attestation_binding_success_and_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_path, manifest = _manifest_file(tmp_path)
    log_keys = _key_bundle(tmp_path, "log")
    att_keys = _key_bundle(tmp_path, "attest")
    journal = tmp_path / "tlog.jsonl"
    log_path = tmp_path / "signer_calls.jsonl"
    statement_path = tmp_path / "manifest_statement.json"
    statement_path.write_text(
        manifest_path.read_text(encoding="utf-8"), encoding="utf-8"
    )
    receipt_path = tmp_path / "receipt.json"
    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        rc_submit = anchor.main(
            [
                "submit",
                "--statement-file", str(statement_path),
                "--statement-type", "frame_pilot_verification_manifest_v2",
                "--url", mirror["url"],
                "--log-public-key", str(log_keys["public_path"]),
                "--out", str(receipt_path),
                "--expect-log-id", LOG_ID,
            ]
        )
        assert rc_submit == 0
        receipt = anchor.load_receipt(receipt_path)
        assert receipt["tree_size"] == 1

        report_path = tmp_path / "monitor_report.json"
        att_path = tmp_path / "monitor_report.attestation.json"
        rc_mon = monitor.main(
            _monitor_args(
                mirror["url"],
                log_keys["public_path"],
                out=report_path,
                att_key=att_keys["private_path"],
                att_out=att_path,
            )
        )
        assert rc_mon == 0
        report_doc = json.loads(report_path.read_text(encoding="utf-8"))
        att_doc = monitor.load_monitor_attestation(att_path)
        assert att_doc["highest_tree_size"] == receipt["tree_size"]
        assert att_doc["highest_root_hash"] == receipt["checkpoint"]["root_hash"]

        def run_verify(*extra: str) -> tuple[int, dict[str, Any] | None]:
            out = tmp_path / "verify_out.json"
            if out.exists():
                out.unlink()
            rc = verifier.main(
                [
                    "--audit-log", str(log_path),
                    "--manifest-file", str(manifest_path),
                    *extra,
                    "--out", str(out),
                ]
            )
            return rc, (
                json.loads(out.read_text(encoding="utf-8")) if out.exists() else None
            )

        base_ext = [
            "--external-anchor-receipt", str(receipt_path),
            "--external-anchor-public-key", str(log_keys["public_path"]),
            "--external-anchor-expect-log-id", LOG_ID,
        ]
        mon_args = [
            "--monitor-attestation", str(att_path),
            "--monitor-public-key", str(att_keys["public_path"]),
            "--monitor-report", str(report_path),
        ]
        # 联合验证：清单 + 回执 + 监控证明 + 原始报告全部绑定一致
        rc, report = run_verify(*base_ext, *mon_args)
        assert rc == 0 and report is not None and report["valid"] is True
        assert report["external_anchor_valid"] is True
        assert report["monitor_attestation_present"] is True
        assert report["monitor_attestation_valid"] is True
        assert report["monitor_attestation_signature_valid"] is True
        assert report["monitor_attestation_key_id_matches"] is True
        assert report["monitor_attestation_report_sha_matches"] is True
        assert report["monitor_attestation_claims_valid"] is True
        assert report["monitor_attestation_matches_anchor"] is True
        assert report["monitor_attestation_highest_tree_size"] == 1
        assert report["monitor_attestation_highest_root_hash"] == receipt["checkpoint"][
            "root_hash"
        ]
        assert report["monitor_attestation_errors"] == []

        # 无监控参数时报告不出现 monitor_attestation_* 字段
        rc0, report0 = run_verify(*base_ext)
        assert rc0 == 0 and report0 is not None
        assert not any(k.startswith("monitor_attestation") for k in report0)

        # 监控证明可脱离外部回执单独校验
        rc_alone, report_alone = run_verify(*mon_args)
        assert rc_alone == 0 and report_alone is not None
        assert report_alone["monitor_attestation_valid"] is True
        assert report_alone["monitor_attestation_matches_anchor"] is None

        # 错误公钥 -> 1，签名与 key_id 失败
        wrong_keys = _key_bundle(tmp_path, "wrong_attest")
        rc, report = run_verify(
            *base_ext,
            "--monitor-attestation", str(att_path),
            "--monitor-public-key", str(wrong_keys["public_path"]),
            "--monitor-report", str(report_path),
        )
        assert rc == 1 and report is not None and report["valid"] is False
        assert report["monitor_attestation_valid"] is False
        assert report["monitor_attestation_signature_valid"] is False
        assert report["monitor_attestation_key_id_matches"] is False
        assert any(e.startswith("monitor attestation: ") for e in report["errors"])

        # 原始报告摘要不匹配 -> 1
        bad_report = dict(report_doc)
        bad_report["observed_tree_lag"] = 99
        bad_report_path = tmp_path / "bad_monitor_report.json"
        bad_report_path.write_text(
            json.dumps(bad_report, ensure_ascii=False), encoding="utf-8"
        )
        rc, report = run_verify(
            *base_ext,
            "--monitor-attestation", str(att_path),
            "--monitor-public-key", str(att_keys["public_path"]),
            "--monitor-report", str(bad_report_path),
        )
        assert rc == 1 and report is not None and report["valid"] is False
        assert report["monitor_attestation_report_sha_matches"] is False
        assert any("report_sha256 mismatch" in e for e in report["monitor_attestation_errors"])

        # 与外部回执树大小/根不一致：再提交一条使树变为 2，旧监控证明仍为 tree=1
        other_receipt = tmp_path / "receipt2.json"
        rc_submit2 = anchor.main(
            [
                "submit",
                "--statement-file", str(statement_path),
                "--statement-type", "frame_pilot_verification_manifest_v2",
                "--url", mirror["url"],
                "--log-public-key", str(log_keys["public_path"]),
                "--out", str(other_receipt),
                "--expect-log-id", LOG_ID,
            ]
        )
        assert rc_submit2 == 0
        rc, report = run_verify(
            "--external-anchor-receipt", str(other_receipt),
            "--external-anchor-public-key", str(log_keys["public_path"]),
            "--external-anchor-expect-log-id", LOG_ID,
            *mon_args,
        )
        assert rc == 1 and report is not None and report["valid"] is False
        assert report["monitor_attestation_matches_anchor"] is False
        assert report["monitor_attestation_valid"] is False
        assert any(
            "does not match external anchor receipt tree_size" in e
            for e in report["monitor_attestation_errors"]
        )

        # 期望 log_id 不匹配 -> 1
        rc, report = run_verify(
            *base_ext,
            *mon_args,
            "--monitor-expect-log-id", "wrong-log-id",
        )
        assert rc == 1 and report is not None and report["valid"] is False
        assert any("log_id mismatch" in e for e in report["monitor_attestation_errors"])

        # 结构非法证明文件 -> 2
        malformed_att = tmp_path / "malformed_att.json"
        bad_doc = dict(att_doc)
        bad_doc.pop("report_sha256")
        malformed_att.write_text(json.dumps(bad_doc), encoding="utf-8")
        rc, report = run_verify(
            "--monitor-attestation", str(malformed_att),
            "--monitor-public-key", str(att_keys["public_path"]),
        )
        assert rc == 2 and report is None
        assert "invalid monitor attestation" in capsys.readouterr().err

        # 缺少 monitor public key / monitor-report 单独提供 -> argparse 2
        with pytest.raises(SystemExit) as exc:
            verifier.main(
                [
                    "--audit-log", str(log_path),
                    "--manifest-file", str(manifest_path),
                    "--monitor-attestation", str(att_path),
                ]
            )
        assert exc.value.code == 2
        with pytest.raises(SystemExit) as exc:
            verifier.main(
                [
                    "--audit-log", str(log_path),
                    "--manifest-file", str(manifest_path),
                    "--monitor-report", str(report_path),
                ]
            )
        assert exc.value.code == 2

        # 非 manifest 模式使用监控参数 -> argparse 2
        with pytest.raises(SystemExit) as exc:
            verifier.main(
                [
                    "--audit-log", str(log_path),
                    "--monitor-attestation", str(att_path),
                    "--monitor-public-key", str(att_keys["public_path"]),
                ]
            )
        assert exc.value.code == 2

        # 签名的失败监控证明 -> 验签通过但声明无效，联合验证返回 1
        failed_att = tmp_path / "failed_att.json"
        rc_fail_mon = monitor.main(
            _monitor_args(
                mirror["url"],
                log_keys["public_path"],
                att_key=att_keys["private_path"],
                att_out=failed_att,
                log_id="wrong-log-id",
            )
        )
        assert rc_fail_mon == 1
        rc, report = run_verify(
            "--monitor-attestation", str(failed_att),
            "--monitor-public-key", str(att_keys["public_path"]),
        )
        assert rc == 1 and report is not None and report["valid"] is False
        assert report["monitor_attestation_signature_valid"] is True
        assert report["monitor_attestation_claims_valid"] is False
        assert report["monitor_attestation_valid"] is False
    capsys.readouterr()


def test_verify_monitor_attestation_standalone_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_keys = _key_bundle(tmp_path, "log")
    att_keys = _key_bundle(tmp_path, "attest")
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, log_keys["private_key"], log_keys["key_id"], [HEX_A])
    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        report_path = tmp_path / "report.json"
        att_path = tmp_path / "report.attestation.json"
        assert (
            monitor.main(
                _monitor_args(
                    mirror["url"],
                    log_keys["public_path"],
                    out=report_path,
                    att_key=att_keys["private_path"],
                    att_out=att_path,
                )
            )
            == 0
        )
        root = mirror["store"].checkpoint()["root_hash"]
        out = tmp_path / "standalone_verify.json"
        rc = att_verifier.main(
            [
                "--attestation", str(att_path),
                "--public-key", str(att_keys["public_path"]),
                "--report", str(report_path),
                "--expect-log-id", LOG_ID,
                "--expect-checkpoint-key-id", log_keys["key_id"],
                "--expect-highest-tree-size", "1",
                "--expect-highest-root-hash", root,
                "--out", str(out),
            ]
        )
        assert rc == 0
        capsys.readouterr()
        result = json.loads(out.read_text(encoding="utf-8"))
        assert result["valid"] is True, result
        assert result["signature_valid"] is True
        assert result["report_sha_matches"] is True
        assert result["claims_valid"] is True
        assert result["highest_root_hash"] == root
        assert result["errors"] == []

        # 期望根或树大小不匹配 -> 1
        rc = att_verifier.main(
            [
                "--attestation", str(att_path),
                "--public-key", str(att_keys["public_path"]),
                "--expect-highest-tree-size", "2",
                "--expect-highest-root-hash", HEX_B,
            ]
        )
        assert rc == 1
        result = json.loads(capsys.readouterr().out)
        assert result["valid"] is False
        assert any("highest_tree_size mismatch" in e for e in result["errors"])
        assert any("highest_root_hash mismatch" in e for e in result["errors"])

        # 错误公钥 -> 1
        wrong_keys = _key_bundle(tmp_path, "wrong")
        rc = att_verifier.main(
            [
                "--attestation", str(att_path),
                "--public-key", str(wrong_keys["public_path"]),
            ]
        )
        assert rc == 1
        result = json.loads(capsys.readouterr().out)
        assert result["valid"] is False
        assert result["signature_valid"] is False

        # 篡改报告 -> 1
        tampered = json.loads(report_path.read_text(encoding="utf-8"))
        tampered["valid"] = False
        tampered_path = tmp_path / "tampered.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        rc = att_verifier.main(
            [
                "--attestation", str(att_path),
                "--public-key", str(att_keys["public_path"]),
                "--report", str(tampered_path),
            ]
        )
        assert rc == 1
        result = json.loads(capsys.readouterr().out)
        assert result["report_sha_matches"] is False

        # 结构非法证明 / 非法报告 / 非法公钥 -> 2
        bad_att = tmp_path / "bad_att.json"
        bad_doc = json.loads(att_path.read_text(encoding="utf-8"))
        bad_doc["unexpected"] = 1
        bad_att.write_text(json.dumps(bad_doc), encoding="utf-8")
        assert (
            att_verifier.main(
                ["--attestation", str(bad_att), "--public-key", str(att_keys["public_path"])]
            )
            == 2
        )
        assert "invalid monitor attestation input" in capsys.readouterr().err
        bad_report = tmp_path / "bad_report.json"
        bad_report.write_text("[1,2]", encoding="utf-8")
        assert (
            att_verifier.main(
                [
                    "--attestation", str(att_path),
                    "--public-key", str(att_keys["public_path"]),
                    "--report", str(bad_report),
                ]
            )
            == 2
        )
        assert "invalid monitor report" in capsys.readouterr().err
        bad_pub = tmp_path / "bad_pub.pem"
        bad_pub.write_text("not-a-pem", encoding="utf-8")
        assert (
            att_verifier.main(
                ["--attestation", str(att_path), "--public-key", str(bad_pub)]
            )
            == 2
        )
        assert "invalid monitor attestation input" in capsys.readouterr().err
        assert (
            att_verifier.main(
                [
                    "--attestation", str(att_path),
                    "--public-key", str(att_keys["public_path"]),
                    "--expect-highest-root-hash", "abc",
                ]
            )
            == 2
        )
        assert "invalid monitor attestation input" in capsys.readouterr().err