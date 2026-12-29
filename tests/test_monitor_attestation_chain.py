"""v0.5.44 监控证明序列链、调度器自动串联与目录级链校验测试。"""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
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
import verify_monitor_attestation_chain as chain_verifier  # noqa: E402
import verify_signer_audit_log as verifier  # noqa: E402

HEX_A = "a" * 64
HEX_B = "b" * 64
LOG_ID = "frame-pilot-monitor-chain-test-log"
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
    report_out: Path | None = None,
    att_key: Path | None = None,
    att_out: Path | None = None,
    sequence: int | None = None,
    previous: Path | None = None,
) -> list[str]:
    args = [
        "--log-id", LOG_ID,
        "--log-public-key", str(log_public),
        "--mirror", f"main={mirror_url}",
        "--timeout", "5",
    ]
    if state_file is not None:
        args += ["--state-file", str(state_file)]
    if report_out is not None:
        args += ["--out", str(report_out)]
    if att_key is not None:
        args += ["--attestation-key", str(att_key)]
    if att_out is not None:
        args += ["--attestation-out", str(att_out)]
    if sequence is not None:
        args += ["--attestation-sequence", str(sequence)]
    if previous is not None:
        args += ["--previous-attestation", str(previous)]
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


def test_monitor_attestation_v2_chain_verify_cli_and_chain_tool(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_keys = _key_bundle(tmp_path, "log")
    att_keys = _key_bundle(tmp_path, "attest")
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, log_keys["private_key"], log_keys["key_id"], [HEX_A, HEX_B])
    runs = tmp_path / "runs"
    runs.mkdir()
    state = tmp_path / "monitor_state.json"
    r1 = runs / "monitor_000001.json"
    a1 = runs / "monitor_000001.attestation.json"
    r2 = runs / "monitor_000002.json"
    a2 = runs / "monitor_000002.attestation.json"

    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        # sequence=1 默认签发，第二份显式引用第一份，第三份继续串联
        rc1 = monitor.main(
            _monitor_args(
                mirror["url"], log_keys["public_path"], state_file=state,
                report_out=r1, att_key=att_keys["private_path"], att_out=a1,
            )
        )
        assert rc1 == 0
        rc2 = monitor.main(
            _monitor_args(
                mirror["url"], log_keys["public_path"], state_file=state,
                report_out=r2, att_key=att_keys["private_path"], att_out=a2,
                sequence=2, previous=a1,
            )
        )
        assert rc2 == 0
        doc1 = monitor.load_monitor_attestation(a1)
        doc2 = monitor.load_monitor_attestation(a2)
        rep1 = json.loads(r1.read_text(encoding="utf-8"))
        rep2 = json.loads(r2.read_text(encoding="utf-8"))
        assert doc1["attestation_version"] == 2
        assert doc1["attestation_sequence"] == 1
        assert doc1["previous_attestation_sha256"] is None
        assert doc2["attestation_version"] == 2
        assert doc2["attestation_sequence"] == 2
        assert (
            doc2["previous_attestation_sha256"]
            == monitor.monitor_attestation_sha256(doc1)
        )
        assert monitor.monitor_attestation_sha256(doc1) != monitor.monitor_attestation_sha256(doc2)

        pub_key, pub_id = anchor.load_log_public_key(att_keys["public_path"])
        check1 = monitor.verify_monitor_attestation(
            doc1, pub_key, pub_id, report_doc=rep1, expected_sequence=1
        )
        assert check1["valid"] is True
        assert check1["chain_valid"] is True
        assert check1["previous_attestation_sha_matches"] is None
        assert check1["previous_signature_valid"] is None
        check2 = monitor.verify_monitor_attestation(
            doc2, pub_key, pub_id, report_doc=rep2,
            expected_sequence=2, previous_attestation_doc=doc1,
        )
        assert check2["valid"] is True, check2
        assert check2["chain_valid"] is True
        assert check2["previous_attestation_sha_matches"] is True
        assert check2["previous_sequence_ok"] is True
        assert check2["previous_signature_valid"] is True

        # 期望序号不符 / 上一份证明被篡改 / 上一份签名伪造都必须失败关闭
        bad_expected = monitor.verify_monitor_attestation(
            doc2, pub_key, pub_id, report_doc=rep2, expected_sequence=1
        )
        assert bad_expected["valid"] is False
        assert any("sequence mismatch" in e for e in bad_expected["errors"])

        tampered_prev = dict(doc1)
        tampered_prev["highest_tree_size"] = 99
        bad_prev = monitor.verify_monitor_attestation(
            doc2, pub_key, pub_id, report_doc=rep2,
            expected_sequence=2, previous_attestation_doc=tampered_prev,
        )
        assert bad_prev["valid"] is False
        assert bad_prev["chain_valid"] is False
        assert bad_prev["previous_signature_valid"] is False
        assert any("previous_attestation_sha256 mismatch" in e for e in bad_prev["errors"])
        assert any("previous monitor attestation signature invalid" in e for e in bad_prev["errors"])

        # 即使当前证明签名合法且摘要匹配，上一份证明签名无效也必须拒绝
        forged_next = monitor.build_monitor_attestation(
            rep2,
            att_keys["private_key"],
            att_keys["key_id"],
            highest_tree_size=doc2["highest_tree_size"],
            highest_root_hash=doc2["highest_root_hash"],
            attestation_sequence=2,
            previous_attestation_sha256=monitor.monitor_attestation_sha256(tampered_prev),
        )
        forged_check = monitor.verify_monitor_attestation(
            forged_next, pub_key, pub_id, report_doc=rep2,
            expected_sequence=2, previous_attestation_doc=tampered_prev,
        )
        assert forged_check["valid"] is False
        assert forged_check["signature_valid"] is True
        assert forged_check["previous_attestation_sha_matches"] is True
        assert forged_check["previous_signature_valid"] is False
        assert forged_check["chain_valid"] is False
        assert any("previous monitor attestation signature invalid" in e for e in forged_check["errors"])

        # 签发期配置错误：seq>1 缺上一份 / seq=1 却给上一份 / 上一份序号不匹配 -> 2
        assert monitor.main(
            _monitor_args(
                mirror["url"], log_keys["public_path"],
                att_key=att_keys["private_path"], att_out=tmp_path / "bad_seq.att.json",
                sequence=2,
            )
        ) == 2
        assert monitor.main(
            _monitor_args(
                mirror["url"], log_keys["public_path"],
                att_key=att_keys["private_path"], att_out=tmp_path / "bad_seq1.att.json",
                sequence=1, previous=a1,
            )
        ) == 2
        assert monitor.main(
            _monitor_args(
                mirror["url"], log_keys["public_path"],
                att_key=att_keys["private_path"], att_out=tmp_path / "bad_seq3.att.json",
                sequence=3, previous=a1,
            )
        ) == 2
        assert not (tmp_path / "bad_seq3.att.json").exists()
        capsys.readouterr()

        # 独立验证 CLI：成功 / 链失败 / 配置缺失
        out = tmp_path / "att_verify.json"
        rc = att_verifier.main(
            [
                "--attestation", str(a2), "--public-key", str(att_keys["public_path"]),
                "--report", str(r2), "--expect-sequence", "2",
                "--previous-attestation", str(a1), "--out", str(out),
            ]
        )
        assert rc == 0
        vdoc = json.loads(out.read_text(encoding="utf-8"))
        assert vdoc["valid"] is True
        assert vdoc["attestation_sequence"] == 2
        assert vdoc["previous_attestation_sha_matches"] is True
        assert vdoc["previous_signature_valid"] is True
        assert vdoc["chain_valid"] is True

        rc = att_verifier.main(
            [
                "--attestation", str(a2), "--public-key", str(att_keys["public_path"]),
                "--report", str(r2), "--expect-sequence", "1",
                "--previous-attestation", str(a1),
            ]
        )
        assert rc == 1
        tampered_path = tmp_path / "tampered_prev.att.json"
        tampered_path.write_text(json.dumps(tampered_prev), encoding="utf-8")
        rc = att_verifier.main(
            [
                "--attestation", str(a2), "--public-key", str(att_keys["public_path"]),
                "--report", str(r2), "--expect-sequence", "2",
                "--previous-attestation", str(tampered_path),
            ]
        )
        assert rc == 1
        rc = att_verifier.main(
            [
                "--attestation", str(a2), "--public-key", str(att_keys["public_path"]),
                "--report", str(r2), "--expect-sequence", "2",
                "--previous-attestation", str(tmp_path / "missing.att.json"),
            ]
        )
        assert rc == 2
        capsys.readouterr()

        # 目录级链验证 CLI：整链有效
        chain_out = tmp_path / "chain_verify.json"
        rc = chain_verifier.main(
            [
                "--directory", str(runs), "--public-key", str(att_keys["public_path"]),
                "--out", str(chain_out),
            ]
        )
        assert rc == 0
        cdoc = json.loads(chain_out.read_text(encoding="utf-8"))
        assert cdoc["valid"] is True
        assert cdoc["attestation_count"] == 2
        assert cdoc["first_sequence"] == 1
        assert cdoc["last_sequence"] == 2
        assert cdoc["chain_linked"] is True
        assert cdoc["all_signatures_valid"] is True
        assert cdoc["all_reports_valid"] is True
        assert cdoc["last_attestation_sha256"] == monitor.monitor_attestation_sha256(doc2)
        assert all(item["valid"] for item in cdoc["files"])

        # 链验证：缺失首份 -> 1；文件名序号与证明序号不符 -> 1；单份报告被篡改 -> 1
        gap_dir = tmp_path / "gap_runs"
        gap_dir.mkdir()
        shutil.copy2(a2, gap_dir / a2.name)
        shutil.copy2(r2, gap_dir / r2.name)
        rc = chain_verifier.main(
            ["--directory", str(gap_dir), "--public-key", str(att_keys["public_path"])]
        )
        assert rc == 1

        bad_name_dir = tmp_path / "bad_name_runs"
        bad_name_dir.mkdir()
        shutil.copy2(a1, bad_name_dir / a1.name)
        shutil.copy2(r1, bad_name_dir / r1.name)
        shutil.copy2(a2, bad_name_dir / "monitor_000003.attestation.json")
        shutil.copy2(r2, bad_name_dir / "monitor_000003.json")
        rc = chain_verifier.main(
            ["--directory", str(bad_name_dir), "--public-key", str(att_keys["public_path"])]
        )
        assert rc == 1

        bad_report_dir = tmp_path / "bad_report_runs"
        shutil.copytree(runs, bad_report_dir)
        bad_rep2 = json.loads((bad_report_dir / r2.name).read_text(encoding="utf-8"))
        bad_rep2["observed_tree_lag"] = 99
        (bad_report_dir / r2.name).write_text(
            json.dumps(bad_rep2, ensure_ascii=False), encoding="utf-8"
        )
        rc = chain_verifier.main(
            ["--directory", str(bad_report_dir), "--public-key", str(att_keys["public_path"])]
        )
        assert rc == 1
        # 错误公钥 / 缺失目录 / 空目录 -> 2
        wrong = _key_bundle(tmp_path, "wrong_chain_att")
        assert chain_verifier.main(
            ["--directory", str(runs), "--public-key", str(wrong["public_path"])]
        ) == 1
        empty_dir = tmp_path / "empty_runs"
        empty_dir.mkdir()
        assert chain_verifier.main(
            ["--directory", str(empty_dir), "--public-key", str(att_keys["public_path"])]
        ) == 2
        assert chain_verifier.main(
            ["--directory", str(tmp_path / "no_such_dir"), "--public-key", str(att_keys["public_path"])]
        ) == 2
    capsys.readouterr()


def test_scheduler_auto_chain_resume_and_preflight_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_keys = _key_bundle(tmp_path, "log")
    att_keys = _key_bundle(tmp_path, "attest")
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, log_keys["private_key"], log_keys["key_id"], [HEX_A, HEX_B])
    report_dir = tmp_path / "runs"
    state_file = tmp_path / "monitor_state.json"

    def run_scheduler() -> int:
        return scheduler.main(
            [
                "--report-dir", str(report_dir),
                "--interval", "0",
                "--max-runs", "1",
                "--log-id", LOG_ID,
                "--log-public-key", str(log_keys["public_path"]),
                "--mirror", f"main={mirror['url']}",
                "--state-file", str(state_file),
                "--attestation-key", str(att_keys["private_path"]),
                "--timeout", "5",
            ]
        )

    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        # 第一轮
        assert run_scheduler() == 0
        sched_state = json.loads(
            (report_dir / "scheduler_state.json").read_text(encoding="utf-8")
        )
        assert sched_state["run_count"] == 1
        assert sched_state["last_attestation_sequence"] == 1
        doc1 = monitor.load_monitor_attestation(
            report_dir / "monitor_000001.attestation.json"
        )
        assert doc1["attestation_sequence"] == 1
        assert sched_state["last_attestation_chain_sha256"] == monitor.monitor_attestation_sha256(
            doc1
        )

        # 恢复运行第二轮：调度器自动注入 --attestation-sequence 2 与上一份证明
        assert run_scheduler() == 0
        sched_state = json.loads(
            (report_dir / "scheduler_state.json").read_text(encoding="utf-8")
        )
        assert sched_state["run_count"] == 2
        assert sched_state["last_attestation_sequence"] == 2
        doc2 = monitor.load_monitor_attestation(
            report_dir / "monitor_000002.attestation.json"
        )
        assert doc2["attestation_sequence"] == 2
        assert doc2["previous_attestation_sha256"] == monitor.monitor_attestation_sha256(doc1)
        assert sched_state["last_attestation_file_sha256"] == hashlib.sha256(
            (report_dir / "monitor_000002.attestation.json").read_bytes()
        ).hexdigest()
        assert sched_state["last_attestation_chain_sha256"] == monitor.monitor_attestation_sha256(
            doc2
        )
        # 目录级链验证直接通过
        rc = chain_verifier.main(
            [
                "--directory", str(report_dir),
                "--public-key", str(att_keys["public_path"]),
                "--out", str(tmp_path / "sched_chain.json"),
            ]
        )
        assert rc == 0
        assert json.loads(
            (tmp_path / "sched_chain.json").read_text(encoding="utf-8")
        )["valid"] is True

        # 状态中的链摘要被篡改 -> 启动预检返回 2，不新增第三轮
        state_path = report_dir / "scheduler_state.json"
        original_state = json.loads(state_path.read_text(encoding="utf-8"))
        tampered_state = dict(original_state)
        tampered_state["last_attestation_chain_sha256"] = "0" * 64
        state_path.write_text(json.dumps(tampered_state, ensure_ascii=False), encoding="utf-8")
        assert run_scheduler() == 2
        assert not (report_dir / "monitor_000003.json").exists()
        # 恢复状态，篡改上一份证明文件 -> 文件摘要预检返回 2
        state_path.write_text(json.dumps(original_state, ensure_ascii=False), encoding="utf-8")
        att2_path = report_dir / "monitor_000002.attestation.json"
        original_att2 = att2_path.read_bytes()
        att2_path.write_bytes(original_att2 + b" ")
        assert run_scheduler() == 2
        assert not (report_dir / "monitor_000003.json").exists()
        att2_path.write_bytes(original_att2)

        # 报告与证明目录缺失早期证明（只剩第 2 份报告与第 2 份证明）-> 2
        gap_runs = tmp_path / "gap_runs"
        gap_runs.mkdir()
        shutil.copy2(report_dir / "monitor_000001.json", gap_runs / "monitor_000001.json")
        shutil.copy2(report_dir / "monitor_000002.json", gap_runs / "monitor_000002.json")
        shutil.copy2(
            report_dir / "monitor_000002.attestation.json",
            gap_runs / "monitor_000002.attestation.json",
        )
        rc = scheduler.main(
            [
                "--report-dir", str(gap_runs),
                "--interval", "0",
                "--max-runs", "1",
                "--log-id", LOG_ID,
                "--log-public-key", str(log_keys["public_path"]),
                "--mirror", f"main={mirror['url']}",
                "--attestation-key", str(att_keys["private_path"]),
                "--timeout", "5",
            ]
        )
        assert rc == 2

        # 报告存在但上一份证明文件缺失 -> 2
        missing_att_runs = tmp_path / "missing_att_runs"
        missing_att_runs.mkdir()
        shutil.copy2(report_dir / "monitor_000001.json", missing_att_runs / "monitor_000001.json")
        rc = scheduler.main(
            [
                "--report-dir", str(missing_att_runs),
                "--interval", "0",
                "--max-runs", "1",
                "--log-id", LOG_ID,
                "--log-public-key", str(log_keys["public_path"]),
                "--mirror", f"main={mirror['url']}",
                "--attestation-key", str(att_keys["private_path"]),
                "--timeout", "5",
            ]
        )
        assert rc == 2
    capsys.readouterr()


def test_joint_verifier_monitor_chain_binding_and_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_path, _manifest = _manifest_file(tmp_path)
    log_keys = _key_bundle(tmp_path, "log")
    att_keys = _key_bundle(tmp_path, "attest")
    journal = tmp_path / "tlog.jsonl"
    runs = tmp_path / "runs"
    runs.mkdir()
    r1 = runs / "monitor_000001.json"
    a1 = runs / "monitor_000001.attestation.json"
    r2 = runs / "monitor_000002.json"
    a2 = runs / "monitor_000002.attestation.json"
    log_path = tmp_path / "signer_calls.jsonl"

    def run_verify(*extra: str) -> tuple[int, dict[str, Any] | None]:
        out = tmp_path / "joint_verify_out.json"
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

    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        assert monitor.main(
            _monitor_args(
                mirror["url"], log_keys["public_path"], report_out=r1,
                att_key=att_keys["private_path"], att_out=a1,
            )
        ) == 0
        assert monitor.main(
            _monitor_args(
                mirror["url"], log_keys["public_path"], report_out=r2,
                att_key=att_keys["private_path"], att_out=a2,
                sequence=2, previous=a1,
            )
        ) == 0
        doc1 = monitor.load_monitor_attestation(a1)
        mon_args = [
            "--monitor-attestation", str(a2),
            "--monitor-public-key", str(att_keys["public_path"]),
            "--monitor-report", str(r2),
        ]
        # 联合验证带链上下文：有效
        rc, report = run_verify(
            *mon_args, "--monitor-expect-sequence", "2",
            "--monitor-previous-attestation", str(a1),
        )
        assert rc == 0 and report is not None and report["valid"] is True
        assert report["monitor_attestation_valid"] is True
        assert report["monitor_attestation_sequence"] == 2
        assert report["monitor_attestation_previous_sha256"] == monitor.monitor_attestation_sha256(doc1)
        assert report["monitor_attestation_previous_sha_matches"] is True
        assert report["monitor_attestation_previous_signature_valid"] is True
        assert report["monitor_attestation_chain_valid"] is True

        # 不带链上下文仍可作为单份证明校验，但链字段如实为 null / None
        rc, report_single = run_verify(*mon_args)
        assert rc == 0 and report_single is not None
        assert report_single["monitor_attestation_sequence"] == 2
        assert report_single["monitor_attestation_chain_valid"] is None

        # 期望序号不符 -> 1
        rc, report_bad_seq = run_verify(
            *mon_args, "--monitor-expect-sequence", "1",
            "--monitor-previous-attestation", str(a1),
        )
        assert rc == 1 and report_bad_seq is not None and report_bad_seq["valid"] is False
        assert report_bad_seq["monitor_attestation_chain_valid"] is True
        assert any("sequence mismatch" in e for e in report_bad_seq["monitor_attestation_errors"])

        # 上一份证明被篡改（摘要与签名均不匹配）-> 1
        tampered_prev = dict(doc1)
        tampered_prev["highest_tree_size"] = 99
        tampered_path = tmp_path / "joint_tampered_prev.att.json"
        tampered_path.write_text(json.dumps(tampered_prev), encoding="utf-8")
        rc, report_bad_prev = run_verify(
            *mon_args, "--monitor-expect-sequence", "2",
            "--monitor-previous-attestation", str(tampered_path),
        )
        assert rc == 1 and report_bad_prev is not None and report_bad_prev["valid"] is False
        assert report_bad_prev["monitor_attestation_previous_sha_matches"] is False
        assert report_bad_prev["monitor_attestation_previous_signature_valid"] is False
        assert report_bad_prev["monitor_attestation_chain_valid"] is False
        assert any(
            "previous_attestation_sha256 mismatch" in e
            for e in report_bad_prev["monitor_attestation_errors"]
        )

        # 结构非法的上一份证明 -> 2（配置/输入错误，不写报告）
        bad_prev_path = tmp_path / "joint_bad_prev.att.json"
        bad_prev_path.write_text("{}", encoding="utf-8")
        rc, report_none = run_verify(
            *mon_args, "--monitor-expect-sequence", "2",
            "--monitor-previous-attestation", str(bad_prev_path),
        )
        assert rc == 2 and report_none is None

        # 链参数缺少 --monitor-attestation -> argparse error 2
        with pytest.raises(SystemExit) as exc_info:
            run_verify("--monitor-expect-sequence", "2")
        assert exc_info.value.code == 2
        rc, report_none = run_verify()
        assert rc == 0 and report_none is not None
        capsys.readouterr()