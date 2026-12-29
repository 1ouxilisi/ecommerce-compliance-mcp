"""v0.5.35/37 外部签名器调用审计日志哈希链、签名绑定与联合验证清单离线校验测试。"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "verify_signer_audit_log.py"
_spec = importlib.util.spec_from_file_location("verify_signer_audit_log", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
verifier = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verifier)

GENESIS = "0" * 64


def _record(
    *,
    prev_hash: str,
    role: str = "witness",
    operation: str = "describe",
    outcome: str = "ok",
    exit_code: int | None = 0,
    duration_ms: int = 3,
    key_id: str | None = None,
    command: str = "external_signer.py",
    recorded_at: str = "2026-12-25T01:02:03.123456Z",
    audit_version: int = 2,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "audit_version": audit_version,
        "recorded_at": recorded_at,
        "role": role,
        "operation": operation,
        "outcome": outcome,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "key_id": key_id,
        "command": command,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(
        record, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    record["record_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return record


def _write_log(path: Path, records: list[dict[str, Any]], *, trailing_newline: bool = True) -> str:
    lines = [
        json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        for record in records
    ]
    text = "\n".join(lines) + ("\n" if trailing_newline else "")
    path.write_text(text, encoding="utf-8")
    return records[-1]["record_hash"] if records else GENESIS


def _chain(count: int = 3) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    prev = GENESIS
    for index in range(count):
        role = ("witness", "manifest", "anchor")[index % 3]
        operation = "describe" if index % 2 == 0 else "sign"
        record = _record(
            prev_hash=prev,
            role=role,
            operation=operation,
            key_id=None if operation == "describe" else f"ed25519:{index:016x}",
            command=f"signer-{index}.py",
        )
        records.append(record)
        prev = record["record_hash"]
    return records


def test_verify_valid_chain_and_expected_head_records(tmp_path: Path) -> None:
    log = tmp_path / "signer_calls.jsonl"
    head = _write_log(log, _chain(3))
    report = verifier.verify_signer_audit_log(
        log, expect_head=head, expect_records=3
    )
    assert report["valid"] is True
    assert report["errors"] == []
    assert report["audit_version"] == 2
    assert report["chain_version"] == 1
    assert report["records"] == 3
    assert report["chain_head_hash"] == head
    assert report["genesis_hash"] == GENESIS
    assert report["expected_head"] == head
    assert report["expected_records"] == 3


def test_verify_detects_field_tampering(tmp_path: Path) -> None:
    log = tmp_path / "signer_calls.jsonl"
    _write_log(log, _chain(3))
    lines = log.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["duration_ms"] = 999
    lines[1] = json.dumps(tampered, separators=(",", ":"))
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = verifier.verify_signer_audit_log(log)
    assert report["valid"] is False
    assert report["errors"] == ["line 2: record_hash mismatch"]


def test_verify_detects_deleted_and_reordered_lines(tmp_path: Path) -> None:
    records = _chain(3)
    log = tmp_path / "deleted.jsonl"
    _write_log(log, [records[0], records[2]])
    report = verifier.verify_signer_audit_log(log)
    assert report["valid"] is False
    assert any("line 2: prev_hash mismatch" in error for error in report["errors"])

    log2 = tmp_path / "reordered.jsonl"
    _write_log(log2, [records[1], records[0], records[2]])
    report2 = verifier.verify_signer_audit_log(log2)
    assert report2["valid"] is False
    assert any("prev_hash mismatch" in error for error in report2["errors"])


def test_verify_detects_truncation_newline_blank_and_bad_json(tmp_path: Path) -> None:
    records = _chain(2)
    log = tmp_path / "truncated.jsonl"
    _write_log(log, records, trailing_newline=False)
    report = verifier.verify_signer_audit_log(log)
    assert report["valid"] is False
    assert "truncated final line: missing trailing newline" in report["errors"]

    blank = tmp_path / "blank.jsonl"
    _write_log(blank, records)
    blank.write_text(blank.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert "line 3: blank line" in verifier.verify_signer_audit_log(blank)["errors"]

    bad_json = tmp_path / "bad.jsonl"
    _write_log(bad_json, records)
    bad_json.write_text(
        bad_json.read_text(encoding="utf-8") + "{not json}\n", encoding="utf-8"
    )
    errors = verifier.verify_signer_audit_log(bad_json)["errors"]
    assert any("line 3: invalid JSON" in error for error in errors)


def test_verify_detects_legacy_v1_and_unsupported_version(tmp_path: Path) -> None:
    legacy = {
        "audit_version": 1,
        "recorded_at": "2026-12-25T01:02:03Z",
        "role": "witness",
        "operation": "describe",
        "outcome": "ok",
        "exit_code": 0,
        "duration_ms": 1,
        "key_id": None,
        "command": "signer.py",
    }
    log = tmp_path / "legacy.jsonl"
    log.write_text(json.dumps(legacy) + "\n", encoding="utf-8")
    report = verifier.verify_signer_audit_log(log)
    assert report["valid"] is False
    assert any("missing fields" in error and "prev_hash" in error for error in report["errors"])

    future = _record(prev_hash=GENESIS, audit_version=3)
    log2 = tmp_path / "future.jsonl"
    _write_log(log2, [future])
    report2 = verifier.verify_signer_audit_log(log2)
    assert report2["valid"] is False
    assert any("unsupported audit_version" in error for error in report2["errors"])


def test_verify_detects_semantic_and_type_errors(tmp_path: Path) -> None:
    cases = [
        (
            {"operation": "sign", "key_id": None},
            "sign record key_id malformed",
        ),
        (
            {"role": "unknown"},
            "unsupported role",
        ),
        (
            {"duration_ms": -1},
            "duration_ms must be a non-negative integer",
        ),
        (
            {"exit_code": True},
            "exit_code must be an integer or null",
        ),
        (
            {"outcome": "denied_budget", "exit_code": 0, "duration_ms": 0},
            "denied_budget record must have exit_code null",
        ),
        (
            {"recorded_at": "2026-12-25 01:02:03"},
            "recorded_at malformed",
        ),
        (
            {"prev_hash": "A" * 64},
            "prev_hash must be 64 lowercase hex characters",
        ),
    ]
    for index, (kwargs, expected) in enumerate(cases):
        record = _record(**{"prev_hash": GENESIS, **kwargs})
        log = tmp_path / f"case_{index}.jsonl"
        _write_log(log, [record])
        report = verifier.verify_signer_audit_log(log)
        assert report["valid"] is False, kwargs
        assert any(expected in error for error in report["errors"]), (kwargs, report)


def test_verify_expectations_and_empty_log_controls(tmp_path: Path) -> None:
    log = tmp_path / "signer_calls.jsonl"
    head = _write_log(log, _chain(2))
    wrong_head = verifier.verify_signer_audit_log(log, expect_head="f" * 64)
    assert wrong_head["valid"] is False
    assert any("chain head mismatch" in error for error in wrong_head["errors"])
    wrong_count = verifier.verify_signer_audit_log(log, expect_records=3)
    assert wrong_count["valid"] is False
    assert any("record count mismatch" in error for error in wrong_count["errors"])

    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    default = verifier.verify_signer_audit_log(empty)
    assert default["valid"] is False
    assert default["errors"] == ["audit log is empty"]
    assert default["records"] == 0
    assert default["chain_head_hash"] == GENESIS
    allowed = verifier.verify_signer_audit_log(empty, allow_empty=True, expect_records=0)
    assert allowed["valid"] is True
    assert allowed["records"] == 0
    assert allowed["chain_head_hash"] == GENESIS


def test_verify_missing_unreadable_and_invalid_utf8(tmp_path: Path) -> None:
    missing = verifier.verify_signer_audit_log(tmp_path / "nope.jsonl")
    assert missing["valid"] is False
    assert any("failed to read audit log" in error for error in missing["errors"])
    bad = tmp_path / "bad_utf8.jsonl"
    bad.write_bytes(b"\xff\xfe\n")
    report = verifier.verify_signer_audit_log(bad)
    assert report["valid"] is False
    assert any("invalid UTF-8" in error for error in report["errors"])


def test_verify_script_cli_exit_codes_and_out_file(tmp_path: Path) -> None:
    log = tmp_path / "signer_calls.jsonl"
    head = _write_log(log, _chain(2))
    out_file = tmp_path / "report.json"
    ok = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--audit-log",
            str(log),
            "--expect-head",
            head,
            "--expect-records",
            "2",
            "--out",
            str(out_file),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert ok.returncode == 0, ok.stderr
    printed = json.loads(ok.stdout)
    assert printed["valid"] is True
    assert json.loads(out_file.read_text(encoding="utf-8")) == printed

    bad = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--audit-log",
            str(log),
            "--expect-head",
            "0" * 64,
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert bad.returncode == 1
    assert json.loads(bad.stdout)["valid"] is False

    missing = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--audit-log", str(tmp_path / "missing.jsonl")],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert missing.returncode == 1
    assert json.loads(missing.stdout)["valid"] is False

    bad_args = subprocess.run(
        [sys.executable, str(SCRIPT_PATH), "--audit-log", str(log), "--expect-head", "xyz"],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert bad_args.returncode == 2
    assert "--expect-head must be 64 lowercase hex characters" in bad_args.stderr


def test_verify_script_canonicalization_matches_unicode_command(tmp_path: Path) -> None:
    records = _chain(1)
    records[0]["command"] = "签名器.py --mode 正常"
    unsigned = {k: v for k, v in records[0].items() if k != "record_hash"}
    records[0]["record_hash"] = hashlib.sha256(
        json.dumps(
            unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()
    log = tmp_path / "unicode.jsonl"
    head = _write_log(log, records)
    assert verifier.verify_signer_audit_log(log, expect_head=head)["valid"] is True


def _rechain_mutation(
    records: list[dict[str, Any]], index: int, **changes: Any
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    prev = GENESIS
    for position, source in enumerate(records):
        record = dict(source)
        record["prev_hash"] = prev
        record.pop("record_hash", None)
        if position == index:
            record.update(changes)
        canonical = json.dumps(
            record, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        record["record_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        result.append(record)
        prev = record["record_hash"]
    return result


def _binding_file(
    path: Path,
    records: int,
    head: str,
    *,
    prefix: str = "witness",
) -> Path:
    path.write_text(
        json.dumps(
            {
                f"{prefix}_version": 2 if prefix == "witness" else 1,
                "signer_call_audit_chain_version": 1,
                "signer_call_audit_prefix_records": records,
                "signer_call_audit_prefix_head_hash": head,
            }
        ),
        encoding="utf-8",
    )
    return path


def test_verify_binding_file_prefix_detects_whole_log_replacement(
    tmp_path: Path,
) -> None:
    records = _chain(5)
    log = tmp_path / "signer_calls.jsonl"
    _write_log(log, records)
    witness_file = _binding_file(
        tmp_path / "witness.json", 3, records[2]["record_hash"]
    )
    anchor_file = _binding_file(
        tmp_path / "anchor.json", 4, records[3]["record_hash"], prefix="anchor"
    )
    assert verifier.load_signing_binding(witness_file) == (
        3,
        records[2]["record_hash"],
    )
    assert verifier.load_signing_binding(anchor_file) == (
        4,
        records[3]["record_hash"],
    )

    witness_report = verifier.verify_signer_audit_log(
        log,
        bound_records=3,
        bound_head_hash=records[2]["record_hash"],
        binding_file=witness_file,
    )
    assert witness_report["valid"] is True
    assert witness_report["bound_prefix_valid"] is True
    assert witness_report["bound_records"] == 3
    assert witness_report["bound_head_hash"] == records[2]["record_hash"]
    assert witness_report["binding_file"] == str(witness_file)
    anchor_report = verifier.verify_signer_audit_log(
        log,
        bound_records=4,
        bound_head_hash=records[3]["record_hash"],
        binding_file=anchor_file,
    )
    assert anchor_report["valid"] is True
    assert anchor_report["bound_prefix_valid"] is True

    # 替换整份日志为另一条从头重算、本身完全自洽的哈希链：
    # 独立校验仍为有效，但签名绑定的前缀链头不匹配。
    replacement_records = _rechain_mutation(records, 0, command="other-signer.py")
    replacement_log = tmp_path / "replacement.jsonl"
    replacement_head = _write_log(replacement_log, replacement_records)
    assert verifier.verify_signer_audit_log(replacement_log)["valid"] is True
    replaced = verifier.verify_signer_audit_log(
        replacement_log,
        bound_records=3,
        bound_head_hash=records[2]["record_hash"],
        binding_file=witness_file,
    )
    assert replaced["valid"] is False
    assert replaced["bound_prefix_valid"] is False
    assert any(
        "bound prefix head mismatch at record 3" in error
        for error in replaced["errors"]
    )
    assert replacement_head != records[-1]["record_hash"]

    # 截断到 witness 绑定前缀（3 条）后：witness 绑定通过，但锚点绑定（4 条）发现缺失。
    prefix_log = tmp_path / "prefix_only.jsonl"
    _write_log(prefix_log, records[:3])
    assert verifier.verify_signer_audit_log(prefix_log)["valid"] is True
    witness_after_truncation = verifier.verify_signer_audit_log(
        prefix_log,
        bound_records=3,
        bound_head_hash=records[2]["record_hash"],
        binding_file=witness_file,
    )
    assert witness_after_truncation["valid"] is True
    assert witness_after_truncation["bound_prefix_valid"] is True
    anchor_after_truncation = verifier.verify_signer_audit_log(
        prefix_log,
        bound_records=4,
        bound_head_hash=records[3]["record_hash"],
        binding_file=anchor_file,
    )
    assert anchor_after_truncation["valid"] is False
    assert anchor_after_truncation["bound_prefix_valid"] is False
    assert any(
        "bound prefix incomplete: log has 3 records, witness bound 4" in error
        for error in anchor_after_truncation["errors"]
    )

    # 零记录绑定只允许 genesis 链头且可与空日志匹配。
    empty_log = tmp_path / "empty.jsonl"
    empty_log.write_text("", encoding="utf-8")
    zero = verifier.verify_signer_audit_log(
        empty_log,
        allow_empty=True,
        bound_records=0,
        bound_head_hash=GENESIS,
    )
    assert zero["valid"] is True
    assert zero["bound_prefix_valid"] is True
    incomplete_empty = verifier.verify_signer_audit_log(
        empty_log,
        allow_empty=True,
        bound_records=1,
        bound_head_hash=records[0]["record_hash"],
    )
    assert incomplete_empty["valid"] is False
    assert any(
        "bound prefix incomplete: log has 0 records" in error
        for error in incomplete_empty["errors"]
    )


def test_verify_binding_cli_and_binding_file_validation(tmp_path: Path) -> None:
    records = _chain(5)
    log = tmp_path / "signer_calls.jsonl"
    _write_log(log, records)
    witness_file = _binding_file(
        tmp_path / "witness.json", 3, records[2]["record_hash"]
    )
    out_file = tmp_path / "bound_report.json"
    ok = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--audit-log",
            str(log),
            "--binding-file",
            str(witness_file),
            "--expect-records",
            "5",
            "--out",
            str(out_file),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert ok.returncode == 0, ok.stderr
    printed = json.loads(ok.stdout)
    assert printed["valid"] is True
    assert printed["bound_prefix_valid"] is True
    assert printed["bound_records"] == 3
    assert json.loads(out_file.read_text(encoding="utf-8")) == printed

    replacement_log = tmp_path / "replacement.jsonl"
    _write_log(
        replacement_log,
        _rechain_mutation(records, 0, command="other-signer.py"),
    )
    replaced = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--audit-log",
            str(replacement_log),
            "--binding-file",
            str(witness_file),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert replaced.returncode == 1
    assert json.loads(replaced.stdout)["bound_prefix_valid"] is False

    explicit = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--audit-log",
            str(log),
            "--expect-prefix-records",
            "3",
            "--expect-prefix-head",
            records[2]["record_hash"],
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert explicit.returncode == 0, explicit.stderr
    assert json.loads(explicit.stdout)["bound_prefix_valid"] is True

    only_records = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--audit-log",
            str(log),
            "--expect-prefix-records",
            "3",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert only_records.returncode == 2
    conflict = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--audit-log",
            str(log),
            "--binding-file",
            str(witness_file),
            "--expect-prefix-records",
            "4",
            "--expect-prefix-head",
            records[3]["record_hash"],
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert conflict.returncode == 2
    invalid_binding = tmp_path / "invalid_binding.json"
    invalid_binding.write_text(
        json.dumps(
            {
                "signer_call_audit_chain_version": 1,
                "signer_call_audit_prefix_records": 3,
            }
        ),
        encoding="utf-8",
    )
    bad_file = subprocess.run(
        [
            sys.executable,
            str(SCRIPT_PATH),
            "--audit-log",
            str(log),
            "--binding-file",
            str(invalid_binding),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    assert bad_file.returncode == 2
    assert "invalid binding file:" in bad_file.stderr

    legacy = tmp_path / "legacy_witness.json"
    legacy.write_text(json.dumps({"witness_version": 2}), encoding="utf-8")
    with pytest.raises(ValueError, match="does not bind signer call audit prefix"):
        verifier.load_signing_binding(legacy)
    cases = [
        (
            {
                "signer_call_audit_chain_version": 2,
                "signer_call_audit_prefix_records": 1,
                "signer_call_audit_prefix_head_hash": records[0]["record_hash"],
            },
            "unsupported signer_call_audit_chain_version",
        ),
        (
            {
                "signer_call_audit_chain_version": 1,
                "signer_call_audit_prefix_records": -1,
                "signer_call_audit_prefix_head_hash": records[0]["record_hash"],
            },
            "must be a non-negative integer",
        ),
        (
            {
                "signer_call_audit_chain_version": 1,
                "signer_call_audit_prefix_records": 0,
                "signer_call_audit_prefix_head_hash": records[0]["record_hash"],
            },
            "must be genesis hash for zero records",
        ),
        (
            {
                "signer_call_audit_chain_version": 1,
                "signer_call_audit_prefix_records": 1,
                "signer_call_audit_prefix_head_hash": GENESIS,
            },
            "cannot be genesis hash for non-zero records",
        ),
        (
            {
                "signer_call_audit_chain_version": 1,
                "signer_call_audit_prefix_records": 1,
                "signer_call_audit_prefix_head_hash": "C" * 64,
            },
            "must be 64 lowercase hex characters",
        ),
    ]
    for index, (payload, expected) in enumerate(cases):
        path = tmp_path / f"bad_binding_{index}.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError, match=expected):
            verifier.load_signing_binding(path)

def _manifest_bindings(
    witness_file: Path,
    witness_records: int,
    witness_head: str,
    anchor_file: Path | None = None,
    anchor_records: int | None = None,
    anchor_head: str | None = None,
) -> list[dict[str, Any]]:
    bindings: list[dict[str, Any]] = [
        {
            "binding_version": 1,
            "source": "witness",
            "binding_file": str(witness_file),
            "records": witness_records,
            "head_hash": witness_head,
        }
    ]
    if anchor_file is not None:
        assert anchor_records is not None and anchor_head is not None
        bindings.append(
            {
                "binding_version": 1,
                "source": "witness_anchor",
                "binding_file": str(anchor_file),
                "records": anchor_records,
                "head_hash": anchor_head,
            }
        )
    return bindings


def _preflight_summary(
    records: list[dict[str, Any]],
    *,
    witness_records: int = 3,
    anchor_records: int = 4,
) -> dict[str, Any]:
    witness_head = records[witness_records - 1]["record_hash"]
    anchor_head = records[anchor_records - 1]["record_hash"]
    return {
        "checked": True,
        "bindings_checked": 2,
        "sources": [
            {
                "source": "witness",
                "path": "archive",
                "records": witness_records,
                "head_hash": witness_head,
            },
            {
                "source": "witness_anchor",
                "path": "/tmp/frame_anchor.json",
                "records": anchor_records,
                "head_hash": anchor_head,
            },
        ],
        "candidates": [
            {
                "kind": "witness",
                "role": "primary",
                "path": "/tmp/frame_archive",
                "status": "verified",
                "reason": None,
                "records": witness_records,
                "head_hash": witness_head,
                "binding_source": "archive",
            },
            {
                "kind": "witness_anchor",
                "role": "anchor",
                "path": "/tmp/frame_anchor.json",
                "status": "verified",
                "reason": None,
                "records": anchor_records,
                "head_hash": anchor_head,
                "binding_source": "/tmp/frame_anchor.json",
            },
        ],
        "consistency": {
            "witness_present": 1,
            "witness_verified": 1,
            "witness_legacy_unbound": 0,
            "witness_missing": 0,
            "anchor_present": 1,
            "anchor_verified": 1,
            "anchor_legacy_unbound": 0,
            "anchor_missing": 0,
            "witness_bindings_consistent": True,
            "anchor_bindings_consistent": True,
            "binding_presence_consistent": True,
            "anchor_witness_state_checked": 1,
            "anchor_witness_state_consistent": True,
        },
    }


def _preflight_record_doc(
    tmp_path: Path,
    records: list[dict[str, Any]],
    *,
    witness_records: int = 3,
    anchor_records: int = 4,
) -> tuple[Path, dict[str, Any]]:
    summary = _preflight_summary(
        records,
        witness_records=witness_records,
        anchor_records=anchor_records,
    )
    doc = {
        "record_version": 1,
        "record_type": verifier.PREFLIGHT_RECORD_TYPE,
        "summary": summary,
        "summary_sha256": hashlib.sha256(
            verifier._canonical_json(summary).encode("utf-8")
        ).hexdigest(),
    }
    path = tmp_path / "preflight_record.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path, doc


def test_verification_manifest_build_validate_and_structure(
    tmp_path: Path,
) -> None:
    records = _chain(5)
    witness_file = _binding_file(
        tmp_path / "witness.json", 3, records[2]["record_hash"]
    )
    anchor_file = _binding_file(
        tmp_path / "anchor.json", 4, records[3]["record_hash"], prefix="anchor"
    )
    manifest = verifier.build_verification_manifest(
        bindings=_manifest_bindings(
            witness_file,
            3,
            records[2]["record_hash"],
            anchor_file,
            4,
            records[3]["record_hash"],
        ),
        records=5,
        chain_head_hash=records[-1]["record_hash"],
    )
    assert set(manifest) == verifier.VERIFICATION_MANIFEST_FIELDS
    assert manifest["manifest_version"] == 1
    assert manifest["manifest_type"] == verifier.VERIFICATION_MANIFEST_TYPE
    assert manifest["chain_version"] == 1
    assert manifest["genesis_hash"] == GENESIS
    assert manifest["records"] == 5
    assert manifest["chain_head_hash"] == records[-1]["record_hash"]
    assert [binding["source"] for binding in manifest["bindings"]] == [
        "witness",
        "witness_anchor",
    ]
    assert len(manifest["manifest_sha256"]) == 64
    assert verifier.validate_verification_manifest(manifest) is manifest
    assert verifier._verification_manifest_digest(manifest) == manifest["manifest_sha256"]

    import copy

    def mutated(**changes: Any) -> dict[str, Any]:
        doc = copy.deepcopy(manifest)
        doc.update(changes)
        return doc

    cases: list[tuple[Any, str]] = [
        ("not-a-dict", "must contain a JSON object"),
        (mutated(extra_field=1), "unexpected fields"),
        ({k: v for k, v in manifest.items() if k != "bindings"}, "missing fields"),
        (mutated(manifest_version=3), "unsupported manifest_version"),
        (mutated(manifest_type="other"), "unsupported manifest_type"),
        (mutated(chain_version=2), "unsupported chain_version"),
        (mutated(genesis_hash="1" * 64), "genesis_hash"),
        (mutated(records=True), "records must be a non-negative integer"),
        (mutated(records=-1), "records must be a non-negative integer"),
        (mutated(records=0), "must be genesis hash for zero records"),
        (mutated(chain_head_hash=GENESIS), "cannot be genesis hash for non-zero records"),
        (mutated(bindings=[]), "bindings must be a non-empty list"),
        (mutated(bindings="nope"), "bindings must be a non-empty list"),
        (
            mutated(bindings=[manifest["bindings"][0], manifest["bindings"][0]]),
            "duplicate binding source",
        ),
        (
            mutated(
                bindings=[
                    manifest["bindings"][0],
                    manifest["bindings"][1],
                    manifest["bindings"][0],
                ]
            ),
            "at most 2 entries",
        ),
        (mutated(bindings=["bad"]), "must be a JSON object"),
        (
            mutated(bindings=[{"binding_version": 1, "source": "witness"}]),
            "missing fields",
        ),
        (
            mutated(
                bindings=[{**manifest["bindings"][0], "extra": 1}]
            ),
            "unexpected fields",
        ),
        (
            mutated(
                bindings=[{**manifest["bindings"][0], "binding_version": 2}]
            ),
            "unsupported binding_version",
        ),
        (
            mutated(
                bindings=[{**manifest["bindings"][0], "source": "manifest"}]
            ),
            "unsupported source",
        ),
        (
            mutated(bindings=[{**manifest["bindings"][0], "binding_file": ""}]),
            "binding_file malformed",
        ),
        (
            mutated(
                bindings=[{**manifest["bindings"][0], "binding_file": "a\nb"}]
            ),
            "binding_file malformed",
        ),
        (
            mutated(bindings=[{**manifest["bindings"][0], "records": -1}]),
            "records must be a non-negative integer",
        ),
        (
            mutated(
                bindings=[{**manifest["bindings"][0], "records": 6, "head_hash": records[-1]["record_hash"]}]
            ),
            "exceeds manifest records 5",
        ),
        (
            mutated(
                bindings=[{**manifest["bindings"][0], "head_hash": records[2]["record_hash"].upper()}]
            ),
            "must be 64 lowercase hex characters",
        ),
        (
            mutated(
                bindings=[
                    {
                        **manifest["bindings"][0],
                        "records": 0,
                        "head_hash": records[2]["record_hash"],
                    }
                ]
            ),
            "must be genesis hash for zero records",
        ),
        (
            mutated(
                bindings=[
                    {
                        **manifest["bindings"][0],
                        "records": 3,
                        "head_hash": GENESIS,
                    }
                ]
            ),
            "cannot be genesis hash for non-zero records",
        ),
        (mutated(manifest_sha256="0" * 64), "manifest_sha256 mismatch"),
        (mutated(records=6), "manifest_sha256 mismatch"),
    ]
    for index, (doc, expected) in enumerate(cases):
        with pytest.raises(ValueError, match=expected):
            verifier.validate_verification_manifest(doc)
        path = tmp_path / f"bad_manifest_{index}.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(ValueError, match=expected):
            verifier.load_verification_manifest(path)

    missing_path = tmp_path / "missing_manifest.json"
    with pytest.raises(ValueError, match="failed to read verification manifest"):
        verifier.load_verification_manifest(missing_path)
    bad_json = tmp_path / "bad_json_manifest.json"
    bad_json.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON in verification manifest"):
        verifier.load_verification_manifest(bad_json)


def test_verify_manifest_end_to_end_and_tail_truncation(
    tmp_path: Path,
) -> None:
    records = _chain(5)
    log = tmp_path / "signer_calls.jsonl"
    head = _write_log(log, records)
    witness_file = _binding_file(
        tmp_path / "witness.json", 3, records[2]["record_hash"]
    )
    anchor_file = _binding_file(
        tmp_path / "anchor.json", 4, records[3]["record_hash"], prefix="anchor"
    )
    manifest = verifier.build_verification_manifest(
        bindings=_manifest_bindings(
            witness_file,
            3,
            records[2]["record_hash"],
            anchor_file,
            4,
            records[3]["record_hash"],
        ),
        records=5,
        chain_head_hash=head,
    )
    report = verifier.verify_signer_audit_log_with_manifest(
        log, manifest, manifest_file=tmp_path / "manifest.json"
    )
    assert report["valid"] is True
    assert report["errors"] == []
    assert report["records"] == 5
    assert report["chain_head_hash"] == head
    assert report["verification_manifest_file"] == str(tmp_path / "manifest.json")
    assert report["verification_manifest_integrity_valid"] is True
    assert report["verification_manifest_sha256"] == manifest["manifest_sha256"]
    assert report["verification_manifest_written"] is None
    assert report["bound_prefix_valid"] is None
    assert report["verification_manifest_bindings"] == [
        {
            "source": "witness",
            "binding_file": str(witness_file),
            "records": 3,
            "head_hash": records[2]["record_hash"],
            "prefix_valid": True,
        },
        {
            "source": "witness_anchor",
            "binding_file": str(anchor_file),
            "records": 4,
            "head_hash": records[3]["record_hash"],
            "prefix_valid": True,
        },
    ]

    # 关键：只截断尾部（保留 4 条，两处绑定前缀都仍满足）也必须被最终条数/链头拒绝。
    tail_truncated = tmp_path / "tail_truncated.jsonl"
    _write_log(tail_truncated, records[:4])
    truncated_report = verifier.verify_signer_audit_log_with_manifest(
        tail_truncated, manifest
    )
    assert truncated_report["valid"] is False
    assert any("record count mismatch: expected 5, got 4" in e for e in truncated_report["errors"])
    assert any("chain head mismatch:" in e for e in truncated_report["errors"])
    assert not any("verification manifest binding" in e for e in truncated_report["errors"])
    assert all(
        binding["prefix_valid"] is True
        for binding in truncated_report["verification_manifest_bindings"]
    )

    # 截断到 2 条：最终尾部与前缀绑定同时失败，错误按来源标注。
    short_log = tmp_path / "short.jsonl"
    _write_log(short_log, records[:2])
    short_report = verifier.verify_signer_audit_log_with_manifest(short_log, manifest)
    assert short_report["valid"] is False
    assert any(
        e.startswith(
            "verification manifest binding witness: bound prefix incomplete: log has 2 records, witness bound 3"
        )
        for e in short_report["errors"]
    )
    assert any(
        e.startswith(
            "verification manifest binding witness_anchor: bound prefix incomplete: log has 2 records, witness bound 4"
        )
        for e in short_report["errors"]
    )
    assert [b["prefix_valid"] for b in short_report["verification_manifest_bindings"]] == [
        False,
        False,
    ]

    # 整链替换为另一条自洽日志：最终尾部与两处绑定都必须报错。
    replacement_log = tmp_path / "replacement.jsonl"
    _write_log(replacement_log, _rechain_mutation(records, 0, command="other-signer.py"))
    replaced = verifier.verify_signer_audit_log_with_manifest(replacement_log, manifest)
    assert replaced["valid"] is False
    assert any("verification manifest binding witness: bound prefix head mismatch at record 3" in e for e in replaced["errors"])
    assert any("verification manifest binding witness_anchor: bound prefix head mismatch at record 4" in e for e in replaced["errors"])
    assert any("chain head mismatch:" in e for e in replaced["errors"])
    assert [b["prefix_valid"] for b in replaced["verification_manifest_bindings"]] == [
        False,
        False,
    ]

    tampered = dict(manifest)
    tampered["records"] = 6
    with pytest.raises(ValueError, match="manifest_sha256 mismatch"):
        verifier.verify_signer_audit_log_with_manifest(log, tampered)


def _run_verifier(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def test_manifest_cli_generate_verify_and_fail_closed(tmp_path: Path) -> None:
    records = _chain(5)
    log = tmp_path / "signer_calls.jsonl"
    head = _write_log(log, records)
    witness_file = _binding_file(
        tmp_path / "witness.json", 3, records[2]["record_hash"]
    )
    anchor_file = _binding_file(
        tmp_path / "anchor.json", 4, records[3]["record_hash"], prefix="anchor"
    )
    manifest_path = tmp_path / "verification_manifest.json"
    gen_out = tmp_path / "generate_report.json"
    generated = _run_verifier(
        "--audit-log",
        str(log),
        "--binding-file",
        str(witness_file),
        "--anchor-binding-file",
        str(anchor_file),
        "--write-manifest",
        str(manifest_path),
        "--out",
        str(gen_out),
    )
    assert generated.returncode == 0, generated.stderr
    gen_report = json.loads(generated.stdout)
    assert gen_report["valid"] is True
    assert gen_report["bound_prefix_valid"] is True
    assert gen_report["verification_manifest_written"] == str(manifest_path)
    assert gen_report["verification_manifest_file"] is None
    assert gen_report["verification_manifest_integrity_valid"] is None
    assert json.loads(gen_out.read_text(encoding="utf-8")) == gen_report
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["records"] == 5
    assert manifest["chain_head_hash"] == head
    assert manifest["bindings"] == [
        {
            "binding_version": 1,
            "source": "witness",
            "binding_file": str(witness_file),
            "records": 3,
            "head_hash": records[2]["record_hash"],
        },
        {
            "binding_version": 1,
            "source": "witness_anchor",
            "binding_file": str(anchor_file),
            "records": 4,
            "head_hash": records[3]["record_hash"],
        },
    ]

    verify_out = tmp_path / "verify_report.json"
    verified = _run_verifier(
        "--audit-log",
        str(log),
        "--manifest-file",
        str(manifest_path),
        "--out",
        str(verify_out),
    )
    assert verified.returncode == 0, verified.stderr
    verify_report = json.loads(verified.stdout)
    assert verify_report["valid"] is True
    assert verify_report["verification_manifest_file"] == str(manifest_path)
    assert verify_report["verification_manifest_integrity_valid"] is True
    assert verify_report["verification_manifest_sha256"] == manifest["manifest_sha256"]
    assert verify_report["verification_manifest_written"] is None
    assert [b["prefix_valid"] for b in verify_report["verification_manifest_bindings"]] == [True, True]
    assert json.loads(verify_out.read_text(encoding="utf-8")) == verify_report

    # 单命令校验必须同时覆盖尾部：只保留 4 条时前缀绑定全绿，但尾部仍失败。
    tail_log = tmp_path / "tail_4.jsonl"
    _write_log(tail_log, records[:4])
    tail_result = _run_verifier(
        "--audit-log", str(tail_log), "--manifest-file", str(manifest_path)
    )
    assert tail_result.returncode == 1
    tail_report = json.loads(tail_result.stdout)
    assert tail_report["valid"] is False
    assert any("record count mismatch: expected 5, got 4" in e for e in tail_report["errors"])
    assert any("chain head mismatch:" in e for e in tail_report["errors"])
    assert [b["prefix_valid"] for b in tail_report["verification_manifest_bindings"]] == [True, True]

    replacement_log = tmp_path / "replacement.jsonl"
    _write_log(replacement_log, _rechain_mutation(records, 0, command="other-signer.py"))
    replacement_result = _run_verifier(
        "--audit-log", str(replacement_log), "--manifest-file", str(manifest_path)
    )
    assert replacement_result.returncode == 1
    replacement_report = json.loads(replacement_result.stdout)
    assert replacement_report["valid"] is False
    assert any("verification manifest binding witness:" in e for e in replacement_report["errors"])
    assert any("verification manifest binding witness_anchor:" in e for e in replacement_report["errors"])

    # 失败关闭：生成时日志或锚点任一不满足都不写出清单。
    missing_manifest = tmp_path / "should_not_exist.json"
    short_log = tmp_path / "short_2.jsonl"
    _write_log(short_log, records[:2])
    failed_gen = _run_verifier(
        "--audit-log",
        str(short_log),
        "--binding-file",
        str(witness_file),
        "--anchor-binding-file",
        str(anchor_file),
        "--write-manifest",
        str(missing_manifest),
    )
    assert failed_gen.returncode == 1
    assert not missing_manifest.exists()
    failed_report = json.loads(failed_gen.stdout)
    assert failed_report["valid"] is False
    assert failed_report["verification_manifest_written"] is None

    wrong_anchor = _binding_file(
        tmp_path / "wrong_anchor.json", 4, records[0]["record_hash"], prefix="anchor"
    )
    bad_anchor_gen = _run_verifier(
        "--audit-log",
        str(log),
        "--binding-file",
        str(witness_file),
        "--anchor-binding-file",
        str(wrong_anchor),
        "--write-manifest",
        str(missing_manifest),
    )
    assert bad_anchor_gen.returncode == 1
    assert not missing_manifest.exists()
    bad_anchor_report = json.loads(bad_anchor_gen.stdout)
    assert bad_anchor_report["valid"] is False
    assert bad_anchor_report["bound_prefix_valid"] is True
    assert bad_anchor_report["verification_manifest_written"] is None
    assert any(
        e.startswith("anchor binding: bound prefix head mismatch at record 4")
        for e in bad_anchor_report["errors"]
    )

    # 非法清单返回 2 且不校验日志（不输出报告）。
    bad_digest = json.loads(manifest_path.read_text(encoding="utf-8"))
    bad_digest["manifest_sha256"] = "0" * 64
    bad_digest_path = tmp_path / "bad_digest_manifest.json"
    bad_digest_path.write_text(json.dumps(bad_digest), encoding="utf-8")
    bad_digest_result = _run_verifier(
        "--audit-log", str(log), "--manifest-file", str(bad_digest_path)
    )
    assert bad_digest_result.returncode == 2
    assert "invalid verification manifest: manifest_sha256 mismatch" in bad_digest_result.stderr
    assert bad_digest_result.stdout == ""

    missing_field = json.loads(manifest_path.read_text(encoding="utf-8"))
    missing_field.pop("bindings")
    missing_field_path = tmp_path / "missing_field_manifest.json"
    missing_field_path.write_text(json.dumps(missing_field), encoding="utf-8")
    missing_field_result = _run_verifier(
        "--audit-log", str(log), "--manifest-file", str(missing_field_path)
    )
    assert missing_field_result.returncode == 2
    assert "invalid verification manifest: verification manifest missing fields" in missing_field_result.stderr

    missing_file_result = _run_verifier(
        "--audit-log",
        str(log),
        "--manifest-file",
        str(tmp_path / "no_such_manifest.json"),
    )
    assert missing_file_result.returncode == 2
    assert "invalid verification manifest: failed to read" in missing_file_result.stderr

    bad_json_path = tmp_path / "bad_json_manifest.json"
    bad_json_path.write_text("{broken", encoding="utf-8")
    bad_json_result = _run_verifier(
        "--audit-log", str(log), "--manifest-file", str(bad_json_path)
    )
    assert bad_json_result.returncode == 2
    assert "invalid verification manifest: invalid JSON" in bad_json_result.stderr

    # 参数互斥与非法锚点绑定文件。
    manifest_conflict = _run_verifier(
        "--audit-log",
        str(log),
        "--manifest-file",
        str(manifest_path),
        "--binding-file",
        str(witness_file),
    )
    assert manifest_conflict.returncode == 2
    anchor_without_write = _run_verifier(
        "--audit-log",
        str(log),
        "--binding-file",
        str(witness_file),
        "--anchor-binding-file",
        str(anchor_file),
    )
    assert anchor_without_write.returncode == 2
    write_without_binding = _run_verifier(
        "--audit-log",
        str(log),
        "--write-manifest",
        str(tmp_path / "x.json"),
    )
    assert write_without_binding.returncode == 2
    invalid_anchor = tmp_path / "invalid_anchor.json"
    invalid_anchor.write_text("{}", encoding="utf-8")
    bad_anchor_file = _run_verifier(
        "--audit-log",
        str(log),
        "--binding-file",
        str(witness_file),
        "--anchor-binding-file",
        str(invalid_anchor),
        "--write-manifest",
        str(tmp_path / "y.json"),
    )
    assert bad_anchor_file.returncode == 2
    assert "invalid anchor binding file:" in bad_anchor_file.stderr


def test_manifest_empty_log_and_zero_binding(tmp_path: Path) -> None:
    empty_log = tmp_path / "empty.jsonl"
    empty_log.write_text("", encoding="utf-8")
    zero_witness = _binding_file(tmp_path / "zero_witness.json", 0, GENESIS)
    manifest = verifier.build_verification_manifest(
        bindings=_manifest_bindings(zero_witness, 0, GENESIS),
        records=0,
        chain_head_hash=GENESIS,
    )
    report = verifier.verify_signer_audit_log_with_manifest(empty_log, manifest)
    assert report["valid"] is True
    assert report["records"] == 0
    assert report["chain_head_hash"] == GENESIS
    assert report["verification_manifest_bindings"][0]["prefix_valid"] is True

    manifest_path = tmp_path / "zero_manifest.json"
    generated = _run_verifier(
        "--audit-log",
        str(empty_log),
        "--binding-file",
        str(zero_witness),
        "--allow-empty",
        "--write-manifest",
        str(manifest_path),
    )
    assert generated.returncode == 0, generated.stderr
    assert json.loads(manifest_path.read_text(encoding="utf-8"))["records"] == 0

    # 清单自身 records=0 时校验端自动允许空日志，无需重复传 --allow-empty。
    verified = _run_verifier(
        "--audit-log", str(empty_log), "--manifest-file", str(manifest_path)
    )
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["valid"] is True

    # 反向边界：清单要求 1 条时，空日志仍必须失败关闭。
    records = _chain(1)
    single = verifier.build_verification_manifest(
        bindings=_manifest_bindings(zero_witness, 0, GENESIS),
        records=1,
        chain_head_hash=records[0]["record_hash"],
    )
    single_report = verifier.verify_signer_audit_log_with_manifest(empty_log, single)
    assert single_report["valid"] is False
    assert "audit log is empty" in single_report["errors"]
    assert single_report["verification_manifest_bindings"][0]["prefix_valid"] is True

def test_verification_manifest_v2_preflight_record_validation(
    tmp_path: Path,
) -> None:
    import copy

    records = _chain(5)
    witness_file = _binding_file(
        tmp_path / "witness.json", 3, records[2]["record_hash"]
    )
    anchor_file = _binding_file(
        tmp_path / "anchor.json", 4, records[3]["record_hash"], prefix="anchor"
    )
    record_path, record_doc = _preflight_record_doc(tmp_path, records)
    block = verifier.build_preflight_manifest_record(record_doc, record_path)
    manifest = verifier.build_verification_manifest(
        bindings=_manifest_bindings(
            witness_file,
            3,
            records[2]["record_hash"],
            anchor_file,
            4,
            records[3]["record_hash"],
        ),
        records=5,
        chain_head_hash=records[-1]["record_hash"],
        preflight_record=block,
    )
    assert manifest["manifest_version"] == 2
    assert set(manifest) == verifier.VERIFICATION_MANIFEST_FIELDS | {
        "preflight_record"
    }
    assert set(block) == verifier.VERIFICATION_MANIFEST_PREFLIGHT_FIELDS
    assert block["record_file"] == str(record_path)
    assert block["record_sha256"] == verifier._preflight_record_digest(record_doc)
    assert block["summary_sha256"] == record_doc["summary_sha256"]
    assert verifier.validate_verification_manifest(manifest) is manifest
    assert verifier.validate_preflight_record(record_doc) is record_doc
    assert verifier.load_preflight_record(record_path) == record_doc

    record_cases: list[tuple[Any, str]] = [
        ("not-a-dict", "must contain a JSON object"),
        ({**record_doc, "extra": 1}, "unexpected fields"),
        ({k: v for k, v in record_doc.items() if k != "summary"}, "missing fields"),
        ({**record_doc, "record_version": 2}, "unsupported preflight record_version"),
        ({**record_doc, "record_type": "other"}, "unsupported preflight record_type"),
        ({**record_doc, "summary_sha256": "0" * 64}, "summary_sha256 mismatch"),
        ({**record_doc, "summary_sha256": "A" * 64}, "must be 64 lowercase hex characters"),
    ]
    bad_summary = copy.deepcopy(record_doc)
    bad_summary["summary"]["checked"] = False
    bad_summary["summary_sha256"] = hashlib.sha256(
        verifier._canonical_json(bad_summary["summary"]).encode("utf-8")
    ).hexdigest()
    record_cases.append((bad_summary, "summary checked must be true"))

    bad_bindings = copy.deepcopy(record_doc)
    bad_bindings["summary"]["bindings_checked"] = 1
    bad_bindings["summary_sha256"] = hashlib.sha256(
        verifier._canonical_json(bad_bindings["summary"]).encode("utf-8")
    ).hexdigest()
    record_cases.append((bad_bindings, "bindings_checked does not match sources length"))

    bad_counts = copy.deepcopy(record_doc)
    bad_counts["summary"]["consistency"]["witness_verified"] = 2
    bad_counts["summary_sha256"] = hashlib.sha256(
        verifier._canonical_json(bad_counts["summary"]).encode("utf-8")
    ).hexdigest()
    record_cases.append((bad_counts, "witness_verified does not match candidates"))

    bad_candidate = copy.deepcopy(record_doc)
    bad_candidate["summary"]["candidates"][0]["status"] = "legacy_unbound"
    bad_candidate["summary"]["consistency"]["witness_verified"] = 0
    bad_candidate["summary"]["consistency"]["witness_legacy_unbound"] = 1
    bad_candidate["summary"]["sources"] = [
        source
        for source in bad_candidate["summary"]["sources"]
        if source["source"] != "witness"
    ]
    bad_candidate["summary"]["bindings_checked"] = 1
    bad_candidate["summary_sha256"] = hashlib.sha256(
        verifier._canonical_json(bad_candidate["summary"]).encode("utf-8")
    ).hexdigest()
    record_cases.append((bad_candidate, "non-verified fields must be null"))

    for index, (doc, expected) in enumerate(record_cases):
        with pytest.raises(ValueError, match=expected):
            verifier.validate_preflight_record(doc)
        path = tmp_path / f"bad_record_{index}.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(ValueError, match=expected):
            verifier.load_preflight_record(path)

    bad_record = tmp_path / "bad_record_json.json"
    bad_record.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON in preflight record"):
        verifier.load_preflight_record(bad_record)
    with pytest.raises(ValueError, match="failed to read preflight record"):
        verifier.load_preflight_record(tmp_path / "missing_record.json")

    def mutated_manifest(**changes: Any) -> dict[str, Any]:
        doc = copy.deepcopy(manifest)
        doc.update(changes)
        return doc

    v2_no_preflight = copy.deepcopy(manifest)
    v2_no_preflight.pop("preflight_record")
    v2_without_field = {k: v for k, v in v2_no_preflight.items() if k != "manifest_sha256"}
    v2_without_field["manifest_sha256"] = verifier._verification_manifest_digest(
        v2_without_field
    )
    v2_wrong_version = copy.deepcopy(v2_without_field)
    v2_wrong_version["manifest_version"] = 3
    v2_wrong_version["manifest_sha256"] = verifier._verification_manifest_digest(
        {k: v for k, v in v2_wrong_version.items() if k != "manifest_sha256"}
    )
    manifest_cases: list[tuple[Any, str]] = [
        (v2_without_field, "missing fields: preflight_record"),
        (mutated_manifest(extra_field=1), "unexpected fields"),
        (v2_wrong_version, "unsupported manifest_version"),
    ]
    bad_block_version = copy.deepcopy(manifest)
    bad_block_version["preflight_record"]["record_version"] = 2
    manifest_cases.append(
        (bad_block_version, "preflight_record unsupported record_version")
    )
    bad_block_file = copy.deepcopy(manifest)
    bad_block_file["preflight_record"]["record_file"] = "a\nb"
    manifest_cases.append((bad_block_file, "record_file malformed"))
    bad_block_sha = copy.deepcopy(manifest)
    bad_block_sha["preflight_record"]["summary_sha256"] = "0" * 64
    manifest_cases.append((bad_block_sha, "preflight_record summary_sha256 mismatch"))
    bad_block_records = copy.deepcopy(manifest)
    bad_block_records["preflight_record"]["summary"]["sources"][0]["records"] = 6
    bad_block_records["preflight_record"]["summary"]["candidates"][0]["records"] = 6
    bad_block_records["preflight_record"]["summary_sha256"] = hashlib.sha256(
        verifier._canonical_json(
            bad_block_records["preflight_record"]["summary"]
        ).encode("utf-8")
    ).hexdigest()
    bad_block_records["manifest_sha256"] = verifier._verification_manifest_digest(
        {k: v for k, v in bad_block_records.items() if k != "manifest_sha256"}
    )
    manifest_cases.append((bad_block_records, "exceeds manifest records 5"))
    bad_block_checked = copy.deepcopy(manifest)
    bad_block_checked["preflight_record"]["summary"]["checked"] = False
    manifest_cases.append((bad_block_checked, "checked must be true"))
    v1_with_block = verifier.build_verification_manifest(
        bindings=_manifest_bindings(
            witness_file, 3, records[2]["record_hash"]
        ),
        records=5,
        chain_head_hash=records[-1]["record_hash"],
    )
    v1_with_block["preflight_record"] = copy.deepcopy(block)
    manifest_cases.append((v1_with_block, "unexpected fields: preflight_record"))

    for index, (doc, expected) in enumerate(manifest_cases):
        with pytest.raises(ValueError, match=expected):
            verifier.validate_verification_manifest(doc)
        path = tmp_path / f"bad_v2_manifest_{index}.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(ValueError, match=expected):
            verifier.load_verification_manifest(path)


def test_verify_manifest_v2_preflight_sources_and_record_file(
    tmp_path: Path,
) -> None:
    import copy

    records = _chain(8)
    log = tmp_path / "signer_calls.jsonl"
    head = _write_log(log, records)
    witness_file = _binding_file(
        tmp_path / "witness.json", 3, records[2]["record_hash"]
    )
    anchor_file = _binding_file(
        tmp_path / "anchor.json", 5, records[4]["record_hash"], prefix="anchor"
    )
    record_path, record_doc = _preflight_record_doc(
        tmp_path, records, witness_records=3, anchor_records=5
    )
    block = verifier.build_preflight_manifest_record(record_doc, record_path)
    manifest = verifier.build_verification_manifest(
        bindings=_manifest_bindings(
            witness_file,
            3,
            records[2]["record_hash"],
            anchor_file,
            5,
            records[4]["record_hash"],
        ),
        records=8,
        chain_head_hash=head,
        preflight_record=block,
    )
    report = verifier.verify_signer_audit_log_with_manifest(
        log,
        manifest,
        manifest_file=tmp_path / "manifest.json",
        preflight_record_file=record_path,
    )
    assert report["valid"] is True
    assert report["errors"] == []
    assert report["verification_manifest_file"] == str(tmp_path / "manifest.json")
    assert report["verification_manifest_preflight_present"] is True
    assert report["verification_manifest_preflight_valid"] is True
    assert report["verification_manifest_preflight_file"] == str(record_path)
    assert report["verification_manifest_preflight_record_sha256"] == (
        verifier._preflight_record_digest(record_doc)
    )
    assert report["verification_manifest_preflight_summary_sha256"] == (
        record_doc["summary_sha256"]
    )
    assert report["verification_manifest_preflight_sources"] == [
        {
            "source": "witness",
            "path": "archive",
            "records": 3,
            "head_hash": records[2]["record_hash"],
            "prefix_valid": True,
        },
        {
            "source": "witness_anchor",
            "path": "/tmp/frame_anchor.json",
            "records": 5,
            "head_hash": records[4]["record_hash"],
            "prefix_valid": True,
        },
    ]
    assert report["verification_manifest_preflight_record_written"] is None

    report_no_file = verifier.verify_signer_audit_log_with_manifest(log, manifest)
    assert report_no_file["valid"] is True
    assert report_no_file["verification_manifest_preflight_file"] is None
    assert report_no_file["verification_manifest_preflight_valid"] is True

    # 预览记录文件独立传入但内容被改（摘要自洽也仍比对记录摘要与 summary）。
    tampered_record = copy.deepcopy(record_doc)
    tampered_record["summary"]["candidates"][0]["path"] = "/tmp/other_archive"
    tampered_record["summary_sha256"] = hashlib.sha256(
        verifier._canonical_json(tampered_record["summary"]).encode("utf-8")
    ).hexdigest()
    tampered_record_path = tmp_path / "tampered_preflight.json"
    tampered_record_path.write_text(json.dumps(tampered_record), encoding="utf-8")
    report_bad_file = verifier.verify_signer_audit_log_with_manifest(
        log, manifest, preflight_record_file=tampered_record_path
    )
    assert report_bad_file["valid"] is False
    assert report_bad_file["verification_manifest_preflight_valid"] is False
    assert any(
        "verification manifest preflight record: record_sha256 mismatch" in error
        for error in report_bad_file["errors"]
    )
    assert any(
        "verification manifest preflight record: summary mismatch" in error
        for error in report_bad_file["errors"]
    )

    # 整链替换为另一条自洽日志：最终尾部与两条预检来源前缀都失败。
    replacement_log = tmp_path / "replacement.jsonl"
    _write_log(replacement_log, _rechain_mutation(records, 0, command="other-signer.py"))
    replaced = verifier.verify_signer_audit_log_with_manifest(
        replacement_log, manifest, preflight_record_file=record_path
    )
    assert replaced["valid"] is False
    assert replaced["verification_manifest_preflight_valid"] is False
    assert [s["prefix_valid"] for s in replaced["verification_manifest_preflight_sources"]] == [
        False,
        False,
    ]
    assert any(
        "verification manifest preflight source witness [archive]: "
        "bound prefix head mismatch at record 3" in error
        for error in replaced["errors"]
    )
    assert any(
        "verification manifest preflight source witness_anchor [/tmp/frame_anchor.json]: "
        "bound prefix head mismatch at record 5" in error
        for error in replaced["errors"]
    )

    # 只截断尾部：预检来源前缀仍满足，但清单最终条数/链头失败关闭。
    tail_log = tmp_path / "tail_7.jsonl"
    _write_log(tail_log, records[:7])
    tail_report = verifier.verify_signer_audit_log_with_manifest(tail_log, manifest)
    assert tail_report["valid"] is False
    assert tail_report["verification_manifest_preflight_valid"] is True
    assert any("record count mismatch: expected 8, got 7" in e for e in tail_report["errors"])
    assert any("chain head mismatch:" in e for e in tail_report["errors"])

    # 篡改清单内预检来源链头并重算两层摘要：清单结构合法但校验必须失败关闭。
    tampered_manifest = copy.deepcopy(manifest)
    tampered_manifest["preflight_record"]["summary"]["sources"][0][
        "head_hash"
    ] = records[0]["record_hash"]
    tampered_manifest["preflight_record"]["summary_sha256"] = hashlib.sha256(
        verifier._canonical_json(
            tampered_manifest["preflight_record"]["summary"]
        ).encode("utf-8")
    ).hexdigest()
    tampered_manifest["manifest_sha256"] = verifier._verification_manifest_digest(
        {k: v for k, v in tampered_manifest.items() if k != "manifest_sha256"}
    )
    verifier.validate_verification_manifest(tampered_manifest)
    tampered_report = verifier.verify_signer_audit_log_with_manifest(
        log, tampered_manifest
    )
    assert tampered_report["valid"] is False
    assert tampered_report["verification_manifest_preflight_valid"] is False
    assert [s["prefix_valid"] for s in tampered_report["verification_manifest_preflight_sources"]] == [
        False,
        True,
    ]
    assert any(
        "verification manifest preflight source witness [archive]: "
        "bound prefix head mismatch at record 3" in error
        for error in tampered_report["errors"]
    )

    # v1 清单不接受独立预检记录文件。
    v1_manifest = verifier.build_verification_manifest(
        bindings=_manifest_bindings(
            witness_file, 3, records[2]["record_hash"]
        ),
        records=8,
        chain_head_hash=head,
    )
    v1_with_record = verifier.verify_signer_audit_log_with_manifest(
        log, v1_manifest, preflight_record_file=record_path
    )
    assert v1_with_record["valid"] is False
    assert v1_with_record["verification_manifest_preflight_present"] is False
    assert any(
        "preflight record file supplied but manifest has no preflight_record" in e
        for e in v1_with_record["errors"]
    )


def test_manifest_cli_v2_preflight_record_generate_verify_and_fail_closed(
    tmp_path: Path,
) -> None:
    records = _chain(5)
    log = tmp_path / "signer_calls.jsonl"
    head = _write_log(log, records)
    witness_file = _binding_file(
        tmp_path / "witness.json", 3, records[2]["record_hash"]
    )
    anchor_file = _binding_file(
        tmp_path / "anchor.json", 4, records[3]["record_hash"], prefix="anchor"
    )
    record_path, record_doc = _preflight_record_doc(tmp_path, records)
    manifest_path = tmp_path / "manifest_v2.json"
    gen_out = tmp_path / "gen_v2.json"
    generated = _run_verifier(
        "--audit-log",
        str(log),
        "--binding-file",
        str(witness_file),
        "--anchor-binding-file",
        str(anchor_file),
        "--preflight-record",
        str(record_path),
        "--write-manifest",
        str(manifest_path),
        "--out",
        str(gen_out),
    )
    assert generated.returncode == 0, generated.stderr
    gen_report = json.loads(generated.stdout)
    assert gen_report["valid"] is True
    assert gen_report["verification_manifest_written"] == str(manifest_path)
    assert gen_report["verification_manifest_preflight_present"] is True
    assert gen_report["verification_manifest_preflight_valid"] is True
    assert gen_report["verification_manifest_preflight_record_written"] == str(manifest_path)
    assert gen_report["verification_manifest_preflight_record_sha256"] == (
        verifier._preflight_record_digest(record_doc)
    )
    assert gen_report["verification_manifest_preflight_summary_sha256"] == (
        record_doc["summary_sha256"]
    )
    assert gen_report["verification_manifest_preflight_file"] is None
    assert [
        s["prefix_valid"] for s in gen_report["verification_manifest_preflight_sources"]
    ] == [True, True]
    assert json.loads(gen_out.read_text(encoding="utf-8")) == gen_report
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 2
    assert manifest["preflight_record"]["record_file"] == str(record_path)
    assert manifest["preflight_record"]["summary"] == record_doc["summary"]
    assert manifest["manifest_sha256"] == gen_report["verification_manifest_sha256"]

    verify_out = tmp_path / "verify_v2.json"
    verified = _run_verifier(
        "--audit-log",
        str(log),
        "--manifest-file",
        str(manifest_path),
        "--preflight-record",
        str(record_path),
        "--out",
        str(verify_out),
    )
    assert verified.returncode == 0, verified.stderr
    verify_report = json.loads(verified.stdout)
    assert verify_report["valid"] is True
    assert verify_report["verification_manifest_preflight_present"] is True
    assert verify_report["verification_manifest_preflight_valid"] is True
    assert verify_report["verification_manifest_preflight_file"] == str(record_path)
    assert verify_report["verification_manifest_preflight_record_sha256"] == (
        manifest["preflight_record"]["record_sha256"]
    )
    assert verify_report["verification_manifest_preflight_summary_sha256"] == (
        manifest["preflight_record"]["summary_sha256"]
    )
    assert [b["prefix_valid"] for b in verify_report["verification_manifest_bindings"]] == [
        True,
        True,
    ]
    assert json.loads(verify_out.read_text(encoding="utf-8")) == verify_report

    # 不传记录文件也可凭清单内摘要与 sources 单条命令校验。
    manifest_only = _run_verifier(
        "--audit-log", str(log), "--manifest-file", str(manifest_path)
    )
    assert manifest_only.returncode == 0, manifest_only.stderr
    manifest_only_report = json.loads(manifest_only.stdout)
    assert manifest_only_report["valid"] is True
    assert manifest_only_report["verification_manifest_preflight_valid"] is True
    assert manifest_only_report["verification_manifest_preflight_file"] is None

    # 记录文件摘要自洽但内容不同：单命令校验返回 1 且报告预检失败关闭。
    tampered_record = json.loads(json.dumps(record_doc))
    tampered_record["summary"]["candidates"][0]["path"] = "/tmp/other_archive"
    tampered_record["summary_sha256"] = hashlib.sha256(
        verifier._canonical_json(tampered_record["summary"]).encode("utf-8")
    ).hexdigest()
    tampered_path = tmp_path / "tampered_record.json"
    tampered_path.write_text(json.dumps(tampered_record), encoding="utf-8")
    bad_file_result = _run_verifier(
        "--audit-log",
        str(log),
        "--manifest-file",
        str(manifest_path),
        "--preflight-record",
        str(tampered_path),
    )
    assert bad_file_result.returncode == 1
    bad_file_report = json.loads(bad_file_result.stdout)
    assert bad_file_report["valid"] is False
    assert bad_file_report["verification_manifest_preflight_valid"] is False
    assert any(
        "verification manifest preflight record: record_sha256 mismatch" in e
        for e in bad_file_report["errors"]
    )

    invalid_record_path = tmp_path / "invalid_record.json"
    invalid_record_path.write_text("{broken", encoding="utf-8")
    invalid_record_result = _run_verifier(
        "--audit-log",
        str(log),
        "--manifest-file",
        str(manifest_path),
        "--preflight-record",
        str(invalid_record_path),
    )
    assert invalid_record_result.returncode == 2
    assert "invalid preflight record: invalid JSON in preflight record" in invalid_record_result.stderr
    assert invalid_record_result.stdout == ""

    # 生成阶段预检来源与日志前缀不符：失败关闭且不写清单。
    bad_source_doc = json.loads(json.dumps(record_doc))
    bad_source_doc["summary"]["sources"][0]["head_hash"] = records[4]["record_hash"]
    bad_source_doc["summary_sha256"] = hashlib.sha256(
        verifier._canonical_json(bad_source_doc["summary"]).encode("utf-8")
    ).hexdigest()
    bad_source_path = tmp_path / "bad_source_record.json"
    bad_source_path.write_text(json.dumps(bad_source_doc), encoding="utf-8")
    missing_manifest = tmp_path / "v2_should_not_exist.json"
    bad_source_gen = _run_verifier(
        "--audit-log",
        str(log),
        "--binding-file",
        str(witness_file),
        "--anchor-binding-file",
        str(anchor_file),
        "--preflight-record",
        str(bad_source_path),
        "--write-manifest",
        str(missing_manifest),
    )
    assert bad_source_gen.returncode == 1
    assert not missing_manifest.exists()
    bad_source_report = json.loads(bad_source_gen.stdout)
    assert bad_source_report["valid"] is False
    assert bad_source_report["verification_manifest_preflight_valid"] is False
    assert bad_source_report["verification_manifest_written"] is None
    assert any(
        "verification manifest preflight source witness [archive]: "
        "bound prefix head mismatch at record 3" in error
        for error in bad_source_report["errors"]
    )

    # 参数边界：预检记录不能脱离写清单单独使用，且与 --manifest-file 的 binds 互斥。
    preflight_without_write = _run_verifier(
        "--audit-log",
        str(log),
        "--binding-file",
        str(witness_file),
        "--preflight-record",
        str(record_path),
    )
    assert preflight_without_write.returncode == 2
    conflict = _run_verifier(
        "--audit-log",
        str(log),
        "--manifest-file",
        str(manifest_path),
        "--preflight-record",
        str(record_path),
        "--binding-file",
        str(witness_file),
    )
    assert conflict.returncode == 2
    invalid_preflight_gen = _run_verifier(
        "--audit-log",
        str(log),
        "--binding-file",
        str(witness_file),
        "--preflight-record",
        str(invalid_record_path),
        "--write-manifest",
        str(tmp_path / "invalid_gen_manifest.json"),
    )
    assert invalid_preflight_gen.returncode == 2
    assert "invalid preflight record:" in invalid_preflight_gen.stderr
