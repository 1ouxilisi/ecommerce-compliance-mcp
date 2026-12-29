"""v0.5.27 外部签名器与密钥托管策略测试（含 v0.5.32 调用审计与预算上限）。"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import sys
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.audit import AuditLog, utc_now

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "fetch_audit_checkpoint.py"
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v527", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)

SECRET = "external-signer-test-secret"

SIGNER_SOURCE = r'''
from __future__ import annotations
import base64
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key_path = Path(sys.argv[1])
mode = sys.argv[2] if len(sys.argv) > 2 else "ok"
log_path = Path(sys.argv[3]) if len(sys.argv) > 3 else None
request = json.loads(sys.stdin.read())
operation = request.get("operation")

if log_path is not None:
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(f"{operation}\n")

if mode == "bad_json":
    print("not-json")
    raise SystemExit(0)
if mode == "bad_protocol":
    print(json.dumps({"protocol_version": 99}))
    raise SystemExit(0)
if mode == "exit_error":
    print("signer boom", file=sys.stderr)
    raise SystemExit(3)

private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
raw_public = private_key.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
public_b64 = base64.b64encode(raw_public).decode("ascii")

if operation == "describe":
    print(json.dumps({"protocol_version": 1, "public_key": public_b64}))
    raise SystemExit(0)

if operation == "sign":
    if mode == "sign_exit":
        print("sign failure", file=sys.stderr)
        raise SystemExit(4)
    payload = base64.b64decode(request["payload"])
    signature = private_key.sign(payload)
    if mode == "changed_public_key":
        other = Ed25519PrivateKey.generate()
        other_public = base64.b64encode(
            other.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        ).decode("ascii")
        print(
            json.dumps(
                {
                    "protocol_version": 1,
                    "public_key": other_public,
                    "signature": base64.b64encode(other.sign(payload)).decode("ascii"),
                }
            )
        )
        raise SystemExit(0)
    if mode == "bad_signature":
        print(
            json.dumps(
                {
                    "protocol_version": 1,
                    "public_key": public_b64,
                    "signature": base64.b64encode(b"x" * 64).decode("ascii"),
                }
            )
        )
        raise SystemExit(0)
    print(
        json.dumps(
            {
                "protocol_version": 1,
                "public_key": public_b64,
                "signature": base64.b64encode(signature).decode("ascii"),
            }
        )
    )
    raise SystemExit(0)

print(json.dumps({"protocol_version": 1, "error": "unknown operation"}))
'''


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_SIGNER_COMMAND", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_MANIFEST_SIGNER_COMMAND", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_ANCHOR_SIGNER_COMMAND", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_SIGNER_AUDIT_LOG", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_SIGNER_MAX_CALLS", raising=False)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"external-signer-{index}",
        "tenant": "ops",
        "key_id": "12345678",
        "role": "admin",
        "client_ip": "127.0.0.1",
        "transport": "http",
        "endpoint": "check",
        "status": 200,
        "code": 0,
        "risk_level": "none",
        "hit_count": 0,
        "rule_version": "v1.7",
        "text_count": 1,
        "text_length": 4,
        "text_sha256": "a" * 64,
        "latency_ms": 1.0,
    }


def _make_key(tmp_path: Path, label: str) -> dict[str, Any]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    raw = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    public_b64 = base64.b64encode(raw).decode("ascii")
    key_id = f"ed25519:{hashlib.sha256(raw).hexdigest()[:16]}"
    private_path = tmp_path / f"{label}_private.pem"
    public_path = tmp_path / f"{label}_public.pem"
    private_path.write_text(private_pem, encoding="utf-8")
    public_path.write_text(public_pem, encoding="utf-8")
    return {
        "label": label,
        "private": private_path,
        "public": public_path,
        "public_b64": public_b64,
        "key_id": key_id,
        "private_key": private_key,
    }


def _signer_script(tmp_path: Path) -> Path:
    script = tmp_path / "external_signer.py"
    script.write_text(SIGNER_SOURCE, encoding="utf-8")
    return script


def _command(script: Path, key: dict[str, Any], mode: str = "ok", log: Path | None = None) -> str:
    parts = [sys.executable, str(script), str(key["private"]), mode]
    if log is not None:
        parts.append(str(log))
    return " ".join(f'"{part}"' for part in parts)


@contextmanager
def _serve_checkpoint(provider: Any) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            status, payload = provider(self)
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _fetch_provider(state: dict[str, Any]) -> Any:
    def provider(handler: BaseHTTPRequestHandler) -> tuple[int, dict[str, Any]]:
        if handler.headers.get("X-API-Key") != "key-admin":
            return 401, {"code": 1004, "msg": "unauthorized", "data": None}
        return 200, {"code": 0, "msg": "success", "data": state["doc"]}

    return provider


def _advance(audit: AuditLog, state: dict[str, Any], next_index: int, count: int = 2) -> int:
    for index in range(next_index, next_index + count):
        assert audit.record(_entry(index)) is True
    state["doc"] = audit.export_checkpoint("external-signer-test")
    return next_index + count


def _invoke(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any] | None, str]:
    rc = collector.main(args)
    captured = capsys.readouterr()
    parsed = json.loads(captured.out) if captured.out.strip() else None
    return rc, parsed, captured.err


def test_external_signer_describe_sign_and_reject_bad_responses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    script = _signer_script(tmp_path)
    log = tmp_path / "signer.log"

    good = collector.load_external_witness_signer(
        _command(script, witness, "ok", log), "external test signer"
    )
    assert good["custody"] == "external"
    assert good["public_key"] == witness["public_b64"]
    assert good["key_id"] == witness["key_id"]
    signature = good["private_key"].sign(b"external-payload")
    assert len(signature) == 64
    witness["private_key"].public_key().verify(signature, b"external-payload")
    events = log.read_text(encoding="utf-8").splitlines()
    assert events == ["describe", "sign"]

    for mode, expected in (
        ("bad_json", "returned invalid JSON"),
        ("bad_protocol", "unsupported protocol_version"),
        ("exit_error", "exited with code 3"),
    ):
        with pytest.raises(collector.CollectorError, match=expected):
            collector.load_external_witness_signer(
                _command(script, witness, mode), "external test signer"
            )

    for mode, expected in (
        ("changed_public_key", "public key changed between describe and sign"),
        ("bad_signature", "returned invalid signature"),
        ("sign_exit", "exited with code 4"),
    ):
        signer = collector.load_external_witness_signer(
            _command(script, witness, mode), "external test signer"
        )
        with pytest.raises(collector.CollectorError, match=expected):
            signer["private_key"].sign(b"external-payload")

    rc, _, err = _invoke(
        [
            "--url",
            "http://127.0.0.1:1",
            "--out-dir",
            str(tmp_path / "never"),
            "--witness-signing-key",
            str(witness["private"]),
            "--witness-signer-command",
            _command(script, witness),
        ],
        capsys,
    )
    assert rc == 2
    assert "--witness-signing-key and --witness-signer-command are mutually exclusive" in err
    assert not (tmp_path / "never").exists()


def test_external_signers_strict_write_verify_and_custody_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    manifest = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    script = _signer_script(tmp_path)
    log = tmp_path / "signer.log"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    last_out: dict[str, Any] | None = None
    with _serve_checkpoint(_fetch_provider(state)) as base:
        for step in range(3):
            if step:
                next_index = _advance(audit, state, next_index)
            args = [
                "--url",
                base,
                "--api-key",
                "key-admin",
                "--out-dir",
                str(primary),
                "--mirror-dir",
                str(mirror),
                "--hmac-key",
                SECRET,
                "--witness-public-key",
                str(witness["public"]),
                "--witness-manifest-public-key",
                str(manifest["public"]),
                "--witness-anchor-public-key",
                str(anchor_key["public"]),
                "--witness-signer-command",
                _command(script, witness, "ok", log),
                "--witness-manifest-signer-command",
                _command(script, manifest, "ok", log),
                "--witness-anchor-signer-command",
                _command(script, anchor_key, "ok", log),
                "--witness-anchor",
                str(anchor),
                "--witness-history-max-records",
                "2",
                "--witness-role-separation-policy",
                "strict",
                "--witness-key-custody-policy",
                "external",
            ]
            if step == 0:
                args.append("--witness-anchor-bootstrap")
            rc, out, err = _invoke(args, capsys)
            assert rc == 0, (out, err)
            last_out = out

    assert last_out is not None
    assert last_out["witness_role_separation_policy"] == "strict"
    assert last_out["witness_role_separation_valid"] is True
    assert last_out["witness_role_separation_errors"] == []
    assert last_out["witness_key_custody_policy"] == "external"
    w = last_out["witness"]
    assert w["witness_key_id"] == witness["key_id"]
    assert w["history_manifest_signature_key_id"] == manifest["key_id"]
    assert w["anchor_signature_key_id"] == anchor_key["key_id"]
    assert w["manifest_signing_key_separated"] is True
    assert w["anchor_signing_key_separated"] is True
    assert w["witness_signer_custody"] == "external"
    assert w["manifest_signer_custody"] == "external"
    assert w["anchor_signer_custody"] == "external"
    events = log.read_text(encoding="utf-8").splitlines()
    assert events.count("describe") >= 3
    assert events.count("sign") >= 3

    verify_rc, report, verify_err = _invoke(
        [
            "--verify-only",
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror),
            "--hmac-key",
            SECRET,
            "--witness-public-key",
            str(witness["public"]),
            "--witness-manifest-public-key",
            str(manifest["public"]),
            "--witness-anchor-public-key",
            str(anchor_key["public"]),
            "--witness-anchor",
            str(anchor),
            "--witness-role-separation-policy",
            "strict",
            "--witness-key-custody-policy",
            "external",
        ],
        capsys,
    )
    assert verify_rc == 0, verify_err
    assert report is not None and report["valid"] is True
    assert report["witness_role_separation_valid"] is True
    assert report["witness_key_id"] == witness["key_id"]
    assert report["witness_history_manifest_signature_key_id"] == manifest["key_id"]
    assert report["witness_anchor_signature_key_ids"] == [anchor_key["key_id"]]


def test_external_custody_policy_cli_preflight_zero_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    manifest = _make_key(tmp_path, "manifest")
    script = _signer_script(tmp_path)
    out_dir = tmp_path / "should_not_exist"

    base = [
        "--url",
        "http://127.0.0.1:1",
        "--api-key",
        "key-admin",
        "--out-dir",
        str(out_dir),
        "--witness-public-key",
        str(witness["public"]),
        "--witness-manifest-public-key",
        str(manifest["public"]),
    ]

    rc, _, err = _invoke(
        base
        + [
            "--witness-key-custody-policy",
            "external",
            "--witness-signing-key",
            str(witness["private"]),
        ],
        capsys,
    )
    assert rc == 2
    assert (
        "--witness-key-custody-policy external requires witness signer with external "
        "custody (found file)" in err
    )
    assert not out_dir.exists()

    rc, _, err = _invoke(
        base
        + [
            "--witness-key-custody-policy",
            "external",
            "--witness-signer-command",
            _command(script, witness),
            "--witness-manifest-signing-key",
            str(manifest["private"]),
        ],
        capsys,
    )
    assert rc == 2
    assert (
        "--witness-key-custody-policy external requires manifest signer with external "
        "custody (found file)" in err
    )
    assert not out_dir.exists()

    rc, _, err = _invoke(
        base + ["--witness-key-custody-policy", "external"],
        capsys,
    )
    assert rc == 2
    assert (
        "--witness-key-custody-policy external requires witness signer with external "
        "custody" in err
    )
    assert not out_dir.exists()

    rc, _, err = _invoke(
        base + ["--witness-manifest-signer-command", _command(script, manifest)],
        capsys,
    )
    assert rc == 2
    assert (
        "--witness-manifest-signer-command requires --witness-signing-key or "
        "--witness-signer-command" in err
    )
    assert not out_dir.exists()

    with pytest.raises(
        collector.CheckpointError,
        match="external witness key custody requires witness signer with external custody",
    ):
        collector.ingest_checkpoint(
            tmp_path / "never",
            {},
            {},
            witness_signer=None,
            witness_key_custody_policy="external",
        )
    with pytest.raises(
        collector.CheckpointError,
        match="external witness key custody requires witness signer with external custody "
        r"\(found file\)",
    ):
        collector.ingest_checkpoint(
            tmp_path / "never",
            {},
            {},
            witness_signer=collector.load_witness_signer(witness["private"]),
            witness_key_custody_policy="external",
        )
    with pytest.raises(collector.CheckpointError, match="unsupported witness key custody policy"):
        collector._normalize_key_custody_policy("kms-only")


def test_external_signer_env_fallback_compat_and_verify_ignores_custody(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    witness = _make_key(tmp_path, "witness")
    script = _signer_script(tmp_path)
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    state: dict[str, Any] = {"doc": None}
    _advance(audit, state, 1)
    primary = tmp_path / "primary"
    monkeypatch.setenv("AUDIT_WITNESS_SIGNER_COMMAND", _command(script, witness))
    with _serve_checkpoint(_fetch_provider(state)) as base:
        rc, out, err = _invoke(
            [
                "--url",
                base,
                "--api-key",
                "key-admin",
                "--out-dir",
                str(primary),
                "--hmac-key",
                SECRET,
                "--witness-public-key",
                str(witness["public"]),
                "--witness-key-custody-policy",
                "external",
            ],
            capsys,
        )
    assert rc == 0, (out, err)
    assert out is not None
    assert out["witness_key_custody_policy"] == "external"
    w = out["witness"]
    assert w["witness_key_id"] == witness["key_id"]
    assert w["witness_signer_custody"] == "external"
    assert w["manifest_signer_custody"] is None
    assert w["anchor_signer_custody"] is None

    verify_rc, report, verify_err = _invoke(
        [
            "--verify-only",
            "--out-dir",
            str(primary),
            "--hmac-key",
            SECRET,
            "--witness-public-key",
            str(witness["public"]),
            "--witness-key-custody-policy",
            "external",
        ],
        capsys,
    )
    assert verify_rc == 0, verify_err
    assert report is not None and report["valid"] is True
    assert report["witness_key_id"] == witness["key_id"]


def test_signer_call_audit_log_and_summary_across_roles(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    manifest = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "logs" / "signer_calls.jsonl"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    state: dict[str, Any] = {"doc": None}
    _advance(audit, state, 1)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(_fetch_provider(state)) as base:
        rc, out, err = _invoke(
            [
                "--url",
                base,
                "--api-key",
                "key-admin",
                "--out-dir",
                str(primary),
                "--mirror-dir",
                str(mirror),
                "--hmac-key",
                SECRET,
                "--witness-public-key",
                str(witness["public"]),
                "--witness-manifest-public-key",
                str(manifest["public"]),
                "--witness-anchor-public-key",
                str(anchor_key["public"]),
                "--witness-signer-command",
                _command(script, witness),
                "--witness-manifest-signer-command",
                _command(script, manifest),
                "--witness-anchor-signer-command",
                _command(script, anchor_key),
                "--witness-anchor",
                str(anchor),
                "--witness-anchor-bootstrap",
                "--witness-role-separation-policy",
                "strict",
                "--witness-key-custody-policy",
                "external",
                "--witness-signer-audit-log",
                str(audit_log),
                "--witness-signer-max-calls",
                "6",
            ],
            capsys,
        )
    assert rc == 0, (out, err)
    assert out is not None
    assert out["witness_signer_audit_binding_preflight"] == {
        "checked": False,
        "bindings_checked": 0,
        "sources": [],
        "candidates": [
            {
                "kind": "witness",
                "role": "primary",
                "path": str(primary),
                "status": "missing_archive",
                "reason": "archive directory not found",
                "records": None,
                "head_hash": None,
                "binding_source": None,
            },
            {
                "kind": "witness",
                "role": "mirror",
                "path": str(mirror),
                "status": "missing_archive",
                "reason": "archive directory not found",
                "records": None,
                "head_hash": None,
                "binding_source": None,
            },
            {
                "kind": "witness_anchor",
                "role": "anchor",
                "path": str(anchor),
                "status": "missing_anchor",
                "reason": "anchor file not found",
                "records": None,
                "head_hash": None,
                "binding_source": None,
            },
        ],
        "consistency": {
            "witness_present": 0,
            "witness_verified": 0,
            "witness_legacy_unbound": 0,
            "witness_missing": 2,
            "anchor_present": 0,
            "anchor_verified": 0,
            "anchor_legacy_unbound": 0,
            "anchor_missing": 1,
            "witness_bindings_consistent": True,
            "anchor_bindings_consistent": True,
            "binding_presence_consistent": True,
            "anchor_witness_state_checked": 0,
            "anchor_witness_state_consistent": True,
        },
    }
    summary = out["witness_signer_audit"]
    assert summary["audit_version"] == 2
    assert summary["chain_version"] == 1
    assert summary["chain_genesis_hash"] == "0" * 64
    assert summary["chain_length"] == 5
    assert len(summary["chain_head_hash"]) == 64
    assert summary["log_enabled"] is True
    assert summary["log_path"] == str(audit_log)
    assert summary["max_calls"] == 6
    # 三个角色各执行一次 describe；首轮仅有 witness 与 anchor 实际执行 sign，
    # manifest 签名器在需要重写见证历史清单时才会被调用。
    assert summary["total_calls"] == 5
    assert summary["successful_calls"] == 5
    assert summary["failed_calls"] == 0
    assert summary["denied_calls"] == 0
    assert summary["records_written"] == 5
    expected_by_role = {
        "witness": {"calls": 2, "successful": 2, "failed": 0, "denied": 0},
        "manifest": {"calls": 1, "successful": 1, "failed": 0, "denied": 0},
        "anchor": {"calls": 2, "successful": 2, "failed": 0, "denied": 0},
    }
    for role, counts in expected_by_role.items():
        assert summary["by_role"][role] == counts
    raw = audit_log.read_text(encoding="utf-8")
    assert witness["private"].read_text(encoding="utf-8") not in raw
    records = [json.loads(line) for line in raw.splitlines() if line.strip()]
    assert len(records) == 5
    expected_keys = {
        "audit_version",
        "recorded_at",
        "role",
        "operation",
        "outcome",
        "exit_code",
        "duration_ms",
        "key_id",
        "command",
        "prev_hash",
        "record_hash",
    }
    assert all(set(record) == expected_keys for record in records)
    assert records[0]["prev_hash"] == "0" * 64
    for index, record in enumerate(records):
        assert record["audit_version"] == 2
        if index:
            assert record["prev_hash"] == records[index - 1]["record_hash"]
    assert summary["chain_head_hash"] == records[-1]["record_hash"]
    assert all(record["outcome"] == "ok" for record in records)
    assert all(record["exit_code"] == 0 for record in records)
    assert all(record["duration_ms"] >= 0 for record in records)
    assert all(record["command"] for record in records)
    witness_doc = json.loads((primary / "witness.json").read_text(encoding="utf-8"))
    anchor_doc = json.loads(anchor.read_text(encoding="utf-8"))
    assert witness_doc["signer_call_audit_chain_version"] == 1
    assert witness_doc["signer_call_audit_prefix_records"] == 3
    assert (
        witness_doc["signer_call_audit_prefix_head_hash"]
        == records[2]["record_hash"]
    )
    assert anchor_doc["signer_call_audit_chain_version"] == 1
    assert anchor_doc["signer_call_audit_prefix_records"] == 4
    assert (
        anchor_doc["signer_call_audit_prefix_head_hash"]
        == records[3]["record_hash"]
    )
    witness_summary = out["witness"]
    assert witness_summary["signer_call_audit_prefix_bound"] is True
    assert witness_summary["signer_call_audit_prefix_records"] == 3
    assert (
        witness_summary["signer_call_audit_prefix_head_hash"]
        == records[2]["record_hash"]
    )
    key_ids = {
        "witness": witness["key_id"],
        "manifest": manifest["key_id"],
        "anchor": anchor_key["key_id"],
    }
    by_role_ops = {(record["role"], record["operation"]): record for record in records}
    assert by_role_ops[("manifest", "describe")]["key_id"] is None
    for role in ("witness", "anchor"):
        describe = by_role_ops[(role, "describe")]
        sign = by_role_ops[(role, "sign")]
        assert describe["key_id"] is None
        assert sign["key_id"] == key_ids[role]
    assert "payload" not in raw
    assert "signature" not in raw


def test_signer_call_budget_fails_closed_before_fetch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    manifest = _make_key(tmp_path, "manifest")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    out_dir = tmp_path / "never_created"
    rc, out, err = _invoke(
        [
            "--url",
            "http://127.0.0.1:1",
            "--api-key",
            "key-admin",
            "--out-dir",
            str(out_dir),
            "--witness-public-key",
            str(witness["public"]),
            "--witness-manifest-public-key",
            str(manifest["public"]),
            "--witness-signer-command",
            _command(script, witness),
            "--witness-manifest-signer-command",
            _command(script, manifest),
            "--witness-role-separation-policy",
            "strict",
            "--witness-key-custody-policy",
            "external",
            "--witness-signer-audit-log",
            str(audit_log),
            "--witness-signer-max-calls",
            "1",
        ],
        capsys,
    )
    assert rc == 2
    assert out is None
    assert "witness signer call budget exceeded: limit 1" in err
    assert not out_dir.exists()
    records = [
        json.loads(line)
        for line in audit_log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(records) == 2
    assert records[0]["role"] == "witness"
    assert records[0]["operation"] == "describe"
    assert records[0]["outcome"] == "ok"
    assert records[1]["role"] == "manifest"
    assert records[1]["operation"] == "describe"
    assert records[1]["outcome"] == "denied_budget"
    assert records[1]["exit_code"] is None
    assert records[1]["duration_ms"] == 0


def test_signer_call_audit_records_failures_without_raw_stderr(
    tmp_path: Path,
) -> None:
    witness = _make_key(tmp_path, "witness")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    recorder = collector._SignerCallAuditRecorder(
        log_path=str(audit_log), max_calls=0
    )
    for mode, expected in (
        ("bad_json", "returned invalid JSON"),
        ("bad_protocol", "unsupported protocol_version"),
        ("exit_error", "exited with code 3"),
    ):
        with pytest.raises(collector.CollectorError, match=expected):
            collector.load_external_witness_signer(
                _command(script, witness, mode),
                "external audit test signer",
                audit=recorder,
                role="witness",
            )
    manifest_signer = collector.load_external_witness_signer(
        _command(script, witness, "ok"),
        "external audit manifest signer",
        audit=recorder,
        role="manifest",
    )
    assert len(manifest_signer["private_key"].sign(b"audit-payload")) == 64
    summary = recorder.summary()
    assert summary["total_calls"] == 5
    assert summary["successful_calls"] == 2
    assert summary["failed_calls"] == 3
    assert summary["by_role"]["witness"] == {
        "calls": 3,
        "successful": 0,
        "failed": 3,
        "denied": 0,
    }
    assert summary["by_role"]["manifest"] == {
        "calls": 2,
        "successful": 2,
        "failed": 0,
        "denied": 0,
    }
    raw = audit_log.read_text(encoding="utf-8")
    assert "signer boom" not in raw
    assert "audit-payload" not in raw
    records = [json.loads(line) for line in raw.splitlines() if line.strip()]
    assert [record["outcome"] for record in records] == [
        "invalid_json",
        "unsupported_protocol",
        "nonzero_exit",
        "ok",
        "ok",
    ]
    assert [record["exit_code"] for record in records] == [0, 0, 3, 0, 0]
    assert [record["role"] for record in records] == [
        "witness",
        "witness",
        "witness",
        "manifest",
        "manifest",
    ]
    assert [record["operation"] for record in records] == [
        "describe",
        "describe",
        "describe",
        "describe",
        "sign",
    ]
    assert records[-1]["key_id"] == witness["key_id"]
    assert all("payload" not in record for record in records)


def test_signer_call_args_validation_and_audit_log_failure(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    witness = _make_key(tmp_path, "witness")
    script = _signer_script(tmp_path)
    out_dir = tmp_path / "never"
    base = [
        "--url",
        "http://127.0.0.1:1",
        "--api-key",
        "key-admin",
        "--out-dir",
        str(out_dir),
        "--witness-public-key",
        str(witness["public"]),
        "--witness-signer-command",
        _command(script, witness),
    ]
    for bad in ("-1", "abc", "1.5"):
        rc, _, err = _invoke(
            base + ["--witness-signer-max-calls", bad], capsys
        )
        assert rc == 2
        assert (
            "--witness-signer-max-calls must be a non-negative integer" in err
        )
        assert not out_dir.exists()
    monkeypatch.setenv("AUDIT_WITNESS_SIGNER_MAX_CALLS", "abc")
    rc, _, err = _invoke(base, capsys)
    assert rc == 2
    assert "--witness-signer-max-calls must be a non-negative integer" in err
    assert not out_dir.exists()
    monkeypatch.delenv("AUDIT_WITNESS_SIGNER_MAX_CALLS")

    bad_log_dir = tmp_path / "audit_log_is_directory"
    bad_log_dir.mkdir()
    rc, _, err = _invoke(
        base + ["--witness-signer-audit-log", str(bad_log_dir)], capsys
    )
    assert rc == 2
    assert "failed to read witness signer audit log" in err
    assert "is a directory" in err
    assert not out_dir.exists()


def test_signer_call_budget_prefetch_rejects_insufficient_total_budget(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    manifest = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    script = _signer_script(tmp_path)
    signer_log = tmp_path / "signer_events.txt"
    audit_log = tmp_path / "signer_calls.jsonl"
    out_dir = tmp_path / "never_created"
    anchor = tmp_path / "anchor.json"
    rc, out, err = _invoke(
        [
            "--url",
            "http://127.0.0.1:1",
            "--api-key",
            "key-admin",
            "--out-dir",
            str(out_dir),
            "--witness-public-key",
            str(witness["public"]),
            "--witness-manifest-public-key",
            str(manifest["public"]),
            "--witness-anchor-public-key",
            str(anchor_key["public"]),
            "--witness-signer-command",
            _command(script, witness, "ok", signer_log),
            "--witness-manifest-signer-command",
            _command(script, manifest, "ok", signer_log),
            "--witness-anchor-signer-command",
            _command(script, anchor_key, "ok", signer_log),
            "--witness-anchor",
            str(anchor),
            "--witness-anchor-bootstrap",
            "--witness-role-separation-policy",
            "strict",
            "--witness-key-custody-policy",
            "external",
            "--witness-signer-audit-log",
            str(audit_log),
            "--witness-signer-max-calls",
            "4",
        ],
        capsys,
    )
    assert rc == 2
    assert out is None
    assert "witness signer call budget exceeded: limit 4" in err
    assert not out_dir.exists()
    assert not anchor.exists()
    events = signer_log.read_text(encoding="utf-8").splitlines()
    assert events == ["describe", "describe", "describe"]
    records = [
        json.loads(line)
        for line in audit_log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(records) == 3
    assert all(record["outcome"] == "ok" for record in records)
    assert all(record["operation"] == "describe" for record in records)
    assert [record["role"] for record in records] == [
        "witness",
        "manifest",
        "anchor",
    ]


def test_signer_audit_chain_continues_across_runs_and_verifies(
    tmp_path: Path,
) -> None:
    import hashlib as _hashlib

    witness = _make_key(tmp_path, "witness")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"

    def _append_round(label: str) -> dict[str, Any]:
        recorder = collector._SignerCallAuditRecorder(
            log_path=str(audit_log), max_calls=0
        )
        signer = collector.load_external_witness_signer(
            _command(script, witness),
            f"external audit {label} signer",
            audit=recorder,
            role="witness",
        )
        assert len(signer["private_key"].sign(label.encode("utf-8"))) == 64
        return recorder.summary()

    first = _append_round("round-one")
    assert first["records_written"] == 2
    assert first["chain_length"] == 2
    assert first["chain_head_hash"] == json.loads(
        audit_log.read_text(encoding="utf-8").splitlines()[-1]
    )["record_hash"]
    second = _append_round("round-two")
    assert second["records_written"] == 2
    assert second["chain_length"] == 4
    records = [
        json.loads(line)
        for line in audit_log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(records) == 4
    assert records[0]["prev_hash"] == "0" * 64
    for index in range(1, len(records)):
        assert records[index]["prev_hash"] == records[index - 1]["record_hash"]
    assert second["chain_head_hash"] == records[-1]["record_hash"]
    # 每条记录哈希可由独立公式复算。
    for record in records:
        unsigned = {k: v for k, v in record.items() if k != "record_hash"}
        canonical = json.dumps(
            unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        assert record["record_hash"] == _hashlib.sha256(
            canonical.encode("utf-8")
        ).hexdigest()

    # 篡改历史记录后，下一次采集构造审计记录器时失败关闭。
    lines = audit_log.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[1])
    tampered["command"] = tampered["command"] + " --tampered"
    lines[1] = json.dumps(tampered, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    audit_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(collector.CollectorError, match="chain invalid: line 2: record_hash mismatch"):
        collector._SignerCallAuditRecorder(log_path=str(audit_log), max_calls=0)


def test_signer_audit_chain_corruption_fails_closed_before_signer_call(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    witness = _make_key(tmp_path, "witness")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    signer_log = tmp_path / "signer_events.txt"
    audit_log.write_text('{"legacy":true}\n', encoding="utf-8")
    out_dir = tmp_path / "never"
    rc, out, err = _invoke(
        [
            "--url",
            "http://127.0.0.1:1",
            "--api-key",
            "key-admin",
            "--out-dir",
            str(out_dir),
            "--witness-public-key",
            str(witness["public"]),
            "--witness-signer-command",
            _command(script, witness, "ok", signer_log),
            "--witness-signer-audit-log",
            str(audit_log),
        ],
        capsys,
    )
    assert rc == 2
    assert out is None
    assert "witness signer audit log chain invalid: line 1:" in err
    assert not out_dir.exists()
    assert not signer_log.exists()
    # 坏日志保持原样，不会被迫加新行。
    assert audit_log.read_text(encoding="utf-8") == '{"legacy":true}\n'


def test_witness_anchor_audit_prefix_validation_and_signature_binding(
    tmp_path: Path,
) -> None:
    witness = _make_key(tmp_path, "witness")
    signer = collector.load_witness_signer(str(witness["private"]))
    row = {
        "version": 1,
        "archive_seq": 1,
        "file": "checkpoint_00000001.json",
        "sha256": "a" * 64,
        "prev_hash": "0" * 64,
        "entry_hash": "b" * 64,
        "saved_at": "2026-12-25T01:02:03Z",
    }
    prefix = {
        "chain_version": 1,
        "records": 2,
        "head_hash": "c" * 64,
    }
    doc = collector._build_witness_doc(
        row,
        signer,
        witnessed_at="2026-12-25T01:02:03Z",
        witness_seq=1,
        prev_witness_hash="0" * 64,
        audit_prefix=prefix,
    )
    assert doc["signer_call_audit_chain_version"] == 1
    assert doc["signer_call_audit_prefix_records"] == 2
    assert doc["signer_call_audit_prefix_head_hash"] == "c" * 64
    verified = collector.verify_witness_document(
        doc, public_keys=[witness["public_b64"]]
    )
    assert verified["signer_call_audit_prefix"] == prefix

    tampered = dict(doc)
    tampered["signer_call_audit_prefix_head_hash"] = "d" * 64
    with pytest.raises(collector.CheckpointError, match="witness signature invalid"):
        collector.verify_witness_document(
            tampered, public_keys=[witness["public_b64"]]
        )
    partial = dict(doc)
    partial.pop("signer_call_audit_prefix_records")
    with pytest.raises(
        collector.CheckpointError,
        match="witness signer_call_audit_prefix_records missing",
    ):
        collector._validate_witness_structure(partial)

    bad_prefixes = [
        ({"chain_version": 2, "records": 1, "head_hash": "c" * 64}, "unsupported signer call audit chain_version"),
        ({"chain_version": 1, "records": -1, "head_hash": "c" * 64}, "records must be a non-negative integer"),
        ({"chain_version": 1, "records": 0, "head_hash": "c" * 64}, "must be genesis hash for zero records"),
        ({"chain_version": 1, "records": 1, "head_hash": "0" * 64}, "cannot be genesis hash"),
        ({"chain_version": 1, "records": 1, "head_hash": "C" * 64}, "64 lowercase hex characters"),
    ]
    for bad, expected in bad_prefixes:
        with pytest.raises(collector.CheckpointError, match=expected):
            collector._witness_signer_call_audit_fields(bad)

    anchor_doc = {
        "anchor_version": 1,
        "updated_at": "2026-12-25T01:02:03Z",
        "witness_seq": 1,
        "witness_hash": "e" * 64,
        "archive_seq": 1,
        "entry_hash": "b" * 64,
        **collector._witness_signer_call_audit_fields(prefix),
    }
    anchor_meta = collector._validate_witness_anchor_structure(anchor_doc)
    assert anchor_meta["signer_call_audit_prefix"] == prefix
    del anchor_doc["signer_call_audit_prefix_head_hash"]
    with pytest.raises(
        collector.CheckpointError,
        match="witness anchor signer_call_audit_prefix_head_hash missing",
    ):
        collector._validate_witness_anchor_structure(anchor_doc)


def _append_synthetic_audit_records(
    audit_log: Path, count: int
) -> list[dict[str, Any]]:
    recorder = collector._SignerCallAuditRecorder(log_path=str(audit_log))
    for index in range(count):
        command = f"synthetic-signer-{index}"
        recorder.reserve("witness", "describe", command)
        recorder.complete(
            role="witness",
            operation="describe",
            outcome="ok",
            duration_ms=1,
            exit_code=0,
            key_id=None,
            command=command,
        )
    return [
        json.loads(line)
        for line in audit_log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _replace_audit_chain(
    audit_log: Path, count: int, *, tag: str = "replacement"
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    prev_hash = "0" * 64
    for index in range(count):
        unsigned = {
            "audit_version": 2,
            "recorded_at": "2026-12-25T02:00:00Z",
            "role": "witness",
            "operation": "describe",
            "outcome": "ok",
            "exit_code": 0,
            "duration_ms": 1,
            "key_id": None,
            "command": f"{tag}-{index}",
            "prev_hash": prev_hash,
        }
        record_hash = collector._signer_audit_record_hash(unsigned)
        record = {**unsigned, "record_hash": record_hash}
        records.append(record)
        prev_hash = record_hash
    text = "".join(
        json.dumps(
            record, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        )
        + "\n"
        for record in records
    )
    audit_log.write_text(text, encoding="utf-8")
    assert collector._validate_signer_audit_log_hashes(text) == [
        record["record_hash"] for record in records
    ]
    return records


def _witness_row() -> dict[str, Any]:
    return {
        "version": 1,
        "archive_seq": 1,
        "file": "checkpoint_00000001.json",
        "sha256": "a" * 64,
        "prev_hash": "0" * 64,
        "entry_hash": "b" * 64,
        "saved_at": "2026-12-25T01:02:03Z",
    }


def _write_bound_witness(
    out_dir: Path,
    key: dict[str, Any],
    binding: dict[str, Any] | None,
    *,
    witness_seq: int = 1,
    witnessed_at: str = "2026-12-25T01:02:03Z",
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    signer = collector.load_witness_signer(str(key["private"]))
    doc = collector._build_witness_doc(
        _witness_row(),
        signer,
        witnessed_at=witnessed_at,
        witness_seq=witness_seq,
        prev_witness_hash="0" * 64,
        audit_prefix=binding,
    )
    (out_dir / "witness.json").write_text(
        json.dumps(doc, ensure_ascii=False, sort_keys=True), encoding="utf-8"
    )
    return doc


def _write_bound_anchor(
    path: Path,
    key: dict[str, Any],
    binding: dict[str, Any],
    *,
    witness_doc: dict[str, Any] | None = None,
    updated_at: str | None = None,
    witness_seq: int | None = None,
    witness_hash: str | None = None,
    archive_seq: int | None = None,
    entry_hash: str | None = None,
) -> dict[str, Any]:
    base: dict[str, Any] = {
        "anchor_version": 1,
        "updated_at": "2026-12-25T01:02:03Z",
        "witness_seq": 1,
        "witness_hash": "e" * 64,
        "archive_seq": 1,
        "entry_hash": "b" * 64,
        **collector._witness_signer_call_audit_fields(binding),
    }
    if witness_doc is not None:
        base.update(
            {
                "updated_at": witness_doc["witnessed_at"],
                "witness_seq": witness_doc["witness_seq"],
                "witness_hash": collector._witness_record_hash(witness_doc),
                "archive_seq": witness_doc["archive_seq"],
                "entry_hash": witness_doc["entry_hash"],
            }
        )
    if updated_at is not None:
        base["updated_at"] = updated_at
    if witness_seq is not None:
        base["witness_seq"] = witness_seq
    if witness_hash is not None:
        base["witness_hash"] = witness_hash
    if archive_seq is not None:
        base["archive_seq"] = archive_seq
    if entry_hash is not None:
        base["entry_hash"] = entry_hash
    signer = collector.load_witness_signer(str(key["private"]))
    doc = collector._build_signed_witness_anchor(
        base, signer, base["updated_at"]
    )
    path.write_text(
        json.dumps(doc, ensure_ascii=False, sort_keys=True), encoding="utf-8"
    )
    return doc


def test_startup_audit_binding_preflight_accepts_matching_witness_and_anchor(
    tmp_path: Path,
) -> None:
    witness = _make_key(tmp_path, "witness")
    anchor_key = _make_key(tmp_path, "anchor")
    audit_log = tmp_path / "signer_calls.jsonl"
    records = _append_synthetic_audit_records(audit_log, 4)
    binding = {
        "chain_version": 1,
        "records": 3,
        "head_hash": records[2]["record_hash"],
    }
    out_dir = tmp_path / "primary"
    witness_doc = _write_bound_witness(out_dir, witness, binding)
    anchor_path = tmp_path / "anchor.json"
    _write_bound_anchor(anchor_path, anchor_key, binding, witness_doc=witness_doc)

    recorder = collector._SignerCallAuditRecorder(log_path=str(audit_log))
    report = collector._preflight_existing_signer_audit_bindings(
        audit=recorder,
        archive_dirs=[out_dir],
        anchor_paths=[str(anchor_path)],
        witness_public_keys=[witness["public_b64"]],
        witness_revoked_key_ids=[],
        anchor_public_keys=[anchor_key["public_b64"]],
    )
    assert report == {
        "checked": True,
        "bindings_checked": 2,
        "sources": [
            {
                "source": "witness",
                "path": str(out_dir / "witness.json"),
                "records": 3,
                "head_hash": records[2]["record_hash"],
            },
            {
                "source": "witness_anchor",
                "path": str(anchor_path),
                "records": 3,
                "head_hash": records[2]["record_hash"],
            },
        ],
        "candidates": [
            {
                "kind": "witness",
                "role": "primary",
                "path": str(out_dir),
                "status": "verified",
                "reason": None,
                "records": 3,
                "head_hash": records[2]["record_hash"],
                "binding_source": str(out_dir / "witness.json"),
            },
            {
                "kind": "witness_anchor",
                "role": "anchor",
                "path": str(anchor_path),
                "status": "verified",
                "reason": None,
                "records": 3,
                "head_hash": records[2]["record_hash"],
                "binding_source": str(anchor_path),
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

    empty_log = tmp_path / "empty.jsonl"
    empty_log.write_text("", encoding="utf-8")
    empty_recorder = collector._SignerCallAuditRecorder(log_path=str(empty_log))
    genesis_binding = {
        "chain_version": 1,
        "records": 0,
        "head_hash": "0" * 64,
    }
    checked = empty_recorder.verify_existing_binding(
        genesis_binding, source="empty witness"
    )
    assert checked == {
        "source": "empty witness",
        "records": 0,
        "head_hash": "0" * 64,
        "valid": True,
    }
    too_short = {
        "chain_version": 1,
        "records": 2,
        "head_hash": records[1]["record_hash"],
    }
    with pytest.raises(
        collector.CollectorError,
        match=r"binding incomplete .*log has 0 records, binding requires 2",
    ):
        empty_recorder.verify_existing_binding(
            too_short, source="empty witness"
        )


def test_startup_audit_binding_mismatch_fails_before_signer_fetch_or_write(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    witness = _make_key(tmp_path, "witness")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    records = _append_synthetic_audit_records(audit_log, 4)
    binding = {
        "chain_version": 1,
        "records": 3,
        "head_hash": records[2]["record_hash"],
    }
    out_dir = tmp_path / "primary"
    _write_bound_witness(out_dir, witness, binding)
    witness_before = (out_dir / "witness.json").read_bytes()
    _replace_audit_chain(audit_log, 4, tag="whole-chain-replacement")
    replaced_before = audit_log.read_bytes()
    signer_events = tmp_path / "signer_events.txt"
    fetch_calls: list[str] = []

    def _forbidden_fetch(*args: Any, **kwargs: Any) -> Any:
        fetch_calls.append(str(args))
        raise AssertionError("fetch_checkpoint must not be called")

    monkeypatch.setattr(collector, "fetch_checkpoint", _forbidden_fetch)
    base_args = [
        "--url",
        "http://127.0.0.1:1",
        "--api-key",
        "key-admin",
        "--out-dir",
        str(out_dir),
        "--witness-public-key",
        str(witness["public"]),
        "--witness-signer-command",
        _command(script, witness, "ok", signer_events),
        "--witness-signer-audit-log",
        str(audit_log),
    ]
    rc, out, err = _invoke(base_args, capsys)
    assert rc == 2
    assert out is None
    assert "signer call audit log binding mismatch" in err
    assert "record 3 expected " in err
    assert "witness" in err
    assert fetch_calls == []
    assert not signer_events.exists()
    assert audit_log.read_bytes() == replaced_before
    assert (out_dir / "witness.json").read_bytes() == witness_before
    assert sorted(path.name for path in out_dir.iterdir()) == ["witness.json"]

    # 现有 witness 绑定存在但本次采集未启用审计日志时，同样在启动期失败关闭。
    rc, out, err = _invoke(base_args[:-2], capsys)
    assert rc == 2
    assert out is None
    assert "binding requires --witness-signer-audit-log" in err
    assert fetch_calls == []
    assert not signer_events.exists()

    # 见证绑定所在签名被篡改时，预检先拒绝签名，而不是接受伪造绑定。
    tampered_dir = tmp_path / "tampered"
    tampered_dir.mkdir()
    tampered = json.loads(witness_before.decode("utf-8"))
    tampered["signer_call_audit_prefix_head_hash"] = "f" * 64
    (tampered_dir / "witness.json").write_text(
        json.dumps(tampered, ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    tampered_args = [
        *base_args[:4],
        "--out-dir",
        str(tampered_dir),
        *base_args[6:],
    ]
    rc, out, err = _invoke(tampered_args, capsys)
    assert rc == 2
    assert out is None
    assert "prior witness signer call audit binding verification failed" in err
    assert "witness signature invalid" in err
    assert fetch_calls == []
    assert not signer_events.exists()


def test_startup_audit_binding_anchor_mismatch_and_tamper_fail_closed(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    witness = _make_key(tmp_path, "witness")
    anchor_key = _make_key(tmp_path, "anchor")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    records = _append_synthetic_audit_records(audit_log, 4)
    binding = {
        "chain_version": 1,
        "records": 2,
        "head_hash": records[1]["record_hash"],
    }
    out_dir = tmp_path / "primary"
    out_dir.mkdir()
    anchor_path = tmp_path / "anchor.json"
    _write_bound_anchor(anchor_path, anchor_key, binding)
    _replace_audit_chain(audit_log, 4, tag="whole-chain-replacement")
    signer_events = tmp_path / "signer_events.txt"
    fetch_calls: list[str] = []

    def _forbidden_fetch(*args: Any, **kwargs: Any) -> Any:
        fetch_calls.append(str(args))
        raise AssertionError("fetch_checkpoint must not be called")

    monkeypatch.setattr(collector, "fetch_checkpoint", _forbidden_fetch)
    args = [
        "--url",
        "http://127.0.0.1:1",
        "--api-key",
        "key-admin",
        "--out-dir",
        str(out_dir),
        "--witness-public-key",
        str(witness["public"]),
        "--witness-anchor-public-key",
        str(anchor_key["public"]),
        "--witness-anchor",
        str(anchor_path),
        "--witness-signer-command",
        _command(script, witness, "ok", signer_events),
        "--witness-signer-audit-log",
        str(audit_log),
    ]
    rc, out, err = _invoke(args, capsys)
    assert rc == 2
    assert out is None
    assert "signer call audit log binding mismatch" in err
    assert "witness anchor" in err
    assert "record 2 expected " in err
    assert fetch_calls == []
    assert not signer_events.exists()

    tampered = json.loads(anchor_path.read_text(encoding="utf-8"))
    tampered["signer_call_audit_prefix_head_hash"] = "f" * 64
    anchor_path.write_text(
        json.dumps(tampered, ensure_ascii=False, sort_keys=True),
        encoding="utf-8",
    )
    rc, out, err = _invoke(args, capsys)
    assert rc == 2
    assert out is None
    assert "prior witness anchor signer call audit binding verification failed" in err
    assert "witness anchor signature invalid" in err
    assert fetch_calls == []
    assert not signer_events.exists()


def test_startup_audit_binding_history_fallback_and_legacy_compatibility(
    tmp_path: Path,
) -> None:
    witness = _make_key(tmp_path, "witness")
    audit_log = tmp_path / "signer_calls.jsonl"
    records = _append_synthetic_audit_records(audit_log, 3)
    binding = {
        "chain_version": 1,
        "records": 2,
        "head_hash": records[1]["record_hash"],
    }
    out_dir = tmp_path / "primary"
    out_dir.mkdir()
    # 当前 witness 无绑定，退回读取最近带绑定的正史记录。
    _write_bound_witness(out_dir, witness, None)
    signer = collector.load_witness_signer(str(witness["private"]))
    history_doc = collector._build_witness_doc(
        _witness_row(),
        signer,
        witnessed_at="2026-12-25T01:02:03Z",
        witness_seq=1,
        prev_witness_hash="0" * 64,
        audit_prefix=binding,
    )
    (out_dir / "witness_history.jsonl").write_text(
        json.dumps(history_doc, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    recorder = collector._SignerCallAuditRecorder(log_path=str(audit_log))
    report = collector._preflight_existing_signer_audit_bindings(
        audit=recorder,
        archive_dirs=[out_dir],
        anchor_paths=[],
        witness_public_keys=[witness["public_b64"]],
        witness_revoked_key_ids=[],
        anchor_public_keys=[],
    )
    assert report["checked"] is True
    assert report["bindings_checked"] == 1
    assert report["sources"][0]["records"] == 2
    assert report["sources"][0]["head_hash"] == records[1]["record_hash"]
    assert "witness_history.jsonl line 1" in report["sources"][0]["path"]

    # 替换当前日志后，历史绑定同样在启动期拒绝。
    _replace_audit_chain(audit_log, 3, tag="replacement-history")
    with pytest.raises(
        collector.CollectorError, match="signer call audit log binding mismatch"
    ):
        collector._preflight_existing_signer_audit_bindings(
            audit=collector._SignerCallAuditRecorder(log_path=str(audit_log)),
            archive_dirs=[out_dir],
            anchor_paths=[],
            witness_public_keys=[witness["public_b64"]],
            witness_revoked_key_ids=[],
            anchor_public_keys=[],
        )

    # 旧版无绑定记录保持兼容：预检不阻断。
    legacy_dir = tmp_path / "legacy"
    _write_bound_witness(legacy_dir, witness, None)
    legacy_report = collector._preflight_existing_signer_audit_bindings(
        audit=collector._SignerCallAuditRecorder(log_path=str(audit_log)),
        archive_dirs=[legacy_dir],
        anchor_paths=[],
        witness_public_keys=[witness["public_b64"]],
        witness_revoked_key_ids=[],
        anchor_public_keys=[],
    )
    assert legacy_report == {
        "checked": False,
        "bindings_checked": 0,
        "sources": [],
        "candidates": [
            {
                "kind": "witness",
                "role": "primary",
                "path": str(legacy_dir),
                "status": "legacy_unbound",
                "reason": "no signer call audit binding in witness or history",
                "records": None,
                "head_hash": None,
                "binding_source": None,
            }
        ],
        "consistency": {
            "witness_present": 1,
            "witness_verified": 0,
            "witness_legacy_unbound": 1,
            "witness_missing": 0,
            "anchor_present": 0,
            "anchor_verified": 0,
            "anchor_legacy_unbound": 0,
            "anchor_missing": 0,
            "witness_bindings_consistent": True,
            "anchor_bindings_consistent": True,
            "binding_presence_consistent": True,
            "anchor_witness_state_checked": 0,
            "anchor_witness_state_consistent": True,
        },
    }


def test_startup_audit_binding_preflight_cli_matches_existing_signed_archive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    manifest = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    primary = tmp_path / "primary"
    anchor_path = tmp_path / "anchor.json"
    with _serve_checkpoint(_fetch_provider(state)) as base_url:
        args = [
            "--url",
            base_url,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--hmac-key",
            SECRET,
            "--witness-public-key",
            str(witness["public"]),
            "--witness-manifest-public-key",
            str(manifest["public"]),
            "--witness-anchor-public-key",
            str(anchor_key["public"]),
            "--witness-signer-command",
            _command(script, witness),
            "--witness-manifest-signer-command",
            _command(script, manifest),
            "--witness-anchor-signer-command",
            _command(script, anchor_key),
            "--witness-anchor",
            str(anchor_path),
            "--witness-role-separation-policy",
            "strict",
            "--witness-key-custody-policy",
            "external",
            "--witness-signer-audit-log",
            str(audit_log),
        ]
        rc1, out1, err1 = _invoke(
            args + ["--witness-anchor-bootstrap"], capsys
        )
        assert rc1 == 0, (out1, err1)
        assert out1 is not None
        assert out1["witness_signer_audit_binding_preflight"] == {
            "checked": False,
            "bindings_checked": 0,
            "sources": [],
            "candidates": [
                {
                    "kind": "witness",
                    "role": "primary",
                    "path": str(primary),
                    "status": "missing_archive",
                    "reason": "archive directory not found",
                    "records": None,
                    "head_hash": None,
                    "binding_source": None,
                },
                {
                    "kind": "witness_anchor",
                    "role": "anchor",
                    "path": str(anchor_path),
                    "status": "missing_anchor",
                    "reason": "anchor file not found",
                    "records": None,
                    "head_hash": None,
                    "binding_source": None,
                },
            ],
            "consistency": {
                "witness_present": 0,
                "witness_verified": 0,
                "witness_legacy_unbound": 0,
                "witness_missing": 1,
                "anchor_present": 0,
                "anchor_verified": 0,
                "anchor_legacy_unbound": 0,
                "anchor_missing": 1,
                "witness_bindings_consistent": True,
                "anchor_bindings_consistent": True,
                "binding_presence_consistent": True,
                "anchor_witness_state_checked": 0,
                "anchor_witness_state_consistent": True,
            },
        }
        witness_doc = json.loads(
            (primary / "witness.json").read_text(encoding="utf-8")
        )
        anchor_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
        next_index = _advance(audit, state, next_index)
        rc2, out2, err2 = _invoke(args, capsys)
    assert rc2 == 0, (out2, err2)
    assert out2 is not None
    preflight = out2["witness_signer_audit_binding_preflight"]
    assert preflight["checked"] is True
    assert preflight["bindings_checked"] == 2
    assert preflight["consistency"]["anchor_witness_state_checked"] == 1
    assert preflight["consistency"]["anchor_witness_state_consistent"] is True
    assert [source["source"] for source in preflight["sources"]] == [
        "witness",
        "witness_anchor",
    ]
    witness_source, anchor_source = preflight["sources"]
    assert witness_source["records"] == witness_doc[
        "signer_call_audit_prefix_records"
    ]
    assert witness_source["head_hash"] == witness_doc[
        "signer_call_audit_prefix_head_hash"
    ]
    assert anchor_source["records"] == anchor_doc[
        "signer_call_audit_prefix_records"
    ]
    assert anchor_source["head_hash"] == anchor_doc[
        "signer_call_audit_prefix_head_hash"
    ]
def _write_legacy_anchor(path: Path, key: dict[str, Any]) -> dict[str, Any]:
    base = {
        "anchor_version": 1,
        "updated_at": "2026-12-25T01:02:03Z",
        "witness_seq": 1,
        "witness_hash": "e" * 64,
        "archive_seq": 1,
        "entry_hash": "b" * 64,
    }
    signer = collector.load_witness_signer(str(key["private"]))
    doc = collector._build_signed_witness_anchor(
        base, signer, "2026-12-25T01:02:03Z"
    )
    path.write_text(
        json.dumps(doc, ensure_ascii=False, sort_keys=True), encoding="utf-8"
    )
    return doc


def test_startup_audit_binding_preflight_multi_copy_candidates_and_legacy(
    tmp_path: Path,
) -> None:
    witness = _make_key(tmp_path, "witness-multi")
    anchor_key = _make_key(tmp_path, "anchor-multi")
    audit_log = tmp_path / "signer_calls.jsonl"
    records = _append_synthetic_audit_records(audit_log, 5)
    binding = {
        "chain_version": 1,
        "records": 3,
        "head_hash": records[2]["record_hash"],
    }
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    witness_doc = _write_bound_witness(primary, witness, binding)
    _write_bound_witness(mirror, witness, binding)
    anchor_path = tmp_path / "anchor.json"
    _write_bound_anchor(anchor_path, anchor_key, binding, witness_doc=witness_doc)
    missing_anchor = tmp_path / "not-created-yet.json"
    report = collector._preflight_existing_signer_audit_bindings(
        audit=collector._SignerCallAuditRecorder(log_path=str(audit_log)),
        archive_dirs=[primary, mirror],
        anchor_paths=[str(anchor_path), str(missing_anchor)],
        witness_public_keys=[witness["public_b64"]],
        witness_revoked_key_ids=[],
        anchor_public_keys=[anchor_key["public_b64"]],
    )
    assert report["checked"] is True
    assert report["bindings_checked"] == 3
    assert [source["source"] for source in report["sources"]] == [
        "witness",
        "witness",
        "witness_anchor",
    ]
    assert [entry["role"] for entry in report["candidates"]] == [
        "primary",
        "mirror",
        "anchor",
        "anchor",
    ]
    assert [entry["status"] for entry in report["candidates"]] == [
        "verified",
        "verified",
        "verified",
        "missing_anchor",
    ]
    assert report["candidates"][0]["binding_source"] == str(
        primary / "witness.json"
    )
    assert report["candidates"][1]["binding_source"] == str(
        mirror / "witness.json"
    )
    assert report["candidates"][3]["records"] is None
    assert report["candidates"][3]["reason"] == "anchor file not found"
    assert report["consistency"] == {
        "witness_present": 2,
        "witness_verified": 2,
        "witness_legacy_unbound": 0,
        "witness_missing": 0,
        "anchor_present": 1,
        "anchor_verified": 1,
        "anchor_legacy_unbound": 0,
        "anchor_missing": 1,
        "witness_bindings_consistent": True,
        "anchor_bindings_consistent": True,
        "binding_presence_consistent": True,
        "anchor_witness_state_checked": 1,
        "anchor_witness_state_consistent": True,
    }

    # 全部既有来源均为旧版无绑定时继续兼容，不因 presence 检查误拒。
    legacy_dir = tmp_path / "legacy-primary"
    _write_bound_witness(legacy_dir, witness, None)
    legacy_anchor = tmp_path / "legacy-anchor.json"
    _write_legacy_anchor(legacy_anchor, anchor_key)
    legacy_report = collector._preflight_existing_signer_audit_bindings(
        audit=collector._SignerCallAuditRecorder(log_path=str(audit_log)),
        archive_dirs=[legacy_dir],
        anchor_paths=[str(legacy_anchor)],
        witness_public_keys=[witness["public_b64"]],
        witness_revoked_key_ids=[],
        anchor_public_keys=[anchor_key["public_b64"]],
    )
    assert legacy_report["checked"] is False
    assert legacy_report["bindings_checked"] == 0
    assert legacy_report["sources"] == []
    assert [entry["status"] for entry in legacy_report["candidates"]] == [
        "legacy_unbound",
        "legacy_unbound",
    ]
    assert legacy_report["consistency"] == {
        "witness_present": 1,
        "witness_verified": 0,
        "witness_legacy_unbound": 1,
        "witness_missing": 0,
        "anchor_present": 1,
        "anchor_verified": 0,
        "anchor_legacy_unbound": 1,
        "anchor_missing": 0,
        "witness_bindings_consistent": True,
        "anchor_bindings_consistent": True,
        "binding_presence_consistent": True,
        "anchor_witness_state_checked": 0,
        "anchor_witness_state_consistent": True,
    }


def test_startup_audit_binding_preflight_rejects_multicopy_divergence_and_presence_mismatch(
    tmp_path: Path,
) -> None:
    witness = _make_key(tmp_path, "witness-conflict")
    anchor_key = _make_key(tmp_path, "anchor-conflict")
    audit_log = tmp_path / "signer_calls.jsonl"
    records = _append_synthetic_audit_records(audit_log, 5)
    binding_a = {
        "chain_version": 1,
        "records": 2,
        "head_hash": records[1]["record_hash"],
    }
    binding_b = {
        "chain_version": 1,
        "records": 3,
        "head_hash": records[2]["record_hash"],
    }

    def _run(archives: list[Path], anchors: list[str]) -> dict[str, Any]:
        return collector._preflight_existing_signer_audit_bindings(
            audit=collector._SignerCallAuditRecorder(log_path=str(audit_log)),
            archive_dirs=archives,
            anchor_paths=anchors,
            witness_public_keys=[witness["public_b64"]],
            witness_revoked_key_ids=[],
            anchor_public_keys=[anchor_key["public_b64"]],
        )

    # 主归档与镜像都各自通过签名与日志前缀校验，但绑定条数/链头分歧。
    primary = tmp_path / "div-primary"
    mirror = tmp_path / "div-mirror"
    _write_bound_witness(primary, witness, binding_a)
    _write_bound_witness(mirror, witness, binding_b)
    with pytest.raises(
        collector.CollectorError,
        match=r"witness archive audit binding divergence",
    ) as exc:
        _run([primary, mirror], [])
    assert str(mirror) in str(exc.value)
    assert str(primary) in str(exc.value)

    # 一个副本带绑定，另一个副本为旧版无绑定或目录空/缺失。
    unbound_mirror = tmp_path / "unbound-mirror"
    _write_bound_witness(unbound_mirror, witness, None)
    with pytest.raises(
        collector.CollectorError,
        match=r"signer call audit binding presence mismatch",
    ) as exc:
        _run([primary, unbound_mirror], [])
    assert "legacy_unbound" in str(exc.value)
    assert str(unbound_mirror) in str(exc.value)

    empty_mirror = tmp_path / "empty-mirror"
    empty_mirror.mkdir()
    with pytest.raises(
        collector.CollectorError,
        match=r"signer call audit binding presence mismatch",
    ) as exc:
        _run([primary, empty_mirror], [])
    assert "missing_witness" in str(exc.value)

    missing_primary = tmp_path / "missing-primary"
    with pytest.raises(
        collector.CollectorError,
        match=r"signer call audit binding presence mismatch",
    ) as exc:
        _run([missing_primary, mirror], [])
    assert "primary archive" in str(exc.value)
    assert "missing_archive" in str(exc.value)

    # 多锚点各带有效但不同前缀的绑定，同样在预检拒绝。
    anchor_a = tmp_path / "anchor-a.json"
    anchor_b = tmp_path / "anchor-b.json"
    _write_bound_anchor(anchor_a, anchor_key, binding_a)
    _write_bound_anchor(anchor_b, anchor_key, binding_b)
    with pytest.raises(
        collector.CollectorError,
        match=r"witness anchor audit binding divergence",
    ) as exc:
        _run([primary], [str(anchor_a), str(anchor_b)])
    assert str(anchor_a) in str(exc.value)
    assert str(anchor_b) in str(exc.value)

    # 主归档带绑定但既有锚点回退为旧版无绑定（或反之）时失败关闭。
    legacy_anchor = tmp_path / "legacy-anchor-conflict.json"
    _write_legacy_anchor(legacy_anchor, anchor_key)
    with pytest.raises(
        collector.CollectorError,
        match=r"signer call audit binding presence mismatch",
    ) as exc:
        _run([primary], [str(legacy_anchor)])
    assert "witness_anchor" in str(exc.value)
    assert "legacy_unbound" in str(exc.value)

    legacy_primary = tmp_path / "legacy-primary-conflict"
    _write_bound_witness(legacy_primary, witness, None)
    with pytest.raises(
        collector.CollectorError,
        match=r"signer call audit binding presence mismatch",
    ):
        _run([legacy_primary], [str(anchor_a)])


def test_startup_audit_binding_preflight_rejects_anchor_witness_state_mismatch(
    tmp_path: Path,
) -> None:
    witness = _make_key(tmp_path, "witness-state")
    anchor_key = _make_key(tmp_path, "anchor-state")
    audit_log = tmp_path / "signer_calls.jsonl"
    records = _append_synthetic_audit_records(audit_log, 6)
    binding_old = {
        "chain_version": 1,
        "records": 4,
        "head_hash": records[3]["record_hash"],
    }
    binding_current = {
        "chain_version": 1,
        "records": 5,
        "head_hash": records[4]["record_hash"],
    }
    primary = tmp_path / "state-primary"
    mirror = tmp_path / "state-mirror"
    stale_dir = tmp_path / "state-stale-witness"
    current_doc = _write_bound_witness(
        primary,
        witness,
        binding_current,
        witness_seq=3,
        witnessed_at="2026-12-25T02:02:03Z",
    )
    _write_bound_witness(
        mirror,
        witness,
        binding_current,
        witness_seq=3,
        witnessed_at="2026-12-25T02:02:03Z",
    )
    stale_doc = _write_bound_witness(
        stale_dir,
        witness,
        binding_old,
        witness_seq=2,
        witnessed_at="2026-12-25T01:02:03Z",
    )

    def _run(anchors: list[str]) -> dict[str, Any]:
        return collector._preflight_existing_signer_audit_bindings(
            audit=collector._SignerCallAuditRecorder(log_path=str(audit_log)),
            archive_dirs=[primary, mirror],
            anchor_paths=anchors,
            witness_public_keys=[witness["public_b64"]],
            witness_revoked_key_ids=[],
            anchor_public_keys=[anchor_key["public_b64"]],
        )

    # 单锚点回退到旧 witness 状态：锚点签名与自身日志绑定都有效，仍因
    # witness_seq/witness_hash 与主/镜像 witness 不一致而失败关闭。
    stale_anchor = tmp_path / "stale-anchor.json"
    _write_bound_anchor(
        stale_anchor, anchor_key, binding_old, witness_doc=stale_doc
    )
    with pytest.raises(
        collector.CollectorError,
        match=r"witness anchor state mismatch",
    ) as exc:
        _run([str(stale_anchor)])
    message = str(exc.value)
    assert str(stale_anchor) in message
    assert str(primary) in message
    assert "witness_seq 2" in message
    assert "witness_seq 3" in message
    assert "fields: witness_seq, witness_hash, witnessed_at" in message

    # 两个锚点同时回退到同一旧状态时，锚点彼此一致不会先触发锚点分歧，
    # 仍由跨种类状态校验拒绝。
    stale_anchor_copy = tmp_path / "stale-anchor-copy.json"
    stale_anchor_copy.write_bytes(stale_anchor.read_bytes())
    with pytest.raises(
        collector.CollectorError,
        match=r"witness anchor state mismatch",
    ) as exc:
        _run([str(stale_anchor), str(stale_anchor_copy)])
    assert "anchor audit binding divergence" not in str(exc.value)
    assert str(stale_anchor) in str(exc.value)
    assert str(primary) in str(exc.value)

    # witness_seq/hash/archive/entry 均与当前 witness 一致、只有时间戳不同，
    # 仍视为跨种类状态分歧，防止仅回拨锚点时间戳的混搭。
    timestamp_anchor = tmp_path / "timestamp-anchor.json"
    _write_bound_anchor(
        timestamp_anchor,
        anchor_key,
        binding_old,
        witness_doc=current_doc,
        updated_at="2026-12-25T01:02:03Z",
    )
    with pytest.raises(
        collector.CollectorError,
        match=r"witness anchor state mismatch",
    ) as exc:
        _run([str(timestamp_anchor)])
    assert "fields: witnessed_at" in str(exc.value)

    # 状态四元组与时间戳完全匹配、绑定前缀条数不同（合法增量）时通过。
    matching_anchor = tmp_path / "matching-anchor.json"
    _write_bound_anchor(
        matching_anchor, anchor_key, binding_old, witness_doc=current_doc
    )
    report = _run([str(matching_anchor)])
    assert report["consistency"]["anchor_witness_state_checked"] == 1
    assert report["consistency"]["anchor_witness_state_consistent"] is True


def test_startup_audit_binding_preflight_cli_rejects_anchor_state_mismatch_before_signer(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    witness = _make_key(tmp_path, "witness-cli-state")
    anchor_key = _make_key(tmp_path, "anchor-cli-state")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    records = _append_synthetic_audit_records(audit_log, 4)
    binding_old = {
        "chain_version": 1,
        "records": 2,
        "head_hash": records[1]["record_hash"],
    }
    binding_current = {
        "chain_version": 1,
        "records": 3,
        "head_hash": records[2]["record_hash"],
    }
    primary = tmp_path / "primary"
    stale_dir = tmp_path / "stale-source"
    current_doc = _write_bound_witness(
        primary,
        witness,
        binding_current,
        witness_seq=2,
        witnessed_at="2026-12-25T02:02:03Z",
    )
    stale_doc = _write_bound_witness(
        stale_dir,
        witness,
        binding_old,
        witness_seq=1,
        witnessed_at="2026-12-25T01:02:03Z",
    )
    assert current_doc["witness_seq"] != stale_doc["witness_seq"]
    anchor_path = tmp_path / "stale-anchor.json"
    _write_bound_anchor(
        anchor_path, anchor_key, binding_old, witness_doc=stale_doc
    )
    witness_before = (primary / "witness.json").read_bytes()
    anchor_before = anchor_path.read_bytes()
    audit_before = audit_log.read_bytes()
    signer_events = tmp_path / "signer_events.txt"
    fetch_calls: list[str] = []

    def _forbidden_fetch(*args: Any, **kwargs: Any) -> Any:
        fetch_calls.append(str(args))
        raise AssertionError("fetch_checkpoint must not be called")

    monkeypatch.setattr(collector, "fetch_checkpoint", _forbidden_fetch)
    rc, out, err = _invoke(
        [
            "--url",
            "http://127.0.0.1:1",
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--witness-public-key",
            str(witness["public"]),
            "--witness-anchor-public-key",
            str(anchor_key["public"]),
            "--witness-anchor",
            str(anchor_path),
            "--witness-signer-command",
            _command(script, witness, "ok", signer_events),
            "--witness-signer-audit-log",
            str(audit_log),
        ],
        capsys,
    )
    assert rc == 2
    assert out is None
    assert "witness anchor state mismatch" in err
    assert str(anchor_path) in err
    assert str(primary) in err
    assert "witness_seq 1" in err
    assert "witness_seq 2" in err
    assert fetch_calls == []
    assert not signer_events.exists()
    assert (primary / "witness.json").read_bytes() == witness_before
    assert anchor_path.read_bytes() == anchor_before
    assert audit_log.read_bytes() == audit_before
    assert sorted(path.name for path in primary.iterdir()) == ["witness.json"]


def test_startup_audit_binding_preflight_cli_rejects_mirror_divergence_before_signer(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    witness = _make_key(tmp_path, "witness-cli-div")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    records = _append_synthetic_audit_records(audit_log, 4)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    _write_bound_witness(
        primary,
        witness,
        {
            "chain_version": 1,
            "records": 2,
            "head_hash": records[1]["record_hash"],
        },
    )
    _write_bound_witness(
        mirror,
        witness,
        {
            "chain_version": 1,
            "records": 3,
            "head_hash": records[2]["record_hash"],
        },
    )
    primary_before = (primary / "witness.json").read_bytes()
    mirror_before = (mirror / "witness.json").read_bytes()
    signer_events = tmp_path / "signer_events.txt"
    fetch_calls: list[str] = []

    def _forbidden_fetch(*args: Any, **kwargs: Any) -> Any:
        fetch_calls.append(str(args))
        raise AssertionError("fetch_checkpoint must not be called")

    monkeypatch.setattr(collector, "fetch_checkpoint", _forbidden_fetch)
    rc, out, err = _invoke(
        [
            "--url",
            "http://127.0.0.1:1",
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror),
            "--witness-public-key",
            str(witness["public"]),
            "--witness-signer-command",
            _command(script, witness, "ok", signer_events),
            "--witness-signer-audit-log",
            str(audit_log),
        ],
        capsys,
    )
    assert rc == 2
    assert out is None
    assert "witness archive audit binding divergence" in err
    assert fetch_calls == []
    assert not signer_events.exists()
    assert (primary / "witness.json").read_bytes() == primary_before
    assert (mirror / "witness.json").read_bytes() == mirror_before

def test_startup_audit_binding_preflight_record_persisted_on_success(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import hashlib

    witness = _make_key(tmp_path, "witness-rec")
    manifest = _make_key(tmp_path, "manifest-rec")
    anchor_key = _make_key(tmp_path, "anchor-rec")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    primary = tmp_path / "primary"
    anchor_path = tmp_path / "anchor.json"
    record_path = tmp_path / "preflight_record.json"
    with _serve_checkpoint(_fetch_provider(state)) as base_url:
        args = [
            "--url",
            base_url,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--hmac-key",
            SECRET,
            "--witness-public-key",
            str(witness["public"]),
            "--witness-manifest-public-key",
            str(manifest["public"]),
            "--witness-anchor-public-key",
            str(anchor_key["public"]),
            "--witness-signer-command",
            _command(script, witness),
            "--witness-manifest-signer-command",
            _command(script, manifest),
            "--witness-anchor-signer-command",
            _command(script, anchor_key),
            "--witness-anchor",
            str(anchor_path),
            "--witness-role-separation-policy",
            "strict",
            "--witness-key-custody-policy",
            "external",
            "--witness-signer-audit-log",
            str(audit_log),
        ]
        rc1, out1, err1 = _invoke(
            args + ["--witness-anchor-bootstrap"], capsys
        )
        assert rc1 == 0, (out1, err1)
        assert out1 is not None
        assert "witness_signer_audit_binding_preflight_record" not in out1
        assert not record_path.exists()
        next_index = _advance(audit, state, next_index)
        rc2, out2, err2 = _invoke(
            args
            + [
                "--witness-signer-audit-preflight-record",
                str(record_path),
            ],
            capsys,
        )
    assert rc2 == 0, (out2, err2)
    assert out2 is not None
    assert record_path.exists()
    meta = out2["witness_signer_audit_binding_preflight_record"]
    assert set(meta) == {
        "record_version",
        "record_type",
        "path",
        "summary_sha256",
        "record_sha256",
        "written",
    }
    assert meta["record_version"] == 1
    assert meta["record_type"] == collector.SIGNER_AUDIT_PREFLIGHT_RECORD_TYPE
    assert meta["path"] == str(record_path)
    assert meta["written"] is True
    record_doc = json.loads(record_path.read_text(encoding="utf-8"))
    assert set(record_doc) == {
        "record_version",
        "record_type",
        "summary",
        "summary_sha256",
    }
    assert record_doc["record_version"] == 1
    assert record_doc["record_type"] == collector.SIGNER_AUDIT_PREFLIGHT_RECORD_TYPE
    preflight = out2["witness_signer_audit_binding_preflight"]
    assert record_doc["summary"] == preflight
    assert preflight["checked"] is True
    expected_summary_sha = hashlib.sha256(
        collector._canonical_json(preflight).encode("utf-8")
    ).hexdigest()
    expected_record_sha = hashlib.sha256(
        collector._canonical_json(record_doc).encode("utf-8")
    ).hexdigest()
    assert record_doc["summary_sha256"] == expected_summary_sha
    assert meta["summary_sha256"] == expected_summary_sha
    assert meta["record_sha256"] == expected_record_sha


def test_startup_audit_binding_preflight_record_zero_write_on_failure_and_verify_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness-rec-fail")
    manifest = _make_key(tmp_path, "manifest-rec-fail")
    anchor_key = _make_key(tmp_path, "anchor-rec-fail")
    script = _signer_script(tmp_path)
    audit_log = tmp_path / "signer_calls.jsonl"
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    primary = tmp_path / "primary"
    anchor_path = tmp_path / "anchor.json"
    verify_record = tmp_path / "verify_only_record.json"
    failed_record = tmp_path / "failed_preflight_record.json"
    with _serve_checkpoint(_fetch_provider(state)) as base_url:
        args = [
            "--url",
            base_url,
            "--api-key",
            "key-admin",
            "--out-dir",
            str(primary),
            "--hmac-key",
            SECRET,
            "--witness-public-key",
            str(witness["public"]),
            "--witness-manifest-public-key",
            str(manifest["public"]),
            "--witness-anchor-public-key",
            str(anchor_key["public"]),
            "--witness-signer-command",
            _command(script, witness),
            "--witness-manifest-signer-command",
            _command(script, manifest),
            "--witness-anchor-signer-command",
            _command(script, anchor_key),
            "--witness-anchor",
            str(anchor_path),
            "--witness-role-separation-policy",
            "strict",
            "--witness-key-custody-policy",
            "external",
            "--witness-signer-audit-log",
            str(audit_log),
        ]
        rc1, out1, err1 = _invoke(
            args + ["--witness-anchor-bootstrap"], capsys
        )
        assert rc1 == 0, (out1, err1)
        audit_log_before = audit_log.read_bytes()
        witness_before = (primary / "witness.json").read_bytes()
        rc_verify, out_verify, err_verify = _invoke(
            [
                "--verify-only",
                "--out-dir",
                str(primary),
                "--hmac-key",
                SECRET,
                "--witness-public-key",
                str(witness["public"]),
                "--witness-key-custody-policy",
                "external",
                "--witness-signer-audit-preflight-record",
                str(verify_record),
            ],
            capsys,
        )
        assert rc_verify == 0, (out_verify, err_verify)
        assert not verify_record.exists()
        audit_log_before = audit_log.read_bytes()
        witness_before = (primary / "witness.json").read_bytes()
        anchor_doc = json.loads(anchor_path.read_text(encoding="utf-8"))
        anchor_doc["updated_at"] = "2026-12-25T01:02:04Z"
        anchor_path.write_text(
            json.dumps(anchor_doc, ensure_ascii=False, sort_keys=True),
            encoding="utf-8",
        )
        next_index = _advance(audit, state, next_index)
        rc_fail, out_fail, err_fail = _invoke(
            args
            + [
                "--witness-signer-audit-preflight-record",
                str(failed_record),
            ],
            capsys,
        )
    assert rc_fail == 2
    assert out_fail is None
    assert failed_record.name not in (err_fail or "")
    assert "audit binding" in (err_fail or "")
    assert not failed_record.exists()
    assert audit_log.read_bytes() == audit_log_before
    assert (primary / "witness.json").read_bytes() == witness_before
