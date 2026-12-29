"""v0.5.28 签名器公钥钉扎（key pinning）策略测试。"""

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
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v528", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)

SECRET = "signer-pin-test-secret"

SIGNER_SOURCE = r'''
from __future__ import annotations
import base64
import json
import sys
from pathlib import Path
from cryptography.hazmat.primitives import serialization

private_key = serialization.load_pem_private_key(Path(sys.argv[1]).read_bytes(), password=None)
log_path = Path(sys.argv[2]) if len(sys.argv) > 2 else None
request = json.loads(sys.stdin.read())
operation = request.get("operation")
if log_path is not None:
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(operation + "\n")
raw_public = private_key.public_key().public_bytes(
    serialization.Encoding.Raw, serialization.PublicFormat.Raw
)
public_b64 = base64.b64encode(raw_public).decode("ascii")
if operation == "describe":
    print(json.dumps({"protocol_version": 1, "public_key": public_b64}))
elif operation == "sign":
    payload = base64.b64decode(request["payload"])
    signature = private_key.sign(payload)
    print(
        json.dumps(
            {
                "protocol_version": 1,
                "public_key": public_b64,
                "signature": base64.b64encode(signature).decode("ascii"),
            }
        )
    )
else:
    print(json.dumps({"protocol_version": 1, "error": "unknown operation"}))
'''


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"signer-pin-{index}",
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
    }


def _signer_script(tmp_path: Path) -> Path:
    script = tmp_path / "pinned_signer.py"
    script.write_text(SIGNER_SOURCE, encoding="utf-8")
    return script


def _command(script: Path, key: dict[str, Any], log: Path | None = None) -> str:
    parts = [sys.executable, str(script), str(key["private"])]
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
    state["doc"] = audit.export_checkpoint("signer-pin-test")
    return next_index + count


def _invoke(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any] | None, str]:
    rc = collector.main(args)
    captured = capsys.readouterr()
    parsed = json.loads(captured.out) if captured.out.strip() else None
    return rc, parsed, captured.err


def _snapshot(paths: list[Path]) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for root in paths:
        if root.is_file():
            snapshot[str(root)] = hashlib.sha256(root.read_bytes()).hexdigest()
            continue
        if not root.exists():
            continue
        for path in sorted(root.rglob("*")):
            if path.is_file():
                snapshot[f"{root.name}/{path.relative_to(root)}"] = hashlib.sha256(
                    path.read_bytes()
                ).hexdigest()
    return snapshot


def test_pinned_external_signers_strict_external_and_rotation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    manifest1 = _make_key(tmp_path, "manifest1")
    manifest2 = _make_key(tmp_path, "manifest2")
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
            manifest_key = manifest2 if step == 2 else manifest1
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
                str(manifest1["public"]),
                "--witness-manifest-public-key",
                str(manifest2["public"]),
                "--witness-anchor-public-key",
                str(anchor_key["public"]),
                "--witness-signer-command",
                _command(script, witness, log),
                "--witness-manifest-signer-command",
                _command(script, manifest_key, log),
                "--witness-anchor-signer-command",
                _command(script, anchor_key, log),
                "--witness-signer-public-key",
                str(witness["public"]),
                "--witness-manifest-signer-public-key",
                str(manifest1["public"]),
                "--witness-manifest-signer-public-key",
                str(manifest2["public"]),
                "--witness-anchor-signer-public-key",
                str(anchor_key["public"]),
                "--witness-anchor",
                str(anchor),
                "--witness-history-max-records",
                "2",
                "--witness-role-separation-policy",
                "strict",
                "--witness-key-custody-policy",
                "external",
                "--witness-key-pin-policy",
                "pinned",
            ]
            if step == 0:
                args.append("--witness-anchor-bootstrap")
            rc, out, err = _invoke(args, capsys)
            assert rc == 0, (out, err)
            last_out = out

    assert last_out is not None
    assert last_out["witness_role_separation_policy"] == "strict"
    assert last_out["witness_key_custody_policy"] == "external"
    assert last_out["witness_key_pin_policy"] == "pinned"
    w = last_out["witness"]
    assert w["witness_key_id"] == witness["key_id"]
    assert w["history_manifest_signature_key_id"] == manifest2["key_id"]
    assert w["anchor_signature_key_id"] == anchor_key["key_id"]
    assert w["witness_signer_key_pinned"] is True
    assert w["manifest_signer_key_pinned"] is True
    assert w["anchor_signer_key_pinned"] is True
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
            str(manifest1["public"]),
            "--witness-manifest-public-key",
            str(manifest2["public"]),
            "--witness-anchor-public-key",
            str(anchor_key["public"]),
            "--witness-anchor",
            str(anchor),
            "--witness-role-separation-policy",
            "strict",
            "--witness-key-custody-policy",
            "external",
            "--witness-key-pin-policy",
            "pinned",
        ],
        capsys,
    )
    assert verify_rc == 0, verify_err
    assert report is not None and report["valid"] is True
    assert report["witness_role_separation_valid"] is True
    assert report["witness_key_id"] == witness["key_id"]
    assert report["witness_history_manifest_signature_key_id"] == manifest2["key_id"]


def test_pinned_policy_cli_preflight_zero_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    other = _make_key(tmp_path, "other")
    manifest = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    script = _signer_script(tmp_path)
    bad_pin = tmp_path / "bad_public.pem"
    bad_pin.write_text("not-an-ed25519-key", encoding="utf-8")

    def run(extra: list[str], name: str) -> tuple[int, str, Path]:
        out_dir = tmp_path / name
        base = [
            "--url",
            "http://127.0.0.1:1",
            "--api-key",
            "key-admin",
            "--out-dir",
            str(out_dir),
        ]
        rc, _, err = _invoke(base + extra, capsys)
        return rc, err, out_dir

    rc, err, out_dir = run(
        [
            "--witness-key-pin-policy",
            "pinned",
            "--witness-signer-command",
            _command(script, witness),
        ],
        "no_pin",
    )
    assert rc == 2
    assert "--witness-key-pin-policy pinned requires --witness-signer-public-key" in err
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-key-pin-policy",
            "pinned",
            "--witness-signer-command",
            _command(script, other),
            "--witness-signer-public-key",
            str(witness["public"]),
        ],
        "witness_mismatch",
    )
    assert rc == 2
    assert "witness signer public key does not match pinned key" in err
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-key-pin-policy",
            "pinned",
            "--witness-signer-command",
            _command(script, witness),
            "--witness-manifest-signer-command",
            _command(script, manifest),
            "--witness-signer-public-key",
            str(witness["public"]),
        ],
        "manifest_missing_pin",
    )
    assert rc == 2
    assert (
        "--witness-key-pin-policy pinned requires "
        "--witness-manifest-signer-public-key" in err
    )
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-key-pin-policy",
            "pinned",
            "--witness-signer-command",
            _command(script, witness),
            "--witness-manifest-signer-command",
            _command(script, manifest),
            "--witness-anchor-signer-command",
            _command(script, anchor_key),
            "--witness-signer-public-key",
            str(witness["public"]),
            "--witness-manifest-signer-public-key",
            str(manifest["public"]),
            "--witness-anchor",
            str(tmp_path / "anchor.json"),
            "--witness-anchor-bootstrap",
        ],
        "anchor_missing_pin",
    )
    assert rc == 2
    assert (
        "--witness-key-pin-policy pinned requires "
        "--witness-anchor-signer-public-key" in err
    )
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-key-pin-policy",
            "pinned",
            "--witness-signer-public-key",
            str(witness["public"]),
        ],
        "missing_signer",
    )
    assert rc == 2
    assert "--witness-key-pin-policy pinned requires a witness signer" in err
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-key-pin-policy",
            "pinned",
            "--witness-signer-command",
            _command(script, witness),
            "--witness-signer-public-key",
            str(bad_pin),
        ],
        "invalid_pin",
    )
    assert rc == 2
    assert "invalid witness signer public key" in err
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-signer-command",
            _command(script, other),
            "--witness-signer-public-key",
            str(witness["public"]),
        ],
        "any_with_mismatch",
    )
    assert rc == 2
    assert "witness signer public key does not match pinned key" in err
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-key-pin-policy",
            "pinned",
            "--witness-signer-command",
            _command(script, witness),
            "--witness-manifest-signer-command",
            _command(script, manifest),
            "--witness-signer-public-key",
            str(witness["public"]),
            "--witness-manifest-signer-public-key",
            str(other["public"]),
        ],
        "manifest_mismatch",
    )
    assert rc == 2
    assert "manifest signer public key does not match pinned key" in err
    assert not out_dir.exists()


def test_pinned_library_validation_and_normalization(
    tmp_path: Path,
) -> None:
    witness = _make_key(tmp_path, "witness")
    manifest = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    w_signer = collector.load_witness_signer(witness["private"])
    m_signer = collector.load_witness_signer(manifest["private"])
    a_signer = collector.load_witness_signer(anchor_key["private"])
    never = tmp_path / "never"

    with pytest.raises(
        collector.CheckpointError,
        match="--witness-key-pin-policy pinned requires --witness-signer-public-key",
    ):
        collector.ingest_checkpoint(
            never,
            {},
            {},
            witness_signer=w_signer,
            witness_key_pin_policy="pinned",
        )
    with pytest.raises(
        collector.CheckpointError,
        match="witness signer public key does not match pinned key",
    ):
        collector.ingest_checkpoint(
            never,
            {},
            {},
            witness_signer=w_signer,
            witness_key_pin_policy="pinned",
            witness_signer_pin_public_keys=[manifest["public_b64"]],
        )
    with pytest.raises(
        collector.CheckpointError,
        match="requires --witness-manifest-signer-public-key",
    ):
        collector.ingest_checkpoint(
            never,
            {},
            {},
            witness_signer=w_signer,
            witness_manifest_signer=m_signer,
            witness_key_pin_policy="pinned",
            witness_signer_pin_public_keys=[witness["public_b64"]],
        )
    with pytest.raises(
        collector.CheckpointError,
        match="requires --witness-anchor-signer-public-key",
    ):
        collector.ingest_checkpoint(
            never,
            {},
            {},
            witness_signer=w_signer,
            witness_manifest_signer=m_signer,
            witness_anchor_signer=a_signer,
            witness_anchor_paths=[str(tmp_path / "anchor.json")],
            witness_key_pin_policy="pinned",
            witness_signer_pin_public_keys=[witness["public_b64"]],
            witness_manifest_signer_pin_public_keys=[manifest["public_b64"]],
        )
    with pytest.raises(
        collector.CheckpointError,
        match="invalid witness signer public key",
    ):
        collector.ingest_checkpoint(
            never,
            {},
            {},
            witness_signer=w_signer,
            witness_key_pin_policy="pinned",
            witness_signer_pin_public_keys=["not-a-key"],
        )
    with pytest.raises(
        collector.CheckpointError, match="unsupported witness key pin policy"
    ):
        collector._normalize_key_pin_policy("tofu")
    assert collector._normalize_signer_pin_public_keys(
        [witness["public"].read_text(encoding="utf-8"), witness["public_b64"]],
        "witness signer public key",
    ) == [witness["public_b64"]]
    errors, status = collector._evaluate_signer_key_pins(
        w_signer,
        None,
        None,
        anchor_role_active=False,
        witness_pins=[witness["public_b64"]],
        manifest_pins=[],
        anchor_pins=[],
        policy="any",
    )
    assert errors == []
    assert status["witness"] is True
    assert status["manifest"] is True


def test_pinned_external_signer_swap_rejected_zero_write_and_rotation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness1 = _make_key(tmp_path, "witness1")
    witness2 = _make_key(tmp_path, "witness2")
    manifest = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    script = _signer_script(tmp_path)
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    state: dict[str, Any] = {"doc": None}
    _advance(audit, state, 1)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"

    def args_for(witness_key: dict[str, Any], witness_pins: list[dict[str, Any]]) -> list[str]:
        args = [
            "--out-dir",
            str(primary),
            "--mirror-dir",
            str(mirror),
            "--hmac-key",
            SECRET,
            "--witness-public-key",
            str(witness1["public"]),
            "--witness-public-key",
            str(witness2["public"]),
            "--witness-manifest-public-key",
            str(manifest["public"]),
            "--witness-anchor-public-key",
            str(anchor_key["public"]),
            "--witness-signer-command",
            _command(script, witness_key),
            "--witness-manifest-signer-command",
            _command(script, manifest),
            "--witness-anchor-signer-command",
            _command(script, anchor_key),
            "--witness-manifest-signer-public-key",
            str(manifest["public"]),
            "--witness-anchor-signer-public-key",
            str(anchor_key["public"]),
            "--witness-anchor",
            str(anchor),
            "--witness-history-max-records",
            "2",
            "--witness-role-separation-policy",
            "strict",
            "--witness-key-custody-policy",
            "external",
            "--witness-key-pin-policy",
            "pinned",
        ]
        for pin_key in witness_pins:
            args.extend(["--witness-signer-public-key", str(pin_key["public"])])
        return args

    with _serve_checkpoint(_fetch_provider(state)) as base:
        boot = ["--url", base, "--api-key", "key-admin", "--witness-anchor-bootstrap"]
        rc, out, err = _invoke(boot + args_for(witness1, [witness1]), capsys)
        assert rc == 0, (out, err)
        assert out is not None
        assert out["witness_key_pin_policy"] == "pinned"
        assert out["witness"]["witness_signer_key_pinned"] is True
        assert out["witness"]["anchor_signer_key_pinned"] is True

        before = _snapshot([primary, mirror, anchor])
        rc, _, err = _invoke(
            ["--url", base, "--api-key", "key-admin"]
            + args_for(witness2, [witness1]),
            capsys,
        )
        assert rc == 2
        assert "witness signer public key does not match pinned key" in err
        assert _snapshot([primary, mirror, anchor]) == before

        rc, out, err = _invoke(
            ["--url", base, "--api-key", "key-admin"]
            + args_for(witness2, [witness1, witness2]),
            capsys,
        )
        assert rc == 0, (out, err)
        assert out is not None
        assert out["witness_key_pin_policy"] == "pinned"
        assert out["witness"]["witness_key_id"] == witness2["key_id"]
        assert out["witness"]["witness_signer_key_pinned"] is True
        assert out["witness"]["anchor_signer_key_pinned"] is True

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
            str(witness1["public"]),
            "--witness-public-key",
            str(witness2["public"]),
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
            "--witness-key-pin-policy",
            "pinned",
        ],
        capsys,
    )
    assert verify_rc == 0, verify_err
    assert report is not None and report["valid"] is True
    assert report["witness_role_separation_valid"] is True
    assert report["witness_key_id"] == witness2["key_id"]