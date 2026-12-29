"""v0.5.29–v0.5.31 版本化签名钉扎策略清单、防重放状态与跨进程锁测试。"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import subprocess
import sys
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.audit import AuditLog, utc_now

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "fetch_audit_checkpoint.py"
_spec = importlib.util.spec_from_file_location(
    "fetch_audit_checkpoint_v529", SCRIPT_PATH
)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)

SECRET = "pin-bundle-test-secret"


def _make_key(tmp_path: Path, label: str) -> dict[str, Any]:
    private_key = Ed25519PrivateKey.generate()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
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
        "private_key": private_key,
        "private": private_path,
        "public": public_path,
        "public_b64": public_b64,
        "key_id": key_id,
    }


def _utc_text(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _write_bundle(
    tmp_path: Path,
    name: str,
    signer_key: dict[str, Any],
    pins: dict[str, list[str]],
    *,
    policy: str = "pinned",
    issued_at: datetime | None = None,
    not_before: datetime | None = None,
    expires_at: datetime | None = None,
    policy_id: str = "frame-pilot-pins-20261224",
    bundle_seq: Any = 1,
) -> Path:
    now = datetime.now(timezone.utc)
    issued = issued_at or now - timedelta(minutes=5)
    start = not_before or now - timedelta(minutes=1)
    end = expires_at or now + timedelta(days=30)
    bundle: dict[str, Any] = {
        "bundle_version": 1,
        "policy_id": policy_id,
        "key_pin_policy": policy,
        "issued_at": _utc_text(issued),
        "not_before": _utc_text(start),
        "expires_at": _utc_text(end),
        "pins": pins,
        "approval": {"approver": "security", "ticket": "CHG-20261224-01"},
    }
    if bundle_seq is not None:
        bundle["bundle_seq"] = bundle_seq
    signature = signer_key["private_key"].sign(
        collector._pin_bundle_unsigned_bytes(bundle)
    )
    bundle["signature"] = {
        "algorithm": "ed25519",
        "key_id": signer_key["key_id"],
        "public_key": signer_key["public_b64"],
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    path = tmp_path / name
    path.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
    return path


def _invoke(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any] | None, str]:
    rc = collector.main(args)
    captured = capsys.readouterr()
    parsed = json.loads(captured.out) if captured.out.strip() else None
    return rc, parsed, captured.err


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"pin-bundle-{index}",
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


def _snapshot_tree(root: Path) -> dict[str, str]:
    if not root.exists():
        return {}
    snapshot: dict[str, str] = {}
    for item in sorted(root.rglob("*")):
        if item.is_file():
            snapshot[item.relative_to(root).as_posix()] = hashlib.sha256(
                item.read_bytes()
            ).hexdigest()
    return snapshot


@contextmanager
def _serve_checkpoint(doc: dict[str, Any]) -> Iterator[str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.headers.get("X-API-Key") != "key-admin":
                status, payload = 401, {"code": 1004, "msg": "unauthorized"}
            else:
                status, payload = 200, {"code": 0, "msg": "success", "data": doc}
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


def test_signed_pin_bundle_loads_meta_and_normalized_pins(tmp_path: Path) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    manifest = _make_key(tmp_path, "manifest")
    anchor = _make_key(tmp_path, "anchor")
    bundle = _write_bundle(
        tmp_path,
        "pinned-signers.json",
        policy_signer,
        {
            "witness": [witness["public_b64"], witness["public_b64"]],
            "manifest": [manifest["public_b64"]],
            "anchor": [anchor["public"].read_text(encoding="utf-8")],
        },
    )
    loaded = collector._load_signer_pin_bundle(
        bundle,
        trust_public_keys=[policy_signer["public_b64"]],
        now=datetime.now(timezone.utc),
    )
    assert loaded["key_pin_policy"] == "pinned"
    assert loaded["pins"]["witness"] == [witness["public_b64"]]
    assert loaded["pins"]["manifest"] == [manifest["public_b64"]]
    assert loaded["pins"]["anchor"] == [anchor["public_b64"]]
    meta = loaded["meta"]
    assert meta["policy_id"] == "frame-pilot-pins-20261224"
    assert meta["bundle_version"] == 1
    assert meta["bundle_seq"] == 1
    assert meta["key_pin_policy"] == "pinned"
    assert meta["signer_key_id"] == policy_signer["key_id"]
    assert len(meta["bundle_sha256"]) == 64
    assert meta["pin_counts"] == {"witness": 1, "manifest": 1, "anchor": 1}
    assert meta["not_before"] < meta["expires_at"]


def test_pin_bundle_rejects_untrusted_tampered_and_bad_key_id(tmp_path: Path) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    other = _make_key(tmp_path, "other")
    witness = _make_key(tmp_path, "witness")
    bundle_path = _write_bundle(
        tmp_path,
        "pinned-signers.json",
        policy_signer,
        {"witness": [witness["public_b64"]]},
    )
    now = datetime.now(timezone.utc)
    with pytest.raises(collector.CheckpointError, match="is not trusted"):
        collector._load_signer_pin_bundle(
            bundle_path,
            trust_public_keys=[other["public_b64"]],
            now=now,
        )
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    bundle["signature"]["key_id"] = other["key_id"]
    bad_id_path = tmp_path / "bad-key-id.json"
    bad_id_path.write_text(json.dumps(bundle), encoding="utf-8")
    with pytest.raises(collector.CheckpointError, match="key_id does not match"):
        collector._load_signer_pin_bundle(
            bad_id_path,
            trust_public_keys=[policy_signer["public_b64"]],
            now=now,
        )
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    bundle["pins"]["witness"] = [other["public_b64"]]
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(bundle), encoding="utf-8")
    with pytest.raises(
        collector.CheckpointError, match="signature verification failed"
    ):
        collector._load_signer_pin_bundle(
            tampered_path,
            trust_public_keys=[policy_signer["public_b64"]],
            now=now,
        )


def test_pin_bundle_validity_window_and_schema_checks(tmp_path: Path) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    now = datetime.now(timezone.utc)
    pins = {"witness": [witness["public_b64"]]}
    future_path = _write_bundle(
        tmp_path,
        "future.json",
        policy_signer,
        pins,
        not_before=now + timedelta(hours=1),
        expires_at=now + timedelta(hours=2),
    )
    with pytest.raises(collector.CheckpointError, match="not yet valid until"):
        collector._load_signer_pin_bundle(
            future_path,
            trust_public_keys=[policy_signer["public_b64"]],
            now=now,
        )
    expired_path = _write_bundle(
        tmp_path,
        "expired.json",
        policy_signer,
        pins,
        issued_at=now - timedelta(days=2),
        not_before=now - timedelta(days=2),
        expires_at=now - timedelta(minutes=1),
    )
    with pytest.raises(collector.CheckpointError, match="expired at"):
        collector._load_signer_pin_bundle(
            expired_path,
            trust_public_keys=[policy_signer["public_b64"]],
            now=now,
        )
    bad_window_path = _write_bundle(
        tmp_path,
        "bad-window.json",
        policy_signer,
        pins,
        not_before=now + timedelta(hours=1),
        expires_at=now,
    )
    with pytest.raises(
        collector.CheckpointError, match="not_before must be earlier"
    ):
        collector._load_signer_pin_bundle(
            bad_window_path,
            trust_public_keys=[policy_signer["public_b64"]],
            now=now,
        )
    bundle = json.loads(expired_path.read_text(encoding="utf-8"))
    bundle["pins"]["unknown"] = [witness["public_b64"]]
    unknown_path = tmp_path / "unknown-role.json"
    unknown_path.write_text(json.dumps(bundle), encoding="utf-8")
    with pytest.raises(collector.CheckpointError, match="unknown role"):
        collector._load_signer_pin_bundle(
            unknown_path,
            trust_public_keys=[policy_signer["public_b64"]],
            now=now,
        )


def test_pin_bundle_cli_preflight_conflicts_and_zero_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    other_signer = _make_key(tmp_path, "other-policy")
    witness = _make_key(tmp_path, "witness")
    other_witness = _make_key(tmp_path, "other-witness")
    now = datetime.now(timezone.utc)
    bundle = _write_bundle(
        tmp_path,
        "pinned-signers.json",
        policy_signer,
        {"witness": [other_witness["public_b64"]]},
    )
    expired_bundle = _write_bundle(
        tmp_path,
        "expired.json",
        policy_signer,
        {"witness": [witness["public_b64"]]},
        issued_at=now - timedelta(days=2),
        not_before=now - timedelta(days=2),
        expires_at=now - timedelta(hours=1),
    )

    def run(extra: list[str], name: str) -> tuple[int, str, Path]:
        out_dir = tmp_path / name
        args = [
            "--url",
            "http://127.0.0.1:1",
            "--api-key",
            "key-admin",
            "--out-dir",
            str(out_dir),
            "--witness-signing-key",
            str(witness["private"]),
        ] + extra
        rc, _, err = _invoke(args, capsys)
        return rc, err, out_dir

    rc, err, out_dir = run(
        [
            "--witness-signer-pin-file",
            str(bundle),
            "--witness-signer-pin-trust-public-key",
            str(policy_signer["public"]),
        ],
        "mismatch",
    )
    assert rc == 2
    assert "witness signer public key does not match pinned key" in err
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-signer-pin-file",
            str(bundle),
            "--witness-signer-pin-trust-public-key",
            str(policy_signer["public"]),
            "--witness-key-pin-policy",
            "any",
        ],
        "policy_conflict",
    )
    assert rc == 2
    assert "conflicts with --witness-key-pin-policy any" in err
    assert not out_dir.exists()

    rc, err, out_dir = run(
        ["--witness-signer-pin-file", str(bundle)],
        "missing_trust",
    )
    assert rc == 2
    assert "requires at least one --witness-signer-pin-trust-public-key" in err
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-signer-pin-file",
            str(bundle),
            "--witness-signer-pin-trust-public-key",
            str(other_signer["public"]),
        ],
        "untrusted_signer",
    )
    assert rc == 2
    assert "pin bundle signer public key is not trusted" in err
    assert not out_dir.exists()

    rc, err, out_dir = run(
        [
            "--witness-signer-pin-file",
            str(expired_bundle),
            "--witness-signer-pin-trust-public-key",
            str(policy_signer["public"]),
        ],
        "expired",
    )
    assert rc == 2
    assert "pin bundle expired at" in err
    assert not out_dir.exists()


def test_pin_bundle_pinned_collection_summary_and_verify_only_ignores_bundle(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    for index in range(1, 3):
        assert audit.record(_entry(index)) is True
    doc = audit.export_checkpoint("pin-bundle-test")
    bundle = _write_bundle(
        tmp_path,
        "pinned-signers.json",
        policy_signer,
        {"witness": [witness["public_b64"]]},
        policy_id="ops-pin-bundle-20261224",
    )
    primary = tmp_path / "primary"
    with _serve_checkpoint(doc) as base:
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
                "--witness-signing-key",
                str(witness["private"]),
                "--witness-signer-pin-file",
                str(bundle),
                "--witness-signer-pin-trust-public-key",
                str(policy_signer["public"]),
            ],
            capsys,
        )
    assert rc == 0, err
    assert out is not None
    assert out["witness_key_pin_policy"] == "pinned"
    assert out["witness"]["witness_signer_key_pinned"] is True
    meta = out["witness_pin_bundle"]
    assert meta["policy_id"] == "ops-pin-bundle-20261224"
    assert meta["bundle_seq"] == 1
    assert meta["signer_key_id"] == policy_signer["key_id"]
    assert meta["pin_counts"] == {"witness": 1, "manifest": 0, "anchor": 0}
    assert len(meta["bundle_sha256"]) == 64
    state_path = primary / "signer_pin_state.json"
    assert state_path.exists()
    state_doc = json.loads(state_path.read_text(encoding="utf-8"))
    assert state_doc["bundle_seq"] == 1
    assert state_doc["bundle_sha256"] == meta["bundle_sha256"]
    assert out["witness_pin_bundle_state"]["status"] == "initialized"
    assert out["witness_pin_bundle_state"]["path"] == str(state_path)
    lock_path = collector._signer_pin_state_lock_path(state_path)
    assert out["witness_pin_bundle_state"]["lock_path"] == str(lock_path)
    assert out["witness_pin_bundle_state"]["lock_wait_ms"] >= 0
    assert lock_path.exists()

    # verify-only 不读取/校验钉扎清单，即使路径不存在、信任公钥缺失也可离线验签。
    rc, report, err = _invoke(
        [
            "--verify-only",
            "--out-dir",
            str(primary),
            "--hmac-key",
            SECRET,
            "--witness-public-key",
            str(witness["public"]),
            "--witness-signer-pin-file",
            str(tmp_path / "missing-pins.json"),
            "--witness-signer-pin-trust-public-key",
            str(tmp_path / "missing-trust.pem"),
        ],
        capsys,
    )
    assert rc == 0, err
    assert report is not None and report["valid"] is True


def test_pin_bundle_bundle_seq_validation_and_legacy_default(
    tmp_path: Path,
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    pins = {"witness": [witness["public_b64"]]}
    now = datetime.now(timezone.utc)
    for index, bad_seq in enumerate([-1, True, "1", 1.5]):
        bad_path = _write_bundle(
            tmp_path,
            f"bad-seq-{index}.json",
            policy_signer,
            pins,
            bundle_seq=bad_seq,
        )
        with pytest.raises(
            collector.CheckpointError,
            match="bundle_seq must be a non-negative integer",
        ):
            collector._load_signer_pin_bundle(
                bad_path,
                trust_public_keys=[policy_signer["public_b64"]],
                now=now,
            )
    legacy_path = _write_bundle(
        tmp_path, "legacy-no-seq.json", policy_signer, pins, bundle_seq=None
    )
    legacy = collector._load_signer_pin_bundle(
        legacy_path,
        trust_public_keys=[policy_signer["public_b64"]],
        now=now,
    )
    assert legacy["meta"]["bundle_seq"] == 0


def test_pin_bundle_replay_state_lifecycle_and_zero_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    for index in range(1, 4):
        assert audit.record(_entry(index)) is True
    doc = audit.export_checkpoint("pin-bundle-replay-test")
    pins = {"witness": [witness["public_b64"]]}
    bundle_seq1 = _write_bundle(
        tmp_path, "seq1.json", policy_signer, pins,
        policy_id="ops-pins-seq1", bundle_seq=1,
    )
    bundle_seq2 = _write_bundle(
        tmp_path, "seq2.json", policy_signer, pins,
        policy_id="ops-pins-seq2", bundle_seq=2,
    )
    bundle_seq2_div = _write_bundle(
        tmp_path, "seq2-div.json", policy_signer, pins,
        policy_id="ops-pins-seq2-divergent", bundle_seq=2,
    )
    bundle_seq3 = _write_bundle(
        tmp_path, "seq3.json", policy_signer, pins,
        policy_id="ops-pins-seq3", bundle_seq=3,
    )
    primary = tmp_path / "primary"
    state_path = tmp_path / "external-state" / "pin_state.json"

    def run(bundle_path: Path) -> tuple[int, dict[str, Any] | None, str]:
        return _invoke(
            [
                "--url", base,
                "--api-key", "key-admin",
                "--out-dir", str(primary),
                "--hmac-key", SECRET,
                "--witness-public-key", str(witness["public"]),
                "--witness-signing-key", str(witness["private"]),
                "--witness-signer-pin-file", str(bundle_path),
                "--witness-signer-pin-trust-public-key",
                str(policy_signer["public"]),
                "--witness-signer-pin-state", str(state_path),
            ],
            capsys,
        )

    with _serve_checkpoint(doc) as base:
        assert not state_path.exists()
        rc, out, err = run(bundle_seq2)
        assert rc == 0, err
        assert out is not None
        assert out["witness_pin_bundle_state"]["status"] == "initialized"
        assert out["witness_pin_bundle_state"]["bundle_seq"] == 2
        state_text = state_path.read_text(encoding="utf-8")
        state_doc = json.loads(state_text)
        assert state_doc["bundle_seq"] == 2
        assert state_doc["bundle_sha256"] == out["witness_pin_bundle"]["bundle_sha256"]
        archive_snapshot = _snapshot_tree(primary)

        rc, _, err = run(bundle_seq1)
        assert rc == 2
        assert (
            "pin bundle replay detected: bundle_seq 1 is lower than accepted 2"
            in err
        )
        assert _snapshot_tree(primary) == archive_snapshot
        assert state_path.read_text(encoding="utf-8") == state_text

        rc, _, err = run(bundle_seq2_div)
        assert rc == 2
        assert "pin bundle sequence divergence detected at bundle_seq 2" in err
        assert _snapshot_tree(primary) == archive_snapshot
        assert state_path.read_text(encoding="utf-8") == state_text

        rc, out, err = run(bundle_seq3)
        assert rc == 0, err
        assert out is not None
        assert out["witness_pin_bundle_state"]["status"] == "advanced"
        assert out["witness_pin_bundle_state"]["bundle_seq"] == 3
        state_text = state_path.read_text(encoding="utf-8")
        assert json.loads(state_text)["bundle_seq"] == 3

        rc, out, err = run(bundle_seq3)
        assert rc == 0, err
        assert out is not None
        assert out["witness_pin_bundle_state"]["status"] == "unchanged"
        assert state_path.read_text(encoding="utf-8") == state_text


def test_pin_bundle_corrupt_state_fails_closed_without_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    bundle = _write_bundle(
        tmp_path,
        "seq.json",
        policy_signer,
        {"witness": [witness["public_b64"]]},
        bundle_seq=4,
    )
    state_path = tmp_path / "pin_state.json"
    state_path.write_text("{not-json", encoding="utf-8")
    out_dir = tmp_path / "never-created"
    rc, _, err = _invoke(
        [
            "--url", "http://127.0.0.1:1",
            "--api-key", "key-admin",
            "--out-dir", str(out_dir),
            "--witness-signing-key", str(witness["private"]),
            "--witness-signer-pin-file", str(bundle),
            "--witness-signer-pin-trust-public-key",
            str(policy_signer["public"]),
            "--witness-signer-pin-state", str(state_path),
        ],
        capsys,
    )
    assert rc == 2
    assert "invalid pin bundle state JSON" in err
    assert not out_dir.exists()
    assert state_path.read_text(encoding="utf-8") == "{not-json"


def test_merge_signer_pin_lists_preserves_order_and_dedupes() -> None:
    assert collector._merge_signer_pin_lists(["a", "b"], ["b", "c"]) == [
        "a",
        "b",
        "c",
    ]
    assert collector._merge_signer_pin_lists([], ["x"]) == ["x"]
    assert collector._merge_signer_pin_lists(["x"], []) == ["x"]


def test_pin_bundle_state_lock_cross_process_timeout_and_release(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    bundle = _write_bundle(
        tmp_path,
        "seq.json",
        policy_signer,
        {"witness": [witness["public_b64"]]},
        bundle_seq=2,
    )
    state_path = tmp_path / "external-state" / "pin_state.json"
    lock_path = collector._signer_pin_state_lock_path(state_path)
    holder_code = (
        "import importlib.util, sys, time\n"
        "spec = importlib.util.spec_from_file_location('lock_helper', sys.argv[1])\n"
        "mod = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(mod)\n"
        "lock = mod._acquire_signer_pin_state_lock(sys.argv[2], timeout=5)\n"
        "print('LOCKED', flush=True)\n"
        "time.sleep(1.2)\n"
        "mod._release_signer_pin_state_lock(lock)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", holder_code, str(SCRIPT_PATH), str(state_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None and proc.stderr is not None
        assert proc.stdout.readline().strip() == "LOCKED", proc.stderr.read()
        with pytest.raises(
            collector.CheckpointError,
            match="timed out waiting for pin bundle state lock",
        ):
            collector._acquire_signer_pin_state_lock(state_path, timeout=0.1)
        out_dir = tmp_path / "never-created"
        rc, _, err = _invoke(
            [
                "--url", "http://127.0.0.1:1",
                "--api-key", "key-admin",
                "--out-dir", str(out_dir),
                "--witness-signing-key", str(witness["private"]),
                "--witness-signer-pin-file", str(bundle),
                "--witness-signer-pin-trust-public-key",
                str(policy_signer["public"]),
                "--witness-signer-pin-state", str(state_path),
                "--witness-signer-pin-state-lock-timeout", "0",
            ],
            capsys,
        )
        assert rc == 2
        assert "timed out waiting for pin bundle state lock after 0s" in err
        assert not out_dir.exists()
        proc.wait(timeout=5)
        assert proc.returncode == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
    lock = collector._acquire_signer_pin_state_lock(state_path, timeout=1)
    try:
        assert lock["path"] == lock_path
        assert lock_path.exists()
    finally:
        collector._release_signer_pin_state_lock(lock)
    assert lock_path.exists()


def test_pin_bundle_lock_recheck_rejects_state_advanced_after_preflight(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    assert audit.record(_entry(1)) is True
    doc = audit.export_checkpoint("pin-bundle-lock-recheck")
    pins = {"witness": [witness["public_b64"]]}
    bundle_seq2 = _write_bundle(
        tmp_path, "seq2.json", policy_signer, pins,
        policy_id="ops-pins-seq2", bundle_seq=2,
    )
    bundle_seq2_div = _write_bundle(
        tmp_path, "seq2-div.json", policy_signer, pins,
        policy_id="ops-pins-seq2-div", bundle_seq=2,
    )
    primary = tmp_path / "primary"
    state_path = tmp_path / "external-state" / "pin_state.json"
    base_args = [
        "--api-key", "key-admin",
        "--out-dir", str(primary),
        "--hmac-key", SECRET,
        "--witness-public-key", str(witness["public"]),
        "--witness-signing-key", str(witness["private"]),
        "--witness-signer-pin-trust-public-key",
        str(policy_signer["public"]),
        "--witness-signer-pin-state", str(state_path),
    ]
    with _serve_checkpoint(doc) as base:
        rc, out, err = _invoke(
            base_args
            + ["--url", base, "--witness-signer-pin-file", str(bundle_seq2)],
            capsys,
        )
        assert rc == 0, err
        assert out is not None
        assert out["witness_pin_bundle_state"]["status"] == "initialized"
        snapshot = _snapshot_tree(primary)
        state_text = state_path.read_text(encoding="utf-8")
        original_loader = collector._load_signer_pin_state
        calls = {"count": 0}

        def fake_loader(path: Path) -> dict[str, Any] | None:
            calls["count"] += 1
            if calls["count"] == 1:
                return None
            return original_loader(path)

        monkeypatch.setattr(collector, "_load_signer_pin_state", fake_loader)
        rc, _, err = _invoke(
            base_args
            + [
                "--url", "http://127.0.0.1:1",
                "--witness-signer-pin-file", str(bundle_seq2_div),
            ],
            capsys,
        )
    assert rc == 2
    assert "pin bundle sequence divergence detected at bundle_seq 2" in err
    assert calls["count"] == 2
    assert _snapshot_tree(primary) == snapshot
    assert state_path.read_text(encoding="utf-8") == state_text


def test_pin_bundle_state_lock_released_after_fetch_failure(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    bundle = _write_bundle(
        tmp_path,
        "seq.json",
        policy_signer,
        {"witness": [witness["public_b64"]]},
        bundle_seq=5,
    )
    state_path = tmp_path / "external-state" / "pin_state.json"
    out_dir = tmp_path / "primary"
    rc, out, _ = _invoke(
        [
            "--url", "http://127.0.0.1:1",
            "--api-key", "key-admin",
            "--timeout", "0.2",
            "--out-dir", str(out_dir),
            "--witness-signing-key", str(witness["private"]),
            "--witness-signer-pin-file", str(bundle),
            "--witness-signer-pin-trust-public-key",
            str(policy_signer["public"]),
            "--witness-signer-pin-state", str(state_path),
            "--witness-signer-pin-state-lock-timeout", "0",
        ],
        capsys,
    )
    assert rc == 1
    assert out is not None and out["status"] == "error"
    assert not state_path.exists()
    lock = collector._acquire_signer_pin_state_lock(state_path, timeout=0)
    collector._release_signer_pin_state_lock(lock)


def test_pin_bundle_state_lock_timeout_argument_validation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness = _make_key(tmp_path, "witness")
    for index, bad in enumerate(["-1", "nan", "inf", "abc"]):
        out_dir = tmp_path / f"never-created-{index}"
        rc, _, err = _invoke(
            [
                "--url", "http://127.0.0.1:1",
                "--api-key", "key-admin",
                "--out-dir", str(out_dir),
                "--witness-signing-key", str(witness["private"]),
                "--witness-signer-pin-state-lock-timeout", bad,
            ],
            capsys,
        )
        assert rc == 2
        assert (
            "--witness-signer-pin-state-lock-timeout must be a non-negative number"
            in err
        )
        assert not out_dir.exists()

def _valid_witness_doc_with_binding(
    *, seq: int = 2, sha: str = "a" * 64
) -> dict[str, Any]:
    return {
        "witness_version": 2,
        "witness_seq": 1,
        "prev_witness_hash": "0" * 64,
        "witnessed_at": "2026-12-24T00:00:00Z",
        "witness_key_id": "ed25519:" + "a" * 16,
        "witness_public_key": "public-key-b64",
        "archive_version": 1,
        "archive_seq": 1,
        "file": "checkpoint_00000001.json",
        "sha256": "b" * 64,
        "prev_hash": "c" * 64,
        "entry_hash": "d" * 64,
        "saved_at": "2026-12-24T00:00:00Z",
        "signature": "signature-b64",
        "signer_pin_bundle_version": 1,
        "signer_pin_bundle_seq": seq,
        "signer_pin_bundle_sha256": sha,
        "signer_pin_bundle_policy_id": "ops-pins-seq2",
        "signer_pin_bundle_signer_key_id": "ed25519:" + "b" * 16,
    }


def test_witness_pin_bundle_field_validation_and_history_monotonicity() -> None:
    doc = _valid_witness_doc_with_binding()
    meta = collector._validate_witness_structure(doc)
    assert meta["signer_pin_bundle"]["bundle_seq"] == 2
    assert meta["signer_pin_bundle"]["bundle_sha256"] == "a" * 64

    no_binding = dict(doc)
    for field in collector.WITNESS_PIN_BUNDLE_FIELDS:
        no_binding.pop(field)
    assert "signer_pin_bundle" not in collector._validate_witness_structure(no_binding)

    cases = [
        ("signer_pin_bundle_policy_id", "witness signer_pin_bundle_policy_id missing"),
        ("signer_pin_bundle_version", "unsupported witness signer_pin_bundle_version"),
        ("signer_pin_bundle_seq", "witness signer_pin_bundle_seq must be a non-negative integer"),
        ("signer_pin_bundle_sha256", "witness signer_pin_bundle_sha256 must be 64 lowercase hex"),
        ("signer_pin_bundle_signer_key_id", "witness signer_pin_bundle_signer_key_id malformed"),
    ]
    for field, pattern in cases:
        broken = dict(doc)
        if field == "signer_pin_bundle_policy_id":
            broken.pop(field)
        elif field == "signer_pin_bundle_version":
            broken[field] = 2
        elif field == "signer_pin_bundle_seq":
            broken[field] = True
        elif field == "signer_pin_bundle_sha256":
            broken[field] = "A" * 64
        else:
            broken[field] = "bad key id!"
        with pytest.raises(collector.CheckpointError, match=pattern):
            collector._validate_witness_structure(broken)

    for bad_seq in [-1, "2", 1.5, None]:
        broken = dict(doc)
        broken["signer_pin_bundle_seq"] = bad_seq
        with pytest.raises(
            collector.CheckpointError,
            match="witness signer_pin_bundle_seq must be a non-negative integer",
        ):
            collector._validate_witness_structure(broken)

    rec2 = _valid_witness_doc_with_binding(seq=2, sha="a" * 64)
    rec5 = _valid_witness_doc_with_binding(seq=5, sha="b" * 64)
    rec3 = _valid_witness_doc_with_binding(seq=3, sha="c" * 64)
    assert collector._witness_pin_bundle_history_errors([rec2, rec5, rec3]) == [
        "witness history signer_pin_bundle_seq rollback detected at "
        "witness_seq 1: 3 < 5"
    ]
    rec5_div = _valid_witness_doc_with_binding(seq=5, sha="d" * 64)
    assert collector._witness_pin_bundle_history_errors([rec5, rec5_div]) == [
        "witness history signer_pin_bundle sequence divergence detected at "
        "witness_seq 1: bundle_seq 5"
    ]
    assert collector._witness_pin_bundle_history_errors([rec2, rec5, rec5]) == []


def test_witness_binds_pin_bundle_and_rejects_replay_after_state_loss_or_rollback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    for index in range(1, 4):
        assert audit.record(_entry(index)) is True
    doc = audit.export_checkpoint("pin-bundle-witness-binding")
    pins = {"witness": [witness["public_b64"]]}
    bundle_seq1 = _write_bundle(
        tmp_path, "seq1.json", policy_signer, pins,
        policy_id="ops-pins-seq1", bundle_seq=1,
    )
    bundle_seq2 = _write_bundle(
        tmp_path, "seq2.json", policy_signer, pins,
        policy_id="ops-pins-seq2", bundle_seq=2,
    )
    bundle_seq2_div = _write_bundle(
        tmp_path, "seq2-div.json", policy_signer, pins,
        policy_id="ops-pins-seq2-div", bundle_seq=2,
    )
    bundle_seq3 = _write_bundle(
        tmp_path, "seq3.json", policy_signer, pins,
        policy_id="ops-pins-seq3", bundle_seq=3,
    )
    primary = tmp_path / "primary"
    state_path = tmp_path / "state" / "pin_state.json"

    def run(bundle_path: Path) -> tuple[int, dict[str, Any] | None, str]:
        return _invoke(
            [
                "--url", base,
                "--api-key", "key-admin",
                "--out-dir", str(primary),
                "--hmac-key", SECRET,
                "--witness-public-key", str(witness["public"]),
                "--witness-signing-key", str(witness["private"]),
                "--witness-signer-pin-file", str(bundle_path),
                "--witness-signer-pin-trust-public-key",
                str(policy_signer["public"]),
                "--witness-signer-pin-state", str(state_path),
            ],
            capsys,
        )

    with _serve_checkpoint(doc) as base:
        rc, out, err = run(bundle_seq2)
        assert rc == 0, err
        assert out is not None
        meta = out["witness_pin_bundle"]
        assert out["witness"]["signer_pin_bundle_bound"] is True
        assert out["witness"]["signer_pin_bundle_seq"] == 2
        assert out["witness"]["signer_pin_bundle_sha256"] == meta["bundle_sha256"]
        assert out["witness"]["signer_pin_bundle_policy_id"] == "ops-pins-seq2"
        state_summary = out["witness_pin_bundle_state"]
        assert state_summary["status"] == "initialized"
        assert state_summary["witness_binding_status"] is None
        assert state_summary["witness_bound_bundle_seq"] is None

        witness_doc = json.loads(
            (primary / "witness.json").read_text(encoding="utf-8")
        )
        assert witness_doc["signer_pin_bundle_seq"] == 2
        assert witness_doc["signer_pin_bundle_sha256"] == meta["bundle_sha256"]
        assert witness_doc["signer_pin_bundle_signer_key_id"] == policy_signer["key_id"]
        verified = collector.verify_witness_document(
            witness_doc,
            public_keys=[witness["public_b64"]],
        )
        assert verified["signer_pin_bundle"]["bundle_seq"] == 2
        assert verified["signer_pin_bundle"]["policy_id"] == "ops-pins-seq2"

        rc, report, err = _invoke(
            [
                "--verify-only",
                "--out-dir", str(primary),
                "--hmac-key", SECRET,
                "--witness-public-key", str(witness["public"]),
            ],
            capsys,
        )
        assert rc == 0, err
        assert report is not None and report["valid"] is True

        archive_snapshot = _snapshot_tree(primary)
        state_seq2_text = state_path.read_text(encoding="utf-8")
        state_path.unlink()
        rc, _, err = run(bundle_seq1)
        assert rc == 2
        assert (
            "pin bundle replay detected: bundle_seq 1 is lower than witnessed 2"
            in err
        )
        assert _snapshot_tree(primary) == archive_snapshot
        assert not state_path.exists()

        rc, _, err = run(bundle_seq2_div)
        assert rc == 2
        assert (
            "pin bundle sequence divergence detected at bundle_seq 2 against witnessed binding"
            in err
        )
        assert _snapshot_tree(primary) == archive_snapshot
        assert not state_path.exists()

        rc, out, err = run(bundle_seq2)
        assert rc == 0, err
        assert out is not None
        assert out["witness_pin_bundle_state"]["status"] == "initialized"
        assert out["witness_pin_bundle_state"]["witness_binding_status"] == "matched"
        assert out["witness_pin_bundle_state"]["witness_bound_bundle_seq"] == 2
        assert out["witness"]["signer_pin_bundle_seq"] == 2
        assert out["witness"]["witness_seq"] == 2
        assert state_path.exists()

        rc, out, err = run(bundle_seq3)
        assert rc == 0, err
        assert out is not None
        assert out["witness_pin_bundle_state"]["status"] == "advanced"
        assert out["witness_pin_bundle_state"]["witness_binding_status"] == "advanced"
        assert out["witness_pin_bundle_state"]["witness_bound_bundle_seq"] == 2
        assert out["witness"]["signer_pin_bundle_seq"] == 3
        assert out["witness"]["witness_seq"] == 3
        archive_snapshot = _snapshot_tree(primary)

        state_path.write_text(state_seq2_text, encoding="utf-8")
        state_rollback_text = state_path.read_text(encoding="utf-8")
        rc, _, err = run(bundle_seq2)
        assert rc == 2
        assert (
            "pin bundle replay detected: bundle_seq 2 is lower than witnessed 3"
            in err
        )
        assert _snapshot_tree(primary) == archive_snapshot
        assert state_path.read_text(encoding="utf-8") == state_rollback_text


def test_verify_only_detects_rolled_back_witness_pin_bundle_binding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    policy_signer = _make_key(tmp_path, "policy")
    witness = _make_key(tmp_path, "witness")
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    assert audit.record(_entry(1)) is True
    assert audit.record(_entry(2)) is True
    doc = audit.export_checkpoint("pin-bundle-witness-history")
    pins = {"witness": [witness["public_b64"]]}
    bundle_seq2 = _write_bundle(
        tmp_path, "seq2.json", policy_signer, pins,
        policy_id="ops-pins-seq2", bundle_seq=2,
    )
    bundle_seq3 = _write_bundle(
        tmp_path, "seq3.json", policy_signer, pins,
        policy_id="ops-pins-seq3", bundle_seq=3,
    )
    primary = tmp_path / "primary"
    base_args = [
        "--api-key", "key-admin",
        "--out-dir", str(primary),
        "--hmac-key", SECRET,
        "--witness-public-key", str(witness["public"]),
        "--witness-signing-key", str(witness["private"]),
        "--witness-signer-pin-trust-public-key",
        str(policy_signer["public"]),
    ]
    with _serve_checkpoint(doc) as base:
        for bundle in (bundle_seq2, bundle_seq3):
            rc, _, err = _invoke(
                base_args
                + ["--url", base, "--witness-signer-pin-file", str(bundle)],
                capsys,
            )
            assert rc == 0, err

    history_path = primary / "witness_history.jsonl"
    history = [
        json.loads(line)
        for line in history_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert [rec["signer_pin_bundle_seq"] for rec in history] == [2, 3]
    rolled = dict(history[-1])
    rolled["signer_pin_bundle_seq"] = 1
    rolled.pop("signature", None)
    signature = witness["private_key"].sign(
        collector._canonical_json(rolled).encode("utf-8")
    )
    rolled["signature"] = base64.b64encode(signature).decode("ascii")
    history[-1] = rolled
    history_path.write_bytes(
        b"".join(collector._serialize_witness(rec) for rec in history)
    )
    (primary / "witness.json").write_bytes(collector._serialize_witness(rolled))

    rc, report, err = _invoke(
        [
            "--verify-only",
            "--out-dir", str(primary),
            "--hmac-key", SECRET,
            "--witness-public-key", str(witness["public"]),
        ],
        capsys,
    )
    assert rc == 1, err
    assert report is not None and report["valid"] is False
    report_text = json.dumps(report, ensure_ascii=False)
    assert "witness history signer_pin_bundle_seq rollback detected" in report_text
