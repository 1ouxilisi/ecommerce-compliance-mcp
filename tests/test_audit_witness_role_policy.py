"""v0.5.26 严格角色分离密钥策略测试。"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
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
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v526", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)

SECRET = "witness-role-policy-secret"


@pytest.fixture(autouse=True)
def _clean_witness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH", raising=False)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"role-policy-{index}",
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
        "public_pem": public_pem,
        "public_b64": public_b64,
        "key_id": key_id,
    }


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
    state["doc"] = audit.export_checkpoint("role-policy-test")
    return next_index + count


def _invoke(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any] | None, str]:
    rc = collector.main(args)
    captured = capsys.readouterr()
    parsed = json.loads(captured.out) if captured.out.strip() else None
    return rc, parsed, captured.err


def _snapshot(*roots: Path) -> dict[str, str]:
    snapshot: dict[str, str] = {}
    for root in roots:
        if root.is_dir():
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    snapshot[f"{root.name}/{path.relative_to(root)}"] = hashlib.sha256(
                        path.read_bytes()
                    ).hexdigest()
        elif root.is_file():
            snapshot[root.name] = hashlib.sha256(root.read_bytes()).hexdigest()
    return snapshot


def _collect_args(
    base: str,
    primary: Path,
    mirror: Path,
    anchor: Path,
    *,
    signer: dict[str, Any],
    manifest_signer: dict[str, Any],
    anchor_signer: dict[str, Any],
    policy: str | None = None,
    bootstrap: bool = False,
) -> list[str]:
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
        "--witness-signing-key",
        str(signer["private"]),
        "--witness-public-key",
        str(signer["public"]),
        "--witness-manifest-signing-key",
        str(manifest_signer["private"]),
        "--witness-manifest-public-key",
        str(manifest_signer["public"]),
        "--witness-anchor-signing-key",
        str(anchor_signer["private"]),
        "--witness-anchor-public-key",
        str(anchor_signer["public"]),
        "--witness-anchor",
        str(anchor),
        "--witness-history-max-records",
        "2",
    ]
    if policy is not None:
        args += ["--witness-role-separation-policy", policy]
    if bootstrap:
        args.append("--witness-anchor-bootstrap")
    return args


def _setup_history(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    *,
    witness_key: dict[str, Any],
    manifest_key: dict[str, Any],
    anchor_key: dict[str, Any],
    policy: str | None = None,
) -> dict[str, Any]:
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
            args = _collect_args(
                base,
                primary,
                mirror,
                anchor,
                signer=witness_key,
                manifest_signer=manifest_key,
                anchor_signer=anchor_key,
                policy=policy,
                bootstrap=step == 0,
            )
            rc, out, err = _invoke(args, capsys)
            assert rc == 0, (out, err)
            last_out = out
        assert last_out is not None
        return {
            "audit": audit,
            "state": state,
            "next_index": next_index,
            "primary": primary,
            "mirror": mirror,
            "anchor": anchor,
            "last_out": last_out,
        }


def _verify_args(
    env: dict[str, Any],
    witness_key: dict[str, Any],
    manifest_key: dict[str, Any],
    anchor_key: dict[str, Any],
    *,
    policy: str | None = "strict",
) -> list[str]:
    args = [
        "--verify-only",
        "--out-dir",
        str(env["primary"]),
        "--mirror-dir",
        str(env["mirror"]),
        "--hmac-key",
        SECRET,
        "--witness-public-key",
        str(witness_key["public"]),
        "--witness-manifest-public-key",
        str(manifest_key["public"]),
        "--witness-anchor-public-key",
        str(anchor_key["public"]),
        "--witness-anchor",
        str(env["anchor"]),
    ]
    if policy is not None:
        args += ["--witness-role-separation-policy", policy]
    return args


def test_strict_write_and_verify_accept_separated_roles_with_policy_report(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness_key = _make_key(tmp_path, "witness")
    manifest_key = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    env = _setup_history(
        tmp_path,
        capsys,
        witness_key=witness_key,
        manifest_key=manifest_key,
        anchor_key=anchor_key,
        policy="strict",
    )
    summary = env["last_out"]
    assert summary["witness_role_separation_policy"] == "strict"
    assert summary["witness_role_separation_valid"] is True
    assert summary["witness_role_separation_errors"] == []
    witness_summary = summary["witness"]
    assert witness_summary["manifest_signing_key_separated"] is True
    assert witness_summary["anchor_signing_key_separated"] is True
    assert len(
        {
            witness_summary["witness_key_id"],
            witness_summary["history_manifest_signature_key_id"],
            witness_summary["anchor_signature_key_id"],
        }
    ) == 3

    rc, report, err = _invoke(
        _verify_args(env, witness_key, manifest_key, anchor_key, policy="strict"),
        capsys,
    )
    assert rc == 0, err
    assert report is not None and report["valid"] is True
    assert report["witness_role_separation_policy"] == "strict"
    assert report["witness_role_separation_valid"] is True
    assert report["witness_role_separation_errors"] == []
    assert report["witness_history_manifest_signature_key_id"] == manifest_key["key_id"]
    assert report["witness_anchor_signature_key_ids"] == [anchor_key["key_id"]]

    compat_rc, compat_report, compat_err = _invoke(
        _verify_args(env, witness_key, manifest_key, anchor_key, policy=None),
        capsys,
    )
    assert compat_rc == 0, compat_err
    assert compat_report is not None and compat_report["valid"] is True
    assert compat_report["witness_role_separation_policy"] == "compat"
    assert compat_report["witness_role_separation_valid"] is True


def test_strict_policy_cli_requires_explicit_role_keys_and_trust_lists(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness_key = _make_key(tmp_path, "witness")
    manifest_key = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    out_dir = tmp_path / "should_not_exist"
    anchor_path = tmp_path / "anchor.json"
    base = [
        "--url",
        "http://127.0.0.1:1",
        "--api-key",
        "key-admin",
        "--out-dir",
        str(out_dir),
        "--hmac-key",
        SECRET,
        "--witness-role-separation-policy",
        "strict",
    ]

    def run(extra: list[str]) -> tuple[int, dict[str, Any] | None, str]:
        return _invoke(base + extra, capsys)

    common_trust = [
        "--witness-public-key",
        str(witness_key["public"]),
        "--witness-manifest-public-key",
        str(manifest_key["public"]),
        "--witness-anchor-public-key",
        str(anchor_key["public"]),
    ]
    common_keys = [
        "--witness-signing-key",
        str(witness_key["private"]),
        "--witness-manifest-signing-key",
        str(manifest_key["private"]),
    ]

    rc, _, err = run(common_trust + ["--witness-signing-key", str(witness_key["private"])])
    assert rc == 2
    assert "--witness-role-separation-policy strict requires --witness-manifest-signing-key" in err

    rc, _, err = run(
        common_trust
        + common_keys
        + ["--witness-anchor", str(anchor_path), "--witness-anchor-bootstrap"]
    )
    assert rc == 2
    assert (
        "--witness-role-separation-policy strict requires "
        "--witness-anchor-signing-key with --witness-anchor" in err
    )

    rc, _, err = run(
        common_trust
        + [
            "--witness-signing-key",
            str(witness_key["private"]),
            "--witness-manifest-signing-key",
            str(witness_key["private"]),
        ]
    )
    assert rc == 2
    assert "witness and manifest signing keys must be distinct" in err

    rc, _, err = run(
        common_trust
        + [
            "--witness-signing-key",
            str(witness_key["private"]),
            "--witness-manifest-signing-key",
            str(manifest_key["private"]),
            "--witness-anchor-signing-key",
            str(manifest_key["private"]),
            "--witness-anchor",
            str(anchor_path),
            "--witness-anchor-bootstrap",
        ]
    )
    assert rc == 2
    assert "manifest and anchor signing keys must be distinct" in err

    rc, _, err = run(
        [
            "--witness-public-key",
            str(witness_key["public"]),
            "--witness-anchor-public-key",
            str(anchor_key["public"]),
        ]
        + common_keys
    )
    assert rc == 2
    assert "--witness-role-separation-policy strict requires --witness-manifest-public-key" in err

    rc, _, err = run(
        [
            "--witness-public-key",
            str(witness_key["public"]),
            "--witness-manifest-public-key",
            str(manifest_key["public"]),
        ]
        + common_keys
        + [
            "--witness-anchor-signing-key",
            str(anchor_key["private"]),
            "--witness-anchor",
            str(anchor_path),
        ]
    )
    assert rc == 2
    assert (
        "--witness-role-separation-policy strict requires "
        "--witness-anchor-public-key with --witness-anchor" in err
    )

    rc, _, err = run(
        [
            "--witness-manifest-public-key",
            str(manifest_key["public"]),
        ]
        + common_keys
    )
    assert rc == 2
    assert "--witness-role-separation-policy strict requires --witness-public-key" in err

    rc, _, err = _invoke(
        [
            "--verify-only",
            "--out-dir",
            str(tmp_path / "missing_archive"),
            "--witness-role-separation-policy",
            "strict",
            "--witness-public-key",
            str(witness_key["public"]),
        ],
        capsys,
    )
    assert rc == 2
    assert "--witness-role-separation-policy strict requires --witness-manifest-public-key" in err
    assert not out_dir.exists()


def test_strict_verify_rejects_legacy_shared_key_archive(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shared_key = _make_key(tmp_path, "shared")
    env = _setup_history(
        tmp_path,
        capsys,
        witness_key=shared_key,
        manifest_key=shared_key,
        anchor_key=shared_key,
        policy=None,
    )

    compat_rc, compat_report, compat_err = _invoke(
        _verify_args(env, shared_key, shared_key, shared_key, policy=None),
        capsys,
    )
    assert compat_rc == 0, compat_err
    assert compat_report is not None and compat_report["valid"] is True
    assert compat_report["witness_role_separation_policy"] == "compat"
    assert compat_report["witness_role_separation_valid"] is False
    assert any(
        "manifest signing key matches witness signing key" in error
        for error in compat_report["witness_role_separation_errors"]
    )
    assert any(
        "anchor signing key matches witness signing key" in error
        for error in compat_report["witness_role_separation_errors"]
    )

    strict_rc, strict_report, strict_err = _invoke(
        _verify_args(env, shared_key, shared_key, shared_key, policy="strict"),
        capsys,
    )
    assert strict_rc == 1, strict_err
    assert strict_report is not None
    assert strict_report["valid"] is False
    assert strict_report["status"] == "invalid"
    assert strict_report["witness_role_separation_policy"] == "strict"
    assert strict_report["witness_role_separation_valid"] is False
    assert strict_report["witness_verified"] is True
    assert strict_report["witness_history_manifest_signature_verified"] is True
    assert strict_report["witness_anchor_signature_verified"] is True
    assert any(
        "witness role separation: manifest signing key matches witness signing key"
        in error
        for error in strict_report["errors"]
    )
    assert any(
        "witness role separation: anchor signing key matches witness signing key"
        in error
        for error in strict_report["errors"]
    )
    assert any(
        "witness role separation: anchor signing key matches manifest signing key"
        in error
        for error in strict_report["errors"]
    )

    anchor_doc = json.loads(env["anchor"].read_text(encoding="utf-8"))
    with pytest.raises(collector.CheckpointError, match="requires witness manifest public key"):
        collector.verify_archive(
            env["primary"],
            mirror_dirs=[env["mirror"]],
            hmac_key=SECRET,
            witness_public_keys=[shared_key["public_pem"]],
            witness_anchors=[anchor_doc],
            witness_role_separation_policy="strict",
        )


def test_strict_ingest_rejects_key_reuse_and_missing_role_material_with_zero_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness_key = _make_key(tmp_path, "witness")
    manifest_key = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    env = _setup_history(
        tmp_path,
        capsys,
        witness_key=witness_key,
        manifest_key=manifest_key,
        anchor_key=anchor_key,
        policy="strict",
    )
    before = _snapshot(env["primary"], env["mirror"], env["anchor"])
    witness_signer = collector.load_witness_signer(str(witness_key["private"]))
    manifest_signer = collector.load_witness_signer(str(manifest_key["private"]))

    base_kwargs = dict(
        mirror_dirs=[env["mirror"]],
        witness_signer=witness_signer,
        witness_trust_public_keys=[witness_key["public_pem"]],
        witness_manifest_signer=manifest_signer,
        witness_manifest_trust_public_keys=[manifest_key["public_pem"]],
        witness_anchor_signer=manifest_signer,
        witness_anchor_trust_public_keys=[anchor_key["public_pem"]],
        witness_anchor_paths=[str(env["anchor"])],
        witness_role_separation_policy="strict",
    )
    with pytest.raises(
        collector.CheckpointError, match="witness and manifest signing keys must be distinct"
    ):
        collector.ingest_checkpoint(
            env["primary"],
            env["state"]["doc"],
            {},
            **{**base_kwargs, "witness_manifest_signer": witness_signer},
        )
    with pytest.raises(
        collector.CheckpointError, match="witness manifest signing key"
    ):
        collector.ingest_checkpoint(
            env["primary"],
            env["state"]["doc"],
            {},
            **{**base_kwargs, "witness_manifest_signer": None},
        )
    with pytest.raises(
        collector.CheckpointError, match="manifest and anchor signing keys must be distinct"
    ):
        collector.ingest_checkpoint(
            env["primary"],
            env["state"]["doc"],
            {},
            **{**base_kwargs, "witness_manifest_signer": manifest_signer},
        )
    with pytest.raises(
        collector.CheckpointError, match="witness anchor signing key"
    ):
        collector.ingest_checkpoint(
            env["primary"],
            env["state"]["doc"],
            {},
            **{**base_kwargs, "witness_anchor_signer": None},
        )
    with pytest.raises(
        collector.CheckpointError, match="witness manifest trust public key"
    ):
        collector.ingest_checkpoint(
            env["primary"],
            env["state"]["doc"],
            {},
            **{**base_kwargs, "witness_manifest_trust_public_keys": []},
        )
    after = _snapshot(env["primary"], env["mirror"], env["anchor"])
    assert after == before