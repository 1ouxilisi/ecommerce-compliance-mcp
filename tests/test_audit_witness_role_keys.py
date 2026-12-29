"""v0.5.25 见证 / 历史清单 / 外部锚点角色分离签名密钥与信任隔离测试。"""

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
_spec = importlib.util.spec_from_file_location("fetch_audit_checkpoint_v525", SCRIPT_PATH)
assert _spec is not None and _spec.loader is not None
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)

SECRET = "witness-role-keys-secret"


@pytest.fixture(autouse=True)
def _clean_witness_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_WITNESS_SIGNING_KEY_PATH", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH", raising=False)
    monkeypatch.delenv("AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH", raising=False)


def _entry(index: int) -> dict[str, Any]:
    return {
        "ts": utc_now(),
        "request_id": f"witness-role-{index}",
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
    state["doc"] = audit.export_checkpoint("witness-role-test")
    return next_index + count


def _collect_args(
    base: str,
    primary: Path,
    mirror: Path,
    anchor: Path,
    *,
    signer: dict[str, Any],
    witness_public_keys: list[dict[str, Any]],
    manifest_signer: dict[str, Any] | None = None,
    anchor_signer: dict[str, Any] | None = None,
    manifest_public_keys: list[dict[str, Any]] | None = None,
    anchor_public_keys: list[dict[str, Any]] | None = None,
    revoked_key_ids: list[str] | None = None,
    max_records: int = 2,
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
        "--witness-anchor",
        str(anchor),
        "--witness-history-max-records",
        str(max_records),
    ]
    for item in witness_public_keys:
        args += ["--witness-public-key", str(item["public"])]
    if manifest_signer is not None:
        args += ["--witness-manifest-signing-key", str(manifest_signer["private"])]
    if anchor_signer is not None:
        args += ["--witness-anchor-signing-key", str(anchor_signer["private"])]
    for item in manifest_public_keys or []:
        args += ["--witness-manifest-public-key", str(item["public"])]
    for item in anchor_public_keys or []:
        args += ["--witness-anchor-public-key", str(item["public"])]
    for key_id in revoked_key_ids or []:
        args += ["--witness-revoked-key-id", key_id]
    if bootstrap:
        args.append("--witness-anchor-bootstrap")
    return args


def _invoke(
    args: list[str], capsys: pytest.CaptureFixture[str]
) -> tuple[int, dict[str, Any] | None, str]:
    rc = collector.main(args)
    captured = capsys.readouterr()
    parsed = json.loads(captured.out) if captured.out.strip() else None
    return rc, parsed, captured.err


def _setup_history(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    *,
    signer: dict[str, Any],
    manifest_signer: dict[str, Any] | None = None,
    anchor_signer: dict[str, Any] | None = None,
    max_records: int = 2,
) -> dict[str, Any]:
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    state: dict[str, Any] = {"doc": None}
    next_index = _advance(audit, state, 1)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    all_public = [signer]
    if manifest_signer is not None:
        all_public.append(manifest_signer)
    if anchor_signer is not None:
        all_public.append(anchor_signer)
    with _serve_checkpoint(_fetch_provider(state)) as base:
        for step in range(3):
            if step:
                next_index = _advance(audit, state, next_index)
            args = _collect_args(
                base,
                primary,
                mirror,
                anchor,
                signer=signer,
                manifest_signer=manifest_signer,
                anchor_signer=anchor_signer,
                witness_public_keys=[signer],
                manifest_public_keys=(
                    None if manifest_signer is None else [manifest_signer]
                ),
                anchor_public_keys=None if anchor_signer is None else [anchor_signer],
                max_records=max_records,
                bootstrap=step == 0,
            )
            rc, out, err = _invoke(args, capsys)
            assert rc == 0, (out, err)
            last_out = out
        return {
            "audit": audit,
            "state": state,
            "next_index": next_index,
            "primary": primary,
            "mirror": mirror,
            "anchor": anchor,
            "last_out": last_out,
            "all_public": all_public,
        }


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


def test_role_separated_signing_keys_and_verify_trust_isolation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness_key = _make_key(tmp_path, "witness")
    manifest_key = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    env = _setup_history(
        tmp_path,
        capsys,
        signer=witness_key,
        manifest_signer=manifest_key,
        anchor_signer=anchor_key,
    )
    witness_summary = env["last_out"]["witness"]
    assert witness_summary["history_manifest_present"] is True
    assert witness_summary["witness_key_id"] == witness_key["key_id"]
    assert (
        witness_summary["history_manifest_signature_key_id"]
        == manifest_key["key_id"]
    )
    assert witness_summary["anchor_signature_key_id"] == anchor_key["key_id"]
    assert witness_summary["manifest_signing_key_separated"] is True
    assert witness_summary["anchor_signing_key_separated"] is True
    assert len(
        {
            witness_summary["witness_key_id"],
            witness_summary["history_manifest_signature_key_id"],
            witness_summary["anchor_signature_key_id"],
        }
    ) == 3

    scan = collector._scan_archive(env["primary"])
    assert scan["witness"]["witness_key_id"] == witness_key["key_id"]
    assert scan["history_manifest_sig"]["witness_key_id"] == manifest_key["key_id"]
    anchor_doc = json.loads(env["anchor"].read_text(encoding="utf-8"))
    assert anchor_doc["witness_key_id"] == anchor_key["key_id"]

    common = dict(
        mirror_dirs=[env["mirror"]],
        hmac_key=SECRET,
        witness_anchors=[anchor_doc],
    )
    report = collector.verify_archive(
        env["primary"],
        witness_public_keys=[witness_key["public_pem"]],
        witness_manifest_public_keys=[manifest_key["public_pem"]],
        witness_anchor_public_keys=[anchor_key["public_pem"]],
        **common,
    )
    assert report["valid"] is True, report["errors"]
    assert report["witness_verified"] is True
    assert report["witness_history_manifest_signature_verified"] is True
    assert report["witness_anchor_signature_verified"] is True
    assert (
        report["witness_history_manifest_signature_key_id"]
        == manifest_key["key_id"]
    )
    assert report["witness_anchor_signature_key_ids"] == [anchor_key["key_id"]]

    # 仅提供共享 witness 公钥时，清单与锚点角色密钥不被回退信任
    shared_only = collector.verify_archive(
        env["primary"],
        witness_public_keys=[witness_key["public_pem"]],
        **common,
    )
    assert shared_only["valid"] is False
    assert shared_only["witness_history_verified"] is True
    assert not any(
        "witness attestation" in error or "witness history entry" in error
        for error in shared_only["errors"]
    )
    assert shared_only["witness_history_manifest_signature_verified"] is False
    assert shared_only["witness_anchor_signature_verified"] is False
    assert any(
        "witness history manifest signature" in error for error in shared_only["errors"]
    )
    assert any("witness anchor 1" in error for error in shared_only["errors"])

    # 即使把三把公钥都塞进共享 witness 列表，显式角色列表仍严格隔离
    all_keys = [
        witness_key["public_pem"],
        manifest_key["public_pem"],
        anchor_key["public_pem"],
    ]
    wrong_manifest = collector.verify_archive(
        env["primary"],
        witness_public_keys=all_keys,
        witness_manifest_public_keys=[witness_key["public_pem"]],
        witness_anchor_public_keys=[anchor_key["public_pem"]],
        **common,
    )
    assert wrong_manifest["valid"] is False
    assert wrong_manifest["witness_history_manifest_signature_verified"] is False
    assert any(
        "witness history manifest signature" in error
        for error in wrong_manifest["errors"]
    )

    # 角色之间同样不能互相借用：清单信任锚点公钥、锚点信任清单公钥均失败
    swapped = collector.verify_archive(
        env["primary"],
        witness_public_keys=[witness_key["public_pem"]],
        witness_manifest_public_keys=[anchor_key["public_pem"]],
        witness_anchor_public_keys=[manifest_key["public_pem"]],
        **common,
    )
    assert swapped["valid"] is False
    assert swapped["witness_history_manifest_signature_verified"] is False
    assert swapped["witness_anchor_signature_verified"] is False
    assert any(
        "witness history manifest signature" in error for error in swapped["errors"]
    )
    assert any("witness anchor 1" in error for error in swapped["errors"])


def test_shared_witness_key_fallback_keeps_legacy_behavior(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness_key = _make_key(tmp_path, "witness")
    env = _setup_history(tmp_path, capsys, signer=witness_key)
    summary = env["last_out"]["witness"]
    assert summary["witness_key_id"] == witness_key["key_id"]
    assert summary["history_manifest_signature_key_id"] == witness_key["key_id"]
    assert summary["anchor_signature_key_id"] == witness_key["key_id"]
    assert summary["manifest_signing_key_separated"] is False
    assert summary["anchor_signing_key_separated"] is False
    anchor_doc = json.loads(env["anchor"].read_text(encoding="utf-8"))
    report = collector.verify_archive(
        env["primary"],
        mirror_dirs=[env["mirror"]],
        hmac_key=SECRET,
        witness_public_keys=[witness_key["public_pem"]],
        witness_anchors=[anchor_doc],
    )
    assert report["valid"] is True, report["errors"]
    assert report["witness_history_manifest_signature_verified"] is True
    assert report["witness_anchor_signature_verified"] is True


def test_role_signing_key_env_and_requires_witness_signing_key(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    witness_key = _make_key(tmp_path, "witness")
    anchor_key = _make_key(tmp_path, "anchor")
    monkeypatch.setenv(
        "AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH", str(anchor_key["private"])
    )
    monkeypatch.setenv(
        "AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH", str(anchor_key["private"])
    )
    audit = AuditLog(str(tmp_path / "audit.jsonl"), hmac_key=SECRET)
    state: dict[str, Any] = {"doc": None}
    _advance(audit, state, 1)
    primary = tmp_path / "primary"
    mirror = tmp_path / "mirror"
    anchor = tmp_path / "anchor.json"
    with _serve_checkpoint(_fetch_provider(state)) as base:
        missing_witness = [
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
            "--witness-anchor",
            str(anchor),
            "--witness-anchor-bootstrap",
        ]
        rc, _, err = _invoke(missing_witness, capsys)
        assert rc == 2
        assert "--witness-manifest-signing-key requires --witness-signing-key" in err
        assert not primary.exists()

        # 仅通过环境变量提供锚点角色私钥时也应真正用于锚点签名
        monkeypatch.delenv("AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH")
        args = _collect_args(
            base,
            primary,
            mirror,
            anchor,
            signer=witness_key,
            witness_public_keys=[witness_key],
            bootstrap=True,
            max_records=0,
        )
        rc, out, err = _invoke(args, capsys)
        assert rc == 0, (out, err)
        summary = out["witness"]
        assert summary["witness_key_id"] == witness_key["key_id"]
        assert summary["anchor_signature_key_id"] == anchor_key["key_id"]
        assert summary["anchor_signing_key_separated"] is True


def test_revoked_role_signing_keys_fail_before_any_write(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness_key = _make_key(tmp_path, "witness")
    manifest_key = _make_key(tmp_path, "manifest")
    anchor_key = _make_key(tmp_path, "anchor")
    env = _setup_history(
        tmp_path,
        capsys,
        signer=witness_key,
        manifest_signer=manifest_key,
        anchor_signer=anchor_key,
    )
    _advance(env["audit"], env["state"], env["next_index"])
    before = _snapshot(env["primary"], env["mirror"], env["anchor"])
    cases = [
        (manifest_key, "witness history manifest signing key revoked"),
        (anchor_key, "witness anchor signing key revoked"),
        (witness_key, "witness signing key revoked"),
    ]
    with _serve_checkpoint(_fetch_provider(env["state"])) as base:
        for revoked_key, expected in cases:
            args = _collect_args(
                base,
                env["primary"],
                env["mirror"],
                env["anchor"],
                signer=witness_key,
                manifest_signer=manifest_key,
                anchor_signer=anchor_key,
                witness_public_keys=[witness_key],
                manifest_public_keys=[manifest_key],
                anchor_public_keys=[anchor_key],
                revoked_key_ids=[revoked_key["key_id"]],
            )
            rc, out, err = _invoke(args, capsys)
            assert rc == 1, (out, err)
            assert out is not None and expected in out["error"]
            assert _snapshot(env["primary"], env["mirror"], env["anchor"]) == before


def test_role_key_rotation_rejects_wrong_role_trust_with_zero_writes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    witness1 = _make_key(tmp_path, "witness1")
    manifest1 = _make_key(tmp_path, "manifest1")
    anchor1 = _make_key(tmp_path, "anchor1")
    env = _setup_history(
        tmp_path,
        capsys,
        signer=witness1,
        manifest_signer=manifest1,
        anchor_signer=anchor1,
    )
    witness2 = _make_key(tmp_path, "witness2")
    manifest2 = _make_key(tmp_path, "manifest2")
    anchor2 = _make_key(tmp_path, "anchor2")
    _advance(env["audit"], env["state"], env["next_index"])
    before = _snapshot(env["primary"], env["mirror"], env["anchor"])

    with _serve_checkpoint(_fetch_provider(env["state"])) as base:
        # 1) 清单角色轮换但角色信任列表漏掉旧清单公钥：写入前拒绝
        bad_manifest = _collect_args(
            base,
            env["primary"],
            env["mirror"],
            env["anchor"],
            signer=witness2,
            manifest_signer=manifest2,
            anchor_signer=anchor2,
            witness_public_keys=[witness1, witness2],
            manifest_public_keys=[manifest2],
            anchor_public_keys=[anchor1, anchor2],
        )
        rc, out, err = _invoke(bad_manifest, capsys)
        assert rc == 1, (out, err)
        assert out is not None
        assert "witness history manifest signature verification failed" in out["error"]
        assert _snapshot(env["primary"], env["mirror"], env["anchor"]) == before

        # 2) 锚点角色轮换但角色信任列表漏掉旧锚点公钥：同样写入前拒绝
        bad_anchor = _collect_args(
            base,
            env["primary"],
            env["mirror"],
            env["anchor"],
            signer=witness2,
            manifest_signer=manifest2,
            anchor_signer=anchor2,
            witness_public_keys=[witness1, witness2],
            manifest_public_keys=[manifest1, manifest2],
            anchor_public_keys=[anchor2],
        )
        rc, out, err = _invoke(bad_anchor, capsys)
        assert rc == 1, (out, err)
        assert out is not None
        assert "witness anchor signature check failed" in out["error"]
        assert _snapshot(env["primary"], env["mirror"], env["anchor"]) == before

        # 3) 补齐旧+新角色公钥后轮换成功，三类签名分别落到新角色密钥
        good = _collect_args(
            base,
            env["primary"],
            env["mirror"],
            env["anchor"],
            signer=witness2,
            manifest_signer=manifest2,
            anchor_signer=anchor2,
            witness_public_keys=[witness1, witness2],
            manifest_public_keys=[manifest1, manifest2],
            anchor_public_keys=[anchor1, anchor2],
        )
        rc, out, err = _invoke(good, capsys)
        assert rc == 0, (out, err)
        summary = out["witness"]
        assert summary["witness_key_id"] == witness2["key_id"]
        assert summary["history_manifest_signature_key_id"] == manifest2["key_id"]
        assert summary["anchor_signature_key_id"] == anchor2["key_id"]
        assert summary["manifest_signing_key_separated"] is True
        assert summary["anchor_signing_key_separated"] is True

    anchor_doc = json.loads(env["anchor"].read_text(encoding="utf-8"))
    report = collector.verify_archive(
        env["primary"],
        mirror_dirs=[env["mirror"]],
        hmac_key=SECRET,
        witness_public_keys=[witness1["public_pem"], witness2["public_pem"]],
        witness_manifest_public_keys=[
            manifest1["public_pem"],
            manifest2["public_pem"],
        ],
        witness_anchor_public_keys=[anchor1["public_pem"], anchor2["public_pem"]],
        witness_anchors=[anchor_doc],
    )
    assert report["valid"] is True, report["errors"]
    assert report["witness_key_id"] == witness2["key_id"]
    assert (
        report["witness_history_manifest_signature_key_id"]
        == manifest2["key_id"]
    )
    assert report["witness_anchor_signature_key_ids"] == [anchor2["key_id"]]