"""v0.5.41 外部透明日志时间戳锚定、参考日志服务与联合验证集成测试。"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Iterator

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"


def _load_script(name: str, filename: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


anchor = _load_script("frame_pilot_external_anchor", "external_anchor.py")
service = _load_script("frame_pilot_transparency_log_service", "transparency_log_service.py")
verifier = _load_script("verify_signer_audit_log_ext", "verify_signer_audit_log.py")

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
LOG_ID = "frame-pilot-test-log"


def _key_files(tmp_path: Path, name: str = "log") -> tuple[Ed25519PrivateKey, str, Path, str]:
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
    return private_key, key_id, private_path, public_path


def _make_store(
    tmp_path: Path,
    *,
    key_id: str | None = None,
    private_key: Ed25519PrivateKey | None = None,
    journal_path: Path | None = None,
    now_fn: Any = None,
) -> tuple[Any, Any, str, Path, Path]:
    private_key, derived_key_id, private_path, public_path = _key_files(tmp_path)
    journal = journal_path or (tmp_path / "transparency_log.jsonl")
    store = service.TransparencyLogStore(
        log_id=LOG_ID,
        private_key=private_key,
        key_id=key_id or derived_key_id,
        journal_path=journal,
        now_fn=now_fn,
    )
    return store, private_key, derived_key_id, private_path, public_path


@contextlib.contextmanager
def _running_log(
    tmp_path: Path,
    *,
    auth_token: str = "",
) -> Iterator[dict[str, Any]]:
    private_key, key_id, private_path, public_path = _key_files(tmp_path)
    journal = tmp_path / "http_journal.jsonl"
    server = service.create_server(
        "127.0.0.1",
        0,
        log_id=LOG_ID,
        private_key=private_key,
        key_id=key_id,
        journal_path=journal,
        auth_token=auth_token,
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield {
            "url": f"http://{host}:{port}",
            "public_path": public_path,
            "private_path": private_path,
            "private_key": private_key,
            "key_id": key_id,
            "journal": journal,
            "server": server,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _http_raw(
    method: str, url: str, *, body: bytes | None = None, headers: dict[str, str] | None = None
) -> tuple[int, dict[str, Any]]:
    request = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Merkle tree
# ---------------------------------------------------------------------------


def test_merkle_inclusion_proof_roundtrip_all_sizes_and_tamper() -> None:
    leaves = [anchor._sha256_hex(f"leaf-{i}".encode()) for i in range(12)]
    for size in range(1, 13):
        subset = leaves[:size]
        root = anchor.merkle_root(subset)
        assert anchor.merkle_root([]) == hashlib.sha256(b"").hexdigest()
        for index in range(size):
            proof = anchor.inclusion_proof(subset, index)
            assert anchor.verify_inclusion_proof(
                subset[index], index, size, proof, root
            ), (size, index, proof)
            # 错根、错索引、错叶子、缺兄弟、坏兄弟均必须拒绝。
            assert not anchor.verify_inclusion_proof(
                subset[index], index, size, proof, "f" * 64
            )
            if size > 1:
                assert not anchor.verify_inclusion_proof(
                    subset[index], (index + 1) % size, size, proof, root
                )
            assert not anchor.verify_inclusion_proof(
                anchor._sha256_hex(b"unrelated-leaf"), index, size, proof, root
            )
            if proof:
                tampered = list(proof)
                tampered[0] = ("0" if tampered[0][0] != "0" else "1") + tampered[0][1:]
                assert not anchor.verify_inclusion_proof(
                    subset[index], index, size, tampered, root
                )
                assert not anchor.verify_inclusion_proof(
                    subset[index], index, size, proof[:-1], root
                )
                assert not anchor.verify_inclusion_proof(
                    subset[index], index, size, proof + ["0" * 64], root
                )
    with pytest.raises(ValueError):
        anchor.inclusion_proof(leaves[:3], 3)


# ---------------------------------------------------------------------------
# Store, signatures, persistence, anti-rollback
# ---------------------------------------------------------------------------


def test_store_append_checkpoint_receipt_and_reload(tmp_path: Path) -> None:
    store, _, key_id, _, _ = _make_store(tmp_path)
    assert store.tree_size == 0
    empty_checkpoint = store.checkpoint()
    assert empty_checkpoint["tree_size"] == 0
    assert empty_checkpoint["root_hash"] == hashlib.sha256(b"").hexdigest()
    assert empty_checkpoint["key_id"] == key_id

    first = store.append(HEX_A, "frame_pilot_verification_manifest_v2")
    assert first["log_index"] == 0 and first["tree_size"] == 1
    assert first["inclusion_proof"] == []
    assert first["leaf_hash"] == anchor.leaf_hash(first["leaf"])
    assert anchor.validate_receipt_document(first) is first

    second = store.append(HEX_B, "frame_pilot_verification_manifest_v2")
    assert second["log_index"] == 1 and second["tree_size"] == 2
    assert len(second["inclusion_proof"]) == 1

    # 首条回执的“当前回执”树已增长到 2，包含证明可在线复核，但不再等于 latest。
    refreshed = store.current_receipt(0)
    assert refreshed["tree_size"] == 2
    assert refreshed["log_index"] == 0
    assert refreshed["leaf_hash"] == first["leaf_hash"]
    assert refreshed["receipt_sha256"] != first["receipt_sha256"]

    # 重启后从 JSONL 只追加日志恢复完全一致的叶子与根。
    reloaded = service.TransparencyLogStore(
        log_id=LOG_ID,
        private_key=store.private_key,
        key_id=key_id,
        journal_path=store.journal_path,
    )
    assert reloaded.tree_size == 2
    assert reloaded._leaf_hashes == store._leaf_hashes
    assert reloaded.checkpoint()["root_hash"] == store.checkpoint()["root_hash"]
    third = reloaded.append(HEX_C, "frame_pilot_verification_manifest_v2")
    assert third["log_index"] == 2 and third["tree_size"] == 3

    with pytest.raises(IndexError):
        reloaded.current_receipt(3)
    with pytest.raises(ValueError):
        reloaded.current_receipt(-1)
    with pytest.raises(ValueError):
        reloaded.append("XYZ", "frame_pilot_verification_manifest_v2")
    with pytest.raises(ValueError):
        reloaded.append(HEX_A, "bad type!")

    # 不存在的 journal 目录与非法 journal 内容失败关闭。
    bad_journal = tmp_path / "bad.jsonl"
    bad_journal.write_text('{"leaf": {"leaf_version": 1}}\n', encoding="utf-8")
    with pytest.raises(service.TransparencyLogError):
        service.TransparencyLogStore(
            log_id=LOG_ID,
            private_key=store.private_key,
            key_id=key_id,
            journal_path=bad_journal,
        )
    wrong_log = tmp_path / "wrong_log.jsonl"
    wrong_log.write_text(
        json.dumps({"leaf": first["leaf"]}, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(service.TransparencyLogError):
        service.TransparencyLogStore(
            log_id="other-log",
            private_key=store.private_key,
            key_id=key_id,
            journal_path=wrong_log,
        )


def test_store_clock_rollback_rejected_without_append(tmp_path: Path) -> None:
    times = iter(["2026-12-25T10:00:02.000000Z", "2026-12-25T10:00:01.000000Z"])
    store, _, _, _, _ = _make_store(tmp_path, now_fn=lambda: next(times))
    first = store.append(HEX_A, "frame_pilot_verification_manifest_v2")
    assert first["logged_at"] == "2026-12-25T10:00:02.000000Z"
    with pytest.raises(service.TransparencyLogError, match="clock rollback"):
        store.append(HEX_B, "frame_pilot_verification_manifest_v2")
    assert store.tree_size == 1
    # 失败未写入 journal，重启仍只有第一条。
    lines = (tmp_path / "transparency_log.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1


# ---------------------------------------------------------------------------
# HTTP service + client CLI
# ---------------------------------------------------------------------------


def test_http_service_submit_verify_auth_and_current(tmp_path: Path) -> None:
    statement_file = tmp_path / "statement.json"
    statement_doc = {"hello": "世界", "n": 1}
    statement_file.write_text(json.dumps(statement_doc, ensure_ascii=False), encoding="utf-8")
    statement_sha = anchor._sha256_hex(anchor._canonical_json(statement_doc).encode("utf-8"))
    other_file = tmp_path / "other.json"
    other_file.write_text(json.dumps({"other": True}), encoding="utf-8")

    with _running_log(tmp_path, auth_token="secret-token") as env:
        url = env["url"]
        status, health = _http_raw("GET", url + "/healthz")
        assert status == 200 and health["status"] == "ok" and health["tree_size"] == 0
        status, checkpoint = _http_raw("GET", url + "/v1/checkpoint")
        assert status == 200 and checkpoint["tree_size"] == 0

        # 无 token POST 401，且不追加日志。
        status, err = _http_raw(
            "POST",
            url + "/v1/log",
            body=json.dumps({"statement_sha256": statement_sha, "statement_type": "custom_doc"}).encode(),
            headers={"Content-Type": "application/json"},
        )
        assert status == 401 and err["error"] == "unauthorized"
        status, _ = _http_raw("GET", url + "/v1/checkpoint")
        assert status == 200
        status, health = _http_raw("GET", url + "/healthz")
        assert health["tree_size"] == 0

        # 错误 body 400，未知路径 404。
        status, _ = _http_raw(
            "POST",
            url + "/v1/log",
            body=b'{"statement_sha256":"bad"}',
            headers={"Content-Type": "application/json", "Authorization": "Bearer secret-token"},
        )
        assert status == 400
        status, _ = _http_raw("GET", url + "/v1/receipt/0")
        assert status == 404
        status, _ = _http_raw("GET", url + "/nope")
        assert status == 404

        # 客户端 CLI submit（带 Bearer token）得到回执并推进状态。
        receipt_path = tmp_path / "receipt0.json"
        state_path = tmp_path / "anchor_state.json"
        rc = anchor.main(
            [
                "submit",
                "--statement-file",
                str(statement_file),
                "--statement-type",
                "custom_doc",
                "--url",
                url,
                "--log-public-key",
                str(env["public_path"]),
                "--out",
                str(receipt_path),
                "--state-file",
                str(state_path),
                "--expect-log-id",
                LOG_ID,
                "--token",
                "secret-token",
            ]
        )
        assert rc == 0
        receipt0 = json.loads(receipt_path.read_text(encoding="utf-8"))
        assert receipt0["log_index"] == 0 and receipt0["tree_size"] == 1
        assert receipt0["statement_sha256"] == statement_sha
        state0 = json.loads(state_path.read_text(encoding="utf-8"))
        assert state0["last_log_index"] == 0 and state0["last_receipt_sha256"] == receipt0["receipt_sha256"]

        # 同一 state 文件再次 submit：state 必须推进（新索引、新树大小），旧状态不再匹配旧回执。
        receipt1_path = tmp_path / "receipt1.json"
        rc = anchor.main(
            [
                "submit",
                "--statement-file",
                str(other_file),
                "--statement-type",
                "custom_doc",
                "--url",
                url,
                "--log-public-key",
                str(env["public_path"]),
                "--out",
                str(receipt1_path),
                "--state-file",
                str(state_path),
                "--expect-log-id",
                LOG_ID,
                "--token",
                "secret-token",
            ]
        )
        assert rc == 0
        receipt1 = json.loads(receipt1_path.read_text(encoding="utf-8"))
        assert receipt1["log_index"] == 1 and receipt1["tree_size"] == 2
        state1 = json.loads(state_path.read_text(encoding="utf-8"))
        assert state1["last_log_index"] == 1 and state1["last_tree_size"] == 2

        # 离线校验第一条（配旧状态）有效；但用当前 state 或 --require-current 时 stale。
        out_path = tmp_path / "verify_out.json"
        rc = anchor.main(
            [
                "verify",
                "--receipt",
                str(receipt_path),
                "--statement-sha256",
                statement_sha,
                "--log-public-key",
                str(env["public_path"]),
                "--out",
                str(out_path),
            ]
        )
        assert rc == 0
        offline = json.loads(out_path.read_text(encoding="utf-8"))
        assert offline["valid"] is True and offline["online_checked"] is False

        rc = anchor.main(
            [
                "verify",
                "--receipt",
                str(receipt_path),
                "--statement-sha256",
                statement_sha,
                "--log-public-key",
                str(env["public_path"]),
                "--url",
                url,
                "--require-current",
            ]
        )
        assert rc == 1
        # 第二条回执 + 当前树大小满足 require-current 且 state 匹配。
        rc = anchor.main(
            [
                "verify",
                "--receipt",
                str(receipt1_path),
                "--statement-sha256",
                anchor._sha256_hex(anchor._canonical_json({"other": True}).encode("utf-8")),
                "--log-public-key",
                str(env["public_path"]),
                "--url",
                url,
                "--require-current",
                "--state-file",
                str(state_path),
                "--expect-log-id",
                LOG_ID,
                "--out",
                str(out_path),
            ]
        )
        assert rc == 0
        online = json.loads(out_path.read_text(encoding="utf-8"))
        assert online["valid"] is True
        assert online["online_checked"] is True and online["current_matches"] is True
        assert online["current_tree_size"] == 2
        assert online["state_checked"] is True and online["state_matches"] is True

        # 旧回执配置旧状态快照仍可离线满足 state，但在线 require-current 拒绝。
        old_state_path = tmp_path / "old_state.json"
        old_state_path.write_text(json.dumps(state0), encoding="utf-8")
        assert (
            anchor.main(
                [
                    "verify",
                    "--receipt",
                    str(receipt_path),
                    "--statement-sha256",
                    statement_sha,
                    "--log-public-key",
                    str(env["public_path"]),
                    "--state-file",
                    str(old_state_path),
                ]
            )
            == 0
        )
        assert (
            anchor.main(
                [
                    "verify",
                    "--receipt",
                    str(receipt_path),
                    "--statement-sha256",
                    statement_sha,
                    "--log-public-key",
                    str(env["public_path"]),
                    "--url",
                    url,
                    "--require-current",
                ]
            )
            == 1
        )

        # 状态回滚/重放拒绝：旧回执不能推进新状态，state 的树大小领先时 submit 拒绝。
        with pytest.raises(ValueError, match="replay|rollback"):
            anchor.update_anchor_state(state_path, receipt0)
        rollback_state = dict(state1)
        rollback_state["last_tree_size"] = 99
        rollback_state["last_log_index"] = 98
        rollback_state_path = tmp_path / "rollback_state.json"
        rollback_state_path.write_text(json.dumps(rollback_state), encoding="utf-8")
        rc = anchor.main(
            [
                "submit",
                "--statement-file",
                str(other_file),
                "--statement-type",
                "custom_doc",
                "--url",
                url,
                "--log-public-key",
                str(env["public_path"]),
                "--out",
                str(tmp_path / "should_not_exist.json"),
                "--state-file",
                str(rollback_state_path),
                "--token",
                "secret-token",
            ]
        )
        assert rc == 1
        assert not (tmp_path / "should_not_exist.json").exists()

        # 无 --url 使用 --require-current 必须返回 2。
        assert (
            anchor.main(
                [
                    "verify",
                    "--receipt",
                    str(receipt1_path),
                    "--statement-sha256",
                    anchor._sha256_hex(anchor._canonical_json({"other": True}).encode("utf-8")),
                    "--log-public-key",
                    str(env["public_path"]),
                    "--require-current",
                ]
            )
            == 2
        )


def test_http_service_token_env_and_log_id_check(tmp_path: Path) -> None:
    with _running_log(tmp_path, auth_token="") as env:
        url = env["url"]

        @contextlib.contextmanager
        def no_token_env():
            previous = __import__("os").environ.pop("TRANSPARENCY_LOG_AUTH_TOKEN", None)
            try:
                yield
            finally:
                if previous is not None:
                    __import__("os").environ["TRANSPARENCY_LOG_AUTH_TOKEN"] = previous

        statement = tmp_path / "statement.json"
        statement.write_text('{"a": 1}', encoding="utf-8")
        with no_token_env():
            rc = anchor.main(
                [
                    "submit",
                    "--statement-file",
                    str(statement),
                    "--statement-type",
                    "custom_doc",
                    "--url",
                    url,
                    "--log-public-key",
                    str(env["public_path"]),
                    "--out",
                    str(tmp_path / "r.json"),
                    "--expect-log-id",
                    "wrong-log-id",
                ]
            )
        assert rc == 1
        assert not (tmp_path / "r.json").exists()


# ---------------------------------------------------------------------------
# verify_signer_audit_log integration
# ---------------------------------------------------------------------------


GENESIS = "0" * 64


def _chain(count: int = 5) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    prev = GENESIS
    for index in range(count):
        record: dict[str, Any] = {
            "audit_version": 2,
            "recorded_at": f"2026-12-25T01:02:0{index}.000000Z",
            "role": "witness" if index % 2 == 0 else "anchor",
            "operation": "sign",
            "outcome": "ok",
            "exit_code": 0,
            "duration_ms": 3,
            "key_id": f"ed25519:{index:016x}",
            "command": "external_signer.py",
            "prev_hash": prev,
        }
        canonical = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        record["record_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        records.append(record)
        prev = record["record_hash"]
    return records


def _write_log(path: Path, records: list[dict[str, Any]]) -> str:
    path.write_text(
        "\n".join(
            json.dumps(r, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            for r in records
        )
        + "\n",
        encoding="utf-8",
    )
    return records[-1]["record_hash"]


def _manifest_file(tmp_path: Path, name: str = "manifest.json") -> tuple[Path, dict[str, Any]]:
    records = _chain(5)
    log = tmp_path / "signer_calls.jsonl"
    head = _write_log(log, records)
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
        chain_head_hash=head,
    )
    path = tmp_path / name
    path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return path, manifest


def _anchor_submit(
    statement_file: Path,
    receipt_path: Path,
    url: str,
    public_path: Path,
    *,
    statement_type: str = "frame_pilot_verification_manifest_v2",
    state_path: Path | None = None,
) -> int:
    args = [
        "submit",
        "--statement-file",
        str(statement_file),
        "--statement-type",
        statement_type,
        "--url",
        url,
        "--log-public-key",
        str(public_path),
        "--out",
        str(receipt_path),
        "--expect-log-id",
        LOG_ID,
    ]
    if state_path is not None:
        args += ["--state-file", str(state_path)]
    return anchor.main(args)


def _verify_cli(
    log_file: Path,
    manifest_file: Path,
    *args: str,
) -> tuple[int, dict[str, Any] | None]:
    out_path = log_file.parent / "verify_report.json"
    if out_path.exists():
        out_path.unlink()
    rc = verifier.main(
        [
            "--audit-log",
            str(log_file),
            "--manifest-file",
            str(manifest_file),
            *args,
            "--out",
            str(out_path),
        ]
    )
    report = json.loads(out_path.read_text(encoding="utf-8")) if out_path.exists() else None
    return rc, report


def test_verify_signer_integration_manifest_anchor_success_and_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_path, manifest = _manifest_file(tmp_path)
    log_file = tmp_path / "signer_calls.jsonl"
    other_statement = tmp_path / "other_statement.json"
    other_statement.write_text('{"other": true}', encoding="utf-8")
    other_receipt = tmp_path / "other_receipt.json"

    with _running_log(tmp_path) as env:
        url = env["url"]
        pub = env["public_path"]
        receipt = tmp_path / "receipt.json"
        state = tmp_path / "anchor_state.json"
        assert _anchor_submit(manifest_path, receipt, url, pub, state_path=state) == 0

        # 单命令：清单 + 绑定 + 外部回执 + 在线 require-current + state 全部通过。
        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(receipt),
            "--external-anchor-public-key",
            str(pub),
            "--external-anchor-url",
            url,
            "--external-anchor-require-current",
            "--external-anchor-state",
            str(state),
            "--external-anchor-expect-log-id",
            LOG_ID,
        )
        assert rc == 0
        assert report is not None and report["valid"] is True
        assert report["external_anchor_present"] is True
        assert report["external_anchor_valid"] is True
        assert report["external_anchor_checkpoint_signature_valid"] is True
        assert report["external_anchor_inclusion_proof_valid"] is True
        assert report["external_anchor_statement_matches"] is True
        assert report["external_anchor_statement_sha256"] == manifest["manifest_sha256"]
        assert report["external_anchor_index"] == 0
        assert report["external_anchor_tree_size"] == 1
        assert report["external_anchor_online_checked"] is True
        assert report["external_anchor_current_matches"] is True
        assert report["external_anchor_current_tree_size"] == 1
        assert report["external_anchor_state_checked"] is True
        assert report["external_anchor_state_matches"] is True
        assert report["external_anchor_errors"] == []

        # 无外部锚定参数时报告不含 external_anchor 字段（保持 v0.5.40 兼容）。
        rc0, report0 = _verify_cli(log_file, manifest_path)
        assert rc0 == 0 and report0 is not None
        assert not any(k.startswith("external_anchor") for k in report0)

        # 再提交另一份清单作为不同声明回执，用于后续错摘要与 state 不匹配测试。
        assert (
            _anchor_submit(
                other_statement,
                other_receipt,
                url,
                pub,
                statement_type="custom_doc",
            )
            == 0
        )

        # 不在 manifest 模式使用锚定参数 -> argparse 返回 2。
        with pytest.raises(SystemExit) as exc:
            verifier.main(
                [
                    "--audit-log",
                    str(log_file),
                    "--external-anchor-receipt",
                    str(receipt),
                    "--external-anchor-public-key",
                    str(pub),
                ]
            )
        assert exc.value.code == 2

        base_args = [
            "--external-anchor-public-key",
            str(pub),
        ]

        # 缺公钥 -> 2；require-current 无 URL -> 2。
        with pytest.raises(SystemExit) as exc:
            verifier.main(
                [
                    "--audit-log",
                    str(log_file),
                    "--manifest-file",
                    str(manifest_path),
                    "--external-anchor-receipt",
                    str(receipt),
                ]
            )
        assert exc.value.code == 2
        with pytest.raises(SystemExit) as exc:
            verifier.main(
                [
                    "--audit-log",
                    str(log_file),
                    "--manifest-file",
                    str(manifest_path),
                    "--external-anchor-receipt",
                    str(receipt),
                    *base_args,
                    "--external-anchor-require-current",
                ]
            )
        assert exc.value.code == 2

        # 结构非法回执（缺字段）-> 2，stderr 标注 invalid external anchor receipt。
        bad_receipt = tmp_path / "bad_receipt.json"
        bad_doc = json.loads(receipt.read_text(encoding="utf-8"))
        bad_doc.pop("inclusion_proof")
        bad_receipt.write_text(json.dumps(bad_doc), encoding="utf-8")
        capsys.readouterr()
        rc, _ = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(bad_receipt),
            *base_args,
        )
        assert rc == 2
        captured = capsys.readouterr()
        assert "invalid external anchor receipt" in captured.err

        # 有效回执但声明摘要与当前清单不匹配（用 other 清单的回执验证本清单）-> 1。
        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(other_receipt),
            *base_args,
        )
        assert rc == 1 and report is not None and report["valid"] is False
        assert report["external_anchor_valid"] is False
        assert report["external_anchor_statement_matches"] is False
        assert any("statement_sha256 mismatch" in e for e in report["external_anchor_errors"])
        assert any(e.startswith("external anchor: ") for e in report["errors"])

        # 错误公钥（另一把 Ed25519 公钥）-> 1，签名与 key_id 校验失败。
        _, _, wrong_priv, wrong_pub = _key_files(tmp_path, "wrong")
        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(receipt),
            "--external-anchor-public-key",
            str(wrong_pub),
        )
        assert rc == 1 and report is not None and report["external_anchor_valid"] is False
        assert report["external_anchor_checkpoint_signature_valid"] is False
        assert any("key_id" in e for e in report["external_anchor_errors"])
        assert any("checkpoint signature invalid" in e for e in report["external_anchor_errors"])

        # 篡改 inclusion proof 且重算 receipt_sha256（结构仍合法）-> 1，包含证明失败。
        proof_doc = json.loads(receipt.read_text(encoding="utf-8"))
        proof_doc["inclusion_proof"] = ["0" * 64]
        proof_doc["receipt_sha256"] = anchor._receipt_digest(proof_doc)
        proof_path = tmp_path / "tampered_proof.json"
        proof_path.write_text(json.dumps(proof_doc), encoding="utf-8")
        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(proof_path),
            *base_args,
        )
        assert rc == 1 and report is not None and report["external_anchor_valid"] is False
        assert report["external_anchor_inclusion_proof_valid"] is False
        assert any("inclusion proof" in e for e in report["external_anchor_errors"])

        # 篡改 checkpoint 根但不重新签名 -> 1，签名失败。
        root_doc = json.loads(receipt.read_text(encoding="utf-8"))
        root_doc["checkpoint"]["root_hash"] = "f" * 64
        root_doc["receipt_sha256"] = anchor._receipt_digest(root_doc)
        root_path = tmp_path / "tampered_root.json"
        root_path.write_text(json.dumps(root_doc), encoding="utf-8")
        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(root_path),
            *base_args,
        )
        assert rc == 1 and report is not None and report["external_anchor_valid"] is False
        assert report["external_anchor_checkpoint_signature_valid"] is False
        assert report["external_anchor_inclusion_proof_valid"] is False

        # 旧回执在当前树已增长的日志上在线校验：stale（require-current）-> 1。
        advance = tmp_path / "advance.json"
        advance.write_text('{"advance": true}', encoding="utf-8")
        advance_receipt = tmp_path / "advance_receipt.json"
        assert (
            _anchor_submit(
                advance, advance_receipt, url, pub, statement_type="custom_doc"
            )
            == 0
        )
        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(receipt),
            "--external-anchor-public-key",
            str(pub),
            "--external-anchor-url",
            url,
            "--external-anchor-require-current",
        )
        assert rc == 1 and report is not None and report["external_anchor_valid"] is False
        assert report["external_anchor_online_checked"] is True
        assert report["external_anchor_current_matches"] is False
        assert report["external_anchor_current_tree_size"] == 3
        assert any("stale" in e for e in report["external_anchor_errors"])

        # 在线地址不可达 -> 1；错误 log_id -> 1。
        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(receipt),
            "--external-anchor-public-key",
            str(pub),
            "--external-anchor-url",
            "http://127.0.0.1:9",
        )
        assert rc == 1 and report is not None
        assert report["external_anchor_online_checked"] is True
        assert any("online check failed" in e for e in report["external_anchor_errors"])

        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(receipt),
            *base_args,
            "--external-anchor-expect-log-id",
            "other-log-id",
        )
        assert rc == 1 and report is not None
        assert any("log_id mismatch" in e for e in report["external_anchor_errors"])

        # state 不一致（state 属于 other 回执）-> 1。
        other_state = tmp_path / "other_state.json"
        anchor.update_anchor_state(other_state, json.loads(other_receipt.read_text(encoding="utf-8")))
        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(receipt),
            *base_args,
            "--external-anchor-state",
            str(other_state),
        )
        assert rc == 1 and report is not None
        assert report["external_anchor_state_checked"] is True
        assert report["external_anchor_state_matches"] is False
        assert any("state does not match" in e for e in report["external_anchor_errors"])

        # 非法 state JSON 文件也失败关闭 -> 1。
        bad_state = tmp_path / "bad_state.json"
        bad_state.write_text("{}", encoding="utf-8")
        rc, report = _verify_cli(
            log_file,
            manifest_path,
            "--external-anchor-receipt",
            str(receipt),
            *base_args,
            "--external-anchor-state",
            str(bad_state),
        )
        assert rc == 1 and report is not None
        assert report["external_anchor_state_matches"] is False

        # 原始清单被改（records 改 6）且没有重签 manifest_sha256 -> load manifest 返回 2。
        bad_manifest = tmp_path / "bad_manifest.json"
        raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        raw_manifest["records"] = 6
        bad_manifest.write_text(json.dumps(raw_manifest), encoding="utf-8")
        rc, _ = _verify_cli(
            log_file,
            bad_manifest,
            "--external-anchor-receipt",
            str(receipt),
            *base_args,
        )
        assert rc == 2


def test_cli_manifest_digest_uses_manifest_sha256(tmp_path: Path) -> None:
    manifest_path, manifest = _manifest_file(tmp_path)
    digest, _ = anchor.resolve_statement_digest(
        manifest_path, "frame_pilot_verification_manifest_v2"
    )
    assert digest == manifest["manifest_sha256"]
    # 文件缩进/键序变化不改变锚定目标摘要。
    reformatted = tmp_path / "reformatted.json"
    reformatted.write_text(
        json.dumps(json.loads(manifest_path.read_text(encoding="utf-8")), sort_keys=False, indent=4),
        encoding="utf-8",
    )
    digest2, _ = anchor.resolve_statement_digest(
        reformatted, "frame_pilot_verification_manifest_v2"
    )
    assert digest2 == digest
    with pytest.raises(ValueError):
        anchor.resolve_statement_digest(manifest_path, "bad type!")
    non_manifest = tmp_path / "non_manifest.json"
    non_manifest.write_text('{"x":1}', encoding="utf-8")
    with pytest.raises(ValueError, match="not a FramePilot verification manifest"):
        anchor.resolve_statement_digest(non_manifest, "frame_pilot_verification_manifest_v2")


# ---------------------------------------------------------------------------
# Service CLI argument validation
# ---------------------------------------------------------------------------


def test_service_cli_argument_validation(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    private_key, _, private_path, _ = _key_files(tmp_path)
    assert service._parse_listen("127.0.0.1:8090") == ("127.0.0.1", 8090)
    with pytest.raises(ValueError):
        service._parse_listen("bad")
    with pytest.raises(ValueError):
        service._parse_listen("127.0.0.1:99999")
    loaded_key, key_id = service.load_log_signing_key(private_path)
    assert key_id.startswith("ed25519:")
    rc = service.main(
        [
            "--listen",
            "127.0.0.1:0",
            "--log-id",
            "bad log id!",
            "--private-key",
            str(private_path),
            "--journal",
            str(tmp_path / "journal.jsonl"),
        ]
    )
    assert rc == 2
    assert "failed to start transparency log service" in capsys.readouterr().err
    bad_key = tmp_path / "bad_key.pem"
    bad_key.write_text("not a key", encoding="utf-8")
    with pytest.raises(ValueError):
        service.load_log_signing_key(bad_key)
    assert loaded_key is not None