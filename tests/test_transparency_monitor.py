"""v0.5.42 透明日志一致性证明、多镜像检查点交叉监控与防分叉测试。"""

from __future__ import annotations

import contextlib
import hashlib
import json
import shutil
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
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

import external_anchor as anchor  # noqa: E402
import transparency_log_monitor as monitor  # noqa: E402
import transparency_log_service as service  # noqa: E402

HEX_A = "a" * 64
HEX_B = "b" * 64
HEX_C = "c" * 64
HEX_D = "d" * 64
LOG_ID = "frame-pilot-monitor-test-log"


def _key_files(tmp_path: Path, name: str = "log") -> tuple[Ed25519PrivateKey, str, Path]:
    private_key = Ed25519PrivateKey.generate()
    raw_public = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    public_path = tmp_path / f"{name}_public.pem"
    public_path.write_bytes(public_pem)
    key_id = f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"
    return private_key, key_id, public_path


def _seed_journal(
    journal_path: Path,
    private_key: Ed25519PrivateKey,
    key_id: str,
    statements: list[str],
    *,
    log_id: str = LOG_ID,
) -> None:
    store = service.TransparencyLogStore(
        log_id=log_id,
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
    *,
    log_id: str = LOG_ID,
    auth_token: str = "",
) -> Iterator[dict[str, Any]]:
    server = service.create_server(
        "127.0.0.1",
        0,
        log_id=log_id,
        private_key=private_key,
        key_id=key_id,
        journal_path=journal_path,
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
            "server": server,
            "store": server.store,
            "journal": journal_path,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _http_get(url: str) -> tuple[int, dict[str, Any]]:
    request = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Consistency proof math and service endpoint
# ---------------------------------------------------------------------------


def test_consistency_proof_roundtrip_all_sizes_and_tamper() -> None:
    leaves = [anchor._sha256_hex(f"leaf-{i}".encode()) for i in range(18)]
    empty_root = hashlib.sha256(b"").hexdigest()
    assert anchor.merkle_root([]) == empty_root
    for second in range(0, 18):
        for first in range(0, second + 1):
            proof = anchor.consistency_proof(leaves[:second], first, second)
            first_root = anchor.merkle_root(leaves[:first])
            second_root = anchor.merkle_root(leaves[:second])
            assert anchor.verify_consistency_proof(
                first, second, first_root, second_root, proof
            ), (first, second, proof)
            if first == 0 or first == second:
                assert proof == []
            if first == 0:
                assert first_root == empty_root
                assert not anchor.verify_consistency_proof(
                    first, second, "f" * 64, second_root, proof
                )
            else:
                assert not anchor.verify_consistency_proof(
                    first, second, "f" * 64, second_root, proof
                )
                assert not anchor.verify_consistency_proof(
                    first, second, first_root, "f" * 64, proof
                )
            if proof:
                tampered = list(proof)
                first_byte = tampered[0]
                tampered[0] = ("0" if first_byte[0] != "0" else "1") + first_byte[1:]
                assert not anchor.verify_consistency_proof(
                    first, second, first_root, second_root, tampered
                )
                assert not anchor.verify_consistency_proof(
                    first, second, first_root, second_root, proof[:-1]
                )
                assert not anchor.verify_consistency_proof(
                    first, second, first_root, second_root, proof + ["0" * 64]
                )
    with pytest.raises(ValueError):
        anchor.consistency_proof(leaves, 5, 4)
    with pytest.raises(ValueError):
        anchor.consistency_proof(leaves[:2], 1, 3)
    with pytest.raises(ValueError):
        anchor.consistency_proof(leaves, -1, 2)
    assert not anchor.verify_consistency_proof(
        3, 2, leaves[2], leaves[1], []
    )


def test_http_consistency_endpoint_and_document_validation(tmp_path: Path) -> None:
    private_key, key_id, public_path = _key_files(tmp_path)
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, private_key, key_id, [HEX_A, HEX_B, HEX_C])
    with _running_mirror(journal, private_key, key_id) as mirror:
        url = mirror["url"]
        status, doc = _http_get(url + "/v1/consistency/1/3")
        assert status == 200
        assert doc["first_tree_size"] == 1 and doc["second_tree_size"] == 3
        assert doc["log_id"] == LOG_ID
        check = anchor.verify_consistency_document(
            doc,
            expected_log_id=LOG_ID,
            first_tree_size=1,
            first_root_hash=anchor.merkle_root([anchor.leaf_hash(mirror["store"]._leaves[0])]),
            second_tree_size=3,
            second_root_hash=mirror["store"].checkpoint()["root_hash"],
        )
        assert check["valid"] is True and check["proof_valid"] is True
        # 0 与相等树大小边界
        for first, second in ((0, 3), (3, 3), (0, 0)):
            status, doc_edge = _http_get(url + f"/v1/consistency/{first}/{second}")
            assert status == 200
            assert doc_edge["proof"] == []
        status, err = _http_get(url + "/v1/consistency/3/2")
        assert status == 400 and "first_tree_size" in err["error"]
        status, err = _http_get(url + "/v1/consistency/1/4")
        assert status == 404 and "exceeds current tree size" in err["error"]

        fetched = anchor.fetch_consistency_proof(url, 1, 3)
        assert fetched == doc
        # 篡改根哈希、少/多证明节点、错误字段均必须失败关闭。
        first_hash = mirror["store"]._leaf_hashes[0]
        final_root = doc["second_root_hash"]
        for kwargs in (
            {"first_root_hash": "f" * 64, "second_root_hash": final_root},
            {"first_root_hash": first_hash, "second_root_hash": "f" * 64},
            {"expected_log_id": "other-log", "first_root_hash": first_hash, "second_root_hash": final_root},
        ):
            params = {
                "expected_log_id": LOG_ID,
                "first_tree_size": 1,
                "first_root_hash": first_hash,
                "second_tree_size": 3,
                "second_root_hash": final_root,
            }
            params.update(kwargs)
            result = anchor.verify_consistency_document(doc, **params)
            assert result["valid"] is False and result["errors"]
        tampered = dict(doc)
        tampered["proof"] = list(doc["proof"][:-1])
        result = anchor.verify_consistency_document(
            tampered,
            expected_log_id=LOG_ID,
            first_tree_size=1,
            first_root_hash=first_hash,
            second_tree_size=3,
            second_root_hash=final_root,
        )
        assert result["valid"] is False
        for bad in (
            {k: v for k, v in doc.items() if k != "proof"},
            {**doc, "consistency_version": 2},
            {**doc, "extra": True},
            {**doc, "first_tree_size": 4},
            {**doc, "second_root_hash": "XYZ"},
        ):
            with pytest.raises(ValueError):
                anchor.validate_consistency_document(bad)


# ---------------------------------------------------------------------------
# Multi-mirror monitor
# ---------------------------------------------------------------------------


def _monitor_report(out_path: Path) -> dict[str, Any]:
    return json.loads(out_path.read_text(encoding="utf-8"))


def test_monitor_multi_mirror_consistency_state_and_max_lag(tmp_path: Path) -> None:
    private_key, key_id, public_path = _key_files(tmp_path)
    journal_a = tmp_path / "mirror_a.jsonl"
    journal_b = tmp_path / "mirror_b.jsonl"
    _seed_journal(journal_a, private_key, key_id, [HEX_A, HEX_B, HEX_C])
    # B 是同一日志的前缀副本（精确复制前 2 条叶子，包含相同 logged_at），树大小 2。
    lines = journal_a.read_text(encoding="utf-8").splitlines()
    journal_b.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
    state_path = tmp_path / "monitor_state.json"
    out1 = tmp_path / "report1.json"
    with _running_mirror(journal_a, private_key, key_id) as mirror_a, _running_mirror(
        journal_b, private_key, key_id
    ) as mirror_b:
        base = [
            "--log-id",
            LOG_ID,
            "--log-public-key",
            str(public_path),
            "--mirror",
            f"a={mirror_a['url']}",
            "--mirror",
            f"b={mirror_b['url']}",
            "--state-file",
            str(state_path),
            "--max-tree-lag",
            "1",
        ]
        assert monitor.main(base + ["--out", str(out1)]) == 0
        report1 = _monitor_report(out1)
        assert report1["valid"] is True
        assert report1["mirror_count"] == 2
        assert report1["mirrors"]["a"]["tree_size"] == 3
        assert report1["mirrors"]["b"]["tree_size"] == 2
        assert report1["mirrors"]["a"]["signature_valid"] is True
        assert report1["mirrors"]["a"]["state_checked"] is False
        assert report1["all_mirrors_same_tree_size"] is False
        assert report1["observed_tree_lag"] == 1 and report1["tree_lag_ok"] is True
        assert len(report1["comparisons"]) == 1
        comp = report1["comparisons"][0]
        assert comp["smaller_mirror"] == "b" and comp["larger_mirror"] == "a"
        assert comp["proof_checked"] is True and comp["consistent"] is True
        assert comp["proof_sha256"]
        assert report1["state_checked"] is False
        assert report1["state_updated"] is True
        state1 = monitor.load_monitor_state(state_path)
        assert state1["observation_count"] == 1
        assert state1["highest_tree_size"] == 3
        assert state1["mirrors"]["a"]["tree_size"] == 3
        assert state1["mirrors"]["b"]["tree_size"] == 2

    # A 增长到 4，B 精确复制 A 的前 3 条叶子到 3：历史状态到当前检查点必须通过一致性证明。
    store_a = service.TransparencyLogStore(
        log_id=LOG_ID, private_key=private_key, key_id=key_id, journal_path=journal_a
    )
    store_a.append(HEX_D, "frame_pilot_verification_manifest_v2")
    lines = journal_a.read_text(encoding="utf-8").splitlines()
    journal_b.write_text("\n".join(lines[:3]) + "\n", encoding="utf-8")
    out2 = tmp_path / "report2.json"
    out3 = tmp_path / "report3.json"
    with _running_mirror(journal_a, private_key, key_id) as mirror_a, _running_mirror(
        journal_b, private_key, key_id
    ) as mirror_b:
        base = [
            "--log-id",
            LOG_ID,
            "--log-public-key",
            str(public_path),
            "--mirror",
            f"a={mirror_a['url']}",
            "--mirror",
            f"b={mirror_b['url']}",
            "--state-file",
            str(state_path),
        ]
        assert monitor.main(base + ["--out", str(out2), "--max-tree-lag", "1"]) == 0
        report2 = _monitor_report(out2)
        assert report2["valid"] is True and report2["state_checked"] is True
        assert report2["state_consistent"] is True and report2["state_updated"] is True
        for name in ("a", "b"):
            assert report2["mirrors"][name]["state_checked"] is True
            assert report2["mirrors"][name]["state_consistent"] is True
            assert report2["mirrors"][name]["state_consistency_proof_checked"] is True
            assert report2["mirrors"][name]["state_consistency_proof_sha256"]
        comp2 = report2["comparisons"][0]
        assert comp2["tree_size_a"] == 4 and comp2["tree_size_b"] == 3
        assert comp2["consistent"] is True
        state2 = monitor.load_monitor_state(state_path)
        assert state2["observation_count"] == 2
        assert state2["highest_tree_size"] == 4

        # 收紧允许树差：lag=1 > 0 必须失败且不回写状态。
        rc = monitor.main(base + ["--out", str(out3), "--max-tree-lag", "0"])
        assert rc == 1
        report3 = _monitor_report(out3)
        assert report3["valid"] is False
        assert report3["tree_lag_ok"] is False
        assert report3["state_updated"] is False
        assert any("lag 1 exceeds max allowed 0" in e for e in report3["errors"])
        state_after = monitor.load_monitor_state(state_path)
        assert state_after["observation_count"] == 2
        assert state_after["highest_tree_size"] == 4


def test_monitor_detects_same_size_split_view(tmp_path: Path) -> None:
    private_key, key_id, public_path = _key_files(tmp_path)
    journal_a = tmp_path / "fork_a.jsonl"
    journal_b = tmp_path / "fork_b.jsonl"
    _seed_journal(journal_a, private_key, key_id, [HEX_A, HEX_B])
    _seed_journal(journal_b, private_key, key_id, [HEX_A, HEX_C])
    state_path = tmp_path / "monitor_state.json"
    out_path = tmp_path / "report.json"
    with _running_mirror(journal_a, private_key, key_id) as mirror_a, _running_mirror(
        journal_b, private_key, key_id
    ) as mirror_b:
        rc = monitor.main(
            [
                                "--log-id",
                LOG_ID,
                "--log-public-key",
                str(public_path),
                "--mirror",
                f"a={mirror_a['url']}",
                "--mirror",
                f"b={mirror_b['url']}",
                "--state-file",
                str(state_path),
                "--out",
                str(out_path),
            ]
        )
    assert rc == 1
    report = _monitor_report(out_path)
    assert report["valid"] is False
    assert report["all_mirrors_consistent"] is False
    assert report["all_mirrors_same_tree_size"] is True
    comp = report["comparisons"][0]
    assert comp["same_tree_size"] is True
    assert comp["proof_checked"] is False and comp["consistent"] is False
    assert any("split view" in e for e in report["errors"])
    assert report["state_updated"] is False
    assert not state_path.exists()


def test_monitor_detects_different_size_fork(tmp_path: Path) -> None:
    private_key, key_id, public_path = _key_files(tmp_path)
    journal_a = tmp_path / "fork_a.jsonl"
    journal_b = tmp_path / "fork_b.jsonl"
    _seed_journal(journal_a, private_key, key_id, [HEX_A, HEX_B, HEX_C])
    _seed_journal(journal_b, private_key, key_id, [HEX_A, HEX_C])
    state_path = tmp_path / "monitor_state.json"
    out_path = tmp_path / "report.json"
    with _running_mirror(journal_a, private_key, key_id) as mirror_a, _running_mirror(
        journal_b, private_key, key_id
    ) as mirror_b:
        rc = monitor.main(
            [
                                "--log-id",
                LOG_ID,
                "--log-public-key",
                str(public_path),
                "--mirror",
                f"a={mirror_a['url']}",
                "--mirror",
                f"b={mirror_b['url']}",
                "--state-file",
                str(state_path),
                "--out",
                str(out_path),
            ]
        )
    assert rc == 1
    report = _monitor_report(out_path)
    assert report["valid"] is False
    comp = report["comparisons"][0]
    assert comp["same_tree_size"] is False
    assert comp["proof_checked"] is True and comp["consistent"] is False
    assert any("inconsistent trees" in e for e in report["errors"])
    assert report["state_updated"] is False and not state_path.exists()


def test_monitor_detects_mirror_rollback_and_state_config_mismatch(tmp_path: Path) -> None:
    private_key, key_id, public_path = _key_files(tmp_path)
    journal = tmp_path / "rollback.jsonl"
    _seed_journal(journal, private_key, key_id, [HEX_A, HEX_B])
    state_path = tmp_path / "monitor_state.json"
    out1 = tmp_path / "report1.json"
    with _running_mirror(journal, private_key, key_id) as mirror:
        assert monitor.main(
            [
                                "--log-id",
                LOG_ID,
                "--log-public-key",
                str(public_path),
                "--mirror",
                f"only={mirror['url']}",
                "--state-file",
                str(state_path),
                "--out",
                str(out1),
            ]
        ) == 0
    state_before = monitor.load_monitor_state(state_path)
    assert state_before["highest_tree_size"] == 2

    # 截断日志仅保留第一条并重启到新端口：相对监控状态构成整日志回滚。
    lines = journal.read_text(encoding="utf-8").splitlines()
    journal.write_text(lines[0] + "\n", encoding="utf-8")
    out2 = tmp_path / "report2.json"
    with _running_mirror(journal, private_key, key_id) as mirror:
        rc = monitor.main(
            [
                                "--log-id",
                LOG_ID,
                "--log-public-key",
                str(public_path),
                "--mirror",
                f"only={mirror['url']}",
                "--state-file",
                str(state_path),
                "--out",
                str(out2),
            ]
        )
        assert rc == 1
        report = _monitor_report(out2)
        assert report["valid"] is False
        assert report["state_checked"] is True and report["state_consistent"] is False
        assert report["mirrors"]["only"]["state_consistent"] is False
        assert any("tree rollback" in e for e in report["errors"])
        assert report["state_updated"] is False
        state_after = monitor.load_monitor_state(state_path)
        assert state_after == state_before

        # 配置镜像集合与状态不一致必须作为输入错误拒绝，且不触碰网络/状态。
        rc = monitor.main(
            [
                                "--log-id",
                LOG_ID,
                "--log-public-key",
                str(public_path),
                "--mirror",
                f"renamed={mirror['url']}",
                "--state-file",
                str(state_path),
            ]
        )
        assert rc == 2
        assert monitor.load_monitor_state(state_path) == state_before

        # 非法 JSON 状态文件返回 2。
        bad_state = tmp_path / "bad_state.json"
        bad_state.write_text("{not json", encoding="utf-8")
        rc = monitor.main(
            [
                                "--log-id",
                LOG_ID,
                "--log-public-key",
                str(public_path),
                "--mirror",
                f"only={mirror['url']}",
                "--state-file",
                str(bad_state),
            ]
        )
        assert rc == 2


def test_monitor_rejects_bad_log_id_signature_key_and_unreachable(tmp_path: Path) -> None:
    private_key, key_id, public_path = _key_files(tmp_path)
    other_key, _, other_public = _key_files(tmp_path, "other")

    # 1) 日志服务 log_id 与期望不符。
    journal_wrong = tmp_path / "wrong_log.jsonl"
    _seed_journal(
        journal_wrong,
        private_key,
        key_id,
        [HEX_A],
        log_id="other-log-id",
    )
    out_path = tmp_path / "wrong_log_report.json"
    with _running_mirror(
        journal_wrong, private_key, key_id, log_id="other-log-id"
    ) as mirror:
        rc = monitor.main(
            [
                                "--log-id",
                LOG_ID,
                "--log-public-key",
                str(public_path),
                "--mirror",
                f"a={mirror['url']}",
                "--out",
                str(out_path),
            ]
        )
    assert rc == 1
    report = _monitor_report(out_path)
    assert report["mirrors"]["a"]["log_id_matches"] is False
    assert report["mirrors"]["a"]["checkpoint_valid"] is False
    assert any("log_id mismatch" in e for e in report["errors"])

    # 2) 公钥钉扎不匹配：key_id 与签名均失败关闭。
    journal_ok = tmp_path / "ok.jsonl"
    _seed_journal(journal_ok, private_key, key_id, [HEX_A])
    out_path2 = tmp_path / "wrong_key_report.json"
    with _running_mirror(journal_ok, private_key, key_id) as mirror:
        rc = monitor.main(
            [
                                "--log-id",
                LOG_ID,
                "--log-public-key",
                str(other_public),
                "--mirror",
                f"a={mirror['url']}",
                "--out",
                str(out_path2),
            ]
        )
    assert rc == 1
    report2 = _monitor_report(out_path2)
    info = report2["mirrors"]["a"]
    assert info["key_id_matches"] is False
    assert info["signature_valid"] is False
    assert any("key_id" in e for e in info["errors"])
    assert any("signature invalid" in e for e in info["errors"])

    # 3) 服务不可达：抓取失败记录错误，不更新状态。
    with _running_mirror(journal_ok, private_key, key_id) as mirror:
        dead_url = mirror["url"]
    out_path3 = tmp_path / "unreachable_report.json"
    state_path = tmp_path / "unreachable_state.json"
    rc = monitor.main(
        [
                        "--log-id",
            LOG_ID,
            "--log-public-key",
            str(public_path),
            "--mirror",
            f"a={dead_url}",
            "--state-file",
            str(state_path),
            "--out",
            str(out_path3),
        ]
    )
    assert rc == 1
    report3 = _monitor_report(out_path3)
    assert report3["mirrors"]["a"]["fetch_ok"] is False
    assert any("fetch failed" in e for e in report3["errors"])
    assert not state_path.exists()


def test_monitor_cli_validation_and_state_lock_sequence(tmp_path: Path) -> None:
    private_key, key_id, public_path = _key_files(tmp_path)
    journal = tmp_path / "journal.jsonl"
    _seed_journal(journal, private_key, key_id, [HEX_A])
    with _running_mirror(journal, private_key, key_id) as mirror:
        common = [
                        "--log-id",
            LOG_ID,
            "--log-public-key",
            str(public_path),
        ]
        # 名称重复、非法名称、非法 URL、非法树差、非法 log_id 均返回 2。
        for extra in (
            ["--mirror", f"a={mirror['url']}", "--mirror", f"a={mirror['url']}"],
            ["--mirror", f"bad name={mirror['url']}"],
            ["--mirror", "a=ftp://example.invalid"],
            ["--mirror", "a=not-a-url"],
            ["--mirror", f"a={mirror['url']}", "--max-tree-lag", "-1"],
            ["--mirror", f"a={mirror['url']}", "--timeout", "0"],
            ["--mirror", f"a={mirror['url']}", "--lock-timeout", "-1"],
        ):
            assert monitor.main(common + extra) == 2
        assert monitor.main(
            [
                                "--log-id",
                "bad log id!",
                "--log-public-key",
                str(public_path),
                "--mirror",
                f"a={mirror['url']}",
            ]
        ) == 2
        # 单镜像无状态文件也允许，返回合法报告。
        out = tmp_path / "single.json"
        assert monitor.main(common + ["--mirror", f"a={mirror['url']}", "--out", str(out)]) == 0
        report = _monitor_report(out)
        assert report["valid"] is True and report["comparisons"] == []
        assert report["state_used"] is False and report["state_checked"] is False

    with pytest.raises(monitor.MonitorError):
        with monitor.state_lock(tmp_path / "s.json", timeout=-1):
            pass
    # 顺序获取/释放锁可重复使用，锁文件保留。
    state_path = tmp_path / "s.json"
    with monitor.state_lock(state_path, timeout=0.5):
        pass
    with monitor.state_lock(state_path, timeout=0.5):
        pass
    assert Path(f"{state_path}.lock").exists()