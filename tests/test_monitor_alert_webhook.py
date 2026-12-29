"""v0.5.45 透明日志监控签名告警信封、外部 webhook 投递与失败关闭测试。"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
import verify_monitor_alert as alert_verifier  # noqa: E402

HEX_A = "a" * 64
HEX_B = "b" * 64
LOG_ID = "frame-pilot-monitor-alert-test-log"
ALERT_SHA = "1" * 64
REPORT_SHA = "2" * 64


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
        yield {"url": f"http://{host}:{port}", "store": server.store}
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@contextlib.contextmanager
def _webhook_server(
    statuses: list[int] | None = None,
) -> Iterator[dict[str, Any]]:
    """本地 HTTP 告警接收端；按 statuses 顺序响应，队列耗尽后返回 200。"""
    remaining = list(statuses or [])
    requests: list[dict[str, Any]] = []
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(length)
            with lock:
                requests.append(
                    {
                        "path": self.path,
                        "headers": {
                            k.lower(): v for k, v in self.headers.items()
                        },
                        "body": body,
                        "json": json.loads(body.decode("utf-8")),
                    }
                )
                status = remaining.pop(0) if remaining else 200
            payload = json.dumps({"accepted": 200 <= status < 300}).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
    )
    thread.start()
    host, port = server.server_address[:2]
    try:
        yield {
            "url": f"http://{host}:{port}/hooks/alerts",
            "requests": requests,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _sample_alert(tmp_path: Path) -> dict[str, Any]:
    alert_file = tmp_path / "sample_alerts.jsonl"
    return monitor.append_monitor_alert(
        alert_file,
        exit_code=1,
        log_id="wrong-log-id",
        error_message="mirror log_id mismatch",
    )


def _monitor_args(
    mirror_url: str,
    log_public: Path,
    *,
    log_id: str = "wrong-log-id",
    alert_file: Path | None = None,
    webhook_url: str = "",
    alert_key: Path | None = None,
    delivery_log: Path | None = None,
    max_attempts: int = 3,
    backoff: float = 0.0,
    token: str = "",
    report_out: Path | None = None,
) -> list[str]:
    args = [
        "--log-id", log_id,
        "--log-public-key", str(log_public),
        "--mirror", f"main={mirror_url}",
        "--timeout", "5",
    ]
    if report_out is not None:
        args += ["--out", str(report_out)]
    if alert_file is not None:
        args += ["--alert-file", str(alert_file)]
    if webhook_url:
        args += ["--alert-webhook", webhook_url]
    if alert_key is not None:
        args += ["--alert-signing-key", str(alert_key)]
    if delivery_log is not None:
        args += ["--alert-delivery-log", str(delivery_log)]
    args += [
        "--alert-webhook-timeout", "5",
        "--alert-webhook-max-attempts", str(max_attempts),
        "--alert-webhook-backoff", str(backoff),
    ]
    if token:
        args += ["--alert-webhook-token", token]
    return args


def test_alert_envelope_sign_verify_tamper_and_cli(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    keys = _key_bundle(tmp_path, "alert")
    other_keys = _key_bundle(tmp_path, "other")
    alert = _sample_alert(tmp_path)
    envelope = monitor.build_monitor_alert_envelope(
        alert, keys["private_key"], keys["key_id"]
    )
    assert envelope["envelope_version"] == 1
    assert envelope["envelope_type"] == monitor.MONITOR_ALERT_ENVELOPE_TYPE
    assert envelope["alert_sha256"] == monitor.monitor_alert_sha256(alert)
    assert envelope["sender_key_id"] == keys["key_id"]

    pub_key, pub_id = anchor.load_log_public_key(keys["public_path"])
    check = monitor.verify_monitor_alert_envelope(
        envelope,
        pub_key,
        pub_id,
        expected_alert_sha256=envelope["alert_sha256"],
        expected_log_id="wrong-log-id",
        expected_exit_code=1,
    )
    assert check["valid"] is True
    assert check["signature_valid"] is True
    assert check["key_id_matches"] is True
    assert check["alert_sha256_matches"] is True
    assert check["alert_valid"] is True
    assert check["errors"] == []

    # 篡改告警内容但保持结构合法：摘要与签名都必须失败。
    tampered_alert = copy.deepcopy(envelope)
    tampered_alert["alert"]["errors"] = ["forged error"]
    tampered_alert["alert"]["error_count"] = 1
    check_tampered = monitor.verify_monitor_alert_envelope(
        tampered_alert, pub_key, pub_id
    )
    assert check_tampered["valid"] is False
    assert check_tampered["alert_sha256_matches"] is False
    assert check_tampered["signature_valid"] is False
    assert "monitor alert envelope alert_sha256 mismatch" in check_tampered["errors"]
    assert "monitor alert envelope signature invalid" in check_tampered["errors"]

    # 仅替换 alert_sha256 或签名、换错公钥/签名者均失败关闭。
    tampered_sha = copy.deepcopy(envelope)
    tampered_sha["alert_sha256"] = "f" * 64
    assert monitor.verify_monitor_alert_envelope(tampered_sha, pub_key, pub_id)[
        "valid"
    ] is False
    tampered_sig = copy.deepcopy(envelope)
    tampered_sig["signature"] = base64.b64encode(b"\x00" * 64).decode("ascii")
    assert monitor.verify_monitor_alert_envelope(tampered_sig, pub_key, pub_id)[
        "signature_valid"
    ] is False
    other_pub, other_id = anchor.load_log_public_key(other_keys["public_path"])
    wrong_key = monitor.verify_monitor_alert_envelope(envelope, other_pub, other_id)
    assert wrong_key["valid"] is False
    assert wrong_key["key_id_matches"] is False
    assert wrong_key["signature_valid"] is False

    # 期望值不符：摘要、log_id、exit_code。
    for kwargs, needle in (
        ({"expected_alert_sha256": "f" * 64}, "expected value"),
        ({"expected_log_id": "other-log"}, "log_id mismatch"),
        ({"expected_exit_code": 2}, "exit_code mismatch"),
    ):
        failed = monitor.verify_monitor_alert_envelope(envelope, pub_key, pub_id, **kwargs)
        assert failed["valid"] is False
        assert any(needle in item for item in failed["errors"])

    # 结构非法：缺字段/多字段/非法告警结构必须抛 ValueError。
    for broken in (
        {k: v for k, v in envelope.items() if k != "signature"},
        {**envelope, "extra": True},
        {**envelope, "alert_sha256": "XYZ"},
        {**envelope, "alert": {**alert, "exit_code": 9}},
        {**envelope, "sender_key_id": "bad id"},
        {**envelope, "signature": "not-base64!"},
    ):
        with pytest.raises(ValueError):
            monitor.validate_monitor_alert_envelope(broken)

    envelope_path = tmp_path / "alert_envelope.json"
    envelope_path.write_text(
        json.dumps(envelope, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    out_path = tmp_path / "verify_report.json"
    rc = alert_verifier.main(
        [
            "--envelope", str(envelope_path),
            "--public-key", str(keys["public_path"]),
            "--expect-alert-sha256", envelope["alert_sha256"],
            "--expect-log-id", "wrong-log-id",
            "--expect-exit-code", "1",
            "--out", str(out_path),
        ]
    )
    assert rc == 0
    report = json.loads(out_path.read_text(encoding="utf-8"))
    assert report["valid"] is True
    assert report["alert_sha256"] == envelope["alert_sha256"]
    assert report["sender_key_id"] == keys["key_id"]
    assert report["exit_code"] == 1
    assert report["severity"] == "critical"
    assert report["errors"] == []

    # 期望值不符 -> 退出码 1；结构/公钥/参数非法 -> 退出码 2。
    rc = alert_verifier.main(
        [
            "--envelope", str(envelope_path),
            "--public-key", str(keys["public_path"]),
            "--expect-log-id", "other-log",
        ]
    )
    assert rc == 1
    capsys.readouterr()
    bad_path = tmp_path / "bad_envelope.json"
    bad_path.write_text("{not-json", encoding="utf-8")
    rc = alert_verifier.main(
        ["--envelope", str(bad_path), "--public-key", str(keys["public_path"])]
    )
    assert rc == 2
    assert "invalid monitor alert envelope input" in capsys.readouterr().err
    rc = alert_verifier.main(
        [
            "--envelope", str(envelope_path),
            "--public-key", str(keys["public_path"]),
            "--expect-alert-sha256", "XYZ",
        ]
    )
    assert rc == 2
    capsys.readouterr()


def test_monitor_alert_webhook_retry_success_and_delivery_log(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_keys = _key_bundle(tmp_path, "log")
    alert_keys = _key_bundle(tmp_path, "alert")
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, log_keys["private_key"], log_keys["key_id"], [HEX_A, HEX_B])
    alert_file = tmp_path / "alerts.jsonl"
    delivery_log = tmp_path / "alert_deliveries.jsonl"
    report_out = tmp_path / "bad_report.json"
    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        with _webhook_server([500, 201]) as webhook:
            rc = monitor.main(
                _monitor_args(
                    mirror["url"],
                    log_keys["public_path"],
                    alert_file=alert_file,
                    webhook_url=webhook["url"],
                    alert_key=alert_keys["private_path"],
                    delivery_log=delivery_log,
                    token="alert-secret-token",
                    report_out=report_out,
                )
            )
            assert rc == 1
            assert len(webhook["requests"]) == 2
            pub_key, pub_id = anchor.load_log_public_key(alert_keys["public_path"])
            first_body = webhook["requests"][0]["json"]
            assert first_body == webhook["requests"][1]["json"]
            assert webhook["requests"][0]["path"] == "/hooks/alerts"
            assert (
                webhook["requests"][0]["headers"]["authorization"]
                == "Bearer alert-secret-token"
            )
            assert (
                webhook["requests"][0]["headers"]["x-framepilot-alert-key-id"]
                == alert_keys["key_id"]
            )
            check = monitor.verify_monitor_alert_envelope(
                first_body, pub_key, pub_id
            )
            assert check["valid"] is True
            assert check["exit_code"] == 1
            assert check["log_id"] == "wrong-log-id"

            alert_lines = alert_file.read_text(encoding="utf-8").strip().splitlines()
            assert len(alert_lines) == 1
            alert = json.loads(alert_lines[0])
            assert first_body["alert"] == alert
            assert first_body["alert_sha256"] == monitor.monitor_alert_sha256(alert)
            report_doc = json.loads(report_out.read_text(encoding="utf-8"))
            assert alert["report_sha256"] == monitor.monitor_report_sha256(report_doc)
            assert report_doc["valid"] is False

            delivery_lines = delivery_log.read_text(encoding="utf-8").strip().splitlines()
            assert len(delivery_lines) == 1
            record = json.loads(delivery_lines[0])
            assert record["delivery_version"] == 1
            assert record["delivery_type"] == monitor.MONITOR_ALERT_DELIVERY_TYPE
            assert record["alert_sha256"] == first_body["alert_sha256"]
            assert record["sender_key_id"] == alert_keys["key_id"]
            assert record["envelope_sha256"] == monitor._sha256_doc(first_body)
            assert record["target"] == webhook["url"]
            assert record["delivered"] is True
            assert record["attempt_count"] == 2
            assert record["http_status"] == 201
            assert record["error"] is None
            assert [item["http_status"] for item in record["attempts"]] == [500, 201]
            assert [item["ok"] for item in record["attempts"]] == [False, True]
        # 配置错误（公钥文件不存在）也会签名外送 exit_code=2 的告警。
        cfg_alert_file = tmp_path / "cfg_alerts.jsonl"
        with _webhook_server([202]) as webhook:
            rc = monitor.main(
                _monitor_args(
                    mirror["url"],
                    tmp_path / "missing_log_public.pem",
                    log_id=LOG_ID,
                    alert_file=cfg_alert_file,
                    webhook_url=webhook["url"],
                    alert_key=alert_keys["private_path"],
                    delivery_log=tmp_path / "cfg_deliveries.jsonl",
                )
            )
            assert rc == 2
            assert len(webhook["requests"]) == 1
            envelope = webhook["requests"][0]["json"]
            pub_key, pub_id = anchor.load_log_public_key(alert_keys["public_path"])
            check = monitor.verify_monitor_alert_envelope(envelope, pub_key, pub_id)
            assert check["valid"] is True
            assert check["exit_code"] == 2
            assert any(
                "invalid monitor configuration" in item
                for item in envelope["alert"]["errors"]
            )
    capsys.readouterr()


def test_monitor_alert_webhook_failure_escalates_and_no_retry_on_4xx(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_keys = _key_bundle(tmp_path, "log")
    alert_keys = _key_bundle(tmp_path, "alert")
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, log_keys["private_key"], log_keys["key_id"], [HEX_A])
    alert_file = tmp_path / "alerts.jsonl"
    delivery_log = tmp_path / "deliveries.jsonl"
    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        # 4xx 不可重试：只发 1 次；原报告失败应为 1，但告警投递失败必须升级为退出码 2。
        with _webhook_server([400]) as webhook:
            rc = monitor.main(
                _monitor_args(
                    mirror["url"],
                    log_keys["public_path"],
                    alert_file=alert_file,
                    webhook_url=webhook["url"],
                    alert_key=alert_keys["private_path"],
                    delivery_log=delivery_log,
                    max_attempts=3,
                    backoff=0.0,
                )
            )
            assert rc == 2
            assert len(webhook["requests"]) == 1
            err = capsys.readouterr().err
            assert "failed to deliver monitor alert webhook: HTTP 400 after 1 attempt(s)" in err
            assert len(alert_file.read_text(encoding="utf-8").strip().splitlines()) == 1
            record = json.loads(
                delivery_log.read_text(encoding="utf-8").strip().splitlines()[0]
            )
            assert record["delivered"] is False
            assert record["attempt_count"] == 1
            assert record["http_status"] == 400
            assert record["attempts"][0]["retryable"] is False

        # 5xx 可重试：达到最大尝试次数后失败关闭，仍保留本地告警与投递记录。
        with _webhook_server([503, 503]) as webhook:
            rc = monitor.main(
                _monitor_args(
                    mirror["url"],
                    log_keys["public_path"],
                    alert_file=alert_file,
                    webhook_url=webhook["url"],
                    alert_key=alert_keys["private_path"],
                    delivery_log=delivery_log,
                    max_attempts=2,
                    backoff=0.0,
                )
            )
            assert rc == 2
            assert len(webhook["requests"]) == 2
            capsys.readouterr()
            alerts = alert_file.read_text(encoding="utf-8").strip().splitlines()
            records = delivery_log.read_text(encoding="utf-8").strip().splitlines()
            assert len(alerts) == 2
            assert len(records) == 2
            last = json.loads(records[-1])
            assert last["delivered"] is False
            assert last["attempt_count"] == 2
            assert last["http_status"] == 503
            assert last["error"] == "HTTP 503"
            assert [item["http_status"] for item in last["attempts"]] == [503, 503]


def test_monitor_alert_webhook_config_fail_closed_and_scheduler_passthrough(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log_keys = _key_bundle(tmp_path, "log")
    alert_keys = _key_bundle(tmp_path, "alert")
    journal = tmp_path / "a.jsonl"
    _seed_journal(journal, log_keys["private_key"], log_keys["key_id"], [HEX_A])
    alert_file = tmp_path / "config_alerts.jsonl"
    mirror_url = "http://127.0.0.1:1"

    config_cases = [
        ["--alert-webhook", "http://127.0.0.1:1/hook"],  # 缺 signing key
        ["--alert-signing-key", str(alert_keys["private_path"])],  # 缺 webhook
        ["--alert-delivery-log", str(tmp_path / "d.jsonl")],  # 缺 webhook
        ["--alert-webhook-token", "secret"],  # 缺 webhook
    ]
    for extra in config_cases:
        rc = monitor.main(
            [
                "--log-id", LOG_ID,
                "--log-public-key", str(log_keys["public_path"]),
                "--mirror", f"main={mirror_url}",
                "--alert-file", str(alert_file),
                *extra,
            ]
        )
        assert rc == 2
    # webhook 未与 alert-file 搭配、URL 内嵌凭据、非法尝试次数、签名私钥不存在。
    explicit_cases = [
        [
            "--log-id", LOG_ID,
            "--log-public-key", str(log_keys["public_path"]),
            "--mirror", f"main={mirror_url}",
            "--alert-webhook", mirror_url,
            "--alert-signing-key", str(alert_keys["private_path"]),
        ],
        [
            "--log-id", LOG_ID,
            "--log-public-key", str(log_keys["public_path"]),
            "--mirror", f"main={mirror_url}",
            "--alert-file", str(alert_file),
            "--alert-webhook", "http://user:pass@127.0.0.1:1/hook",
            "--alert-signing-key", str(alert_keys["private_path"]),
        ],
        [
            "--log-id", LOG_ID,
            "--log-public-key", str(log_keys["public_path"]),
            "--mirror", f"main={mirror_url}",
            "--alert-file", str(alert_file),
            "--alert-webhook", mirror_url,
            "--alert-signing-key", str(alert_keys["private_path"]),
            "--alert-webhook-max-attempts", "0",
        ],
        [
            "--log-id", LOG_ID,
            "--log-public-key", str(log_keys["public_path"]),
            "--mirror", f"main={mirror_url}",
            "--alert-file", str(alert_file),
            "--alert-webhook", mirror_url,
            "--alert-signing-key", str(tmp_path / "missing.pem"),
        ],
    ]
    for args in explicit_cases:
        rc = monitor.main(args)
        assert rc == 2, (args, capsys.readouterr().err)
    # 本地告警在配置错误时仍可写入；缺 alert-file 的用例不写告警。
    assert len(alert_file.read_text(encoding="utf-8").strip().splitlines()) >= 3
    capsys.readouterr()

    # 调度器透传告警 webhook：单轮失败停止，签名信封送达，退出码 1 且状态一致。
    report_dir = tmp_path / "runs"
    scheduler_alert_file = tmp_path / "scheduler_alerts.jsonl"
    scheduler_delivery = tmp_path / "scheduler_deliveries.jsonl"
    with _running_mirror(journal, log_keys["private_key"], log_keys["key_id"]) as mirror:
        with _webhook_server([200]) as webhook:
            rc = scheduler.main(
                [
                    "--report-dir", str(report_dir),
                    "--interval", "0",
                    "--max-runs", "1",
                    "--stop-on-failure",
                    "--log-id", "wrong-log-id",
                    "--log-public-key", str(log_keys["public_path"]),
                    "--mirror", f"main={mirror['url']}",
                    "--timeout", "5",
                    "--alert-file", str(scheduler_alert_file),
                    "--alert-webhook", webhook["url"],
                    "--alert-signing-key", str(alert_keys["private_path"]),
                    "--alert-delivery-log", str(scheduler_delivery),
                    "--alert-webhook-timeout", "5",
                    "--alert-webhook-max-attempts", "2",
                    "--alert-webhook-backoff", "0",
                ]
            )
            assert rc == 1
            assert len(webhook["requests"]) == 1
            pub_key, pub_id = anchor.load_log_public_key(alert_keys["public_path"])
            assert monitor.verify_monitor_alert_envelope(
                webhook["requests"][0]["json"], pub_key, pub_id
            )["valid"] is True
            assert len(
                scheduler_alert_file.read_text(encoding="utf-8").strip().splitlines()
            ) == 1
            delivery = json.loads(
                scheduler_delivery.read_text(encoding="utf-8").strip().splitlines()[0]
            )
            assert delivery["delivered"] is True
            state = json.loads(
                (report_dir / "scheduler_state.json").read_text(encoding="utf-8")
            )
            assert state["run_count"] == 1
            assert state["last_exit_code"] == 1
            assert state["stopped_reason"] == "stop_on_failure"
    capsys.readouterr()