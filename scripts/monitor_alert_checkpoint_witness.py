#!/usr/bin/env python3
"""FramePilot 透明日志监控告警接收检查点独立见证服务（v0.5.62）。

职责：
- 独立持有见证 Ed25519 私钥与单调递增的检查点锚点状态；
- 接收告警接收服务提交的已签名接收账本检查点，先用钉扎的接收方公钥验签；
- 只接受严格领先或同记录数同快照（重签）的检查点，拒绝回滚与同高度分叉；
- 为每个被接受的检查点签发 Ed25519 见证回执，并原子持久化到独立状态文件；
- 通过 GET /v1/anchor 向接收服务返回最新见证回执用于回滚/分叉失败关闭校验。

失败关闭：接收方公钥/见证私钥/状态损坏、回滚、分叉、并发写失败或参数非法时
拒绝服务或报错，不静默覆盖历史锚点。
"""
from __future__ import annotations

import argparse
import hmac
import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

try:
    import external_anchor as anchor
    import monitor_alert_receiver as receiver
    import transparency_log_monitor as monitor
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import external_anchor as anchor
    import monitor_alert_receiver as receiver
    import transparency_log_monitor as monitor

SERVICE_VERSION = "0.18.0"
WITNESS_STATE_VERSION = 1
WITNESS_STATE_TYPE = "frame_pilot_monitor_alert_checkpoint_witness_state"
DEFAULT_LISTEN = "127.0.0.1:18448"
HEALTH_PATH = "/healthz"
ANCHOR_PATH = receiver.CHECKPOINT_WITNESS_PATH
ZERO_HASH = "0" * 64
DEFAULT_MAX_BODY_BYTES = 131_072

WITNESS_STATE_FIELDS = {
    "state_version",
    "state_type",
    "witness_id",
    "witness_key_id",
    "receiver_key_id",
    "witness_seq",
    "latest_receipt",
    "state_sha256",
}


def witness_state_sha256(doc: dict[str, Any]) -> str:
    """见证状态摘要：除 state_sha256 外全部字段规范 JSON 的 SHA-256。"""
    if not isinstance(doc, dict):
        raise ValueError("checkpoint witness state must be a JSON object")
    body = {k: v for k, v in doc.items() if k != "state_sha256"}
    return monitor._sha256_doc(body)


def validate_witness_state_structure(doc: Any) -> dict[str, Any]:
    """严格校验见证持久化状态结构；回执密码学校验在 load 阶段完成。"""
    if not isinstance(doc, dict):
        raise ValueError("checkpoint witness state must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(WITNESS_STATE_FIELDS - fields)
    extra = sorted(fields - WITNESS_STATE_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("checkpoint witness state " + "; ".join(details))
    if doc["state_version"] != WITNESS_STATE_VERSION:
        raise ValueError("unsupported checkpoint witness state_version")
    if doc["state_type"] != WITNESS_STATE_TYPE:
        raise ValueError("unsupported checkpoint witness state_type")
    if (
        not isinstance(doc["witness_id"], str)
        or not doc["witness_id"]
        or len(doc["witness_id"]) > 256
    ):
        raise ValueError("checkpoint witness state witness_id invalid")
    receiver._validate_key_id(doc["witness_key_id"], "witness state witness_key_id")
    receiver._validate_key_id(doc["receiver_key_id"], "witness state receiver_key_id")
    seq = doc["witness_seq"]
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise ValueError("checkpoint witness state witness_seq must be a non-negative integer")
    latest = doc["latest_receipt"]
    if seq == 0:
        if latest is not None:
            raise ValueError("checkpoint witness state with witness_seq 0 must have null latest_receipt")
    else:
        if not isinstance(latest, dict):
            raise ValueError("checkpoint witness state with witness_seq > 0 requires latest_receipt")
        receiver.validate_checkpoint_witness_receipt(latest)
    receiver._validate_hex64(doc["state_sha256"], "checkpoint witness state_sha256")
    computed = witness_state_sha256(doc)
    if doc["state_sha256"] != computed:
        raise ValueError("checkpoint witness state_sha256 mismatch")
    return doc


def _make_witness_state(
    *,
    witness_id: str,
    witness_key_id: str,
    receiver_key_id: str,
    witness_seq: int,
    latest_receipt: dict[str, Any] | None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "state_version": WITNESS_STATE_VERSION,
        "state_type": WITNESS_STATE_TYPE,
        "witness_id": witness_id,
        "witness_key_id": witness_key_id,
        "receiver_key_id": receiver_key_id,
        "witness_seq": witness_seq,
        "latest_receipt": latest_receipt,
    }
    doc["state_sha256"] = witness_state_sha256(doc)
    return validate_witness_state_structure(doc)


def load_witness_state(
    path: str | Path,
    *,
    witness_id: str,
    witness_key_id: str,
    receiver_key_id: str,
) -> dict[str, Any]:
    """读取并校验见证状态结构/摘要/身份；缺失时返回空状态，损坏时失败关闭。"""
    state_path = Path(path).expanduser()
    if not state_path.exists():
        return _make_witness_state(
            witness_id=witness_id,
            witness_key_id=witness_key_id,
            receiver_key_id=receiver_key_id,
            witness_seq=0,
            latest_receipt=None,
        )
    try:
        doc = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"failed to read checkpoint witness state: {exc}") from exc
    validate_witness_state_structure(doc)
    if doc["witness_id"] != witness_id:
        raise ValueError(
            f"checkpoint witness state witness_id {doc['witness_id']} != {witness_id}"
        )
    if doc["witness_key_id"] != witness_key_id:
        raise ValueError(
            "checkpoint witness state witness_key_id does not match pinned witness key"
        )
    if doc["receiver_key_id"] != receiver_key_id:
        raise ValueError(
            "checkpoint witness state receiver_key_id does not match pinned receiver key"
        )
    return doc


def verify_witness_state_receipt(
    state: dict[str, Any], *, witness_public_key: Any, witness_key_id: str
) -> dict[str, Any]:
    """校验状态内最新见证回执的签名、身份与 witness_seq 一致性。"""
    validate_witness_state_structure(state)
    latest = state["latest_receipt"]
    if state["witness_seq"] == 0:
        if latest is not None:
            raise ValueError("checkpoint witness empty state contains a receipt")
        return {"valid": True, "witness_seq": 0, "errors": []}
    report = receiver.verify_checkpoint_witness_receipt(
        latest,
        witness_public_key,
        witness_key_id,
        expected_witness_id=state["witness_id"],
        expected_receiver_key_id=state["receiver_key_id"],
    )
    if not report["valid"]:
        raise ValueError(
            "checkpoint witness state latest receipt invalid: "
            + "; ".join(report["errors"][:5])
        )
    if report["witness_seq"] != state["witness_seq"]:
        raise ValueError(
            "checkpoint witness state witness_seq does not match latest_receipt.witness_seq"
        )
    if report["witness_key_id"] != witness_key_id:
        raise ValueError("checkpoint witness state receipt witness_key_id mismatch")
    return report


def _write_witness_state(path: Path, state: dict[str, Any]) -> Path:
    validate_witness_state_structure(state)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".witness-state-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return path


class CheckpointWitnessError(ValueError):
    """检查点见证服务失败关闭异常。"""


class CheckpointWitnessApp:
    """可测试的检查点见证处理器：独立验签、单调锚点、回滚/分叉拒绝与原子持久化。"""

    def __init__(
        self,
        *,
        witness_id: str,
        witness_key: Any,
        witness_key_id: str,
        receiver_public_key: Any,
        receiver_key_id: str,
        state_path: str | Path,
        bearer_token: str = "",
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        lock_timeout: float = monitor.DEFAULT_LOCK_TIMEOUT,
    ) -> None:
        if not isinstance(witness_id, str) or not witness_id or len(witness_id) > 256:
            raise ValueError("witness_id must be a non-empty string")
        receiver._validate_key_id(witness_key_id, "witness_key_id")
        receiver._validate_key_id(receiver_key_id, "receiver_key_id")
        if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or max_body_bytes < 1:
            raise ValueError("max_body_bytes must be a positive integer")
        if lock_timeout <= 0:
            raise ValueError("lock_timeout must be positive")
        self.witness_id = witness_id
        self.witness_key = witness_key
        self.witness_key_id = witness_key_id
        self.receiver_public_key = receiver_public_key
        self.receiver_key_id = receiver_key_id
        self.state_path = Path(state_path).expanduser()
        self.bearer_token = bearer_token or ""
        self.max_body_bytes = max_body_bytes
        self.lock_timeout = float(lock_timeout)
        self._thread_lock = threading.Lock()
        with monitor.state_lock(self.state_path, timeout=self.lock_timeout):
            self._state = load_witness_state(
                self.state_path,
                witness_id=self.witness_id,
                witness_key_id=self.witness_key_id,
                receiver_key_id=self.receiver_key_id,
            )
            verify_witness_state_receipt(
                self._state,
                witness_public_key=witness_key.public_key(),
                witness_key_id=self.witness_key_id,
            )

    def _authorized(self, headers: dict[str, str]) -> bool:
        if not self.bearer_token:
            return True
        value = headers.get("authorization", "")
        return hmac.compare_digest(value, f"Bearer {self.bearer_token}")

    def _respond(self, status: int, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return status, payload

    def health(self) -> tuple[int, dict[str, Any]]:
        with self._thread_lock:
            state = self._state
            latest = state["latest_receipt"]
            payload = {
                "status": "ok",
                "service_version": SERVICE_VERSION,
                "witness_id": self.witness_id,
                "witness_key_id": self.witness_key_id,
                "receiver_key_id": self.receiver_key_id,
                "witness_seq": state["witness_seq"],
                "anchored": latest is not None,
                "checkpoint_records": latest["checkpoint_records"] if latest else None,
                "checkpoint_head_hash": latest["checkpoint_head_hash"] if latest else None,
                "checkpoint_sha256": latest["checkpoint_sha256"] if latest else None,
                "state_file": str(self.state_path),
                "state_sha256": state["state_sha256"],
            }
        return self._respond(200, payload)

    def anchor_checkpoint(
        self, checkpoint_doc: Any
    ) -> tuple[int, dict[str, Any]]:
        """验签并单调锚定接收检查点；回滚或同高度分叉返回 409。"""
        try:
            receiver.validate_alert_receiver_checkpoint(checkpoint_doc)
        except ValueError as exc:
            return self._respond(
                400, {"anchored": False, "error": f"invalid receiver checkpoint: {exc}"}
            )
        verification = receiver.verify_alert_receiver_checkpoint(
            checkpoint_doc, self.receiver_public_key, self.receiver_key_id
        )
        if not verification["valid"]:
            return self._respond(
                422,
                {
                    "anchored": False,
                    "error": "receiver checkpoint verification failed",
                    "errors": verification["errors"],
                },
            )
        with self._thread_lock:
            latest = self._state["latest_receipt"]
            if latest is not None:
                submitted_records = checkpoint_doc["records"]
                anchored_records = latest["checkpoint_records"]
                if submitted_records < anchored_records:
                    return self._respond(
                        409,
                        {
                            "anchored": False,
                            "error": "receiver checkpoint rollback behind witness anchor",
                            "witness_seq": self._state["witness_seq"],
                            "anchored_records": anchored_records,
                            "submitted_records": submitted_records,
                        },
                    )
                if submitted_records == anchored_records:
                    pairs = (
                        ("last_seq", "checkpoint_last_seq"),
                        ("accepted", "checkpoint_accepted"),
                        ("duplicates", "checkpoint_duplicates"),
                        ("head_hash", "checkpoint_head_hash"),
                    )
                    mismatches = [
                        f"{local_key} mismatch: submitted {checkpoint_doc[local_key]} != "
                        f"witness-anchored {latest[anchored_key]}"
                        for local_key, anchored_key in pairs
                        if checkpoint_doc[local_key] != latest[anchored_key]
                    ]
                    if mismatches:
                        return self._respond(
                            409,
                            {
                                "anchored": False,
                                "error": "receiver checkpoint fork at witness-anchored records",
                                "witness_seq": self._state["witness_seq"],
                                "anchored_records": anchored_records,
                                "submitted_records": submitted_records,
                                "mismatches": mismatches[:5],
                            },
                        )
                    if checkpoint_doc["checkpoint_sha256"] == latest["checkpoint_sha256"]:
                        return self._respond(200, latest)
            new_seq = self._state["witness_seq"] + 1
            try:
                receipt = receiver.build_checkpoint_witness_receipt(
                    checkpoint_doc,
                    witness_key=self.witness_key,
                    witness_key_id=self.witness_key_id,
                    witness_id=self.witness_id,
                    witness_seq=new_seq,
                    witnessed_at=anchor.utc_now(),
                )
                new_state = _make_witness_state(
                    witness_id=self.witness_id,
                    witness_key_id=self.witness_key_id,
                    receiver_key_id=self.receiver_key_id,
                    witness_seq=new_seq,
                    latest_receipt=receipt,
                )
                with monitor.state_lock(
                    self.state_path, timeout=self.lock_timeout
                ):
                    _write_witness_state(self.state_path, new_state)
                self._state = new_state
            except (OSError, ValueError, monitor.MonitorError) as exc:
                return self._respond(
                    500,
                    {
                        "anchored": False,
                        "error": f"failed to persist checkpoint witness anchor: {exc}",
                    },
                )
        return self._respond(201, receipt)

    def process_request(
        self, method: str, path: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, dict[str, Any]]:
        h = {str(k).lower(): str(v) for k, v in headers.items()}
        clean_path = path.split("?", 1)[0]
        if clean_path == HEALTH_PATH:
            if method != "GET":
                return self._respond(
                    405, {"anchored": False, "error": "method not allowed"}
                )
            return self.health()
        if clean_path != ANCHOR_PATH:
            return self._respond(404, {"anchored": False, "error": "not found"})
        if method == "GET":
            with self._thread_lock:
                latest = self._state["latest_receipt"]
            if latest is None:
                return self._respond(
                    404, {"anchored": False, "error": "no checkpoint anchor yet"}
                )
            return self._respond(200, latest)
        if method != "POST":
            return self._respond(
                405, {"anchored": False, "error": "method not allowed"}
            )
        if not self._authorized(h):
            return self._respond(
                401,
                {"anchored": False, "error": "missing or invalid bearer token"},
            )
        content_type = h.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            return self._respond(
                415,
                {"anchored": False, "error": "Content-Type must be application/json"},
            )
        if len(body) > self.max_body_bytes:
            return self._respond(
                413,
                {
                    "anchored": False,
                    "error": "request body exceeds max_body_bytes",
                    "max_body_bytes": self.max_body_bytes,
                },
            )
        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return self._respond(
                400, {"anchored": False, "error": f"invalid checkpoint JSON: {exc}"}
            )
        return self.anchor_checkpoint(payload)


def make_http_server(
    host: str, port: int, app: CheckpointWitnessApp
) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "FramePilotCheckpointWitness/" + SERVICE_VERSION
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
            sys.stderr.write(
                "%s - - [%s] %s\n"
                % (
                    self.client_address[0],
                    self.log_date_time_string(),
                    fmt % args,
                )
            )

        def _dispatch(self, method: str) -> None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
                body = b""
            if length < 0:
                payload = json.dumps(
                    {"anchored": False, "error": "invalid Content-Length"}
                ).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
                return
            read_limit = app.max_body_bytes + 1
            body = self.rfile.read(min(length, read_limit)) if length else b""
            if length > app.max_body_bytes and len(body) > app.max_body_bytes:
                body = b"x" * (app.max_body_bytes + 1)
            headers = {k.lower(): v for k, v in self.headers.items()}
            status, result = app.process_request(method, self.path, headers, body)
            payload = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch("PUT")

    return ThreadingHTTPServer((host, port), Handler)


def _parse_listen(value: str) -> tuple[str, int]:
    if not isinstance(value, str) or ":" not in value:
        raise ValueError("--listen must be HOST:PORT")
    host, port_text = value.rsplit(":", 1)
    if not host:
        raise ValueError("--listen host is required")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("--listen port must be an integer") from exc
    if not (1 <= port <= 65535):
        raise ValueError("--listen port must be between 1 and 65535")
    return host, port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="FramePilot 透明日志监控告警接收检查点独立见证服务"
    )
    parser.add_argument("--listen", default=DEFAULT_LISTEN, help="监听 HOST:PORT")
    parser.add_argument("--witness-id", required=True, help="见证服务唯一标识")
    parser.add_argument(
        "--witness-key", required=True, help="见证 Ed25519 签名私钥 PEM 路径"
    )
    parser.add_argument(
        "--receiver-public-key",
        required=True,
        help="钉扎的告警接收服务检查点 Ed25519 公钥 PEM 路径",
    )
    parser.add_argument("--state", required=True, help="见证持久化状态 JSON 路径")
    parser.add_argument(
        "--bearer-token",
        default="",
        help="可选：请求 Bearer token；默认读取 FRAMEPILOT_CHECKPOINT_WITNESS_TOKEN",
    )
    parser.add_argument(
        "--max-body-bytes",
        type=int,
        default=DEFAULT_MAX_BODY_BYTES,
        help="请求体最大字节数",
    )
    parser.add_argument(
        "--lock-timeout",
        type=float,
        default=monitor.DEFAULT_LOCK_TIMEOUT,
        help="状态文件锁超时秒数",
    )
    args = parser.parse_args(argv)
    try:
        host, port = _parse_listen(args.listen.strip())
        if not args.state.strip():
            raise ValueError("--state is required")
        witness_key, witness_key_id = monitor._load_ed25519_signing_key(
            args.witness_key.strip(), "checkpoint witness"
        )
        receiver_public_key, receiver_key_id = anchor.load_log_public_key(
            args.receiver_public_key.strip()
        )
        bearer_token = (
            args.bearer_token.strip()
            or os.environ.get("FRAMEPILOT_CHECKPOINT_WITNESS_TOKEN", "").strip()
        )
        app = CheckpointWitnessApp(
            witness_id=args.witness_id.strip(),
            witness_key=witness_key,
            witness_key_id=witness_key_id,
            receiver_public_key=receiver_public_key,
            receiver_key_id=receiver_key_id,
            state_path=args.state.strip(),
            bearer_token=bearer_token,
            max_body_bytes=args.max_body_bytes,
            lock_timeout=args.lock_timeout,
        )
        server = make_http_server(host, port, app)
    except (ValueError, OSError, monitor.MonitorError) as exc:
        print(
            f"invalid monitor alert checkpoint witness configuration: {exc}",
            file=sys.stderr,
        )
        return 2
    actual_host, actual_port = server.server_address[:2]
    print(
        json.dumps(
            {
                "status": "listening",
                "service_version": SERVICE_VERSION,
                "listen": f"{actual_host}:{actual_port}",
                "witness_id": app.witness_id,
                "witness_key_id": app.witness_key_id,
                "receiver_key_id": app.receiver_key_id,
                "state": str(app.state_path),
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())