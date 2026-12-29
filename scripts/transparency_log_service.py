#!/usr/bin/env python3
"""FramePilot 外部只追加透明日志参考服务（v0.5.42）。

用途：部署在独立主机/存储上的最小可信时间戳与透明日志服务，为 FramePilot 联合
验证清单摘要提供独立于本地证据目录的只追加记录与 Ed25519 签名回执：

- 日志条目只保存声明类型与 SHA-256 摘要，不保存原始业务数据；
- 每条追加生成 RFC 6962 风格 Merkle 树叶子与包含证明；
- 签名检查点绑定 log_id、tree_size、root_hash、issued_at 与 key_id；
- 提供健康检查、当前检查点、当前条目回执（用于在线包含性复核）以及任意历史
  树大小之间的一致性证明（v0.5.42，用于多镜像检查点交叉监控与防分叉校验）。

生产环境应把本服务与 FramePilot 审计归档部署在不同信任域，并对接持久化/只追加
存储；本参考实现使用本地 JSONL 日志与单进程锁，适合单机验收与小规模运维。

HTTP 协议：
    GET  /healthz
    GET  /v1/checkpoint
    GET  /v1/receipt/<log_index>
    GET  /v1/consistency/<first_tree_size>/<second_tree_size>
    POST /v1/log   {"statement_sha256": "<hex64>", "statement_type": "<type>"}
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

try:
    import external_anchor as anchor
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import external_anchor as anchor


class TransparencyLogError(Exception):
    pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _normalize_timestamp(value: str) -> str:
    try:
        anchor._parse_iso_utc(value, "logged_at")
    except ValueError as exc:
        raise TransparencyLogError(str(exc)) from exc
    return value


def load_log_signing_key(path: str | Path) -> tuple[Any, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key_path = Path(path).expanduser()
    try:
        data = key_path.read_bytes()
    except OSError as exc:
        raise ValueError(f"failed to read transparency log private key: {exc}") from exc
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except Exception as exc:
        raise ValueError("invalid PEM private key for transparency log") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("transparency log private key must be Ed25519")
    raw_public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = f"ed25519:{anchor._sha256_hex(raw_public)[:16]}"
    return key, key_id


class TransparencyLogStore:
    """只追加透明日志存储与签名检查点生成器。"""

    def __init__(
        self,
        *,
        log_id: str,
        private_key: Any,
        key_id: str,
        journal_path: str | Path,
        now_fn: Callable[[], str] | None = None,
    ) -> None:
        if not isinstance(log_id, str) or not anchor.LOG_ID_RE.fullmatch(log_id):
            raise ValueError("log_id must match [A-Za-z0-9._:-]{1,128}")
        self.log_id = log_id
        self.private_key = private_key
        self.key_id = key_id
        self.journal_path = Path(journal_path).expanduser()
        self.journal_path.parent.mkdir(parents=True, exist_ok=True)
        self._now: Callable[[], str] = now_fn or _utc_now
        self._lock = threading.Lock()
        self._leaves: list[dict[str, Any]] = []
        self._leaf_hashes: list[str] = []
        self._load()

    def _load(self) -> None:
        if not self.journal_path.exists():
            return
        try:
            lines = self.journal_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise TransparencyLogError(f"failed to read transparency log journal: {exc}") from exc
        leaves: list[dict[str, Any]] = []
        hashes: list[str] = []
        last_logged = ""
        for line_number, line in enumerate(lines, start=1):
            if not line.strip():
                raise TransparencyLogError(f"journal line {line_number} is empty")
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise TransparencyLogError(
                    f"journal line {line_number} is not valid JSON: {exc.msg}"
                ) from exc
            if not isinstance(record, dict) or set(record.keys()) != {"leaf"}:
                raise TransparencyLogError(
                    f"journal line {line_number} must contain only leaf object"
                )
            try:
                leaf = anchor.validate_leaf_document(record["leaf"])
            except ValueError as exc:
                raise TransparencyLogError(f"journal line {line_number} invalid leaf: {exc}") from exc
            if leaf["log_id"] != self.log_id:
                raise TransparencyLogError(f"journal line {line_number} log_id mismatch")
            if leaf["log_index"] != len(leaves):
                raise TransparencyLogError(
                    f"journal line {line_number} log_index {leaf['log_index']} is not contiguous"
                )
            if last_logged and leaf["logged_at"] < last_logged:
                raise TransparencyLogError(
                    f"journal line {line_number} logged_at goes backwards"
                )
            last_logged = leaf["logged_at"]
            leaves.append(leaf)
            hashes.append(anchor.leaf_hash(leaf))
        self._leaves = leaves
        self._leaf_hashes = hashes

    @property
    def tree_size(self) -> int:
        return len(self._leaves)

    def _next_timestamp(self) -> str:
        value = _normalize_timestamp(self._now())
        if self._leaves and value < self._leaves[-1]["logged_at"]:
            raise TransparencyLogError(
                "transparency log clock rollback: new logged_at precedes previous entry"
            )
        return value

    def _sign_checkpoint(self, tree_size: int, root_hash: str, issued_at: str) -> dict[str, Any]:
        checkpoint: dict[str, Any] = {
            "checkpoint_version": anchor.CHECKPOINT_VERSION,
            "checkpoint_type": anchor.CHECKPOINT_TYPE,
            "log_id": self.log_id,
            "tree_size": tree_size,
            "root_hash": root_hash,
            "issued_at": issued_at,
            "signature_algorithm": "ed25519",
            "key_id": self.key_id,
        }
        signature = self.private_key.sign(anchor._canonical_json(checkpoint).encode("utf-8"))
        checkpoint["signature"] = base64.b64encode(signature).decode("ascii")
        return anchor.validate_checkpoint_document(checkpoint)

    def _build_receipt(self, index: int, tree_size: int, issued_at: str) -> dict[str, Any]:
        leaf = self._leaves[index]
        hashes = self._leaf_hashes
        root = anchor.merkle_root(hashes[:tree_size])
        checkpoint = self._sign_checkpoint(tree_size, root, issued_at)
        proof = anchor.inclusion_proof(hashes[:tree_size], index)
        receipt: dict[str, Any] = {
            "receipt_version": anchor.RECEIPT_VERSION,
            "receipt_type": anchor.RECEIPT_TYPE,
            "log_id": self.log_id,
            "log_index": index,
            "tree_size": tree_size,
            "statement_type": leaf["statement_type"],
            "statement_sha256": leaf["statement_sha256"],
            "logged_at": leaf["logged_at"],
            "leaf": leaf,
            "leaf_hash": hashes[index],
            "inclusion_proof": proof,
            "checkpoint": checkpoint,
        }
        receipt["receipt_sha256"] = anchor._receipt_digest(receipt)
        return anchor.validate_receipt_document(receipt)

    def append(self, statement_sha256: str, statement_type: str) -> dict[str, Any]:
        if not anchor._is_hex64(statement_sha256):
            raise ValueError("statement_sha256 must be 64 lowercase hex characters")
        if not isinstance(statement_type, str) or not anchor.STATEMENT_TYPE_RE.fullmatch(statement_type):
            raise ValueError("statement_type malformed")
        with self._lock:
            index = len(self._leaves)
            logged_at = self._next_timestamp()
            leaf = {
                "leaf_version": anchor.LEAF_VERSION,
                "log_id": self.log_id,
                "log_index": index,
                "statement_type": statement_type,
                "statement_sha256": statement_sha256,
                "logged_at": logged_at,
            }
            anchor.validate_leaf_document(leaf)
            leaf_digest = anchor.leaf_hash(leaf)
            # Persist before returning any receipt: never sign an entry that is not durable.
            line = json.dumps({"leaf": leaf}, ensure_ascii=False, separators=(",", ":")) + "\n"
            try:
                with self.journal_path.open("a", encoding="utf-8") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                raise TransparencyLogError(f"failed to append transparency log journal: {exc}") from exc
            self._leaves.append(leaf)
            self._leaf_hashes.append(leaf_digest)
            return self._build_receipt(index, len(self._leaves), logged_at)

    def checkpoint(self) -> dict[str, Any]:
        with self._lock:
            root = anchor.merkle_root(self._leaf_hashes)
            issued_at = _normalize_timestamp(self._now())
            if self._leaves and issued_at < self._leaves[-1]["logged_at"]:
                issued_at = self._leaves[-1]["logged_at"]
            return self._sign_checkpoint(len(self._leaves), root, issued_at)

    def current_receipt(self, index: int) -> dict[str, Any]:
        if not anchor._is_int(index) or index < 0:
            raise ValueError("log_index must be a non-negative integer")
        with self._lock:
            if index >= len(self._leaves):
                raise IndexError(f"log_index {index} not found")
            issued_at = _normalize_timestamp(self._now())
            if self._leaves and issued_at < self._leaves[-1]["logged_at"]:
                issued_at = self._leaves[-1]["logged_at"]
            return self._build_receipt(index, len(self._leaves), issued_at)

    def consistency(self, first_tree_size: int, second_tree_size: int) -> dict[str, Any]:
        """返回 [first_tree_size, second_tree_size] 历史树一致性证明文档。"""
        if not anchor._is_int(first_tree_size) or not anchor._is_int(second_tree_size):
            raise ValueError("tree sizes must be integers")
        if first_tree_size < 0 or second_tree_size < 0 or first_tree_size > second_tree_size:
            raise ValueError("require 0 <= first_tree_size <= second_tree_size")
        with self._lock:
            current_size = len(self._leaves)
            if second_tree_size > current_size:
                raise IndexError(
                    f"second_tree_size {second_tree_size} exceeds current tree size {current_size}"
                )
            return anchor.build_consistency_document(
                self._leaf_hashes,
                log_id=self.log_id,
                first_tree_size=first_tree_size,
                second_tree_size=second_tree_size,
            )


class TransparencyLogHandler(BaseHTTPRequestHandler):
    server_version = "FramePilotTransparencyLog/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _store(self) -> TransparencyLogStore:
        return self.server.store  # type: ignore[attr-defined]

    def _authorized_post(self) -> bool:
        token = self.server.auth_token  # type: ignore[attr-defined]
        if not token:
            return True
        header = self.headers.get("Authorization", "")
        return header == f"Bearer {token}"

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        store = self._store()
        if path == "/healthz":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "frame_pilot_transparency_log",
                    "log_id": store.log_id,
                    "key_id": store.key_id,
                    "tree_size": store.tree_size,
                },
            )
            return
        if path == "/v1/checkpoint":
            try:
                self._send_json(200, store.checkpoint())
            except TransparencyLogError as exc:
                self._send_json(500, {"error": str(exc)})
            return
        match = re.fullmatch(r"/v1/receipt/([0-9]+)", path)
        if match:
            try:
                receipt = store.current_receipt(int(match.group(1)))
            except IndexError as exc:
                self._send_json(404, {"error": str(exc)})
            except (ValueError, TransparencyLogError) as exc:
                self._send_json(400, {"error": str(exc)})
            else:
                self._send_json(200, receipt)
            return
        match = re.fullmatch(r"/v1/consistency/([0-9]+)/([0-9]+)", path)
        if match:
            try:
                proof = store.consistency(int(match.group(1)), int(match.group(2)))
            except IndexError as exc:
                self._send_json(404, {"error": str(exc)})
            except (ValueError, TransparencyLogError) as exc:
                self._send_json(400, {"error": str(exc)})
            else:
                self._send_json(200, proof)
            return
        self._send_json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path != "/v1/log":
            self._send_json(404, {"error": "not found"})
            return
        if not self._authorized_post():
            self._send_json(401, {"error": "unauthorized"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json(400, {"error": "invalid Content-Length"})
            return
        if length <= 0 or length > 65536:
            self._send_json(400, {"error": "request body must be 1..65536 bytes"})
            return
        try:
            body = self.rfile.read(length)
            payload = json.loads(body.decode("utf-8"))
        except Exception:
            self._send_json(400, {"error": "request body must be valid JSON"})
            return
        if not isinstance(payload, dict) or set(payload.keys()) != {
            "statement_sha256",
            "statement_type",
        }:
            self._send_json(
                400,
                {"error": "body must contain exactly statement_sha256 and statement_type"},
            )
            return
        try:
            receipt = self._store().append(
                payload["statement_sha256"], payload["statement_type"]
            )
        except ValueError as exc:
            self._send_json(400, {"error": str(exc)})
            return
        except TransparencyLogError as exc:
            self._send_json(500, {"error": str(exc)})
            return
        self._send_json(201, receipt)


class TransparencyLogServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        store: TransparencyLogStore,
        auth_token: str = "",
    ) -> None:
        super().__init__(server_address, TransparencyLogHandler)
        self.store = store
        self.auth_token = auth_token


def create_server(
    host: str,
    port: int,
    *,
    log_id: str,
    private_key: Any,
    key_id: str,
    journal_path: str | Path,
    auth_token: str = "",
    now_fn: Callable[[], str] | None = None,
) -> TransparencyLogServer:
    store = TransparencyLogStore(
        log_id=log_id,
        private_key=private_key,
        key_id=key_id,
        journal_path=journal_path,
        now_fn=now_fn,
    )
    return TransparencyLogServer((host, port), store, auth_token=auth_token)


def _parse_listen(value: str) -> tuple[str, int]:
    text = value.strip()
    if ":" not in text:
        raise ValueError("--listen must be HOST:PORT")
    host, port_text = text.rsplit(":", 1)
    if not host:
        raise ValueError("--listen host must not be empty")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("--listen port must be an integer") from exc
    if port < 0 or port > 65535:
        raise ValueError("--listen port must be within 0..65535")
    return host, port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="FramePilot 外部只追加透明日志参考服务")
    parser.add_argument("--listen", default="127.0.0.1:8090", help="监听地址 HOST:PORT")
    parser.add_argument("--log-id", required=True, help="透明日志标识")
    parser.add_argument("--private-key", required=True, help="Ed25519 私钥 PEM 路径")
    parser.add_argument("--journal", required=True, help="只追加日志文件 JSONL 路径")
    parser.add_argument(
        "--auth-token",
        default=os.environ.get("TRANSPARENCY_LOG_AUTH_TOKEN", ""),
        help="可选：POST /v1/log 的 Bearer token（默认读取 TRANSPARENCY_LOG_AUTH_TOKEN）",
    )
    args = parser.parse_args(argv)
    try:
        host, port = _parse_listen(args.listen)
        private_key, key_id = load_log_signing_key(args.private_key)
        server = create_server(
            host,
            port,
            log_id=args.log_id,
            private_key=private_key,
            key_id=key_id,
            journal_path=args.journal,
            auth_token=args.auth_token,
        )
    except (ValueError, TransparencyLogError) as exc:
        print(f"failed to start transparency log service: {exc}", file=sys.stderr)
        return 2
    bound_host, bound_port = server.server_address[:2]
    summary = {
        "status": "starting",
        "listen": f"{bound_host}:{bound_port}",
        "log_id": server.store.log_id,
        "key_id": key_id,
        "tree_size": server.store.tree_size,
        "journal": str(Path(args.journal).expanduser()),
    }
    print(json.dumps(summary, ensure_ascii=False), flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())