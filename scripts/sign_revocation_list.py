#!/usr/bin/env python3
"""生成并签名审计吊销列表（Ed25519，JSON）。

吊销列表由独立的吊销签发方 Ed25519 私钥签名，服务端只需固定其公钥即可在运行期
校验并热加载；吊销签发私钥不建议与审计签名私钥共用，更不能下发到服务端容器。

用法：
  python scripts/sign_revocation_list.py \
    --private-key ./secrets/revocation_private.pem \
    --crl-version 3 \
    --revoked-key-id ed25519:oldkeyid \
    --out ./secrets/revocation-list.json

  # 服务端配置示例
  AUDIT_SIGNING_REVOCATION_LIST_PATH=/run/secrets/revocation-list.json
  AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH=/run/secrets/revocation_public.pem
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _normalize_utc(value: str, field: str) -> tuple[str, datetime]:
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include timezone")
    utc = parsed.astimezone(timezone.utc)
    rendered = utc.isoformat(timespec="seconds").replace("+00:00", "Z")
    return rendered, utc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="生成并签名 Ed25519 审计吊销列表")
    parser.add_argument("--private-key", required=True, help="吊销签发方 Ed25519 私钥 PEM 路径")
    parser.add_argument("--crl-version", required=True, type=int, help="吊销列表版本号（正整数，单调递增）")
    parser.add_argument(
        "--revoked-key-id",
        action="append",
        default=[],
        help="已吊销的审计签名 key_id；可重复或逗号分隔",
    )
    parser.add_argument("--issued-at", default="", help="签发时间（ISO-8601，带时区；默认当前 UTC）")
    parser.add_argument(
        "--next-update",
        default="",
        help="下次更新时间（ISO-8601，带时区；默认 issued_at + 7 天）",
    )
    parser.add_argument("--out", default="", help="输出 JSON 路径；省略时打印到 stdout")
    args = parser.parse_args(argv)

    if args.crl_version < 1:
        print("crl-version must be a positive integer", file=sys.stderr)
        return 2
    revoked: list[str] = []
    for raw in args.revoked_key_id or []:
        for part in raw.split(","):
            key_id = part.strip()
            if not key_id:
                continue
            if not _KEY_ID_RE.fullmatch(key_id):
                print(f"invalid revoked key id: {key_id}", file=sys.stderr)
                return 2
            if key_id not in revoked:
                revoked.append(key_id)
    try:
        if args.issued_at:
            issued_text, issued_dt = _normalize_utc(args.issued_at, "issued_at")
        else:
            issued_dt = datetime.now(timezone.utc).replace(microsecond=0)
            issued_text = issued_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
        if args.next_update:
            next_text, next_dt = _normalize_utc(args.next_update, "next_update")
        else:
            next_dt = issued_dt + timedelta(days=7)
            next_text = next_dt.isoformat(timespec="seconds").replace("+00:00", "Z")
        if next_dt <= issued_dt:
            raise ValueError("next_update must be after issued_at")
        pem_text = Path(args.private_key).expanduser().read_text(encoding="utf-8")
        private_key = serialization.load_pem_private_key(pem_text.encode("utf-8"), password=None)
        if not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("private key must be an Ed25519 private key")
    except (OSError, ValueError) as exc:
        print(f"invalid input: {exc}", file=sys.stderr)
        return 2

    public_key = private_key.public_key()
    raw_public = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    authority_key_id = f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"
    payload: dict[str, Any] = {
        "version": 1,
        "crl_version": args.crl_version,
        "issued_at": issued_text,
        "next_update": next_text,
        "authority_key_id": authority_key_id,
        "revoked_key_ids": sorted(revoked),
        "signature_algorithm": "ed25519",
    }
    signature = base64.b64encode(private_key.sign(_canonical(payload).encode("utf-8"))).decode("ascii")
    document = dict(payload)
    document["signature"] = signature
    rendered = json.dumps(document, ensure_ascii=False, indent=2) + "\n"

    if args.out:
        out_path = Path(args.out).expanduser()
        tmp_path = out_path.with_name(
            f".{out_path.name}.tmp.{os.getpid()}"
        )
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(rendered)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, out_path)
        except OSError as exc:
            print(f"failed to write revocation list: {exc}", file=sys.stderr)
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return 1
    else:
        sys.stdout.write(rendered)

    summary = {
        "written": bool(args.out),
        "crl_version": args.crl_version,
        "issued_at": issued_text,
        "next_update": next_text,
        "authority_key_id": authority_key_id,
        "revoked_key_count": len(revoked),
        "out": args.out or None,
    }
    if args.out:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())