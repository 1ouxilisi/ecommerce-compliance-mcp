#!/usr/bin/env python3
"""生成审计 Ed25519 签名密钥对（默认写到当前目录）。

用法：
  python scripts/generate_audit_signing_key.py --out-dir ./secrets
  AUDIT_SIGNING_PRIVATE_KEY_PATH=./secrets/audit_signing_private.pem
  python scripts/verify_audit_bundle.py --bundle bundle.json --public-key ./secrets/audit_signing_public.pem

私有 PEM 权限设为 0600（POSIX），公钥可交给外部审计方；不要把私钥放入镜像或提交到仓库。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

DEFAULT_PRIVATE_NAME = "audit_signing_private.pem"
DEFAULT_PUBLIC_NAME = "audit_signing_public.pem"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="生成 Ed25519 审计签名密钥对")
    parser.add_argument("--out-dir", default=".", help="输出目录（默认当前目录）")
    parser.add_argument("--private-key", default=DEFAULT_PRIVATE_NAME, help="私钥文件名或绝对路径")
    parser.add_argument("--public-key", default=DEFAULT_PUBLIC_NAME, help="公钥文件名或绝对路径")
    parser.add_argument("--key-id", default="", help="可选 key_id；默认 ed25519:<公钥哈希前16位>")
    parser.add_argument("--force", action="store_true", help="允许覆盖已有密钥文件")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir).expanduser()
    private_path = Path(args.private_key).expanduser()
    if not private_path.is_absolute():
        private_path = out_dir / private_path
    public_path = Path(args.public_key).expanduser()
    if not public_path.is_absolute():
        public_path = out_dir / public_path
    if private_path.resolve() == public_path.resolve():
        print("private and public key paths must differ", file=sys.stderr)
        return 2
    existing = [str(p) for p in (private_path, public_path) if p.exists()]
    if existing and not args.force:
        print(f"refusing to overwrite existing key file(s): {', '.join(existing)}", file=sys.stderr)
        return 2

    key = Ed25519PrivateKey.generate()
    private_bytes = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_key = key.public_key()
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    raw_public = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = args.key_id.strip() or f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"

    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        private_path.write_bytes(private_bytes)
        public_path.write_bytes(public_bytes)
        if os.name != "nt":
            os.chmod(private_path, 0o600)
            os.chmod(public_path, 0o644)
    except OSError as exc:
        print(f"failed to write key files: {exc}", file=sys.stderr)
        return 1

    summary = {
        "algorithm": "ed25519",
        "key_id": key_id,
        "public_key": base64.b64encode(raw_public).decode("ascii"),
        "private_key_path": str(private_path),
        "public_key_path": str(public_path),
        "note": "keep private key secret; give only the public key to auditors",
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())