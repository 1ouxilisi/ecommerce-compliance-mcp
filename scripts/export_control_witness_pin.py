#!/usr/bin/env python3
"""从已验证的控制状态外部见证文件导出只读钉住检查点（v0.31.0）。

用于首次创建或一次性导出检查点；已有只读钉住检查点的单调推进请使用
``scripts/advance_control_witness_pin.py``（v0.32.0），它会校验现有钉住与见证一致性并拒绝回退。

钉住文件（`AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH`）是一份只读 JSON，
记录见证历史中某一完整前缀的末条 `history_seq`、`sequence` 与 `entry_hash`。
把它放到服务账号无法改写的挂载（例如宿主机只读文件或受保护目录）后，即使
攻击者把共享控制状态、锚链与见证三个文件一起回滚到更早前缀，服务仍会因
“锚链条目数短于钉住检查点”而失败关闭。

脚本只负责本地一致性预检与原子导出，不替代服务启动时的锚链验签/见证校验；
钉住检查点不会自动前进，需在每次批准的控制变更后由外部重新导出并更新。

用法：
  python scripts/export_control_witness_pin.py --witness /witness/audit-auto-control.witness.jsonl --out /protected/control-witness.pin.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
SIGNATURE_FIELDS = ("signature_algorithm", "key_id", "public_key", "signature")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _entry_hash(entry: dict[str, Any]) -> str:
    payload = {
        key: value
        for key, value in entry.items()
        if key != "entry_hash" and key not in SIGNATURE_FIELDS
    }
    canonical = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _validate_witness_prefix(raw: str) -> list[dict[str, Any]]:
    lines = raw.splitlines()
    if not lines or any(not line.strip() for line in lines):
        raise ValueError("witness file is empty or contains blank lines")
    entries: list[dict[str, Any]] = []
    expected_prev = GENESIS_HASH
    previous_sequence = 0
    for index, line in enumerate(lines, start=1):
        try:
            entry = json.loads(line)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"malformed JSON at line {index}") from exc
        if not isinstance(entry, dict):
            raise ValueError(f"line {index} is not a JSON object")
        version = entry.get("version")
        history_seq = entry.get("history_seq")
        prev_hash = entry.get("prev_hash")
        sequence = entry.get("sequence")
        state_sha256 = entry.get("state_sha256")
        recorded_at = entry.get("recorded_at")
        entry_hash = entry.get("entry_hash")
        if type(version) is not int or version != 1:
            raise ValueError(f"unsupported version at line {index}")
        if type(history_seq) is not int or history_seq != index:
            raise ValueError(f"malformed history sequence at line {index}")
        if (
            not isinstance(prev_hash, str)
            or not HEX64_RE.fullmatch(prev_hash)
            or prev_hash != expected_prev
        ):
            raise ValueError(f"broken hash chain at line {index}")
        if (
            type(sequence) is not int
            or sequence < 1
            or sequence != previous_sequence + 1
        ):
            raise ValueError(f"malformed control sequence at line {index}")
        if not isinstance(state_sha256, str) or not HEX64_RE.fullmatch(state_sha256):
            raise ValueError(f"malformed state hash at line {index}")
        if not isinstance(recorded_at, str) or not recorded_at.strip():
            raise ValueError(f"malformed recorded_at at line {index}")
        if (
            not isinstance(entry_hash, str)
            or not HEX64_RE.fullmatch(entry_hash)
            or entry_hash != _entry_hash(entry)
        ):
            raise ValueError(f"entry hash mismatch at line {index}")
        expected_prev = entry_hash
        previous_sequence = sequence
        entries.append(entry)
    return entries


def export_pin(witness_path: Path, out_path: Path) -> dict[str, Any]:
    if witness_path.resolve() == out_path.resolve():
        raise ValueError("--out must not overwrite the witness file")
    entries = _validate_witness_prefix(witness_path.read_text(encoding="utf-8"))
    last = entries[-1]
    pin = {
        "version": 1,
        "history_seq": int(last["history_seq"]),
        "sequence": int(last["sequence"]),
        "entry_hash": str(last["entry_hash"]),
        "pinned_at": _utc_now(),
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(pin, ensure_ascii=False, indent=2) + "\n"
    fd, temp_name = tempfile.mkstemp(
        prefix=out_path.name + ".", suffix=".tmp", dir=str(out_path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_name, out_path)
        try:
            dir_fd = os.open(str(out_path.parent), os.O_RDONLY)
        except OSError:
            dir_fd = None
        if dir_fd is not None:
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
    except BaseException:
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise
    return pin


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--witness", required=True, help="控制状态外部见证 JSONL 路径")
    parser.add_argument("--out", required=True, help="导出的只读钉住 JSON 路径")
    args = parser.parse_args(argv)
    try:
        pin = export_pin(Path(args.witness), Path(args.out))
    except (OSError, ValueError) as exc:
        print(f"export control witness pin failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(pin, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())