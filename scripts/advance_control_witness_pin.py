#!/usr/bin/env python3
"""按单调不回退规则推进共享控制状态外部见证只读钉住检查点（v0.32.0）。

与 `export_control_witness_pin.py` 的首次导出/低层导出不同，本脚本用于更新
已存在的只读钉住文件：

- 校验见证 JSONL 的序号连续性、前序哈希链与条目哈希；
- 校验现有钉住 JSON 的结构及其在见证前缀中的 `sequence`/`entry_hash`；
- 拒绝把 `history_seq` 回退到更早检查点，也拒绝同 `history_seq` 不同条目；
- 支持 `--history-seq N` 选取指定历史前缀端点，默认取见证当前末条；
- 首次创建必须显式传入 `--allow-create`；
- 使用同目录锁文件串行、临时文件 + fsync + `os.replace` + 目录 fsync 原子替换；
- 目标检查点与现有检查点完全一致时幂等返回，不改写钉住文件字节。

钉住文件按设计应放在服务账号不可写的受保护挂载；本脚本由外部运维在受控
环境中运行，改完后挂载/发布给服务读取。脚本不替代服务端锚链验签与见证校验。

用法：
  python scripts/advance_control_witness_pin.py \\
    --witness /witness/audit-auto-control.witness.jsonl \\
    --pin /protected/control-witness.pin.json \\
    --allow-create --history-seq 2
"""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Iterator

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from export_control_witness_pin import (  # noqa: E402
    _utc_now,
    _validate_witness_prefix,
)


class PinAdvanceError(ValueError):
    """钉住检查点推进参数或一致性错误。"""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _lock_fd_nonblocking(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_fd(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def _pin_lock(path: Path, *, timeout: float) -> Iterator[None]:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) < 0
    ):
        raise PinAdvanceError("lock timeout must be a non-negative finite number")
    lock_path = Path(f"{path}.lock")
    fd: int | None = None
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(
            str(lock_path),
            os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0),
            0o600,
        )
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"0\n")
            os.fsync(fd)
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        raise PinAdvanceError(f"failed to open pin lock: {exc}") from exc
    deadline = time.monotonic() + float(timeout)
    while True:
        try:
            _lock_fd_nonblocking(fd)
            break
        except OSError as exc:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise PinAdvanceError(
                    f"timed out waiting for pin lock after {float(timeout):g}s"
                ) from exc
            time.sleep(min(0.05, remaining))
    try:
        yield
    finally:
        try:
            _unlock_fd(fd)
        except OSError:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


def _validate_existing_pin(raw: str) -> dict[str, Any]:
    try:
        payload = json.loads(raw)
    except (ValueError, TypeError) as exc:
        raise PinAdvanceError("existing pin malformed JSON") from exc
    if not isinstance(payload, dict):
        raise PinAdvanceError("existing pin is not a JSON object")
    if not _is_int(payload.get("version")) or payload.get("version") != 1:
        raise PinAdvanceError("existing pin unsupported version")
    history_seq = payload.get("history_seq")
    if not _is_int(history_seq) or int(history_seq) < 1:
        raise PinAdvanceError("existing pin malformed history_seq")
    sequence = payload.get("sequence")
    if not _is_int(sequence) or int(sequence) < 1:
        raise PinAdvanceError("existing pin malformed sequence")
    entry_hash = payload.get("entry_hash")
    if (
        not isinstance(entry_hash, str)
        or len(entry_hash) != 64
        or any(ch not in "0123456789abcdef" for ch in entry_hash)
    ):
        raise PinAdvanceError("existing pin malformed entry_hash")
    pinned_at = payload.get("pinned_at")
    if not isinstance(pinned_at, str) or not pinned_at.strip():
        raise PinAdvanceError("existing pin malformed pinned_at")
    return payload


def _write_pin_atomic(out_path: Path, pin: dict[str, Any], *, mode: int) -> None:
    payload = json.dumps(pin, ensure_ascii=False, indent=2) + "\n"
    fd, temp_name = tempfile.mkstemp(
        prefix=out_path.name + ".", suffix=".tmp", dir=str(out_path.parent)
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(temp_name, mode)
        except OSError:
            pass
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


def advance_pin(
    witness_path: Path,
    pin_path: Path,
    *,
    history_seq: int | None = None,
    min_history_seq: int = 0,
    allow_create: bool = False,
    lock_timeout: float = 30.0,
) -> tuple[dict[str, Any], bool]:
    """单调推进或幂等返回钉住检查点；返回 (pin, changed)。"""
    if witness_path.resolve() == pin_path.resolve():
        raise PinAdvanceError("--pin must not overwrite the witness file")
    if isinstance(min_history_seq, bool) or not isinstance(min_history_seq, int):
        raise PinAdvanceError("--min-history-seq must be an integer")
    if min_history_seq < 0:
        raise PinAdvanceError("--min-history-seq must be non-negative")
    if history_seq is not None:
        if isinstance(history_seq, bool) or not isinstance(history_seq, int):
            raise PinAdvanceError("--history-seq must be an integer")
        if history_seq < 1:
            raise PinAdvanceError("--history-seq must be >= 1")
    if pin_path.is_symlink():
        raise PinAdvanceError("refusing to replace a symlink pin path")
    try:
        witness_raw = witness_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise PinAdvanceError(f"failed to read witness: {exc}") from exc
    entries = _validate_witness_prefix(witness_raw)
    target_history_seq = len(entries) if history_seq is None else history_seq
    if target_history_seq > len(entries):
        raise PinAdvanceError(
            f"--history-seq {target_history_seq} exceeds witness entries {len(entries)}"
        )
    if min_history_seq > len(entries):
        raise PinAdvanceError(
            f"--min-history-seq {min_history_seq} exceeds witness entries {len(entries)}"
        )
    if target_history_seq < min_history_seq:
        raise PinAdvanceError(
            f"target history_seq {target_history_seq} is lower than "
            f"--min-history-seq {min_history_seq}"
        )
    pin_path.parent.mkdir(parents=True, exist_ok=True)
    with _pin_lock(pin_path, timeout=lock_timeout):
        if pin_path.exists():
            try:
                existing_raw = pin_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise PinAdvanceError(f"failed to read existing pin: {exc}") from exc
            existing = _validate_existing_pin(existing_raw)
            existing_seq = int(existing["history_seq"])
            if existing_seq > target_history_seq:
                raise PinAdvanceError(
                    "refusing to regress pin: existing history_seq "
                    f"{existing_seq} > target {target_history_seq}"
                )
            existing_entry = entries[existing_seq - 1]
            if (
                existing["sequence"] != existing_entry.get("sequence")
                or existing["entry_hash"] != existing_entry.get("entry_hash")
            ):
                raise PinAdvanceError(
                    f"existing pin does not match witness at entry {existing_seq}"
                )
            if existing_seq == target_history_seq:
                return existing, False
            mode = 0o644
            try:
                mode = pin_path.stat().st_mode & 0o777
            except OSError:
                pass
        else:
            if not allow_create:
                raise PinAdvanceError(
                    "pin does not exist (pass --allow-create to create it)"
                )
            existing_seq = 0
            mode = 0o644
        selected = entries[target_history_seq - 1]
        pin = {
            "version": 1,
            "history_seq": target_history_seq,
            "sequence": int(selected["sequence"]),
            "entry_hash": str(selected["entry_hash"]),
            "pinned_at": _utc_now(),
        }
        _write_pin_atomic(pin_path, pin, mode=mode)
        return pin, True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--witness", required=True, help="控制状态外部见证 JSONL 路径")
    parser.add_argument("--pin", required=True, help="现有只读钉住 JSON 路径")
    parser.add_argument(
        "--history-seq",
        type=int,
        default=None,
        help="目标钉住历史条目序号（默认取见证最后一条）",
    )
    parser.add_argument(
        "--min-history-seq",
        type=int,
        default=0,
        help="要求目标历史序号不低于该值（默认 0）",
    )
    parser.add_argument(
        "--allow-create",
        action="store_true",
        help="允许在钉住文件不存在时首次创建",
    )
    parser.add_argument(
        "--lock-timeout",
        type=float,
        default=30.0,
        help="同目录锁文件等待秒数（默认 30）",
    )
    args = parser.parse_args(argv)
    try:
        pin, _ = advance_pin(
            Path(args.witness),
            Path(args.pin),
            history_seq=args.history_seq,
            min_history_seq=args.min_history_seq,
            allow_create=args.allow_create,
            lock_timeout=args.lock_timeout,
        )
    except (OSError, ValueError) as exc:
        print(f"advance control witness pin failed: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(pin, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
