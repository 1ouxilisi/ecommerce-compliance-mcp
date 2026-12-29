#!/usr/bin/env python3
"""FramePilot 外部透明日志监控调度器（v0.5.43）。

用途：把 `transparency_log_monitor.py` 封装为可常驻运行的顺序调度器：
- 按固定间隔重复执行监控器，逐轮把监控报告与签名证明写入独立编号文件，
  不覆盖历史证据；
- 透传监控器参数（未知参数原样传给监控器），自动注入 `--out` 与（当提供
  `--attestation-key` 时）`--attestation-out`；
- 维护调度状态文件（运行次数、累计/连续失败次数、最近退出码与产物摘要），
  支持 `--max-runs`、`--stop-on-failure` 与 `--max-consecutive-failures`；
- 收到 SIGINT/SIGTERM 时在两次运行之间优雅退出。

退出码：0 本轮所有监控运行成功；1 至少一次监控运行失败或达到连续失败阈值；
2 调度参数、监控脚本或状态输入非法。
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

try:
    import external_anchor as anchor
    import transparency_log_monitor as monitor_mod
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import external_anchor as anchor
    import transparency_log_monitor as monitor_mod

SCHEDULER_STATE_VERSION = 1
SCHEDULER_STATE_TYPE = "frame_pilot_transparency_monitor_scheduler_state"
RUN_FILE_RE = re.compile(r"^monitor_(\d{6})\.json$")
DEFAULT_MONITOR_TIMEOUT = 180.0


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _existing_run_indices(report_dir: Path) -> list[int]:
    indices: list[int] = []
    if not report_dir.exists():
        return indices
    for path in report_dir.iterdir():
        match = RUN_FILE_RE.fullmatch(path.name)
        if match and path.is_file():
            indices.append(int(match.group(1)))
    return sorted(indices)


def _load_scheduler_state(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(doc, dict):
        return None
    if doc.get("scheduler_state_version") != SCHEDULER_STATE_VERSION:
        return None
    if doc.get("scheduler_state_type") != SCHEDULER_STATE_TYPE:
        return None
    return doc


def _write_state(path: Path, state: dict[str, Any]) -> None:
    anchor._write_json_atomic(path, state)


def _has_option(args: list[str], option: str) -> bool:
    return any(arg == option or arg.startswith(option + "=") for arg in args)


def _option_value(args: list[str], option: str) -> str:
    for index, arg in enumerate(args):
        if arg == option and index + 1 < len(args):
            return args[index + 1]
        if arg.startswith(option + "="):
            return arg.split("=", 1)[1]
    return ""


def _sleep_interruptible(seconds: float, state: dict[str, bool]) -> None:
    deadline = time.monotonic() + seconds
    while not state["stop"]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(0.05, remaining))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "FramePilot 透明日志监控顺序调度器；调度器参数之外的未知参数原样传给 "
            "transparency_log_monitor.py"
        )
    )
    parser.add_argument("--report-dir", required=True, help="逐轮监控报告与证明输出目录")
    parser.add_argument(
        "--interval",
        type=float,
        default=300.0,
        help="两次监控之间的间隔秒数（默认 300，允许 0 便于测试/立即连续执行）",
    )
    parser.add_argument(
        "--max-runs",
        type=int,
        default=0,
        help="本次调度最多运行轮数，0 表示不限（默认 0）",
    )
    parser.add_argument(
        "--stop-on-failure",
        action="store_true",
        help="任一轮监控失败后停止调度",
    )
    parser.add_argument(
        "--max-consecutive-failures",
        type=int,
        default=0,
        help="连续失败达到该阈值后停止调度，0 表示不限制（默认 0）",
    )
    parser.add_argument(
        "--monitor-script",
        default="",
        help="监控器脚本路径（默认使用同目录 transparency_log_monitor.py）",
    )
    parser.add_argument(
        "--monitor-timeout",
        type=float,
        default=DEFAULT_MONITOR_TIMEOUT,
        help="单轮监控子进程超时秒数（默认 180）",
    )
    parser.add_argument(
        "--scheduler-state-file",
        default="",
        help="调度状态 JSON 路径（默认 <report-dir>/scheduler_state.json）",
    )
    parser.add_argument(
        "--summary-out",
        default="",
        help="可选：退出时把本次调度摘要 JSON 写入该路径",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args, unknown = parser.parse_known_args(argv)
    monitor_args = list(unknown)
    if monitor_args and monitor_args[0] == "--":
        monitor_args = monitor_args[1:]
    report_dir = Path(args.report_dir).expanduser()
    scheduler_state_path = (
        Path(args.scheduler_state_file).expanduser()
        if args.scheduler_state_file.strip()
        else report_dir / "scheduler_state.json"
    )
    monitor_script = (
        Path(args.monitor_script).expanduser()
        if args.monitor_script.strip()
        else Path(__file__).resolve().with_name("transparency_log_monitor.py")
    )
    try:
        if not math.isfinite(float(args.interval)) or float(args.interval) < 0:
            raise ValueError("--interval must be a non-negative finite number")
        if args.max_runs < 0:
            raise ValueError("--max-runs must be a non-negative integer")
        if args.max_consecutive_failures < 0:
            raise ValueError("--max-consecutive-failures must be a non-negative integer")
        if not math.isfinite(float(args.monitor_timeout)) or float(args.monitor_timeout) <= 0:
            raise ValueError("--monitor-timeout must be a positive finite number")
        if not monitor_script.is_file():
            raise ValueError(f"monitor script not found: {monitor_script}")
        if not monitor_args:
            raise ValueError("monitor arguments are required after scheduler options")
        for reserved in ("--out", "--attestation-out"):
            if _has_option(monitor_args, reserved):
                raise ValueError(
                    f"{reserved} is managed by the scheduler and must not be passed"
                )
    except ValueError as exc:
        print(f"invalid scheduler configuration: {exc}", file=sys.stderr)
        return 2

    has_attestation_key = _has_option(monitor_args, "--attestation-key")
    try:
        report_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"failed to create report directory: {exc}", file=sys.stderr)
        return 2

    existing_indices = _existing_run_indices(report_dir)
    prior_state = _load_scheduler_state(scheduler_state_path)
    run_count = existing_indices[-1] if existing_indices else 0
    if has_attestation_key:
        if existing_indices and existing_indices != list(
            range(1, existing_indices[-1] + 1)
        ):
            print(
                "invalid scheduler configuration: report directory run sequence has gaps",
                file=sys.stderr,
            )
            return 2
        if run_count > 0:
            # 启动期逐份校验目录中已有证明链：文件齐全、序号连续、签名有效、
            # 每份证明的 previous_attestation_sha256 与上一份证明摘要一致。
            try:
                attestation_key_path = _option_value(
                    monitor_args, "--attestation-key"
                ).strip()
                attestation_private_key, attestation_key_id = (
                    monitor_mod._load_monitor_attestation_key(
                        attestation_key_path
                    )
                )
            except (ValueError, OSError) as exc:
                print(
                    f"invalid scheduler configuration: attestation key: {exc}",
                    file=sys.stderr,
                )
                return 2
            previous_chain_doc: dict[str, Any] | None = None
            for index in range(1, run_count + 1):
                attestation_file = report_dir / f"monitor_{index:06d}.attestation.json"
                if not attestation_file.is_file():
                    print(
                        "invalid scheduler configuration: previous attestation chain "
                        f"file not found: {attestation_file}",
                        file=sys.stderr,
                    )
                    return 2
                try:
                    chain_doc = monitor_mod.load_monitor_attestation(attestation_file)
                except (ValueError, OSError) as exc:
                    print(
                        f"invalid scheduler configuration: invalid attestation "
                        f"{attestation_file}: {exc}",
                        file=sys.stderr,
                    )
                    return 2
                if "attestation_sequence" not in chain_doc:
                    print(
                        f"invalid scheduler configuration: attestation {attestation_file} "
                        "chain fields unavailable (version 1)",
                        file=sys.stderr,
                    )
                    return 2
                if chain_doc["attestation_sequence"] != index:
                    print(
                        "invalid scheduler configuration: attestation sequence "
                        f"{chain_doc['attestation_sequence']} does not match run index {index}",
                        file=sys.stderr,
                    )
                    return 2
                if index > 1 and previous_chain_doc is not None:
                    expected_prev_sha = monitor_mod.monitor_attestation_sha256(
                        previous_chain_doc
                    )
                    if chain_doc["previous_attestation_sha256"] != expected_prev_sha:
                        print(
                            "invalid scheduler configuration: attestation chain digest "
                            f"broken at run {index}",
                            file=sys.stderr,
                        )
                        return 2
                chain_check = monitor_mod.verify_monitor_attestation(
                    chain_doc,
                    attestation_private_key.public_key(),
                    attestation_key_id,
                    previous_attestation_doc=previous_chain_doc if index > 1 else None,
                )
                if not (
                    chain_check["signature_valid"]
                    and chain_check["key_id_matches"]
                    and chain_check["chain_valid"] is not False
                ):
                    print(
                        "invalid scheduler configuration: attestation chain signature "
                        f"or linkage invalid at run {index}",
                        file=sys.stderr,
                    )
                    return 2
                previous_chain_doc = chain_doc
            previous_attestation = (
                report_dir / f"monitor_{run_count:06d}.attestation.json"
            )
            if (
                prior_state is not None
                and prior_state.get("run_count") == run_count
            ):
                stored_sha = prior_state.get("last_attestation_file_sha256")
                actual_sha = _sha256_file(previous_attestation)
                if stored_sha and stored_sha != actual_sha:
                    print(
                        "invalid scheduler state: previous attestation file digest mismatch",
                        file=sys.stderr,
                    )
                    return 2
                stored_chain = prior_state.get("last_attestation_chain_sha256")
                if stored_chain:
                    try:
                        previous_doc = monitor_mod.load_monitor_attestation(
                            previous_attestation
                        )
                        actual_chain = monitor_mod.monitor_attestation_sha256(
                            previous_doc
                        )
                    except ValueError as exc:
                        print(
                            f"invalid scheduler state: invalid previous attestation: {exc}",
                            file=sys.stderr,
                        )
                        return 2
                    if stored_chain != actual_chain:
                        print(
                            "invalid scheduler state: previous attestation chain digest mismatch",
                            file=sys.stderr,
                        )
                        return 2
    if prior_state is not None and prior_state.get("run_count") == run_count:
        total_failures = int(prior_state.get("total_failures") or 0)
        consecutive_failures = int(prior_state.get("consecutive_failures") or 0)
    else:
        total_failures = 0
        consecutive_failures = 0
    invocation_runs = 0
    invocation_failures = 0
    last_exit_code: int | None = None
    last_report_path: Path | None = None
    last_attestation_path: Path | None = None
    last_stderr_tail: str | None = None
    stopped_reason: str | None = None

    stop_state = {"stop": False}

    def _request_stop(signum: int, _frame: Any) -> None:  # noqa: ARG001
        stop_state["stop"] = True

    old_handlers: dict[int, Any] = {}
    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                old_handlers[sig] = signal.getsignal(sig)
                signal.signal(sig, _request_stop)
            except (ValueError, OSError):
                pass

    try:
        while not stop_state["stop"]:
            if args.max_runs > 0 and invocation_runs >= args.max_runs:
                stopped_reason = "max_runs"
                break
            seq = run_count + 1
            report_path = report_dir / f"monitor_{seq:06d}.json"
            attestation_path = report_dir / f"monitor_{seq:06d}.attestation.json"
            cmd = [
                sys.executable,
                str(monitor_script),
                *monitor_args,
                "--out",
                str(report_path),
            ]
            if has_attestation_key:
                cmd += ["--attestation-sequence", str(seq)]
                if seq > 1:
                    cmd += [
                        "--previous-attestation",
                        str(report_dir / f"monitor_{seq - 1:06d}.attestation.json"),
                    ]
                cmd += ["--attestation-out", str(attestation_path)]
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=float(args.monitor_timeout),
                    env=os.environ.copy(),
                )
                rc = proc.returncode
                stderr_text = (proc.stderr or "").strip()
            except subprocess.TimeoutExpired as exc:
                rc = 1
                stderr_text = f"monitor run timed out after {float(args.monitor_timeout):g}s"
                if exc.stderr:
                    tail = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else str(exc.stderr)
                    stderr_text += ": " + tail[-300:]
            except OSError as exc:
                print(f"failed to launch monitor: {exc}", file=sys.stderr)
                return 2

            run_count = seq
            invocation_runs += 1
            last_exit_code = rc
            last_report_path = report_path if report_path.exists() else None
            last_attestation_path = attestation_path if attestation_path.exists() else None
            if rc == 0:
                consecutive_failures = 0
            else:
                total_failures += 1
                invocation_failures += 1
                consecutive_failures += 1
                last_stderr_tail = stderr_text[-300:] if stderr_text else None
                print(
                    f"[scheduler] run {seq} failed rc={rc}: {stderr_text[-500:]}",
                    file=sys.stderr,
                )

            attestation_chain_sha256 = None
            if last_attestation_path is not None:
                try:
                    attestation_doc = monitor_mod.load_monitor_attestation(
                        last_attestation_path
                    )
                    attestation_chain_sha256 = monitor_mod.monitor_attestation_sha256(
                        attestation_doc
                    )
                except ValueError:
                    attestation_chain_sha256 = None
            state_doc: dict[str, Any] = {
                "scheduler_state_version": SCHEDULER_STATE_VERSION,
                "scheduler_state_type": SCHEDULER_STATE_TYPE,
                "updated_at": anchor.utc_now(),
                "run_count": run_count,
                "total_failures": total_failures,
                "consecutive_failures": consecutive_failures,
                "last_exit_code": rc,
                "last_report_file": str(report_path) if last_report_path else None,
                "last_report_file_sha256": (
                    _sha256_file(last_report_path) if last_report_path else None
                ),
                "last_attestation_file": (
                    str(attestation_path) if last_attestation_path else None
                ),
                "last_attestation_file_sha256": (
                    _sha256_file(last_attestation_path) if last_attestation_path else None
                ),
                "last_attestation_sequence": (
                    seq if has_attestation_key and last_attestation_path else None
                ),
                "last_attestation_chain_sha256": attestation_chain_sha256,
                "last_stderr_tail": last_stderr_tail,
                "stopped_reason": None,
            }
            try:
                _write_state(scheduler_state_path, state_doc)
            except OSError as exc:
                print(f"failed to write scheduler state: {exc}", file=sys.stderr)
                return 2

            if args.stop_on_failure and rc != 0:
                stopped_reason = "stop_on_failure"
                break
            if (
                args.max_consecutive_failures > 0
                and consecutive_failures >= args.max_consecutive_failures
            ):
                stopped_reason = "max_consecutive_failures"
                break
            if args.max_runs > 0 and invocation_runs >= args.max_runs:
                stopped_reason = "max_runs"
                break
            if stop_state["stop"]:
                stopped_reason = "interrupted"
                break
            if float(args.interval) > 0:
                _sleep_interruptible(float(args.interval), stop_state)
                if stop_state["stop"]:
                    stopped_reason = "interrupted"
                    break

        if stop_state["stop"] and stopped_reason is None:
            stopped_reason = "interrupted"
        if stopped_reason is not None and scheduler_state_path.exists():
            final_state = _load_scheduler_state(scheduler_state_path)
            if final_state is not None:
                final_state["updated_at"] = anchor.utc_now()
                final_state["stopped_reason"] = stopped_reason
                _write_state(scheduler_state_path, final_state)
    finally:
        for sig, handler in old_handlers.items():
            try:
                signal.signal(sig, handler)
            except (ValueError, OSError):
                pass

    exit_code = 0 if invocation_runs > 0 and invocation_failures == 0 else 1
    summary: dict[str, Any] = {
        "scheduler_summary_version": 1,
        "scheduler_summary_type": "frame_pilot_transparency_monitor_scheduler_summary",
        "finished_at": anchor.utc_now(),
        "report_dir": str(report_dir),
        "runs_this_invocation": invocation_runs,
        "run_count": run_count,
        "invocation_failures": invocation_failures,
        "total_failures": total_failures,
        "consecutive_failures": consecutive_failures,
        "last_exit_code": last_exit_code,
        "last_report_file": str(last_report_path) if last_report_path else None,
        "last_attestation_file": (
            str(last_attestation_path) if last_attestation_path else None
        ),
        "stopped_reason": stopped_reason,
        "exit_code": exit_code,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.summary_out.strip():
        try:
            anchor._write_json_atomic(args.summary_out.strip(), summary)
        except OSError as exc:
            print(f"failed to write scheduler summary: {exc}", file=sys.stderr)
            return 2
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())