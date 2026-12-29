#!/usr/bin/env python3
"""FramePilot 外部透明日志多镜像检查点交叉监控器（v0.5.62）。

目标：在 v0.5.41 单日志锚定与回执校验、v0.5.42 一致性证明与多镜像监控基础上，
为同一个透明日志 log_id/钉扎公钥配置多个镜像端点（不同主机、不同存储副本或
不同独立观察者），每轮监控：

1. 拉取每个镜像的签名检查点，严格校验结构、Ed25519 签名、key_id 与 log_id；
2. 两两比对检查点：
   - 树大小相同：要求 root_hash 完全一致，否则判定 split-view 分叉；
   - 树大小不同：向较大树镜像请求 RFC 6962 一致性证明，校验较小树根是较大树
     前缀，检出不同步长的日志分叉；
3. 若提供 `--state-file`，将本轮检查点与历史单调监控状态比对：拒绝树大小回滚、
   同树不同根，并要求通过一致性证明确认新树延续历史树根；
4. 仅在所有镜像与状态校验全部通过时原子推进监控状态；任何校验失败返回 1 且不
   更新状态，防止分叉或错误输出污染后续监控基线；
5. 可选 `--max-tree-lag` 限制镜像间最大树大小差；状态文件旁的持久化锁文件避免
   并发监控互相覆盖；
6. v0.5.43 新增：`--attestation-key` + `--attestation-out` 生成可离线验签的
   Ed25519 监控证明（绑定报告摘要、最高树大小/根、达成一致的镜像数）；任意失败
   可通过 `--alert-file` 追加只追加 JSONL 告警记录，便于调度与告警消费；
7. v0.5.45 新增：`--alert-webhook` + `--alert-signing-key` 将失败告警封装为
   Ed25519 签名信封，按重试策略 POST 到外部 webhook；本地 JSONL 仍先落盘，
   `--alert-delivery-log` 记录每次投递结果，投递失败按失败关闭升级为退出码 2。

退出码：0 全部一致；1 镜像/分叉/回滚/陈旧/状态一致性失败；2 参数或状态输入非法
（含本地告警或外部 webhook 告警投递失败）。
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import json
import math
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

try:
    import external_anchor as anchor
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import external_anchor as anchor

MONITOR_STATE_VERSION = 1
MONITOR_STATE_TYPE = "frame_pilot_transparency_monitor_state"
MONITOR_REPORT_VERSION = 1
MONITOR_REPORT_TYPE = "frame_pilot_transparency_monitor_report"
MONITOR_ATTESTATION_VERSION = 2
SUPPORTED_MONITOR_ATTESTATION_VERSIONS = frozenset({1, 2})
MONITOR_ATTESTATION_TYPE = "frame_pilot_transparency_monitor_attestation"
MONITOR_ALERT_VERSION = 1
MONITOR_ALERT_TYPE = "frame_pilot_transparency_monitor_alert"
MONITOR_ALERT_ENVELOPE_VERSION = 1
MONITOR_ALERT_ENVELOPE_TYPE = "frame_pilot_transparency_monitor_alert_envelope"
MONITOR_ALERT_DELIVERY_VERSION = 1
MONITOR_ALERT_DELIVERY_TYPE = "frame_pilot_transparency_monitor_alert_delivery"
DEFAULT_ALERT_WEBHOOK_TIMEOUT = 5.0
DEFAULT_ALERT_WEBHOOK_ATTEMPTS = 3
DEFAULT_ALERT_WEBHOOK_BACKOFF = 0.2
MIRROR_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
DEFAULT_LOCK_TIMEOUT = 5.0

MONITOR_ALERT_FIELDS = frozenset(
    {
        "alert_version",
        "alert_type",
        "alerted_at",
        "severity",
        "exit_code",
        "log_id",
        "report_valid",
        "report_sha256",
        "report_file",
        "error_count",
        "errors",
        "state_updated",
    }
)
MONITOR_ALERT_ENVELOPE_FIELDS = frozenset(
    {
        "envelope_version",
        "envelope_type",
        "alert_sha256",
        "alert",
        "sender_key_id",
        "signature_algorithm",
        "signature",
    }
)

MONITOR_ATTESTATION_FIELDS = frozenset(
    {
        "attestation_version",
        "attestation_type",
        "issued_at",
        "log_id",
        "checkpoint_key_id",
        "attestation_key_id",
        "report_sha256",
        "report_valid",
        "mirror_count",
        "all_mirrors_consistent",
        "observed_tree_lag",
        "max_tree_lag",
        "tree_lag_ok",
        "state_used",
        "state_checked",
        "state_consistent",
        "state_updated",
        "state_observation_count",
        "highest_tree_size",
        "highest_root_hash",
        "error_count",
        "signature_algorithm",
        "signature",
    }
)
MONITOR_ATTESTATION_CHAIN_FIELDS = frozenset(
    {"attestation_sequence", "previous_attestation_sha256"}
)
MONITOR_ATTESTATION_FIELDS_V2 = MONITOR_ATTESTATION_FIELDS | MONITOR_ATTESTATION_CHAIN_FIELDS

MIRROR_STATE_FIELDS = frozenset(
    {
        "tree_size",
        "root_hash",
        "issued_at",
        "checkpoint_sha256",
        "last_observed_at",
    }
)
MONITOR_STATE_FIELDS = frozenset(
    {
        "state_version",
        "state_type",
        "log_id",
        "key_id",
        "mirrors",
        "highest_tree_size",
        "highest_root_hash",
        "observation_count",
        "last_checked_at",
    }
)


class MonitorError(Exception):
    """监控器配置、状态锁或状态文件错误。"""


def _sha256_doc(doc: Any) -> str:
    return anchor._sha256_hex(anchor._canonical_json(doc).encode("utf-8"))


def _is_int(value: Any) -> bool:
    return anchor._is_int(value)


def parse_mirror_specs(specs: list[str]) -> dict[str, str]:
    """解析 `--mirror NAME=URL` 列表，校验名称唯一与 HTTP(S) URL。"""
    mirrors: dict[str, str] = {}
    for raw in specs or []:
        if not isinstance(raw, str) or "=" not in raw:
            raise ValueError("--mirror must be NAME=URL")
        name, url = raw.split("=", 1)
        name = name.strip()
        url = url.strip().rstrip("/")
        if not MIRROR_NAME_RE.fullmatch(name):
            raise ValueError(f"mirror name {name!r} must match [A-Za-z0-9._-]{{1,64}}")
        if name in mirrors:
            raise ValueError(f"duplicate mirror name: {name}")
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"mirror {name} url must be http:// or https:// with host")
        mirrors[name] = url
    if not mirrors:
        raise ValueError("at least one --mirror NAME=URL is required")
    return mirrors


def validate_monitor_state(doc: Any) -> dict[str, Any]:
    """严格校验单调监控状态文件结构与内部自洽性。"""
    if not isinstance(doc, dict):
        raise ValueError("monitor state must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(MONITOR_STATE_FIELDS - fields)
    extra = sorted(fields - MONITOR_STATE_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("monitor state " + "; ".join(details))
    if doc["state_version"] != MONITOR_STATE_VERSION:
        raise ValueError("unsupported monitor state_version")
    if doc["state_type"] != MONITOR_STATE_TYPE:
        raise ValueError("unsupported monitor state_type")
    if not isinstance(doc["log_id"], str) or not anchor.LOG_ID_RE.fullmatch(doc["log_id"]):
        raise ValueError("monitor state log_id malformed")
    if not isinstance(doc["key_id"], str) or not anchor.KEY_ID_RE.fullmatch(doc["key_id"]):
        raise ValueError("monitor state key_id malformed")
    mirrors = doc["mirrors"]
    if not isinstance(mirrors, dict) or not mirrors:
        raise ValueError("monitor state mirrors must be a non-empty object")
    max_size = 0
    for name, observed in mirrors.items():
        if not isinstance(name, str) or not MIRROR_NAME_RE.fullmatch(name):
            raise ValueError(f"monitor state mirror name invalid: {name!r}")
        if not isinstance(observed, dict) or set(observed.keys()) != MIRROR_STATE_FIELDS:
            raise ValueError(f"monitor state mirror {name} fields invalid")
        if not _is_int(observed["tree_size"]) or observed["tree_size"] < 0:
            raise ValueError(f"monitor state mirror {name} tree_size invalid")
        if not anchor._is_hex64(observed["root_hash"]):
            raise ValueError(f"monitor state mirror {name} root_hash invalid")
        try:
            anchor._parse_iso_utc(observed["issued_at"], f"monitor state mirror {name} issued_at")
            anchor._parse_iso_utc(
                observed["last_observed_at"], f"monitor state mirror {name} last_observed_at"
            )
        except ValueError as exc:
            raise ValueError(str(exc)) from exc
        if not anchor._is_hex64(observed["checkpoint_sha256"]):
            raise ValueError(f"monitor state mirror {name} checkpoint_sha256 invalid")
        max_size = max(max_size, observed["tree_size"])
    if not _is_int(doc["highest_tree_size"]) or doc["highest_tree_size"] < max_size:
        raise ValueError("monitor state highest_tree_size inconsistent with mirrors")
    if not anchor._is_hex64(doc["highest_root_hash"]):
        raise ValueError("monitor state highest_root_hash invalid")
    for name, observed in mirrors.items():
        if observed["tree_size"] == doc["highest_tree_size"]:
            if observed["root_hash"] != doc["highest_root_hash"]:
                raise ValueError(
                    f"monitor state mirror {name} root_hash does not match highest_root_hash"
                )
    if not _is_int(doc["observation_count"]) or doc["observation_count"] < 1:
        raise ValueError("monitor state observation_count must be a positive integer")
    try:
        anchor._parse_iso_utc(doc["last_checked_at"], "monitor state last_checked_at")
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    return doc


def load_monitor_state(path: str | Path) -> dict[str, Any]:
    target = Path(path).expanduser()
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read monitor state: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in monitor state: {exc.msg}") from exc
    return validate_monitor_state(doc)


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
def state_lock(path: str | Path, *, timeout: float = DEFAULT_LOCK_TIMEOUT) -> Iterator[None]:
    """独占锁定监控状态文件（锁文件持久保留），超时抛 MonitorError。"""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(float(timeout)) or float(timeout) < 0:
        raise MonitorError("monitor state lock timeout must be a non-negative finite number")
    lock_path = Path(f"{Path(path)}.lock")
    fd: int | None = None
    start = time.monotonic()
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
        raise MonitorError(f"failed to open monitor state lock: {exc}") from exc
    deadline = start + float(timeout)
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
                raise MonitorError(
                    f"timed out waiting for monitor state lock after {float(timeout):g}s"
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


def _fetch_and_validate_checkpoint(
    name: str,
    url: str,
    *,
    pin_key: Any,
    pinned_key_id: str,
    expected_log_id: str,
    token: str,
    timeout: float,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    info: dict[str, Any] = {
        "mirror": name,
        "url": url,
        "fetch_ok": False,
        "tree_size": None,
        "root_hash": None,
        "issued_at": None,
        "checkpoint_sha256": None,
        "signature_valid": False,
        "key_id_matches": False,
        "log_id_matches": False,
        "checkpoint_valid": False,
        "state_checked": False,
        "state_consistent": None,
        "state_consistency_proof_checked": False,
        "state_consistency_proof_sha256": None,
        "previous_tree_size": None,
        "previous_root_hash": None,
        "errors": [],
    }
    try:
        checkpoint = anchor.fetch_checkpoint(url, token=token, timeout=timeout)
    except (anchor.ExternalAnchorError, ValueError) as exc:
        info["errors"].append(f"mirror {name} checkpoint fetch failed: {exc}")
        return info, None
    info["fetch_ok"] = True
    info["tree_size"] = checkpoint["tree_size"]
    info["root_hash"] = checkpoint["root_hash"]
    info["issued_at"] = checkpoint["issued_at"]
    info["checkpoint_sha256"] = _sha256_doc(checkpoint)
    info["key_id_matches"] = checkpoint["key_id"] == pinned_key_id
    info["log_id_matches"] = checkpoint["log_id"] == expected_log_id
    info["signature_valid"] = anchor.verify_checkpoint_signature(checkpoint, pin_key)
    if not info["log_id_matches"]:
        info["errors"].append(
            f"mirror {name} log_id mismatch: expected {expected_log_id}, got {checkpoint['log_id']}"
        )
    if not info["key_id_matches"]:
        info["errors"].append(
            f"mirror {name} key_id {checkpoint['key_id']} does not match pinned key_id {pinned_key_id}"
        )
    if not info["signature_valid"]:
        info["errors"].append(f"mirror {name} checkpoint signature invalid")
    info["checkpoint_valid"] = bool(
        info["log_id_matches"] and info["key_id_matches"] and info["signature_valid"]
    )
    return info, checkpoint


def _check_mirror_state(
    info: dict[str, Any],
    previous: dict[str, Any] | None,
    *,
    expected_log_id: str,
    token: str,
    timeout: float,
) -> None:
    if previous is None:
        return
    info["state_checked"] = True
    info["previous_tree_size"] = previous["tree_size"]
    info["previous_root_hash"] = previous["root_hash"]
    if not info["checkpoint_valid"]:
        info["state_consistent"] = False
        return
    current_size = info["tree_size"]
    previous_size = previous["tree_size"]
    current_root = info["root_hash"]
    previous_root = previous["root_hash"]
    name = info["mirror"]
    if current_size < previous_size:
        info["errors"].append(
            f"mirror {name} tree rollback detected: current tree_size {current_size} < state {previous_size}"
        )
        info["state_consistent"] = False
        return
    if current_size == previous_size:
        if current_root != previous_root:
            info["errors"].append(
                f"mirror {name} split view detected: same tree_size {current_size} but root_hash differs from monitor state"
            )
            info["state_consistent"] = False
        else:
            info["state_consistent"] = True
        return
    try:
        doc = anchor.fetch_consistency_proof(
            info["url"], previous_size, current_size, token=token, timeout=timeout
        )
    except (anchor.ExternalAnchorError, ValueError) as exc:
        info["errors"].append(
            f"mirror {name} failed to fetch consistency proof from state {previous_size} to {current_size}: {exc}"
        )
        info["state_consistent"] = False
        return
    info["state_consistency_proof_checked"] = True
    try:
        check = anchor.verify_consistency_document(
            doc,
            expected_log_id=expected_log_id,
            first_tree_size=previous_size,
            first_root_hash=previous_root,
            second_tree_size=current_size,
            second_root_hash=current_root,
        )
    except ValueError as exc:
        info["errors"].append(f"mirror {name} malformed consistency proof: {exc}")
        info["state_consistent"] = False
        return
    info["state_consistency_proof_sha256"] = check["consistency_sha256"]
    info["state_consistent"] = check["valid"]
    if not check["valid"]:
        info["errors"].append(
            f"mirror {name} checkpoint inconsistent with monitor state: "
            + "; ".join(check["errors"])
        )


def _compare_mirrors(
    infos: dict[str, dict[str, Any]],
    valid_names: list[str],
    *,
    expected_log_id: str,
    token: str,
    timeout: float,
) -> tuple[list[dict[str, Any]], list[str]]:
    comparisons: list[dict[str, Any]] = []
    errors: list[str] = []
    for pos, name_a in enumerate(valid_names):
        for name_b in valid_names[pos + 1 :]:
            info_a = infos[name_a]
            info_b = infos[name_b]
            comp: dict[str, Any] = {
                "mirror_a": name_a,
                "mirror_b": name_b,
                "tree_size_a": info_a["tree_size"],
                "tree_size_b": info_b["tree_size"],
                "same_tree_size": False,
                "smaller_mirror": None,
                "larger_mirror": None,
                "proof_checked": False,
                "proof_sha256": None,
                "consistent": False,
                "errors": [],
            }
            if info_a["tree_size"] == info_b["tree_size"]:
                comp["same_tree_size"] = True
                same = info_a["root_hash"] == info_b["root_hash"]
                comp["consistent"] = same
                if not same:
                    message = (
                        f"split view: mirrors {name_a} and {name_b} have same tree_size "
                        f"{info_a['tree_size']} but different root_hash"
                    )
                    comp["errors"].append(message)
                    errors.append(message)
            else:
                if info_a["tree_size"] < info_b["tree_size"]:
                    small, large = info_a, info_b
                else:
                    small, large = info_b, info_a
                comp["smaller_mirror"] = small["mirror"]
                comp["larger_mirror"] = large["mirror"]
                try:
                    doc = anchor.fetch_consistency_proof(
                        large["url"],
                        small["tree_size"],
                        large["tree_size"],
                        token=token,
                        timeout=timeout,
                    )
                except (anchor.ExternalAnchorError, ValueError) as exc:
                    message = (
                        f"mirrors {name_a} and {name_b} consistency proof fetch failed "
                        f"from {large['mirror']}: {exc}"
                    )
                    comp["errors"].append(message)
                    errors.append(message)
                else:
                    comp["proof_checked"] = True
                    try:
                        check = anchor.verify_consistency_document(
                            doc,
                            expected_log_id=expected_log_id,
                            first_tree_size=small["tree_size"],
                            first_root_hash=small["root_hash"],
                            second_tree_size=large["tree_size"],
                            second_root_hash=large["root_hash"],
                        )
                    except ValueError as exc:
                        message = (
                            f"mirrors {name_a} and {name_b} malformed consistency proof: {exc}"
                        )
                        comp["errors"].append(message)
                        errors.append(message)
                    else:
                        comp["proof_sha256"] = check["consistency_sha256"]
                        comp["consistent"] = check["valid"]
                        if not check["valid"]:
                            message = (
                                f"split view / inconsistent trees between mirrors {name_a} "
                                f"(tree_size={info_a['tree_size']}) and {name_b} "
                                f"(tree_size={info_b['tree_size']}): "
                                + "; ".join(check["errors"])
                            )
                            comp["errors"].append(message)
                            errors.append(message)
            comparisons.append(comp)
    return comparisons, errors


def _build_new_state(
    *,
    log_id: str,
    key_id: str,
    infos: dict[str, dict[str, Any]],
    previous_state: dict[str, Any] | None,
    checked_at: str,
) -> dict[str, Any]:
    mirrors_state: dict[str, dict[str, Any]] = {}
    high_info: dict[str, Any] | None = None
    for name in sorted(infos):
        info = infos[name]
        mirrors_state[name] = {
            "tree_size": info["tree_size"],
            "root_hash": info["root_hash"],
            "issued_at": info["issued_at"],
            "checkpoint_sha256": info["checkpoint_sha256"],
            "last_observed_at": checked_at,
        }
        if high_info is None or info["tree_size"] > high_info["tree_size"]:
            high_info = info
    assert high_info is not None
    doc = {
        "state_version": MONITOR_STATE_VERSION,
        "state_type": MONITOR_STATE_TYPE,
        "log_id": log_id,
        "key_id": key_id,
        "mirrors": mirrors_state,
        "highest_tree_size": high_info["tree_size"],
        "highest_root_hash": high_info["root_hash"],
        "observation_count": (previous_state["observation_count"] if previous_state else 0) + 1,
        "last_checked_at": checked_at,
    }
    return validate_monitor_state(doc)


def monitor_once(
    *,
    log_id: str,
    pin_key: Any,
    pinned_key_id: str,
    mirrors: dict[str, str],
    state_path: str | Path | None = None,
    token: str = "",
    timeout: float = 15.0,
    max_tree_lag: int | None = None,
    previous_state: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """执行一轮检查，返回 (report, new_state_if_valid)。不落盘，由调用方持锁处理。"""
    checked_at = anchor.utc_now()
    previous_exists = previous_state is not None
    infos: dict[str, dict[str, Any]] = {}
    valid_names: list[str] = []
    for name in sorted(mirrors):
        info, _ = _fetch_and_validate_checkpoint(
            name,
            mirrors[name],
            pin_key=pin_key,
            pinned_key_id=pinned_key_id,
            expected_log_id=log_id,
            token=token,
            timeout=timeout,
        )
        _check_mirror_state(
            info,
            previous_state["mirrors"][name] if previous_exists else None,
            expected_log_id=log_id,
            token=token,
            timeout=timeout,
        )
        infos[name] = info
        if info["checkpoint_valid"]:
            valid_names.append(name)

    comparisons, comparison_errors = _compare_mirrors(
        infos,
        valid_names,
        expected_log_id=log_id,
        token=token,
        timeout=timeout,
    )
    errors: list[str] = []
    for name in sorted(infos):
        errors.extend(infos[name]["errors"])
    errors.extend(comparison_errors)

    valid_sizes = [infos[name]["tree_size"] for name in valid_names]
    observed_tree_lag = (
        max(valid_sizes) - min(valid_sizes) if len(valid_sizes) >= 2 else None
    )
    tree_lag_ok: bool | None = None
    if max_tree_lag is not None and len(valid_sizes) >= 2:
        tree_lag_ok = observed_tree_lag is not None and observed_tree_lag <= max_tree_lag
        if not tree_lag_ok:
            errors.append(
                f"mirror tree size lag {observed_tree_lag} exceeds max allowed {max_tree_lag}"
            )

    all_checkpoints_valid = len(valid_names) == len(mirrors)
    all_pairwise_consistent = all(comp["consistent"] for comp in comparisons)
    if previous_exists:
        state_consistent_all: bool | None = all(
            infos[name]["state_consistent"] is True for name in mirrors
        )
    else:
        state_consistent_all = None
    all_mirrors_consistent = bool(
        all_checkpoints_valid
        and all_pairwise_consistent
        and (not previous_exists or state_consistent_all is True)
    )
    valid = bool(
        all_mirrors_consistent
        and not errors
        and (tree_lag_ok is not False)
    )

    report: dict[str, Any] = {
        "report_version": MONITOR_REPORT_VERSION,
        "report_type": MONITOR_REPORT_TYPE,
        "valid": valid,
        "checked_at": checked_at,
        "log_id": log_id,
        "key_id": pinned_key_id,
        "mirror_count": len(mirrors),
        "mirrors": infos,
        "comparisons": comparisons,
        "all_mirrors_same_tree_size": len({infos[name]["tree_size"] for name in valid_names}) == 1
        if valid_names and len(valid_names) == len(mirrors)
        else False,
        "all_mirrors_consistent": all_mirrors_consistent,
        "observed_tree_lag": observed_tree_lag,
        "max_tree_lag": max_tree_lag,
        "tree_lag_ok": tree_lag_ok,
        "state_used": bool(state_path),
        "state_file": str(Path(state_path).expanduser()) if state_path else None,
        "state_checked": previous_exists,
        "state_consistent": state_consistent_all,
        "state_updated": False,
        "state_observation_count": (
            previous_state["observation_count"] if previous_state else 0
        ),
        "state_highest_tree_size": (
            previous_state["highest_tree_size"] if previous_state else None
        ),
        "errors": errors,
    }
    new_state: dict[str, Any] | None = None
    if valid:
        new_state = _build_new_state(
            log_id=log_id,
            key_id=pinned_key_id,
            infos=infos,
            previous_state=previous_state,
            checked_at=checked_at,
        )
    return report, new_state


def _load_ed25519_signing_key(path: str | Path, label: str) -> tuple[Any, str]:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key_path = Path(path).expanduser()
    try:
        data = key_path.read_bytes()
    except OSError as exc:
        raise ValueError(f"failed to read {label} private key: {exc}") from exc
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except Exception as exc:
        raise ValueError(f"invalid PEM private key for {label}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{label} private key must be Ed25519")
    raw_public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = f"ed25519:{anchor._sha256_hex(raw_public)[:16]}"
    return key, key_id


def _load_monitor_attestation_key(path: str | Path) -> tuple[Any, str]:
    return _load_ed25519_signing_key(path, "monitor attestation")


def _validate_optional_nonneg_int(value: Any, field: str) -> None:
    if value is not None and (not _is_int(value) or value < 0):
        raise ValueError(f"monitor attestation {field} must be a non-negative integer or null")


def validate_monitor_attestation(doc: Any) -> dict[str, Any]:
    """严格校验监控证明文档结构；签名和摘要绑定由 verify 阶段校验。

    v1 为 v0.5.43 的无序证明；v2 增加单调序号与上一份证明的链摘要。
    """
    if not isinstance(doc, dict):
        raise ValueError("monitor attestation must be a JSON object")
    version = doc.get("attestation_version")
    if version not in SUPPORTED_MONITOR_ATTESTATION_VERSIONS:
        raise ValueError("unsupported monitor attestation_version")
    expected_fields = (
        MONITOR_ATTESTATION_FIELDS_V2
        if version == 2
        else MONITOR_ATTESTATION_FIELDS
    )
    fields = set(doc.keys())
    missing = sorted(expected_fields - fields)
    extra = sorted(fields - expected_fields)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("monitor attestation " + "; ".join(details))
    if doc["attestation_type"] != MONITOR_ATTESTATION_TYPE:
        raise ValueError("unsupported monitor attestation_type")
    if version == 2:
        sequence = doc["attestation_sequence"]
        previous_sha = doc["previous_attestation_sha256"]
        if not _is_int(sequence) or sequence < 1:
            raise ValueError("monitor attestation attestation_sequence must be a positive integer")
        if sequence == 1:
            if previous_sha is not None:
                raise ValueError(
                    "monitor attestation previous_attestation_sha256 must be null for sequence 1"
                )
        else:
            if not isinstance(previous_sha, str) or not anchor._is_hex64(previous_sha):
                raise ValueError(
                    "monitor attestation previous_attestation_sha256 must be 64 lowercase hex characters"
                )
    try:
        anchor._parse_iso_utc(doc["issued_at"], "monitor attestation issued_at")
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    for field in ("log_id", "checkpoint_key_id", "attestation_key_id"):
        if not isinstance(doc[field], str) or not anchor.KEY_ID_RE.fullmatch(doc[field]):
            raise ValueError(f"monitor attestation {field} malformed")
    if not anchor._is_hex64(doc["report_sha256"]):
        raise ValueError("monitor attestation report_sha256 must be 64 lowercase hex characters")
    for field in ("report_valid", "all_mirrors_consistent", "state_used", "state_checked", "state_updated"):
        if not isinstance(doc[field], bool):
            raise ValueError(f"monitor attestation {field} must be a boolean")
    if not _is_int(doc["mirror_count"]) or doc["mirror_count"] < 1:
        raise ValueError("monitor attestation mirror_count must be a positive integer")
    if not _is_int(doc["error_count"]) or doc["error_count"] < 0:
        raise ValueError("monitor attestation error_count must be a non-negative integer")
    for field in ("observed_tree_lag", "max_tree_lag"):
        _validate_optional_nonneg_int(doc[field], field)
    for field in ("tree_lag_ok", "state_consistent"):
        if doc[field] is not None and not isinstance(doc[field], bool):
            raise ValueError(f"monitor attestation {field} must be a boolean or null")
    if not _is_int(doc["state_observation_count"]) or doc["state_observation_count"] < 0:
        raise ValueError("monitor attestation state_observation_count must be a non-negative integer")
    high_size = doc["highest_tree_size"]
    high_root = doc["highest_root_hash"]
    if high_size is None or high_root is None:
        if high_size is not None or high_root is not None:
            raise ValueError("monitor attestation highest_tree_size and highest_root_hash must both be set or null")
    else:
        if not _is_int(high_size) or high_size < 0:
            raise ValueError("monitor attestation highest_tree_size invalid")
        if not anchor._is_hex64(high_root):
            raise ValueError("monitor attestation highest_root_hash invalid")
    if doc["report_valid"]:
        if not doc["all_mirrors_consistent"] or doc["error_count"] != 0:
            raise ValueError("monitor attestation valid report must be consistent with zero errors")
        if high_size is None or high_root is None:
            raise ValueError("monitor attestation valid report must bind highest tree size and root")
    else:
        if high_size is not None or high_root is not None:
            raise ValueError("monitor attestation failed report must not bind highest tree size/root")
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError("monitor attestation signature_algorithm must be ed25519")
    if not isinstance(doc["signature"], str) or not doc["signature"]:
        raise ValueError("monitor attestation signature must be a non-empty base64 string")
    try:
        base64.b64decode(doc["signature"], validate=True)
    except Exception as exc:
        raise ValueError("monitor attestation signature must be valid base64") from exc
    return doc


def monitor_report_sha256(report: dict[str, Any]) -> str:
    return _sha256_doc(report)


def monitor_attestation_sha256(doc: dict[str, Any]) -> str:
    """返回监控证明（含签名）的规范 JSON SHA-256，用于串联下一份证明。"""
    return _sha256_doc(doc)


def build_monitor_attestation(
    report: dict[str, Any],
    attestation_key: Any,
    attestation_key_id: str,
    *,
    highest_tree_size: int | None = None,
    highest_root_hash: str | None = None,
    attestation_sequence: int = 1,
    previous_attestation_sha256: str | None = None,
) -> dict[str, Any]:
    """对监控报告生成 v2 Ed25519 监控证明；失败报告不绑定最高树。

    序号从 1 开始，sequence>1 时必须给出上一份证明的规范摘要；sequence=1 时
    上一份摘要必须为 null。
    """
    if not _is_int(attestation_sequence) or attestation_sequence < 1:
        raise ValueError("monitor attestation attestation_sequence must be a positive integer")
    if attestation_sequence == 1:
        if previous_attestation_sha256 is not None:
            raise ValueError(
                "monitor attestation previous_attestation_sha256 must be null for sequence 1"
            )
    elif not isinstance(previous_attestation_sha256, str) or not anchor._is_hex64(
        previous_attestation_sha256
    ):
        raise ValueError(
            "monitor attestation previous_attestation_sha256 must be 64 lowercase hex characters"
        )
    report_valid = bool(report.get("valid"))
    doc: dict[str, Any] = {
        "attestation_version": MONITOR_ATTESTATION_VERSION,
        "attestation_type": MONITOR_ATTESTATION_TYPE,
        "issued_at": anchor.utc_now(),
        "attestation_sequence": attestation_sequence,
        "previous_attestation_sha256": previous_attestation_sha256,
        "log_id": report["log_id"],
        "checkpoint_key_id": report["key_id"],
        "attestation_key_id": attestation_key_id,
        "report_sha256": monitor_report_sha256(report),
        "report_valid": report_valid,
        "mirror_count": report["mirror_count"],
        "all_mirrors_consistent": bool(report["all_mirrors_consistent"]),
        "observed_tree_lag": report["observed_tree_lag"],
        "max_tree_lag": report["max_tree_lag"],
        "tree_lag_ok": report["tree_lag_ok"],
        "state_used": bool(report["state_used"]),
        "state_checked": bool(report["state_checked"]),
        "state_consistent": report["state_consistent"],
        "state_updated": bool(report["state_updated"]),
        "state_observation_count": report["state_observation_count"],
        "highest_tree_size": highest_tree_size if report_valid else None,
        "highest_root_hash": highest_root_hash if report_valid else None,
        "error_count": len(report["errors"]),
    }
    doc["signature_algorithm"] = "ed25519"
    signature = attestation_key.sign(anchor._canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return validate_monitor_attestation(doc)


def load_monitor_attestation(path: str | Path) -> dict[str, Any]:
    target = Path(path).expanduser()
    try:
        raw = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read monitor attestation: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in monitor attestation: {exc.msg}") from exc
    return validate_monitor_attestation(doc)


def verify_monitor_attestation(
    doc: dict[str, Any],
    public_key: Any,
    public_key_id: str,
    *,
    expected_log_id: str | None = None,
    expected_checkpoint_key_id: str | None = None,
    report_doc: dict[str, Any] | None = None,
    expected_sequence: int | None = None,
    previous_attestation_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """校验监控证明的 Ed25519 签名、公钥指纹、声明、报告摘要与可选证明链。"""
    validate_monitor_attestation(doc)
    chain_fields_present = "attestation_sequence" in doc
    sequence = doc.get("attestation_sequence")
    previous_sha = doc.get("previous_attestation_sha256")
    chain_valid: bool | None = None
    previous_attestation_sha_matches: bool | None = None
    previous_sequence_ok: bool | None = None
    previous_signature_valid: bool | None = None
    if expected_sequence is not None:
        if not chain_fields_present:
            raise ValueError(
                "monitor attestation chain fields unavailable for --expect-sequence"
            )
        if not _is_int(expected_sequence) or expected_sequence < 1:
            raise ValueError("expected monitor attestation sequence must be positive")
        if sequence != expected_sequence:
            pass  # 统一在下方追加错误，保持错误格式一致
    if previous_attestation_doc is not None:
        if not chain_fields_present:
            raise ValueError(
                "monitor attestation chain fields unavailable for previous attestation"
            )
        validate_monitor_attestation(previous_attestation_doc)
        if "attestation_sequence" not in previous_attestation_doc:
            raise ValueError("previous monitor attestation has no chain fields")
        previous_calc = monitor_attestation_sha256(previous_attestation_doc)
        previous_attestation_sha_matches = previous_sha == previous_calc
        previous_sequence_ok = previous_attestation_doc["attestation_sequence"] == sequence - 1
        previous_signature_valid = False
        try:
            from cryptography.exceptions import InvalidSignature

            previous_signature = base64.b64decode(
                previous_attestation_doc["signature"], validate=True
            )
            previous_payload = anchor._canonical_json(
                {
                    k: v
                    for k, v in previous_attestation_doc.items()
                    if k != "signature"
                }
            ).encode("utf-8")
            public_key.verify(previous_signature, previous_payload)
            previous_signature_valid = True
        except (InvalidSignature, ValueError, TypeError):
            previous_signature_valid = False
        except Exception:
            previous_signature_valid = False
        chain_valid = bool(
            previous_attestation_sha_matches
            and previous_sequence_ok
            and previous_signature_valid
            and previous_attestation_doc["log_id"] == doc["log_id"]
            and previous_attestation_doc["checkpoint_key_id"] == doc["checkpoint_key_id"]
            and previous_attestation_doc["attestation_key_id"] == doc["attestation_key_id"]
        )
    elif sequence == 1:
        chain_valid = previous_sha is None
    errors: list[str] = []
    if expected_sequence is not None and sequence != expected_sequence:
        errors.append(
            f"monitor attestation sequence mismatch: expected {expected_sequence}, got {sequence}"
        )
    if previous_attestation_doc is not None:
        if not previous_attestation_sha_matches:
            errors.append("monitor attestation previous_attestation_sha256 mismatch")
        if not previous_sequence_ok:
            errors.append(
                "monitor attestation sequence does not follow previous attestation: "
                f"{previous_attestation_doc['attestation_sequence']} -> {sequence}"
            )
        if not previous_signature_valid:
            errors.append("previous monitor attestation signature invalid")
        if previous_attestation_doc["log_id"] != doc["log_id"]:
            errors.append("monitor attestation log_id differs from previous attestation")
        if previous_attestation_doc["checkpoint_key_id"] != doc["checkpoint_key_id"]:
            errors.append("monitor attestation checkpoint_key_id differs from previous attestation")
        if previous_attestation_doc["attestation_key_id"] != doc["attestation_key_id"]:
            errors.append("monitor attestation signer differs from previous attestation")
    signature_valid = False
    try:
        from cryptography.exceptions import InvalidSignature

        signature = base64.b64decode(doc["signature"], validate=True)
        payload = anchor._canonical_json(
            {k: v for k, v in doc.items() if k != "signature"}
        ).encode("utf-8")
        public_key.verify(signature, payload)
        signature_valid = True
    except (InvalidSignature, ValueError, TypeError):
        errors.append("monitor attestation signature invalid")
    except Exception:
        errors.append("monitor attestation signature invalid")
    key_id_matches = doc["attestation_key_id"] == public_key_id
    if not key_id_matches:
        errors.append(
            f"monitor attestation key_id {doc['attestation_key_id']} does not match public key {public_key_id}"
        )
    report_sha_matches: bool | None = None
    if report_doc is not None:
        report_sha_matches = monitor_report_sha256(report_doc) == doc["report_sha256"]
        if not report_sha_matches:
            errors.append("monitor attestation report_sha256 mismatch")
    claims_valid = bool(
        doc["report_valid"]
        and doc["all_mirrors_consistent"]
        and doc["error_count"] == 0
        and doc["highest_tree_size"] is not None
        and doc["highest_root_hash"] is not None
    )
    if not claims_valid:
        errors.append("monitor attestation claims do not assert a valid consistent report")
    if expected_log_id is not None and doc["log_id"] != expected_log_id:
        errors.append(
            f"monitor attestation log_id mismatch: expected {expected_log_id}, got {doc['log_id']}"
        )
    if expected_checkpoint_key_id is not None and doc["checkpoint_key_id"] != expected_checkpoint_key_id:
        errors.append(
            "monitor attestation checkpoint_key_id mismatch: "
            f"expected {expected_checkpoint_key_id}, got {doc['checkpoint_key_id']}"
        )
    return {
        "valid": bool(
            signature_valid
            and key_id_matches
            and claims_valid
            and report_sha_matches is not False
            and not errors
        ),
        "signature_valid": signature_valid,
        "key_id_matches": key_id_matches,
        "report_sha_matches": report_sha_matches,
        "claims_valid": claims_valid,
        "attestation_sequence": sequence,
        "previous_attestation_sha256": previous_sha,
        "previous_attestation_sha_matches": previous_attestation_sha_matches,
        "previous_sequence_ok": previous_sequence_ok,
        "previous_signature_valid": previous_signature_valid,
        "chain_valid": chain_valid,
        "errors": errors,
    }


def validate_monitor_alert(doc: Any) -> dict[str, Any]:
    """严格校验失败告警 JSONL 记录结构（alert_version=1）。"""
    if not isinstance(doc, dict):
        raise ValueError("monitor alert must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(MONITOR_ALERT_FIELDS - fields)
    extra = sorted(fields - MONITOR_ALERT_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("monitor alert " + "; ".join(details))
    if doc["alert_version"] != MONITOR_ALERT_VERSION:
        raise ValueError("unsupported monitor alert_version")
    if doc["alert_type"] != MONITOR_ALERT_TYPE:
        raise ValueError("unsupported monitor alert_type")
    try:
        anchor._parse_iso_utc(doc["alerted_at"], "monitor alert alerted_at")
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    if doc["severity"] != "critical":
        raise ValueError("monitor alert severity must be critical")
    if not _is_int(doc["exit_code"]) or doc["exit_code"] not in (1, 2):
        raise ValueError("monitor alert exit_code must be 1 or 2")
    log_id = doc["log_id"]
    if log_id is not None and (
        not isinstance(log_id, str) or not log_id or len(log_id) > 256
    ):
        raise ValueError("monitor alert log_id must be a non-empty string or null")
    if not isinstance(doc["report_valid"], bool):
        raise ValueError("monitor alert report_valid must be a boolean")
    report_sha = doc["report_sha256"]
    if report_sha is not None and not anchor._is_hex64(report_sha):
        raise ValueError("monitor alert report_sha256 must be 64 lowercase hex characters or null")
    report_file = doc["report_file"]
    if report_file is not None and not isinstance(report_file, str):
        raise ValueError("monitor alert report_file must be a string or null")
    errors = doc["errors"]
    if not isinstance(errors, list) or len(errors) > 20 or not all(
        isinstance(item, str) for item in errors
    ):
        raise ValueError("monitor alert errors must be a list of at most 20 strings")
    error_count = doc["error_count"]
    if not _is_int(error_count) or error_count < 0:
        raise ValueError("monitor alert error_count must be a non-negative integer")
    if len(errors) != min(error_count, 20):
        raise ValueError("monitor alert errors length must equal min(error_count, 20)")
    if not isinstance(doc["state_updated"], bool):
        raise ValueError("monitor alert state_updated must be a boolean")
    return doc


def monitor_alert_sha256(alert: dict[str, Any]) -> str:
    validate_monitor_alert(alert)
    return _sha256_doc(alert)


def validate_monitor_alert_envelope(doc: Any) -> dict[str, Any]:
    """严格校验签名告警信封结构；摘要与签名匹配由 verify 阶段校验。"""
    if not isinstance(doc, dict):
        raise ValueError("monitor alert envelope must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(MONITOR_ALERT_ENVELOPE_FIELDS - fields)
    extra = sorted(fields - MONITOR_ALERT_ENVELOPE_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("monitor alert envelope " + "; ".join(details))
    if doc["envelope_version"] != MONITOR_ALERT_ENVELOPE_VERSION:
        raise ValueError("unsupported monitor alert envelope_version")
    if doc["envelope_type"] != MONITOR_ALERT_ENVELOPE_TYPE:
        raise ValueError("unsupported monitor alert envelope_type")
    if not anchor._is_hex64(doc["alert_sha256"]):
        raise ValueError("monitor alert envelope alert_sha256 must be 64 lowercase hex characters")
    validate_monitor_alert(doc["alert"])
    if not isinstance(doc["sender_key_id"], str) or not anchor.KEY_ID_RE.fullmatch(
        doc["sender_key_id"]
    ):
        raise ValueError("monitor alert envelope sender_key_id malformed")
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError("monitor alert envelope signature_algorithm must be ed25519")
    if not isinstance(doc["signature"], str) or not doc["signature"]:
        raise ValueError("monitor alert envelope signature must be a non-empty base64 string")
    try:
        base64.b64decode(doc["signature"], validate=True)
    except Exception as exc:
        raise ValueError("monitor alert envelope signature must be valid base64") from exc
    return doc


def build_monitor_alert_envelope(
    alert: dict[str, Any],
    signing_key: Any,
    signing_key_id: str,
) -> dict[str, Any]:
    """为失败告警生成 Ed25519 签名信封，绑定告警规范 JSON 摘要。"""
    validate_monitor_alert(alert)
    if not isinstance(signing_key_id, str) or not anchor.KEY_ID_RE.fullmatch(signing_key_id):
        raise ValueError("monitor alert signing_key_id malformed")
    doc: dict[str, Any] = {
        "envelope_version": MONITOR_ALERT_ENVELOPE_VERSION,
        "envelope_type": MONITOR_ALERT_ENVELOPE_TYPE,
        "alert_sha256": monitor_alert_sha256(alert),
        "alert": json.loads(json.dumps(alert, ensure_ascii=False)),
        "sender_key_id": signing_key_id,
        "signature_algorithm": "ed25519",
    }
    signature = signing_key.sign(anchor._canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return validate_monitor_alert_envelope(doc)


def verify_monitor_alert_envelope(
    doc: dict[str, Any],
    public_key: Any,
    public_key_id: str,
    *,
    expected_alert_sha256: str | None = None,
    expected_log_id: str | None = None,
    expected_exit_code: int | None = None,
) -> dict[str, Any]:
    """校验告警信封的 Ed25519 签名、签名者 key_id、告警摘要与可选期望值。"""
    validate_monitor_alert_envelope(doc)
    if expected_alert_sha256 is not None and not anchor._is_hex64(expected_alert_sha256):
        raise ValueError("expected alert_sha256 must be 64 lowercase hex characters")
    if expected_exit_code is not None and (
        not _is_int(expected_exit_code) or expected_exit_code not in (1, 2)
    ):
        raise ValueError("expected monitor alert exit_code must be 1 or 2")
    errors: list[str] = []
    computed_alert_sha = monitor_alert_sha256(doc["alert"])
    alert_sha_matches = doc["alert_sha256"] == computed_alert_sha
    if not alert_sha_matches:
        errors.append("monitor alert envelope alert_sha256 mismatch")
    signature_valid = False
    try:
        from cryptography.exceptions import InvalidSignature

        signature = base64.b64decode(doc["signature"], validate=True)
        payload = anchor._canonical_json(
            {k: v for k, v in doc.items() if k != "signature"}
        ).encode("utf-8")
        public_key.verify(signature, payload)
        signature_valid = True
    except (InvalidSignature, ValueError, TypeError):
        errors.append("monitor alert envelope signature invalid")
    except Exception:
        errors.append("monitor alert envelope signature invalid")
    key_id_matches = doc["sender_key_id"] == public_key_id
    if not key_id_matches:
        errors.append(
            "monitor alert envelope sender_key_id "
            f"{doc['sender_key_id']} does not match public key {public_key_id}"
        )
    alert = doc["alert"]
    if expected_alert_sha256 is not None and doc["alert_sha256"] != expected_alert_sha256:
        errors.append(
            "monitor alert envelope alert_sha256 mismatch with expected value: "
            f"expected {expected_alert_sha256}, got {doc['alert_sha256']}"
        )
    if expected_log_id is not None and alert["log_id"] != expected_log_id:
        errors.append(
            "monitor alert log_id mismatch: "
            f"expected {expected_log_id}, got {alert['log_id']}"
        )
    if expected_exit_code is not None and alert["exit_code"] != expected_exit_code:
        errors.append(
            "monitor alert exit_code mismatch: "
            f"expected {expected_exit_code}, got {alert['exit_code']}"
        )
    valid = bool(
        signature_valid
        and key_id_matches
        and alert_sha_matches
        and not errors
    )
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "key_id_matches": key_id_matches,
        "alert_sha256_matches": alert_sha_matches,
        "alert_valid": True,
        "alert_sha256": doc["alert_sha256"],
        "computed_alert_sha256": computed_alert_sha,
        "sender_key_id": doc["sender_key_id"],
        "exit_code": alert["exit_code"],
        "log_id": alert["log_id"],
        "report_valid": alert["report_valid"],
        "report_sha256": alert["report_sha256"],
        "errors": errors,
    }


def validate_alert_webhook_url(url: str) -> str:
    """校验告警 webhook URL，仅允许不含内嵌凭据的 HTTP(S) 地址。"""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("--alert-webhook URL is required")
    value = url.strip()
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("--alert-webhook must be an http:// or https:// URL with host")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("--alert-webhook must not embed credentials; use --alert-webhook-token")
    if parsed.fragment:
        raise ValueError("--alert-webhook must not include a fragment")
    return value


def _alert_webhook_target(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}{parsed.path}"


def deliver_monitor_alert_envelope(
    url: str,
    envelope: dict[str, Any],
    *,
    timeout: float = DEFAULT_ALERT_WEBHOOK_TIMEOUT,
    max_attempts: int = DEFAULT_ALERT_WEBHOOK_ATTEMPTS,
    backoff: float = DEFAULT_ALERT_WEBHOOK_BACKOFF,
    token: str = "",
    sleep_fn: Any = time.sleep,
) -> dict[str, Any]:
    """POST 签名告警信封到 webhook；对可重试错误指数退避，返回结构化结果。"""
    import urllib.error
    import urllib.request

    validate_monitor_alert_envelope(envelope)
    validate_alert_webhook_url(url)
    if not math.isfinite(float(timeout)) or float(timeout) <= 0:
        raise ValueError("alert webhook timeout must be a positive finite number")
    if not _is_int(max_attempts) or max_attempts < 1:
        raise ValueError("alert webhook max_attempts must be a positive integer")
    if not math.isfinite(float(backoff)) or float(backoff) < 0:
        raise ValueError("alert webhook backoff must be a non-negative finite number")
    payload = anchor._canonical_json(envelope).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "FramePilot-Monitor-Alert/1",
        "X-FramePilot-Alert-Key-Id": envelope["sender_key_id"],
        "X-FramePilot-Alert-SHA256": envelope["alert_sha256"],
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ARG002
            return None

    opener = urllib.request.build_opener(_NoRedirect())
    attempts: list[dict[str, Any]] = []
    delivered = False
    for attempt_index in range(1, max_attempts + 1):
        attempt: dict[str, Any] = {
            "attempt": attempt_index,
            "ok": False,
            "http_status": None,
            "error": None,
            "retryable": False,
        }
        try:
            request = urllib.request.Request(
                url, data=payload, headers=headers, method="POST"
            )
            with opener.open(request, timeout=float(timeout)) as response:
                status = getattr(response, "status", None)
                if status is None:
                    status = response.getcode()
                attempt["http_status"] = int(status)
                try:
                    response.read(1024)
                except Exception:
                    pass
            if 200 <= int(attempt["http_status"]) < 300:
                attempt["ok"] = True
                delivered = True
            else:
                status = int(attempt["http_status"])
                attempt["retryable"] = status in (408, 425, 429) or status >= 500
                attempt["error"] = f"HTTP {status}"
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            attempt["http_status"] = status
            attempt["retryable"] = status in (408, 425, 429) or status >= 500
            attempt["error"] = f"HTTP {status}"
            try:
                exc.read(256)
            except Exception:
                pass
            try:
                exc.close()
            except Exception:
                pass
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            attempt["retryable"] = True
            attempt["error"] = f"{type(exc).__name__}: {exc}"[:300]
        attempts.append(attempt)
        if attempt["ok"]:
            break
        if attempt["retryable"] and attempt_index < max_attempts:
            delay = float(backoff) * (2 ** (attempt_index - 1))
            if delay > 0:
                sleep_fn(delay)
            continue
        break
    last = attempts[-1]
    return {
        "delivered": delivered,
        "attempt_count": len(attempts),
        "http_status": last["http_status"],
        "error": last["error"],
        "attempts": attempts,
        "alert_sha256": envelope["alert_sha256"],
        "sender_key_id": envelope["sender_key_id"],
    }


def append_monitor_alert_delivery(
    path: str | Path,
    *,
    envelope: dict[str, Any],
    delivery: dict[str, Any],
    target: str,
) -> dict[str, Any]:
    """向只追加 JSONL 文件写入一条告警外部投递结果记录。"""
    record: dict[str, Any] = {
        "delivery_version": MONITOR_ALERT_DELIVERY_VERSION,
        "delivery_type": MONITOR_ALERT_DELIVERY_TYPE,
        "recorded_at": anchor.utc_now(),
        "alert_sha256": envelope["alert_sha256"],
        "sender_key_id": envelope["sender_key_id"],
        "envelope_sha256": _sha256_doc(envelope),
        "target": target,
        "delivered": bool(delivery["delivered"]),
        "attempt_count": int(delivery["attempt_count"]),
        "http_status": delivery.get("http_status"),
        "error": delivery.get("error"),
        "attempts": delivery.get("attempts", []),
    }
    delivery_path = Path(path).expanduser()
    delivery_path.parent.mkdir(parents=True, exist_ok=True)
    with state_lock(delivery_path, timeout=DEFAULT_LOCK_TIMEOUT):
        with delivery_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    return record


def append_monitor_alert(
    path: str | Path,
    *,
    exit_code: int,
    log_id: str | None,
    report: dict[str, Any] | None = None,
    report_path: str | Path | None = None,
    error_message: str | None = None,
) -> dict[str, Any]:
    """向只追加 JSONL 告警文件写入一条失败告警记录。"""
    alert_path = Path(path).expanduser()
    errors = list(report.get("errors", [])) if isinstance(report, dict) else []
    if error_message:
        errors.append(error_message)
    alert: dict[str, Any] = {
        "alert_version": MONITOR_ALERT_VERSION,
        "alert_type": MONITOR_ALERT_TYPE,
        "alerted_at": anchor.utc_now(),
        "severity": "critical",
        "exit_code": exit_code,
        "log_id": log_id,
        "report_valid": bool(report.get("valid")) if isinstance(report, dict) else False,
        "report_sha256": monitor_report_sha256(report) if isinstance(report, dict) else None,
        "report_file": str(Path(report_path).expanduser()) if report_path else None,
        "error_count": len(errors),
        "errors": errors[:20],
        "state_updated": bool(report.get("state_updated")) if isinstance(report, dict) else False,
    }
    alert_path.parent.mkdir(parents=True, exist_ok=True)
    with state_lock(alert_path, timeout=DEFAULT_LOCK_TIMEOUT):
        with alert_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(alert, ensure_ascii=False) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    return alert


def _cmd_monitor(args: argparse.Namespace) -> int:
    alert_file = (args.alert_file or "").strip()
    alert_webhook_url = (args.alert_webhook or "").strip()
    alert_signing_key_path = (args.alert_signing_key or "").strip()
    alert_delivery_log = (args.alert_delivery_log or "").strip()
    alert_webhook_token = (
        (args.alert_webhook_token or "").strip()
        or os.environ.get("TRANSPARENCY_LOG_ALERT_WEBHOOK_TOKEN", "")
    )
    alert_signing_key = None
    alert_signing_key_id: str | None = None
    alert_webhook_timeout = DEFAULT_ALERT_WEBHOOK_TIMEOUT
    alert_webhook_max_attempts = DEFAULT_ALERT_WEBHOOK_ATTEMPTS
    alert_webhook_backoff = DEFAULT_ALERT_WEBHOOK_BACKOFF
    log_id_raw = (args.log_id or "").strip()
    attestation_out = (args.attestation_out or "").strip()
    attestation_key_path = (args.attestation_key or "").strip()
    previous_attestation_path = (args.previous_attestation or "").strip()
    attestation_sequence = (
        1 if args.attestation_sequence is None else args.attestation_sequence
    )
    previous_attestation_sha = None

    def _safe_alert(
        exit_code: int,
        *,
        report: dict[str, Any] | None = None,
        report_path: str | Path | None = None,
        error_message: str | None = None,
    ) -> bool:
        if not alert_file:
            return True
        try:
            alert = append_monitor_alert(
                alert_file,
                exit_code=exit_code,
                log_id=log_id_raw or None,
                report=report,
                report_path=report_path,
                error_message=error_message,
            )
        except Exception as exc:  # noqa: BLE001 - alert sink failure must be reported
            print(f"failed to append monitor alert: {exc}", file=sys.stderr)
            return False
        if (
            not alert_webhook_url
            or alert_signing_key is None
            or alert_signing_key_id is None
        ):
            return True
        try:
            envelope = build_monitor_alert_envelope(
                alert, alert_signing_key, alert_signing_key_id
            )
            delivery = deliver_monitor_alert_envelope(
                alert_webhook_url,
                envelope,
                timeout=alert_webhook_timeout,
                max_attempts=alert_webhook_max_attempts,
                backoff=alert_webhook_backoff,
                token=alert_webhook_token,
            )
        except Exception as exc:  # noqa: BLE001 - delivery failure must be reported
            print(f"failed to deliver monitor alert webhook: {exc}", file=sys.stderr)
            return False
        if alert_delivery_log:
            try:
                append_monitor_alert_delivery(
                    alert_delivery_log,
                    envelope=envelope,
                    delivery=delivery,
                    target=_alert_webhook_target(alert_webhook_url),
                )
            except Exception as exc:  # noqa: BLE001 - delivery audit failure must be reported
                print(
                    f"failed to append monitor alert delivery log: {exc}",
                    file=sys.stderr,
                )
                return False
        if not delivery["delivered"]:
            print(
                "failed to deliver monitor alert webhook: "
                f"{delivery.get('error') or 'unknown error'} after "
                f"{delivery['attempt_count']} attempt(s)",
                file=sys.stderr,
            )
            return False
        return True

    def _fail_config(message: str) -> int:
        print(f"invalid monitor configuration: {message}", file=sys.stderr)
        _safe_alert(2, error_message=f"invalid monitor configuration: {message}")
        return 2

    try:
        log_id = log_id_raw
        if not anchor.LOG_ID_RE.fullmatch(log_id):
            raise ValueError("--log-id must match [A-Za-z0-9._:-]{1,128}")
        mirrors = parse_mirror_specs(args.mirror)
        if args.max_tree_lag is not None and args.max_tree_lag < 0:
            raise ValueError("--max-tree-lag must be a non-negative integer")
        if not math.isfinite(float(args.timeout)) or float(args.timeout) <= 0:
            raise ValueError("--timeout must be a positive finite number")
        if (
            not math.isfinite(float(args.lock_timeout))
            or float(args.lock_timeout) < 0
        ):
            raise ValueError("--lock-timeout must be a non-negative finite number")
        if bool(attestation_out) != bool(attestation_key_path):
            raise ValueError("--attestation-out and --attestation-key must be provided together")
        if bool(alert_webhook_url) != bool(alert_signing_key_path):
            raise ValueError(
                "--alert-webhook and --alert-signing-key must be provided together"
            )
        if alert_webhook_url and not alert_file:
            raise ValueError("--alert-webhook requires --alert-file")
        if alert_delivery_log and not alert_webhook_url:
            raise ValueError("--alert-delivery-log requires --alert-webhook")
        if args.alert_webhook_token and not alert_webhook_url:
            raise ValueError("--alert-webhook-token requires --alert-webhook")
        if (
            not math.isfinite(float(args.alert_webhook_timeout))
            or float(args.alert_webhook_timeout) <= 0
        ):
            raise ValueError("--alert-webhook-timeout must be a positive finite number")
        if (
            not _is_int(args.alert_webhook_max_attempts)
            or args.alert_webhook_max_attempts < 1
        ):
            raise ValueError("--alert-webhook-max-attempts must be a positive integer")
        if (
            not math.isfinite(float(args.alert_webhook_backoff))
            or float(args.alert_webhook_backoff) < 0
        ):
            raise ValueError(
                "--alert-webhook-backoff must be a non-negative finite number"
            )
        if alert_webhook_url:
            alert_webhook_url = validate_alert_webhook_url(alert_webhook_url)
            try:
                alert_signing_key, alert_signing_key_id = _load_ed25519_signing_key(
                    alert_signing_key_path, "monitor alert signing"
                )
            except ValueError as exc:
                raise ValueError(f"monitor alert signing key: {exc}") from exc
            alert_webhook_timeout = float(args.alert_webhook_timeout)
            alert_webhook_max_attempts = args.alert_webhook_max_attempts
            alert_webhook_backoff = float(args.alert_webhook_backoff)
        if (
            args.attestation_sequence is not None or previous_attestation_path
        ) and not attestation_out:
            raise ValueError(
                "--attestation-sequence and --previous-attestation require --attestation-out"
            )
        if attestation_out:
            if not _is_int(attestation_sequence) or attestation_sequence < 1:
                raise ValueError("--attestation-sequence must be a positive integer")
            if attestation_sequence == 1 and previous_attestation_path:
                raise ValueError(
                    "--previous-attestation must not be provided when --attestation-sequence is 1"
                )
            if attestation_sequence > 1 and not previous_attestation_path:
                raise ValueError(
                    "--previous-attestation is required when --attestation-sequence > 1"
                )
        attestation_key = None
        attestation_key_id = None
        if attestation_out:
            try:
                attestation_key, attestation_key_id = _load_monitor_attestation_key(
                    attestation_key_path
                )
            except ValueError as exc:
                raise ValueError(f"monitor attestation key: {exc}") from exc
        pin_key, pinned_key_id = anchor.load_log_public_key(args.log_public_key.strip())
        if attestation_out and previous_attestation_path:
            try:
                previous_doc = load_monitor_attestation(previous_attestation_path)
            except ValueError as exc:
                raise ValueError(f"previous monitor attestation: {exc}") from exc
            if "attestation_sequence" not in previous_doc:
                raise ValueError(
                    "previous monitor attestation chain fields unavailable (version 1)"
                )
            if previous_doc["attestation_sequence"] != attestation_sequence - 1:
                raise ValueError(
                    "previous monitor attestation sequence "
                    f"{previous_doc['attestation_sequence']} does not precede {attestation_sequence}"
                )
            if previous_doc["log_id"] != log_id:
                raise ValueError("previous monitor attestation log_id does not match --log-id")
            if previous_doc["checkpoint_key_id"] != pinned_key_id:
                raise ValueError(
                    "previous monitor attestation checkpoint_key_id does not match pinned log public key"
                )
            if previous_doc["attestation_key_id"] != attestation_key_id:
                raise ValueError(
                    "previous monitor attestation signer does not match current attestation key"
                )
            previous_check = verify_monitor_attestation(
                previous_doc,
                attestation_key.public_key(),
                attestation_key_id,
            )
            if not (
                previous_check["signature_valid"] and previous_check["key_id_matches"]
            ):
                raise ValueError("previous monitor attestation signature invalid")
            previous_attestation_sha = monitor_attestation_sha256(previous_doc)
    except (ValueError, OSError) as exc:
        return _fail_config(str(exc))

    token = args.token or os.environ.get("TRANSPARENCY_LOG_MONITOR_TOKEN", "")
    state_path = args.state_file.strip() or None
    lock_timeout = float(args.lock_timeout)
    lock_ctx = (
        state_lock(state_path, timeout=lock_timeout)
        if state_path
        else contextlib.nullcontext()
    )
    try:
        with lock_ctx:
            previous_state: dict[str, Any] | None = None
            if state_path and Path(state_path).expanduser().exists():
                try:
                    previous_state = load_monitor_state(state_path)
                except ValueError as exc:
                    print(f"invalid monitor state: {exc}", file=sys.stderr)
                    _safe_alert(2, error_message=f"invalid monitor state: {exc}")
                    return 2
                if previous_state["log_id"] != log_id:
                    message = "invalid monitor state: log_id does not match --log-id"
                    print(message, file=sys.stderr)
                    _safe_alert(2, error_message=message)
                    return 2
                if previous_state["key_id"] != pinned_key_id:
                    message = "invalid monitor state: key_id does not match pinned log public key"
                    print(message, file=sys.stderr)
                    _safe_alert(2, error_message=message)
                    return 2
                if set(previous_state["mirrors"].keys()) != set(mirrors.keys()):
                    message = (
                        "invalid monitor state: configured mirror set differs from monitor state"
                    )
                    print(message, file=sys.stderr)
                    _safe_alert(2, error_message=message)
                    return 2

            report, new_state = monitor_once(
                log_id=log_id,
                pin_key=pin_key,
                pinned_key_id=pinned_key_id,
                mirrors=mirrors,
                state_path=state_path,
                token=token,
                timeout=float(args.timeout),
                max_tree_lag=args.max_tree_lag,
                previous_state=previous_state,
            )
            if report["valid"] and new_state is not None and state_path:
                try:
                    anchor._write_json_atomic(state_path, new_state)
                except OSError as exc:
                    report["valid"] = False
                    report["errors"].append(f"failed to write monitor state: {exc}")
                else:
                    report["state_updated"] = True
                    report["state_observation_count"] = new_state["observation_count"]
                    report["state_highest_tree_size"] = new_state["highest_tree_size"]

            rendered = json.dumps(report, ensure_ascii=False, indent=2)
            if args.out:
                try:
                    anchor._write_json_atomic(args.out, report)
                except OSError as exc:
                    print(f"failed to write monitor report: {exc}", file=sys.stderr)
                    _safe_alert(
                        2,
                        report=report,
                        error_message=f"failed to write monitor report: {exc}",
                    )
                    return 2
            if attestation_out:
                high_size = (
                    new_state["highest_tree_size"]
                    if report["valid"] and new_state is not None
                    else None
                )
                high_root = (
                    new_state["highest_root_hash"]
                    if report["valid"] and new_state is not None
                    else None
                )
                try:
                    attestation = build_monitor_attestation(
                        report,
                        attestation_key,
                        attestation_key_id,  # type: ignore[arg-type]
                        highest_tree_size=high_size,
                        highest_root_hash=high_root,
                        attestation_sequence=attestation_sequence,
                        previous_attestation_sha256=previous_attestation_sha,
                    )
                    anchor._write_json_atomic(attestation_out, attestation)
                except (OSError, ValueError) as exc:
                    print(f"failed to write monitor attestation: {exc}", file=sys.stderr)
                    _safe_alert(
                        2,
                        report=report,
                        report_path=args.out or None,
                        error_message=f"failed to write monitor attestation: {exc}",
                    )
                    print(rendered)
                    return 2
            if not report["valid"]:
                if not _safe_alert(
                    1,
                    report=report,
                    report_path=args.out or None,
                ):
                    print(rendered)
                    return 2
            print(rendered)
            return 0 if report["valid"] else 1
    except MonitorError as exc:
        message = f"monitor state lock error: {exc}"
        print(message, file=sys.stderr)
        _safe_alert(2, error_message=message)
        return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="FramePilot 外部透明日志多镜像检查点一致性监控器"
    )
    parser.add_argument("--log-id", required=True, help="期望的透明日志 log_id")
    parser.add_argument("--log-public-key", required=True, help="钉扎的透明日志 Ed25519 公钥 PEM")
    parser.add_argument(
        "--mirror",
        action="append",
        required=True,
        help="镜像配置 NAME=URL，可重复指定多个镜像",
    )
    parser.add_argument("--state-file", default="", help="可选：单调监控状态文件路径")
    parser.add_argument("--out", default="", help="可选：监控报告 JSON 输出路径")
    parser.add_argument(
        "--attestation-out",
        default="",
        help="可选：Ed25519 监控证明 JSON 输出路径（须与 --attestation-key 同时提供）",
    )
    parser.add_argument(
        "--attestation-sequence",
        type=int,
        default=None,
        help="可选：监控证明序号（正整数，默认 1）；大于 1 时须配合 --previous-attestation",
    )
    parser.add_argument(
        "--previous-attestation",
        default="",
        help="可选：上一份监控证明 JSON，用于校验并写入 previous_attestation_sha256",
    )
    parser.add_argument(
        "--attestation-key",
        default="",
        help="可选：监控证明签名用 Ed25519 私钥 PEM 路径（须与 --attestation-out 同时提供）",
    )
    parser.add_argument(
        "--alert-file",
        default="",
        help="可选：失败告警只追加 JSONL 文件路径（校验失败或配置/状态错误时追加记录）",
    )
    parser.add_argument(
        "--alert-webhook",
        default="",
        help="可选：失败告警签名信封 POST 的 webhook URL（须与 --alert-signing-key、--alert-file 同用）",
    )
    parser.add_argument(
        "--alert-signing-key",
        default="",
        help="可选：告警信封签名用 Ed25519 私钥 PEM 路径（须与 --alert-webhook 同时提供）",
    )
    parser.add_argument(
        "--alert-delivery-log",
        default="",
        help="可选：告警外送投递结果只追加 JSONL 路径（须与 --alert-webhook 同用）",
    )
    parser.add_argument(
        "--alert-webhook-timeout",
        type=float,
        default=DEFAULT_ALERT_WEBHOOK_TIMEOUT,
        help="告警 webhook 单次请求超时秒数（默认 5）",
    )
    parser.add_argument(
        "--alert-webhook-max-attempts",
        type=int,
        default=DEFAULT_ALERT_WEBHOOK_ATTEMPTS,
        help="告警 webhook 最大尝试次数（默认 3）",
    )
    parser.add_argument(
        "--alert-webhook-backoff",
        type=float,
        default=DEFAULT_ALERT_WEBHOOK_BACKOFF,
        help="告警 webhook 重试基础退避秒数，按 2 的幂递增（默认 0.2）",
    )
    parser.add_argument(
        "--alert-webhook-token",
        default="",
        help="可选：告警 webhook Bearer token（默认读取 TRANSPARENCY_LOG_ALERT_WEBHOOK_TOKEN）",
    )
    parser.add_argument("--token", default="", help="可选：镜像 Bearer token（默认读取 TRANSPARENCY_LOG_MONITOR_TOKEN）")
    parser.add_argument("--timeout", type=float, default=15.0, help="HTTP 超时秒数")
    parser.add_argument(
        "--max-tree-lag",
        type=int,
        default=None,
        help="可选：允许的镜像间最大树大小差",
    )
    parser.add_argument(
        "--lock-timeout",
        type=float,
        default=DEFAULT_LOCK_TIMEOUT,
        help="状态文件锁等待超时秒数（默认 5）",
    )
    args = parser.parse_args(argv)
    return _cmd_monitor(args)


if __name__ == "__main__":
    raise SystemExit(main())