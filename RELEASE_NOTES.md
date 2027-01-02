# Release Notes · ecommerce-compliance-mcp

当前发布版本：**v0.32.0（2026-12-30）**

完整逐版本历史保留在 [旧 README（commit `ebf370d`）](https://github.com/1ouxilisi/ecommerce-compliance-mcp/blob/ebf370dcf8235ea1d773bdb34f955832ca640d78/README.md)。

## v0.32.0 — 外部见证钉住检查点单调推进与滞后观测

### 新增

- 新增运维脚本 `scripts/advance_control_witness_pin.py`：支持 `--witness`、`--pin`、`--history-seq`、`--min-history-seq`、`--allow-create`、`--lock-timeout`。
- 先校验见证 JSONL，再校验既有钉住结构及其在见证前缀中的 `sequence` / `entry_hash`；拒绝 `history_seq` 回退、同序号错配、损坏钉住、符号链接路径与覆盖见证文件。
- 目标与现有钉住完全一致时幂等不改写字节；推进使用同目录 `.lock` 跨进程锁 + 临时文件 + `fsync` + `os.replace` + 目录 `fsync` 原子替换；缺失钉住必须显式传 `--allow-create`。
- 服务端不新增环境变量；在钉住检查点校验通过后动态计算 `pin_lag_entries=max(0, anchor_entries-pin_entries)`。

### 可观测性

- 暂停 / 恢复响应新增 `control_witness_pin_lag_entries`（共 29 字段）。
- `GET /api/v1/audit/status` 新增 `auto_retention_control_witness_pin_lag_entries`。
- `GET /metrics` 新增 `ecommerce_compliance_audit_auto_retention_control_witness_pin_lag_entries`。
- 钉住文件仍在源指纹中；外部原子推进后，下一次状态读取 / 轮询自动热更新钉住统计与滞后值。

### 兼容性与边界

- 未配置钉住路径时保持 v0.30.0 行为；检测规则、REST / MCP 业务字段、调度、保留清单与审计链哈希格式保持不变。
- 滞后值是只读诊断观测，不会使控制命令或健康检查失败关闭；钉住文件仍需只读挂载 / 受保护存储，滞后监控不替代外部阈值告警。

### 验证（2026-12-30，单机 v0.32.0）

- 全量测试：Windows 与 Linux 均 **534 passed**（Windows 261.99s / Linux 140.72s）。
- 规则评测：**95/95**（高危 51/51、干净样本误报 0/35、expect_any 32/32）。
- 生产 TLS 冒烟：**31/31**；外部见证实机验收：**17/17**。
- 负载：500 请求 / 并发 20，0 失败，p95 275.019ms，80.92 req/s。
- Docker：API / MCP 镜像构建与冒烟通过；生产栈 API / MCP / Caddy 全部 healthy。

## 近期关键版本

- **v0.31.0**：外部见证只读钉住检查点与三文件整链回滚强检出。
- **v0.30.0**：共享控制状态外部见证检查点与整链回滚检出。
- **v0.29.0**：共享控制状态追加式单调锚链与回滚检出。
- **v0.6.0**：生产运行层：启动期配置强校验、`/readyz`、请求体上限、请求 ID、安全响应头、结构化访问日志。

## 复跑入口

- 5 分钟本地路径见 [README.md](README.md#5-分钟跑通)。
- 验收清单见 [DELIVERY.md](DELIVERY.md)。
- 评测报告见 [reports/BENCHMARK.md](reports/BENCHMARK.md)。
