# Case Study：电商直播话术合规校验服务

- 版本状态：v0.5.62，2026-12-29 冻结为最终展示版，不再递增版本号
- 仓库：`ecommerce-compliance-mcp`
- 英文版：[CASE-STUDY.en.md](CASE-STUDY.en.md)

> **当前版本提示**：本页是 v0.5.62 冻结展示版（2026-12-29），`317 passed` 等均为冻结时数字；当前主线版本为 `v0.32.0`，最新验收口径见 [README.md](README.md) 与 [RELEASE_NOTES.md](RELEASE_NOTES.md)。

## 一句话

面向直播话术生成、客服自动回复和短视频文案等自动化链路的前置合规网关：用确定性规则做低延迟预审，用可离线验证的哈希链、签名、见证、透明日志和失败关闭状态机保证审计证据不被静默改写或回滚。

## 1. 问题

直播电商话术在进入发布或自动发送前，需要快速识别绝对化表述、虚假承诺、医疗功效、站外导流、诱导互动、价格与资质举证等风险；同时，仅返回一个“合规/不合规”标签并不够，实际落地还要回答三个问题：

1. **如何接入自动化流程**：既要能直接 HTTP 调用，也要能被 Agent/MCP 工具链调用，且两条入口的判定结果一致。
2. **如何保持规则可解释**：每条命中要能回溯到规则组、依据、严重级别与原文位置，而不是黑盒打分。
3. **如何证明审计记录没被删改或回滚**：日志、检查点、外部归档、签名密钥和监控接收端本身都需要防篡改与防重放设计。

## 2. 方法

### 2.1 确定性规则层 + 统一服务层

- 规则库 v1.7：24 个规则组、385 个词条、34 条正则，覆盖《广告法》及主流平台公开规则，并支持 `general / jadeite / cosmetics / food` 行业过滤与 `douyin / kuaishou / shipinhao / taobao` 平台过滤。
- 检测前做全半角、繁体、插字、emoji 等归一化，再做词条/正则匹配、区间去重和“第一”等序数消歧。
- REST 与 MCP 共用 `app/service.py`，单条检测、批量检测（≤50 条）、规则查询返回同一套结构化结果。

### 2.2 可离线验证的审计与外部证据链

- **审计链**：JSONL 记录带 `seq / prev_hash / entry_hash`，支持轮转分段、可选 HMAC、Ed25519 签名、多公钥信任库、密钥吊销与 CRL、链头锚点及锚点历史；证据包可离线校验整链、签名与锚点。
- **外部采集链**：采集器拉取签名检查点并写入只追加归档，支持多镜像一致性与补齐、见证历史分段、外部回滚锚点、角色分离密钥、外部签名器协议、公钥钉扎清单与签名器调用审计链。
- **透明日志与监控**：参考透明日志服务实现 RFC 6962 风格 Merkle 树、包含/一致性证明；监控器比对多镜像检查点，生成链式签名证明和失败告警信封。
- **告警接收端**：幂等账本 + 签名回执 + 检查点；多见证严格多数法定人数；策略、信任根、根配置、锚钉扎策略和状态外部锚支持序列链、持久化防回滚状态、根钥轮换/吊销与失败关闭。

### 2.3 失败关闭与证据化工程

- 退出码统一为 `0` 成功、`1` 校验失败、`2` 参数/依赖/结构非法；预先校验全部参数并在失败路径保持零写入。
- 持久化状态采用“校验 → 跨进程文件锁 → 二次校验 → 临时文件 + `fsync` + `os.replace` 原子落盘”，区分 `initial / advance / idempotent`，拒绝回滚、同序号分叉与跳号。
- 验收不只跑单元测试：每次版本迭代都经过规则评测、全量 pytest、Docker 镜像构建与冒烟、dev/prod 四阶段实机验收，并保留可复跑证据。

## 3. 核心结果

| 维度 | 结果 | 验证方式 |
|---|---|---|
| 规则层评测 | 95/95 通过；高危 51/51；干净样本误报 0/35；`expect_any` 32/32 | `python scripts/evaluate.py --out reports/BENCHMARK.md` |
| 自动化测试 | 317 passed，1 条既有依赖弃用 warning；55 个测试文件 | `python -m pytest -q`（最终版记录 243.35s） |
| 实机验收 | dev/prod 的 post / final / observe / probes 四阶段退出码均为 0；每环境 235 个探针结果键，共 470 个（31 套探针） | v0.5.62 实机验收记录 |
| 容器与部署 | `0.5.62` 与 `0.5.62-mcp` 镜像构建成功；dev/prod API、MCP 与 Caddy 健康；`/healthz` 返回 `service_version=0.5.62` | Docker 构建、冒烟与容器快照 |
| 代码规模 | `scripts/` 下 28 个 Python 脚本（含评测、验签、采集、接收与运维工具）；应用与脚本约 3.5 万行，测试约 3.9 万行；规则 24 组 / 385 词 / 34 正则 | 仓库统计 |

> 说明：95 条规则评测是仓库内自建基准，不等同于第三方独立评测；结果只代表规则层，不包含 LLM 语义层、多语种或真实业务流量。

## 4. 工程实现

- **入口**：`app/main.py`（FastAPI REST）、`app/mcp_server.py`（stdio / streamable-http MCP）、`app/service.py`（共用编排）。
- **检测核心**：`app/engine.py`、`app/normalize.py`、`rules/ecommerce_rules.json`；规则加载、归一化、正则、区间去重与风险等级输出解耦。
- **审计与签名**：`app/audit.py`、`scripts/verify_audit_bundle.py`、`scripts/generate_audit_signing_key.py`、`scripts/sign_revocation_list.py`。
- **外部证据链**：`scripts/fetch_audit_checkpoint.py`、`scripts/external_anchor.py`、`scripts/transparency_log_service.py`、`scripts/transparency_log_monitor.py`。
- **告警与接收端**：`scripts/monitor_alert_checkpoint_witness.py`、`scripts/monitor_alert_receiver.py` 及配套签发/核验 CLI。
- **质量保障**：`tests/` 覆盖规则、REST/MCP、审计链、外部采集、透明日志、监控证明、多见证接收与各级策略/锚状态链；`scripts/docker_smoke.py` 做容器级验收。
- **文档入口**：REST 见 [docs/api-spec.md](docs/api-spec.md)，MCP 见 [docs/mcp.md](docs/mcp.md)，Docker 与部署见 [docs/docker.md](docs/docker.md) 和 [deploy/README.md](deploy/README.md)。

## 5. 诚实边界

1. **规则层不是语义理解**：自建 95 条用例覆盖有限，不能替代真实业务抽样、法务复核或第三方评测；语义暗示、多语种和上下文反讽不在确定性规则层能力范围内。
2. **证据链不是无信任根方案**：签名依赖本地/离线保管的根私钥，不提供 HSM、在线时间戳、远程防删除存证或跨主机共识；可选的持久化防回滚状态和严格模式需要部署配置真正启用并受只读配置保护。
3. **同快照整体回滚仍需外部约束**：链式锚与持久化状态能发现相对本机水位的回滚、分叉和跳号，但若攻击者把数据、签名、状态和配置一起回滚到同一旧快照，单机校验看到的仍是自洽旧状态；需要只读挂载、不可变备份或独立外部监控固定最新水位。
4. **透明日志是参考实现**：`scripts/transparency_log_service.py` 用于演示和验证 Merkle/一致性证明流程，不是公网第三方透明日志服务，不能单独提供公共可审计性。
5. **验收环境是单机 dev/prod**：Docker 与四阶段实机验收在单机 WSL/Docker 环境完成，未做多节点并发、容量压测、故障注入或 SLA 证明。
6. **合规结论不构成法律意见**：规则命中只作为前置风险提示，最终合规判断需要结合具体商品、地区、平台规则与法务意见。

## 6. 30 秒验证

在仓库根目录执行（已安装依赖）：

```bash
# 1) 规则层评测，约 1 秒
python scripts/evaluate.py --out reports/BENCHMARK.md
# 期望：total=95 passed=95 pass_rate=1.000 / high=51/51 clean_fp=0/35 / expect_any=32/32

# 2) 规则与评测快速测试，约 1–2 秒
python -m pytest -q tests/test_engine.py tests/test_benchmark.py
# 期望：18 passed

# 3) 最终版锚序列链与持久化锚防回滚聚焦测试，约 4–9 秒
python -m pytest -q tests/test_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_chain.py
# 期望：3 passed
```

可选容器验收（需要 Docker daemon 已启动，耗时取决于构建缓存）：

```bash
python scripts/docker_smoke.py --skip-mcp
```

## 7. 入口

- 项目总览与快速接入：[README.md](README.md)
- REST API：[docs/api-spec.md](docs/api-spec.md)
- MCP 工具：[docs/mcp.md](docs/mcp.md)
- Docker 与部署：[docs/docker.md](docs/docker.md)、[deploy/README.md](deploy/README.md)
- 可复跑评测报告：[reports/BENCHMARK.md](reports/BENCHMARK.md)
- English Case Study：[CASE-STUDY.en.md](CASE-STUDY.en.md)
