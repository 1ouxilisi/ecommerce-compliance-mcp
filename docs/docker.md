# Docker 部署与验证

本仓库用一个 `Dockerfile` 的 `api` / `mcp` 两个 target 生成两种镜像：REST API 与 MCP streamable-http。两者共用同一份 `app/` 与 `rules/`，区别只在启动命令和是否安装 `mcp` 依赖。

## 1. 前置条件

- Docker Engine 24+ 或 Docker Desktop 4.x（Linux containers 模式）
- 仓库根目录执行，已安装 Docker Compose v2
- 8000 / 8001 未被占用

Windows 上如果 `docker info` 报 `Docker Desktop is unable to start`，先以管理员身份启动 Docker Desktop，等托盘图标变为 running 再执行下面的命令。

### 1.1 Docker Desktop 服务起不来时：改用 WSL2 Engine

如果 `com.docker.service` 是 `Stopped`，且 `Start-Service com.docker.service` 报 `Cannot open 'com.docker.service' service`，说明当前 Windows 会话没有服务控制权限，Docker Desktop 的 Linux engine 不会启动。此时可以直接使用 WSL2 发行版里的 Docker Engine，镜像和容器都在 WSL 内，不依赖 Docker Desktop。

以 Ubuntu 24.04 为例：

```bash
sudo apt-get update
sudo apt-get install -y docker.io docker-compose-v2
sudo service docker start
docker info
```

构建并启动（在仓库根目录）：

```bash
docker build --target api -t ecommerce-compliance-mcp:0.11.0 .
docker build --target mcp -t ecommerce-compliance-mcp:0.11.0-mcp .
docker compose -f docker-compose.yml -f docker-compose.wsl.yml --profile mcp up -d
```

`docker-compose.wsl.yml` 只覆盖端口：API 发布到 `18000`，MCP 发布到 `18001`，避免和 Windows 本机已占用的 `8000/8001` 冲突。Windows 侧访问：

- API：`http://127.0.0.1:18000/healthz`
- MCP：`http://127.0.0.1:18001/mcp`

注意：WSL 里的镜像不会出现在 Docker Desktop 的镜像列表里，这是两个独立的 daemon。WSL 发行版没有活动会话时可能被回收，容器会随 Docker 服务停止；需要长期常驻时，保持一个 WSL 会话运行，或用 Windows 计划任务在登录后启动 Docker 与 compose。

### 1.2 Windows 侧启动与保活

仓库提供 `scripts/wsl-docker-up.ps1`：启动 WSL 里的 Docker、执行 compose，然后用一个前台 `sleep infinity` 保持 WSL 会话。手动运行：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\wsl-docker-up.ps1
# 启动 Caddy 生产入口（80/443）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\wsl-docker-up.ps1 -Prod
```

脚本会一直占用一个 PowerShell 窗口；关闭窗口即停止保活，容器可能随 WSL 回收而停止。

启动文件夹策略会删除含 WSL/Docker 的快捷方式和脚本，计划任务又需要管理员权限。可以用当前用户的注册表启动项绕开这两个限制：

```powershell
# 登录后隐藏窗口启动 Caddy 生产栈
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-autostart.ps1 -Prod

# 查看/移除
Get-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run -Name EcommerceComplianceMcp
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-autostart.ps1 -Remove
```

它写入 `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`，只对当前用户生效，不需要管理员。已验证写入的完整命令能在当前会话启动并拉起生产栈；下次真实注销/登录后的行为还需要一次登录验证。

## 2. 启动 REST API

```bash
cp .env.example .env
# 编辑 .env，至少设置一个 API_KEY；本机调试可留空
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8000/healthz
```

预期健康检查返回：

```json
{"status":"ok","service_version":"0.11.0","rule_version":"v1.7","update_date":"2026-12-18","groups":24,"keywords":385,"patterns":34,"audit":{"enabled":true,"configured":true,"healthy":true,"fail_closed":false},"rate_limit":{"backend":"memory","healthy":true,"store_errors":0},"auth":{"source":"env","configured":true,"enabled":true,"healthy":true,"file_configured":false,"keys":1,"active":1,"expired":0,"generation":null,"reloads":0,"reload_errors":0,"last_error":null}}
```

外部检查点归档（v0.5.15 引入，v0.5.16 支持多副本镜像，v0.5.18 支持采集器独立见证签名，v0.5.19 支持追加式见证历史链与外部回滚锚点，v0.5.20 支持见证历史分段归档，v0.5.21 支持分段清单独立侧车签名，v0.5.22 支持外部见证锚点嵌入签名，v0.5.23 支持锚点缺失失败关闭与多锚点一致性，v0.5.24 强制 witness/历史/清单/侧车/锚点时间戳为严格 UTC ISO-8601，要求历史 `witnessed_at` 单调不减、锚点 `updated_at` 等于对应见证记录且与 `signed_at` 一致、清单侧车签名时间不早于清单更新时间、清单更新时间不早于最后封存记录，并在采集写入/锚点准备阶段拒绝时钟回滚，v0.5.25 支持 witness/清单/锚点三类签名密钥与信任列表分离，角色私钥/公钥省略时回退共享 witness 配置，显式角色信任列表不跨角色借用公钥，角色密钥轮换漏旧公钥或吊销时写入前零写入拒绝）：定期把审计链头钉在外部存储，例如
`python scripts/fetch_audit_checkpoint.py --url http://127.0.0.1:8000 --out-dir /var/lib/frame-audit-checkpoints --mirror-dir /mnt/offsite-worm/frame-audit-checkpoints --public-key /etc/ecommerce-compliance-mcp/audit_signing_public.pem --witness-signing-key /etc/ecommerce-compliance-mcp/collector_witness_private.pem --witness-anchor /mnt/independent-anchor/frame-witness-anchor.json --witness-history-max-records 64`（默认要求 Ed25519/HMAC 签名，未签名测试环境才加 `--allow-unsigned`；`--api-key` 省略时读取 `API_KEY`；`--mirror-dir` 可重复指定多个独立存储上的镜像目录；`--witness-signing-key` 也可由 `AUDIT_WITNESS_SIGNING_KEY_PATH` 提供；`--witness-history-max-records` 默认 0 禁用，设置正整数后活动历史超过阈值时将较早记录封存到 `witness_history_segments/segment_00000001.jsonl` 等不可变段文件并更新 `witness_history_manifest.json`，主归档与镜像同步段布局并自动补齐缺失段，同时写入独立 Ed25519 侧车签名 `witness_history_manifest.sig` 覆盖清单原始字节摘要，缺失/篡改/吊销均失败关闭；v0.5.22 为 `--witness-anchor` 嵌入 Ed25519 签名（覆盖锚点除 `signature` 外全部字段，`anchor_signature_version=1`），缺失/篡改/错误公钥/吊销均失败关闭，旧无签名锚点在下次采集时自动补签；v0.5.23 起配置的锚点默认必须已存在，缺失且未显式传 `--witness-anchor-bootstrap` 时失败关闭且不创建锚点或修改归档，已有锚点仍严格验签，多个锚点须状态一致（不一致报 `witness anchors diverge`），verify 报告新增 `witness_anchor_count`/`witness_anchor_consistent`，采集摘要新增 `anchors_created`/`anchor_bootstrap`；v0.5.24 校验时间戳严格 UTC 格式与单调性，历史/锚点/清单侧车时间不一致或时钟回滚均失败关闭；v0.5.25 新增 `--witness-manifest-signing-key`/`--witness-anchor-signing-key`（也可由 `AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH`/`AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH` 提供）分别签发清单侧车与锚点，`--witness-manifest-public-key`/`--witness-anchor-public-key` 限定各角色信任公钥，省略时回退共享 witness 密钥/公钥，显式角色列表不借用其他角色公钥，角色私钥须与 `--witness-signing-key` 同时提供；v0.5.26 新增 `--witness-role-separation-policy strict`，写入要求显式三类角色私钥与角色信任公钥且 `key_id` 两两不同，verify 要求显式角色信任公钥且归档内三类实际签名密钥两两不同，报告新增 `witness_role_separation_policy`/`witness_role_separation_valid`/`witness_role_separation_errors`，默认 `compat` 兼容共享 witness 密钥；v0.5.27 新增进程外 Ed25519 签名器协议 `--witness-signer-command`/`--witness-manifest-signer-command`/`--witness-anchor-signer-command`（或 `AUDIT_WITNESS_SIGNER_COMMAND`/`AUDIT_WITNESS_MANIFEST_SIGNER_COMMAND`/`AUDIT_WITNESS_ANCHOR_SIGNER_COMMAND`），采集器不解析 shell，通过 stdin/stdout 单行 JSON 调用独立进程执行 `describe`/`sign`，不读取私钥文件并在本地复验每次返回签名；新增 `--witness-key-custody-policy {any,external}`（默认 `any`），`external` 要求写入路径全部活动签名角色均由外部签名器托管（`compat` 下未单独提供清单/锚点命令时回退 witness 外部命令），文件私钥、缺少 witness 签名器或文件/命令混用时退出码 2 且不拉取不写入，`--verify-only` 忽略托管策略；采集摘要顶层新增 `witness_key_custody_policy`，`witness` 新增 `witness_signer_custody`/`manifest_signer_custody`/`anchor_signer_custody`；v0.5.29 新增签名器公钥钉扎策略 `--witness-key-pin-policy {any,pinned}` 与可重复角色钉扎公钥 `--witness-signer-public-key`/`--witness-manifest-signer-public-key`/`--witness-anchor-signer-public-key`，显式提供钉扎的角色签名器公钥必须命中列表（可配置多个支持轮换窗口），`pinned` 要求写入路径全部活动签名角色均提供钉扎且匹配，缺失/不匹配/非法公钥在拉取和创建归档目录前退出码 2 零写入，同时约束文件私钥与外部签名器，`--verify-only` 忽略钉扎策略，采集摘要顶层新增 `witness_key_pin_policy`，`witness` 新增 `witness_signer_key_pinned`/`manifest_signer_key_pinned`/`anchor_signer_key_pinned`；v0.5.29 新增版本化签名钉扎策略清单 `--witness-signer-pin-file pinned-signers.json` 与可重复 `--witness-signer-pin-trust-public-key`，清单含 `bundle_version`/`policy_id`/`key_pin_policy`/UTC 有效期/三角色 `pins`/Ed25519 签名，预检验证信任、签名与有效期，失败退出码 2 零写入，清单策略与显式策略冲突拒绝，清单钉扎与命令行显式钉扎合并，采集摘要新增 `witness_pin_bundle`，`--verify-only` 忽略清单；v0.5.30 为钉扎清单增加单调序号防重放：清单新增非负整数 `bundle_seq`（旧清单默认 0 兼容），新增 `--witness-signer-pin-state`（默认 `<out-dir>/signer_pin_state.json`）记录已接受序号与 `bundle_sha256`；低序号重放报 `pin bundle replay detected`，同序号不同指纹报 `pin bundle sequence divergence detected`，状态损坏/字段非法同样预检退出码 2 且零写入；成功采集后原子推进状态（`initialized`/`advanced`/`unchanged`），采集摘要新增 `witness_pin_bundle_state`，`--verify-only` 不读取清单与状态；v0.5.31 为防重放状态增加跨进程文件锁 `--witness-signer-pin-state-lock-timeout`（默认 30 秒，可读取 `AUDIT_WITNESS_SIGNER_PIN_STATE_LOCK_TIMEOUT`，非负有限数）：预检通过后在拉取前独占锁定 `<state>.lock`（POSIX `flock`/Windows `msvcrt.locking`，权限 0600 且释放后保留），锁内二次读取状态并复核重放/分叉，锁持有覆盖拉取、验证、归档写入与状态持久化并在 `finally` 释放；等待超时报 `timed out waiting for pin bundle state lock after Ns` 退出码 2 且不拉取，并发推进时锁内复核仍以退出码 2 拒绝低序号重放或同序号分叉；采集摘要 `witness_pin_bundle_state` 新增 `lock_path`/`lock_wait_ms`，`--verify-only` 不涉及清单、状态与锁；v0.5.33 为外部签名器增加调用审计与调用次数上限：新增 `--witness-signer-audit-log`（`AUDIT_WITNESS_SIGNER_AUDIT_LOG`）将每次 `describe`/`sign` 调用以 JSONL 追加记录角色、操作、结果、退出码、耗时、`key_id` 与可执行文件名（不落 payload/签名/stdout/stderr/私钥），新增 `--witness-signer-max-calls`（`AUDIT_WITNESS_SIGNER_MAX_CALLS`，默认 0 不限制，非负整数）在启动子进程前限制调用总数，超限报 `witness signer call budget exceeded: limit N` 退出码 2 零写入并记 `denied_budget`，全部 `describe` 后、拉取前还会按外部角色与锚点数量核算最坏所需调用总数，剩余不足同样拉取前退出码 2 零写入，日志写入失败同样预检退出码 2；成功采集摘要新增 `witness_signer_audit`，`--verify-only` 未提供签名器命令时不调用签名器不写日志；v0.5.33 将签名钉扎清单绑定进已签名 witness：使用 --witness-signer-pin-file 写入 witness 时新增 signer_pin_bundle_version/signer_pin_bundle_seq/signer_pin_bundle_sha256/signer_pin_bundle_policy_id/signer_pin_bundle_signer_key_id 字段并随 witness 签名、历史链与外部锚点受保护；取得状态锁后、拉取前从 witness 与活动/封存见证历史逆序读取绑定高水位，即使 signer_pin_state.json 被删除或回滚，低序号或同序号不同指纹仍报 pin bundle replay detected: bundle_seq X is lower than witnessed Y 或 pin bundle sequence divergence detected at bundle_seq X against witnessed binding 并退出码 2 零写入；摘要 witness_pin_bundle_state 新增 witness_binding_status/witness_bound_bundle_seq，witness 新增 signer_pin_bundle_bound/signer_pin_bundle_seq/signer_pin_bundle_sha256/signer_pin_bundle_policy_id；--verify-only 校验绑定字段结构并拒绝见证历史内绑定序号回滚或同序号分叉，v0.5.34 为外部签名器调用审计日志增加 SHA-256 哈希链：审计记录升至 `audit_version=2`，新增 `prev_hash`（首条 64 个 `0`）与 `record_hash`（除自身外全部字段规范 JSON 的 SHA-256），非 `verify-only` 采集追加前完整校验既有日志，坏链/截断/旧 v1 记录报 `witness signer audit log chain invalid: line N: ...` 退出码 2 且不调用签名器不拉取不写归档，摘要 `witness_signer_audit` 新增 `chain_version`/`chain_genesis_hash`/`chain_head_hash`/`chain_length`；新增独立离线校验脚本 `scripts/verify_signer_audit_log.py`（`--expect-head`/`--expect-records`/`--allow-empty`/`--out`，有效 0、无效 1、参数或写报告失败 2），`--verify-only` 不读取调用审计日志）。归档产生编号快照、`index.jsonl` 哈希链、可直接给 `verify_audit_bundle.py --checkpoint` 使用的 `latest.json` 与采集器独立 Ed25519 签名的 `witness.json` 及追加式 `witness_history.jsonl`（主归档与各镜像写入同一份见证与历史，绑定当前归档行与上一份见证哈希；`--witness-anchor` 单调更新并拒绝回滚/同序号分叉/历史不匹配），重复运行幂等，检测到回滚/分叉/同 seq 漂移会失败关闭；多副本会校验历史前缀与分段布局一致性、在写入前拒绝跨副本分叉，并自动从领先副本补齐缺失或落后的镜像（`status="repaired"`）。随时用同一脚本 `--verify-only --out-dir ... --mirror-dir ... --witness-public-key /etc/ecommerce-compliance-mcp/collector_witness_public.pem --witness-anchor /mnt/independent-anchor/frame-witness-anchor.json` 加信任参数校验全部副本的完整性与跨副本一致性，锚点作为历史下界可检出归档整体回滚，分段归档还会校验 manifest、清单侧车签名（`witness_history_manifest_signed`/`witness_history_manifest_signature_verified`）、段文件 sha256/规范字节、跨段哈希链与逐条签名，并校验锚点嵌入签名（`witness_anchor_signed`/`witness_anchor_signature_verified`/`witness_anchor_signature_key_ids`/`witness_anchor_count`/`witness_anchor_consistent`），报告 `witness_history_segment_count`/`witness_history_sealed_count`/`witness_history_active_count`/`witness_history_segments_verified`；已有见证归档在采集时省略 `--witness-signing-key` 会失败关闭，见证密钥轮换期间须同时传旧 `--witness-public-key` 与新 `--witness-signing-key`（历史链封存段与活动段逐条按信任公钥验签）。

v0.5.35：采集器在启用 `--witness-signer-audit-log` 时，把审计日志前缀（版本、条数、链头哈希）写入 `witness.json`（describe 完成后、witness 签名前）和外部锚点（witness/manifest 签名完成后、锚点签名前），随签名与历史链保护；`witness` 摘要与 `verify-only` 报告新增对应字段。`scripts/verify_signer_audit_log.py` 新增 `--binding-file`、`--expect-prefix-records`/`--expect-prefix-head`，检查日志在绑定条数处的前缀链头，检出整份日志被替换为另一条自洽链或截断；旧版无绑定记录兼容，服务端接口与规则行为不变。

v0.5.37：离线脚本 `scripts/verify_signer_audit_log.py` 新增联合验证清单（verification manifest）。`--binding-file witness.json [--anchor-binding-file anchor.json] --write-manifest manifest.json` 在 witness/锚点前缀绑定与最终日志条数/链头全部通过后写出带 `manifest_sha256` 的版本化 JSON 清单（包含 `bindings[]` 来源、绑定路径、条数与链头；失败返回 1 且不写出）。`--audit-log ... --manifest-file manifest.json` 单命令同时校验清单摘要、整条哈希链、最终 `records`/`chain_head_hash` 与全部绑定前缀，检出尾部截断或整链替换；清单非法返回 2 且与绑定/期望参数互斥。报告新增 `verification_manifest_*` 字段；既有行为、服务端接口与规则行为不变。

v0.5.43：透明日志监控证明 Ed25519 签名、失败告警 JSONL、顺序调度器与联合验证绑定。`scripts/transparency_log_monitor.py` 新增 `--attestation-key` 与 `--attestation-out`（必须成对提供）：每次监控运行（无论成功或失败）生成 `attestation_version=1`、`attestation_type="frame_pilot_transparency_monitor_attestation"` 的 Ed25519 监控证明；证明绑定规范化监控报告摘要 `report_sha256`（canonical JSON JSON 的 SHA-256）及 `report_valid`、`mirror_count`、`all_mirrors_consistent`、`observed_tree_lag`/`max_tree_lag`/`tree_lag_ok`、`state_used`/`state_checked`/`state_consistent`/`state_updated`/`state_observation_count`、`highest_tree_size`/`highest_root_hash`、`error_count` 等声明，签名者 `attestation_key_id` 为 `ed25519:<sha256(raw_pub)[:16]>`；有效报告必须 `all_mirrors_consistent=true`、`error_count=0` 且最高树非空，失败报告 `report_valid=false` 且最高树/根为 null；`validate_monitor_attestation`/`verify_monitor_attestation` 严格校验字段、版本、时间、布尔、树大小/根哈希与签名，并可选核对 `expected_log_id`、`expected_checkpoint_key_id` 与原始报告摘要。新增 `--alert-file`：配置、状态、锁、运行或写入失败时通过状态文件跨进程锁原子追加 JSONL 告警（`alert_version=1`、`alert_type="frame_pilot_transparency_monitor_alert"`、`severity`、`exit_code`、`log_id`、`report_valid`、`report_sha256`、`report_file`、`error_count`、`errors` 前 20 条、`state_updated`）；成功运行不追加告警，告警写入失败返回退出码 2。新增 `scripts/transparency_log_monitor_scheduler.py` 顺序调度器：按 `monitor_%06d.json` 与 `monitor_%06d.attestation.json` 续跑不覆盖，维护 `scheduler_state.json`，支持 `--interval`、`--max-runs`、`--stop-on-failure`、`--max-consecutive-failures`、`--monitor-timeout`、`--monitor-script`、`--scheduler-state-file` 与 `--summary-out`，禁止透传 `--out`/`--attestation-out`，SIGINT/SIGTERM 优雅退出；退出码 0 本次无失败、1 有监控失败、2 配置错误。新增 `scripts/verify_monitor_attestation.py` 支持离线独立校验监控证明并可绑定原始报告摘要、`log_id`、日志 `key_id`、最高树大小与根哈希（退出码 0/1/2）。`scripts/verify_signer_audit_log.py` 联合验证新增 `--monitor-attestation`、`--monitor-public-key`、`--monitor-report` 与 `--monitor-expect-log-id`（必须搭配 `--manifest-file`，attestation 必须搭配公钥，其余参数必须搭配 attestation）：校验结构/签名/`key_id`/报告摘要/声明；若同时提供外部锚定回执，强制要求监控证明 `log_id`、`checkpoint_key_id`、`highest_tree_size`、`highest_root_hash` 与回执完全一致；结构非法返回 2，验签/摘要/声明/绑定不一致返回 1 且错误加 `monitor attestation: ` 前缀，验证报告新增 `monitor_attestation_*` 字段；未传监控参数时报告字段保持兼容。新增 `deploy/framepilot-transparency-monitor.service` 与 `deploy/framepilot-transparency-monitor.env.example` systemd 常驻部署模板。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.44 2026-12-25：透明日志监控证明序列链与防重放绑定。监控证明升级 `attestation_version=2`（校验兼容 v1）：新增 `attestation_sequence` 单调正整数序号与 `previous_attestation_sha256`（上一份完整证明含签名的规范 JSON SHA-256，sequence=1 必须为 null，sequence>1 必须为 64 位小写 hex）；`validate_monitor_attestation` 严格校验链字段与版本，`monitor_attestation_sha256` 计算整份证明摘要，`verify_monitor_attestation` 新增 `expected_sequence`/`previous_attestation_doc` 并返回 `previous_attestation_sha_matches`/`previous_sequence_ok`/`previous_signature_valid`/`chain_valid`，上一份证明签名无效、摘要不符、序号不连续、log_id/checkpoint_key_id/签名者不一致均失败关闭。`scripts/transparency_log_monitor.py` 新增 `--attestation-sequence`（默认 1）与 `--previous-attestation`：seq>1 必须提供上一份证明，seq=1 不得提供；签发前校验上一份证明的结构、序号、log_id、checkpoint_key_id、签名者与签名。`scripts/verify_monitor_attestation.py` 新增 `--expect-sequence`、`--previous-attestation` 并输出链字段。`scripts/transparency_log_monitor_scheduler.py` 在检测到 `--attestation-key` 时自动为每轮注入序号（seq>1 自动引用 `monitor_{seq-1:06d}.attestation.json`），启动时逐份校验已有证明链文件齐全、序号与运行编号一致、签名有效、`previous_attestation_sha256` 与上一份证明摘要一致，并核对调度状态中的证明文件摘要与链摘要；调度状态新增 `last_attestation_sequence` 与 `last_attestation_chain_sha256`，预检不一致返回 2。`scripts/verify_signer_audit_log.py` 联合验证新增 `--monitor-expect-sequence` 与 `--monitor-previous-attestation`，报告新增 `monitor_attestation_sequence`、`monitor_attestation_previous_sha256`、`monitor_attestation_previous_sha_matches`、`monitor_attestation_previous_signature_valid`、`monitor_attestation_chain_valid` 等字段；结构非法返回 2，链或绑定失败返回 1。新增 `scripts/verify_monitor_attestation_chain.py` 目录级整链校验 CLI，扫描 `monitor_*.attestation.json` 与同名报告，逐份校验签名、key_id、报告摘要、声明与配套报告有效性、序号连续、文件名编号与证明序号一致、链摘要与上一份签名，输出链校验报告与最后一份证明摘要，退出码 0 整链有效 / 1 链断裂或校验失败 / 2 输入非法。新增 `tests/test_monitor_attestation_chain.py`（3 项测试）覆盖 v2 链式签发与防重放、调度器自动串联与启动预检失败关闭、独立/联合验证链绑定及目录级链校验。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.6.0 2026-12-29：生产运行层硬化。新增 `app/runtime.py`（请求 ID 与响应头、默认 1MiB 可配置请求体上限 413/1007、安全响应头、API `Cache-Control: no-store`、结构化 JSON 访问日志、in-flight 与延迟直方图）；新增 `/readyz` 就绪探针；`APP_ENV=production` 启动期强校验生产配置；MCP `/mcp` HTTP 传输层统一校验 `X-API-Key`；生产 compose 默认开启失败关闭、审计轮转、MCP 鉴权与限流；新增 `scripts/load_test.py` 与 `scripts/prod_smoke.py`。检测规则与业务字段不变。

v0.7.0 2026-12-29：生产观测与入口加固。MCP HTTP 传输新增无鉴权 `/healthz`、`/readyz` 探针（规则/审计失败时 `degraded`/503），MCP 容器 `HEALTHCHECK` 由 TCP 探活改为 `/readyz`；`/metrics` 新增 `ecommerce_compliance_http_responses_total{status}` 按状态码响应计数；API Uvicorn 关闭默认 `Server` 头与重复访问日志（保留结构化 JSON 访问日志），API/MCP 限制并发 200、keep-alive 5s、优雅关闭 30s（MCP 可用 `SERVER_LIMIT_CONCURRENCY`、`SERVER_KEEPALIVE_TIMEOUT`、`SERVER_GRACEFUL_SHUTDOWN_TIMEOUT` 覆盖）；Caddy 入口增加 2MB 请求体上限、读头 10s / 空闲 2m 与后端连接超时；新增 GitHub Actions CI（测试、规则评测一致性、Docker 冒烟）。

v0.11.0 2026-12-29：启动期审计链完整性预检。新增 `AUDIT_VERIFY_ON_START`（默认 `1`，生产必须为 `1`），API/MCP 启动前全量校验全部归档段与当前文件哈希链、锚点与锚点历史，失败抛 `AuditStartupVerificationError` 拒绝启动；`/api/v1/audit/status` 新增 `startup_verify_*` 快照字段，`/metrics` 新增 `ecommerce_compliance_audit_startup_verify_enabled` 与 `ecommerce_compliance_audit_startup_verify_valid`；开发排障可设 `0`，生产配置校验拒绝关闭。检测规则、REST/MCP 业务字段与审计链格式保持不变。
v0.10.0 2026-12-29：同租户多密钥重叠轮换与密钥过期。`API_KEYS` / `API_KEYS_FILE` 允许同一 `tenant` 配置多条 key（`role` 与 `rate_limit` 必须一致，共享租户限流桶，审计按 `key_id` 区分），可选 `expires_at`（严格 UTC ISO-8601）到期后该 key 自动返回 401 / code `1004`，无需再次改写文件；`/healthz` 与 MCP `/healthz` 的 `auth` 概要新增 `active`/`expired` 计数（`keys` 为加载总数），全部 key 过期时 `auth.healthy=false`、API/MCP `/readyz` 返回 503；`/metrics` 新增 `ecommerce_compliance_auth_active_keys` 与 `ecommerce_compliance_auth_expired_keys`；生产启动校验拒绝没有未过期 key 的配置。检测规则、REST/MCP 业务字段与审计链格式保持不变。
v0.9.0 2026-12-29：API Key 文件热重载与零停机轮换。新增 `API_KEYS_FILE`（非空 JSON 数组，完全替代 `API_KEY`/`API_KEYS`），`docker-compose.yml` 与 `docker-compose.prod.yml` 的 api/mcp 透传该变量（生产 compose 的 `API_KEY` 因此改为可选，由应用启动校验兜底）；文件按 stat 指纹检测原子替换并热加载，无需重启即可轮换/撤销密钥；文件缺失、不可读、非法 JSON、校验失败或空数组时认证失败关闭（REST 503 / code 1009，MCP HTTP 503 / JSON-RPC `-32010`，MCP 工具层 `auth store unavailable` 并审计 `code=1009`）；API/MCP `/healthz` 增加 `auth` 概要，`/readyz` 的 `checks` 增加 `auth`，`/metrics` 新增 `ecommerce_compliance_auth_*` 指标，生产启动校验拒绝不健康 API Key 存储。检测规则、REST/MCP 业务字段与审计链格式保持不变。

v0.8.0 2026-12-29：共享持久限流与限流可观测性。限流新增可选 SQLite 滑动窗口后端（`RATE_LIMIT_BACKEND=sqlite`、`RATE_LIMIT_DB_PATH`、`RATE_LIMIT_BUSY_TIMEOUT_MS`），同一数据库可被 API 与 MCP 多进程共享，重启后窗口计数保留；`docker-compose.prod.yml` 默认启用 SQLite 后端并把数据库放在 `/data` 共享卷（`/data/rate-limit.sqlite3`），开发 compose 默认 `memory`。SQLite 存储异常时失败关闭（HTTP 503 / code 1008）并计入 `ecommerce_compliance_rate_limit_store_errors_total`；API/MCP `/healthz`、`/readyz` 增加限流后端健康检查（不健康返回 degraded/503），生产启动配置校验拒绝不健康限流存储；`/metrics` 新增 `ecommerce_compliance_rate_limit_backend_info{backend=...}`、`ecommerce_compliance_rate_limit_healthy`、`ecommerce_compliance_rate_limit_rejections_total` 与 `ecommerce_compliance_rate_limit_store_errors_total`。检测规则、REST/MCP 业务字段与审计链格式保持不变。

v0.5.62 2026-12-28：锚钉扎策略状态外部签名锚序列链与持久化锚防回滚状态。策略状态外部锚新增可选成对字段 `anchor_sequence`（正整数）与 `previous_anchor_sha256`（序列 1 必须为 null，序列 >1 必须为前序锚 64 位十六进制摘要），未带链字段的 v0.5.61 状态锚保持兼容但不能搭配持久化锚状态。新增策略状态锚持久化状态文档（`state_version=1`、`state_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state"`、`anchor_sequence`、`min_pin_policy_sequence`、`pin_policy_sha256`、`anchor_sha256`、`updated_at` 与自哈希 `state_sha256`），跨进程锁与原子写入，拒绝把状态锚整体回放到旧合法锚。状态锚转换拒绝低序号回滚、同序号分叉、跳号、前序摘要失配、`min_pin_policy_sequence`/`pin_policy_sha256` 地板回退与未链接锚；接收端配置锚状态文件时缺失状态文件失败关闭，预检通过后按 initial/advance/idempotent 推进。状态锚签发 CLI 新增 `--anchor-sequence`、`--previous-anchor` 与 `--anchor-state-out`，校验前序锚序号与地板单调后签发链式状态锚并输出对应初始状态。接收端新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state <json>`；`/healthz` 暴露状态锚链字段（chained/sequence/previous_sha256）及锚状态配置、序号、最小策略序号、摘要、更新标记与转换结果。离线核验新增 `--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state` 与对应报告字段；状态锚回滚/分叉/跳号/前序失配/地板回退/结构非法判定 `valid=false` 并退出码 1，参数缺失或冲突退出码 2。无新参数时保持 v0.5.61 兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.61 2026-12-28：锚钉扎策略状态外部签名锚。为锚钉扎策略的持久化状态增加由根钥签名的外部锚，锚文档固化最低策略序号 `min_pin_policy_sequence` 与策略摘要 `pin_policy_sha256` 地板，防止攻击者把策略与策略状态一起回滚到旧的合法策略。新增签发 CLI `scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor.py`，生成带自哈希的锚文档与根钥 Ed25519 离线签名；策略 `require_active_root=true` 时签发根钥必须为 active。接收端新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor` 与 `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature` 两个参数：状态锚签名由根公钥策略配置验签，配置状态锚后必须提供策略状态；持久化策略状态序号低于锚地板、策略序号低于锚地板、或策略序号等于地板但策略摘要不同（地板分叉）均在写状态前失败关闭，策略序号高于地板允许推进。离线核验新增 `--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor` 与 `--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature` 及对应报告字段，回滚或分叉使 `valid=false` 退出码 1，参数依赖缺失或冲突退出码 2。未提供新参数时保持 v0.5.57/v0.5.58/v0.5.59/v0.5.60 兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.60 2026-12-28：部署级锚钉扎策略离线签名与持久化防回滚状态。新增签发 CLI `scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy.py`，生成带序列链（`pin_policy_sequence`、`previous_pin_policy_sha256`）、`require_active_root`、`anchor_min_sequence`、`anchor_expect_sha256` 的策略文档、根钥 Ed25519 签名与初始状态文件。接收端新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy` 及其 `-signature`、`-state` 三个参数：策略签名由根策略配置验签；策略中的 `require_active_root=true` 与全局严格开关做逻辑或，覆盖信任根配置签名、外部锚签名与策略签名三处；策略的锚序号/摘要钉扎取代同名原始参数，若同时显式传入原始钉扎参数则必须与策略完全一致，否则启动失败关闭；持久化状态拒绝低序号回滚、同序号分叉、跳号与前序策略摘要失配，跨进程锁 + 原子写入，状态转换成功后推进。离线核验新增 `--policy-trust-bundle-trust-root-state-anchor-pin-policy` 及其 `-signature`、`-state` 参数与对应报告字段，策略签名、状态转换或钉扎失败使 `valid=false` 退出码 1；参数冲突或依赖缺失退出码 2。无策略参数时保持 v0.5.57/v0.5.58/v0.5.59 兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.59 2026-12-27：外部锚严格 active 根钥校验与部署级锚钉扎。接收端 `--require-active-witness-set-policy-trust-bundle-trust-root` 与离线核验 `--require-active-policy-trust-bundle-trust-root` 现在同时作用于外部锚离线签名：由 `previous_public_only` 或 `revoked` 根钥签发的锚在严格模式下被拒绝并报告 `signer root key is not active`；签发 CLI 新增可选 `--require-active-root`。接收端新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence <N>`（要求已配置链式锚且 `anchor_sequence >= N`）与 `--witness-set-policy-trust-bundle-trust-root-state-anchor-expect-sha256 <64hex>`（要求 `anchor_sha256` 精确匹配），不满足时启动失败关闭且不写入根状态、锚状态、策略状态或钉扎清单状态；`/healthz` 与 listening JSON 新增钉扎配置/结果字段。离线核验新增 `--policy-trust-bundle-trust-root-state-anchor-min-sequence` 与 `--policy-trust-bundle-trust-root-state-anchor-expect-sha256`，钉扎失败 `valid=false` 退出码 1，参数非法或依赖缺失退出码 2。无新参数时保持 v0.5.57/v0.5.58 兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.58 2026-12-27：信任根公钥策略配置防回滚状态外部签名锚序列链与持久化锚防回滚状态。外部锚新增可选成对字段 `anchor_sequence`（正整数）与 `previous_anchor_sha256`（序列 1 必须为 null，序列 >1 必须为前序锚 64 位十六进制摘要），未带链字段的 v0.5.57 锚保持兼容但不能搭配锚状态。新增持久化锚状态文档（`state_version=1`、`state_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state"`、`anchor_sequence`、`min_root_config_sequence`、`anchor_sha256`、`root_config_sha256`、`active_key_id`、`updated_at` 与自哈希 `state_sha256`），使用跨进程锁与原子写入。锚状态转换拒绝低序号回滚、同序号分叉、跳号、前序摘要失配、`min_root_config_sequence` 地板回退与未链接锚；接收端配置锚状态时缺失状态文件失败关闭，启动预检通过后按 initial/advance/idempotent 推进。离线签发 CLI 新增 `--anchor-sequence`、`--previous-anchor` 与 `--anchor-state-out`，校验前序锚序号与地板单调后签发锚并输出对应锚状态。接收端新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor-state <json>`，必须与锚、锚离线签名、根状态与根配置同时提供；`/healthz` 与 listening JSON 暴露锚链字段（chained/sequence/previous_sha256）及锚状态配置、序号、最小序列、摘要、更新标记与转换结果。离线核验新增 `--policy-trust-bundle-trust-root-state-anchor-state` 与对应报告字段；锚回滚/分叉/跳号/前序失配/地板回退/结构非法判定 `valid=false` 并退出码 1，参数缺失或冲突退出码 2。无新参数时保持 v0.5.57 兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.57 2026-12-27：信任根公钥策略配置防回滚状态外部最低序号锚与离线根钥签名。新增外部锚文档（固定字段 `anchor_version=1`、`anchor_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor"`、`min_root_config_sequence`、`root_config_sha256`、`active_key_id`、`updated_at` 与自哈希 `anchor_sha256`）及离线签名文档（`signature_version=1`、`signature_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature"`、绑定 `anchor_sha256`、`signer_key_id`、`signature_algorithm="ed25519"`、64 字节 base64 签名）；签名按根配置 active/previous_public_only/revoked 状态验签，拒绝未知与已吊销根钥，允许历史 previous 根钥继续验证旧锚。新增离线签发 CLI `scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_root_config_state_anchor.py`。接收端新增 `--witness-set-policy-trust-bundle-trust-root-state-anchor <json>` 与 `--witness-set-policy-trust-bundle-trust-root-state-anchor-signature <json>`，要求本地状态文件与根链配置同时存在，配置外部锚但本地状态缺失时失败关闭，防止删除本地状态从 seq1 重置；持久化状态序号与根配置序号不得低于锚地板 `min_root_config_sequence`，锚地板同序号配置必须匹配锚的 `root_config_sha256` 与 `active_key_id`，锚地板处回滚或分叉失败关闭；`/healthz` 与 listening JSON 暴露锚配置、最小序号、根配置摘要/active key、锚摘要、签名者及状态、签名有效性与锚有效性字段。离线核验新增 `--policy-trust-bundle-trust-root-state-anchor` 与 `--policy-trust-bundle-trust-root-state-anchor-signature` 及对应报告字段；锚地板回滚/分叉/签名无效判定 `valid=false` 并退出码 1，参数缺失/冲突或锚文件结构非法退出码 2。无外部锚时保持 v0.5.56 兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.56 2026-12-27：信任根公钥策略配置序列链与持久化防回滚状态。根公钥策略配置新增可选成对字段 `root_config_sequence`（正整数）与 `previous_root_config_sha256`（序列 1 必须为 null，序列 >1 必须为 64 位十六进制前序配置摘要）；无链字段的旧配置保持兼容但 `chained=false`、不可搭配防回滚状态。新增持久化状态文件（固定字段 `state_version=1`、`state_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config_signature_root_config_state"`、`root_config_sequence`、`root_config_sha256`、`active_key_id`、`updated_at`、自哈希 `state_sha256`），使用跨进程锁与原子写入，启动校验初始/前进/幂等状态并拒绝回滚、同序列分叉、跳号与前序摘要失配，失败时保持状态文件不变。接收端新增 `--witness-set-policy-trust-bundle-trust-root-state <json>`（要求根配置、信任集与信任集签名/根校验链），`/healthz` 与 listening JSON 暴露根配置链字段、状态序列/摘要/更新时间与 transition 结果；离线核验新增 `--policy-trust-bundle-trust-root-state` 与对应报告字段，回滚/分叉/跳号/前序失配判定 `valid=false` 并退出码 1，参数缺失或状态结构非法退出码 2；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.55 2026-12-27：信任根签名根公钥钉扎策略配置（轮换/吊销/严格 active）。新增信任根签名根公钥策略配置 JSON（固定字段 `root_config_version=1`、`root_config_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config_signature_root_config"`、`active_key_id`、`keys`），每个根公钥条目含 `key_id`、`public_key_file` 与 `status`（`active` 仅允许一个且必须与 `active_key_id` 一致；`previous_public_only` 默认兼容验签但严格模式拒绝；`revoked` 必须带 ISO UTC `revoked_at` 与可选 `revocation_reason` 且始终失败关闭），配置加载时解析相对公钥路径、校验公钥实际 ID 与 `key_id` 一致，并输出 `config_sha256` 摘要绑定与 active/previous/revoked 计数；接收端新增 `--witness-set-policy-trust-bundle-trust-root-config <json>`（与 `--witness-set-policy-trust-bundle-trust-root-public-key` 互斥、要求信任根签名）与 `--require-active-witness-set-policy-trust-bundle-trust-root` 严格模式，`/healthz` 暴露根配置摘要、active 根钥 ID、签名者根钥状态、是否 active、是否要求 active 与三类根钥计数；离线核验新增 `--policy-trust-bundle-trust-root-config`、`--require-active-policy-trust-bundle-trust-root` 与对应报告字段；保留旧式根公钥路径列表兼容模式（全部视为 active）。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.54 2026-12-27：透明日志监控接收信任集信封签名密钥信任根 Ed25519 离线签名与钉扎根公钥。新增信任根离线签名 JSON（固定字段 `signature_version=1`、`signature_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config_signature"`、`trust_config_sha256`、`signer_key_id`、`signature_algorithm="ed25519"`、`signature`），由与信任根文件内密钥相互独立的钉扎根私钥签发，签名覆盖除 `signature` 外的规范 JSON 载荷并绑定信任根 `config_sha256`；新增 `scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config.py` 离线签名 CLI；接收端新增 `--witness-set-policy-trust-bundle-trust-config-signature`、可重复的 `--witness-set-policy-trust-bundle-trust-root-public-key`（支持多根公钥轮换）与 `--require-signed-witness-set-policy-trust-bundle-trust-config`，启动时校验签名、摘要绑定与根公钥信任，未知根密钥/摘要不符/签名篡改/缺失必需签名均失败关闭且不污染嵌套状态，`/healthz` 暴露信任根是否已签名、签名者根密钥 ID、签名文档摘要、钉扎根公钥数量与 ID 列表；离线核验新增 `--policy-trust-bundle-trust-config-signature`、可重复的 `--policy-trust-bundle-trust-root-public-key` 与 `--require-signed-policy-trust-bundle-trust-config`，报告输出 `policy_trust_bundle_trust_config_signature_configured/required/valid/trusted/signer_key_id/sha256/trust_config_sha256_matches/trust_root_key_count/trust_root_key_ids` 等字段；保留未签名信任根兼容模式（仅当未启用 require 且未提供签名材料时）。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.53 2026-12-27：透明日志监控接收多见证策略签名密钥信任集离线签名信封的签名密钥多公钥信任根（轮换/吊销/摘要绑定）。新增信任根 JSON，固定字段 `trust_config_version=1`、`trust_config_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config"`、`active_key_id` 与 `keys`（每项 `key_id`、`public_key_file`、`status` ∈ active/previous_public_only/revoked，吊销项必填 `revoked_at`、可选 `revocation_reason`），严格要求恰好一个 active 且与 `active_key_id` 一致、`key_id` 不重复且与公钥文件实际 ID 一致，记录信任根摘要 `config_sha256` 与 trusted/active/previous/revoked 计数；接收端新增 `--witness-set-policy-trust-bundle-trust-config`（与 `--witness-set-policy-trust-bundle-public-key` 互斥），启动时按信任根验签信封：active 通过、previous_public_only 在接收端因要求 active 而失败关闭、revoked/untrusted/篡改失败关闭且不污染状态，并暴露是否带信封签名的信任根模式、签名者状态、活跃密钥 ID 与信任根摘要；离线核验新增 `--policy-trust-bundle-trust-config`、`--require-active-policy-trust-bundle-signer`，报告输出 `policy_trust_bundle_trust_configured/trust_mode/signer_status/signer_trusted/signer_active/signer_revoked/signer_trust_config_sha256/active_key_id` 等字段；保留单公钥钉扎与无信封信任集模式兼容。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.52 2026-12-27：透明日志监控接收多见证策略签名密钥信任集离线签名信封与序列防回滚。新增 `scripts/sign_monitor_alert_checkpoint_witness_set_policy_trust_bundle.py`，使用独立 Ed25519 密钥对策略签名密钥信任集签发离线签名信封（bundle），固定字段 `bundle_version=1`、`bundle_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle"`、`bundle_id`、`bundle_sequence`、`issued_at`、`trust_config_sha256`、`signer_key_id`、`signature_algorithm="ed25519"`、`signature`，签名覆盖除 `signature` 外的规范化 JSON，并严格校验字段集、正整数序列、UTC 时间、64 位十六进制摘要、密钥 ID 与 64 字节签名；接收端新增 `--witness-set-policy-trust-bundle`、`--witness-set-policy-trust-bundle-public-key` 与 `--witness-set-policy-trust-bundle-state`，启动时用钉扎的公钥验签信封，强制 `trust_config_sha256` 与已加载信任集一致，持久化 `bundle_sequence` 与 `bundle_sha256` 状态：更低序列判定回滚失败、同序列不同信封判定分叉失败、同序列同信封幂等，失败关闭且不污染状态，并在 `/healthz` 暴露信封配置/有效状态、`bundle_id`、`bundle_sequence`、`bundle_sha256`、签名者密钥 ID、信任集摘要及状态文件与序列；离线核验新增 `--policy-trust-bundle`、`--policy-trust-bundle-public-key`、`--expect-policy-trust-bundle-id` 与 `--expect-policy-trust-bundle-sequence`，报告输出信封验签、摘要/ID/序列匹配及签名者密钥 ID 等字段；保留 v0.5.51 无信封的信任集模式兼容。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.51 2026-12-27：透明日志监控告警接收多见证策略签名密钥轮换与吊销（多公钥信任集）。`scripts/monitor_alert_receiver.py` 与 `scripts/verify_monitor_alert_checkpoint_witness_set.py` 新增策略签名密钥信任集 JSON（`trust_config_version=1`、`trust_config_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_config"`、`active_key_id`、`keys`），每个密钥条目固定 `key_id`、`public_key_file` 与 `status`（`active` / `previous_public_only` / `revoked`），`revoked` 必须带 `revoked_at` 与可选 `revocation_reason`；严格校验字段集、密钥数量（1–64）、`key_id` 唯一性、必须有且仅有一个 `active` 且与 `active_key_id` 一致、公钥推导 `key_id` 必须与条目一致，并计算信任集规范摘要 `trust_config_sha256`；接收端新增 `--witness-set-policy-trust-config`（与 `--witness-set-policy-public-key` 互斥，且需配合 `--witness-set-policy` 与 `--witness-set-config`），启动时只接受当前 `active` 密钥签名的策略，`previous_public_only`、`revoked` 与未知密钥均以退出码 2 失败关闭，并在 `/healthz` 与启动日志暴露 `witness_set_policy_trust_mode`、`witness_set_policy_active_key_id`、`witness_set_policy_trust_config_sha256`、`witness_set_policy_signer_status` 及 `witness_set_policy` 摘要中的 `trust_mode`、`active_key_id`、`trust_config_sha256`、密钥状态计数与 `signer_status`；离线核验新增 `--policy-trust-config` 与 `--require-active-policy-signer`：默认接受 `active` 或 `previous_public_only` 以支持历史策略离线核验，`revoked`/未知密钥失败，指定 `--require-active-policy-signer` 后仅 `active` 可通过，并在报告中输出 `policy_trust_configured`、`policy_trust_config_sha256`、`policy_signer_status`、`policy_signer_trusted`、`policy_signer_active`、`policy_signer_revoked`、`require_active_policy_signer`、`policy_trust_config_file`；保留 v0.5.50 单公钥模式兼容；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.50 2026-12-27：透明日志监控告警接收多见证集合策略签名、序列防降级与离线策略核验。新增 `scripts/sign_monitor_alert_checkpoint_witness_set.py`，为通过严格校验的多见证集合配置签发 Ed25519 策略信封：信封字段固定为 `policy_version=1`、`policy_type="frame_pilot_monitor_alert_checkpoint_witness_set_policy"`、`policy_id`、`policy_sequence`、`issued_at`、`config_sha256`、`signer_key_id`、`signature_algorithm="ed25519"` 与 `signature`，其中 `config_sha256` 是配置文档规范 JSON 的 SHA-256；`scripts/monitor_alert_receiver.py` 新增 `--witness-set-policy`、`--witness-set-policy-public-key` 与 `--witness-set-policy-state`（需与 `--witness-set-config` 配合），启动时先验策略签名、`signer_key_id` 与配置摘要绑定，再按持久化策略状态强制执行单调序列：低序列回滚以 `witness set policy rollback detected` 失败关闭，同序列不同策略/策略 ID/配置摘要以 `witness set policy fork at persisted sequence` 失败关闭，高序列原子推进状态（临时文件 + fsync + `os.replace`，状态文件带 `state_sha256` 完整性校验，损坏即失败关闭）；未显式指定状态路径时默认使用 `<ledger>.witness-set-policy-state.json`；策略配置为可选项，保持 v0.5.49 多见证与 v0.5.48 单见证兼容；`GET /healthz` 与启动日志增加 `witness_set_policy_configured`、`witness_set_policy_valid`、`witness_set_policy_id`、`witness_set_policy_sequence`、`witness_set_policy_sha256`、`witness_set_policy_config_sha256`、`witness_set_policy_signer_key_id`、`witness_set_policy_state_file`、`witness_set_policy_state_sequence`、`witness_set_policy_state_updated` 及 `witness_set_policy` 摘要对象；`scripts/verify_monitor_alert_checkpoint_witness_set.py` 新增可选 `--policy`、`--policy-public-key`、`--expect-policy-id`、`--expect-policy-sequence`，在原有回执/法定人数/快照/检查点核验之外验证策略签名与配置摘要绑定并输出 `policy_configured`、`policy_valid`、`policy_id`、`policy_sequence`、`policy_sha256`、`policy_signature_valid`、`policy_signer_key_id_matches`、`policy_config_sha256_matches` 等字段；新增 `tests/test_monitor_alert_checkpoint_witness_set_policy.py` 覆盖策略签发与 CLI、接收端启动验签与失败关闭、状态损坏检测、序列回滚与同序列分叉失败关闭、离线核验 0/1/2 退出码；服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.49 2026-12-27：透明日志监控告警接收检查点多见证严格多数法定人数与见证集离线核验。`scripts/monitor_alert_receiver.py` 在保留 v0.5.48 单见证参数兼容的基础上，新增 `--witness-set-config <json>` 与 `--witness-receipt-dir <dir>`：见证集配置为 `witness_set_version=1`、`witness_set_type="frame_pilot_monitor_alert_checkpoint_witness_set"`、`quorum` 与 `witnesses`，要求至少 2 个独立见证、`quorum * 2 > 见证总数`（严格多数）、`witness_id`/见证公钥 key_id/规范化 URL 各自唯一、拒绝额外字段、`public_key_file` 相对配置目录解析、`token_env` 从环境变量取 Bearer token；启动、健康检查与每次落账对全部见证逐一验签核对；任一见证报告接收账本回滚（本地记录数小于锚点）或分叉（同记录数但计数/链头不一致）立即以 `witness set consistency failure` 失败关闭，即使其余见证数量达到法定人数也不放行；允许配额内见证不可达（失败/无锚点计入 `witness_errors`），但精确同步的见证数不足 `quorum` 时以 `checkpoint witness quorum not met` 失败关闭；本地严格领先见证锚点时在恢复/写后路径前向补锚；`--witness-receipt-dir` 将本轮已同步见证的最新签名回执按 `witness-receipt-<序号>-<witness_id>.json` 原子缓存（临时文件 + fsync + `os.replace`），并清理本轮未同步见证的陈旧回执。`GET /healthz` 增加 `witness_mode`（`quorum`/`single`/`disabled`）、`witness_quorum`、`witness_total`、`witness_synced`、`witness_receipts`、`witness_errors`，`POST /v1/alert` 响应同步暴露 `witness_mode`、`witness_quorum`、`witness_total`、`witness_synced`、`witness_receipts`。新增 `scripts/verify_monitor_alert_checkpoint_witness_set.py` 离线核验 CLI：读取配置与回执目录，逐份校验结构、签名、摘要、witness_id/key_id 与接收方 key_id，要求达到严格多数法定人数且所有有效回执绑定完全一致的检查点快照，可选 `--receiver-public-key` 与 `--checkpoint` 验证接收方检查点签名及其与有效回执完全一致；退出码 0 全部通过、1 签名/绑定/快照一致性/不足法定人数/检查点不一致、2 配置/回执/公钥/检查点结构非法。新增 `tests/test_monitor_alert_checkpoint_witness_set.py` 覆盖配置非法与参数互斥、3 见证 2-of-3 全生命周期、单见证不可达仍健康、不足法定人数失败关闭、落后见证前向补锚与缓存陈旧清理、任一见证回滚/分叉一票否决、离线 CLI 各类 0/1/2 退出码。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.48 2026-12-27：透明日志监控告警接收检查点独立见证服务与成对回滚/分叉失败关闭。新增 `scripts/monitor_alert_checkpoint_witness.py` 独立见证服务：持有独立 Ed25519 见证密钥与单调递增的持久化锚点状态，`POST /v1/anchor` 使用钉扎的接收方公钥验证接收检查点，只接受记录数严格领先或同记录数同快照（重签）的检查点，拒绝回滚与同高度分叉（HTTP 409）；每次接受后签发 `receipt_type="frame_pilot_monitor_alert_checkpoint_witness_receipt"`、`receipt_version=1` 的 Ed25519 见证回执，绑定 `witness_id`、`witness_key_id`、`witness_seq`、`witnessed_at`、`receiver_key_id`、`checkpoint_sha256`、`checkpoint_records`、`checkpoint_last_seq`、`checkpoint_accepted`、`checkpoint_duplicates`、`checkpoint_head_hash`、`checkpoint_updated_at`、`receipt_sha256` 与 `signature`，以临时文件 + fsync + `os.replace` 原子写状态，状态损坏/身份不符/回执验签失败启动即退出码 2；提供 `GET /v1/anchor` 与 `GET /healthz`。`scripts/monitor_alert_receiver.py` 新增可选 `--witness-url`、`--witness-public-key`、`--witness-id`、`--witness-token`、`--witness-timeout`、`--witness-bootstrap`：启用后启动、健康检查与每次请求均在本地账本/检查点校验后核对见证锚点，空账本启动自动登记 0 记录检查点，落账写检查点后前向补锚；本地记录数少于见证锚点（成对回滚）、同记录数链头/计数不一致（分叉）、见证回执签名/身份/摘要非法、见证服务不可达或非空旧账本无锚点且未显式 `--witness-bootstrap` 时一律失败关闭（启动退出码 2，运行期/健康检查 500）；`GET /healthz` 增加 `witness_configured`、`witness_valid`、`witness_id`、`witness_key_id`、`witness_seq`、`witness_checkpoint_records`、`witness_checkpoint_head_hash`、`witness_checkpoint_sha256`、`witness_receipt_sha256` 等字段，`POST /v1/alert` 响应增加见证状态与回执摘要。新增 `scripts/verify_monitor_alert_checkpoint_witness.py` 离线验签：校验见证回执摘要/签名/key_id/witness_id，可用 `--receiver-public-key` 与 `--checkpoint` 核对接收方检查点与见证锚点完全一致；退出码 0 有效、1 校验失败、2 结构或公钥非法。新增 `tests/test_monitor_alert_checkpoint_witness.py` 覆盖见证回执协议与 CLI、见证服务单调锚点/回滚/分叉/持久化/状态损坏、接收服务见证绑定/成对回滚/分叉/前向补锚/显式引导/不可达/伪造见证失败关闭。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.47 2026-12-26：透明日志监控告警接收账本 Ed25519 签名检查点与防截断/替换校验。`scripts/monitor_alert_receiver.py` 每次落账后由接收方 Ed25519 私钥（`--receipt-key`）签发账本检查点，默认路径 `<ledger>.checkpoint.json`，可用 `--checkpoint` 覆盖；检查点固定为 `checkpoint_version=1`、`checkpoint_type="frame_pilot_monitor_alert_receiver_checkpoint"`，绑定 `records`、`last_seq`、`accepted`、`duplicates`、`head_hash`、`updated_at`、`receiver_key_id`、`checkpoint_sha256` 与 `signature`（`checkpoint_sha256` 为除自身与 `signature` 外规范 JSON 的 SHA-256，签名覆盖除 `signature` 外全部字段）。空账本启动时自动创建 0 记录签名检查点；非空账本缺检查点、账本记录数少于检查点（截断/删除）、记录数相同但计数或链头不一致、检查点为合法前缀后账本继续追加（崩溃窗口）时，启动自动重签当前账本头检查点恢复，请求期先校验并在落账后原子更新检查点；其他不一致、检查点结构/摘要/签名/key_id 非法一律失败关闭。`GET /healthz` 增加 `checkpoint_valid`、`checkpoint_records`、`checkpoint_last_seq`、`checkpoint_head_hash`、`checkpoint_sha256`、`checkpoint_file`；`POST /v1/alert` 响应增加 `checkpoint_head_hash` 与 `checkpoint_sha256`；`POST` 在账本追加后原子写入检查点，检查点写入失败返回 500。新增 `--init-checkpoint` 一次性为已有账本校验并补签检查点（此模式可省略 `--public-key`），拒绝为被截断或不一致的账本覆盖检查点。`scripts/verify_monitor_alert_receipt.py` 新增可选 `--checkpoint`：结构非法退出码 2，签名/摘要/key_id 失败退出码 1；与 `--ledger` 同用时要求检查点与账本完全一致，输出 `checkpoint_valid`、`checkpoint_signature_valid`、`checkpoint_key_id_matches`、`checkpoint_sha256_matches`、`checkpoint_ledger_matches`、`checkpoint_records`、`checkpoint_last_seq`、`checkpoint_head_hash` 等字段。`tests/test_monitor_alert_receiver.py` 新增检查点签名/离线验签、截断账本检出、缺检查点/篡改失败关闭、账本领先时前向恢复与 `--init-checkpoint` 测试。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.46 2026-12-25：透明日志监控告警幂等接收服务与签名回执。新增 `scripts/monitor_alert_receiver.py`（HTTP `POST /v1/alert`、`GET /healthz`）：使用钉扎的告警签名公钥校验 Ed25519 告警信封、`X-FramePilot-Alert-Key-Id`/`X-FramePilot-Alert-SHA256` 头绑定、可选 Bearer token（`--bearer-token` 或 `FRAMEPILOT_ALERT_RECEIVER_TOKEN`）、`application/json` 与请求体上限；按 `alert_sha256` 幂等去重，首次接收返回 201 并签发接收回执，重复投递返回 200 且记为 duplicate；回执为 `receipt_version=1`、`receipt_type="frame_pilot_monitor_alert_receipt"`，绑定处置结果、`alert_sha256`、`envelope_sha256`、发送方与告警元数据及接收方 `receiver_key_id`，由独立接收方 Ed25519 私钥签名；每次请求追加到带 `ledger_seq`/`prev_hash`/`record_hash` 哈希链的只追加 JSONL 账本，启动与每请求校验链完整性及 accepted/duplicate 幂等语义，坏账本失败关闭退出码 2；可选 `--receipt-dir` 以临时文件 + `os.replace` 原子保存每份回执。新增 `scripts/verify_monitor_alert_receipt.py`，参数 `--receipt`、`--public-key`、可选 `--envelope`、`--ledger`、`--expect-alert-sha256`、`--expect-disposition`、`--out`，退出码 0 有效/1 验签、信封绑定、期望值或账本校验失败/2 输入或公钥非法。新增 `tests/test_monitor_alert_receiver.py` 覆盖接收与重复去重、回执离线验签与信封绑定、拒绝矩阵、账本篡改启动失败关闭及 HTTP 往返。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.45 2026-12-25：透明日志监控签名告警信封与外部 Webhook 投递。`scripts/transparency_log_monitor.py` 新增 `--alert-webhook`、`--alert-signing-key`、`--alert-delivery-log`、`--alert-webhook-timeout`、`--alert-webhook-max-attempts`、`--alert-webhook-backoff` 与 `--alert-webhook-token`（默认读取 `TRANSPARENCY_LOG_ALERT_WEBHOOK_TOKEN`）：`--alert-webhook` 与 `--alert-signing-key` 必须成对提供且同时要求 `--alert-file`，URL 仅允许无内嵌凭据、无 fragment 的 HTTP(S) 地址；失败告警先以只追加 JSONL 本地落盘，再封装为 `envelope_version=1`、`envelope_type="frame_pilot_transparency_monitor_alert_envelope"` 的 Ed25519 签名信封（绑定 `alert_sha256`、`alert`、`sender_key_id`、`signature_algorithm="ed25519"` 与 `signature`），按规范 JSON POST 发送，携带 `X-FramePilot-Alert-Key-Id`、`X-FramePilot-Alert-SHA256` 与可选 `Authorization: Bearer`；2xx 视为送达，408/425/429/5xx 与网络错误按指数退避重试至最大尝试次数，4xx/3xx 不重试，禁止 HTTP 重定向；`--alert-delivery-log` 为每条告警记录投递结果与每次尝试明细（`delivered`、`attempt_count`、`http_status`、`error`、`attempts`、`envelope_sha256`、`target`）；本地告警写入失败、投递失败或投递日志写入失败均失败关闭并返回退出码 2（本地告警仍保留）。新增 `scripts/verify_monitor_alert.py` 离线验签 CLI（`--envelope`、`--public-key`、可选 `--expect-alert-sha256`、`--expect-log-id`、`--expect-exit-code`、`--out`），严格校验告警/信封结构与签名、`key_id`、摘要和期望值，输出 `valid`、`signature_valid`、`key_id_matches`、`alert_sha256_matches`、`computed_alert_sha256`、`exit_code`、`log_id` 等字段，退出码 0/1/2。调度器透传上述参数，告警投递失败时监控退出码 2 按失败处理。新增 `tests/test_monitor_alert_webhook.py`（4 项测试）覆盖信封签发/验签/篡改与 CLI、500 重试后成功与投递日志、4xx 不重试与 5xx 耗尽后的失败关闭、配置错误签名外送与调度器透传。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。

v0.5.42：新增透明日志一致性证明与多镜像检查点交叉监控。`scripts/external_anchor.py` 新增 RFC 6962 §2.1.2 一致性证明生成/校验 `consistency_proof`/`verify_consistency_proof`（支持 0 与相等树大小边界、篡改/错根/错大小拒绝）、严格一致性文档校验 `validate_consistency_document`/`verify_consistency_document` 与 `fetch_consistency_proof`（`GET /v1/consistency/<first>/<second>`）；`scripts/transparency_log_service.py` 新增 `TransparencyLogStore.consistency` 与一致性证明接口（要求 `0 <= first <= second <= 当前树大小`，顺序非法 400、超出当前树大小 404），返回 `consistency_version=1`、`consistency_type="frame_pilot_transparency_consistency_proof"`、`log_id`、`first_tree_size`、`second_tree_size`、`first_root_hash`、`second_root_hash`、`proof`。新增 `scripts/transparency_log_monitor.py`：同一 `--log-id` 与钉扎 `--log-public-key` 下可重复配置 `--mirror NAME=URL`，拉取并校验证书结构、Ed25519 签名、`key_id` 与 `log_id`；同树大小要求根一致否则判 split-view，不同树大小向较大树镜像取一致性证明确认较小树为前缀；`--state-file` 保存单调监控状态（`state_version=1`、`state_type="frame_pilot_transparency_monitor_state"`、`log_id`、`key_id`、`mirrors`、`highest_tree_size`、`highest_root_hash`、`observation_count`、`last_checked_at`），逐镜像拒绝树回滚与同树不同根，树增长必须附历史到当前的一致性证明；状态文件旁 `.lock` 跨进程锁防止并发覆盖；仅全部通过才原子推进状态；`--out` 输出监控报告（`valid`、`log_id`、`key_id`、`mirror_count`、`mirrors`、`comparisons`、`all_mirrors_consistent`、`observed_tree_lag`、`max_tree_lag`、`tree_lag_ok`、`state_checked`、`state_consistent`、`state_updated`、`errors` 等），可选 `--max-tree-lag` 限定镜像间最大树差，`--token` 或 `TRANSPARENCY_LOG_MONITOR_TOKEN` 传 Bearer token，`--timeout` 与 `--lock-timeout` 控制超时；退出码 0 全部一致、1 分叉/回滚/陈旧/不可达/状态不一致、2 参数或状态输入非法。`scripts/verify_signer_audit_log.py` 联合验证与外部锚定回执语义保持不变。边界：监控器在每次轮询比对所配置镜像的检查点，能发现镜像间分叉、单镜像回滚及历史状态不一致，但不能替代独立第三方观察者网络；若单一镜像对不同客户端提供不同视图（split-view 仅暴露给单一观察者），仍需多观察者交叉 gossip 与公网透明日志。

v0.5.41：新增外部只追加透明日志锚定。`scripts/external_anchor.py` 提供 RFC 6962 风格 Merkle 树（叶子 `SHA256(0x00 || canonical_leaf)`、内部节点 `SHA256(0x01 || left || right)`，空树为 SHA-256 空串）、包含证明生成/校验、Ed25519 检查点签名校验、严格回执结构校验与 CLI：`submit` 解析联合验证清单 v2（使用清单内 `manifest_sha256`，其它 JSON 用规范 JSON 摘要）提交到透明日志，校验回执并原子写出，再可选推进单调状态文件（拒绝索引重放、树回滚与日志回滚）；`verify` 离线或在线（`--url`）校验回执签名、Merkle 包含证明与声明摘要，`--require-current` 要求回执树大小等于日志当前树大小以发现本地证据整体回滚到旧快照，`--state-file` 要求单调状态与回执一致，`--require-current` 无 `--url` 返回 2。`scripts/transparency_log_service.py` 为独立可部署参考服务：只追加 JSONL 日志持久化并 `fsync` 后返回 Ed25519 签名检查点与回执，提供 `GET /healthz`、`GET /v1/checkpoint`、`GET /v1/receipt/<index>` 与 `POST /v1/log`（可选 Bearer token 鉴权，失败返回 401；索引越界 404）。`scripts/verify_signer_audit_log.py` 在 `--manifest-file` 分支新增 `--external-anchor-receipt`、`--external-anchor-public-key` 及可选 `--external-anchor-url`、`--external-anchor-require-current`、`--external-anchor-state`、`--external-anchor-expect-log-id`：结构非法回执返回 2，签名/包含证明/摘要/在线 stale/state 不符返回 1 并在 `errors` 加 `external anchor: ...`，成功报告新增 `external_anchor_*` 字段；未传锚定参数时报告保持完全兼容。边界：参考日志服务须部署在与 FramePilot 本地证据不同的信任域并钉扎其公钥，才能覆盖“同时回滚全部本地证据”的剩余边界；离线回执只证明历史锚定，旧快照需在线 `--require-current`/当前包含证明检出。服务端接口、采集器归档格式、审计证据包、REST/MCP 与规则行为不变。

v0.5.40：采集器启动期绑定预检摘要持久化并接入联合验证清单：`--witness-signer-audit-preflight-record` 在采集成功后原子写出 `record_version=1` 预检记录 JSON（`summary` 与 `summary_sha256`），预检失败零写入、`--verify-only` 不写；`scripts/verify_signer_audit_log.py` 新增 `--preflight-record`，与 `--write-manifest` 生成 `manifest_version=2` 清单并嵌入 `preflight_record` 块（`record_file`/`record_sha256`/`summary_sha256`/`summary` 纳入清单摘要），`--manifest-file [--preflight-record]` 单命令复核整链、最终尾部、绑定前缀与预检摘要全部 `sources` 日志前缀并可选比对独立记录文件摘要；预检摘要须 `checked=true`、计数自洽且一致性标志全真；预检记录非法返回 2，来源或记录文件不符返回 1 且不写清单；无预检记录仍生成 v1 清单兼容，报告新增 `verification_manifest_preflight_*` 字段。服务端接口、归档格式、审计证据包、REST/MCP 与规则行为不变。

v0.5.39：采集器启动期绑定预检新增跨种类 witness/anchor 状态一致性：对每个通过签名与绑定校验的既有锚点，比对 `witness_seq`/`witness_hash`/`archive_seq`/`entry_hash`/`updated_at` 与全部已验证主归档/镜像 witness 的对应状态字段，任一不同报 `witness anchor state mismatch` 退出码 2 且零签名器调用、零拉取、零写入；`consistency` 新增 `anchor_witness_state_checked`/`anchor_witness_state_consistent`；拦截单锚点回退旧版本、多锚点同时回退同一旧状态与仅回拨锚点时间戳；旧版无绑定来源与 legacy 锚点继续兼容。服务端接口、归档格式、审计证据包、REST/MCP 与规则行为不变。

v0.5.38：采集器在启动期审计链绑定预检中新增 `candidates` 与 `consistency`：逐项列出主归档/镜像/锚点状态（`verified`/`legacy_unbound`/`missing_witness`/`missing_archive`/`missing_anchor`）、原因、条数/链头与绑定来源，并汇总各状态计数及 witness/锚点一致性标志。只要存在带签名绑定的既有来源，而其他既有来源无绑定、主归档缺 `witness.json` 或主归档缺失，报 `signer call audit binding presence mismatch`；主归档与镜像之间、多锚点之间绑定条数/链头不同分别报 `witness archive audit binding divergence`/`witness anchor audit binding divergence`，均在签名器调用、拉取与写入前退出码 2 零写入；旧版全无绑定来源及尚未创建的新镜像/新锚点继续兼容；`--verify-only` 不执行预检。服务端接口、归档格式、审计证据包、REST/MCP 与规则行为不变。

v0.5.36：采集器在调用外部签名器、拉取与写入之前，先读取主归档/镜像 `witness.json`（或最近带绑定历史记录，含封存段）和既有外部锚点的前缀绑定，验证签名、公钥与吊销后核对当前 `--witness-signer-audit-log` 对应条数的 `record_hash`；整链替换、日志截断、未启用审计日志或绑定签名非法均退出码 2 失败关闭且不产生签名器调用、不拉取、不写归档/状态；旧版无绑定记录兼容；成功摘要新增 `witness_signer_audit_binding_preflight`，`--verify-only` 仍不读取调用审计日志。服务端接口与规则行为不变。

带鉴权检测：

```bash
curl -s -X POST http://127.0.0.1:8000/api/v1/ecommerce/compliance/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: 你的key" \
  -d '{"text":"这款面霜七天根治皱纹，全网最低价","options":{"industry":"cosmetics","platform":"douyin"}}'
```

`API_KEY`、`API_KEYS` 与 `API_KEYS_FILE` 均为空时不会校验 `X-API-Key`，只适合本机调试；映射端口固定为 `127.0.0.1`，不会直接暴露到公网。`API_KEYS` 可配置多租户与各自 `rate_limit`；`API_KEYS_FILE` 指向含非空 JSON 数组的密钥文件（完全替代 `API_KEY`/`API_KEYS`，支持原子替换热重载与失败关闭，文件须对容器内 `app` 用户可读）；`AUDIT_LOG_PATH` 默认 `/data/audit.jsonl`，数据持久化在命名卷 `audit_data` 中，API 与 MCP 工具调用共写该卷，只记录文本摘要不落原文。每次追加会写入 `seq`/`prev_hash`/`entry_hash` 形成防篡改哈希链，并用同卷 `.lock` 旁路文件锁串行；设置 `AUDIT_HMAC_KEY` 后改用 HMAC-SHA256（API 与 MCP 必须一致）。设置 `AUDIT_MAX_BYTES`（如 `10485760`）后，当前文件将超限时轮转为 `audit.jsonl.00000001`… 并跨段延续哈希链，校验与摘要自动覆盖全部归档段。设置 `AUDIT_ANCHOR_PATH`（如独立卷挂载的 `/anchor/audit_anchor.json`，不要与 `/data/audit.jsonl` 同路径）后每次记录会原子更新链头锚点，`/api/v1/audit/verify` 会对比锚点检出尾截断与整链重写；容器根文件系统只读，锚点目录需单独挂载且允许 `app` 用户写入，API 与 MCP 须共享同一锚点。若需非对称签名，先在宿主机运行 `python scripts/generate_audit_signing_key.py --out-dir ./secrets`，通过 compose override 或 `docker run` 把私钥文件只读挂载到容器内（如 `./secrets:/run/secrets:ro`，并确保容器内 `app` 用户可读，例如公钥/私钥 `644` 或匹配容器 UID），设置 `AUDIT_SIGNING_PRIVATE_KEY_PATH=/run/secrets/audit_signing_private.pem` 即可；不挂载时也可用 `AUDIT_SIGNING_PRIVATE_KEY` 内联 PEM。公钥交给外部审计方，离线用 `--public-key` 验签（只凭公钥验签时不要同时配置 `AUDIT_HMAC_KEY`，否则链条目仍是 HMAC，需要额外提供 `--hmac-key`）。需要运行期热更新吊销列表时，用签发方私钥执行 `python scripts/sign_revocation_list.py --private-key issuer_private.pem --crl-version 1 --out ./secrets/audit_crl.json`，将 CRL 文件只读挂载进容器并配置 `AUDIT_SIGNING_REVOCATION_LIST_PATH=/run/secrets/audit_crl.json` 与 `AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH=/run/secrets/audit_crl_public.pem`（API 与 MCP 保持一致）；替换该文件后运行期自动验签热加载，版本回滚/同版本冲突/过期或验签失败会保留上次有效状态并失败关闭。如需进一步检测审计日志与锚点被一起回滚，可设置 `AUDIT_ANCHOR_HISTORY_PATH=/anchor/audit_anchor_history.jsonl`（与 `AUDIT_ANCHOR_PATH` 同卷且路径不同），每次锚点更新会追加上一条带链式哈希的历史快照，`verify`/`export` 的 `anchor_history` 会检出回滚与篡改。查看审计摘要与校验哈希链：

```bash
curl -s -H "X-API-Key: 管理员key" "http://127.0.0.1:8000/api/v1/audit/summary?hours=24"

# 校验审计哈希链（多租户模式下仅 admin 可用）
curl -s -H "X-API-Key: 管理员key" "http://127.0.0.1:8000/api/v1/audit/verify"
```

## 3. 启动 MCP 服务

MCP 默认走 stdio，由客户端拉起进程；容器方式使用 streamable-http，只在回环地址监听：

```bash
docker compose --profile mcp up -d --build
docker compose ps
```

端点：`http://127.0.0.1:8001/mcp`。`MCP_HOST` / `MCP_PORT` 由服务自己读取，不依赖 FastMCP 的 `FASTMCP_*` 前缀。

MCP 支持可选的 `X-API-Key` 鉴权、限流与统一审计：`MCP_AUTH_REQUIRED=1` 时在 HTTP 传输层（`/mcp` 握手前）与工具调用层统一强制校验，默认 `0` 以兼容 Dify / 匿名内部调用（配置了 `API_KEYS` 时，带错误 key 仍会拒绝）；`MCP_RATE_LIMIT_PER_MINUTE` 默认 `0`（关闭），生产 compose 设为 `60`；HTTP 请求体同样受 `MAX_REQUEST_BYTES` 限制。`mcp` 容器同样挂载 `audit_data:/data`，调用会写入与 API 相同的审计文件，可通过 `/api/v1/audit/summary` 查看 `mcp:check` 等端点。即使开启 MCP 鉴权，仍建议不要直接暴露到公网：`docker-compose.prod.yml` 在 Caddy 层保留 `Authorization: Bearer <MCP_TOKEN>` 校验，公网远程接入还应配置 FastMCP 的 `transport_security` 允许域名。

## 4. 镜像结构

| target | 基础内容 | 端口 | 用途 |
|---|---|---|---|
| `api` | `requirements.txt` + `app/` + `rules/` | 8000 | REST API |
| `mcp` | `api` 内容 + `requirements-mcp.txt` | 8001 | MCP streamable-http |

两个镜像都以非 root 用户 `app` 运行；`api` 与 `mcp` 镜像内置 `HEALTHCHECK`，均请求各自 `/readyz` 要求返回 `status="ready"`（审计退化时容器标为 `unhealthy`）。

单独构建：

```bash
docker build --target api -t ecommerce-compliance-mcp:0.11.0 .
docker build --target mcp -t ecommerce-compliance-mcp:0.11.0-mcp .
```

## 5. 自动冒烟测试

需要 Docker daemon 已启动，在仓库根目录执行：

```bash
python scripts/docker_smoke.py
```

脚本会：

1. 构建 `api` 镜像，启动临时容器；
2. 校验 `/healthz` 的版本、规则数量；
3. 校验无 key 返回 `401 / 1004`、带 key 检测返回 `high`；
4. 校验批量接口、审计摘要接口与 `/api/v1/audit/verify`（含 `AUDIT_MAX_BYTES=400` 触发的跨段哈希链校验）；
5. 构建并启动 `mcp` 镜像，校验 `/readyz` 返回 `status="ready"` 与 `/healthz` 规则/审计检查通过；
6. 无论成功失败都删除临时容器。

只测 REST：`python scripts/docker_smoke.py --skip-mcp`。

## 6. 生产部署

推荐拓扑不变：`Caddy/Nginx :443 → 127.0.0.1:8000`。容器只绑定回环地址，公网入口由反向代理负责。

```bash
cp .env.example .env
# 写入 32 字节以上的 API_KEY
docker compose up -d --build
```

反向代理需转发 `X-Forwarded-For`；API 启动命令已带 `--proxy-headers --forwarded-allow-ips=*`，且容器端口只发布到宿主机 `127.0.0.1`，因此限流可以按真实客户端 IP 计数（启用多租户后按租户计数）。完整的 Caddy、systemd、验收步骤见 [`deploy/README.md`](../deploy/README.md)。

### 6.1 Docker Compose + Caddy 生产入口

如果不想在宿主机另装 Caddy，可以直接用 `docker-compose.prod.yml`：

```bash
cp .env.example .env
# 填 API_KEY、MCP_TOKEN、API_DOMAIN、MCP_DOMAIN
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps
```

这个文件只发布 Caddy 的 `80/443`，API 与 MCP 只在内部网络监听；Caddy 配置在 `deploy/Caddyfile.docker`，证书存在 `caddy_data` 卷。默认域名是 `api.localhost` / `mcp.localhost`，公网部署必须改成真实域名。MCP 请求需要 `Authorization: Bearer <MCP_TOKEN>`，否则 Caddy 返回 401；该头只用于网关校验，不会被 MCP 当作 `X-API-Key`。

`docker-compose.prod.yml` 在 v0.6.0–v0.11.0 默认开启生产运行层：`APP_ENV=production`（启动期强校验，缺少 `API_KEY`/`API_KEYS`/`API_KEYS_FILE`、审计路径或失败关闭/轮转配置会直接拒绝启动，API Key 存储不健康同样拒绝启动）、`AUDIT_FAIL_CLOSED=1`、`AUDIT_VERIFY_ON_START=1`、`AUDIT_MAX_BYTES=10485760`、`MAX_REQUEST_BYTES=1048576`、`ACCESS_LOG_ENABLED=1`、`CORS_ALLOW_ORIGINS` 默认为空、`MCP_AUTH_REQUIRED=1`、`MCP_RATE_LIMIT_PER_MINUTE=60`、`RATE_LIMIT_BACKEND=sqlite`、`RATE_LIMIT_DB_PATH=/data/rate-limit.sqlite3`、`RATE_LIMIT_BUSY_TIMEOUT_MS=5000`；API 与 MCP 容器健康检查均走 `/readyz`，规则、审计、限流或 API Key 存储退化时返回 503。SQLite 数据库落在共享 `audit_data:/data` 卷，两个容器共用同一配额窗口（另产生 `rate-limit.sqlite3-wal`/`-shm` 由 SQLite 自行管理）。`docker-compose.prod.yml` 同时把 `API_KEYS_FILE` 传给 api 与 mcp：启用文件模式时可把密钥文件放在共享 `audit_data` 卷的 `/data/api_keys.json`，在宿主机或 api 容器内用“写临时文件 → fsync → 原子 rename”替换该文件，API 与 MCP 下次请求自动热加载，无需重启即可轮换/撤销密钥；文件缺失、不可读、非法 JSON、字段校验失败或空数组时认证失败关闭（REST 503 / code 1009，MCP HTTP 503 / JSON-RPC `-32010`，工具层 `auth store unavailable`），需恢复为合法文件后自动恢复。v0.10.0 起同一租户可同时保留多条 key（策略必须一致，共享租户限流桶，审计按 `key_id` 区分），推荐用 `expires_at`（UTC ISO-8601）给旧 key 设置自动失效时间，再热替换文件移除过期条目完成轮换；全部 key 过期时 `/healthz` 的 `auth.healthy=false`、API/MCP `/readyz` 返回 503，生产启动校验会拒绝没有未过期 key 的配置。Caddy 入口在 `deploy/Caddyfile.docker` 配置请求体上限 2MB、读头超时 10s、空闲超时 2m 与后端连接超时；超过 2MB 的请求由入口直接返回 413，1–2MB 请求由应用层返回 JSON 413/1007。生产验收可执行：

```bash
python scripts/prod_smoke.py --api-base https://$API_DOMAIN --mcp-base https://$MCP_DOMAIN \
  --api-key "$API_KEY" --mcp-token "$MCP_TOKEN" --expect-version 0.11.0
python scripts/load_test.py --url https://$API_DOMAIN/api/v1/ecommerce/compliance/check \
  --api-key "$API_KEY" --concurrency 20 --requests 500 --max-p95-ms 500
```

### 6.2 Prometheus 指标

API 暴露 `/metrics`，输出请求数、按状态码响应计数（`ecommerce_compliance_http_responses_total{status}`）、检测数、5xx 数、运行时长、规则规模、`ecommerce_compliance_audit_*` 审计运行时指标（写入/锚点成败计数、连续失败数与健康状态）、`ecommerce_compliance_rate_limit_*` 限流指标（后端信息、健康、拒绝计数、存储错误计数）以及 `ecommerce_compliance_auth_*` API Key 存储指标（健康、来源信息、文件模式、密钥数量、重载成功/失败计数与存储错误计数）：

```bash
curl -H "X-API-Key: $API_KEY" http://127.0.0.1:18000/metrics
```

设置 `API_KEY`、`API_KEYS` 或 `API_KEYS_FILE` 后该端点同样受 `X-API-Key` 保护（多租户模式仅 `admin` 可读）；生产入口可用 `https://api.localhost/metrics`（本地内部 CA 需 `-k`）。指标是单进程内存计数，重启归零，适合直接接 Prometheus 或轻量巡检脚本。v0.6.0 新增 `ecommerce_compliance_requests_in_flight` 与 `ecommerce_compliance_request_duration_seconds` 直方图（桶 0.005/0.01/0.025/0.05/0.1/0.25/0.5/1/2.5/5 秒，含 `_bucket`/`_sum`/`_count`）；v0.7.0 新增 `ecommerce_compliance_http_responses_total{status}` 按 HTTP 状态码计数；v0.8.0 新增 `ecommerce_compliance_rate_limit_backend_info{backend}`、`ecommerce_compliance_rate_limit_healthy`、`ecommerce_compliance_rate_limit_rejections_total` 与 `ecommerce_compliance_rate_limit_store_errors_total`；v0.9.0 新增 `ecommerce_compliance_auth_healthy`、`ecommerce_compliance_auth_source_info{source}`、`ecommerce_compliance_auth_file_configured`、`ecommerce_compliance_auth_keys`、`ecommerce_compliance_auth_reloads_total`、`ecommerce_compliance_auth_reload_errors_total` 与 `ecommerce_compliance_auth_store_errors_total`；v0.10.0 新增 `ecommerce_compliance_auth_active_keys` 与 `ecommerce_compliance_auth_expired_keys`（`auth_keys` 为加载总数）；v0.11.0 新增 `ecommerce_compliance_audit_startup_verify_enabled` 与 `ecommerce_compliance_audit_startup_verify_valid`（启动期审计链预检开关与通过状态），并支持同租户多条 key 重叠轮换与 `expires_at` 到期自动失效（过期 key 返回 401 / code `1004`，全部 key 过期时 `auth_healthy=0`、`/readyz` 返回 503）。审计运行时状态也可通过 `GET /api/v1/audit/status`（多租户仅 admin）查看；`/healthz` 的 `audit.healthy=false`、`rate_limit.healthy=false` 或 `auth.healthy=false` 会把 `status` 标为 `degraded`，`/readyz` 返回 503，API 与 MCP 容器 HEALTHCHECK 走 `/readyz` 后会把容器标为 `unhealthy`（进程继续运行，诊断接口仍可用；修复审计路径/锚点写入、限流数据库或 API Key 文件后自动恢复）。MCP HTTP 传输也提供无鉴权 `GET /healthz` 与 `GET /readyz`（返回 `checks.rules`/`checks.audit`/`checks.rate_limit`/`checks.auth`，未就绪返回 503），供内部探针与容器健康检查使用。生产建议在 `AUDIT_HMAC_KEY`/`AUDIT_ANCHOR_PATH` 就绪后开启 `AUDIT_FAIL_CLOSED=1`，并配置 Prometheus 对 `ecommerce_compliance_audit_healthy`、`ecommerce_compliance_audit_consecutive_failures`、`ecommerce_compliance_rate_limit_healthy`、`ecommerce_compliance_rate_limit_store_errors_total`、`ecommerce_compliance_auth_healthy`、`ecommerce_compliance_auth_reload_errors_total` 与 `ecommerce_compliance_auth_store_errors_total` 告警。

## 7. 常用运维

```bash
docker compose logs -f api          # API 日志
docker compose logs -f mcp          # MCP 日志
docker compose restart api          # 重启 API
docker compose down                 # 停止并删除容器
docker compose up -d --build        # 改了代码或规则后重建
```

规则库已打进镜像；更新 `rules/ecommerce_rules.json` 后必须重新构建镜像，容器内是只读文件系统，不能直接改运行中的规则。

### 7.1 配置备份

```powershell
# 默认备份 compose、Dockerfile、rules、deploy、docs、.env.example，保留最近 7 份
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup.ps1

# 连同真实 .env 一起备份；压缩包未加密，注意存放位置
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\backup.ps1 -IncludeSecrets
```

备份输出到 `backups/`，该目录已加入 `.gitignore`。恢复时解压覆盖对应文件，重新执行 `docker compose up -d --build` 即可；`.env` 中的密钥不会从 Git 历史恢复。

## 8. 排错

| 现象 | 处理 |
|---|---|
| `Cannot connect to the Docker daemon` | Windows 以管理员启动 Docker Desktop；Linux 检查 `systemctl status docker` |
| `port is already allocated` | 改 `docker-compose.yml` 左侧端口，或停掉占用 8000/8001 的进程 |
| 健康检查一直 unhealthy | `docker compose logs api`，确认规则文件存在且 JSON 可解析 |
| MCP 端口通但客户端握手失败 | 确认使用 `http://127.0.0.1:8001/mcp`，并检查客户端的 Host/Origin 是否被 FastMCP 安全策略拒绝 |
