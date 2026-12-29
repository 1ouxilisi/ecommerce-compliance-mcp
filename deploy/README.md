# 生产部署手册（Ubuntu 22.04 / 24.04）

目标拓扑：

```
客户端 → Caddy :443（自动 TLS） → 127.0.0.1:8000（uvicorn） → 规则引擎
```

服务只监听回环地址，8000 不对公网开放；对外只暴露 80/443。

## 0. 前置条件

- 一台 1C1G 以上的 Ubuntu 服务器，能 SSH 登录
- 一个域名，A 记录已指向服务器公网 IP
- 安全组/防火墙只放行 22、80、443

## 1. 上传代码并建运行用户

```bash
sudo useradd --system --create-home --home-dir /opt/ecommerce-compliance-mcp --shell /usr/sbin/nologin ecom
sudo chown -R ecom:ecom /opt/ecommerce-compliance-mcp
```

把仓库放到 `/opt/ecommerce-compliance-mcp`（`git clone` 或 `scp -r` 均可）。

## 2. 安装依赖

```bash
sudo apt update && sudo apt install -y python3-venv
cd /opt/ecommerce-compliance-mcp
sudo -u ecom python3 -m venv .venv
sudo -u ecom .venv/bin/pip install -r requirements.txt
```

## 3. 写环境变量

```bash
sudo cp deploy/ecommerce-compliance.env.example /etc/ecommerce-compliance.env
python3 -c "import secrets; print(secrets.token_hex(24))"   # 生成 API_KEY
sudo nano /etc/ecommerce-compliance.env                    # 粘贴上一步的 key
sudo chmod 600 /etc/ecommerce-compliance.env
```

`RATE_LIMIT_PER_MINUTE` 按需调整；`0` 表示关闭内置限流（不建议在公网关闭）。多租户用 `API_KEYS` JSON 数组配置，单租户可用 `rate_limit` 覆盖；开启审计时设置 `AUDIT_LOG_PATH` 并先执行 `sudo install -d -o ecom -g ecom /opt/ecommerce-compliance-mcp/data`（JSONL 只记文本摘要，不落原文）。v0.8.0 起建议同时设置 `RATE_LIMIT_BACKEND=sqlite`、`RATE_LIMIT_DB_PATH=/opt/ecommerce-compliance-mcp/data/rate-limit.sqlite3` 与 `RATE_LIMIT_BUSY_TIMEOUT_MS=5000`（数据库所在目录须对 `ecom` 可写；SQLite 不可用时请求失败关闭返回 HTTP 503 / code 1008，`/healthz` 与 `/readyz` 会标记限流不健康）。v0.9.0 起需要零停机轮换密钥时改用 `API_KEYS_FILE=/opt/ecommerce-compliance-mcp/secrets/api_keys.json`（非空 JSON 数组，完全替代 `API_KEY`/`API_KEYS`，目录与文件须对 `ecom` 可读，建议 `600`/`640`），用“写同目录临时文件 → fsync → `rename` 原子替换”更新该文件，API 与 MCP 无需重启即可加载新密钥；文件缺失、不可读、非法 JSON、校验失败或空数组时认证失败关闭（REST 503 / code 1009，MCP HTTP 503 / JSON-RPC `-32010`，工具层 `auth store unavailable`），恢复合法文件后自动恢复。v0.10.0 起同一租户可同时保留多条 key 做重叠轮换（`role`/`rate_limit` 必须一致，共享租户限流桶，审计按各自 `key_id` 区分），可选 `expires_at`（严格 UTC ISO-8601，如 `2027-01-01T00:00:00Z`）到期后该 key 自动返回 401 / code 1004，无需再次改写文件即可失效；`/healthz` 的 `auth` 概要新增 `active`/`expired`，全部 key 过期时探针降级、`/readyz` 返回 503，生产启动校验拒绝没有未过期 key 的配置。v0.11.0 起 API 与 MCP 启动时默认执行审计链完整性预检（`AUDIT_VERIFY_ON_START=1`，生产必须为 `1`）：全量扫描全部归档段与当前文件的哈希链、锚点与锚点历史，发现篡改/断链/缺段/坏 JSON/错误 `AUDIT_HMAC_KEY`/锚点不一致时拒绝启动并退出（`AuditStartupVerificationError`），防止在损坏历史上继续追加；重启耗时随审计历史规模增长，属于预期代价。v0.12.0 起 API 与 MCP 在启动预检后检查审计目录剩余空间，低于 `AUDIT_MIN_FREE_BYTES`（默认 64 MiB，生产必须大于 0）拒绝启动；运行期写前再次校验，剩余空间不足时拒绝写入并在 `AUDIT_FAIL_CLOSED=1` 下返回 REST 503/1006、MCP `audit unavailable`、`/healthz` degraded 与 `/readyz` 503，恢复空间后下一次成功写入自动恢复。v0.13.0 起默认开启审计写入落盘耐久（`AUDIT_FSYNC=1`，生产必须为 1）：每条审计记录写入后执行 `flush` + `fsync`，确认落盘后才更新锚点；`fsync` 失败时尽力回滚本次追加、不更新锚点、计入 `write_failures`/`consecutive_failures`，`AUDIT_FAIL_CLOSED=1` 下同样返回 REST 503/1006、MCP `audit unavailable`、`/healthz` degraded 与 `/readyz` 503，恢复后下一次成功写入自动恢复。v0.14.0 起默认开启审计目录项落盘耐久：在 POSIX 平台且 `AUDIT_FSYNC=1` 时对审计父目录（追加与轮转后）、锚点父目录（原子替换后）与锚点历史父目录（追加后）执行 `fsync`，固化目录项，失败按写入/锚点失败关闭并自动恢复。v0.6.0–v0.14.0 生产运行层建议同时设置 `APP_ENV=production`、`AUDIT_FAIL_CLOSED=1`、`AUDIT_VERIFY_ON_START=1`、`AUDIT_MIN_FREE_BYTES=67108864`、`AUDIT_FSYNC=1`、`AUDIT_MAX_BYTES=10485760`、`MAX_REQUEST_BYTES=1048576`、`ACCESS_LOG_ENABLED=1`、`MCP_AUTH_REQUIRED=1`、`MCP_RATE_LIMIT_PER_MINUTE=60`；`APP_ENV=production` 会在启动期强校验 API key、审计失败关闭/轮转/启动预检/落盘耐久与 MCP 鉴权配置，缺项或 API Key 存储不健康直接拒绝启动。`/readyz` 用于就绪探针（审计、限流或鉴权存储退化返回 503），每个响应带 `X-Request-ID`，访问日志为结构化 JSON。高保障环境可同时配置 `AUDIT_HMAC_KEY`、独立锚点 `AUDIT_ANCHOR_PATH` 与 `AUDIT_FAIL_CLOSED=1`，并通过 `GET /api/v1/audit/status`、`/healthz` 的 `audit` 字段和 `/metrics` 的 `ecommerce_compliance_audit_*` 指标监控审计健康。若外部审计方只持有公钥，可改用 Ed25519：`python scripts/generate_audit_signing_key.py --out-dir /opt/ecommerce-compliance-mcp/secrets`（目录 `chown -R ecom:ecom`、私钥 `600`），在 env 文件设置 `AUDIT_SIGNING_PRIVATE_KEY_PATH=/opt/ecommerce-compliance-mcp/secrets/audit_signing_private.pem`，重启后用 `GET /api/v1/audit/export` 导出并在离线环境执行 `python scripts/verify_audit_bundle.py --bundle bundle.json --public-key audit_signing_public.pem`，无需分发对称密钥（此模式下不要配置 `AUDIT_HMAC_KEY`，否则链条目仍为 HMAC 而需同时提供 `--hmac-key`）；轮换签名私钥时将旧公钥写入 `AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS` 或 `AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH`（JSON 数组/对象或 PEM），轮换窗口内旧锚点仍可验证；离线验签可重复 `--public-key` 或使用 `--public-key-dir` 验证历史包；私钥或信任库配置错误时审计会标 `unhealthy` 并拒绝写入。若旧签名密钥已泄露/作废，将其 `key_id` 加入 `AUDIT_SIGNING_REVOKED_KEY_IDS`（JSON 数组/字符串或逗号分隔），旧锚点校验将报 `anchor signing key revoked`（即使旧公钥仍在信任库）；当前签名密钥被吊销或吊销列表配置非法时同样 `unhealthy` 并拒绝写入；离线验证可用 `verify_audit_bundle.py --revoked-key-id <key_id>` 拒绝已吊销密钥签发/签名的历史证据包。需要不重启热更新吊销名单时，用独立签发方私钥执行 `python scripts/sign_revocation_list.py --private-key issuer_private.pem --crl-version 1 --out /opt/ecommerce-compliance-mcp/secrets/audit_crl.json` 生成带 Ed25519 签名的 CRL，在 env 文件配置 `AUDIT_SIGNING_REVOCATION_LIST_PATH=/opt/ecommerce-compliance-mcp/secrets/audit_crl.json` 与 `AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH=/opt/ecommerce-compliance-mcp/secrets/audit_crl_public.pem`（保持 `ecom` 可读）；替换 CRL 文件后服务自动验签热加载，版本回滚、同版本内容冲突、过期或验签失败均保留上次有效状态并失败关闭；离线可用 `verify_audit_bundle.py --bundle bundle.json --public-key audit_signing_public.pem --revocation-list audit_crl.json --revocation-public-key audit_crl_public.pem` 校验。若需进一步检出审计日志与锚点被一起回滚到旧快照，再配置 `AUDIT_ANCHOR_HISTORY_PATH=/opt/ecommerce-compliance-mcp/anchor/audit_anchor_history.jsonl`（须同时配置 `AUDIT_ANCHOR_PATH`，且与审计日志/锚点不同路径；API 与 MCP 共享同一文件，目录需对 ecom 可写），每次锚点更新会追加链式历史快照，`verify`/`export` 返回的 `anchor_history` 会在回滚时报 `anchor rollback detected`。

## 4. 启动 systemd 服务

```bash
sudo cp deploy/ecommerce-compliance.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ecommerce-compliance
sudo systemctl status ecommerce-compliance --no-pager
curl -s http://127.0.0.1:8000/healthz
```

看到 `{"status":"ok","service_version":"0.14.0","rule_version":"v1.7","update_date":"2026-12-18",...,"audit":{"enabled":true,"configured":true,"healthy":true,"fail_closed":false},"rate_limit":{"backend":"sqlite","healthy":true,"store_errors":0},"auth":{"source":"env","configured":true,"enabled":true,"healthy":true,"file_configured":false,"keys":1,"active":1,"expired":0,"generation":null,"reloads":0,"reload_errors":0,"last_error":null}}` 即本机就绪（审计写入连续失败、限流存储异常或 API Key 存储不健康时 `status` 会变为 `degraded`，`/readyz` 返回 503）。

生产验收可执行 `python scripts/prod_smoke.py --api-base https://api.example.com --mcp-base https://mcp.example.com --api-key "$API_KEY" --mcp-token "$MCP_TOKEN" --expect-version 0.14.0`，负载测试可执行 `python scripts/load_test.py --url https://api.example.com/api/v1/ecommerce/compliance/check --api-key "$API_KEY" --concurrency 20 --requests 500 --max-p95-ms 500`。

外部检查点归档（v0.5.15 引入，v0.5.16 支持多副本镜像，v0.5.18 支持采集器独立见证签名，v0.5.19 支持追加式见证历史链与外部回滚锚点，v0.5.20 支持见证历史分段归档，v0.5.21 支持分段清单独立侧车签名，v0.5.22 支持外部见证锚点嵌入签名，v0.5.23 支持锚点缺失失败关闭与多锚点一致性，v0.5.24 强制 witness/历史/清单/侧车/锚点时间戳为严格 UTC ISO-8601，历史时间单调不减、锚点时间绑定对应见证记录且与 `signed_at` 一致、清单侧车签名时间不早于清单更新时间和最后封存记录，写入前拒绝时钟回滚，v0.5.25 支持 witness/清单/锚点角色分离签名密钥与信任隔离：`--witness-manifest-signing-key`/`--witness-anchor-signing-key` 分别签发清单侧车与锚点，`--witness-manifest-public-key`/`--witness-anchor-public-key` 限定各角色信任公钥，省略时回退共享 witness 密钥/公钥，显式角色列表不跨角色借用公钥，角色密钥轮换漏旧公钥或吊销时写入前零写入拒绝，v0.5.26 新增 `--witness-role-separation-policy strict` 严格策略：写入/校验双端要求显式角色私钥与信任公钥并拒绝 `key_id` 跨角色复用，报告新增 `witness_role_separation_policy`/`witness_role_separation_valid`/`witness_role_separation_errors`，v0.5.27 新增进程外 Ed25519 签名器命令 `--witness-signer-command`/`--witness-manifest-signer-command`/`--witness-anchor-signer-command`（或 `AUDIT_WITNESS_SIGNER_COMMAND`/`AUDIT_WITNESS_MANIFEST_SIGNER_COMMAND`/`AUDIT_WITNESS_ANCHOR_SIGNER_COMMAND`）与 `--witness-key-custody-policy external`：采集器不接触私钥文件，通过 stdin/stdout JSON 协议调用独立签名进程，`external` 要求写入路径全部活动角色均由外部签名器托管，文件私钥或缺失签名器退出码 2 零写入，采集摘要新增 `witness_key_custody_policy` 与 `witness_signer_custody`/`manifest_signer_custody`/`anchor_signer_custody`，v0.5.28 新增签名器公钥钉扎策略 `--witness-key-pin-policy {any,pinned}` 与可重复钉扎公钥 `--witness-signer-public-key`/`--witness-manifest-signer-public-key`/`--witness-anchor-signer-public-key`：提供钉扎的角色活动签名器公钥必须命中列表（支持多公钥轮换窗口），`pinned` 要求写入路径全部活动签名角色均提供钉扎且匹配，缺失/不匹配/非法公钥在拉取和创建目录前退出码 2 零写入，同时约束文件私钥与外部签名器，摘要顶层新增 `witness_key_pin_policy`、`witness` 新增 `witness_signer_key_pinned`/`manifest_signer_key_pinned`/`anchor_signer_key_pinned`，v0.5.29 新增版本化签名钉扎策略清单 `--witness-signer-pin-file pinned-signers.json` 与可重复 `--witness-signer-pin-trust-public-key`：清单须含 `bundle_version=1`、`policy_id`、`key_pin_policy`、UTC `issued_at`/`not_before`/`expires_at`、三角色 `pins` 与 Ed25519 签名，预检在拉取与写入前验证信任、签名、指纹与有效期，失败退出码 2 零写入；清单策略与显式策略冲突拒绝，清单钉扎与命令行显式钉扎合并去重生效，采集摘要新增 `witness_pin_bundle`，`--verify-only` 忽略清单，v0.5.30 为钉扎清单增加单调序号防重放：清单新增非负整数 `bundle_seq`（旧清单默认 0 兼容），新增 `--witness-signer-pin-state`（默认 `<out-dir>/signer_pin_state.json`）记录已接受序号与 `bundle_sha256`，低序号重放报 `pin bundle replay detected`、同序号不同指纹报 `pin bundle sequence divergence detected`、状态损坏同样预检退出码 2 零写入，成功采集后原子推进状态（`initialized`/`advanced`/`unchanged`），采集摘要新增 `witness_pin_bundle_state`，`--verify-only` 不读取清单与状态，v0.5.31 为防重放状态增加跨进程文件锁 `--witness-signer-pin-state-lock-timeout`（默认 30 秒，可读取 `AUDIT_WITNESS_SIGNER_PIN_STATE_LOCK_TIMEOUT`，非负有限数）：预检通过后在拉取前独占锁定 `<state>.lock`（权限 0600、释放后保留），锁内二次读取状态复核重放/分叉，锁持有覆盖拉取、写入与状态持久化并在 `finally` 释放，等待超时退出码 2 且不拉取，摘要 `witness_pin_bundle_state` 新增 `lock_path`/`lock_wait_ms`，`--verify-only` 不涉及清单、状态与锁，v0.5.33 为外部签名器增加调用审计与调用次数上限：`--witness-signer-audit-log`（`AUDIT_WITNESS_SIGNER_AUDIT_LOG`）按 JSONL 追加记录每次 `describe`/`sign` 的角色、操作、结果、退出码、耗时、`key_id` 与可执行文件名（不落 payload/签名/stdout/stderr/私钥），`--witness-signer-max-calls`（`AUDIT_WITNESS_SIGNER_MAX_CALLS`，默认 0 不限制，非负整数）在启动子进程前限制调用总数，超限报 `witness signer call budget exceeded: limit N` 退出码 2 零写入并记 `denied_budget`，全部 `describe` 后、拉取前还会按外部角色与锚点数量核算最坏所需调用总数，剩余不足同样拉取前退出码 2 零写入，日志写入失败同样预检退出码 2；成功采集摘要新增 `witness_signer_audit`，`--verify-only` 未提供签名器命令时不调用签名器不写日志；v0.5.33 将签名钉扎清单绑定进已签名 witness：使用 --witness-signer-pin-file 写入 witness 时新增 signer_pin_bundle_version/signer_pin_bundle_seq/signer_pin_bundle_sha256/signer_pin_bundle_policy_id/signer_pin_bundle_signer_key_id 字段并随 witness 签名、历史链与外部锚点受保护；取得状态锁后、拉取前从 witness 与活动/封存见证历史逆序读取绑定高水位，即使 signer_pin_state.json 被删除或回滚，低序号或同序号不同指纹仍报 pin bundle replay detected: bundle_seq X is lower than witnessed Y 或 pin bundle sequence divergence detected at bundle_seq X against witnessed binding 并退出码 2 零写入；摘要 witness_pin_bundle_state 新增 witness_binding_status/witness_bound_bundle_seq，witness 新增 signer_pin_bundle_bound/signer_pin_bundle_seq/signer_pin_bundle_sha256/signer_pin_bundle_policy_id；--verify-only 校验绑定字段结构并拒绝见证历史内绑定序号回滚或同序号分叉，v0.5.34 为外部签名器调用审计日志增加 SHA-256 哈希链：审计记录升至 `audit_version=2`，新增 `prev_hash`（首条 64 个 `0`）与 `record_hash`（除自身外全部字段规范 JSON 的 SHA-256），非 `verify-only` 采集追加前完整校验既有日志，坏链/截断/旧 v1 记录报 `witness signer audit log chain invalid: line N: ...` 退出码 2 且不调用签名器不拉取不写归档，摘要 `witness_signer_audit` 新增 `chain_version`/`chain_genesis_hash`/`chain_head_hash`/`chain_length`；新增独立离线校验脚本 `scripts/verify_signer_audit_log.py`（`--expect-head`/`--expect-records`/`--allow-empty`/`--out`，有效 0、无效 1、参数或写报告失败 2），`--verify-only` 不读取调用审计日志）：用 `scripts/fetch_audit_checkpoint.py` 定期拉取 `GET /api/v1/audit/checkpoint` 并写入外部存储，例如 `python scripts/fetch_audit_checkpoint.py --url http://127.0.0.1:8000 --out-dir /var/lib/frame-audit-checkpoints --mirror-dir /mnt/offsite-worm/frame-audit-checkpoints --public-key /opt/ecommerce-compliance-mcp/secrets/audit_signing_public.pem --witness-signing-key /opt/ecommerce-compliance-mcp/secrets/collector_witness_private.pem --witness-anchor /mnt/independent-anchor/frame-witness-anchor.json --witness-history-max-records 64`（`--mirror-dir` 可重复指定多个独立故障域上的镜像目录，采集器会同步写入并拒绝跨副本分叉、自动修复落后镜像；`--witness-signing-key` 为采集器独立 Ed25519 私钥，写入绑定当前归档头的 `witness.json` 并追加 `witness_history.jsonl` 历史链，也可由 `AUDIT_WITNESS_SIGNING_KEY_PATH` 提供；v0.5.25 起可用 `--witness-manifest-signing-key`/`--witness-anchor-signing-key`（或 `AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH`/`AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH`）为清单侧车与外部锚点分别提供独立 Ed25519 私钥（省略时复用 witness 私钥），用 `--witness-manifest-public-key`/`--witness-anchor-public-key` 分别限定清单与锚点信任公钥（可重复；省略时回退 `--witness-public-key`，显式列表不借用其他角色公钥），采集摘要以 `witness_key_id`/`history_manifest_signature_key_id`/`anchor_signature_key_id` 区分三类签名密钥，角色密钥须与 `--witness-signing-key` 同时提供；`--witness-history-max-records` 默认 0 禁用，正整数阈值触发后将较早记录封存到 `witness_history_segments/segment_00000001.jsonl` 等不可变段文件并更新 `witness_history_manifest.json`，主归档与镜像同步段布局并补齐缺失段，并为清单写入独立 Ed25519 侧车签名 `witness_history_manifest.sig`；`--witness-anchor` 可重复指定独立存储上的外部回滚锚点，写入时嵌入 Ed25519 签名（覆盖锚点除 `signature` 外全部字段，`anchor_signature_version=1`）并单调更新，拒绝回滚/同序号分叉/签名非法/历史不匹配，v0.5.21 无签名锚点在下次带见证私钥采集时自动补签；v0.5.23 起配置的锚点默认必须已存在，缺失且未显式传 `--witness-anchor-bootstrap` 时失败关闭且不创建锚点或修改归档，多个锚点须状态一致（不一致报 `witness anchors diverge`），verify 报告新增 `witness_anchor_count`/`witness_anchor_consistent`，采集摘要新增 `anchors_created`/`anchor_bootstrap`）（默认要求签名；HMAC 模式加 `--hmac-key`；未签名测试环境才显式 `--allow-unsigned`）。归档目录中的 `latest.json` 可直接传给 `scripts/verify_audit_bundle.py --checkpoint`，`--verify-only --out-dir ... --witness-public-key ... --witness-anchor ...` 可校验归档哈希链、全部检查点签名、独立见证、完整历史链、分段 manifest 与清单侧车签名校验和（报告 `witness_history_manifest_present`/`witness_history_manifest_signed`/`witness_history_manifest_signature_verified`/`witness_history_segment_count`/`witness_history_sealed_count`/`witness_history_active_count`/`witness_history_segments_verified`）及锚点签名（`witness_anchor_signed`/`witness_anchor_signature_verified`/`witness_anchor_signature_key_ids`/`witness_anchor_count`/`witness_anchor_consistent`），并用外部锚点检出归档整体回滚；已被见证的归档在采集时省略见证私钥会失败关闭，轮换见证密钥时须保留旧公钥（封存段与活动历史逐条验签）；归档目录应放在 WORM/对象存储版本控制/异地日志等外部不可同时改写的位置，外部锚点应位于独立凭证域。

v0.5.35：采集器将外部签名器调用审计日志前缀（`signer_call_audit_chain_version`/`signer_call_audit_prefix_records`/`signer_call_audit_prefix_head_hash`）写入签名 `witness.json` 与外部锚点，分别覆盖 describe 完成与 witness/manifest 签名完成时的链头；离线脚本 `scripts/verify_signer_audit_log.py` 新增 `--binding-file`、`--expect-prefix-records`/`--expect-prefix-head` 检查日志前缀绑定，检出整份日志被替换为另一条自洽链或截断，旧版无绑定记录兼容。

v0.5.37：离线脚本 `scripts/verify_signer_audit_log.py` 新增联合验证清单生成与单命令校验：`--binding-file witness.json [--anchor-binding-file anchor.json] --write-manifest manifest.json` 仅在 witness/锚点绑定和最终日志尾部全部通过后写出带 `manifest_sha256` 的版本化清单；`--audit-log ... --manifest-file manifest.json` 同时校验清单摘要、整条日志链、最终条数/链头与全部绑定前缀，尾部截断或整链替换均失败关闭，清单非法返回 2 且与绑定/期望参数互斥；报告新增 `verification_manifest_*` 字段，既有行为与服务端不变。

v0.5.43：透明日志监控证明 Ed25519 签名、失败告警 JSONL、顺序调度器与联合验证绑定。`scripts/transparency_log_monitor.py` 新增 `--attestation-key` 与 `--attestation-out`（必须成对提供）：每次监控运行（无论成功或失败）生成 `attestation_version=1`、`attestation_type="frame_pilot_transparency_monitor_attestation"` 的 Ed25519 监控证明；证明绑定规范化监控报告摘要 `report_sha256`（canonical JSON JSON 的 SHA-256）及 `report_valid`、`mirror_count`、`all_mirrors_consistent`、`observed_tree_lag`/`max_tree_lag`/`tree_lag_ok`、`state_used`/`state_checked`/`state_consistent`/`state_updated`/`state_observation_count`、`highest_tree_size`/`highest_root_hash`、`error_count` 等声明，签名者 `attestation_key_id` 为 `ed25519:<sha256(raw_pub)[:16]>`；有效报告必须 `all_mirrors_consistent=true`、`error_count=0` 且最高树非空，失败报告 `report_valid=false` 且最高树/根为 null；`validate_monitor_attestation`/`verify_monitor_attestation` 严格校验字段、版本、时间、布尔、树大小/根哈希与签名，并可选核对 `expected_log_id`、`expected_checkpoint_key_id` 与原始报告摘要。新增 `--alert-file`：配置、状态、锁、运行或写入失败时通过状态文件跨进程锁原子追加 JSONL 告警（`alert_version=1`、`alert_type="frame_pilot_transparency_monitor_alert"`、`severity`、`exit_code`、`log_id`、`report_valid`、`report_sha256`、`report_file`、`error_count`、`errors` 前 20 条、`state_updated`）；成功运行不追加告警，告警写入失败返回退出码 2。新增 `scripts/transparency_log_monitor_scheduler.py` 顺序调度器：按 `monitor_%06d.json` 与 `monitor_%06d.attestation.json` 续跑不覆盖，维护 `scheduler_state.json`，支持 `--interval`、`--max-runs`、`--stop-on-failure`、`--max-consecutive-failures`、`--monitor-timeout`、`--monitor-script`、`--scheduler-state-file` 与 `--summary-out`，禁止透传 `--out`/`--attestation-out`，SIGINT/SIGTERM 优雅退出；退出码 0 本次无失败、1 有监控失败、2 配置错误。新增 `scripts/verify_monitor_attestation.py` 支持离线独立校验监控证明并可绑定原始报告摘要、`log_id`、日志 `key_id`、最高树大小与根哈希（退出码 0/1/2）。`scripts/verify_signer_audit_log.py` 联合验证新增 `--monitor-attestation`、`--monitor-public-key`、`--monitor-report` 与 `--monitor-expect-log-id`（必须搭配 `--manifest-file`，attestation 必须搭配公钥，其余参数必须搭配 attestation）：校验结构/签名/`key_id`/报告摘要/声明；若同时提供外部锚定回执，强制要求监控证明 `log_id`、`checkpoint_key_id`、`highest_tree_size`、`highest_root_hash` 与回执完全一致；结构非法返回 2，验签/摘要/声明/绑定不一致返回 1 且错误加 `monitor attestation: ` 前缀，验证报告新增 `monitor_attestation_*` 字段；未传监控参数时报告字段保持兼容。新增 `deploy/framepilot-transparency-monitor.service` 与 `deploy/framepilot-transparency-monitor.env.example` systemd 常驻部署模板。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.5.44 2026-12-25：透明日志监控证明序列链与防重放绑定。监控证明升级 `attestation_version=2`（校验兼容 v1）：新增 `attestation_sequence` 单调正整数序号与 `previous_attestation_sha256`（上一份完整证明含签名的规范 JSON SHA-256，sequence=1 必须为 null，sequence>1 必须为 64 位小写 hex）；`validate_monitor_attestation` 严格校验链字段与版本，`monitor_attestation_sha256` 计算整份证明摘要，`verify_monitor_attestation` 新增 `expected_sequence`/`previous_attestation_doc` 并返回 `previous_attestation_sha_matches`/`previous_sequence_ok`/`previous_signature_valid`/`chain_valid`，上一份证明签名无效、摘要不符、序号不连续、log_id/checkpoint_key_id/签名者不一致均失败关闭。`scripts/transparency_log_monitor.py` 新增 `--attestation-sequence`（默认 1）与 `--previous-attestation`：seq>1 必须提供上一份证明，seq=1 不得提供；签发前校验上一份证明的结构、序号、log_id、checkpoint_key_id、签名者与签名。`scripts/verify_monitor_attestation.py` 新增 `--expect-sequence`、`--previous-attestation` 并输出链字段。`scripts/transparency_log_monitor_scheduler.py` 在检测到 `--attestation-key` 时自动为每轮注入序号（seq>1 自动引用 `monitor_{seq-1:06d}.attestation.json`），启动时逐份校验已有证明链文件齐全、序号与运行编号一致、签名有效、`previous_attestation_sha256` 与上一份证明摘要一致，并核对调度状态中的证明文件摘要与链摘要；调度状态新增 `last_attestation_sequence` 与 `last_attestation_chain_sha256`，预检不一致返回 2。`scripts/verify_signer_audit_log.py` 联合验证新增 `--monitor-expect-sequence` 与 `--monitor-previous-attestation`，报告新增 `monitor_attestation_sequence`、`monitor_attestation_previous_sha256`、`monitor_attestation_previous_sha_matches`、`monitor_attestation_previous_signature_valid`、`monitor_attestation_chain_valid` 等字段；结构非法返回 2，链或绑定失败返回 1。新增 `scripts/verify_monitor_attestation_chain.py` 目录级整链校验 CLI，扫描 `monitor_*.attestation.json` 与同名报告，逐份校验签名、key_id、报告摘要、声明与配套报告有效性、序号连续、文件名编号与证明序号一致、链摘要与上一份签名，输出链校验报告与最后一份证明摘要，退出码 0 整链有效 / 1 链断裂或校验失败 / 2 输入非法。新增 `tests/test_monitor_attestation_chain.py`（3 项测试）覆盖 v2 链式签发与防重放、调度器自动串联与启动预检失败关闭、独立/联合验证链绑定及目录级链校验。服务端接口、REST/MCP、归档、审计证据包与规则行为不变。
v0.14.0 2026-12-29：审计目录项落盘耐久保护。在 `AUDIT_FSYNC=1` 下（POSIX 平台）对审计父目录（追加与轮转后）、锚点父目录（`os.replace` 后）、锚点历史父目录（追加后）执行 `fsync`，Windows 开发环境自动跳过；审计追加目录 `fsync` 失败回滚本次追加并计入 `write_failures`，锚点/锚点历史目录 `fsync` 失败计入 `anchor_failures`，`AUDIT_FAIL_CLOSED=1` 时 REST 返回 503 / code `1006`、MCP 报 `audit unavailable`，`/healthz` 降级、`/readyz` 返回 503，恢复后自动恢复；`/api/v1/audit/status` 新增 `dir_fsync_enabled`，`/metrics` 新增 `ecommerce_compliance_audit_dir_fsync_enabled`，启动日志追加 `dir_fsync_enabled`/`audit_dir_fsync`；不新增环境变量，检测规则、REST/MCP 业务字段与审计链格式保持不变。
v0.13.0 2026-12-29：审计写入落盘耐久保护。新增 `AUDIT_FSYNC`（默认 `1` 开启，生产必须为 `1`）：每条审计记录写入后执行 `flush` + `fsync`，确认落盘后才更新锚点；`fsync` 失败时尽力将当前审计文件截回追加前长度（不留下未同步记录、不更新锚点、不消耗序号），记录失败并计入 `write_failures`/`consecutive_failures`，`AUDIT_FAIL_CLOSED=1` 时 REST 返回 503 / code `1006`、MCP 返回 `audit unavailable`，`/healthz` 降级、`/readyz` 返回 503，恢复后下一次成功写入自动恢复健康；`/api/v1/audit/status` 新增 `fsync_enabled`，`/metrics` 新增 `ecommerce_compliance_audit_fsync_enabled`，启动存储检查日志追加 `fsync_enabled`，生产配置校验新增 `AUDIT_FSYNC must be 1`。检测规则、REST/MCP 业务字段与审计链格式保持不变。
v0.12.0 2026-12-29：审计存储空间保护。新增 `AUDIT_MIN_FREE_BYTES`（默认 `67108864` 字节即 64 MiB，`0` 关闭，生产必须大于 `0`）：API/MCP 启动时在审计链预检后校验审计目录剩余空间，低于阈值或无法读取时抛 `AuditStorageSpaceError` 拒绝启动；运行期每次写入前要求 `剩余空间 >= 阈值 + 本条记录字节数`，不足时拒绝写入（不轮转、不写半行、不更新锚点）并计入失败关闭，REST 返回 503 / code `1006`、MCP 返回 `audit unavailable`，`/healthz` 降级、`/readyz` 返回 503，空间恢复后自动恢复；`/api/v1/audit/status` 新增 `min_free_bytes`/`disk_free_bytes`/`disk_low`/`startup_disk_checked`/`startup_disk_free_bytes`/`startup_disk_low`，`/metrics` 新增 `ecommerce_compliance_audit_disk_free_bytes`、`ecommerce_compliance_audit_disk_min_free_bytes`、`ecommerce_compliance_audit_disk_low`。
v0.11.0 2026-12-29：启动期审计链完整性预检。新增 `AUDIT_VERIFY_ON_START`（默认 `1`，生产必须为 `1`），API/MCP 启动前全量校验审计链、归档段、锚点与锚点历史，失败 `AuditStartupVerificationError` 拒绝启动；`/api/v1/audit/status` 新增 `startup_verify_*` 快照字段，`/metrics` 新增 `ecommerce_compliance_audit_startup_verify_enabled` 与 `ecommerce_compliance_audit_startup_verify_valid`；仅开发排障可设 `0`。检测规则、REST/MCP 业务字段与审计链格式保持不变。
v0.10.0 2026-12-29：同租户多密钥重叠轮换与密钥过期。`API_KEYS` / `API_KEYS_FILE` 允许同一 `tenant` 多条 key（`role` 与 `rate_limit` 必须一致，共享租户限流桶，审计按 `key_id` 区分），新增可选 `expires_at`（严格 UTC ISO-8601）到期后该 key 自动返回 401 / code 1004；`/healthz` 的 `auth` 概要新增 `active`/`expired`，全部 key 过期时 `/readyz` 返回 503 `auth=failed`；`/metrics` 新增 `ecommerce_compliance_auth_active_keys` 与 `ecommerce_compliance_auth_expired_keys`；生产启动校验拒绝无未过期 key 的配置。检测规则、REST/MCP 业务字段与审计链格式保持不变。
v0.9.0 2026-12-29：API Key 文件热重载与零停机轮换。新增 `API_KEYS_FILE`（格式同 `API_KEYS` 的非空 JSON 数组，完全替代 `API_KEY`/`API_KEYS`），按文件 stat 指纹检测原子替换并热加载，API 与 MCP 无需重启即可轮换/撤销密钥；文件缺失、不可读、非法 JSON、校验失败或空数组时认证失败关闭（HTTP 503 / code 1009，MCP HTTP 503 / JSON-RPC `-32010`，工具层 `auth store unavailable`）；`/healthz` 增加 `auth` 概要、`/readyz` 的 `checks` 增加 `auth`、`/metrics` 新增 `ecommerce_compliance_auth_*` 指标，生产启动校验拒绝不健康 API Key 存储。

v0.8.0 2026-12-29：共享持久限流与限流可观测性。限流新增可选 SQLite 滑动窗口后端（`RATE_LIMIT_BACKEND=sqlite`、`RATE_LIMIT_DB_PATH`、`RATE_LIMIT_BUSY_TIMEOUT_MS`），同机 API/MCP 可共享配额且重启后计数保留；`docker-compose.prod.yml` 默认启用 SQLite 并把数据库放在 `/data` 卷（`/data/rate-limit.sqlite3`）；存储异常失败关闭（HTTP 503 / code 1008，MCP 报 `rate limit unavailable`），API/MCP `/healthz`、`/readyz` 增加 `rate_limit` 检查，`/metrics` 新增限流后端信息/健康/拒绝/存储错误四项指标。

v0.7.0 2026-12-29：生产观测与入口加固。MCP HTTP 传输新增无鉴权 `/healthz`、`/readyz` 探针（规则/审计失败时 `degraded`/503），MCP 容器 `HEALTHCHECK` 改走 `/readyz`；`/metrics` 新增 `ecommerce_compliance_http_responses_total{status}` 按状态码响应计数；API/MCP Uvicorn 关闭默认 `Server` 头并限制并发 200、keep-alive 5s、优雅关闭 30s（API 关闭重复访问日志）；Caddy 入口限制 2MB 请求体与读头/空闲/后端连接超时；新增 GitHub Actions CI（测试、规则评测一致性、Docker 冒烟）。检测规则、REST/MCP 业务字段与审计链格式不变。

v0.6.0 2026-12-29：生产运行层硬化。新增 `/readyz` 就绪探针、请求 ID 与安全响应头、默认 1MiB 请求体上限、结构化访问日志、in-flight/延迟直方图指标；`APP_ENV=production` 启动期强校验生产配置；MCP `/mcp` HTTP 传输层统一校验 `X-API-Key`；`docker-compose.prod.yml` 默认开启 `AUDIT_FAIL_CLOSED=1`、10MiB 审计轮转、`MCP_AUTH_REQUIRED=1` 与 MCP 限流 60/min；新增 `scripts/load_test.py` 与 `scripts/prod_smoke.py` 生产验收脚本。检测规则、REST/MCP 业务字段与审计链格式不变。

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

v0.5.36：采集器在调用外部签名器、拉取检查点或写入归档前增加启动期绑定预检：读取当前 witness（或最近带绑定历史记录，含封存段）与既有外部锚点的 `signer_call_audit_*` 绑定，验证签名/公钥/吊销后核对 `--witness-signer-audit-log` 对应条数的 `record_hash`；整链替换、截断不足、未启用审计日志或绑定签名非法均退出码 2 失败关闭且不产生签名器调用、不拉取、不写归档/镜像/锚点/状态；旧版无绑定记录兼容；成功摘要新增 `witness_signer_audit_binding_preflight`，`--verify-only` 仍不读取调用审计日志。

## 5. 配 Caddy 自动 HTTPS

```bash
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https curl
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update && sudo apt install -y caddy
```

把 `deploy/Caddyfile` 里的 `api.example.com` 改成你的域名后覆盖安装：

```bash
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Caddy 会自动申请并续期证书，无需 certbot。

## 6. 公网验收

```bash
curl -s https://api.example.com/healthz

curl -s -X POST https://api.example.com/api/v1/ecommerce/compliance/check \
  -H "Content-Type: application/json" \
  -H "X-API-Key: 你的key" \
  -d '{"text":"这款面霜七天根治皱纹，全网最低价，央视推荐"}'
```

返回 `code: 0` 且 `hit_count: 2` 即链路打通（命中「七天根治」与「全网最」）。

## Docker 方式（替代 2、4 步）

```bash
cd /opt/ecommerce-compliance-mcp
cp .env.example .env
# 编辑 .env，写入 API_KEY
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8000/healthz
```

需要 MCP streamable-http 时：

```bash
docker compose --profile mcp up -d --build
```

`docker-compose.yml` 已把 API 绑定为 `127.0.0.1:8000`、MCP 绑定为 `127.0.0.1:8001`，不会直接暴露到公网；Caddy 仍按第 5 步配置。容器以非 root、只读文件系统运行，`API_KEY` / `API_KEYS` / `API_KEYS_FILE` / `AUDIT_LOG_PATH` / `AUDIT_ANCHOR_PATH` / `AUDIT_ANCHOR_HISTORY_PATH` / `RATE_LIMIT_PER_MINUTE` / `RATE_LIMIT_BACKEND` / `RATE_LIMIT_DB_PATH` / `RATE_LIMIT_BUSY_TIMEOUT_MS` / `APP_ENV` / `MAX_REQUEST_BYTES` / `ACCESS_LOG_ENABLED` / `LOG_LEVEL` / `CORS_ALLOW_ORIGINS` / `MCP_AUTH_REQUIRED` / `SERVER_LIMIT_CONCURRENCY` / `SERVER_KEEPALIVE_TIMEOUT` / `SERVER_GRACEFUL_SHUTDOWN_TIMEOUT` 从 `.env` 读取，审计数据落在 `audit_data` 命名卷。Docker 主机的验收可执行 `python scripts/docker_smoke.py`。镜像细节见 [`docs/docker.md`](../docs/docker.md)。

注意：Docker 容器的 uvicorn 使用 `--forwarded-allow-ips=*`，因为经 Docker NAT 后宿主 Caddy 的来源地址不是回环地址；容器端口本身只发布在 `127.0.0.1`，外部无法直连。若你把容器端口改成 `0.0.0.0` 暴露，必须收紧该参数，或改由网关统一限流。

### Docker + Caddy（生产入口）

`docker-compose.prod.yml` 把 API、MCP 放进内部网络，只由 Caddy 暴露 80/443；API 和 MCP 不再发布宿主端口。适合一台能运行 Docker 的 Linux 主机。

```bash
cp .env.example .env
# 填 API_KEY、MCP_TOKEN、API_DOMAIN、MCP_DOMAIN；两个域名都解析到本机
docker compose -f docker-compose.prod.yml up -d --build
docker compose -f docker-compose.prod.yml ps
curl -s https://你的API域名/healthz
```

Caddy 会自动申请并续期 TLS，证书数据存在 `caddy_data` 卷。`deploy/Caddyfile.docker` 默认使用 `api.localhost` / `mcp.localhost`（内部 CA），本地调试可直接用；公网部署必须换成真实域名。MCP 端点为 `https://你的MCP域名/mcp`，请求需带 `Authorization: Bearer <MCP_TOKEN>`；缺失或错误会由 Caddy 返回 401。

## 日常运维

```bash
sudo journalctl -u ecommerce-compliance -f     # 服务日志
sudo systemctl restart ecommerce-compliance    # 重启
sudo caddy validate --config /etc/caddy/Caddyfile
```

更新版本：

```bash
cd /opt/ecommerce-compliance-mcp
sudo -u ecom git pull
sudo -u ecom .venv/bin/pip install -r requirements.txt
sudo systemctl restart ecommerce-compliance
curl -s http://127.0.0.1:8000/healthz
```

### 透明日志监控调度器（systemd 常驻）

仓库提供 `deploy/framepilot-transparency-monitor.service` 与 `deploy/framepilot-transparency-monitor.env.example`，用于常驻顺序执行多镜像透明日志监控：

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin framepilot
sudo install -d -o framepilot -g framepilot -m 0750 /var/lib/framepilot/transparency-monitor/runs
sudo install -d -o root -g framepilot -m 0750 /etc/framepilot/transparency-monitor
# 安装日志公钥（0640）与独立的监控证明签名私钥（0400，仅 framepilot 可读）
sudo install -o root -g framepilot -m 0640 log_ed25519_public.pem /etc/framepilot/transparency-monitor/
sudo install -o framepilot -g framepilot -m 0400 monitor_attestation_ed25519_private.pem /etc/framepilot/transparency-monitor/
# 可选：启用 v0.5.45 签名告警 webhook 时安装告警签名私钥（0400，仅 framepilot 可读）
# sudo install -o framepilot -g framepilot -m 0400 monitor_alert_signing_ed25519_private.pem /etc/framepilot/transparency-monitor/
sudo install -o root -g framepilot -m 0640 deploy/framepilot-transparency-monitor.env.example /etc/framepilot/transparency-monitor.env
# 编辑 /etc/framepilot/transparency-monitor.env 中的 FP_MONITOR_ARGS（log-id、公钥、镜像 URL 等）
sudo install -m 0644 deploy/framepilot-transparency-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now framepilot-transparency-monitor
sudo journalctl -u framepilot-transparency-monitor -f
```

服务以 `framepilot` 非 root 用户运行并启用 `ProtectSystem=strict`、`ReadWritePaths=/var/lib/framepilot/transparency-monitor`；监控报告与签名证明写入 `runs/monitor_%06d.json`、`runs/monitor_%06d.attestation.json`，状态写入 `runs/scheduler_state.json`，失败告警追加 `runs/alerts.jsonl`。启用 `--alert-webhook` 与 `--alert-signing-key`（必须同时搭配 `--alert-file`）后，每条失败告警先落本地 JSONL，再以 Ed25519 签名信封 POST 到 webhook；`--alert-delivery-log runs/alert_deliveries.jsonl` 记录每次投递结果与重试明细，Bearer token 建议通过 EnvironmentFile 的 `TRANSPARENCY_LOG_ALERT_WEBHOOK_TOKEN` 提供而不是写入命令行；投递失败时监控返回退出码 2，调度器按失败轮处理。单次已生成证明可用 `python scripts/verify_monitor_attestation.py --attestation <证明> --public-key <监控证明公钥> [--report <报告>]` 离线验签；收到告警信封后可用 `python scripts/verify_monitor_alert.py --envelope <信封> --public-key <告警签名公钥> [--expect-alert-sha256 ...] [--expect-log-id ...] [--expect-exit-code 1|2]` 离线验签；联动联合验证清单与外部锚定回执时使用 `verify_signer_audit_log.py --manifest-file ... --monitor-attestation ... --monitor-public-key ... [--monitor-report ...]`，有回执时自动强制绑定树大小与根哈希。`/bin/sh` 对 `FP_MONITOR_ARGS` 做空白分词，参数值内不得含空格。

## Nginx 替代方案

已有 Nginx 时，把 Caddy 换成：

```nginx
server {
    listen 443 ssl http2;
    server_name api.example.com;

    ssl_certificate     /etc/letsencrypt/live/api.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

证书用 `certbot --nginx -d api.example.com` 申请。

## 上线检查清单

- [ ] `/etc/ecommerce-compliance.env` 权限 600，`API_KEY` 不是示例值
- [ ] 8000 只监听 `127.0.0.1`，安全组未放行 8000
- [ ] `https://域名/healthz` 可访问，证书有效
- [ ] 不带 `X-API-Key` 请求返回 401 / 1004
- [ ] 连续请求触发 429 / 1003，`Retry-After` 正常
- [ ] 日志里没有明文 key
- [ ] 规则库变更走 Git，不直接改线上文件
